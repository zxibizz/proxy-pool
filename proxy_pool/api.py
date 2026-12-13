"""HTTP API to manage leases: its own port, every request needs `Authorization: Bearer <token>`. The only exception is
the web UI (admin.html): a static page without any data, which asks for the token and then uses the API.

The server runs in threads; everything that touches the leases runs in the asyncio loop."""

import asyncio
import hmac
import json
import os
import re
import time
import urllib.parse
from http import HTTPStatus

from . import leases, state
from . import probe as probe_mod
from .config import (
    API_MAX_BODY, API_MAX_CONNECTIONS, API_TOKEN, API_TOKEN_FILE, CHECK_EXPECT, CHECK_URL, LEASE_PORT_HOST,
    LEASE_PROBE_TIMEOUT, LEASE_TTL, LEASE_TTL_MAX, MAX_SESSIONS, PROXY_ADDRESS,
)
from .httpserver import Handler, Server
from .status import summary
from .util import log

LOOP_TIMEOUT = 30  # seconds a request waits for the asyncio loop
TEST_INTERVAL = 5  # seconds between two tests of one session

PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                               "style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
}


class TooOften(Exception):
    """The session was tested less than TEST_INTERVAL seconds ago."""


def load_token():
    """The token from API_TOKEN_FILE, if set, else from API_TOKEN; SystemExit if there is none."""
    token = API_TOKEN
    if API_TOKEN_FILE:
        try:
            with open(API_TOKEN_FILE, encoding="utf-8") as f:
                token = f.read()
        except (OSError, UnicodeError) as e:
            raise SystemExit(f"cannot read API_TOKEN_FILE: {e}") from None
    token = token.strip()
    if not token:
        raise SystemExit("API_PORT is set but there is no token: set API_TOKEN or API_TOKEN_FILE (or API_PORT=0)")
    return token


def _settings(lease):
    """The PUT body that describes the lease as it is now: a view does not tell, and a PUT replaces every field."""
    return {
        "probe_url": lease.probe_url,
        "prefer_egress": lease.prefer_egress,
        "upstreams": lease.upstreams,
        "prefer_upstream_margin": lease.prefer_upstream_margin,
        "min_switch_seconds": lease.min_switch_seconds,
        "max_switches_per_day": lease.max_switches_per_day,
        "on_loss": lease.on_loss,
        "ttl": lease.ttl,
        "port": lease.wants_port,
    }


async def _list(settings=False):
    now = time.time()
    # Not leases.get(): listing must not extend the lifetime of the leases
    return [leases.view(x) | ({"settings": _settings(x)} if settings else {})
            for x in list(state.leases.values()) if x.expires > now]


def _lease_port_host():
    """The host clients reach the lease ports at; empty if the settings do not say."""
    host = LEASE_PORT_HOST or PROXY_ADDRESS.rpartition(":")[0]
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


async def _pool():
    return summary() | {
        "lease_port_host": _lease_port_host(),
        "sessions": sum(x.expires > time.time() for x in state.leases.values()),
        "max_sessions": MAX_SESSIONS,
        "lease_ttl": min(LEASE_TTL, LEASE_TTL_MAX),
        "lease_ttl_max": LEASE_TTL_MAX,
    }


def _reply_complete(data):
    """Enough of the reply of CHECK_URL: it has CHECK_EXPECT and does not end in the middle of the "ip=" line."""
    return CHECK_EXPECT.encode() in data and not re.search(rb"\bip=[0-9a-fA-F.:]*\Z", data)


async def _test(name):
    """One request to CHECK_URL through the exit of the lease, the way the password "lease" would send it, or not at
    all. Like any probe it leaves the scores of the proxy alone. None if there is no lease."""
    kind, target = leases.route(name)
    if kind == "none":
        return None
    now = time.monotonic()
    for old in [n for n, t in state.lease_tests.items() if now - t >= TEST_INTERVAL]:
        del state.lease_tests[old]
    if name in state.lease_tests:
        raise TooOften(f"one test per {TEST_INTERVAL} s for a session")
    state.lease_tests[name] = now
    if kind == "refuse":
        return {"ok": False, "exit_ip": "", "seconds": 0.0, "error": "the session has no usable exit"}
    result = await probe_mod.probe(target, CHECK_URL, LEASE_PROBE_TIMEOUT, until=_reply_complete)
    ok = result.ok and CHECK_EXPECT.encode() in result.data
    seen = re.search(rb"\bip=([0-9a-fA-F.:]+)", result.data)
    return {"ok": ok, "exit_ip": seen[1].decode() if seen else "", "seconds": round(time.monotonic() - now, 2),
            "error": "" if ok else result.error or "unexpected reply from CHECK_URL"}


async def _get(name):
    return leases.get(name)


async def _delete(name):
    return leases.delete(name)


def load_page():
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "admin.html"), "rb") as page:
            return page.read()
    except OSError:
        return b"<p>admin.html not found</p>"


PAGE = load_page()


def _printable(text):
    return text[:200].encode("unicode_escape").decode("ascii")


class Api(Handler):
    def __getattr__(self, name):
        # Every method goes through handle_api, so none is answered without the token
        if name.startswith("do_"):
            return self.handle_api
        raise AttributeError(name)

    def handle_api(self):
        # A small body is read before any reply: closing with unread data may reset the connection
        # and lose the reply.
        length = self.body_length()
        body = self.rfile.read(length) if length is not None and 0 <= length <= API_MAX_BODY else b""
        path, _, query = self.path.partition("?")
        if self.command == "GET" and path in ("/", "/admin"):  # the page itself holds no data
            self.send(200, "text/html; charset=utf-8", PAGE, PAGE_HEADERS)
            return
        if not self.authorized():
            self.reply(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
            return
        parts = path.split("/")[1:]
        if parts == ["sessions"]:
            settings = urllib.parse.parse_qs(query).get("settings") == ["1"]
            routes = {"GET": lambda: self.call(_list(settings))}
        elif parts == ["pool"]:
            routes = {"GET": lambda: self.call(_pool())}
        elif len(parts) == 2 and parts[0] == "sessions" and parts[1]:
            name = parts[1]
            routes = {"GET": lambda: self.session(_get(name)),
                      "PUT": lambda: self.put(name, length, body),
                      "DELETE": lambda: self.session(_delete(name), code=204)}
        elif len(parts) == 3 and parts[0] == "sessions" and parts[1] and parts[2] == "slow":
            routes = {"POST": lambda: self.session(leases.slow(parts[1]))}
        elif len(parts) == 3 and parts[0] == "sessions" and parts[1] and parts[2] == "test":
            routes = {"POST": lambda: self.session(_test(parts[1]))}
        else:
            self.reply(404, {"error": "not found"})
            return
        if self.command not in routes:
            self.reply(405, {"error": "method not allowed"}, {"Allow": ", ".join(routes)})
            return
        routes[self.command]()

    def authorized(self):
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        # Header values are decoded as latin-1; compare_digest needs bytes for anything beyond ASCII
        return hmac.compare_digest(token.strip().encode("latin-1"), self.server.token) and scheme.lower() == "bearer"

    def body_length(self):
        """Content-Length: None if absent, -1 if malformed."""
        raw = self.headers.get("Content-Length")
        if raw is None:
            return None
        raw = raw.strip()
        if not (raw.isascii() and raw.isdigit()):
            return -1
        return int(raw) if len(raw) <= 18 else 10 ** 18

    def put(self, name, length, body):
        if self.headers.get_content_type() != "application/json":
            self.reply(415, {"error": "Content-Type must be application/json"})
        elif length is None:
            self.reply(411, {"error": "Content-Length is required"})
        elif length < 0:
            self.reply(400, {"error": "bad Content-Length"})
        elif length > API_MAX_BODY:
            self.reply(413, {"error": f"body is larger than {API_MAX_BODY} bytes"})
        else:
            try:
                params = json.loads(body) if len(body) == length else None
            except (ValueError, RecursionError):
                params = None
            if not isinstance(params, dict):
                self.reply(400, {"error": "the body must be a JSON object"})
            else:
                self.session(leases.put(name, params))

    def session(self, coro, code=200):
        """Reply with the view that `coro` returns; None means there is no such lease."""
        self.call(coro, code, missing="no such session")

    def call(self, coro, code=200, missing=None):
        try:
            # On timeout the call is not cancelled: a slow selection still finishes and can be read with GET
            result = asyncio.run_coroutine_threadsafe(coro, state.LOOP).result(LOOP_TIMEOUT)
        except TimeoutError:
            self.reply(503, {"error": "timed out, try again later"})
        except TooOften as e:
            self.reply(429, {"error": str(e)}, {"Retry-After": str(TEST_INTERVAL)})
        except leases.SessionLimit as e:
            self.reply(409, {"error": str(e)})
        except ValueError as e:
            self.reply(400, {"error": str(e)})
        except Exception as e:
            log(f"api error: {e!r}")
            self.reply(500, {"error": "internal error"})
        else:
            if result is None and missing:
                self.reply(404, {"error": missing})
            else:
                self.reply(code, None if code == 204 else result)

    def reply(self, code, obj, headers=None):
        data = b"" if obj is None else json.dumps(obj).encode()
        self.send(code, None if obj is None else "application/json", data, headers)

    def send(self, code, content_type, data, headers=None):
        # The query string is left out: it must not be a way to get a secret into the log
        path = getattr(self, "path", "-").split("?")[0]
        log(f"api {_printable(self.command or '-')} {_printable(path)} {code}")
        self.send_response(code)
        if content_type is not None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_error(self, code, message=None, explain=None):
        """Errors of the request parser: the same JSON form, without echoing the request."""
        self.reply(code, {"error": HTTPStatus(code).phrase.lower()})

    def log_message(self, *args):
        pass


def make_server(address, port, token):
    server = Server((address, port), Api, API_MAX_CONNECTIONS)
    server.token = token.encode()
    return server
