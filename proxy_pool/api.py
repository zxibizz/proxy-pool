"""HTTP API to manage leases: its own port, every request needs `Authorization: Bearer <token>`.

The server runs in threads; everything that touches the leases runs in the asyncio loop."""

import asyncio
import hmac
import json
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import leases, state
from .config import API_MAX_BODY, API_TOKEN, API_TOKEN_FILE
from .util import log

LOOP_TIMEOUT = 30  # seconds a request waits for the asyncio loop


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


async def _list():
    now = time.time()
    # Not leases.get(): listing must not extend the lifetime of the leases
    return [leases.view(x) for x in list(state.leases.values()) if x.expires > now]


async def _get(name):
    return leases.get(name)


async def _delete(name):
    return leases.delete(name)


def _printable(text):
    return text[:200].encode("unicode_escape").decode("ascii")


class Api(BaseHTTPRequestHandler):
    timeout = 10  # of the client socket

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
        if not self.authorized():
            self.reply(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
            return
        path = self.path.split("?")[0]
        parts = path.split("/")[1:]
        if parts == ["sessions"]:
            routes = {"GET": lambda: self.call(_list())}
        elif len(parts) == 2 and parts[0] == "sessions" and parts[1]:
            name = parts[1]
            routes = {"GET": lambda: self.session(_get(name)),
                      "PUT": lambda: self.put(name, length, body),
                      "DELETE": lambda: self.session(_delete(name), code=204)}
        elif len(parts) == 3 and parts[0] == "sessions" and parts[1] and parts[2] == "slow":
            routes = {"POST": lambda: self.session(leases.slow(parts[1]))}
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
        except ValueError as e:
            # leases raises ValueError for the session limit too; only the text tells them apart
            self.reply(409 if str(e).startswith("too many sessions") else 400, {"error": str(e)})
        except Exception as e:
            log(f"api error: {e!r}")
            self.reply(500, {"error": "internal error"})
        else:
            if result is None and missing:
                self.reply(404, {"error": missing})
            else:
                self.reply(code, None if code == 204 else result)

    def reply(self, code, obj, headers=None):
        # The query string is left out: it must not be a way to get a secret into the log
        path = getattr(self, "path", "-").split("?")[0]
        log(f"api {_printable(self.command or '-')} {_printable(path)} {code}")
        data = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        if obj is not None:
            self.send_header("Content-Type", "application/json")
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
    server = ThreadingHTTPServer((address, port), Api)
    server.token = token.encode()
    return server
