"""The management API: a real server on an ephemeral port, the asyncio loop in a thread, faked lease functions."""

import asyncio
import http.client
import json
import math
import socket
import threading
import time
from types import SimpleNamespace

import pytest

from proxy_pool import __main__ as main_mod
from proxy_pool import api, leases, state

TOKEN = "test-token"
JSON = {"Content-Type": "application/json"}


@pytest.fixture
def loop(monkeypatch):
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(state, "LOOP", loop)
    yield loop
    loop.call_soon_threadsafe(loop.stop)
    thread.join(5)
    loop.close()


@pytest.fixture
def server(loop):
    server = api.make_server("127.0.0.1", 0, TOKEN)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def fake(monkeypatch, loop):
    """Replaces the lease functions; records the calls and checks that they run in the loop."""
    fake = SimpleNamespace(calls=[], error=None, names={"one"})

    def record(*call):
        assert asyncio.get_running_loop() is loop
        fake.calls.append(call)
        if fake.error:
            raise fake.error

    def found(name):
        return {"name": name} if name in fake.names else None

    async def put(name, params):
        record("put", name, params)
        return {"name": name}

    def get(name):
        record("get", name)
        return found(name)

    def delete(name):
        record("delete", name)
        return found(name)

    async def slow(name):
        record("slow", name)
        return found(name)

    for func in (put, get, delete, slow):
        monkeypatch.setattr(leases, func.__name__, func)
    monkeypatch.setattr(leases, "view", lambda lease, reason=None: {"name": lease.name})
    return fake


@pytest.fixture
def request_api(server):
    def request(method, path, body=None, headers=None, auth=f"Bearer {TOKEN}"):
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        headers = dict(headers or {})
        if auth is not None:
            headers["Authorization"] = auth
        try:
            conn.request(method, path, body, headers)
            reply = conn.getresponse()
            data = reply.read()
            return reply.status, json.loads(data) if data else None
        finally:
            conn.close()

    return request


def raw(server, request):
    """Send bytes as they are, for requests that http.client would not produce; returns the whole reply, up to the close."""
    with socket.create_connection(("127.0.0.1", server.server_port), timeout=5) as conn:
        conn.sendall(request)
        with conn.makefile("rb") as reply:
            return reply.read()


@pytest.mark.parametrize("auth", [None, "", "Bearer", "Bearer wrong", f"Basic {TOKEN}", TOKEN, "Bearer \xff"])
@pytest.mark.parametrize("method, path", [
    ("GET", "/sessions"), ("PUT", "/sessions/one"), ("DELETE", "/sessions/one"), ("POST", "/sessions/one/slow"),
    ("GET", "/nothing"), ("BREW", "/sessions"),
])
def test_unauthorized(request_api, fake, auth, method, path):
    body = "{}" if method == "PUT" else None
    assert request_api(method, path, body, JSON, auth=auth) == (401, {"error": "unauthorized"})
    assert fake.calls == []


def test_routes(request_api, fake):
    state.leases["one"] = SimpleNamespace(name="one", expires=math.inf)  # a lease that never expires is listed
    state.leases["old"] = SimpleNamespace(name="old", expires=time.time() - 1)
    assert request_api("GET", "/sessions") == (200, [{"name": "one"}])
    params = {"probe_url": "https://target.example/"}
    headers = {"Content-Type": "application/json; charset=utf-8"}
    assert request_api("PUT", "/sessions/two", json.dumps(params), headers) == (200, {"name": "two"})
    assert request_api("GET", "/sessions/one?x=1") == (200, {"name": "one"})
    assert request_api("POST", "/sessions/one/slow") == (200, {"name": "one"})
    assert request_api("DELETE", "/sessions/one") == (204, None)
    assert fake.calls == [("put", "two", params), ("get", "one"), ("slow", "one"), ("delete", "one")]


@pytest.mark.parametrize("method, path", [
    ("GET", "/sessions/none"), ("DELETE", "/sessions/none"), ("POST", "/sessions/none/slow"),
])
def test_no_such_session(request_api, fake, method, path):
    assert request_api(method, path) == (404, {"error": "no such session"})


@pytest.mark.parametrize("method, path, code", [
    ("GET", "/nothing", 404), ("GET", "/sessions/", 404), ("GET", "/sessions/one/fast", 404),
    ("POST", "/sessions", 405), ("POST", "/sessions/one", 405), ("GET", "/sessions/one/slow", 405),
    ("PATCH", "/sessions/one", 405),
])
def test_wrong_path_or_method(request_api, fake, method, path, code):
    status, reply = request_api(method, path)
    assert status == code and reply["error"]
    assert fake.calls == []


@pytest.mark.parametrize("body", ["", "{", "[1]", "null", b"\xff", "[" * 10000])
def test_bad_json(request_api, fake, body):
    assert request_api("PUT", "/sessions/one", body, JSON) == (400, {"error": "the body must be a JSON object"})
    assert fake.calls == []


@pytest.mark.parametrize("error, code, text", [
    (ValueError("probe_url is required"), 400, "probe_url is required"),
    (leases.SessionLimit("too many sessions (MAX_SESSIONS=32)"), 409, "too many sessions (MAX_SESSIONS=32)"),
    (ValueError("too many sessions is only a text here"), 400, "too many sessions is only a text here"),
    (RuntimeError("secret detail"), 500, "internal error"),
])
def test_lease_errors(request_api, fake, error, code, text):
    fake.error = error
    assert request_api("PUT", "/sessions/one", "{}", JSON) == (code, {"error": text})


def test_real_session_limit(request_api, monkeypatch):
    """leases really raises the type that the API turns into 409."""
    monkeypatch.setattr(leases, "MAX_SESSIONS", 0)
    monkeypatch.setattr(leases, "parse_params", lambda params: params)
    assert request_api("PUT", "/sessions/one", "{}", JSON)[0] == 409


def test_content_type(request_api, fake):
    assert request_api("PUT", "/sessions/one", "{}")[0] == 415
    assert request_api("PUT", "/sessions/one", "{}", {"Content-Type": "text/plain"})[0] == 415
    assert fake.calls == []


@pytest.mark.parametrize("length, code", [
    (None, 411), ("abc", 400), ("-1", 400), ("101", 413), ("9" * 5000, 413),
])
def test_content_length(server, fake, monkeypatch, length, code):
    monkeypatch.setattr(api, "API_MAX_BODY", 100)
    head = f"PUT /sessions/one HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\n"
    if length is not None:
        head += f"Content-Length: {length}\r\n"
    assert int(raw(server, (head + "\r\n").encode()).split()[1]) == code
    assert fake.calls == []


def test_body_at_the_limit(request_api, fake, monkeypatch):
    monkeypatch.setattr(api, "API_MAX_BODY", 100)
    assert request_api("PUT", "/sessions/one", "{}".ljust(100), JSON)[0] == 200


def test_loop_does_not_answer(request_api, fake, loop, monkeypatch):
    monkeypatch.setattr(api, "LOOP_TIMEOUT", 0.05)
    release = threading.Event()
    loop.call_soon_threadsafe(release.wait, 5)
    try:
        assert request_api("GET", "/sessions/one")[0] == 503
    finally:
        release.set()


@pytest.mark.parametrize("line, status", [
    (b"GET /sessions HTTP/9.9", 505), (b"GET /sessions HTTP/x", 400),
    (b"GET /sessions extra HTTP/1.1", 400), (b"BREW /sessions", 400),
])
def test_parser_errors_are_json(server, line, status):
    head, _, body = raw(server, line + b"\r\n\r\n").partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.0 %d " % status)
    assert b"Content-Type: application/json" in head
    assert "error" in json.loads(body)


def test_log_line(request_api, fake, capsys):
    request_api("PUT", "/sessions/one?token=in-query", '{"probe_url": "in-body"}', JSON)
    request_api("GET", "/sessions", auth="Bearer wrong-token")
    out = capsys.readouterr().out
    assert "api PUT /sessions/one 200" in out and "api GET /sessions 401" in out
    for secret in (TOKEN, "wrong-token", "in-query", "in-body"):
        assert secret not in out


def test_token_file_wins(tmp_path, monkeypatch):
    path = tmp_path / "token"
    path.write_text("  from-file\n")
    monkeypatch.setattr(api, "API_TOKEN", "from-env")
    monkeypatch.setattr(api, "API_TOKEN_FILE", str(path))
    assert api.load_token() == "from-file"
    monkeypatch.setattr(api, "API_TOKEN_FILE", "")
    assert api.load_token() == "from-env"


@pytest.mark.parametrize("token, file_content", [("", None), ("  \n", None), ("from-env", ""), ("from-env", False)])
def test_start_is_refused_without_a_token(tmp_path, monkeypatch, token, file_content):
    path = tmp_path / "token"
    if isinstance(file_content, str):
        path.write_text(file_content)
    monkeypatch.setattr(main_mod, "API_PORT", 9200)
    monkeypatch.setattr(api, "API_TOKEN", token)
    monkeypatch.setattr(api, "API_TOKEN_FILE", "" if file_content is None else str(path))
    monkeypatch.setattr(state, "LOOP", None)
    with pytest.raises(SystemExit, match="API_TOKEN"):
        asyncio.run(main_mod.main())
    assert state.LOOP is None
