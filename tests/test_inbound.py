import asyncio
import base64

import pytest
from conftest import FakeWriter, stream

from proxy_pool import inbound, state


@pytest.fixture
def pool_calls(monkeypatch):
    """Fakes the pool: records (host, port, session) and refuses, unless `tunnelled` is replaced by a test."""
    calls = []

    async def connect_via_pool(host, port, session, att):
        calls.append((host, port, session))
        raise ConnectionError("no live proxies")

    monkeypatch.setattr(inbound, "connect_via_pool", connect_via_pool)
    return calls


@pytest.fixture
def tunnelled(monkeypatch, pool_calls):
    """The pool connects; tunnel() is replaced and records what the client sent after the handshake."""
    seen = []

    async def connect_via_pool(host, port, session, att):
        pool_calls.append((host, port, session))
        return object(), FakeWriter(), object()

    async def tunnel(cr, cw, host, port, session, ur, uw, p, att):
        seen.append(await cr.read(65536))

    monkeypatch.setattr(inbound, "connect_via_pool", connect_via_pool)
    monkeypatch.setattr(inbound, "tunnel", tunnel)
    return seen


def serve(data, handler=inbound.handle_client):
    """Feeds the bytes to the handler and returns what the client got back."""

    async def run():
        writer = FakeWriter()
        await handler(stream(data), writer)
        assert writer.closed
        return bytes(writer.data)

    return asyncio.run(run())


def connect_request(target, auth=None):
    header = f"Proxy-Authorization: Basic {base64.b64encode(auth.encode()).decode()}\r\n" if auth else ""
    return f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{header}\r\n".encode()


def socks_string(s):
    return bytes([len(s)]) + s.encode()


def socks_request(host, port, cmd=1):
    return bytes([5, cmd, 0, 3]) + socks_string(host) + port.to_bytes(2, "big")


def socks_anonymous(host, port, cmd=1):
    return b"\x05\x01\x00" + socks_request(host, port, cmd)


def socks_login(user, password, host="example.com", port=443):
    return b"\x05\x01\x02" + b"\x01" + socks_string(user) + socks_string(password) + socks_request(host, port)


def socks_reply(code):
    return bytes([5, code, 0, 1]) + bytes(6)


@pytest.mark.parametrize("auth, session", [
    (None, None),
    ("alice:", "alice"),
    ("alice:egress=203.0.113.7", "alice#egress=203.0.113.7"),
])
def test_http_connect_passes_target_and_session_to_the_pool(pool_calls, auth, session):
    response = serve(connect_request("example.com:443", auth))

    assert pool_calls == [("example.com", 443, session)]
    assert response.startswith(b"HTTP/1.1 502 Bad Gateway")
    assert state.stats["requests_fail"] == 1
    assert state.stats["active_conns"] == 0


def test_http_connect_keeps_bytes_sent_along_with_the_request(pool_calls, tunnelled):
    response = serve(connect_request("example.com:443") + b"client-hello")

    assert response == b"HTTP/1.1 200 Connection established\r\n\r\n"
    assert tunnelled == [b"client-hello"]


@pytest.mark.parametrize("request_bytes", [
    connect_request("example.com:80"),
    connect_request("example.com:8443"),
    b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
], ids=["port-80", "port-8443", "plain-http"])
def test_http_refuses_anything_but_connect_to_443(pool_calls, request_bytes):
    response = serve(request_bytes)

    assert response.startswith(b"HTTP/1.1 403 Forbidden")
    assert pool_calls == []
    assert state.stats["requests_denied"] == 1


@pytest.mark.parametrize("target", ["exa!mple.com:443", "example.com:port"])
def test_http_rejects_a_bad_connect_target(pool_calls, target):
    assert serve(connect_request(target)).startswith(b"HTTP/1.1 400 Bad Request")
    assert pool_calls == []


@pytest.mark.parametrize("user, password, session", [
    ("alice", "x", "alice"),
    ("alice", "egress=203.0.113.7", "alice#egress=203.0.113.7"),
])
def test_socks5_login_names_the_session(pool_calls, user, password, session):
    response = serve(socks_login(user, password))

    assert pool_calls == [("example.com", 443, session)]
    assert response == b"\x05\x02" + b"\x01\x00" + socks_reply(4)


def test_socks5_without_login_has_no_session(pool_calls):
    response = serve(socks_anonymous("example.com", 443))

    assert pool_calls == [("example.com", 443, None)]
    assert response == b"\x05\x00" + socks_reply(4)


def test_socks5_accepts_an_ipv4_target(pool_calls):
    serve(b"\x05\x01\x00" + b"\x05\x01\x00\x01" + bytes([203, 0, 113, 9]) + (443).to_bytes(2, "big"))

    assert pool_calls == [("203.0.113.9", 443, None)]


def test_socks5_success_reply_then_tunnel(pool_calls, tunnelled):
    response = serve(socks_anonymous("example.com", 443) + b"client-hello")

    assert response == b"\x05\x00" + socks_reply(0)
    assert tunnelled == [b"client-hello"]


@pytest.mark.parametrize("request_bytes, code", [
    (socks_anonymous("example.com", 80), 2),
    (socks_anonymous("example.com", 443, cmd=2), 7),
    (socks_anonymous("bad host!", 443), 1),
], ids=["port-80", "bind-command", "bad-host"])
def test_socks5_refusals(pool_calls, request_bytes, code):
    assert serve(request_bytes) == b"\x05\x00" + socks_reply(code)
    assert pool_calls == []


def test_socks5_refuses_unsupported_auth_methods(pool_calls):
    assert serve(b"\x05\x01\x01") == b"\x05\xff"
    assert pool_calls == []


def serve_auth(data):
    return serve(data, inbound.handle_client_auth)


AUTH_REQUIRED = (b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="proxy-pool"\r\n'
                 b"Content-Length: 0\r\nConnection: close\r\n\r\n")


@pytest.mark.parametrize("request_bytes", [
    connect_request("example.com:443"),
    connect_request("example.com:443", ":"),
    connect_request("example.com:443", ":secret"),
    connect_request("example.com:443", ":egress="),
    b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic !!!x\r\n\r\n",
    b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer token\r\n\r\n",
    b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
], ids=["no-header", "empty", "no-username", "empty-pin", "bad-base64", "not-basic", "plain-http"])
def test_auth_port_asks_for_a_login_over_http(pool_calls, request_bytes):
    assert serve_auth(request_bytes) == AUTH_REQUIRED
    assert pool_calls == []
    assert state.stats["requests_auth_required"] == 1
    assert state.stats["requests_denied"] == 0
    assert state.stats["active_conns"] == 0


@pytest.mark.parametrize("auth, session", [
    ("alice:", "alice"),
    ("alice:egress=203.0.113.7", "alice#egress=203.0.113.7"),
    (":egress=203.0.113.7", "#egress=203.0.113.7"),
])
def test_auth_port_passes_the_session_of_an_http_login(pool_calls, auth, session):
    response = serve_auth(connect_request("example.com:443", auth))

    assert pool_calls == [("example.com", 443, session)]
    assert response.startswith(b"HTTP/1.1 502 Bad Gateway")
    assert state.stats["requests_auth_required"] == 0


@pytest.mark.parametrize("user, password, session", [
    ("alice", "x", "alice"),
    ("alice", "egress=203.0.113.7", "alice#egress=203.0.113.7"),
    ("", "egress=203.0.113.7", "#egress=203.0.113.7"),
])
def test_auth_port_passes_the_session_of_a_socks5_login(pool_calls, user, password, session):
    response = serve_auth(socks_login(user, password))

    assert pool_calls == [("example.com", 443, session)]
    assert response == b"\x05\x02" + b"\x01\x00" + socks_reply(4)


@pytest.mark.parametrize("request_bytes, reply", [
    (socks_anonymous("example.com", 443), b"\x05\xff"),
    (socks_login("", "secret"), b"\x05\x02\x01\x01"),
], ids=["no-login-method", "empty-username"])
def test_auth_port_refuses_socks5_without_a_session(pool_calls, request_bytes, reply):
    assert serve_auth(request_bytes) == reply
    assert pool_calls == []
    assert state.stats["requests_auth_required"] == 1
    assert state.stats["active_conns"] == 0


def test_main_port_still_accepts_a_login_without_a_session(pool_calls):
    response = serve(connect_request("example.com:443", ":secret"))

    assert pool_calls == [("example.com", 443, None)]
    assert response.startswith(b"HTTP/1.1 502 Bad Gateway")
