"""Limits of the HTTP servers, on real sockets of the loopback."""

import http.client
import socket
import threading
import time

import pytest

from proxy_pool import api
from proxy_pool.httpserver import Server
from proxy_pool.status import Status

TOKEN = "test-token"


@pytest.fixture
def start():
    servers = []

    def start(server):
        servers.append(server)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        return server

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def get(server, path, host="127.0.0.1"):
    """An unauthenticated GET: the status and the Server header."""
    conn = http.client.HTTPConnection(host, server.server_port, timeout=5)
    try:
        conn.request("GET", path)
        reply = conn.getresponse()
        reply.read()
        return reply.status, reply.getheader("Server")
    finally:
        conn.close()


def closed(conn):
    try:
        return conn.recv(1) == b""
    except ConnectionError:
        return True
    except TimeoutError:
        return False


@pytest.mark.parametrize("head", [
    b"",  # the request line byte by byte
    b"GET /sessions HTTP/1.1\r\nX-Slow: ",
    b"PUT /sessions/one HTTP/1.1\r\nContent-Length: 1000\r\n\r\n",
], ids=["request-line", "header", "body"])
def test_slow_client_is_cut_off_at_the_deadline(start, head):
    server = api.make_server("127.0.0.1", 0, TOKEN)
    server.request_deadline = 0.5
    start(server)
    with socket.create_connection(("127.0.0.1", server.server_port), timeout=5) as conn:
        began = time.monotonic()
        conn.sendall(head)
        conn.settimeout(0.05)  # also the pause between two bytes
        done = False
        while not done and time.monotonic() - began < 3:
            try:
                conn.sendall(b"a")
            except ConnectionError:
                done = True
            else:
                done = closed(conn)
        assert done
        assert 0.4 < time.monotonic() - began < 2


def test_connections_over_the_limit_are_closed(start, monkeypatch):
    monkeypatch.setattr(api, "API_MAX_CONNECTIONS", 2)
    server = start(api.make_server("127.0.0.1", 0, TOKEN))
    address = ("127.0.0.1", server.server_port)
    before = threading.active_count()
    held = [socket.create_connection(address, timeout=5) for _ in range(2)]
    try:
        with socket.create_connection(address, timeout=2) as extra:
            assert closed(extra)
        assert threading.active_count() - before == 2  # accepted in order: none for the third
    finally:
        for conn in held:
            conn.close()
    deadline = time.monotonic() + 3
    while True:  # the slots are freed by the threads of the closed connections
        try:
            status, _ = get(server, "/sessions")
            break
        except (ConnectionError, http.client.HTTPException):
            assert time.monotonic() < deadline
            time.sleep(0.02)
    assert status == 401


def test_server_header_does_not_tell_the_python_version(start):
    api_server = start(api.make_server("127.0.0.1", 0, TOKEN))
    metrics = start(Server(("127.0.0.1", 0), Status, 4))
    assert get(api_server, "/sessions") == (401, "proxy-pool")
    assert get(metrics, "/nothing") == (404, "proxy-pool")


def test_ipv6(start):
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
    except OSError:
        pytest.skip("no IPv6 here")
    server = start(api.make_server("::1", 0, TOKEN))
    assert get(server, "/sessions", "::1")[0] == 401
