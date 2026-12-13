"""The web UI of the API port and the routes it adds: /pool, the settings of a lease and its test."""

import http.client
import re
import time
from importlib import resources

import pytest
import test_api

from proxy_pool import api, leases, probe, state

loop, server, request_api = test_api.loop, test_api.server, test_api.request_api  # fixtures
TOKEN = test_api.TOKEN


def fetch(server, method, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
    try:
        conn.request(method, path, headers=headers or {})
        reply = conn.getresponse()
        return reply.status, dict(reply.getheaders()), reply.read()
    finally:
        conn.close()


@pytest.mark.parametrize("path", ["/", "/admin", "/admin?x=1"])
def test_page_needs_no_token(server, path):
    status, headers, body = fetch(server, "GET", path)
    assert status == 200 and body == api.PAGE and b"<title>proxy-pool admin</title>" in body
    assert headers["Content-Type"] == "text/html; charset=utf-8"
    assert headers["Content-Length"] == str(len(body))
    assert headers["Content-Security-Policy"] == (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; frame-ancestors 'none'")
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("method, path", [
    ("POST", "/"), ("HEAD", "/admin"), ("GET", "/admin/"), ("GET", "/admin.html"), ("GET", "/pool"),
    ("POST", "/sessions/one/test"),
])
def test_everything_else_needs_the_token(server, method, path):
    assert fetch(server, method, path)[0] == 401


def test_page_loads_nothing_from_outside():
    page = resources.files("proxy_pool").joinpath("admin.html").read_text(encoding="utf-8")
    assert not re.search(r"""<[a-z][^<>]*\s(?:src|href|action)=|\.(?:src|href)\s*=|url\(|@import|fetch\(["'`](?:https?:)?//""", page)
    assert "innerHTML" not in page and "insertAdjacentHTML" not in page


def test_pool(request_api, make_proxy, monkeypatch):
    make_proxy(egress="198.51.100.1")
    make_proxy(egress="198.51.100.1")
    make_proxy(ok=False)
    monkeypatch.setattr(api, "PROXY_ADDRESS", "pool.example.org:8080")
    status, reply = request_api("GET", "/pool")
    assert status == 200
    assert (reply["alive"], reply["egress_ips"], reply["size"], reply["suspended"]) == (2, 1, 3, 1)
    assert reply["upstreams"] == [] and reply["sessions"] == 0
    assert (reply["lease_ports_used"], reply["lease_ports_free"], reply["lease_port_range"]) == (0, 0, "")
    assert reply["lease_port_host"] == "pool.example.org"
    assert reply["max_sessions"] == api.MAX_SESSIONS and reply["lease_ttl_max"] == api.LEASE_TTL_MAX
    assert "proxies" not in reply and "leases" not in reply


@pytest.mark.parametrize("host, address, expected", [
    ("", "", ""), ("", "pool.example.org:8080", "pool.example.org"), ("", "[2001:db8::1]:8080", "[2001:db8::1]"),
    ("ports.example.org", "pool.example.org:8080", "ports.example.org"), ("2001:db8::2", "", "[2001:db8::2]"),
])
def test_lease_port_host(monkeypatch, host, address, expected):
    monkeypatch.setattr(api, "LEASE_PORT_HOST", host)
    monkeypatch.setattr(api, "PROXY_ADDRESS", address)
    assert api._lease_port_host() == expected


def test_settings_are_listed_on_request(request_api):
    params = {"probe_url": ["https://example.com/"], "prefer_egress": "198.51.100.7", "on_loss": "switch",
              "ttl": 600, "port": True, "max_switches_per_day": 9}
    lease = state.leases["one"] = leases.Lease(name="one", **leases.parse_params(params))
    lease.expires = expires = time.time() + 30
    assert "settings" not in request_api("GET", "/sessions")[1][0]
    listed = request_api("GET", "/sessions?settings=1")[1][0]
    assert leases.parse_params(listed["settings"]) == leases.parse_params(params)
    assert lease.expires == expires  # listing does not restart the TTL


@pytest.fixture
def held(make_proxy, monkeypatch):
    """A lease with an exit, and a fake probe that records what it was asked for."""
    proxy = make_proxy()
    lease = state.leases["one"] = leases.Lease(name="one", target=proxy, state="active", egress=proxy.egress)
    lease.expires = time.time() + 60
    held = type("Held", (), {"proxy": proxy, "lease": lease, "probes": []})()
    held.result = probe.ProbeResult(True, 200, 0.1, None, proxy.egress, "",
                                    b"HTTP/1.1 200 OK\r\n\r\nh=x\nip=192.0.2.9\nts=1\n")

    async def fake(target, url, timeout, until=None):
        held.probes.append((target, url))
        return held.result

    monkeypatch.setattr(probe, "probe", fake)
    return held


def test_lease_test(request_api, held):
    before = [getattr(held.proxy, x) for x in held.proxy.__slots__]
    status, reply = request_api("POST", "/sessions/one/test")
    assert status == 200 and reply["ok"] and reply["exit_ip"] == "192.0.2.9" and reply["error"] == ""
    assert reply["seconds"] >= 0
    assert held.probes == [(held.proxy, api.CHECK_URL)]
    assert [getattr(held.proxy, x) for x in held.proxy.__slots__] == before


@pytest.mark.parametrize("error, data, expected", [
    ("HTTP 500", b"HTTP/1.1 500 X\r\n\r\n", "HTTP 500"),
    ("", b"HTTP/1.1 200 OK\r\n\r\nhello", "unexpected reply from CHECK_URL"),
])
def test_lease_test_failure(request_api, held, error, data, expected):
    held.result = probe.ProbeResult(not error, 200, 0.1, None, "", error, data)
    reply = request_api("POST", "/sessions/one/test")[1]
    assert not reply["ok"] and reply["error"] == expected and reply["exit_ip"] == ""


def test_lease_test_without_an_exit_sends_nothing(request_api, held):
    held.lease.state = "lost"
    reply = request_api("POST", "/sessions/one/test")[1]
    assert reply == {"ok": False, "exit_ip": "", "seconds": 0.0, "error": "the session has no usable exit"}
    assert held.probes == []


def test_lease_test_without_a_lease(request_api, held):
    assert request_api("POST", "/sessions/none/test") == (404, {"error": "no such session"})
    assert state.lease_tests == {} and held.probes == []


def test_lease_test_is_rate_limited(request_api, held):
    assert request_api("POST", "/sessions/one/test")[0] == 200
    assert request_api("POST", "/sessions/one/test") == (429, {"error": "one test per 5 s for a session"})
    assert len(held.probes) == 1
    state.lease_tests["one"] -= api.TEST_INTERVAL
    assert request_api("POST", "/sessions/one/test")[0] == 200
    assert len(held.probes) == 2


@pytest.mark.parametrize("data, complete", [
    (b"", False), (b"h=x\nip=192.0.", False), (b"h=x\nip=", False), (b"ip=192.0.2.9\n", True),
])
def test_reply_complete(data, complete):
    assert bool(api._reply_complete(data)) is complete


def test_token_is_the_same_as_the_api_one(server):
    assert fetch(server, "GET", "/pool", {"Authorization": f"Bearer {TOKEN}"})[0] == 200
