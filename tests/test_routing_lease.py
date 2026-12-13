"""Routing of leased sessions: the exit of the lease and nothing else; an explicit egress= pin wins over the lease."""

import asyncio
import base64
import json
import time

import pytest
from conftest import FakeWriter, stream

from proxy_pool import inbound, leases, routing, state, status, upstream
from proxy_pool.errors import Dead, LeaseRefused, Refused, Slow, UpstreamDown
from proxy_pool.leases import Lease
from proxy_pool.upstream import Upstream
from tests.test_leases import old_proxy, probe, put  # noqa: F401

HELLO = b"\x16\x03\x01\x00\x05hello"


class Dialer:
    """Fake dial and open_upstream. `fail` maps a proxy or an upstream to the exception its dial raises."""

    def __init__(self):
        self.proxies = []  # (proxy, upstream)
        self.direct = []  # upstreams dialled without a proxy
        self.fail = {}
        self.reply = b"server reply"

    def tunnel(self):
        return stream(self.reply) if self.reply else stream(), FakeWriter()

    async def dial(self, p, host, port, timeout, u=None):
        self.proxies.append((p, u))
        if (p, u) in self.fail:
            raise self.fail[p, u]
        if p in self.fail:
            raise self.fail[p]
        return self.tunnel()

    async def open_upstream(self, u, host, port):
        self.direct.append(u)
        if u in self.fail:
            raise self.fail[u]
        return self.tunnel()


@pytest.fixture
def dialer(monkeypatch):
    fake = Dialer()
    monkeypatch.setattr(routing, "dial", fake.dial)
    monkeypatch.setattr(routing, "open_upstream", fake.open_upstream)
    monkeypatch.setattr(routing.random, "choice", lambda seq: seq[0])
    return fake


@pytest.fixture
def kicks(monkeypatch):
    calls = []
    monkeypatch.setattr(leases, "kick", lambda lease=None: calls.append(1))
    monkeypatch.setattr(leases, "kick_name", lambda name: calls.append(1))
    return calls


@pytest.fixture
def ups(monkeypatch):
    """Configured upstreams; the returned function adds a live one."""
    configured = []
    monkeypatch.setattr(routing, "UPSTREAMS", configured)
    monkeypatch.setattr(upstream, "UPSTREAMS", configured)

    def add(name="vpn-a", egress="192.0.2.1"):
        u = Upstream(f"{name}.example.com:1080")
        u.name, u.ip, u.up, u.egress = name, "192.0.2.200", True, egress
        configured.append(u)
        return u

    return add


def lease(target=None, name="s", state_="active", **kwargs):
    kwargs.setdefault("egress", target.egress if target else "")  # as leases records it when taking an exit
    x = state.leases[name] = Lease(name=name, probe_url="https://target.example/ping", target=target, state=state_,
                                   expires=time.time() + 600, **kwargs)
    if x.port is not None:
        state.port_leases[x.port] = name
    return x


def connect(session="s", att=None):
    att = att or routing.Attempt()
    return asyncio.run(routing.connect_via_pool("example.com", 443, session, att))


def run_tunnel(dialer, session="s"):
    """connect_via_pool followed by tunnel, as inbound does; returns (client writer, attempt)."""

    async def run():
        att = routing.Attempt()
        ur, uw, p = await routing.connect_via_pool("example.com", 443, session, att)
        client = FakeWriter()
        try:
            await routing.tunnel(stream(HELLO), client, "example.com", 443, session, ur, uw, p, att)
        finally:
            att.release()
        return client, att

    return asyncio.run(run())


def test_without_a_lease_the_pool_picks_and_remembers_the_proxy(dialer, kicks, make_proxy):
    best = make_proxy(score=0.1)
    make_proxy(score=0.5)
    lease(make_proxy(score=0.9), name="other")

    assert connect("s")[2] is best
    assert state.sticky["s"][0] == best.key
    assert state.stats["lease_requests"] == 0 and kicks == []


def test_an_expired_lease_is_no_lease(dialer, make_proxy):
    best = make_proxy(score=0.1)
    lease(make_proxy(score=0.9)).expires = time.time() - 1

    assert connect("s")[2] is best


@pytest.mark.parametrize("session", [None, "#egress=198.51.100.1"], ids=["no-session", "no-name"])
def test_a_key_without_a_name_has_no_lease(dialer, make_proxy, session):
    p = make_proxy(egress="198.51.100.1")

    assert connect(session)[2] is p
    assert state.stats["lease_requests"] == 0


def test_a_leased_session_uses_only_the_lease_proxy(dialer, make_proxy):
    make_proxy(score=0.1)
    mine = make_proxy(score=0.9)
    lease(mine)
    state.sticky["s"] = ("http://203.0.113.1:8080", 0.0)

    r, w, p = connect("s")

    assert p is mine and mine.uses == 1
    assert dialer.proxies == [(mine, None)]
    assert state.sticky["s"] == ("http://203.0.113.1:8080", 0.0)
    assert state.stats["lease_requests"] == 1 and state.stats["dial_ok"] == 1


@pytest.mark.parametrize("error, counter", [(Dead("x"), "dial_dead"), (Slow("x"), "dial_slow"),
                                            (Refused("x"), "dial_refused")])
def test_a_failing_lease_proxy_is_not_replaced(dialer, kicks, make_proxy, error, counter):
    make_proxy(score=0.1)
    mine = make_proxy(score=0.9)
    lease(mine)
    dialer.fail[mine] = error
    att = routing.Attempt()

    with pytest.raises(ConnectionError, match=mine.key):
        connect("s", att)

    assert dialer.proxies == [(mine, None)]
    assert state.stats[counter] == 1 and kicks == [1] and state.sticky == {}
    assert mine.fails == (1 if isinstance(error, Dead) else 0)
    assert [x[0] for x in att.suspects] == ([mine] if isinstance(error, Slow) else [])


def test_a_lease_proxy_goes_through_another_upstream_when_one_is_down(dialer, ups, make_proxy, monkeypatch):
    first, second = ups("vpn-a"), ups("vpn-b")
    monkeypatch.setattr(upstream.random, "choice", lambda seq: seq[0])
    make_proxy(score=0.1)
    mine = make_proxy(score=0.9)
    lease(mine)
    dialer.fail[mine, first] = UpstreamDown("vpn-a is down")

    assert connect("s")[2] is mine
    assert dialer.proxies == [(mine, first), (mine, second)]


def test_a_failed_request_wakes_only_its_lease_once_per_interval(dialer, make_proxy):
    mine = make_proxy()
    failing, other = lease(mine), lease(make_proxy(), name="other")
    dialer.fail[mine] = Dead("x")

    def fail():
        with pytest.raises(ConnectionError):
            connect("s")

    fail()
    assert failing.urgent and not other.urgent

    failing.urgent = False
    fail()
    assert not failing.urgent  # not on every failed request

    failing.kicked_at -= leases.LEASE_MIN_SELECT_INTERVAL
    fail()
    assert failing.urgent and not other.urgent


def test_no_live_upstream_fails_a_leased_request(dialer, kicks, ups, make_proxy):
    ups().up = False
    mine = make_proxy()
    lease(mine)

    with pytest.raises(ConnectionError, match="no live upstream"):
        connect("s")

    assert dialer.proxies == [] and kicks == [1]


def test_a_lease_without_an_exit_refuses(dialer, kicks, make_proxy):
    make_proxy()
    lease(state_="lost")

    with pytest.raises(LeaseRefused):
        connect("s")

    assert dialer.proxies == []
    assert state.stats["lease_refused"] == 1 and state.stats["lease_requests"] == 0


def test_a_pin_that_matches_the_lease_proxy_keeps_the_lease(dialer, make_proxy):
    make_proxy(score=0.1, egress="198.51.100.9")
    mine = make_proxy(score=0.9, egress="198.51.100.9")
    lease(mine)

    assert connect("s#egress=198.51.100.9")[2] is mine
    assert state.sticky == {} and state.stats["lease_requests"] == 1


@pytest.mark.parametrize("state_", ["active", "lost"])
def test_a_pin_wins_over_a_lease_that_exits_elsewhere(dialer, make_proxy, state_):
    pinned = make_proxy(score=0.5, egress="198.51.100.9")
    mine = make_proxy(score=0.1, egress="198.51.100.8")
    lease(mine if state_ == "active" else None, state_=state_)
    session = "s#egress=198.51.100.9"

    assert connect(session)[2] is pinned
    assert state.sticky[session][0] == pinned.key
    assert state.stats["lease_requests"] == 0 and state.stats["lease_refused"] == 0


def test_a_pin_nobody_has_is_still_strict_with_a_lease(dialer, make_proxy):
    lease(make_proxy(egress="198.51.100.8"))

    with pytest.raises(ConnectionError):
        connect("s#egress=198.51.100.9")

    assert dialer.proxies == []


@pytest.mark.parametrize("session", ["s", "s#egress=192.0.2.1"], ids=["no-pin", "matching-pin"])
def test_an_upstream_lease_goes_through_the_upstream_without_a_proxy(dialer, ups, make_proxy, session):
    u = ups()
    make_proxy()
    lease(u)
    att = routing.Attempt()

    r, w, p = connect(session, att)

    assert p is None and dialer.direct == [u] and dialer.proxies == []
    assert att.u is u and u.conns == 1 and u.counts["dial_ok"] == 1
    assert state.sticky == {}


def test_a_pin_wins_over_an_upstream_lease(dialer, ups, make_proxy):
    u = ups()
    pinned = make_proxy(egress="198.51.100.9")
    lease(u)

    assert connect("s#egress=198.51.100.9")[2] is pinned
    assert dialer.direct == []


@pytest.mark.parametrize("error, counter", [
    (UpstreamDown("down"), "dial_upstream"), (OSError("unreachable"), "dial_refused"), (TimeoutError(), "dial_slow"),
])
def test_a_failing_upstream_lease_fails_the_request(dialer, kicks, ups, make_proxy, error, counter):
    u = ups()
    ups("vpn-b")
    make_proxy()
    lease(u)
    dialer.fail[u] = error

    with pytest.raises(ConnectionError, match="vpn-a|down"):
        connect("s")

    assert dialer.direct == [u] and dialer.proxies == []
    assert state.stats[counter] == 1 and kicks == [1] and u.conns == 0


def test_a_hanging_upstream_connect_times_out(monkeypatch, ups):
    lease(ups())

    async def hang(u, host, port):
        await asyncio.sleep(60)

    monkeypatch.setattr(routing, "open_upstream", hang)
    monkeypatch.setattr(routing, "DIAL_TIMEOUT", 0.01)

    with pytest.raises(ConnectionError, match="timeout"):
        connect("s")


@pytest.mark.parametrize("via", ["proxy", "upstream"])
def test_a_silent_lease_exit_is_not_replaced_in_the_tunnel(dialer, kicks, ups, make_proxy, via):
    u = ups() if via == "upstream" else None
    other = make_proxy(score=0.1)
    mine = make_proxy(score=0.9)
    lease(u or mine)
    dialer.reply = b""

    client, att = run_tunnel(dialer)

    assert bytes(client.data) == b""
    assert (len(dialer.direct), [p for p, _ in dialer.proxies]) == ((1, []) if u else (0, [mine]))
    assert state.stats["first_byte_fail"] == 1 and state.stats["first_byte_retry"] == 0
    assert state.stats["requests_fail"] == 1 and kicks == [1]
    assert other.uses == 0 and (u is None or u.conns == 0)
    assert [x[0] for x in att.suspects] == ([] if u else [mine])


def test_the_retry_of_a_leased_request_ignores_later_lease_changes(dialer, make_proxy):
    mine = make_proxy()
    lease(mine)
    att = routing.Attempt()
    connect("s", att)
    state.leases.clear()

    with pytest.raises(ConnectionError):
        connect("s", att)

    assert dialer.proxies == [(mine, None)]


@pytest.mark.parametrize("via", ["proxy", "upstream"])
def test_a_reply_through_the_lease_exit_is_relayed_and_counted(dialer, ups, make_proxy, via):
    u = ups() if via == "upstream" else None
    mine = make_proxy()
    lease(u or mine)

    client, _ = run_tunnel(dialer)

    assert bytes(client.data) == b"server reply"
    assert state.stats["requests_ok"] == 1
    assert (state.stats["bytes_up"], state.stats["bytes_down"]) == (len(HELLO), len(b"server reply"))
    assert mine.served == (0 if u else 1)


@pytest.mark.parametrize("request_bytes, reply", [
    (b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic czp4\r\n\r\n", b"HTTP/1.1 502 Bad Gateway"),
    (b"\x05\x01\x02" + b"\x01\x01s\x01x" + b"\x05\x01\x00\x03\x0bexample.com\x01\xbb",
     b"\x05\x02\x01\x00\x05\x04\x00\x01" + b"\x00" * 6),
], ids=["http", "socks5"])
def test_the_client_of_a_refusing_lease_is_denied(request_bytes, reply):
    lease(state_="unavailable")

    async def run():
        client = FakeWriter()
        await inbound.handle_client(stream(request_bytes), client)
        return bytes(client.data)

    assert asyncio.run(run()).startswith(reply)
    assert state.stats["requests_denied"] == 1 and state.stats["requests_fail"] == 0
    assert state.stats["active_conns"] == 0


def test_status_and_metrics_show_the_leases(make_proxy):
    lease(make_proxy(), name="a", generation=3, egress="198.51.100.1", switches=[0.0])
    lease(name="b", state_="lost")
    lease(name="gone").expires = time.time() - 1
    state.stats["lease_requests"], state.stats["lease_refused"] = 5, 2

    shown = json.loads(status.status_json())["leases"]
    metrics = status.metrics_text().splitlines()

    assert [(x["name"], x["state"], x["via"], x["generation"]) for x in shown] == [
        ("a", "active", "proxy", 3), ("b", "lost", None, 0)]
    assert state.leases["a"].switches == [0.0]  # the status thread prunes only its copy
    for line in ('proxy_pool_leases{state="active"} 1', 'proxy_pool_leases{state="lost"} 1',
                 'proxy_pool_leases{state="unavailable"} 0', 'proxy_pool_lease_generation{name="a"} 3',
                 'proxy_pool_lease_generation{name="b"} 0', "proxy_pool_lease_requests_total 5",
                 "proxy_pool_lease_refused_total 2"):
        assert line in metrics
    assert metrics.count("# TYPE proxy_pool_leases gauge") == 1


# --- lease ports (LEASE_PORT_RANGE): no login, the exit of the lease that holds one, or a refusal --

CONNECT = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
SOCKS_TARGET = b"\x05\x01\x00\x03\x0bexample.com\x01\xbb"
SOCKS_ANONYMOUS = b"\x05\x01\x00" + SOCKS_TARGET
REFUSED_HTTP = b"HTTP/1.1 502 Bad Gateway"
REFUSED_BODY = b"proxy-pool: lease job has no exit\n"
NO_LEASE_BODY = b"proxy-pool: lease port 8090 has no lease\n"
SOCKS_REFUSED = b"\x05\x00\x05\x01\x00\x01" + bytes(6)


def through(handler, request):
    """What the client of a listener gets back."""

    async def run():
        writer = FakeWriter()
        await handler(stream(request + HELLO), writer)
        assert writer.closed
        return bytes(writer.data)

    return asyncio.run(run())


def through_port(request, port=8090):
    """What the client of a lease port gets back."""
    return through(inbound.lease_handler(port), request)


def held(target=None, **kwargs):
    """The lease "job", holding the lease port 8090."""
    return lease(target, name="job", port=8090, wants_port=True, **kwargs)


@pytest.fixture
def sessions(monkeypatch):
    """The session keys the inbound side asks to connect with."""
    seen = []
    real = routing.connect_via_pool

    async def connect_via_pool(host, port, session, att):
        seen.append(session)
        return await real(host, port, session, att)

    monkeypatch.setattr(inbound, "connect_via_pool", connect_via_pool)
    return seen


@pytest.mark.parametrize("request_bytes, reply", [
    (CONNECT, b"HTTP/1.1 200 Connection established\r\n\r\n"),
    (SOCKS_ANONYMOUS, b"\x05\x00\x05\x00\x00\x01" + bytes(6)),
], ids=["http", "socks5"])
def test_a_lease_port_uses_the_exit_of_its_lease(dialer, sessions, make_proxy, request_bytes, reply):
    make_proxy(score=0.1)
    mine = make_proxy(score=0.9)
    held(mine)

    assert through_port(request_bytes) == reply + b"server reply"
    assert sessions == [f"job#egress={mine.egress}"]
    assert [p for p, _ in dialer.proxies] == [mine]
    assert state.stats["lease_port_refused"] == 0 and state.sticky == {}


@pytest.mark.parametrize("request_bytes, reply", [
    (b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic b3RoZXI6\r\n\r\n",
     b"HTTP/1.1 200 Connection established\r\n\r\n"),
    (b"\x05\x01\x02\x01\x05other\x01x" + SOCKS_TARGET, b"\x05\x02\x01\x00\x05\x00\x00\x01" + bytes(6)),
], ids=["http", "socks5"])
def test_a_lease_port_ignores_the_login_of_the_client(dialer, sessions, make_proxy, request_bytes, reply):
    other, mine = make_proxy(), make_proxy()
    lease(other, name="other")
    held(mine)

    assert through_port(request_bytes) == reply + b"server reply"
    assert sessions == [f"job#egress={mine.egress}"]
    assert [p for p, _ in dialer.proxies] == [mine]


@pytest.mark.parametrize("state_", ["lost", "unavailable", "verifying"])
def test_a_lease_port_without_an_active_lease_refuses(dialer, sessions, make_proxy, state_):
    mine = make_proxy()  # has the lease's exit IP, and still must not be used
    held(None, state_=state_, egress=mine.egress)

    response = through_port(CONNECT)

    assert response.startswith(REFUSED_HTTP) and response.endswith(REFUSED_BODY)
    assert through_port(SOCKS_ANONYMOUS) == SOCKS_REFUSED
    assert dialer.proxies == [] and state.sticky == {}
    assert state.stats["lease_port_refused"] == 2
    assert state.stats["requests_denied"] == 2 and state.stats["requests_fail"] == 0


@pytest.mark.parametrize("gone", ["never held", "another port", "expired"])
def test_a_lease_port_that_no_lease_holds_refuses(dialer, sessions, make_proxy, gone):
    mine = make_proxy()
    if gone == "another port":
        lease(mine, name="job", port=8091, wants_port=True)
    elif gone == "expired":
        held(mine).expires = time.time() - 1

    response = through_port(CONNECT)

    assert response.startswith(REFUSED_HTTP) and response.endswith(NO_LEASE_BODY)
    assert through_port(SOCKS_ANONYMOUS) == SOCKS_REFUSED
    assert through_port(http_login("job", "lease")).endswith(NO_LEASE_BODY)  # the login does not count
    assert dialer.proxies == [] and sessions == [] and state.sticky == {}
    assert state.stats["lease_port_refused"] == 3 and state.stats["requests_denied"] == 3


def test_a_port_asked_for_with_put_leads_to_the_exit(dialer, sessions, probe, old_proxy, monkeypatch):  # noqa: F811
    monkeypatch.setattr(leases, "LEASE_PORT_RANGE", (8090,))
    mine = old_proxy()

    assert put("job", port=True)["port"] == 8090
    assert through_port(CONNECT).endswith(b"server reply")
    assert [p for p, _ in dialer.proxies] == [mine]

    leases.delete("job")

    assert through_port(CONNECT).endswith(NO_LEASE_BODY)


def test_a_lease_port_takes_no_other_proxy_with_the_same_exit_ip(dialer, sessions, kicks, make_proxy):
    mine = make_proxy(egress="198.51.100.7")
    make_proxy(egress="198.51.100.7")
    held(mine)
    mine.ok = False  # out of rotation: the main port would take the other one for egress=198.51.100.7

    assert through_port(CONNECT).endswith(REFUSED_BODY)
    assert dialer.proxies == [] and kicks == [1]


def test_a_lease_port_does_not_fail_over_from_a_dead_exit(dialer, sessions, kicks, make_proxy):
    mine = make_proxy(egress="198.51.100.7")
    make_proxy(egress="198.51.100.7")
    held(mine)
    dialer.fail[mine] = Dead("no route")

    assert through_port(CONNECT).startswith(REFUSED_HTTP)
    assert [p for p, _ in dialer.proxies] == [mine]
    assert state.stats["requests_fail"] == 1 and state.stats["lease_port_refused"] == 0


def test_a_lease_port_exits_through_an_upstream(dialer, sessions, ups):
    u = ups()
    held(u)

    assert through_port(CONNECT).endswith(b"server reply")
    assert dialer.direct == [u] and dialer.proxies == []


def test_a_lease_port_reads_the_exit_for_every_connection(dialer, sessions, make_proxy):
    first, second = make_proxy(), make_proxy()
    x = held(first)

    through_port(CONNECT)
    x.target, x.egress = second, second.egress
    through_port(CONNECT)

    assert sessions == [f"job#egress={first.egress}", f"job#egress={second.egress}"]
    assert [p for p, _ in dialer.proxies] == [first, second]


def test_status_and_metrics_show_the_lease_ports(monkeypatch):
    monkeypatch.setattr(status, "LEASE_PORT_RANGE", (8090, 8091, 8092))
    held()
    state.stats["lease_port_refused"] = 3

    shown = json.loads(status.status_json())
    metrics = status.metrics_text()

    assert shown["lease_port_range"] == "8090-8092"
    assert (shown["lease_ports_used"], shown["lease_ports_free"]) == (1, 2)
    assert [(x["name"], x["port"]) for x in shown["leases"]] == [("job", 8090)]
    assert shown["lease_port_refused"] == 3
    assert 'proxy_pool_lease_port{port="8090",name="job"} 1\n' in metrics
    assert 'proxy_pool_lease_ports{state="used"} 1\n' in metrics
    assert 'proxy_pool_lease_ports{state="free"} 2\n' in metrics
    assert "proxy_pool_lease_port_refused_total 3\n" in metrics


# --- the password "lease": a lease port chosen by the login, on the main port and on AUTH_PORT -----

LOGIN_PORTS = pytest.mark.parametrize("handler", [inbound.handle_client, inbound.handle_client_auth],
                                      ids=["main", "auth"])


def http_login(user, password):
    token = base64.b64encode(f"{user}:{password}".encode())
    return b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic " + token + b"\r\n\r\n"


def socks_login(user, password):
    fields = b"".join(bytes([len(x)]) + x.encode() for x in (user, password))
    return b"\x05\x01\x02\x01" + fields + SOCKS_TARGET


SOCKS_LOGGED_IN = b"\x05\x02\x01\x00"  # the method choice and the accepted login


@LOGIN_PORTS
@pytest.mark.parametrize("login, reply", [
    (http_login, b"HTTP/1.1 200 Connection established\r\n\r\n"),
    (socks_login, SOCKS_LOGGED_IN + b"\x05\x00\x00\x01" + bytes(6)),
], ids=["http", "socks5"])
def test_the_lease_password_uses_the_exit_of_the_lease(dialer, sessions, make_proxy, handler, login, reply):
    make_proxy(score=0.1)
    mine = make_proxy(score=0.9)
    lease(mine, name="job")

    assert through(handler, login("job", "lease")) == reply + b"server reply"
    assert sessions == [f"job#egress={mine.egress}"]
    assert [p for p, _ in dialer.proxies] == [mine]
    assert state.sticky == {}


@LOGIN_PORTS
def test_the_lease_password_exits_through_an_upstream(dialer, sessions, ups, handler):
    u = ups()
    lease(u, name="job")

    assert through(handler, http_login("job", "lease")).endswith(b"server reply")
    assert dialer.direct == [u] and dialer.proxies == []


@LOGIN_PORTS
@pytest.mark.parametrize("state_", [None, "lost", "unavailable", "expired"])
def test_the_lease_password_without_an_active_lease_refuses(dialer, sessions, make_proxy, handler, state_):
    mine = make_proxy()  # has the lease's exit IP, and still must not be used
    state.sticky["job"] = (mine.key, time.monotonic())  # nor does the sticky session of the name count
    if state_ == "expired":
        lease(mine, name="job").expires = time.time() - 1
    elif state_:
        lease(None, name="job", state_=state_, egress=mine.egress)

    response = through(handler, http_login("job", "lease"))

    assert response.startswith(REFUSED_HTTP) and response.endswith(REFUSED_BODY)
    assert through(handler, socks_login("job", "lease")) == SOCKS_LOGGED_IN + b"\x05\x01\x00\x01" + bytes(6)
    assert dialer.proxies == []
    assert state.stats["requests_denied"] == 2 and state.stats["requests_fail"] == 0
    assert state.stats["lease_refused"] == 2 and state.stats["lease_port_refused"] == 0


def test_the_lease_password_takes_no_other_proxy(dialer, sessions, kicks, make_proxy):
    mine = make_proxy(egress="198.51.100.7")
    make_proxy(egress="198.51.100.7")
    lease(mine, name="job")
    dialer.fail[mine] = Dead("no route")

    assert through(inbound.handle_client, http_login("job", "lease")).startswith(REFUSED_HTTP)
    assert [p for p, _ in dialer.proxies] == [mine]

    mine.ok = False  # out of rotation

    assert through(inbound.handle_client, http_login("job", "lease")).endswith(REFUSED_BODY)
    assert [p for p, _ in dialer.proxies] == [mine]


def test_the_lease_password_reads_the_exit_for_every_connection(dialer, sessions, make_proxy):
    first, second = make_proxy(), make_proxy()
    x = lease(first, name="job")

    through(inbound.handle_client, http_login("job", "lease"))
    x.target, x.egress = second, second.egress
    through(inbound.handle_client, http_login("job", "lease"))

    assert [p for p, _ in dialer.proxies] == [first, second]


def test_the_lease_password_without_a_name_never_reaches_the_pool(dialer, sessions, make_proxy):
    make_proxy()

    assert through(inbound.handle_client, http_login("", "lease")).startswith(REFUSED_HTTP)
    assert through(inbound.handle_client_auth, http_login("", "lease")).startswith(b"HTTP/1.1 407 ")
    assert dialer.proxies == []


def test_the_login_does_not_count_on_a_lease_port_even_with_the_lease_password(dialer, sessions, make_proxy):
    other, mine = make_proxy(), make_proxy()
    lease(other, name="other")
    held(mine)

    through_port(http_login("other", "lease"))

    assert [p for p, _ in dialer.proxies] == [mine]


@LOGIN_PORTS
@pytest.mark.parametrize("password", ["x", "Lease", "lease2"])
def test_other_passwords_leave_a_name_without_a_lease_to_the_pool(dialer, sessions, make_proxy, handler, password):
    mine = make_proxy()

    assert through(handler, http_login("job", password)).endswith(b"server reply")
    assert sessions == ["job"]
    assert state.sticky["job"][0] == mine.key


@LOGIN_PORTS
def test_an_egress_pin_works_as_before(dialer, sessions, make_proxy, handler):
    other, mine = make_proxy(), make_proxy()
    lease(mine, name="job")

    assert through(handler, http_login("job", f"egress={other.egress}")).endswith(b"server reply")
    assert sessions == [f"job#egress={other.egress}"]
    assert [p for p, _ in dialer.proxies] == [other]
