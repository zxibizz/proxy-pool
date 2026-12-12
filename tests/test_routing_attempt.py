import asyncio

from conftest import FakeUpstream, FakeWriter, stream

from proxy_pool import routing, state
from proxy_pool.errors import Slow


def test_penalize_lowers_reliability_and_suspends_after_two_failures(make_proxy):
    p = make_proxy()

    routing.penalize(p)
    assert p.ok and p.fails == 1 and p.rel < 1

    routing.penalize(p)
    assert not p.ok


def test_suspects_are_penalized_only_on_success(make_proxy):
    p = make_proxy()
    att = routing.Attempt()

    att.suspect(p, None, 0)
    assert (p.fails, p.rel) == (0, 1.0)

    att.succeeded()
    assert p.fails == 1
    assert p.rel < 1


def test_success_through_the_same_upstream_suspends_now_and_defers_reliability(make_proxy):
    p = make_proxy()
    u = FakeUpstream()
    att = routing.Attempt()
    att.suspect(p, u, u.downs)
    att.hold(u)

    att.succeeded()

    assert p.fails == 1
    assert p.rel == 1.0
    assert [(e[0], e[5]) for e in state.pending_drops] == [(p, False)]


def test_success_through_another_upstream_defers_everything(make_proxy):
    p = make_proxy()
    u = FakeUpstream()
    att = routing.Attempt()
    att.suspect(p, u, u.downs)
    att.hold(FakeUpstream())

    att.succeeded()

    assert (p.fails, p.rel) == (0, 1.0)
    assert [(e[0], e[5]) for e in state.pending_drops] == [(p, True)]


def test_suspect_is_forgiven_when_its_upstream_dropped(make_proxy):
    p = make_proxy()
    u = FakeUpstream()
    att = routing.Attempt()
    att.suspect(p, u, u.downs)
    u.downs += 1
    att.hold(FakeUpstream())

    att.succeeded()

    assert (p.fails, p.rel) == (0, 1.0)
    assert state.pending_drops == []


def test_nobody_is_penalized_when_the_current_tunnel_dropped(make_proxy):
    p = make_proxy()
    u = FakeUpstream()
    att = routing.Attempt()
    att.suspect(p, None, 0)
    att.hold(u)
    u.downs += 1

    att.succeeded()

    assert (p.fails, p.rel) == (0, 1.0)


def test_hold_and_release_count_upstream_connections():
    first, second = FakeUpstream(), FakeUpstream()
    att = routing.Attempt()

    att.hold(first)
    att.hold(second)
    assert (first.conns, second.conns) == (0, 1)

    att.release()
    att.release()
    assert second.conns == 0


def test_slow_proxy_is_a_suspect_not_a_failure(make_proxy, monkeypatch):
    slow = make_proxy(score=0.1)
    make_proxy(score=0.5)

    async def dial(p, host, port, timeout, u=None):
        if p is slow:
            raise Slow("timeout")
        return object(), FakeWriter()

    monkeypatch.setattr(routing, "dial", dial)
    monkeypatch.setattr(routing.random, "choice", lambda seq: seq[0])
    att = routing.Attempt()

    asyncio.run(routing.connect_via_pool("example.com", 443, None, att))

    assert [s[0] for s in att.suspects] == [slow]
    assert (slow.fails, slow.rel) == (0, 1.0)


def test_tunnel_resends_client_hello_through_another_proxy(make_proxy, monkeypatch):
    silent = make_proxy(score=0.1)
    good = make_proxy(score=0.5)
    hello = b"\x16\x03\x01\x00\x05hello"

    async def run():
        replacement = FakeWriter()

        async def dial(p, host, port, timeout, u=None):
            return stream(b"server reply"), replacement

        monkeypatch.setattr(routing, "dial", dial)
        client, silent_writer = FakeWriter(), FakeWriter()
        att = routing.Attempt()
        att.tried.add(silent.key)
        await routing.tunnel(stream(hello), client, "example.com", 443, None,
                             stream(), silent_writer, silent, att)
        return client, silent_writer, replacement

    client, silent_writer, replacement = asyncio.run(run())

    assert bytes(replacement.data) == hello
    assert bytes(client.data) == b"server reply"
    assert silent_writer.closed
    assert silent.fails == 1
    assert good.served == 1
    assert state.stats["first_byte_retry"] == 1
