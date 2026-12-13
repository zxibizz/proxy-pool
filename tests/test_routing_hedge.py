"""Parallel ("hedged") dials of requests without a session."""

import asyncio
import json
import os
import subprocess
import sys
import time

import pytest
from conftest import FakeUpstream, FakeWriter, stream

from proxy_pool import routing, state, status, upstream
from proxy_pool.dial import dial as real_dial
from proxy_pool.errors import Dead, Refused, Slow, UpstreamDown
from proxy_pool.leases import Lease

DELAY = 0.05
HANG = 60


class Dialer:
    """Fake dial. `plan` maps a proxy to (seconds it takes, the exception it then raises or None to connect)."""

    def __init__(self):
        self.plan = {}
        self.calls = []  # proxies, in the order they were dialled
        self.upstreams = []  # the upstream of each call
        self.cancelled = []
        self.writers = {}
        self.open = self.most = 0  # dials running now and at most

    async def __call__(self, p, host, port, timeout, u=None):
        self.calls.append(p)
        self.upstreams.append(u)
        seconds, error = self.plan.get(p, (0, None))
        if isinstance(seconds, dict):  # by upstream
            seconds, error = seconds[u]
        self.open += 1
        self.most = max(self.most, self.open)
        try:
            await asyncio.sleep(seconds)
        except asyncio.CancelledError:
            self.cancelled.append(p)
            raise
        finally:
            self.open -= 1
        if error:
            raise error
        self.writers[p] = FakeWriter()
        return stream(), self.writers[p]


@pytest.fixture
def dialer(monkeypatch):
    fake = Dialer()
    monkeypatch.setattr(routing, "dial", fake)
    monkeypatch.setattr(routing, "HEDGE_DELAY", DELAY)
    monkeypatch.setattr(routing.random, "choice", lambda seq: seq[0])  # best score first
    return fake


@pytest.fixture
def proxies(make_proxy):
    """Live proxies in the order pick offers them."""
    return lambda n: [make_proxy(score=0.1 * (i + 1)) for i in range(n)]


def connect(att=None, session=None):
    """Returns (proxy, attempt, seconds taken)."""
    att = att or routing.Attempt()

    async def run():
        t0 = time.monotonic()
        _, _, p = await routing.connect_via_pool("example.com", 443, session, att)
        assert len(asyncio.all_tasks()) == 1  # no dial is left running
        return p, att, time.monotonic() - t0

    return asyncio.run(run())


def counters():
    return state.stats["dial_hedged"], state.stats["dial_hedge_won"]


def test_a_silent_first_proxy_loses_to_a_parallel_one_and_is_not_blamed(dialer, proxies):
    slow, fast = proxies(2)
    dialer.plan[slow] = (HANG, None)

    p, att, seconds = connect()

    assert p is fast and dialer.calls == [slow, fast] and dialer.cancelled == [slow]
    assert DELAY <= seconds < 1 and att.dial_time < DELAY
    assert (slow.fails, slow.rel, slow.ok, slow.uses, att.suspects) == (0, 1.0, True, 0, [])
    assert fast.uses == 1 and att.tried == {slow.key, fast.key}
    assert counters() == (1, 1)
    assert state.stats["dial_ok"] == 1 and state.stats["dial_slow"] == 0


def test_a_fast_first_proxy_gets_no_parallel_dial(dialer, proxies):
    first, _ = proxies(2)

    assert connect()[0] is first
    assert dialer.calls == [first] and counters() == (0, 0)


def test_the_first_proxy_may_still_win_after_the_parallel_dial_started(dialer, proxies):
    first, second = proxies(2)
    dialer.plan = {first: (2 * DELAY, None), second: (HANG, None)}

    assert connect()[0] is first
    assert dialer.cancelled == [second] and second.uses == 0 and second.rel == 1.0
    assert counters() == (1, 0)


def test_failing_proxies_are_replaced_one_by_one_up_to_the_attempt_limit(dialer, proxies):
    ps = proxies(8)
    dialer.plan = {p: (0, Refused("no")) for p in ps}
    att = routing.Attempt()

    with pytest.raises(ConnectionError, match="no"):
        connect(att)

    assert dialer.calls == ps[:routing.DIAL_ATTEMPTS] and dialer.most == 1
    assert state.stats["dial_refused"] == routing.DIAL_ATTEMPTS and counters() == (0, 0)


def test_slow_failures_run_two_at_a_time_and_count_as_before(dialer, proxies):
    ps = proxies(8)
    dialer.plan = {p: (2 * DELAY, Slow("timeout")) for p in ps}
    att = routing.Attempt()

    with pytest.raises(ConnectionError, match="timeout"):
        connect(att)

    n = routing.DIAL_ATTEMPTS
    assert dialer.calls == ps[:n] and dialer.most == 2 and dialer.cancelled == []
    assert state.stats["dial_slow"] == n and [s[0] for s in att.suspects] == ps[:n]
    assert counters() == (n - 1, 0)


def test_a_failure_in_the_pair_is_replaced_at_once(dialer, proxies, monkeypatch):
    monkeypatch.setattr(routing, "HEDGE_DELAY", 0.3)
    slow, dead, good = proxies(3)
    dialer.plan = {slow: (HANG, None), dead: (0, Dead("x"))}

    p, _, seconds = connect()

    assert p is good and dialer.calls == [slow, dead, good]
    assert seconds < 0.55  # one delay: the replacement does not wait for another
    assert dead.fails == 1 and slow.fails == 0
    assert counters() == (2, 1)


def test_zero_delay_keeps_dialling_one_at_a_time(dialer, proxies, monkeypatch):
    slow, fast = proxies(2)
    dialer.plan[slow] = (3 * DELAY, Slow("timeout"))
    monkeypatch.setattr(routing, "HEDGE_DELAY", 0)

    assert connect()[0] is fast
    assert dialer.most == 1 and counters() == (0, 0)


def test_a_sticky_session_gets_no_parallel_dial(dialer, proxies):
    slow, _ = proxies(2)
    dialer.plan[slow] = (3 * DELAY, None)

    assert connect(session="s")[0] is slow
    assert dialer.calls == [slow] and counters() == (0, 0)


def test_a_lease_gets_no_parallel_dial(dialer, proxies):
    _, mine = proxies(2)
    dialer.plan[mine] = (3 * DELAY, None)
    state.leases["s"] = Lease(name="s", probe_url=["https://target.example/ping"], target=mine, state="active",
                              expires=time.time() + 600, egress=mine.egress)

    assert connect(routing.Attempt(lease_only=True), "s")[0] is mine
    assert dialer.calls == [mine] and counters() == (0, 0)


def test_a_tunnel_opened_at_the_same_moment_as_the_winner_is_closed(proxies, dialer, monkeypatch):
    first, second = proxies(2)
    writers = {first: FakeWriter(), second: FakeWriter()}
    both = []

    async def together(p, host, port, timeout, u=None):
        both.append(asyncio.get_running_loop().create_future())
        if len(both) == 2:
            for f in both:
                f.set_result(None)
        await both[-1]
        return stream(), writers[p]

    monkeypatch.setattr(routing, "dial", together)

    assert connect()[0] is first
    assert not writers[first].closed and writers[second].closed
    assert (first.uses, second.uses) == (1, 0) and state.stats["dial_ok"] == 1


def test_a_loser_that_opens_despite_the_cancellation_is_closed(proxies, dialer, monkeypatch):
    stubborn, fast = proxies(2)
    writers = {stubborn: FakeWriter(), fast: FakeWriter()}

    async def fake(p, host, port, timeout, u=None):
        if p is stubborn:
            try:
                await asyncio.sleep(HANG)
            except asyncio.CancelledError:
                pass
        return stream(), writers[p]

    monkeypatch.setattr(routing, "dial", fake)

    assert connect()[0] is fast
    assert writers[stubborn].closed and not writers[fast].closed
    assert stubborn.uses == 0


def test_a_cancelled_request_cancels_both_dials(dialer, proxies):
    a, b = proxies(2)
    dialer.plan = {a: (HANG, None), b: (HANG, None)}

    async def run():
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(3 * DELAY):
                await routing.connect_via_pool("example.com", 443, None, routing.Attempt())
        assert len(asyncio.all_tasks()) == 1

    asyncio.run(run())

    assert dialer.cancelled == [a, b] and dialer.open == 0


@pytest.fixture
def two_upstreams(monkeypatch):
    ups = []
    for name in ("vpn-a", "vpn-b"):
        u = FakeUpstream()
        u.name, u.ip, u.up, u.load, u.counts = name, "192.0.2.200", True, 0, {"dial_ok": 0, "dial_upstream": 0}
        ups.append(u)
    monkeypatch.setattr(routing, "UPSTREAMS", ups)
    monkeypatch.setattr(upstream, "UPSTREAMS", ups)
    return ups


def test_the_parallel_dial_leaves_a_failed_upstream_out(dialer, proxies, two_upstreams, monkeypatch):
    a, b = two_upstreams
    slow, other = proxies(2)
    dialer.plan = {slow: (HANG, None), other: ({a: (0, UpstreamDown("vpn-a is down")), b: (0, None)}, None)}
    offered = iter([b, a, b])
    monkeypatch.setattr(routing, "pick_upstream", lambda skip=(): next(offered))

    p, att, _ = connect()

    assert p is other and dialer.calls == [slow, other, other] and dialer.upstreams == [b, a, b]
    assert att.skip == {a} and att.u is b and b.conns == 1
    assert state.stats["dial_upstream"] == 1 and a.counts["dial_upstream"] == 1 and b.counts["dial_ok"] == 1


def test_no_upstream_for_the_parallel_dial_leaves_the_first_one_running(dialer, proxies, two_upstreams, monkeypatch):
    a, _ = two_upstreams
    first, _ = proxies(2)
    dialer.plan[first] = (3 * DELAY, None)
    offered = iter([a])
    monkeypatch.setattr(routing, "pick_upstream", lambda skip=(): next(offered, None))

    assert connect()[0] is first
    assert dialer.calls == [first] and state.stats["dial_upstream"] == 0 and counters() == (0, 0)


def test_cancelling_a_dial_closes_its_connection(make_proxy):
    """The real dialer against a local proxy that never answers."""

    async def run():
        asked, closed = asyncio.Event(), asyncio.Event()

        async def silent(reader, writer):
            await reader.read(1)
            asked.set()
            try:  # if the dialer leaks the connection, hang up anyway so that the server can stop
                async with asyncio.timeout(2):
                    await reader.read()  # up to EOF
                closed.set()
            except TimeoutError:
                pass
            finally:
                writer.close()

        server = await asyncio.start_server(silent, "127.0.0.1", 0)
        async with server:
            p = make_proxy(host="127.0.0.1", port=server.sockets[0].getsockname()[1])
            task = asyncio.create_task(real_dial(p, "example.com", 443, HANG))
            await asyncio.wait_for(asked.wait(), 5)
            task.cancel()
            await asyncio.wait_for(closed.wait(), 3)

    asyncio.run(run())


def test_the_counters_are_in_status_and_metrics(dialer, proxies):
    slow, _ = proxies(2)
    dialer.plan[slow] = (HANG, None)
    connect()

    data = json.loads(status.status_json())["dial"]
    assert (data["hedged"], data["hedge_won"]) == (1, 1)
    text = status.metrics_text()
    assert "proxy_pool_dial_hedged_total 1" in text and "proxy_pool_dial_hedge_won_total 1" in text


@pytest.mark.parametrize("env, expected", [
    ({}, "1.5"),
    ({"HEDGE_DELAY": "0"}, "0.0"),
    ({"DIAL_TIMEOUT": "1"}, "1.0"),
    ({"HEDGE_DELAY": "6"}, "6.0"),
    ({"HEDGE_DELAY": "-1"}, None),
    ({"HEDGE_DELAY": "7"}, None),
    ({"HEDGE_DELAY": "nan"}, None),
])
def test_hedge_delay_setting(env, expected):
    clean = {k: v for k, v in os.environ.items() if k not in ("HEDGE_DELAY", "DIAL_TIMEOUT")}
    run = subprocess.run([sys.executable, "-c", "from proxy_pool import config; print(config.HEDGE_DELAY)"],
                         env=clean | env, capture_output=True, text=True)

    if expected is None:
        assert run.returncode and "HEDGE_DELAY" in run.stderr
    else:
        assert run.stdout.strip() == expected
