import asyncio
import time

import pytest
from conftest import FakeWriter

from proxy_pool import routing, state
from proxy_pool.errors import Dead

PIN = "198.51.100.200"


@pytest.fixture
def offered(monkeypatch):
    """Makes the random choice deterministic (first of the list) and records what it chose from."""
    calls = []

    def choice(seq):
        calls.append([p for _, p in seq])
        return seq[0]

    monkeypatch.setattr(routing.random, "choice", choice)
    monkeypatch.setattr(routing, "PICK_TOP_MIN", 2)
    monkeypatch.setattr(routing, "PICK_TOP_SHARE", 0.5)
    return calls


@pytest.fixture
def dialed(monkeypatch):
    """Replaces the dialer: every proxy connects unless its key is listed in `dead`."""
    calls, dead = [], set()

    async def dial(p, host, port, timeout, u=None):
        calls.append(p)
        if p.key in dead:
            raise Dead("boom")
        return object(), FakeWriter()

    monkeypatch.setattr(routing, "dial", dial)
    return calls, dead


def connect(session):
    async def run():
        _, _, p = await routing.connect_via_pool("example.com", 443, session, routing.Attempt())
        return p

    return asyncio.run(run())


def test_pick_offers_the_best_proxy_of_each_egress_in_the_top_share(make_proxy, offered):
    best = make_proxy(egress="198.51.100.1", score=0.1)
    make_proxy(egress="198.51.100.1", score=0.2)  # same egress, worse: never offered
    second = make_proxy(score=0.3)
    third = make_proxy(score=0.4)
    for score in (0.5, 0.6, 0.7):
        make_proxy(score=score)

    routing.pick(set())

    assert offered == [[best, second, third]]  # 6 egresses, share 0.5


def test_pick_offers_at_least_the_minimum_number_of_egresses(make_proxy, offered, monkeypatch):
    monkeypatch.setattr(routing, "PICK_TOP_MIN", 3)
    proxies = [make_proxy(score=s) for s in (0.1, 0.2, 0.3)]

    routing.pick(set())

    assert offered == [proxies]


def test_pick_groups_proxies_without_known_egress_by_host(make_proxy, offered):
    best = make_proxy(host="203.0.113.50", port=80, egress="", score=0.1)
    make_proxy(host="203.0.113.50", port=81, egress="", score=0.2)

    routing.pick(set())

    assert offered == [[best]]


def test_pick_skips_dead_proxies(make_proxy, offered):
    make_proxy(ok=False, score=0.1)
    live = make_proxy(score=1.0)

    assert routing.pick(set()) is live


def test_pick_returns_none_without_live_proxies(make_proxy):
    make_proxy(ok=False)

    assert routing.pick(set()) is None


def test_exclude_drops_the_whole_egress_of_a_tried_proxy(make_proxy, offered):
    tried = make_proxy(egress="198.51.100.1", score=0.1)
    make_proxy(egress="198.51.100.1", score=0.2)
    other = make_proxy(score=0.9)

    assert routing.pick({tried.key}) is other


def test_pick_falls_back_to_the_best_remaining_proxy_when_every_egress_was_tried(make_proxy):
    tried = make_proxy(egress="198.51.100.1", score=0.1)
    make_proxy(egress="198.51.100.1", score=0.5)
    spare = make_proxy(egress="198.51.100.1", score=0.3)

    assert routing.pick({tried.key}) is spare


def test_top_keys_lists_the_best_proxy_of_each_top_egress(make_proxy, offered):
    best = make_proxy(egress="198.51.100.1", score=0.1)
    make_proxy(egress="198.51.100.1", score=0.2)
    second = make_proxy(score=0.3)
    make_proxy(score=0.4)
    make_proxy(score=0.5)
    make_proxy(score=0.0, ok=False)

    assert routing.top_keys() == {best.key, second.key}


def test_sticky_session_keeps_its_proxy_while_it_is_alive(make_proxy, offered, dialed):
    first = make_proxy(score=0.5)
    assert connect("alice") is first
    assert state.sticky["alice"][0] == first.key

    make_proxy(score=0.1)  # a better proxy does not steal the session

    assert connect("alice") is first


def test_sticky_session_moves_to_another_proxy_and_remembers_it(make_proxy, offered, dialed):
    first = make_proxy(score=0.1)
    second = make_proxy(score=0.5)
    assert connect("alice") is first

    first.ok = False
    assert connect("alice") is second
    assert state.sticky["alice"][0] == second.key

    first.ok = True  # coming back does not move the session again
    assert connect("alice") is second


def test_connect_fails_over_from_a_dead_proxy_and_penalizes_it(make_proxy, offered, dialed):
    calls, dead = dialed
    bad = make_proxy(score=0.1)
    good = make_proxy(score=0.5)
    dead.add(bad.key)

    assert connect("alice") is good
    assert calls == [bad, good]
    assert bad.fails == 1
    assert bad.rel < 1
    assert state.sticky["alice"][0] == good.key


def test_pinned_session_uses_only_the_pinned_egress(make_proxy):
    make_proxy(score=0.1)
    make_proxy(egress=PIN, score=0.9)
    best = make_proxy(egress=PIN, score=0.5)

    assert routing.pick(set(), f"alice#egress={PIN}") is best


@pytest.mark.parametrize("kwargs", [
    {"egress": "198.51.100.201"},
    {"egress": PIN, "ok": False},
    {"egress": PIN, "egress_flip": time.time() - 3600},
], ids=["other-egress", "dead", "egress-changed-within-a-day"])
def test_pinned_session_is_refused_without_a_qualifying_proxy(make_proxy, dialed, kwargs):
    calls, _ = dialed
    make_proxy(**kwargs)
    session = f"alice#egress={PIN}"

    assert routing.pick(set(), session) is None
    with pytest.raises(ConnectionError):
        connect(session)
    assert calls == []
    assert state.stats["dial_ok"] == 0


def test_pinned_proxy_qualifies_again_a_day_after_the_egress_change(make_proxy):
    p = make_proxy(egress=PIN, egress_flip=time.time() - 86400 - 60)

    assert routing.pick(set(), f"alice#egress={PIN}") is p


@pytest.mark.parametrize("change", [
    {"egress": "198.51.100.201"},
    {"egress_flip": time.time()},
], ids=["egress-moved", "egress-flipped"])
def test_pinned_sticky_proxy_is_dropped_when_its_egress_changes(make_proxy, change):
    session = f"alice#egress={PIN}"
    remembered = make_proxy(egress=PIN, score=0.1)
    spare = make_proxy(egress=PIN, score=0.5)
    state.sticky[session] = (remembered.key, time.monotonic())
    assert routing.pick(set(), session) is remembered

    for name, value in change.items():
        setattr(remembered, name, value)

    assert routing.pick(set(), session) is spare
