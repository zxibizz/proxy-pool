"""Leases with a faked target probe and clock: candidate filter, selection, limits, loss of the exit, routing."""

import asyncio
import time
from types import SimpleNamespace

import pytest

from proxy_pool import leases, state, upstream
from proxy_pool.upstream import Upstream

URL = "https://target.example/ping"


class Probe:
    """Answers by target: latency (ok), None (failed) or an exception to raise. Records the probed targets."""

    def __init__(self):
        self.answers = {}
        self.calls = []

    async def __call__(self, target, url, timeout):
        self.calls.append(target)
        answer = self.answers.get(target, 1.0)
        if isinstance(answer, Exception):
            raise answer
        return SimpleNamespace(ok=answer is not None, status=200, latency=answer, colo="AMS", egress="", error="")


class Clock:
    def __init__(self):
        self.now = time.time()

    def time(self):
        return self.now


def validate(url):
    if not url.startswith("https://"):
        raise ValueError("probe_url must be https")
    return "target.example", "/"


@pytest.fixture
def probe(monkeypatch):
    fake = Probe()
    monkeypatch.setattr(leases.probe_mod, "probe", fake)
    monkeypatch.setattr(leases.probe_mod, "validate_probe_url", validate)
    return fake


@pytest.fixture
def clock(monkeypatch):
    fake = Clock()
    monkeypatch.setattr(leases, "time", fake)
    return fake


@pytest.fixture
def old_proxy(make_proxy):
    """A proxy old enough to be a candidate."""

    def make(**kwargs):
        kwargs.setdefault("added", time.time() - 7200)
        return make_proxy(**kwargs)

    return make


@pytest.fixture
def make_upstream(monkeypatch):
    ups = []
    monkeypatch.setattr(upstream, "UPSTREAMS", ups)

    def make(spec="vpn-a.example.com:1080", name="vpn-a", egress="192.0.2.1"):
        u = Upstream(spec)
        u.name, u.ip, u.up, u.egress = name, "192.0.2.200", True, egress
        ups.append(u)
        return u

    return make


def put(name="s", **params):
    return asyncio.run(leases.put(name, {"probe_url": URL, **params}))


def slow(name="s"):
    return asyncio.run(leases.slow(name))


def recheck():
    asyncio.run(leases.recheck_leases())


def target(name="s"):
    return state.leases[name].target


def test_candidate_filter(probe, clock, old_proxy):
    good = old_proxy()
    spare = old_proxy(ok=False, in_pool=False)
    state.reserve[spare.key] = spare
    old_proxy(added=time.time())
    old_proxy(rel=0.5)
    old_proxy(egress_flip=time.time() - 100)
    old_proxy(egress="")
    old_proxy(ok=False)
    put()
    assert set(probe.calls) == {good, spare}


def test_prefer_egress_first_then_score_and_limit(probe, clock, old_proxy, monkeypatch):
    monkeypatch.setattr(leases, "LEASE_CANDIDATES", 3)
    proxies = [old_proxy(score=s) for s in (4.0, 1.0, 3.0, 2.0)]
    preferred = old_proxy(score=9.0)
    put(prefer_egress=preferred.egress)
    assert probe.calls == [preferred, proxies[1], proxies[3]]


def test_fastest_probe_wins(probe, clock, old_proxy):
    fast, slower, dead, broken = (old_proxy() for _ in range(4))
    probe.answers = {fast: 0.5, slower: 0.9, dead: None, broken: OSError("boom")}
    view = put()
    assert target() is fast
    assert (view["state"], view["via"], view["exit"], view["upstream"]) == ("active", "proxy", fast.egress, None)
    assert (view["latency"], view["colo"], view["generation"], view["switches_today"]) == (0.5, "AMS", 1, 0)
    assert view["since"] == clock.now and view["expires"] == clock.now + 3600


@pytest.mark.parametrize("margin, latency, via", [
    (0.0, 1.0, "upstream"), (0.0, 1.1, "proxy"), (1.5, 2.4, "upstream"), (1.5, 2.6, "proxy"),
])
def test_upstream_margin(probe, clock, old_proxy, make_upstream, margin, latency, via):
    p, u = old_proxy(), make_upstream()
    probe.answers = {p: 1.0, u: latency}
    view = put(upstreams=["vpn-a"], prefer_upstream_margin=margin)
    assert view["via"] == via
    assert view["upstream"] == ("vpn-a" if via == "upstream" else None)


@pytest.mark.parametrize("passes", [True, False])
def test_preferred_egress_wins_if_its_probe_passes(probe, clock, old_proxy, make_upstream, passes):
    fast, preferred, u = old_proxy(), old_proxy(score=9.0), make_upstream()
    probe.answers = {fast: 0.5, preferred: 5.0 if passes else None, u: 0.1}
    view = put(prefer_egress=preferred.egress, upstreams=["vpn-a"], prefer_upstream_margin=1.5)
    assert target() is (preferred if passes else u)
    assert view["state"] == "active"


def test_preferred_egress_of_an_upstream_wins(probe, clock, old_proxy, make_upstream):
    p, u = old_proxy(), make_upstream()
    probe.answers = {p: 0.5, u: 5.0}
    put(prefer_egress=u.egress, upstreams=["vpn-a"])
    assert target() is u


def test_unknown_upstream_is_refused(probe, make_upstream):
    make_upstream()
    make_upstream("192.0.2.7:1080", "192.0.2.7:1080")
    with pytest.raises(ValueError) as error:
        put(upstreams=["vpn-a", "vpn-x"])
    assert str(error.value) == (
        "unknown upstreams: vpn-x; configured: vpn-a (vpn-a.example.com:1080), 192.0.2.7:1080")
    assert not state.leases


def test_unknown_upstream_without_any_configured(probe, make_upstream):
    with pytest.raises(ValueError, match="configured: none"):
        leases.parse_params({"probe_url": URL, "upstreams": ["vpn-a"]})


def test_only_listed_upstreams_by_name_or_address(probe, clock, make_upstream):
    a = make_upstream()
    b = make_upstream("vpn-b.example.com:1080", "vpn-b", "192.0.2.2")
    make_upstream("vpn-c.example.com:1080", "vpn-c", "192.0.2.3")
    view = put(upstreams=["vpn-b.example.com:1080"])
    assert probe.calls == [b] and view["upstream"] == "vpn-b"
    probe.calls.clear()
    put("t", upstreams=["vpn-a"])
    assert probe.calls == [a]


def test_unavailable_then_put_selects_again(probe, clock, old_proxy):
    p = old_proxy()
    probe.answers = {p: None}
    view = put()
    assert (view["state"], view["exit"], view["via"], view["generation"]) == ("unavailable", None, None, 0)
    assert leases.route("s") == ("refuse", None)
    probe.answers = {}
    assert "rate limited" in put()["reason"]
    assert len(probe.calls) == 1
    clock.now += 60
    assert put()["state"] == "active"


def test_put_again_keeps_exit_and_extends(probe, clock, old_proxy):
    p = old_proxy()
    first = put()
    clock.now += 100
    probe.calls.clear()
    view = put(max_switches_per_day=1)
    assert not probe.calls and target() is p
    assert view["expires"] == first["expires"] + 100 and view["generation"] == 1
    assert state.leases["s"].max_switches_per_day == 1


def test_put_new_probe_url_selects_again(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5}
    put()
    probe.answers = {b: 0.5, a: 2.0}
    other = "https://target.example/other"
    assert "rate limited" in put(probe_url=other)["reason"]
    assert target() is a
    clock.now += 60
    view = put(probe_url=other)  # the deferred selection still happens
    assert target() is b
    assert (view["generation"], view["switches_today"], view["since"]) == (2, 1, clock.now)


def test_ttl_delete_and_get(probe, clock, old_proxy):
    old_proxy()
    put(ttl=100)
    clock.now += 90
    assert leases.get("s")["expires"] == clock.now + 100
    clock.now += 100
    assert leases.route("s") == ("none", None)
    assert "s" in state.leases  # route only reads
    assert leases.get("s") is None and "s" not in state.leases

    put(ttl=100)
    clock.now += 100
    recheck()
    assert not state.leases

    put()
    assert leases.delete("s")["name"] == "s"
    assert leases.delete("s") is None and leases.get("s") is None and slow() is None


def test_max_sessions(probe, clock, old_proxy, monkeypatch):
    monkeypatch.setattr(leases, "MAX_SESSIONS", 2)
    old_proxy()
    put("a", ttl=100)
    put("b")
    with pytest.raises(ValueError, match="MAX_SESSIONS"):
        put("c")
    put("b")  # an update is not a new session
    clock.now += 100
    put("c")
    assert set(state.leases) == {"b", "c"}


def test_slow_limits(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}
    put(min_switch_seconds=600, max_switches_per_day=2, ttl=86400)
    assert "min_switch_seconds" in slow()["reason"] and target() is a

    clock.now += 600
    view = slow()  # the current exit is not a candidate, although it is faster
    assert target() is b
    assert (view["generation"], view["switches_today"], view["since"]) == (2, 1, clock.now)

    clock.now += 600
    assert slow()["switches_today"] == 2 and target() is a
    clock.now += 600
    assert "max_switches_per_day" in slow()["reason"] and target() is a

    leases.get("s")
    clock.now += 86400 - 700
    assert slow()["switches_today"] == 2  # the oldest switch has left the day, a new one is made
    assert target() is b


def test_slow_keeps_exit_without_another_egress(probe, clock, old_proxy):
    a = old_proxy()
    old_proxy(egress=a.egress)
    put(min_switch_seconds=0)
    held = target()
    clock.now += 60
    view = slow()
    assert view["state"] == "active" and target() is held and view["generation"] == 1
    assert "no other exit" in view["reason"]


def lose_by_probe(probe, p, u):
    probe.answers[p] = None
    recheck()
    assert target() is p and state.leases["s"].fails == 1
    assert leases.route("s") == ("proxy", p)


def lose_by_egress(probe, p, u):
    p.egress = "198.51.100.250"


def lose_by_flip(probe, p, u):
    p.egress_flip = leases.time.time() + 1  # changed and changed back between two rounds


def lose_by_removal(probe, p, u):
    del state.pool[p.key]


@pytest.mark.parametrize("on_loss", ["refuse", "switch"])
@pytest.mark.parametrize("lose", [lose_by_probe, lose_by_egress, lose_by_flip, lose_by_removal])
def test_loss_of_proxy(probe, clock, old_proxy, on_loss, lose):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}
    put(on_loss=on_loss)
    clock.now += 300
    lose(probe, a, None)
    recheck()
    if on_loss == "refuse":
        view = leases.get("s")
        assert (view["state"], view["exit"], view["generation"]) == ("lost", None, 1)
        assert leases.route("s") == ("refuse", None)
    else:
        view = leases.get("s")
        assert (view["state"], view["exit"], view["generation"]) == ("active", b.egress, 2)
        assert (view["since"], view["switches_today"]) == (clock.now, 1)
        assert leases.route("s") == ("proxy", b)


@pytest.mark.parametrize("on_loss", ["refuse", "switch"])
def test_loss_of_upstream(probe, clock, old_proxy, make_upstream, on_loss):
    p, u = old_proxy(), make_upstream()
    probe.answers = {p: 2.0}
    put(upstreams=["vpn-a"], on_loss=on_loss)
    assert leases.route("s") == ("upstream", u)
    clock.now += 300
    u.up = False
    recheck()
    if on_loss == "refuse":
        assert leases.route("s") == ("refuse", None) and leases.get("s")["state"] == "lost"
    else:
        assert leases.route("s") == ("proxy", p) and leases.get("s")["generation"] == 2


def test_upstream_new_address_is_reported(probe, clock, make_upstream):
    u = make_upstream()
    put(upstreams=["vpn-a"])
    u.egress = "192.0.2.99"
    recheck()
    view = leases.get("s")
    assert (view["state"], view["exit"], view["generation"], view["switches_today"]) == ("active", u.egress, 2, 0)


def test_probe_success_resets_fails(probe, clock, old_proxy):
    p = old_proxy()
    put()
    for answer in (None, 0.7, None):
        probe.answers[p] = answer
        recheck()
    lease = state.leases["s"]
    assert (lease.state, lease.fails, lease.latency) == ("active", 1, 0.7)


def test_same_egress_replacement_is_not_a_switch(probe, clock, old_proxy):
    a = old_proxy()
    put(on_loss="switch")
    since = clock.now
    b = old_proxy(egress=a.egress)
    clock.now += 300
    del state.pool[a.key]
    recheck()
    view = leases.get("s")
    assert target() is b
    assert (view["generation"], view["since"], view["switches_today"]) == (1, since, 0)


def test_loss_with_switch_limit_reached_is_lost(probe, clock, old_proxy):
    old_proxy()
    old_proxy()
    put(on_loss="switch", max_switches_per_day=0)
    held = target()
    clock.now += 300
    del state.pool[held.key]
    recheck()
    view = leases.get("s")
    assert (view["state"], view["exit"]) == ("lost", None) and "max_switches_per_day" in view["reason"]


def test_loss_switch_waits_for_the_selection_interval(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}
    put(on_loss="switch")
    del state.pool[a.key]
    recheck()
    assert leases.route("s") == ("refuse", None) and state.leases["s"].state == "lost"
    clock.now += 60
    recheck()
    assert leases.route("s") == ("proxy", b)


def test_deferred_switch_is_dropped_when_on_loss_becomes_refuse(probe, clock, old_proxy):
    a, _ = old_proxy(), old_proxy()
    probe.answers = {a: 0.5}
    put(on_loss="switch")
    del state.pool[a.key]
    recheck()
    put(on_loss="refuse")  # rate limited: nothing selected yet
    clock.now += 60
    recheck()
    assert leases.route("s") == ("refuse", None)


def test_loss_without_replacement_is_unavailable(probe, clock, old_proxy):
    a = old_proxy()
    put(on_loss="switch")
    clock.now += 300
    del state.pool[a.key]
    recheck()
    assert leases.get("s")["state"] == "unavailable"


def test_put_on_lost_lease_selects_again(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}
    put()
    clock.now += 300
    del state.pool[a.key]
    recheck()
    view = put()
    assert (view["state"], view["generation"], view["switches_today"]) == ("active", 2, 1)
    assert target() is b


def test_one_broken_lease_does_not_stop_the_round(probe, clock, old_proxy, monkeypatch):
    p = old_proxy()
    put("a")
    put("b")
    loss = leases._loss

    def broken(lease):
        if lease.name == "a":
            raise RuntimeError("boom")
        return loss(lease)

    monkeypatch.setattr(leases, "_loss", broken)
    probe.answers[p] = 0.7
    recheck()
    assert state.leases["b"].latency == 0.7


def test_loop_rechecks_on_kick(probe, clock, old_proxy):
    p = old_proxy()

    async def run():
        await leases.put("s", {"probe_url": URL})
        task = asyncio.create_task(leases.lease_loop())
        await asyncio.sleep(0)
        probe.answers[p] = 0.7
        leases.kick()
        for _ in range(20):
            await asyncio.sleep(0)
        task.cancel()

    asyncio.run(run())
    assert state.leases["s"].latency == 0.7


def test_slow_probe_counts_as_failed_but_is_not_cancelled(probe, clock, old_proxy, monkeypatch):
    old_proxy()
    monkeypatch.setattr(leases, "LEASE_PROBE_TIMEOUT", -0.99)  # stop waiting after 10 ms
    finished = []

    async def late(target, url, timeout):
        await asyncio.sleep(0.05)
        finished.append(target)

    monkeypatch.setattr(leases.probe_mod, "probe", late)

    async def run():
        view = await leases.put("s", {"probe_url": URL})
        assert view["state"] == "unavailable" and not finished
        await asyncio.sleep(0.1)

    asyncio.run(run())
    assert len(finished) == 1 and not state.background


def test_route_without_lease():
    assert leases.route("nobody") == ("none", None)


@pytest.mark.parametrize("name", ["", "a#b", "a b", "a\n", "x" * 65, "a:b"])
def test_bad_names(probe, name):
    with pytest.raises(ValueError, match="session name"):
        put(name)
    assert not state.leases


def test_default_params(probe):
    assert leases.parse_params({"probe_url": URL}) == {
        "probe_url": URL, "prefer_egress": "", "upstreams": [], "prefer_upstream_margin": 0.0,
        "min_switch_seconds": 1800, "max_switches_per_day": 4, "on_loss": "refuse", "ttl": 3600,
    }


@pytest.mark.parametrize("params", [
    {"probe_url": None}, {"probe_url": 5}, {"probe_url": "http://target.example/"},
    {"prefer_egress": "example.com"}, {"prefer_egress": 1}, {"upstreams": "vpn-a"}, {"upstreams": [1]},
    {"prefer_upstream_margin": -1}, {"prefer_upstream_margin": float("nan")}, {"prefer_upstream_margin": "1"},
    {"min_switch_seconds": 1.5}, {"min_switch_seconds": True}, {"max_switches_per_day": -1},
    {"on_loss": "retry"}, {"ttl": 0}, {"ttl": 86401}, {"ttl": 10**400}, {"surprise": 1},
])
def test_bad_params(probe, params):
    with pytest.raises(ValueError):
        leases.parse_params({"probe_url": URL, **params})


def test_params_must_be_an_object(probe):
    with pytest.raises(ValueError):
        leases.parse_params([URL])
