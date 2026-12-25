"""Leases with a faked target probe and clock: candidate filter, selection, limits, loss of the exit, routing."""

import asyncio
import json
import time
from types import SimpleNamespace

import pytest

from proxy_pool import checker, leases, state, status, upstream
from proxy_pool.upstream import Upstream

URL = "https://target.example/ping"


class Probe:
    """Answers by (target, url) or target: latency (ok), None (failed) or an exception to raise. Records the probed targets.
    `during` runs while a target is being probed; an unset `gate` holds every probe."""

    def __init__(self):
        self.answers = {}
        self.calls = []
        self.urls = []
        self.during = None
        self.gate = None

    async def __call__(self, target, url, timeout):
        self.calls.append(target)
        self.urls.append((target, url))
        if self.during:
            self.during(target)
        if self.gate:
            await self.gate.wait()
        answer = self.answers.get((target, url), self.answers.get(target, 1.0))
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


@pytest.mark.parametrize("prefer, flipped, probed", [(True, False, True), (False, False, False), (True, True, False)])
def test_preferred_egress_is_probed_despite_age_and_reliability(probe, clock, old_proxy, prefer, flipped, probed):
    old = old_proxy()
    fresh = old_proxy(added=clock.now, rel=0.1, egress_flip=clock.now - 100 if flipped else 0.0)
    probe.answers = {old: 0.1, fresh: 5.0}
    put(prefer_egress=fresh.egress if prefer else "")
    assert (fresh in probe.calls) is probed
    assert target() is (fresh if probed else old)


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


OTHER = "https://target.example/other"


def test_put_new_probe_url_keeps_an_exit_that_reaches_it(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5}
    first = put()
    probe.answers = {b: 0.5, a: 2.0}
    assert "rate limited" in put(probe_url=OTHER)["reason"]
    clock.now += 60
    probe.calls.clear()
    view = put(probe_url=OTHER)
    assert probe.calls == [a] and target() is a
    assert (view["generation"], view["switches_today"], view["since"]) == (1, 0, first["since"])
    assert (view["latency"], view["reason"]) == (2.0, "")
    probe.calls.clear()
    clock.now += 60
    put(probe_url=OTHER)
    assert not probe.calls  # the new target is accepted, nothing to repeat


def test_put_new_probe_url_out_of_reach_switches(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}
    put()
    probe.answers = {a: None}
    clock.now += 60
    view = put(probe_url=OTHER)
    assert target() is b
    assert (view["generation"], view["switches_today"], view["since"]) == (2, 1, clock.now)


def test_put_new_probe_url_cannot_exceed_the_switch_limit(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}
    put(max_switches_per_day=0)
    probe.answers = {a: None}
    clock.now += 60
    probe.calls.clear()
    view = put(probe_url=OTHER, max_switches_per_day=0)
    assert (view["state"], view["exit"], view["generation"]) == ("lost", None, 1)
    assert "max_switches_per_day" in view["reason"] and b not in probe.calls
    assert leases.route("s") == ("refuse", None)


def test_put_new_probe_url_keeps_a_living_exit_when_nothing_passes(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}
    put()
    probe.answers = {a: None, b: None}
    clock.now += 60
    view = put(probe_url=OTHER)
    assert (view["state"], view["exit"], view["generation"]) == ("active", a.egress, 1)
    assert view["reason"] == "no exit passed the probe" and leases.route("s") == ("proxy", a)
    probe.answers = {}
    clock.now += 60
    assert put(probe_url=OTHER)["reason"] == "" and target() is a  # tried again


def test_recheck_keeps_the_exit_while_a_new_probe_url_is_out_of_reach(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}
    put(on_loss="switch")
    probe.answers = {(a, OTHER): None, (b, OTHER): None}
    clock.now += 60
    put(probe_url=OTHER, on_loss="switch")
    for _ in range(2):
        clock.now += 300
        recheck()
    lease = state.leases["s"]
    assert (lease.state, lease.target, lease.generation, lease.fails) == ("active", a, 1, 0)
    probe.answers = {(a, OTHER): 1.0}
    assert put(probe_url=OTHER, on_loss="switch")["reason"] == "" and lease.selected_url == [OTHER]


def test_put_new_probe_url_on_an_exit_lost_during_the_selection(probe, clock, old_proxy):
    a = old_proxy()
    put()
    probe.answers = {a: None}
    probe.during = lambda t: state.pool.pop(a.key, None) if len(probe.calls) == 3 else None
    clock.now += 60
    assert put(probe_url=OTHER)["state"] == "unavailable"


@pytest.mark.parametrize("state_before", ["lost", "unavailable"])
def test_previous_exit_wins_over_a_faster_and_a_preferred_one(probe, clock, old_proxy, monkeypatch, state_before):
    a, b, c = old_proxy(score=9.0), old_proxy(score=1.0), old_proxy(score=2.0)
    probe.answers = {b: None, c: None}
    put()
    assert target() is a
    monkeypatch.setattr(leases, "LEASE_CANDIDATES", 2)  # by score alone the previous exit would be cut off
    probe.answers = {a: None, b: None, c: None}
    recheck()
    recheck()
    if state_before == "unavailable":
        clock.now += 60
        put()
    assert state.leases["s"].state == state_before
    probe.answers = {a: 5.0, b: 0.1}
    clock.now += 60
    view = put(prefer_egress=b.egress)
    assert target() is a
    assert (view["generation"], view["switches_today"]) == (1, 0)


def test_previous_exit_is_probed_despite_age_and_reliability(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: None}
    put()
    del state.pool[a.key]
    recheck()
    again = old_proxy(egress=a.egress, added=clock.now, rel=0.1)  # back in the pool as an unproven newcomer
    probe.answers = {again: 5.0, b: 0.1}
    clock.now += 60
    view = put()
    assert target() is again
    assert (view["generation"], view["switches_today"]) == (1, 0)


def test_banned_exit_is_refused_and_lost(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}
    put(on_loss="switch")
    clock.now += 300
    state.banned[checker.addr(a)] = time.time() + 3600  # still ok and in the pool: the ban alone must refuse it
    assert leases.route("s") == ("refuse", None) and state.leases["s"].urgent
    probe.calls.clear()
    recheck()
    assert a not in probe.calls and target() is b
    assert state.leases["s"].reason == "switched: proxy banned for certificate substitution"


def test_put_after_a_loss_obeys_the_switch_limit(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}
    put(max_switches_per_day=0)
    del state.pool[a.key]
    recheck()
    clock.now += 60
    probe.calls.clear()
    view = put(max_switches_per_day=0)
    assert (view["state"], view["generation"], view["switches_today"]) == ("lost", 1, 0)
    assert "max_switches_per_day" in view["reason"] and not probe.calls
    same = old_proxy(egress=a.egress)  # the same address is not a switch
    view = put(max_switches_per_day=0)
    assert (view["state"], view["generation"]) == ("active", 1) and target() is same


@pytest.mark.parametrize("change", ["remove", "egress", "flip", "suspend"])
def test_a_target_gone_or_moved_during_the_probe_is_not_taken(probe, clock, old_proxy, change):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}

    def during(t):
        if t is not a:
            return
        if change == "remove":
            state.pool.pop(a.key, None)
        elif change == "egress":
            a.egress = "198.51.100.250"
        elif change == "flip":
            a.egress_flip = clock.now
        else:
            a.ok = False

    probe.during = during
    put()
    assert target() is b


def test_an_upstream_moved_during_the_probe_is_not_taken(probe, clock, old_proxy, make_upstream):
    p, u = old_proxy(), make_upstream()
    probe.during = lambda t: setattr(u, "egress", "192.0.2.99") if t is u else None
    probe.answers = {p: 2.0}
    put(upstreams=["vpn-a"])
    assert target() is p


@pytest.mark.parametrize("answer", [1.0, None])
def test_loss_found_right_after_the_recheck_probe(probe, clock, old_proxy, answer):
    a = old_proxy()
    put()
    probe.answers = {a: answer}
    probe.during = lambda t: state.pool.pop(a.key, None)
    recheck()
    lease = state.leases["s"]
    assert (lease.state, lease.reason) == ("lost", "proxy left the pool")


@pytest.mark.parametrize("request_", [lambda: leases.slow("s"), lambda: leases.put("s", {"probe_url": OTHER})])
def test_a_lease_deleted_during_a_request_is_not_reported_active(probe, clock, old_proxy, request_):
    old_proxy()
    old_proxy()
    put(min_switch_seconds=0)
    clock.now += 60

    async def run():
        probe.gate = asyncio.Event()
        first = asyncio.create_task(request_())
        queued = asyncio.create_task(request_())
        for _ in range(5):
            await asyncio.sleep(0)
        leases.delete("s")
        probe.gate.set()
        return await first, await queued

    for view in asyncio.run(run()):
        assert (view["state"], view["exit"], view["via"]) == ("deleted", None, None)
    assert not state.leases


def test_recheck_skips_a_lease_deleted_while_it_waited(probe, clock, old_proxy):
    old_proxy()
    put()
    probe.calls.clear()

    async def run():
        async with state.leases["s"].lock:
            task = asyncio.create_task(leases.recheck_leases())
            for _ in range(5):
                await asyncio.sleep(0)
            leases.delete("s")
        await task

    asyncio.run(run())
    assert not probe.calls


def test_recheck_waits_for_a_request_in_progress(probe, clock, old_proxy):
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}
    put(min_switch_seconds=0)
    clock.now += 60
    probe.calls.clear()

    async def run():
        probe.gate = asyncio.Event()
        switching = asyncio.create_task(leases.slow("s"))
        for _ in range(5):
            await asyncio.sleep(0)
        checking = asyncio.create_task(leases.recheck_leases())
        for _ in range(5):
            await asyncio.sleep(0)
        assert probe.calls == [b]  # the old exit is not probed while it is being replaced
        probe.gate.set()
        await asyncio.gather(switching, checking)

    asyncio.run(run())
    assert probe.calls == [b, b] and target() is b


def test_slow_is_refused_by_the_selection_rate_limit(probe, clock, old_proxy):
    a, _ = old_proxy(), old_proxy()
    probe.answers = {a: 0.5}
    put(min_switch_seconds=0)
    probe.calls.clear()
    view = slow()
    assert "selection rate limited" in view["reason"]
    assert target() is a and not probe.calls


@pytest.mark.parametrize("change", ["remove", "suspend", "egress", "flip"])
def test_route_refuses_an_exit_that_changed(probe, clock, old_proxy, change):
    a = old_proxy()
    put()
    clock.now += 100
    if change == "remove":
        del state.pool[a.key]
    elif change == "suspend":
        a.ok = False
    elif change == "egress":
        a.egress = "198.51.100.250"
    else:
        a.egress_flip = clock.now
    lease = state.leases["s"]
    assert leases.route("s") == ("refuse", None)
    assert lease.urgent and lease.kicked_at == clock.now
    assert (lease.state, lease.target, lease.generation) == ("active", a, 1)  # route does not switch
    lease.urgent = False
    assert leases.route("s") == ("refuse", None) and not lease.urgent  # not marked on every request
    clock.now += 60
    leases.route("s")
    assert lease.urgent


def test_route_takes_a_suspended_proxy_from_the_reserve(probe, clock, old_proxy):
    a = old_proxy()
    put()
    a.ok = False
    state.reserve[a.key] = state.pool.pop(a.key)
    assert leases.route("s") == ("proxy", a)


@pytest.mark.parametrize("change", ["down", "egress"])
def test_route_refuses_an_upstream_that_changed(probe, clock, make_upstream, change):
    u = make_upstream()
    put(upstreams=["vpn-a"])
    if change == "down":
        u.up = False
    else:
        u.egress = "192.0.2.99"
    assert leases.route("s") == ("refuse", None) and state.leases["s"].urgent


def test_due_only_round_takes_marked_leases_alone(probe, clock, old_proxy):
    old_proxy()
    put("a")
    put("b")
    probe.calls.clear()
    leases.kick(state.leases["b"])
    asyncio.run(leases.recheck_leases(due_only=True))
    assert len(probe.calls) == 1 and not state.leases["b"].urgent


def test_loop_retries_a_deferred_switch_without_waiting_for_a_round(probe, old_proxy, monkeypatch):
    monkeypatch.setattr(leases, "LEASE_MIN_SELECT_INTERVAL", 0.05)
    a, b = old_proxy(), old_proxy()
    probe.answers = {a: 0.5, b: 2.0}

    async def run():
        await leases.put("s", {"probe_url": URL, "on_loss": "switch"})
        task = asyncio.create_task(leases.lease_loop())
        await asyncio.sleep(0)
        del state.pool[a.key]
        leases.kick()
        await asyncio.sleep(0.01)
        assert state.leases["s"].retry
        await asyncio.sleep(0.15)
        task.cancel()

    asyncio.run(run())
    assert target() is b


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


def test_ttl_zero_never_expires(ports, probe, clock, old_proxy):
    old_proxy()
    view = put(ttl=0, port=True)
    assert (view["ttl"], view["expires"], view["port"]) == (0, None, 8090)
    clock.now += 10**9
    recheck()
    assert leases.port_holder(8090) == "s" and leases.route("s")[0] != "none"
    view = leases.get("s")
    assert (view["ttl"], view["expires"]) == (0, None)
    assert [x.name for x in status.lease_snapshot()] == ["s"]
    assert [x["expires"] for x in json.loads(status.status_json())["leases"]] == [None]
    assert leases.delete("s")["port"] == 8090
    assert not state.leases and not state.port_leases


def test_put_replaces_a_ttl_of_zero(probe, clock, old_proxy):
    old_proxy()
    put(ttl=0)
    assert put(ttl=100)["expires"] == clock.now + 100
    clock.now += 100
    assert leases.get("s") is None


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


def test_reported_exits_are_not_given_again_while_others_pass(probe, clock, old_proxy, monkeypatch):
    monkeypatch.setattr(leases, "LEASE_CANDIDATES", 2)
    a, b, c, d = (old_proxy(score=s) for s in (1.0, 2.0, 3.0, 4.0))
    probe.answers = {a: 0.1, b: 0.2, c: 0.3, d: 0.4}
    put(min_switch_seconds=0, max_switches_per_day=1000, ttl=0)
    taken = [target()]
    for _ in range(5):
        clock.now += 60
        slow()
        taken.append(target())
    assert taken == [a, b, c, d, a, b]  # all reported: the one reported longest ago comes back

    clock.now += leases.LEASE_SLOW_SECONDS
    slow()
    assert target() is a  # forgotten: the fastest wins again


def test_a_reported_exit_is_not_preferred_after_a_loss(probe, clock, old_proxy):
    a, b, c = old_proxy(), old_proxy(), old_proxy()
    probe.answers = {a: 0.1, b: 0.5, c: 0.9}
    put(min_switch_seconds=0, ttl=0)
    clock.now += 60
    slow()
    assert target() is b
    probe.answers[b] = None
    recheck()
    recheck()
    clock.now += 60
    put(min_switch_seconds=0, ttl=0, prefer_egress=a.egress)
    assert target() is c


@pytest.mark.parametrize("limit", [0, 1000])
def test_a_reported_exit_is_taken_back_when_nothing_else_will_do(probe, clock, old_proxy, monkeypatch, limit):
    monkeypatch.setattr(leases, "LEASE_CANDIDATES", 2)
    a = old_proxy()
    params = {"min_switch_seconds": 0, "max_switches_per_day": limit, "ttl": 0}
    put(**params)
    others = [old_proxy() for _ in range(3)]
    probe.answers = {p: None for p in others}
    clock.now += 60
    assert "not switched" in slow()["reason"] and target() is a
    probe.answers[a] = None
    recheck()
    recheck()
    assert state.leases["s"].state == "lost"
    probe.answers[a] = 0.5
    clock.now += 60
    assert put(**params)["state"] == "active" and target() is a


def test_another_reported_exit_is_probed_past_the_limit_on_candidates(probe, clock, old_proxy, monkeypatch):
    monkeypatch.setattr(leases, "LEASE_CANDIDATES", 2)
    a, b = old_proxy(score=0.1), old_proxy(score=0.2)
    probe.answers = {a: 0.1, b: 0.2}
    put(min_switch_seconds=0, ttl=0)
    clock.now += 60
    slow()
    assert target() is b
    probe.answers.update({old_proxy(): None for _ in range(3)})
    clock.now += 60
    slow()
    assert target() is a


def test_a_refused_report_is_not_remembered(probe, clock, old_proxy):
    old_proxy()
    put(min_switch_seconds=600)
    slow()
    assert state.leases["s"].reported == {}


def test_reports_can_be_turned_off(probe, clock, old_proxy, monkeypatch):
    monkeypatch.setattr(leases, "LEASE_SLOW_SECONDS", 0)
    a, b, c = old_proxy(), old_proxy(), old_proxy()
    probe.answers = {a: 0.1, b: 0.2, c: 0.3}
    put(min_switch_seconds=0, ttl=0)
    for expected in (b, a):
        clock.now += 60
        slow()
        assert target() is expected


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


def on_upstream(old_proxy, make_upstream, probe, **params):
    """A lease that left by the upstream although a proxy passes too: (the proxy, the upstream)."""
    p, u = old_proxy(), make_upstream()
    probe.answers = {p: 2.0}
    put(upstreams=["vpn-a"], **params)
    assert leases.route("s") == ("upstream", u)
    probe.calls.clear()
    return p, u


def test_put_without_the_upstream_of_the_exit_selects_again(probe, clock, old_proxy, make_upstream):
    p, u = on_upstream(old_proxy, make_upstream, probe)
    clock.now += 100
    view = put(upstreams=[])
    assert (view["state"], view["via"], view["exit"], view["generation"]) == ("active", "proxy", p.egress, 2)
    assert view["switches_today"] == 1 and probe.calls == [p]
    assert leases.route("s") == ("proxy", p)


@pytest.mark.parametrize("on_loss", ["refuse", "switch"])
def test_a_disallowed_upstream_carries_nothing_until_the_selection(probe, clock, old_proxy, make_upstream, on_loss):
    p, u = on_upstream(old_proxy, make_upstream, probe, on_loss=on_loss)
    view = put(upstreams=[], on_loss=on_loss)
    assert view["reason"].startswith("selection rate limited")
    assert leases.route("s") == ("refuse", None) and not probe.calls
    clock.now += 100
    recheck()
    assert u not in probe.calls
    if on_loss == "switch":
        assert leases.route("s") == ("proxy", p)
    else:
        assert leases.get("s")["state"] == "lost" and leases.route("s") == ("refuse", None)


@pytest.mark.parametrize("why, state_after", [("nothing passes", "unavailable"), ("switch limit", "lost")])
def test_a_disallowed_upstream_is_not_kept_without_another_exit(probe, clock, old_proxy, make_upstream, why,
                                                                state_after):
    p, u = on_upstream(old_proxy, make_upstream, probe)
    clock.now += 100
    params = {"upstreams": []}
    if why == "switch limit":
        params["max_switches_per_day"] = 0
    else:
        probe.answers = {p: None}
    assert put(**params)["state"] == state_after
    assert leases.route("s") == ("refuse", None) and u not in probe.calls


def test_put_with_other_upstreams_keeps_a_proxy_exit(probe, clock, old_proxy, make_upstream):
    p = old_proxy()
    make_upstream()
    probe.answers = {p: 0.1}
    put(upstreams=["vpn-a"])
    clock.now += 100
    probe.calls.clear()
    view = put(upstreams=[])
    assert (view["generation"], probe.calls, leases.route("s")) == (1, [], ("proxy", p))


@pytest.mark.parametrize("listed", ["vpn-a", "vpn-a.example.com:1080"])
def test_put_naming_the_upstream_either_way_keeps_it(probe, clock, old_proxy, make_upstream, listed):
    p, u = on_upstream(old_proxy, make_upstream, probe)
    clock.now += 100
    assert put(upstreams=[listed])["generation"] == 1
    assert leases.route("s") == ("upstream", u) and not probe.calls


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
        "probe_url": [URL], "prefer_egress": "", "upstreams": [], "prefer_upstream_margin": 0.0,
        "min_switch_seconds": 1800, "max_switches_per_day": 4, "on_loss": "refuse", "ttl": 3600,
        "wants_port": False,
    }


@pytest.mark.parametrize("params", [
    {"probe_url": None}, {"probe_url": 5}, {"probe_url": "http://target.example/"},
    {"prefer_egress": "example.com"}, {"prefer_egress": 1}, {"upstreams": "vpn-a"}, {"upstreams": [1]},
    {"prefer_upstream_margin": -1}, {"prefer_upstream_margin": float("nan")}, {"prefer_upstream_margin": "1"},
    {"min_switch_seconds": 1.5}, {"min_switch_seconds": True}, {"max_switches_per_day": -1},
    {"on_loss": "retry"}, {"ttl": -1}, {"ttl": 59}, {"ttl": False}, {"ttl": 0.0}, {"ttl": "0"}, {"ttl": 86401}, {"ttl": 10**400}, {"surprise": 1},
])
def test_bad_params(probe, params):
    with pytest.raises(ValueError):
        leases.parse_params({"probe_url": URL, **params})


@pytest.mark.parametrize("params", [{}, {"probe_url": ""}])
def test_without_probe_url_the_exit_is_probed_against_check_url(probe, clock, old_proxy, monkeypatch, params):
    monkeypatch.setattr(leases, "CHECK_URL", "https://check.example/trace")
    a = old_proxy()
    view = asyncio.run(leases.put("s", params))
    assert view["state"] == "active" and state.leases["s"].probe_url == []
    assert probe.urls == [(a, "https://check.example/trace")]
    monkeypatch.setattr(leases, "CHECK_URL", "https://check.example/other")  # read when probing, not kept in the lease
    recheck()
    assert probe.urls[-1] == (a, "https://check.example/other")


def test_probe_url_can_be_set_and_dropped(probe, clock, old_proxy, monkeypatch):
    monkeypatch.setattr(leases, "CHECK_URL", "https://check.example/trace")
    a = old_proxy()
    asyncio.run(leases.put("s", {}))
    for url, probed in ((URL, URL), ("", "https://check.example/trace")):
        clock.now += 60
        probe.urls.clear()
        view = asyncio.run(leases.put("s", {"probe_url": url}))
        assert state.leases["s"].probe_url == ([url] if url else []) and view["generation"] == 1
        assert probe.urls == [(a, probed)]


def test_recheck_uses_check_url_while_a_new_probe_url_is_out_of_reach(probe, clock, old_proxy, monkeypatch):
    monkeypatch.setattr(leases, "CHECK_URL", "https://check.example/trace")
    a = old_proxy()
    asyncio.run(leases.put("s", {}))
    probe.answers[a, URL] = None
    clock.now += 60
    assert put()["reason"] == leases.NO_EXIT
    probe.urls.clear()
    recheck()
    assert probe.urls == [(a, "https://check.example/trace")]


def test_params_must_be_an_object(probe):
    with pytest.raises(ValueError):
        leases.parse_params([URL])


@pytest.fixture
def budget(monkeypatch):
    def limit(n):
        monkeypatch.setattr(leases, "LEASE_MAX_PROBES_PER_MINUTE", n)

    return limit


def test_probe_budget_skips_rechecks_without_losing_the_exit(probe, clock, old_proxy, budget):
    proxy = old_proxy()
    budget(1)
    put()
    probe.answers[proxy] = None
    for _ in range(leases.LEASE_LOSS_FAILS + 1):
        recheck()
    lease = state.leases["s"]
    assert (lease.state, lease.target, lease.fails, len(probe.calls)) == ("active", proxy, 0, 1)
    assert state.stats["lease_probes"] == 1
    assert state.stats["lease_probes_skipped"] == leases.LEASE_LOSS_FAILS + 1
    clock.now += 60
    recheck()
    assert (len(probe.calls), lease.fails) == (2, 1)


def test_probe_budget_probes_the_previous_exit_then_the_preferred_first(
        probe, clock, old_proxy, make_upstream, budget):
    preferred, previous = old_proxy(score=2.0), make_upstream()
    old_proxy(score=0.1)
    put(upstreams=[previous.name])
    lease = state.leases["s"]
    lease.exit_id, lease.prefer_egress = previous.egress, preferred.egress
    lease.state, lease.target = "unavailable", None
    for allowed, expected in ((1, [previous]), (2, [previous, preferred])):
        clock.now += 60
        probe.calls.clear()
        budget(allowed)
        asyncio.run(leases._select(lease))
        assert probe.calls == expected


def test_probe_budget_exhausted_leaves_a_new_lease_as_it_is(probe, clock, old_proxy, budget):
    old_proxy()
    budget(1)
    put("first")
    view = put()
    assert (view["state"], view["reason"]) == ("unavailable", "probe budget exhausted")
    assert state.leases["s"].selected_at == 0 and len(probe.calls) == 1
    clock.now += 60
    assert put()["state"] == "active"  # nothing was selected, so no selection interval to wait for


def test_probe_budget_exhausted_keeps_the_exit_on_put_and_slow(probe, clock, old_proxy, budget):
    proxy = old_proxy()
    old_proxy()
    budget(2)
    put(min_switch_seconds=0)
    clock.now += leases.LEASE_MIN_SELECT_INTERVAL
    budget(1)
    state.probe_times.append(clock.now)
    view = put(probe_url=URL + "2", min_switch_seconds=0)
    assert (view["state"], view["reason"], target()) == ("active", "probe budget exhausted", proxy)
    assert state.leases["s"].selected_url == [URL]
    assert slow()["reason"] == "not switched: probe budget exhausted"
    assert target() is proxy and len(probe.calls) == 2


def test_probe_budget_defers_the_switch_after_a_loss(probe, clock, old_proxy, budget):
    proxy, spare = old_proxy(score=0.1), old_proxy(score=5.0)
    probe.answers[spare] = 2.0
    budget(2)
    put(on_loss="switch")
    lease = state.leases["s"]
    clock.now += leases.LEASE_MIN_SELECT_INTERVAL
    state.probe_times.extend([clock.now - 10] * 2)
    del state.pool[proxy.key]
    recheck()
    assert (lease.state, lease.target) == ("lost", None)
    assert lease.reason == "proxy left the pool; switch deferred: probe budget exhausted"
    assert leases._retry_at(lease) == clock.now + 50  # not at once: the lease loop must not spin
    clock.now += 50
    asyncio.run(leases.recheck_leases(due_only=True))
    assert (lease.state, lease.target) == ("active", spare)


def test_no_probe_cap(probe, clock, old_proxy, budget):
    old_proxy()
    budget(0)
    put()
    for _ in range(5):
        recheck()
    assert len(probe.calls) == 6 and not state.probe_times


# --- lease ports handed out on request ("port": true) ---------------------------------------------


@pytest.fixture
def ports(monkeypatch):
    monkeypatch.setattr(leases, "LEASE_PORT_RANGE", (8090, 8091))


def test_a_port_is_given_only_on_request_and_kept(ports, probe, old_proxy):
    old_proxy()

    assert put("plain")["port"] is None and state.port_leases == {}
    assert put("a", port=True)["port"] == 8090
    assert put("b", port=True)["port"] == 8091
    leases.delete("a")
    assert put("b", port=True)["port"] == 8091  # kept although a lower one is free
    assert leases.get("b")["port"] == 8091
    assert state.port_leases == {8091: "b"}


@pytest.mark.parametrize("params", [{}, {"port": False}], ids=["left out", "false"])
def test_a_put_without_the_port_frees_it(ports, probe, old_proxy, params):
    old_proxy()
    put("a", port=True)

    assert put("a", **params)["port"] is None
    assert state.port_leases == {} and leases.port_holder(8090) is None


@pytest.mark.parametrize("end", ["delete", "expiry on a connection", "expiry in a round", "expiry before a put"])
def test_the_end_of_a_lease_frees_its_port(ports, probe, clock, old_proxy, end):
    old_proxy()
    put("a", port=True, ttl=60)
    put("b", port=True, ttl=600)
    assert leases.port_holder(8090) == "a"

    if end == "delete":
        assert leases.delete("a")["port"] == 8090  # the last view
    else:
        clock.now += 61
    if end == "expiry on a connection":
        assert leases.port_holder(8090) is None
    elif end == "expiry in a round":
        recheck()

    if end != "expiry before a put":
        assert state.port_leases == {8091: "b"}
    assert put("c", port=True)["port"] == 8090


def test_a_lease_that_expired_meanwhile_takes_no_port(ports, probe, clock, old_proxy):
    old_proxy()
    put("a", ttl=60)
    lease = state.leases["a"]
    lease.wants_port = True
    clock.now += 61

    leases._set_port(lease)

    assert lease.port is None and state.port_leases == {} and "a" not in state.leases


def test_without_a_free_port_the_lease_works_and_gets_one_later(ports, probe, old_proxy):
    old_proxy()
    put("a", port=True)
    put("b", port=True)

    view = put("c", port=True)

    assert (view["state"], view["port"], view["reason"]) == ("active", None, "no free lease port")
    assert leases.get("c")["reason"] == "no free lease port"
    leases.delete("a")
    view = put("c", port=True)
    assert (view["port"], view["reason"]) == (8090, "")


def test_no_free_port_is_added_to_another_reason(ports, probe):
    put("a", port=True)
    put("b", port=True)

    assert put("c", port=True)["reason"] == "no exit passed the probe; no free lease port"


def test_without_a_range_there_is_no_port_and_no_reason(probe, old_proxy):
    old_proxy()

    view = put("a", port=True)

    assert (view["state"], view["port"], view["reason"]) == ("active", None, "")


@pytest.mark.parametrize("value", [None, 0, 1, "true", 8090, []])
def test_port_must_be_a_boolean(probe, value):
    with pytest.raises(ValueError, match="port must be true or false"):
        put("a", port=value)
    assert not state.leases


# --- several probe URLs: an exit must reach every one of them -------------------------------------

SECOND = "https://mirror.example/ping"
THIRD = "https://third.example/ping"


@pytest.mark.parametrize("value, urls", [
    (URL, [URL]), ([URL], [URL]), ([SECOND, URL, SECOND], [SECOND, URL]), ("", []), ([], []),
    ([URL, SECOND, THIRD, URL + "4", URL + "5"], [URL, SECOND, THIRD, URL + "4", URL + "5"]),
])
def test_probe_url_is_kept_as_a_list(probe, value, urls):
    assert leases.parse_params({"probe_url": value})["probe_url"] == urls


@pytest.mark.parametrize("value, message", [
    ([URL] * 6, "at most 5"), ([URL, 5], "URL or a list"), ([URL, None], "URL or a list"), ([[URL]], "URL or a list"),
    ({URL: 1}, "URL or a list"), (None, "URL or a list"), (0, "URL or a list"), (False, "URL or a list"),
    ([""], "https"), ([URL, "http://target.example/"], "https"),
])
def test_bad_probe_url_lists(probe, value, message):
    with pytest.raises(ValueError, match=message):
        leases.parse_params({"probe_url": value})


def test_a_candidate_must_reach_every_url(probe, clock, old_proxy):
    partial, full = old_proxy(score=0.1), old_proxy(score=5.0)
    probe.answers = {(partial, URL): 0.1, (partial, SECOND): None, full: 2.0}
    assert put(probe_url=[URL, SECOND])["state"] == "active" and target() is full
    assert sorted(u for t, u in probe.urls if t is partial) == sorted([URL, SECOND])


def test_the_slowest_url_is_the_latency_of_a_candidate(probe, clock, old_proxy):
    uneven, even = old_proxy(), old_proxy()
    probe.answers = {(uneven, URL): 0.1, (uneven, SECOND): 3.0, even: 1.0}
    view = put(probe_url=[URL, SECOND])
    assert target() is even and view["latency"] == 1.0
    del state.pool[even.key]
    state.leases.clear()
    assert put(probe_url=[URL, SECOND])["latency"] == 3.0


@pytest.mark.parametrize("margin, via", [(0.5, "proxy"), (2.0, "upstream")])
def test_upstream_margin_compares_the_slowest_urls(probe, clock, old_proxy, make_upstream, margin, via):
    proxy, up = old_proxy(), make_upstream()
    probe.answers = {proxy: 1.0, (up, URL): 0.1, (up, SECOND): 2.5}
    assert put(probe_url=[URL, SECOND], upstreams=[up.name], prefer_upstream_margin=margin)["via"] == via


def test_urls_of_a_candidate_are_probed_in_parallel(probe, clock, old_proxy):
    old_proxy()

    async def run():
        probe.gate = asyncio.Event()
        task = asyncio.create_task(leases.put("s", {"probe_url": [URL, SECOND]}))
        for _ in range(10):
            await asyncio.sleep(0)
        assert [u for _, u in probe.urls] == [URL, SECOND]
        probe.gate.set()
        return await task

    assert asyncio.run(run())["state"] == "active"


def test_recheck_loses_the_exit_when_one_url_fails(probe, clock, old_proxy):
    a, b = old_proxy(score=0.1), old_proxy(score=5.0)
    put(probe_url=[URL, SECOND], on_loss="switch")
    assert target() is a
    probe.answers[a, SECOND] = None
    lease = state.leases["s"]
    clock.now += leases.LEASE_MIN_SELECT_INTERVAL
    for fails in range(1, leases.LEASE_LOSS_FAILS):
        recheck()
        assert (lease.target, lease.fails) == (a, fails)
    recheck()
    assert (lease.state, lease.target) == ("active", b)


@pytest.mark.parametrize("reaches, kept", [(True, True), (False, False)])
def test_a_new_list_keeps_an_exit_that_passes_all_of_it(probe, clock, old_proxy, reaches, kept):
    a = old_proxy(score=0.1)
    put()
    b = old_proxy(score=5.0)
    if not reaches:
        probe.answers[a, SECOND] = None
    clock.now += 60
    probe.urls.clear()
    view = put(probe_url=[URL, SECOND])
    assert target() is (a if kept else b) and view["generation"] == (1 if kept else 2)
    assert state.leases["s"].selected_url == [URL, SECOND]
    if kept:
        assert probe.urls == [(a, URL), (a, SECOND)]


def test_an_unchanged_list_is_not_probed_again(probe, clock, old_proxy):
    old_proxy()
    put(probe_url=[URL, SECOND])
    clock.now += 60
    probe.calls.clear()
    put(probe_url=[URL, SECOND, URL])  # the duplicate is dropped
    assert not probe.calls


def test_probe_budget_counts_every_url(probe, clock, old_proxy, budget):
    first, _ = old_proxy(score=0.1), old_proxy(score=5.0)
    budget(3)
    put(probe_url=[URL, SECOND])
    assert target() is first and [t for t, _ in probe.urls] == [first, first]  # no half-checked candidate
    assert (state.stats["lease_probes"], state.stats["lease_probes_skipped"]) == (2, 2)
    recheck()  # one probe is free, a check needs two: skipped, not failed
    assert (len(probe.calls), state.leases["s"].fails) == (2, 0)
    assert leases._budget_free_at([URL, SECOND]) == clock.now + 60 and leases._budget_free_at([URL]) == 0


def test_a_deferred_switch_waits_for_budget_for_every_url(probe, clock, old_proxy, budget):
    proxy, spare = old_proxy(score=0.1), old_proxy(score=5.0)
    probe.answers[spare] = 2.0
    budget(4)
    put(probe_url=[URL, SECOND], on_loss="switch")
    lease = state.leases["s"]
    clock.now += leases.LEASE_MIN_SELECT_INTERVAL
    state.probe_times.clear()
    state.probe_times.extend([clock.now - 20, clock.now - 10, clock.now - 5])
    del state.pool[proxy.key]
    recheck()
    assert lease.retry and leases._retry_at(lease) == clock.now + 40  # one slot is free, the check needs two
    clock.now += 40
    asyncio.run(leases.recheck_leases(due_only=True))
    assert (lease.state, lease.target) == ("active", spare)


def test_a_cap_below_the_number_of_urls_still_lets_a_lease_be_probed(probe, clock, old_proxy, budget):
    old_proxy()
    old_proxy()
    budget(1)
    assert put(probe_url=[URL, SECOND])["state"] == "active" and len(probe.calls) == 2
    recheck()
    assert len(probe.calls) == 2 and leases._budget_free_at([URL, SECOND]) == clock.now + 60
    clock.now += 60
    recheck()
    assert len(probe.calls) == 4
