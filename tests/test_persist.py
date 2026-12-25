"""STATE_FILE: what is saved and restored, the file itself, and restored leases waiting for their exit."""

import asyncio
import json
import math
import os
import signal
import stat
import subprocess
import sys
import time

import pytest

from proxy_pool import leases, persist, pool, state
from tests.test_leases import URL, clock, make_upstream, old_proxy, probe, put, recheck, slow  # noqa: F401


SECOND = "https://mirror.example/ping"


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "state.json")


def restart(path):
    """Save, forget everything, load: what a restart of the process does."""
    assert persist.save(path)
    state.pool.clear()
    state.reserve.clear()
    state.banned.clear()
    state.leases.clear()
    state.port_leases.clear()
    state.probe_times.clear()
    assert persist.load(path)


def checked(*proxies):
    """The restored proxies pass the first check."""
    for p in proxies:
        state.pool[p.key].ok = True
    state.stats["restoring"] = 0


def lease(name="s"):
    return state.leases[name]


def test_round_trip(path, probe, old_proxy):  # noqa: F811
    p = old_proxy(rel=0.9, egress_flip=123.5, latency=0.7)
    p.cx, p.passes, p.served, p.fails, p.check_fails = -0.25, 12, 3, 2, 1
    banned_until = time.time() + 100
    state.banned.update({"192.0.2.9:80": banned_until, "192.0.2.10:80": time.time() - 1})
    put("s", prefer_egress=p.egress, ttl=900, on_loss="switch", max_switches_per_day=7)
    before = lease()
    before.switches = [time.time() - 10]
    before.generation = 5
    before.reported = {"192.0.2.77": time.time() - 20}
    restart(path)

    q = state.pool[p.key]
    for key in persist.PROXY_FIELDS:
        assert getattr(q, key) == getattr(p, key), key
    assert (q.ok, q.fails, q.check_fails) == (False, 0, 0)
    assert state.banned == {"192.0.2.9:80": banned_until}
    after = lease()
    assert after is not before and after.target is q and after.state == "verifying"
    for key in persist.LEASE_PARAMS + persist.LEASE_REPORTED + persist.LEASE_STATE:
        if key not in ("state", "reason"):
            assert getattr(after, key) == getattr(before, key), key
    assert state.stats["restoring"] == 1


def test_a_file_without_reported_exits_is_read(path, probe, old_proxy):  # noqa: F811
    old_proxy()
    put()
    persist.save(path)
    with open(path) as f:
        data = json.load(f)
    del data["leases"][0]["reported"]
    with open(path, "w") as f:
        json.dump(data, f)
    state.leases.clear()
    assert persist.load(path)
    assert lease().reported == {} and lease().state == "verifying"


def test_a_restored_exit_must_reach_every_url(path, probe, old_proxy):  # noqa: F811
    p = old_proxy()
    put(probe_url=[URL, SECOND])
    restart(path)
    assert lease().probe_url == lease().selected_url == [URL, SECOND]
    checked(p)
    probe.answers[state.pool[p.key], SECOND] = None
    probe.urls.clear()
    recheck()
    assert (lease().state, lease().fails) == ("verifying", 1)
    assert [u for _, u in probe.urls] == [URL, SECOND]


@pytest.mark.parametrize("stored, urls", [(URL, [URL]), ("", [])])
def test_a_file_with_a_single_probe_url_loads(path, probe, old_proxy, stored, urls):  # noqa: F811
    old_proxy()
    put()
    persist.save(path)
    with open(path) as f:
        data = json.load(f)
    data["leases"][0].update(probe_url=stored, selected_url=stored)
    with open(path, "w") as f:
        json.dump(data, f)
    state.leases.clear()
    assert persist.load(path)
    assert lease().probe_url == lease().selected_url == urls


def test_round_trip_without_probe_url(path, probe, old_proxy, monkeypatch):  # noqa: F811
    monkeypatch.setattr(leases, "CHECK_URL", "https://check.example/trace")
    p = old_proxy()
    asyncio.run(leases.put("s", {}))
    restart(path)
    assert (lease().probe_url, lease().selected_url, lease().state) == ([], [], "verifying")
    probe.urls.clear()
    checked(p)
    recheck()
    assert lease().state == "active"
    assert probe.urls == [(state.pool[p.key], "https://check.example/trace")]


def test_file_is_private_and_replaced_atomically(path, tmp_path, make_proxy, monkeypatch, capsys):
    make_proxy()
    old = os.umask(0)
    try:
        assert persist.save(path)
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    with open(path) as f:
        saved = f.read()
    assert json.loads(saved)["version"] == 1

    def fail(source, target):
        raise OSError("disk full")

    make_proxy()
    monkeypatch.setattr(persist.os, "replace", fail)
    assert not persist.save(path)
    assert "disk full" in capsys.readouterr().out
    with open(path) as f:
        assert f.read() == saved
    assert os.listdir(tmp_path) == ["state.json"]


def test_missing_directory_only_logs(tmp_path, capsys):
    assert not persist.save(str(tmp_path / "none" / "state.json"))
    assert "cannot write" in capsys.readouterr().out


def test_periodic_save_does_not_overtake_a_later_one(path, make_proxy, monkeypatch):
    make_proxy()
    monkeypatch.setattr(persist, "STATE_SAVE_SECONDS", 0.01)

    async def run():
        task = asyncio.create_task(persist.save_loop(path))
        async with asyncio.timeout(5):
            while not os.path.exists(path):
                await asyncio.sleep(0.01)
        task.cancel()

    asyncio.run(run())
    older = next(persist._numbers), persist._snapshot()
    make_proxy()
    assert persist.save(path) and persist._write(path, *older)
    with open(path) as f:
        assert len(json.load(f)["proxies"]) == 2


def test_leftovers_of_cut_off_writes_are_removed(path, tmp_path):
    others = ["state.json.bak.tmp", "other.json.abcd1234.tmp", "state.json.abcd1234"]
    for name in others + ["state.json.abcd_123.tmp", "state.json.zzzzzzzz.tmp"]:
        (tmp_path / name).write_text("x")
    assert not persist.load(path)
    assert sorted(os.listdir(tmp_path)) == sorted(others)


def test_lifetimes_and_the_number_of_leases_are_bounded(path, probe, old_proxy, monkeypatch, capsys):  # noqa: F811
    old_proxy()
    for name, ttl in (("short", 600), ("long", 3000), ("middle", 1200)):
        put(name, ttl=ttl)
    state.leases["long"].expires += 10**9
    monkeypatch.setattr(persist, "MAX_SESSIONS", 2)
    restart(path)
    assert sorted(state.leases) == ["long", "middle"]
    assert lease("long").expires <= time.time() + persist.LEASE_TTL_MAX
    assert "dropped: short" in capsys.readouterr().out


def test_no_file_is_silent(path, capsys):
    assert not persist.load(path)
    assert capsys.readouterr().out == ""


def _damaged(data, change):
    if change == "junk":
        return "{not json"
    if change == "nan":
        data["proxies"][0]["rel"] = float("nan")
    elif change == "version":
        data["version"] = 2
    elif change == "extra top":
        data["token"] = "x"
    elif change == "extra lease field":
        data["leases"][0]["token"] = "x"
    elif change == "missing proxy field":
        del data["proxies"][0]["rel"]
    elif change == "port":
        data["proxies"][0]["port"] = "80"
    elif change == "probe_url":
        data["leases"][0]["probe_url"] = "http://target.example/"
    elif change == "selected_url":
        data["leases"][0]["selected_url"] = ["http://target.example/"]
    elif change == "state":
        data["leases"][0]["state"] = "deleted"
    elif change == "not an object":
        data = []
    elif change == "twice":
        data["leases"] *= 2
    elif change == "half a port":
        del data["leases"][0]["port"]
    elif change == "lease port type":
        data["leases"][0].update(wants_port=True, port="8090")
    elif change == "wants_port type":
        data["leases"][0]["wants_port"] = 1
    elif change == "port not asked for":
        data["leases"][0]["port"] = 8090
    return json.dumps(data)


@pytest.mark.parametrize("change", ["junk", "nan", "version", "extra top", "extra lease field", "missing proxy field",
                                    "port", "probe_url", "selected_url", "state", "not an object", "twice",
                                    "half a port", "lease port type", "wants_port type", "port not asked for"])
def test_damaged_file_starts_empty(path, probe, old_proxy, capsys, change):  # noqa: F811
    old_proxy()
    put()
    persist.save(path)
    with open(path) as f:
        data = json.load(f)
    with open(path, "w") as f:
        f.write(_damaged(data, change))
    state.pool.clear()
    state.leases.clear()
    assert not persist.load(path)
    assert not state.pool and not state.leases and not state.stats["restoring"]
    assert "ignoring" in capsys.readouterr().out


def test_expired_lease_is_dropped(path, probe, old_proxy):  # noqa: F811
    old_proxy()
    put()
    put("t")
    persist.save(path)
    with open(path) as f:
        data = json.load(f)
    data["leases"][0]["expires"] = time.time() - 1
    with open(path, "w") as f:
        json.dump(data, f)
    state.leases.clear()
    assert persist.load(path)
    assert list(state.leases) == ["t"]


def test_a_lease_that_never_expires_is_restored(path, probe, clock, old_proxy, monkeypatch):  # noqa: F811
    p = old_proxy()
    put(ttl=0)
    clock.now += 10**9
    monkeypatch.setattr(persist, "LEASE_TTL_MAX", 600)
    restart(path)
    with open(path, encoding="utf-8") as f:
        assert json.load(f)["leases"][0]["expires"] is None
    assert (lease().ttl, lease().expires, lease().target.key, lease().state) == (0, math.inf, p.key, "verifying")
    assert leases.get("s")["expires"] is None


@pytest.mark.parametrize("first, second", [(0, 3600), (3600, 0)])
def test_queued_puts_leave_ttl_and_expiry_consistent(path, probe, clock, old_proxy, first, second):  # noqa: F811
    old_proxy()
    put(ttl=600)

    async def run():
        async with lease().lock:
            puts = []
            for ttl in (first, second):
                puts.append(asyncio.ensure_future(leases.put("s", {"ttl": ttl, "probe_url": URL})))
                await asyncio.sleep(0)
                leases.get("s")
        await asyncio.gather(*puts)

    asyncio.run(run())
    expires = clock.now + second if second else math.inf
    assert (lease().ttl, lease().expires) == (second, expires)
    restart(path)
    assert (lease().ttl, lease().expires) == (second, expires)


@pytest.mark.parametrize("expires", [math.inf, math.nan])
def test_a_lease_with_a_broken_expiry_does_not_stop_the_save(path, probe, old_proxy, expires):  # noqa: F811
    old_proxy()
    put("bad")
    put("good")
    put("forever", ttl=0)
    lease("bad").expires = expires
    lease("forever").expires = expires
    restart(path)
    assert set(state.leases) == {"good", "forever"} and lease("forever").expires == math.inf


def test_config_changes_do_not_reject_the_file(path, probe, make_upstream, monkeypatch):  # noqa: F811
    u = make_upstream()
    put(upstreams=["vpn-a"], ttl=7200)
    persist.save(path)
    monkeypatch.setattr(persist.upstream_mod, "UPSTREAMS", [])
    monkeypatch.setattr(persist, "LEASE_TTL_MAX", 600)
    monkeypatch.setattr(leases, "LEASE_TTL_MAX", 600)
    state.leases.clear()
    assert persist.load(path)
    assert (lease().ttl, lease().upstreams, lease().target) == (600, ["vpn-a"], None)
    recheck()
    assert (lease().state, u.name) == ("lost", "vpn-a")


def test_restored_proxies_are_out_of_rotation_and_keep_their_age(path, probe, old_proxy):  # noqa: F811
    p = old_proxy()
    restart(path)
    q = state.pool[p.key]
    assert not q.ok and q.added == p.added and pool.alive() == 0
    put()
    assert not probe.calls
    checked(q)
    put("t")
    assert probe.calls == [q]  # old enough for a lease right away


def test_first_recheck_does_not_wait(path, make_proxy, monkeypatch):
    p = make_proxy()
    restart(path)

    async def check_many(proxies, **kwargs):
        for q in proxies:
            q.ok = True

    async def run():
        task = asyncio.create_task(pool.recheck_loop())
        await asyncio.sleep(0.05)
        task.cancel()

    monkeypatch.setattr(pool, "check_many", check_many)
    asyncio.run(run())
    assert state.pool[p.key].ok and not state.stats["restoring"]


def test_lease_exits_are_checked_first_and_one_in_reserve_is_saved(path, probe, old_proxy):  # noqa: F811
    old_proxy()
    spare = old_proxy(score=0.1)
    put()
    state.reserve[spare.key] = state.pool.pop(spare.key)
    assert lease().target is spare
    restart(path)
    assert next(iter(state.pool)) == spare.key and lease().target.key == spare.key


def test_verifying_refuses_until_the_exit_is_checked(path, probe, old_proxy):  # noqa: F811
    p = old_proxy()
    put()
    generation = lease().generation
    restart(path)
    probe.calls.clear()
    assert leases.route("s") == ("refuse", None)
    assert leases.get("s")["state"] == "verifying"
    assert slow()["reason"] == "not switched: the lease is verifying its exit"
    recheck()
    assert not probe.calls and lease().state == "verifying"
    checked(p)
    recheck()
    q = state.pool[p.key]
    assert probe.calls == [q] and leases.route("s") == ("proxy", q)
    view = leases.get("s")
    assert (view["state"], view["generation"], view["exit"], view["reason"]) == ("active", generation, p.egress, "")
    assert view["switches_today"] == 0


def assert_lost_or_switched(on_loss, other):
    if on_loss == "refuse":
        assert (lease().state, lease().target) == ("lost", None)
        assert leases.route("s") == ("refuse", None)
    else:
        assert lease().state == "active" and lease().target is state.pool[other.key]
        assert lease().generation == 2


def restored_exit(path, probe, old_proxy, clock, on_loss="refuse"):  # noqa: F811
    """A lease on the slower of two proxies, restarted long enough after its selection: (its proxy, the other one)."""
    p, other = old_proxy(score=0.1), old_proxy()
    probe.answers = {p: 0.1}
    put(on_loss=on_loss)
    assert lease().target is p
    clock.now += 100
    restart(path)
    probe.calls.clear()
    probe.answers = {}
    return state.pool[p.key], other


@pytest.mark.parametrize("on_loss", ["refuse", "switch"])
@pytest.mark.parametrize("change", ["egress", "flip", "egress and check", "gone"])
def test_exit_not_confirmed(path, probe, old_proxy, clock, on_loss, change):  # noqa: F811
    q, other = restored_exit(path, probe, old_proxy, clock, on_loss)
    checked(q, other)
    if change.startswith("egress"):
        q.egress = "192.0.2.50"
        if change == "egress and check":
            q.ok, q.check_fails = False, 1
    elif change == "flip":
        q.egress_flip = clock.now
    else:
        del state.pool[q.key]
    recheck()
    assert_lost_or_switched(on_loss, other)


@pytest.mark.parametrize("on_loss", ["refuse", "switch"])
def test_a_failed_check_is_waited_out(path, probe, old_proxy, clock, on_loss):  # noqa: F811
    q, other = restored_exit(path, probe, old_proxy, clock, on_loss)
    checked(other)
    q.check_fails = 1
    recheck()
    clock.now += leases.RECHECK_SECONDS
    recheck()
    assert lease().state == "verifying" and lease().target is q and not probe.calls
    checked(q)
    recheck()
    assert (lease().state, lease().target, lease().generation) == ("active", q, 1)


@pytest.mark.parametrize("on_loss", ["refuse", "switch"])
def test_an_exit_not_seen_in_time_is_lost(path, probe, old_proxy, clock, on_loss):  # noqa: F811
    q, other = restored_exit(path, probe, old_proxy, clock, on_loss)
    recheck()
    clock.now += 10 * leases.RECHECK_SECONDS  # the first check round may take any time: no limit until it ends
    recheck()
    assert lease().state == "verifying"
    checked(other)
    q.check_fails = 2
    recheck()
    clock.now += leases.RECHECK_SECONDS + leases.CHECK_TIMEOUT - 1
    recheck()
    assert lease().state == "verifying"
    clock.now += 2
    recheck()
    assert_lost_or_switched(on_loss, other)


@pytest.mark.parametrize("on_loss", ["refuse", "switch"])
@pytest.mark.parametrize("second", [1.0, None])
def test_one_failed_probe_is_not_a_loss(path, probe, old_proxy, clock, on_loss, second):  # noqa: F811
    q, other = restored_exit(path, probe, old_proxy, clock, on_loss)
    checked(q, other)
    probe.answers = {q: None}
    recheck()
    put(on_loss=on_loss)  # neither probes again right away
    recheck()
    assert probe.calls == [q] and lease().state == "verifying" and lease().target is q
    clock.now += leases.LEASE_MIN_SELECT_INTERVAL
    probe.answers = {q: second}
    recheck()
    if second:
        assert (lease().state, lease().target, lease().generation, lease().fails) == ("active", q, 1, 0)
    else:
        assert_lost_or_switched(on_loss, other)


def test_switch_waits_for_the_restored_pool(path, probe, old_proxy, clock):  # noqa: F811
    q, other = restored_exit(path, probe, old_proxy, clock, "switch")
    q.egress = "192.0.2.50"
    recheck()
    assert put(on_loss="switch")["state"] == "verifying" and leases.route("s") == ("refuse", None)
    checked(other)
    clock.now += 2
    recheck()
    assert lease().target is state.pool[other.key]


def test_put_keeps_an_exit_not_checked_yet(path, probe, old_proxy, clock):  # noqa: F811
    q, other = restored_exit(path, probe, old_proxy, clock)
    for others_checked in (False, True):
        if others_checked:
            checked(other)
        view = put(prefer_egress=other.egress)
        assert (view["state"], view["reason"]) == ("verifying", "verifying the restored exit, retry later")
        assert lease().target is q and not probe.calls
    checked(q)
    view = put()
    assert (view["state"], view["generation"], view["exit"]) == ("active", 1, q.egress)
    assert probe.calls == [q]


def test_put_selects_after_a_loss_only_once_the_pool_is_checked(path, probe, old_proxy, clock):  # noqa: F811
    q, other = restored_exit(path, probe, old_proxy, clock)
    del state.pool[q.key]
    for _ in range(2):
        view = put()
        assert (view["state"], view["reason"]) == ("lost", "the restored pool is being checked, retry later")
    assert not probe.calls
    checked(other)
    assert put()["state"] == "active" and lease().target is state.pool[other.key]


def test_put_on_a_lost_restored_exit_selects(path, probe, old_proxy, clock):  # noqa: F811
    q, fast = restored_exit(path, probe, old_proxy, clock)
    preferred = old_proxy()
    checked(fast, preferred)
    q.egress = "192.0.2.50"
    view = put(prefer_egress=preferred.egress)
    assert view["state"] == "active" and lease().target is preferred
    assert view["generation"] == 2


def test_verification_obeys_the_probe_budget(path, probe, old_proxy, clock, monkeypatch):  # noqa: F811
    p = old_proxy()
    put()
    restart(path)
    checked(p)
    monkeypatch.setattr(leases, "LEASE_MAX_PROBES_PER_MINUTE", 1)
    state.probe_times.append(clock.now)
    probe.calls.clear()
    recheck()
    assert not probe.calls and lease().state == "verifying" and lease().verify_at == clock.now + 60


def test_verifying_survives_a_second_restart(path, probe, old_proxy):  # noqa: F811
    p = old_proxy()
    put()
    restart(path)
    restart(path)
    assert lease().state == "verifying" and lease().target is state.pool[p.key]


@pytest.mark.parametrize("egress, result", [("192.0.2.1", "active"), ("192.0.2.77", "lost")])
def test_upstream_exit(path, probe, make_upstream, egress, result):  # noqa: F811
    u = make_upstream()
    u.gen = 1
    put(upstreams=["vpn-a"])
    restart(path)
    assert lease().target is u
    u.up, u.gen, u.egress = False, 0, ""  # not probed yet after the start
    recheck()
    assert lease().state == "verifying"
    u.up, u.gen, u.egress = True, 1, egress
    recheck()
    assert lease().state == result


def test_upstream_without_a_known_egress_is_no_loss(path, probe, make_upstream):  # noqa: F811
    u = make_upstream()
    put(upstreams=["vpn-a"])
    restart(path)
    u.gen, u.egress = 1, ""  # CHECK_URL tells no address
    recheck()
    assert lease().state == "active" and lease().target is u


def test_upstream_down_after_the_start(path, probe, make_upstream):  # noqa: F811
    u = make_upstream()
    put(upstreams=["vpn-a"])
    restart(path)
    u.up, u.down_total = False, 1
    recheck()
    assert lease().state == "lost"


@pytest.mark.parametrize("on_loss", ["refuse", "switch"])
def test_a_restored_upstream_no_longer_allowed_is_not_verified(path, probe, old_proxy, make_upstream,  # noqa: F811
                                                               clock, on_loss):  # noqa: F811
    p, u = old_proxy(), make_upstream()
    u.gen = 1
    probe.answers = {p: 2.0}
    put(upstreams=["vpn-a"], on_loss=on_loss)
    assert lease().target is u
    lease().upstreams = []
    clock.now += 100
    restart(path)
    probe.calls.clear()
    assert leases.route("s") == ("refuse", None)
    checked(state.pool[p.key])
    recheck()
    assert u not in probe.calls
    if on_loss == "refuse":
        assert (lease().state, lease().target) == ("lost", None)
        assert leases.route("s") == ("refuse", None)
    else:
        assert leases.route("s") == ("proxy", state.pool[p.key]) and lease().generation == 2


def test_lease_loop_verifies_without_waiting_for_a_round(path, probe, old_proxy):  # noqa: F811
    p = old_proxy()
    put()
    restart(path)

    async def run():
        task = asyncio.create_task(leases.lease_loop())
        await asyncio.sleep(0.05)
        assert lease().state == "verifying"
        checked(p)
        async with asyncio.timeout(5):
            while lease().state != "active":
                await asyncio.sleep(0.05)
        task.cancel()

    asyncio.run(run())


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
def test_a_signal_saves_and_exits(tmp_path, signum):
    sources = tmp_path / "sources.txt"
    sources.write_text("")
    saved = tmp_path / "state.json"
    env = os.environ | {"SOURCES_FILE": str(sources), "UPSTREAMS": "", "UPSTREAM": "", "LISTEN_PORT": "0",
                        "METRICS_PORT": "0", "STATE_FILE": str(saved), "STATE_SAVE_SECONDS": "3600"}
    process = subprocess.Popen([sys.executable, "-u", "-m", "proxy_pool"], env=env, cwd=tmp_path,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        assert "start:" in process.stdout.readline()
        process.stdout.readline()  # the empty source list has been read: the loop is running
        assert not saved.exists()
        process.send_signal(signum)
        output = process.communicate(timeout=10)[0]
    finally:
        process.kill()
    assert process.returncode == 0, output
    assert json.loads(saved.read_text())["version"] == 1


def two_port_leases(monkeypatch, old_proxy):  # noqa: F811
    """"a" has given up 8090, so that "b" holds 8091, not the lowest of the range."""
    monkeypatch.setattr(leases, "LEASE_PORT_RANGE", (8090, 8091))
    old_proxy()
    put("a", port=True)
    put("b", port=True)
    put("a")


def test_a_lease_keeps_its_port_over_a_restart(path, probe, old_proxy, monkeypatch):  # noqa: F811
    two_port_leases(monkeypatch, old_proxy)
    restart(path)

    assert (lease("b").port, lease("b").wants_port) == (8091, True)
    assert (lease("a").port, lease("a").wants_port) == (None, False)
    assert state.port_leases == {8091: "b"} and leases.port_holder(8091) == "b"


@pytest.mark.parametrize("new_range, port", [((9000, 9001), 9000), ((), None)], ids=["moved", "off"])
def test_a_port_outside_the_new_range_is_replaced(path, probe, old_proxy, monkeypatch, new_range, port):  # noqa: F811
    two_port_leases(monkeypatch, old_proxy)
    monkeypatch.setattr(leases, "LEASE_PORT_RANGE", new_range)
    restart(path)

    assert (lease("b").port, lease("b").wants_port) == (port, True)
    assert state.port_leases == ({port: "b"} if port else {})


def test_a_new_number_never_takes_a_saved_one(path, probe, old_proxy, monkeypatch):  # noqa: F811
    monkeypatch.setattr(leases, "LEASE_PORT_RANGE", (8090, 8091))
    old_proxy()
    put("outside", port=True)  # 8090, gone from the new range
    put("inside", port=True)  # 8091, the lowest of the new one
    monkeypatch.setattr(leases, "LEASE_PORT_RANGE", (8091, 8092))
    restart(path)

    assert state.port_leases == {8091: "inside", 8092: "outside"}


def test_a_file_without_lease_ports_loads(path, probe, old_proxy, monkeypatch):  # noqa: F811
    monkeypatch.setattr(leases, "LEASE_PORT_RANGE", (8090,))
    old_proxy()
    put()
    persist.save(path)
    with open(path) as f:
        data = json.load(f)
    del data["leases"][0]["port"], data["leases"][0]["wants_port"]
    with open(path, "w") as f:
        json.dump(data, f)
    state.leases.clear()

    assert persist.load(path)
    assert (lease().port, lease().wants_port) == (None, False) and state.port_leases == {}
