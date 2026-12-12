import time

from conftest import FakeUpstream

from proxy_pool import faults, pool, state


def reserved(make_proxy, **kwargs):
    p = make_proxy(in_pool=False, **kwargs)
    state.reserve[p.key] = p
    return p


def test_trim_reserve_forgets_proxies_that_no_longer_belong(make_proxy):
    keep = reserved(make_proxy)
    back_in_pool = reserved(make_proxy)
    state.pool[back_in_pool.key] = back_in_pool
    banned = reserved(make_proxy)
    state.banned[f"{banned.host}:{banned.port}"] = time.time() + 60
    reserved(make_proxy).last_ok = time.time() - pool.RESERVE_TTL - 1
    reserved(make_proxy).check_fails = pool.RECHECK_DROP + pool.RESERVE_FAILS

    pool.trim_reserve()

    assert list(state.reserve) == [keep.key]


def test_trim_reserve_keeps_the_best_up_to_the_limit(make_proxy, monkeypatch):
    monkeypatch.setattr(pool, "RESERVE_MAX", 2)
    failing = reserved(make_proxy, score=0.1)
    failing.check_fails = 1
    slow = reserved(make_proxy, score=0.9)
    fast = reserved(make_proxy, score=0.2)

    pool.trim_reserve()

    assert set(state.reserve) == {fast.key, slow.key}


def test_drop_counts_after_two_good_probes(make_proxy):
    p = make_proxy()
    u = FakeUpstream()
    faults.note_drop(p, u, u.downs)
    assert u.kicks == 1
    assert state.stats["drops"] == 1

    u.gen = 1
    faults.settle_drops(u)
    assert p.rel == 1.0
    assert len(state.pending_drops) == 1

    u.gen = 2
    faults.settle_drops(u)
    assert p.rel < 1
    assert p.fails == 0
    assert state.pending_drops == []


def test_drop_is_forgiven_when_the_upstream_failed(make_proxy):
    p = make_proxy()
    u = FakeUpstream()
    faults.note_drop(p, u, u.downs)
    u.downs += 1
    u.gen = 2

    faults.settle_drops(u)

    assert p.rel == 1.0
    assert state.pending_drops == []


def test_burst_of_drops_is_blamed_on_the_upstream(make_proxy):
    u = FakeUpstream()
    proxies = [make_proxy() for _ in range(faults.DROP_BURST)]
    for p in proxies:
        faults.note_fault(p, u, u.downs, suspend=True)
    u.gen = 2

    faults.settle_drops(u)

    assert [(p.rel, p.fails) for p in proxies] == [(1.0, 0)] * len(proxies)
    assert state.pending_drops == []


def test_deferred_suspect_is_counted_in_fails(make_proxy):
    p = make_proxy()
    u = FakeUpstream()
    faults.note_fault(p, u, u.downs, suspend=True)
    u.gen = 2

    faults.settle_drops(u)

    assert p.fails == 1
    assert p.rel < 1


def test_fault_without_an_upstream_counts_at_once(make_proxy):
    p = make_proxy()

    faults.note_fault(p, None, 0)

    assert p.rel < 1
    assert state.pending_drops == []
