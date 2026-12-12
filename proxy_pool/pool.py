import asyncio
import time

from .checker import check_many, is_banned
from .config import (
    RECHECK_DROP, RECHECK_SECONDS, RESERVE_BATCH, RESERVE_BELOW, RESERVE_FAILS, RESERVE_MAX,
    RESERVE_MIN_PASSES, RESERVE_TTL, STICKY_TTL,
)
from .state import fail_reasons, host_ttfb, pool, reserve, stats, sticky, verified
from .util import log


async def recheck_loop():
    while True:
        if not stats["restoring"]:  # proxies restored from STATE_FILE are checked at once
            await asyncio.sleep(RECHECK_SECONDS)
        try:
            fail_reasons.clear()
            t0 = time.monotonic()
            # Few alive: check the best of the reserve first (shares the recheck semaphore, so no extra connections)
            low = alive() < RESERVE_BELOW
            batch = [p for p in reserve_order() if not is_banned(p)][:RESERVE_BATCH] if low else []
            revived = stats["reserve_revived"]
            await check_many(batch + list(pool.values()), reasons=fail_reasons)
            for k in [k for k, p in pool.items() if p.check_fails >= RECHECK_DROP]:
                p = pool.pop(k)
                if p.passes >= RESERVE_MIN_PASSES or p.served:
                    reserve[k] = p
            trim_reserve()
            now = time.monotonic()
            for s in [s for s, (_, t) in sticky.items() if now - t > STICKY_TTL]:
                del sticky[s]
            for k in [k for k, t in verified.items() if now - t > 600]:
                del verified[k]
            top = ", ".join(f"{k} {v}" for k, v in sorted(fail_reasons.items(), key=lambda x: -x[1])[:5])
            res = f"; reserve {len(reserve)}" + (f", checked {len(batch)}, revived {stats['reserve_revived'] - revived}"
                                                if low else "")
            log(f"recheck {time.monotonic() - t0:.0f}s: pool {alive()} alive of {len(pool)}{res}; fails: {top or '-'}")
        except Exception as e:
            log(f"recheck error: {e!r}")
        finally:
            stats["restoring"] = 0


def alive():
    return sum(1 for p in pool.values() if p.ok)


def reserve_order():
    """Reserve in recheck order: fewest failures while in reserve first, then best score."""
    return sorted(list(reserve.values()), key=lambda p: (p.check_fails, p.score))


def trim_reserve():
    now = time.time()
    for k in [k for k, p in reserve.items() if k in pool or is_banned(p) or now - p.last_ok > RESERVE_TTL
              or p.check_fails >= RECHECK_DROP + RESERVE_FAILS]:
        del reserve[k]
    if len(reserve) > RESERVE_MAX:
        for p in reserve_order()[RESERVE_MAX:]:
            del reserve[p.key]


def host_excess(host, p, sample):
    """How much slower than expected a client request through p was answered. Expected is p's latency in checks
    plus the site's own delay: an EWMA of (response time minus proxy latency) over all proxies for this host, so a
    slow or distant site does not hurt the score of the proxies used to reach it. First request to a host: 0."""
    d = sample - p.base
    e = host_ttfb.get(host)
    if e is None:
        if len(host_ttfb) >= 2000:
            for h in sorted(host_ttfb, key=lambda h: host_ttfb[h][1])[:1000]:
                del host_ttfb[h]
        host_ttfb[host] = [d, time.time(), 1]
        return 0.0
    excess = d - e[0]
    e[2] += 1
    e[0] += max(0.1, 1 / e[2]) * (d - e[0])  # mean of first 10: one slow reply must not set the baseline
    e[1] = time.time()
    return excess
