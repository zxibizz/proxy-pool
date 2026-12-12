import asyncio
import collections
import random
import re
import ssl
import time

from .config import (
    CANDIDATE_CONNECT_TIMEOUT, CHECK, CHECK_CONCURRENCY, CHECK_EXPECT, CHECK_TIMEOUT, MAX_LATENCY,
    MITM_BAN_SECONDS, TLS, TLS_CHECK_HOSTS, TLS_CHECK_RECENT, UPSTREAM_PROBE_SECONDS,
)
from .dial import dial
from .errors import Dead, Slow, UpstreamDown
from .state import background, banned, confirming, domain_state, pool, recent_hosts, reserve, stats, verified
from .upstream import UPSTREAMS, pick_upstream
from .util import close, ip_literal, log


# --- checks -------------------------------------------------------------------------------------


def addr(p):
    return f"{p.host}:{p.port}"


def is_banned(p):
    return banned.get(addr(p), 0) > time.time()


def ban(p, host, why):
    """The proxy forged a certificate: remove and ban it under all schemes (http/socks share one address)."""
    in_pool = any(addr(q) == addr(p) for q in list(pool.values()))
    if not is_banned(p):
        stats["mitm_total"] += 1
        if in_pool:  # candidates that never made it into the pool are only counted: hundreds per refresh
            stats["mitm_in_pool"] += 1
            log(f"mitm: {p.key} forged the certificate of {host} ({why}), banned for {MITM_BAN_SECONDS // 3600} h")
    banned[addr(p)] = time.time() + MITM_BAN_SECONDS
    p.ok = False
    for k in [k for k, q in pool.items() if addr(q) == addr(p)]:
        pool[k].ok = False
        del pool[k]
    for k in [k for k, q in reserve.items() if addr(q) == addr(p)]:
        del reserve[k]


def norm(host):
    """Host name for certificate checks: lowercase, without the trailing dot (name verification fails with it)."""
    return host.rstrip(".").lower()


def note_host(host):
    """A domain clients connect to: the most frequent ones are added to pool rechecks (not candidate checks)."""
    host = norm(host)
    if not host or ip_literal(host) is not None:
        return
    e = recent_hosts.setdefault(host, [0, 0.0])
    e[0] += 1
    e[1] = time.time()
    if len(recent_hosts) > 2000:
        for h in sorted(recent_hosts, key=lambda h: recent_hosts[h][1])[:1000]:
            del recent_hosts[h]


def client_hosts():
    """Most frequent client domains in the last hour, except those whose certificate is broken by itself."""
    now, snap = time.time(), dict(list(recent_hosts.items()))
    fresh = [h for h, (_, t) in snap.items() if now - t < 3600
             and not (h in domain_state and not domain_state[h][0] and now - domain_state[h][1] < 600)]
    return sorted(fresh, key=lambda h: -snap[h][0])[:TLS_CHECK_RECENT]


def tls_check_hosts(candidate=False):
    """Candidates get the fixed list only: client domains are not exposed to tens of thousands of unknown proxies."""
    return TLS_CHECK_HOSTS if candidate else list(dict.fromkeys(TLS_CHECK_HOSTS + client_hosts()))


async def tls_verify(p, host, port=443, u=None):
    """TLS handshake only, through p, verifying the certificate: 'ok', 'mitm' or 'error' (timeout, drop, refusal)."""
    w = None
    try:
        async with asyncio.timeout(CHECK_TIMEOUT):
            _, w = await dial(p, host, port, CHECK_TIMEOUT, u=u)
            await w.start_tls(TLS, server_hostname=host)
        return "ok"
    except ssl.SSLCertVerificationError:
        return "mitm"
    except Exception:
        return "error"
    finally:
        close(w)


async def domain_good(host, suspect):
    """Is the domain's certificate genuine: TLS through 1-2 other live proxies with different egress IPs. True if
    any of them got a valid certificate, so suspect forged it. False if it is broken for all (the domain's fault)
    or there is no one to check with: no ban then. Cached for 10 min; concurrent callers share one check."""
    st = domain_state.get(host)
    if st and time.time() - st[1] < 600:
        return st[0]
    if host in confirming:
        return await asyncio.shield(confirming[host])
    fut = asyncio.get_running_loop().create_future()
    confirming[host] = fut
    good, evidence = False, False
    try:
        mine = suspect.egress or suspect.host
        refs, seen = [], {mine}
        for q in sorted((q for q in list(pool.values()) if q.ok and addr(q) != addr(suspect)), key=lambda q: q.latency or 99):
            if (q.egress or q.host) not in seen:
                seen.add(q.egress or q.host)
                refs.append(q)
            if len(refs) == 2:
                break
        for q in refs:
            r = await tls_verify(q, host)
            if r == "ok":
                good = True
                break
            evidence = evidence or r == "mitm"
        if good or evidence:  # "nobody answered" is not cached
            domain_state[host] = (good, time.time())
        return good
    finally:
        confirming.pop(host, None)
        fut.set_result(good)


async def confirm_and_ban(p, host, why):
    if await domain_good(host, p):
        ban(p, host, why)
        return True
    return False


def verify_later(p, host, port):
    """The client dropped TLS right after the server replied (as happens when it rejects the certificate):
    check this proxy on this domain. At most once per 10 min per proxy-domain pair."""
    host = norm(host)
    k = (p.key, host)
    if time.monotonic() - verified.get(k, -1e9) < 600 or len(background) >= 50:
        return
    verified[k] = time.monotonic()

    async def run():
        stats["suspect_checks"] += 1
        if await tls_verify(p, host, port) == "mitm":
            await confirm_and_ban(p, host, "client aborted the handshake")

    t = asyncio.create_task(run())
    background.add(t)
    t.add_done_callback(background.discard)


async def check(p, reasons=None, candidate=False, deferred=None, u=None):
    """A full CHECK_URL request through p (and upstream u) with TLS verification. True if it passed, False if not,
    None if undecided: the upstream failed, not the proxy's fault."""
    if UPSTREAMS and u is None:
        u = pick_upstream()
        if u is None:
            return None
    t0 = time.monotonic()
    downs = u.downs if u else 0  # if the VPN drops during the check, a failure does not count
    passes = p.passes  # if it passes another check while a deferred failure is pending, the failure does not count
    writer = None
    try:
        # No point waiting longer than MAX_LATENCY for a candidate: it would be rejected anyway
        budget = min(CHECK_TIMEOUT, MAX_LATENCY + 0.5) if candidate else CHECK_TIMEOUT
        async with asyncio.timeout(budget):
            reader, writer = await dial(p, CHECK.hostname, CHECK.port or 443, budget,
                                        connect_timeout=CANDIDATE_CONNECT_TIMEOUT if candidate else None, u=u)
            await writer.start_tls(TLS, server_hostname=CHECK.hostname)
            ttfb = time.monotonic() - t0  # tunnel + server reply to ClientHello, same as for clients (tunnel)
            path = CHECK.path or "/"
            if CHECK.query:
                path += "?" + CHECK.query
            writer.write(f"GET {path} HTTP/1.1\r\nHost: {CHECK.hostname}\r\nUser-Agent: Mozilla/5.0\r\n"
                         f"Accept: */*\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
            data = b""
            while len(data) < 65536:
                chunk = await reader.read(8192)
                if not chunk:
                    break
                data += chunk
                # The whole line: the value after CHECK_EXPECT may be split between two reads
                i = data.find(CHECK_EXPECT.encode())
                if i >= 0 and b"\n" in data[i + len(CHECK_EXPECT.encode()):]:
                    break
        head = data.split(b"\r\n", 1)[0]
        if b" 200" not in head or CHECK_EXPECT.encode() not in data:
            raise Dead(f"bad check reply {head[:60]!r}")
        m = re.search(rb"\bip=([0-9a-f.:]+)", data)
        egress = m.group(1).decode() if m else ""
        if p.egress and egress and egress != p.egress:
            p.egress_flip = time.time()
        p.egress = egress
        latency = time.monotonic() - t0
        if latency > MAX_LATENCY:
            raise Dead(f"slow {latency:.1f}s")
        close(writer)
        writer = None
        hosts = tls_check_hosts(candidate)
        if hosts:
            host = random.choice(hosts)
            if await tls_verify(p, host, u=u) == "mitm" and await confirm_and_ban(p, host, "health check"):
                raise Dead("mitm")
        p.good(latency, ttfb if u is None or downs == u.downs else None)
        stats["check_ok"] += 1
        if u:
            u.counts["check_ok"] += 1
        return True
    except UpstreamDown:  # the VPN is down: not the proxy's fault, leave its state alone
        return None
    except ssl.SSLCertVerificationError:
        p.check_fails += 1
        p.ok = False
        stats["check_fail"] += 1
        if u:
            u.counts["check_fail"] += 1
        if reasons is not None:
            reasons["mitm"] = reasons.get("mitm", 0) + 1
        close(writer)
        writer = None
        await confirm_and_ban(p, CHECK.hostname, "health check")
        return False
    except Exception as e:
        if u and (not u.up or downs != u.downs):  # coincided with this VPN upstream going down
            return None
        k = (f"{e.__class__.__name__}: {str(e).split(':')[0]}" if isinstance(e, (Dead, Slow)) else e.__class__.__name__)[:40]
        if u:
            u.counts["check_fail"] += 1
        if deferred is not None and u:  # settle_deferred decides after the next probes of this upstream
            deferred.append((p, k, u, downs, passes))
            u.kick()
        else:
            check_failed(p, k, reasons)
        return False
    finally:
        close(writer)


def check_failed(p, k, reasons):
    p.check_fails += 1
    p.ok = False
    p.observe(False)
    stats["check_fail"] += 1
    if reasons is not None:
        reasons[k] = reasons.get(k, 0) + 1


async def settle_deferred(deferred, reasons, what="recheck"):
    """Recheck failures via an upstream count only if a later probe of that upstream passed with no drop in between.
    Otherwise a hung tunnel may have caused them. A proxy that has since passed another check (refresh and recheck
    run concurrently) is not penalized either."""
    if not deferred:
        return

    async def wait_probes(u):
        g = u.gen
        u.kick()
        kicked = False
        try:
            async with asyncio.timeout(UPSTREAM_PROBE_SECONDS * 3 + 15):
                while u.gen < g + 2:  # the second probe is guaranteed to have started after the last failure
                    await asyncio.sleep(0.5)
                    if u.gen == g + 1 and not kicked:
                        u.kick()
                        kicked = True
            return True
        except asyncio.TimeoutError:
            return False

    ups = list(dict.fromkeys(u for _, _, u, _, _ in deferred))
    passed = dict(zip(ups, await asyncio.gather(*(wait_probes(u) for u in ups))))
    for u in ups:
        if not passed[u]:
            n = sum(1 for _, _, x, _, _ in deferred if x is u)
            log(f"{what}: {n} failures via {u.name} not counted, no upstream probe passed")
    for p, k, u, downs, passes in deferred:
        if passed[u] and downs == u.downs and u.up and p.passes == passes:
            check_failed(p, k, reasons)


async def check_many(proxies, add=False, reasons=None):
    """Checks a list: each upstream gets CHECK_CONCURRENCY workers (without upstreams, as many direct ones) sharing
    one queue, so a faster upstream takes more. Workers of a downed upstream wait, the others carry on.
    A check broken by an upstream failure is retried up to twice (via any live upstream)."""
    queue = collections.deque(proxies)
    retried: dict[str, int] = {}
    inflight = 0

    # Candidates (add) pay nothing for failing; failed pool and reserve rechecks via an upstream are deferred
    deferred = [] if UPSTREAMS else None

    async def one(p, u):
        if add and pool.get(p.key) is p:  # a reserve proxy already brought back by recheck, which is checking it
            return True
        from_reserve = p.key in reserve and reserve[p.key] is p
        if from_reserve:
            stats["reserve_checked"] += 1
        d = deferred if not add or from_reserve else None
        r = await check(p, reasons, candidate=add and not from_reserve, deferred=d, u=u)
        if r and (add or from_reserve) and p.key not in pool and not is_banned(p):
            pool[p.key] = p
            if reserve.pop(p.key, None) is not None:
                stats["reserve_revived"] += 1
        if r is None and retried.get(p.key, 0) < 2:
            retried[p.key] = retried.get(p.key, 0) + 1
            queue.append(p)
        return r

    async def worker(u):
        nonlocal inflight
        while queue or inflight:  # while others are checking, a retry may still refill the queue
            if not queue or (u is not None and not u.up):  # VPN down: wait, penalize no one
                await asyncio.sleep(1)
                continue
            p = queue.popleft()
            inflight += 1
            if u:
                u.checks += 1
            try:
                r = await one(p, u)
            finally:
                inflight -= 1
                if u:
                    u.checks -= 1
            if r is None and u is not None and u.up:
                # The upstream failed and no probe has settled it yet (connection refused is instant): take no new
                # work until a probe passes or marks it down, or workers would drain the whole queue in seconds
                g = u.gen
                u.kick()
                try:
                    async with asyncio.timeout(UPSTREAM_PROBE_SECONDS * 2 + 15):
                        while u.up and u.gen == g:
                            await asyncio.sleep(0.5)
                except TimeoutError:
                    pass

    await asyncio.gather(*(worker(u) for u in (UPSTREAMS or [None]) for _ in range(CHECK_CONCURRENCY)))
    if deferred:
        await settle_deferred(deferred, reasons, "refresh" if add else "recheck")
