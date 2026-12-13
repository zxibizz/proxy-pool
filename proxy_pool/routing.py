import asyncio
import math
import random
import time

from . import leases
from .checker import norm, verify_later
from .config import (DIAL_ATTEMPTS, DIAL_TIMEOUT, FIRST_BYTE_TIMEOUT, HEDGE_DELAY, IDLE_TIMEOUT, PICK_TOP_MIN,
                     PICK_TOP_SHARE)
from .dial import dial, open_upstream
from .errors import Dead, LeaseRefused, Refused, Slow, UpstreamDown
from .faults import note_drop, note_fault, suspend_fail
from .pool import alive, host_excess
from .state import pool, stats, sticky
from .upstream import UPSTREAMS, pick_upstream
from .util import close, ip_literal


# --- picking a proxy and connecting through the pool --------------------------------------------

def pick(exclude, session=None):
    if session and session in sticky:
        p = pool.get(sticky[session][0])
        if p and p.ok and p.key not in exclude:
            return p
    # Many listed addresses reach the internet through the same IP. For each egress IP take the proxy with the best
    # score, rank the egress IPs by it and pick at random from the top share (PICK_TOP_SHARE, at least PICK_TOP_MIN
    # of them). The rest are a fallback, reached once the better ones have been tried in this request.
    groups: dict[str, tuple] = {}
    used = {pool[k].egress for k in exclude if k in pool and pool[k].egress}
    for p in list(pool.values()):
        if p.ok and p.key not in exclude:
            g = p.egress or p.host
            if g in used:
                continue
            s = p.score
            best = groups.get(g)
            if best is None or s < best[0]:
                groups[g] = (s, p)
    if not groups:  # every egress IP has been tried: take any remaining proxy
        rest = [p for p in list(pool.values()) if p.ok and p.key not in exclude]
        return min(rest, key=lambda p: p.score) if rest else None
    ranked = sorted(groups.values(), key=lambda x: x[0])
    n = max(PICK_TOP_MIN, math.ceil(len(ranked) * PICK_TOP_SHARE))
    return random.choice(ranked[:n])[1]


def top_keys():
    """Proxies that pick currently chooses from (the best proxy of each egress IP in the top share), for /status."""
    groups: dict[str, tuple] = {}
    for p in list(pool.values()):
        if p.ok:
            s, g = p.score, p.egress or p.host
            if g not in groups or s < groups[g][0]:
                groups[g] = (s, p.key)
    ranked = sorted(groups.values())
    return {k for _, k in ranked[:max(PICK_TOP_MIN, math.ceil(len(ranked) * PICK_TOP_SHARE))]}


def penalize(p):
    p.observe(False)
    suspend_fail(p)


class Attempt:
    """State of a single client request: proxies tried (at most DIAL_ATTEMPTS in total) and "suspects" that did not
    reply in time; they are penalized only if the request succeeds through another proxy."""

    def __init__(self, lease_only=False):
        self.lease_only = lease_only  # a lease port or the password "lease": the exit of the lease or a refusal
        self.tried = set()
        self.suspects = []  # (proxy, when, upstream, its downs when the tunnel was opened)
        self.skip = set()  # upstreams that failed to open a connection in this request
        self.u = None  # upstream of the current tunnel (holds u.conns until release)
        self.downs = 0  # u.downs when the current tunnel opened; if it dropped since, timing and failures don't count
        self.dial_time = 0.0  # how long opening the tunnel through the last successful proxy took
        self.leased = False  # a lease chose the exit: this request never goes anywhere else

    def hold(self, u):
        self.release()
        self.u = u
        if u:
            u.conns += 1
            self.downs = u.downs

    def release(self):
        if self.u:
            self.u.conns -= 1
            self.u = None

    def suspect(self, p, u, downs):
        self.suspects.append((p, time.monotonic(), u, downs))

    def clean(self):
        """The current tunnel's upstream has not dropped since it was opened (or there is no upstream)."""
        return self.u is None or self.downs == self.u.downs

    def succeeded(self):
        if not self.clean():  # the VPN dropped during the request: the suspects may not be to blame
            return
        for p, t, u, downs in self.suspects:
            if u is not None and downs != u.downs:  # their upstream has dropped since: they may not be to blame
                continue
            if u is None or u is self.u:
                # another proxy got through the same upstream, so its tunnel is alive: out of rotation at once;
                # reliability is updated after upstream probes and without bursts
                suspend_fail(p)
                note_fault(p, u, downs, t)
            else:  # succeeded via another upstream, but this one may have hung: apply everything after its probes
                note_fault(p, u, downs, t, suspend=True)


async def connect_via_pool(host, port, session, att):
    """Opens a tunnel to host:port. With att.lease_only, session names a lease and only its exit will do; otherwise
    through the pool, failing over on errors, and session is a sticky session or None. Returns (reader, writer, proxy);
    the proxy is None when a lease exits through an upstream directly."""
    if att.leased:  # asked again after a silent exit: no other exit may carry this request
        leases.kick_name(session)
        raise ConnectionError("the leased exit did not reply")
    if not att.lease_only:
        try:
            # a parallel dial may end up on another exit, which a sticky session must not do
            r, w, p = await dial_through(host, port, att, lambda tried: pick(tried, session),
                                         hedge=HEDGE_DELAY if session is None else 0)
        except ConnectionError:
            if not pool or not alive():
                stats["requests_no_pool"] += 1
            raise
        if session:
            sticky[session] = (p.key, time.monotonic())
        return r, w, p
    via, target = leases.route(session)
    if via in ("none", "refuse"):
        stats["lease_refused"] += 1
        raise LeaseRefused("the lease has no exit")
    att.leased = True
    stats["lease_requests"] += 1
    try:
        if via == "upstream":
            return await dial_upstream(target, host, port, att)
        return await dial_through(host, port, att, lambda tried: None if target.key in tried else target)
    except ConnectionError:
        leases.kick_name(session)
        raise


def close_tunnel(task):
    """Done callback of a dial nobody waits for any more: closes the tunnel if it opened one."""
    if not task.cancelled() and task.exception() is None:
        close(task.result()[1])


async def cancel_dials(tasks):
    """Cancels the dials and waits for them to end; no tunnel of theirs stays open."""
    for task in tasks:
        task.cancel()
        task.add_done_callback(close_tunnel)  # it may have opened before the cancellation reached it
    if tasks:
        await asyncio.wait(tasks)


async def dial_through(host, port, att, choose, hedge=0.0):
    """A tunnel through the proxy that choose(keys already tried) returns, until one opens or there is none left.
    With hedge, a dial still not open after that many seconds gets a second one next to it: from then on two run at
    once, the first tunnel to open wins and the other dial is cancelled, which is not held against its proxy."""
    tried = att.tried
    last = "no live proxies"
    running = {}  # dial task -> (proxy, upstream, its downs at the start, start time, started next to another one)
    width = 1  # dials allowed at once
    won = None  # (reader, writer, proxy, upstream, downs, dial time, started next to another one)
    try:
        try:
            while won is None:
                while len(running) < width and len(tried) < DIAL_ATTEMPTS:
                    u = None
                    if UPSTREAMS:
                        u = pick_upstream(att.skip)
                        if u is None:  # no live VPN upstream, so no proxy can get through: fail right away
                            # upstream failures within this request are already counted
                            if not running and not att.skip:
                                stats["dial_upstream"] += 1
                                last = "no live upstream"
                            break
                    p = choose(tried)
                    if p is None:
                        break
                    tried.add(p.key)
                    if running:
                        stats["dial_hedged"] += 1
                    task = asyncio.create_task(dial(p, host, port, DIAL_TIMEOUT, u=u))
                    running[task] = (p, u, u.downs if u else 0, time.monotonic(), bool(running))
                if not running:
                    raise ConnectionError(last)
                wait = None
                if hedge and width == 1:
                    [(*_, t0, _)] = running.values()
                    wait = max(t0 + hedge - time.monotonic(), 0)
                done, _ = await asyncio.wait(running, timeout=wait, return_when=asyncio.FIRST_COMPLETED)
                if not done:  # the only dial is taking too long: start another one next to it
                    width = 2
                    continue
                for task in [t for t in running if t in done]:  # in the order they started
                    p, u, downs, t0, parallel = running.pop(task)
                    try:
                        r, w = task.result()
                    except UpstreamDown as e:  # this upstream failed to open a connection: same proxy via another one
                        stats["dial_upstream"] += 1
                        u.counts["dial_upstream"] += 1
                        att.skip.add(u)
                        tried.discard(p.key)
                        last = str(e)
                    except Refused as e:
                        stats["dial_refused"] += 1
                        last = f"{p.key}: {e}"
                    except Dead as e:
                        stats["dial_dead"] += 1
                        penalize(p)
                        last = f"{p.key}: {e}"
                    except Slow as e:
                        stats["dial_slow"] += 1
                        att.suspect(p, u, downs)
                        last = f"{p.key}: {e}"
                    else:
                        if won is None:
                            won = r, w, p, u, downs, time.monotonic() - t0, parallel
                        else:  # opened at the same moment as the winner
                            close(w)
        finally:
            await cancel_dials(running)
    except BaseException:
        if won:
            close(won[1])
        raise
    r, w, p, u, downs, dial_time, parallel = won
    stats["dial_ok"] += 1
    stats["dial_hedge_won"] += parallel
    if u:
        u.counts["dial_ok"] += 1
    att.hold(u)
    att.downs = downs
    att.dial_time = dial_time
    p.uses += 1
    return r, w, p


async def dial_upstream(u, host, port, att):
    """A tunnel to host:port through upstream u alone, the exit of a lease. Returns (reader, writer, None)."""
    t0 = time.monotonic()
    downs = u.downs
    try:
        async with asyncio.timeout(DIAL_TIMEOUT):
            r, w = await open_upstream(u, host, port)
    except UpstreamDown as e:
        stats["dial_upstream"] += 1
        u.counts["dial_upstream"] += 1
        raise ConnectionError(str(e))
    except TimeoutError:
        stats["dial_slow"] += 1
        raise ConnectionError(f"upstream {u.name}: connect timeout")
    except OSError as e:
        stats["dial_refused"] += 1
        raise ConnectionError(f"upstream {u.name}: {e}")
    stats["dial_ok"] += 1
    u.counts["dial_ok"] += 1
    att.hold(u)
    att.downs = downs
    att.dial_time = time.monotonic() - t0
    return r, w, None


async def read_first(cr):
    """The client's whole first message: a TLS record (ClientHello) by its length, otherwise whatever arrived."""
    data = await asyncio.wait_for(cr.read(65536), 30)
    if len(data) >= 5 and data[0] == 0x16:
        need = 5 + int.from_bytes(data[3:5], "big")
        while len(data) < need:
            chunk = await asyncio.wait_for(cr.read(65536), 30)
            if not chunk:
                break
            data += chunk
    return data


async def tunnel(cr, cw, host, port, session, ur, uw, p, att):
    """The tunnel is open and the client has been told "success". Sends the client's first message (ClientHello)
    and waits FIRST_BYTE_TIMEOUT for the server's first bytes; with no reply, resends the same ClientHello through
    another proxy (invisible to the client). After that it just relays bytes."""
    try:
        hello = await read_first(cr)
    except Exception:
        hello = b""
    if not hello:
        close(uw)
        return
    while True:
        try:
            t_send = time.monotonic()
            uw.write(hello)
            await uw.drain()
            first = await asyncio.wait_for(ur.read(65536), FIRST_BYTE_TIMEOUT)
            if not first:
                raise ConnectionError("eof before first byte")
            break
        except Exception:
            stats["first_byte_fail"] += 1
            if p is not None:
                att.suspect(p, att.u, att.downs)
            att.release()
            close(uw)
            try:
                ur, uw, p = await connect_via_pool(host, port, session, att)
            except ConnectionError:
                stats["requests_fail"] += 1
                return
            stats["first_byte_retry"] += 1
    # Time to the server's first reply: tunnel setup + ClientHello -> first byte (excluding waiting for the client).
    # The score gets the excess over what is expected for this site; if the VPN dropped meanwhile, time is ignored.
    sample = att.dial_time + time.monotonic() - t_send
    if p is not None:  # no proxy to account for when the lease exits through an upstream
        p.client_ok(host_excess(norm(host), p, sample) if att.clean() else None)
        p.served += 1
        p.fails = 0
    att.succeeded()
    stats["requests_ok"] += 1
    stats["bytes_up"] += len(hello)
    stats["bytes_down"] += len(first)
    cw.write(first)
    box = [0, 0, False, False]  # client and server bytes after ClientHello and first reply; reset by client, server
    t0 = time.monotonic()
    u, downs = att.u, att.downs

    def client_done():
        # The client sent under 100 bytes after ClientHello and left: the handshake never finished (honest TLS goes on
        # with Finished and a request), e.g. the client rejected a forged certificate. Check the proxy on this domain
        # (ban only if the domain's certificate is genuine through another proxy, see domain_good).
        if p is not None and box[0] < 100 and time.monotonic() - t0 < 15 and ip_literal(norm(host)) is None:
            verify_later(p, host, port)

    def server_done():
        # The proxy side finished first: a connection reset, or EOF without a single reply byte although the client
        # had already sent a request, is a drop. It affects reliability after an upstream probe (the VPN may be why).
        if p is not None and (box[3] or (box[1] == 0 and box[0] >= 100)):
            note_drop(p, u, downs)

    await relay(cr, cw, ur, uw, box, client_done, server_done)


async def pipe(reader, writer, counter, box=None, i=0):
    try:
        while True:
            try:
                data = await asyncio.wait_for(reader.read(65536), IDLE_TIMEOUT)
            except ConnectionError:  # reset by the peer (an idle timeout is not a drop)
                if box is not None:
                    box[2 + i] = True
                raise
            if not data:
                break
            stats[counter] += len(data)
            if box is not None:
                box[i] += len(data)
            writer.write(data)
            await asyncio.wait_for(writer.drain(), IDLE_TIMEOUT)
    except Exception:
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except Exception:
            close(writer)


async def relay(cr, cw, ur, uw, box=None, client_done=None, server_done=None):
    """Relays both directions. Once the client closes its side, wait at most 30 s for the server (TLS clients do not
    half-close), so that a third-party proxy that never closes the connection cannot hold it for IDLE_TIMEOUT."""
    up = asyncio.ensure_future(pipe(cr, uw, "bytes_up", box, 0))
    down = asyncio.ensure_future(pipe(ur, cw, "bytes_down", box, 1))
    try:
        done, _ = await asyncio.wait({up, down}, return_when=asyncio.FIRST_COMPLETED)
        if up in done:
            if client_done:
                client_done()
            try:
                await asyncio.wait_for(asyncio.shield(down), 30)
            except asyncio.TimeoutError:
                down.cancel()
        else:
            if server_done:
                server_done()
            await up
    finally:
        for t in (up, down):
            t.cancel()
        close(uw)
        close(cw)
