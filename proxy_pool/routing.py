import asyncio
import math
import random
import time

from .checker import norm, verify_later
from .config import DIAL_ATTEMPTS, DIAL_TIMEOUT, FIRST_BYTE_TIMEOUT, IDLE_TIMEOUT, PICK_TOP_MIN, PICK_TOP_SHARE
from .dial import dial
from .errors import Dead, Refused, Slow, UpstreamDown
from .faults import note_drop, note_fault, suspend_fail
from .pool import alive, host_excess
from .state import pool, stats, sticky
from .upstream import UPSTREAMS, pick_upstream
from .util import close, ip_literal


# --- picking a proxy and connecting through the pool --------------------------------------------

def sticky_key(user, password):
    """Sticky session key: the username, or with password "egress=<IP>" the username plus the pinned egress IP.
    The pin holds without a username too. None: no session."""
    if password.startswith("egress=") and password[7:]:
        return f"{user}#egress={password[7:]}"
    return user or None


def pick(exclude, session=None):
    pin = session.partition("#egress=")[2] if session else ""
    if session and session in sticky:
        p = pool.get(sticky[session][0])
        if p and p.ok and p.key not in exclude and (not pin or (p.egress == pin and p.egress_flip < time.time() - 86400)):
            return p
    if pin:
        # Strict pinning: only proxies with this egress IP. If there is none, refuse: a client that sends account
        # cookies through the session must not silently end up on a different address.
        # A proxy whose egress IP changed within the last day does not qualify: a rotating gateway would exit elsewhere.
        cutoff = time.time() - 86400
        rest = [p for p in list(pool.values())
                if p.ok and p.key not in exclude and p.egress == pin and p.egress_flip < cutoff]
        return min(rest, key=lambda p: p.score) if rest else None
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

    def __init__(self):
        self.tried = set()
        self.suspects = []  # (proxy, when, upstream, its downs when the tunnel was opened)
        self.skip = set()  # upstreams that failed to open a connection in this request
        self.u = None  # upstream of the current tunnel (holds u.conns until release)
        self.downs = 0  # u.downs when the current tunnel opened; if it dropped since, timing and failures don't count
        self.dial_time = 0.0  # how long opening the tunnel through the last successful proxy took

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
    """Opens a tunnel to host:port through the pool, failing over on errors. Returns (reader, writer, proxy)."""
    tried = att.tried
    last = "no live proxies"
    while len(tried) < DIAL_ATTEMPTS:
        u = None
        if UPSTREAMS:
            u = pick_upstream(att.skip)
            if u is None:  # no live VPN upstream, so no proxy can get through: fail right away
                if not att.skip:  # upstream failures within this request are already counted
                    stats["dial_upstream"] += 1
                last = "no live upstream" if not att.skip else last
                break
        p = pick(tried, session)
        if p is None:
            break
        tried.add(p.key)
        t0 = time.monotonic()
        downs = u.downs if u else 0
        try:
            r, w = await dial(p, host, port, DIAL_TIMEOUT, u=u)
        except UpstreamDown as e:  # this upstream failed to open a connection: same proxy via another one
            stats["dial_upstream"] += 1
            u.counts["dial_upstream"] += 1
            att.skip.add(u)
            tried.discard(p.key)
            last = str(e)
            continue
        except Refused as e:
            stats["dial_refused"] += 1
            last = f"{p.key}: {e}"
            continue
        except Dead as e:
            stats["dial_dead"] += 1
            penalize(p)
            last = f"{p.key}: {e}"
            continue
        except Slow as e:
            stats["dial_slow"] += 1
            att.suspect(p, u, downs)
            last = f"{p.key}: {e}"
            continue
        stats["dial_ok"] += 1
        if u:
            u.counts["dial_ok"] += 1
        att.hold(u)
        att.downs = downs
        att.dial_time = time.monotonic() - t0
        p.uses += 1
        if session:
            sticky[session] = (p.key, time.monotonic())
        return r, w, p
    if not pool or not alive():
        stats["requests_no_pool"] += 1
    raise ConnectionError(last)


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
        if box[0] < 100 and time.monotonic() - t0 < 15 and ip_literal(norm(host)) is None:
            verify_later(p, host, port)

    def server_done():
        # The proxy side finished first: a connection reset, or EOF without a single reply byte although the client
        # had already sent a request, is a drop. It affects reliability after an upstream probe (the VPN may be why).
        if box[3] or (box[1] == 0 and box[0] >= 100):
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
