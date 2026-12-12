import asyncio
import ipaddress
import random
import re
import socket

from .config import CHECK, CHECK_EXPECT, CHECK_TIMEOUT, TLS, UPSTREAM, UPSTREAM_PROBE_SECONDS
from .faults import settle_drops
from .state import stats
from .util import close, log


class Upstream:
    """One upstream (a VPN exit): its own probe, state, failure counters and check limit. Proxy failures that the
    VPN could also have caused are matched against the upstream that carried the connection (gen, downs)."""

    def __init__(self, spec):
        self.spec = spec
        self.host, _, port = spec.rpartition(":")
        self.port = int(port)
        self.name = spec  # short name for logs and metrics, see make_upstreams
        self.ip = ""  # upstream address: resolved by the probe, not on every connection
        self.up = False
        self.gen = 0  # number of successful probes
        self.downs = 0  # probe failures, retried ones included: a check failure counts only if none happened before the next good probe
        self.down_total = 0  # outages (transitions to "down")
        self.wake = None  # asyncio.Event: out-of-schedule probe
        self.logged = None  # last state written to the log
        self.egress = ""  # external IP of the egress, from the CHECK_URL response to the probe
        self.checks = 0  # checks going through it now
        self.conns = 0  # client tunnels going through it now
        self.counts = {"dial_ok": 0, "dial_upstream": 0, "check_ok": 0, "check_fail": 0}

    @property
    def load(self):
        # Client tunnels only: checks are already limited per upstream (CHECK_CONCURRENCY), and their number jumps
        # at cycle boundaries, which would send all new clients to one egress
        return self.conns

    def kick(self):
        if self.wake is not None:
            self.wake.set()


def make_upstreams(spec):
    ups = [Upstream(x) for x in dict.fromkeys(spec.split(",")) if x]
    for u in ups:  # vpn-a.example.com:1080 -> vpn-a
        try:
            ipaddress.ip_address(u.host.strip("[]"))
        except ValueError:
            u.name = u.host.split(".")[0]
    if len({u.name for u in ups}) < len(ups):
        for u in ups:
            u.name = u.spec
    return ups


UPSTREAMS: list = []  # filled at the end of the module (make_upstreams)


def live_upstreams(skip=()):
    return [u for u in UPSTREAMS if u.up and u.ip and u not in skip]


def pick_upstream(skip=()):
    """The live upstream with the lowest load (client tunnels), a random one on a tie."""
    live = live_upstreams(skip)
    if not live:
        return None
    m = min(u.load for u in live)
    return random.choice([u for u in live if u.load == m])


UPSTREAMS: list = make_upstreams(UPSTREAM)


def upstream_down(u, why):
    u.downs += 1
    if u.logged is not False:
        log(f"upstream {u.name} down: {why}")
        u.logged = False
        u.down_total += 1
    u.up = False
    stats["upstream_up"] = int(bool(live_upstreams()))


async def upstream_probe(u):
    """The upstream itself: certificate-verified HTTPS to CHECK_URL through it (and its egress IP). No pool proxy."""
    writer = None
    try:
        async with asyncio.timeout(min(10.0, CHECK_TIMEOUT)):  # a hang that breaks checks breaks the probe too
            infos = await asyncio.get_running_loop().getaddrinfo(u.host, u.port, type=socket.SOCK_STREAM)
            u.ip = infos[0][4][0]
            reader, writer = await asyncio.open_connection(u.ip, u.port)
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            if await reader.readexactly(2) != b"\x05\x00":
                raise OSError("bad upstream greeting")
            h = CHECK.hostname.encode("idna")
            writer.write(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + (CHECK.port or 443).to_bytes(2, "big"))
            await writer.drain()
            r = await reader.readexactly(4)
            if r[0] != 5 or r[1] != 0:
                raise OSError(f"upstream reply {r[1]}")
            n = {1: 4, 4: 16}.get(r[3])
            if n is None:
                n = (await reader.readexactly(1))[0]
            await reader.readexactly(n + 2)
            await writer.start_tls(TLS, server_hostname=CHECK.hostname)
            path = (CHECK.path or "/") + ("?" + CHECK.query if CHECK.query else "")
            writer.write(f"GET {path} HTTP/1.1\r\nHost: {CHECK.hostname}\r\nUser-Agent: proxy-pool/1\r\n"
                         f"Connection: close\r\n\r\n".encode())
            await writer.drain()
            data = b""
            while len(data) < 65536 and CHECK_EXPECT.encode() not in data:
                chunk = await reader.read(8192)
                if not chunk:
                    break
                data += chunk
            m = re.search(rb"\bip=([0-9a-f.:]+)", data)
            if m:
                u.egress = m.group(1).decode()
    finally:
        close(writer)


async def upstream_loop(u):
    """The only writer of u.up: probes every UPSTREAM_PROBE_SECONDS or on u.kick()."""
    u.wake = asyncio.Event()
    while True:
        u.wake.clear()
        try:
            try:
                await upstream_probe(u)
            except Exception:  # a single probe failure is not an outage yet: retry in a second
                # but it is a VPN hiccup: the tunnel may have dropped sessions
                u.downs += 1
                await asyncio.sleep(1)
                await upstream_probe(u)
            if u.logged is not True:
                log(f"upstream {u.name} up ({u.ip}, exit {u.egress or '?'})")
                u.logged = True
            u.up = True
            stats["upstream_up"] = 1
            u.gen += 1
            settle_drops(u)
        except Exception as e:
            upstream_down(u, f"probe {e.__class__.__name__}: {e}")
        try:
            await asyncio.wait_for(u.wake.wait(), UPSTREAM_PROBE_SECONDS)
            await asyncio.sleep(1)  # out-of-schedule probes at most once a second
        except asyncio.TimeoutError:
            pass
