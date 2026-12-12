import asyncio
import http.client
import ipaddress
import random
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

from .checker import check_many, is_banned
from .config import LINE_RE, MAX_CANDIDATES, REFRESH_SECONDS, SCHEMES, SOURCES_FILE, TLS, UPSTREAM
from .pool import alive, reserve_order
from .proxy import Proxy
from .state import banned, pool, reserve, source_count, source_ok, stats
from .upstream import UPSTREAMS, live_upstreams, pick_upstream
from .util import log


# --- sources ------------------------------------------------------------------------------------

def read_sources():
    out = []
    with open(SOURCES_FILE) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                parts = line.split()
                out.append((parts[0], parts[1] if len(parts) > 1 else "http"))
    return out


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("upstream closed")
        data += chunk
    return data


def upstream_socket(host, port, timeout):
    """Blocking TCP to host:port through a live SOCKS5 upstream (which resolves the name); used for the lists."""
    u = pick_upstream()
    if u is None:
        raise ConnectionError("no live upstream")
    sock = socket.create_connection((u.ip, u.port), timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        if recv_exact(sock, 2) != b"\x05\x00":
            raise ConnectionError("bad upstream greeting")
        h = host.encode("idna")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + port.to_bytes(2, "big"))
        r = recv_exact(sock, 4)
        if r[0] != 5 or r[1] != 0:
            raise ConnectionError(f"upstream reply {r[1]}")
        n = {1: 4, 4: 16}.get(r[3]) or recv_exact(sock, 1)[0]
        recv_exact(sock, n + 2)
        return sock
    except BaseException:
        sock.close()
        raise


class UpstreamHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        sock = upstream_socket(self.host, self.port, self.timeout)
        self.sock = TLS.wrap_socket(sock, server_hostname=self.host)


class UpstreamHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(UpstreamHTTPSConnection, req)


class NoHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):  # https:// only with an upstream: plain http would bypass the VPN
        raise urllib.error.URLError("plain http is not allowed with UPSTREAM")


class NoFTPHandler(urllib.request.FTPHandler):
    def ftp_open(self, req):  # a redirect to ftp:// would bypass the VPN
        raise urllib.error.URLError("ftp is not allowed with UPSTREAM")


class NoFileHandler(urllib.request.FileHandler):
    def file_open(self, req):
        raise urllib.error.URLError("file is not allowed with UPSTREAM")


OPENER = (urllib.request.build_opener(urllib.request.ProxyHandler({}), UpstreamHTTPSHandler, NoHTTPHandler,
                                      NoFTPHandler, NoFileHandler)
          if UPSTREAM else urllib.request.build_opener())


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "proxy-pool/1"})
    with OPENER.open(req, timeout=30) as r:
        return r.read(20_000_000).decode("utf-8", "replace")


def parse(text, default):
    for m in LINE_RE.finditer(text):
        scheme = SCHEMES.get((m.group(1) or default).lower())
        host, port = m.group(2), int(m.group(3))
        if not scheme or not 0 < port < 65536:
            continue
        try:
            ip = ipaddress.IPv4Address(host)
            if not ip.is_global or ip.is_multicast:
                continue
        except ValueError:
            continue
        yield Proxy(scheme, host, port)


async def refresh():
    t0 = time.monotonic()
    stats["refreshing"] = 1
    if UPSTREAMS and not live_upstreams():
        log(f"refresh: waiting for upstream {UPSTREAM}")
    while UPSTREAMS and not live_upstreams():  # lists are fetched via upstreams too: wait for one
        await asyncio.sleep(5)
    found: dict[str, Proxy] = {}
    for url, default in read_sources():
        name = urllib.parse.urlsplit(url).netloc + urllib.parse.urlsplit(url).path
        try:
            text = await asyncio.to_thread(fetch, url)
            n = 0
            for p in parse(text, default):
                found.setdefault(p.key, p)
                n += 1
            source_ok[name], source_count[name] = 1, n
        except Exception as e:
            source_ok[name] = 0
            log(f"source failed {name}: {e!r}")
    now = time.time()
    for a in [a for a, t in banned.items() if t <= now]:
        del banned[a]
    fresh = [p for k, p in found.items() if k not in pool and k not in reserve and not is_banned(p)]
    random.shuffle(fresh)
    # Reserve goes first and in full, even if no longer listed: these proxies have already proven good
    known = [p for p in reserve_order() if not is_banned(p)]
    fresh = known + fresh[:max(0, MAX_CANDIDATES - len(known))]
    stats["candidates"] = len(found)
    log(f"refresh: {len(found)} in sources, {len(fresh)} to check ({len(known)} from reserve first), pool {alive()} alive")
    await check_many(fresh, add=True)
    stats["last_refresh"] = time.time()
    stats["refresh_seconds"] = time.monotonic() - t0
    stats["refreshing"] = 0
    log(f"refresh done in {stats['refresh_seconds']:.0f}s: pool {alive()} alive of {len(pool)}")


async def refresh_loop():
    while True:
        try:
            await refresh()
        except Exception as e:
            stats["refreshing"] = 0
            log(f"refresh error: {e!r}")
        await asyncio.sleep(REFRESH_SECONDS)
