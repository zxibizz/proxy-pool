import asyncio
import dataclasses
import json
import re
import time

from . import leases, state
from .checker import client_hosts
from .config import (
    ALLOWED_PORTS, CHECK, CHECK_CONCURRENCY, CHECK_EXPECT, CHECK_URL, LEASE_PORT_RANGE, LISTEN_PORT, MITM_BAN_SECONDS,
    PICK_TOP_MIN, PICK_TOP_SHARE, PROXY_ADDRESS, READY_MIN, RECHECK_SECONDS, REFRESH_SECONDS, RESERVE_BELOW,
    TLS, TLS_CHECK_HOSTS, UI_FILE, UPSTREAM,
)
from .httpserver import Handler
from .pool import alive
from .routing import Attempt, connect_via_pool, top_keys
from .state import STARTED, TEST_LOCK, banned, pool, reserve, source_count, source_ok, stats, sticky
from .upstream import UPSTREAMS
from .util import close


# --- metrics and status -------------------------------------------------------------------------

def lease_snapshot():
    """Copies of the leases that have not expired. This runs in the HTTP thread while the asyncio loop changes the
    leases, and leases.view prunes the list of switches: it must do that on a copy."""
    now = time.time()
    return [dataclasses.replace(x, switches=list(x.switches)) for x in list(state.leases.values()) if x.expires > now]


def metrics_text():
    live = [p for p in list(pool.values()) if p.ok]
    out = []

    def g(name, value, labels="", kind="gauge"):
        out.append(f"# TYPE {name} {kind}") if not labels or not any(
            line.startswith(f"# TYPE {name} ") for line in out) else None
        out.append(f"{name}{labels} {value}")

    g("proxy_pool_alive", len(live))
    g("proxy_pool_size", len(pool))
    g("proxy_pool_egress_ips", len({p.egress or p.host for p in live}))
    for s in ("http", "socks4", "socks5"):
        g("proxy_pool_alive_by_scheme", sum(1 for p in live if p.scheme == s), f'{{scheme="{s}"}}')
    lat = sorted(p.latency for p in live if p.latency)
    g("proxy_pool_latency_median_seconds", f"{lat[len(lat) // 2]:.3f}" if lat else "NaN")
    sc = sorted(p.score for p in live)
    g("proxy_pool_score_median_seconds", f"{sc[len(sc) // 2]:.3f}" if sc else "NaN")
    g("proxy_pool_reserve", len(reserve))
    g("proxy_pool_reserve_checks_total", stats["reserve_checked"], kind="counter")
    g("proxy_pool_reserve_revived_total", stats["reserve_revived"], kind="counter")
    g("proxy_pool_tunnel_drops_total", stats["drops"], kind="counter")
    g("proxy_pool_candidates", stats["candidates"])
    g("proxy_pool_refreshing", stats["refreshing"])
    g("proxy_pool_last_refresh_timestamp_seconds", f"{stats['last_refresh']:.0f}")
    g("proxy_pool_refresh_duration_seconds", f"{stats['refresh_seconds']:.1f}")
    g("proxy_pool_active_connections", stats["active_conns"])
    g("proxy_pool_sticky_sessions", len(sticky))
    g("proxy_pool_upstream_up", stats["upstream_up"] if UPSTREAM else "NaN")  # at least one upstream is alive
    for name, val in (("exit_up", lambda u: int(u.up)), ("checks_active", lambda u: u.checks),
                      ("connections", lambda u: u.conns)):
        for u in UPSTREAMS:
            g(f"proxy_pool_upstream_{name}", val(u), f'{{upstream="{u.name}"}}')
    for u in UPSTREAMS:
        g("proxy_pool_upstream_down_total", u.down_total, f'{{upstream="{u.name}"}}', "counter")
    for u in UPSTREAMS:
        for r in ("ok", "upstream"):
            g("proxy_pool_upstream_dials_total", u.counts[f"dial_{r}"], f'{{upstream="{u.name}",result="{r}"}}', "counter")
    for u in UPSTREAMS:
        for r in ("ok", "fail"):
            g("proxy_pool_upstream_checks_total", u.counts[f"check_{r}"], f'{{upstream="{u.name}",result="{r}"}}', "counter")
    for r in ("ok", "fail", "no_pool", "denied"):
        g("proxy_pool_requests_total", stats[f"requests_{r}"], f'{{result="{r}"}}', "counter")
    for r in ("ok", "dead", "slow", "refused", "upstream"):
        g("proxy_pool_dial_attempts_total", stats[f"dial_{r}"], f'{{result="{r}"}}', "counter")
    g("proxy_pool_dial_hedged_total", stats["dial_hedged"], kind="counter")
    g("proxy_pool_dial_hedge_won_total", stats["dial_hedge_won"], kind="counter")
    g("proxy_pool_mitm_total", stats["mitm_total"], kind="counter")
    g("proxy_pool_mitm_in_pool_total", stats["mitm_in_pool"], kind="counter")
    g("proxy_pool_mitm_banned", sum(1 for t in list(banned.values()) if t > time.time()))
    g("proxy_pool_suspect_checks_total", stats["suspect_checks"], kind="counter")
    g("proxy_pool_first_byte_failures_total", stats["first_byte_fail"], kind="counter")
    g("proxy_pool_first_byte_retries_total", stats["first_byte_retry"], kind="counter")
    for r in ("ok", "fail"):
        g("proxy_pool_checks_total", stats[f"check_{r}"], f'{{result="{r}"}}', "counter")
    for d in ("up", "down"):
        g("proxy_pool_bytes_total", stats[f"bytes_{d}"], f'{{direction="{d}"}}', "counter")
    held = sorted(lease_snapshot(), key=lambda x: x.name)
    for s in ("active", "lost", "unavailable", "verifying"):
        g("proxy_pool_leases", sum(1 for x in held if x.state == s), f'{{state="{s}"}}')
    for x in held:  # NAME_RE leaves nothing to escape in a lease name
        g("proxy_pool_lease_generation", x.generation, f'{{name="{x.name}"}}')
    g("proxy_pool_lease_requests_total", stats["lease_requests"], kind="counter")
    g("proxy_pool_lease_refused_total", stats["lease_refused"], kind="counter")
    for x in held:
        if x.port is not None:
            g("proxy_pool_lease_port", 1, f'{{port="{x.port}",name="{x.name}"}}')
    used = sum(x.port is not None for x in held)
    g("proxy_pool_lease_ports", used, '{state="used"}')
    g("proxy_pool_lease_ports", len(LEASE_PORT_RANGE) - used, '{state="free"}')
    g("proxy_pool_lease_port_refused_total", stats["lease_port_refused"], kind="counter")
    g("proxy_pool_lease_probes_total", stats["lease_probes"], kind="counter")
    g("proxy_pool_lease_probes_skipped_total", stats["lease_probes_skipped"], kind="counter")
    srcs = sorted(list(source_ok.items()))
    for name, ok in srcs:
        g("proxy_pool_source_up", ok, f'{{source="{name}"}}')
    for name, _ in srcs:
        g("proxy_pool_source_proxies", source_count.get(name, 0), f'{{source="{name}"}}')
    return "\n".join(out) + "\n"


def summary():
    """The totals of the pool, its upstreams and the lease ports: the part of /status that the web UI shows too."""
    allp = list(pool.values())
    live = [p for p in allp if p.ok]
    used = sum(x.port is not None for x in lease_snapshot())
    return {
        "alive": len(live), "egress_ips": len({p.egress or p.host for p in live}), "size": len(allp),
        "suspended": len(allp) - len(live),
        "upstreams": [{"name": u.name, "addr": u.spec, "ip": u.ip, "up": u.up, "exit": u.egress, "checks": u.checks,
                       "conns": u.conns, "downs": u.down_total, "probe_fails": u.downs, "probes": u.gen,
                       "concurrency": CHECK_CONCURRENCY, **u.counts} for u in UPSTREAMS],
        "listen_port": LISTEN_PORT, "proxy_address": PROXY_ADDRESS, "allowed_ports": sorted(ALLOWED_PORTS),
        "lease_port_range": f"{LEASE_PORT_RANGE[0]}-{LEASE_PORT_RANGE[-1]}" if LEASE_PORT_RANGE else "",
        "lease_ports_used": used, "lease_ports_free": len(LEASE_PORT_RANGE) - used,
    }


def status_json():
    allp = list(pool.values())
    live = sorted((p for p in allp if p.ok), key=lambda p: p.score)
    lat = sorted(p.latency for p in live if p.latency)
    top = top_keys()
    now = time.time()
    held = lease_snapshot()
    return json.dumps({
        "now": now, "started": STARTED,
        **summary(), "candidates": stats["candidates"],
        "by_scheme": {sc: sum(1 for p in live if p.scheme == sc) for sc in ("http", "socks4", "socks5")},
        "latency_median": round(lat[len(lat) // 2], 3) if lat else None,
        "score_median": round(live[len(live) // 2].score, 3) if live else None,
        "pick": {"top": len(top), "share": PICK_TOP_SHARE, "min": PICK_TOP_MIN},
        "reserve": {"size": len(reserve), "below": RESERVE_BELOW, "low": len(live) < RESERVE_BELOW,
                    "checked": stats["reserve_checked"], "revived": stats["reserve_revived"]},
        "drops": stats["drops"],
        "refreshing": bool(stats["refreshing"]), "last_refresh": stats["last_refresh"],
        "refresh_duration": round(stats["refresh_seconds"], 1),
        "refresh_every": REFRESH_SECONDS, "recheck_every": RECHECK_SECONDS,
        "upstream": UPSTREAM, "upstream_up": bool(stats["upstream_up"]),
        "active_connections": stats["active_conns"], "sticky_sessions": len(sticky),
        "leases": [leases.view(x) for x in held],
        "lease_port_refused": stats["lease_port_refused"],
        "bytes": {"up": stats["bytes_up"], "down": stats["bytes_down"]},
        "first_byte": {"fail": stats["first_byte_fail"], "retry": stats["first_byte_retry"]},
        "checks": {"ok": stats["check_ok"], "fail": stats["check_fail"]},
        "mitm": {"total": stats["mitm_total"], "in_pool": stats["mitm_in_pool"], "banned": sum(1 for t in list(banned.values()) if t > now),
                 "suspect_checks": stats["suspect_checks"], "ban_hours": MITM_BAN_SECONDS / 3600,
                 "check_hosts": TLS_CHECK_HOSTS, "client_hosts": len(client_hosts())},
        "requests": {k[9:]: v for k, v in stats.items() if k.startswith("requests_")},
        "dial": {k[5:]: v for k, v in stats.items() if k.startswith("dial_")},
        "sources": {k: {"up": v, "proxies": source_count.get(k, 0)} for k, v in list(source_ok.items())},
        "proxies": [{"proxy": p.key, "scheme": p.scheme, "latency": round(p.latency or 0, 3), "egress": p.egress,
                     "uses": p.uses, "age_min": round((now - p.added) / 60), "score": round(p.score, 3),
                     "ttfb": round(p.ttfb or 0, 3), "cx": round(p.cx, 3), "rel": round(p.rel, 2), "served": p.served, "top": p.key in top}
                    for p in live],
    }, indent=1)


async def test_via_pool():
    """The "Test request" button: fetch CHECK_URL through the pool like an ordinary client."""
    t0 = time.monotonic()
    att = Attempt()
    w = None
    try:
        async with asyncio.timeout(60):
            r, w, p = await connect_via_pool(CHECK.hostname, CHECK.port or 443, None, att)
            await w.start_tls(TLS, server_hostname=CHECK.hostname)
            path = (CHECK.path or "/") + ("?" + CHECK.query if CHECK.query else "")
            w.write(f"GET {path} HTTP/1.1\r\nHost: {CHECK.hostname}\r\nUser-Agent: Mozilla/5.0\r\n"
                    f"Connection: close\r\n\r\n".encode())
            await w.drain()
            data = b""
            while len(data) < 65536 and CHECK_EXPECT.encode() not in data:
                chunk = await r.read(8192)
                if not chunk:
                    break
                data += chunk
        m = re.search(rb"\bip=([0-9a-f.:]+)", data)
        ok = b" 200" in data.split(b"\r\n", 1)[0] and CHECK_EXPECT.encode() in data
        return {"ok": ok, "url": CHECK_URL, "proxy": p.key, "egress": m.group(1).decode() if m else "",
                "seconds": round(time.monotonic() - t0, 2), "attempts": len(att.tried),
                "error": "" if ok else f"bad reply {data[:60]!r}"}
    except Exception as e:
        return {"ok": False, "url": CHECK_URL, "proxy": "", "egress": "", "seconds": round(time.monotonic() - t0, 2),
                "attempts": len(att.tried), "error": f"{e.__class__.__name__}: {e}"}
    finally:
        att.release()
        close(w)


def load_ui():
    try:
        with open(UI_FILE, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return "<p>ui.html not found</p>"


UI = load_ui()


class Status(Handler):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/metrics":
            code, ctype, body = 200, "text/plain; version=0.0.4", metrics_text()
        elif path == "/status":
            code, ctype, body = 200, "application/json", status_json()
        elif path in ("/", "/index.html"):
            code, ctype, body = 200, "text/html; charset=utf-8", UI
        elif path == "/healthz":  # is the asyncio loop alive, not just this thread
            lag = time.monotonic() - stats["loop_tick"]
            code, ctype, body = (200 if lag < 60 else 500), "text/plain", f"loop tick {lag:.0f}s ago\n"
        elif path == "/readyz":
            n = alive()
            code, ctype, body = (200 if n >= READY_MIN else 503), "text/plain", f"alive {n}\n"
        else:
            code, ctype, body = 404, "text/plain", "/ /status /metrics /healthz /readyz, POST /test\n"
        self.reply(code, ctype, body)

    def do_POST(self):
        if self.path.split("?")[0] != "/test" or state.LOOP is None:
            self.reply(404, "text/plain", "POST /test\n")
            return
        if not TEST_LOCK.acquire(blocking=False):  # one test at a time
            self.reply(429, "application/json", json.dumps({"ok": False, "error": "test already running"}))
            return
        try:
            res = asyncio.run_coroutine_threadsafe(test_via_pool(), state.LOOP).result(70)
        finally:
            TEST_LOCK.release()
        self.reply(200, "application/json", json.dumps(res))

    def reply(self, code, ctype, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


async def tick_loop():
    while True:
        stats["loop_tick"] = time.monotonic()
        await asyncio.sleep(5)
