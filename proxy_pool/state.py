import asyncio
import threading
import time
from collections import deque
from typing import TYPE_CHECKING

from .config import UPSTREAM
from .proxy import Proxy

if TYPE_CHECKING:
    from .leases import Lease


STARTED = time.time()
LOOP = None  # asyncio loop, used by the "Test request" button from the HTTP status thread
TEST_LOCK = threading.Lock()
pool: dict[str, Proxy] = {}
banned: dict[str, float] = {}  # proxy "host:port" (any scheme) -> when its certificate-substitution ban expires
recent_hosts: dict[str, list] = {}  # client domain -> [hit count, last hit time]
verified: dict[tuple, float] = {}  # (proxy, domain) -> when it was checked after a suspicious session
background: set = set()
domain_state: dict[str, tuple] = {}  # domain -> (certificate is genuine, when checked), the confirmation before a ban
confirming: dict[str, asyncio.Future] = {}
fail_reasons: dict[str, int] = {}  # check failure reasons since the last recheck, for the log
sticky: dict[str, tuple[str, float]] = {}
leases: dict[str, "Lease"] = {}  # managed sticky sessions by name, see leases.py
port_leases: dict[int, str] = {}  # lease port of LEASE_PORT_RANGE -> the name of the lease that holds it
lease_tests: dict[str, float] = {}  # lease name -> when it was last tested through the API (api.py)
probe_times: deque = deque()  # times of the lease probes of the last minute
reserve: dict[str, Proxy] = {}  # removed from the pool but once good; rechecked first when the pool shrinks
host_ttfb: dict[str, list] = {}  # domain -> [EWMA of the site's latency on top of the proxy's speed, last request time, count]
pending_drops: list = []  # (proxy, upstream, its downs, its gen, time, suspend): tunnel drops awaiting an upstream probe
stats = {
    "reserve_revived": 0, "reserve_checked": 0, "drops": 0,
    "requests_ok": 0, "requests_fail": 0, "requests_no_pool": 0, "requests_denied": 0,
    "lease_requests": 0, "lease_refused": 0, "lease_port_refused": 0, "lease_probes": 0, "lease_probes_skipped": 0,
    "dial_ok": 0, "dial_dead": 0, "dial_refused": 0, "dial_slow": 0, "dial_upstream": 0,
    "dial_hedged": 0, "dial_hedge_won": 0, "first_byte_fail": 0, "first_byte_retry": 0,
    "check_ok": 0, "check_fail": 0, "upstream_up": 0 if UPSTREAM else 1,
    "candidates": 0, "last_refresh": 0.0, "refresh_seconds": 0.0, "refreshing": 0,
    "restoring": 0,  # 1 until the proxies restored from STATE_FILE have been checked once
    "active_conns": 0, "bytes_up": 0, "bytes_down": 0, "mitm_total": 0, "mitm_in_pool": 0, "suspect_checks": 0, "loop_tick": time.monotonic(),
}
source_ok: dict[str, int] = {}
source_count: dict[str, int] = {}
