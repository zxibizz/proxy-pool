"""State that survives a restart, kept in STATE_FILE: the pool with its scores and ages, the certificate bans and the
leases. Nothing restored is trusted as it is: a proxy stays out of rotation until it passes a check, and a lease
refuses traffic until its exit is verified (leases.py)."""

import asyncio
import json
import math
import os
import tempfile
import time

from . import leases as leases_mod
from . import upstream as upstream_mod
from .checker import addr, is_banned
from .config import LEASE_TTL_MAX, NAME_RE, SCHEMES, STATE_SAVE_SECONDS
from .proxy import Proxy
from .state import banned, leases, pool, reserve, stats
from .util import ip_literal, log

VERSION = 1
# What rotation and LEASE_MIN_AGE need. Counters of consecutive failures start over.
PROXY_FIELDS = ("scheme", "host", "port", "latency", "ttfb", "cx", "rel", "egress", "egress_flip", "added", "last_ok",
                "passes", "served")
LEASE_PARAMS = ("probe_url", "prefer_egress", "upstreams", "prefer_upstream_margin", "min_switch_seconds",
                "max_switches_per_day", "on_loss", "ttl")
LEASE_STATE = ("state", "egress", "exit_id", "generation", "since", "chosen_at", "selected_at", "selected_url",
               "switches", "expires", "latency", "colo", "reason", "retry")
LEASE_FIELDS = ("name", "exit", "via") + LEASE_PARAMS + LEASE_STATE


# --- writing ------------------------------------------------------------------------------------


def _lease_record(lease):
    record = {key: getattr(lease, key) for key in ("name",) + LEASE_PARAMS + LEASE_STATE}
    target = lease.target
    record["via"] = None if target is None else "proxy" if isinstance(target, Proxy) else "upstream"
    record["exit"] = None if target is None else target.key if isinstance(target, Proxy) else target.name
    return record


def _snapshot():
    now = time.time()
    held = [x for x in leases.values() if x.expires > now]
    proxies = dict(pool)
    for lease in held:  # an exit suspended to the reserve: left out, the restart would cost the lease its exit
        if isinstance(lease.target, Proxy) and lease.target.key in reserve:
            proxies.setdefault(lease.target.key, reserve[lease.target.key])
    return {
        "version": VERSION,
        "saved_at": now,
        "proxies": [{key: getattr(p, key) for key in PROXY_FIELDS} for p in proxies.values()],
        "banned": {address: until for address, until in banned.items() if until > now},
        "leases": [_lease_record(x) for x in held],
    }


def save(path):
    """Replaces the file atomically; it is readable by the owner only. A failure is logged, False is returned."""
    temporary = None
    try:
        data = json.dumps(_snapshot(), allow_nan=False, separators=(",", ":")).encode()
        fd, temporary = tempfile.mkstemp(prefix=f"{os.path.basename(path)}.", suffix=".tmp",
                                         dir=os.path.dirname(os.path.abspath(path)))  # mode 0600
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
        temporary = None
        return True
    except Exception as e:
        log(f"state: cannot write {path}: {e}")
        return False
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


async def save_loop(path):
    while True:
        await asyncio.sleep(STATE_SAVE_SECONDS)
        save(path)


# --- reading ------------------------------------------------------------------------------------


def _check(condition, what):
    if not condition:
        raise ValueError(f"bad {what}")


def _record(value, fields, what):
    _check(isinstance(value, dict) and set(value) == set(fields), what)
    return value


def _real(value, what, optional=False):
    if value is None and optional:
        return None
    _check(isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value), what)
    return value


def _count(value, what):
    _check(type(value) is int and value >= 0, what)
    return value


def _text(value, what, optional=False):
    if value is None and optional:
        return None
    _check(isinstance(value, str), what)
    return value


def _list(value, what):
    _check(isinstance(value, list), what)
    return value


def _proxy(record):
    _record(record, PROXY_FIELDS, "proxy")
    scheme, host, port = record["scheme"], record["host"], record["port"]
    _check(scheme in SCHEMES.values() and isinstance(host, str) and ip_literal(host) is not None
           and type(port) is int and 0 < port < 65536, "proxy address")
    p = Proxy(scheme, host, port)  # ok=False: in rotation only after a check
    for key in ("cx", "rel", "egress_flip", "added", "last_ok"):
        setattr(p, key, _real(record[key], f"proxy {key}"))
    p.latency = _real(record["latency"], "proxy latency", optional=True)
    p.ttfb = _real(record["ttfb"], "proxy ttfb", optional=True)
    p.egress = _text(record["egress"], "proxy egress")
    p.passes = _count(record["passes"], "proxy passes")
    p.served = _count(record["served"], "proxy served")
    return p


def _lease(record, proxies):
    _record(record, LEASE_FIELDS, "lease")
    name = record["name"]
    _check(isinstance(name, str) and NAME_RE.fullmatch(name), "lease name")
    # The configuration may have changed since: an upstream that is gone or a lower LEASE_TTL_MAX is no damage
    upstreams = _list(record["upstreams"], "lease upstreams")
    _check(all(isinstance(x, str) and x for x in upstreams), "lease upstreams")
    params = {key: record[key] for key in LEASE_PARAMS}
    params["upstreams"] = []
    params["ttl"] = min(_count(record["ttl"], "lease ttl"), LEASE_TTL_MAX)
    params = leases_mod.parse_params(params)
    params["upstreams"] = upstreams
    lease = leases_mod.Lease(name=name, **params)
    lease.state = record["state"]
    _check(lease.state in ("active", "verifying", "lost", "unavailable"), "lease state")
    lease.egress = _text(record["egress"], "lease egress")
    lease.exit_id = _text(record["exit_id"], "lease exit_id", optional=True)
    lease.generation = _count(record["generation"], "lease generation")
    for key in ("since", "chosen_at", "selected_at", "expires"):
        setattr(lease, key, _real(record[key], f"lease {key}"))
    lease.selected_url = _text(record["selected_url"], "lease selected_url")
    if lease.selected_url:
        leases_mod.probe_mod.validate_probe_url(lease.selected_url)
    lease.switches = [_real(t, "lease switches") for t in _list(record["switches"], "lease switches")]
    lease.latency = _real(record["latency"], "lease latency", optional=True)
    lease.colo = _text(record["colo"], "lease colo", optional=True)
    lease.reason = _text(record["reason"], "lease reason")
    retry = record["retry"]
    if retry is not None:
        _check(len(_list(retry, "lease retry")) == 2 and all(isinstance(x, str) for x in retry), "lease retry")
        lease.retry = tuple(retry)
    via, exit_name = record["via"], _text(record["exit"], "lease exit", optional=True)
    _check(via in (None, "proxy", "upstream") and (via is None) == (exit_name is None), "lease exit")
    if lease.state in ("active", "verifying"):
        lease.state = "verifying"
        lease.reason = "restarted: the exit is being verified"
        if via == "proxy":
            lease.target = proxies.get(exit_name)
        elif via == "upstream":
            lease.target = next((u for u in upstream_mod.UPSTREAMS if exit_name in (u.name, u.spec)), None)
    return lease


def _parse(data):
    """(proxies, bans, leases) of the file contents, without what has expired; anything unexpected raises."""
    _record(data, ("version", "saved_at", "proxies", "banned", "leases"), "file")
    _check(type(data["version"]) is int and data["version"] == VERSION, f"version (expected {VERSION})")
    now = time.time()
    _check(isinstance(data["banned"], dict), "banned")
    bans = {address: _real(until, "ban") for address, until in data["banned"].items()}
    bans = {address: until for address, until in bans.items() if until > now}
    proxies = {p.key: p for p in map(_proxy, _list(data["proxies"], "proxies"))}
    records = _list(data["leases"], "leases")
    held = {x.name: x for x in (_lease(record, proxies) for record in records)}
    _check(len(held) == len(records), "leases: a name is used twice")
    return proxies, bans, {name: x for name, x in held.items() if x.expires > now}


def load(path):
    """Restores the state at start. Without a file this does nothing; a file that cannot be used is logged and ignored.
    True if the state was restored."""
    try:
        with open(path, "rb") as f:
            proxies, bans, held = _parse(json.loads(f.read()))
    except FileNotFoundError:
        return False
    except Exception as e:
        log(f"state: ignoring {path}, starting empty: {e.__class__.__name__}: {e}")
        return False
    banned.update(bans)
    # The exits of the leases go first: the first check round takes the pool in order
    exits = {x.target.key for x in held.values() if isinstance(x.target, Proxy)}
    for key in sorted(proxies, key=lambda k: k not in exits):
        p = proxies[key]
        if not is_banned(p):
            pool[key] = p
    for lease in held.values():
        if isinstance(lease.target, Proxy) and is_banned(lease.target):
            log(f"state: lease {lease.name}: the exit {addr(lease.target)} is banned")
            lease.target = None
    leases.update(held)
    stats["restoring"] = int(bool(pool))
    log(f"state: restored {len(pool)} proxies and {len(held)} leases from {path}")
    return True
