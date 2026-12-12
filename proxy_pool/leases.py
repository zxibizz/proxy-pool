"""Leases: managed sticky sessions. A client names its target (probe_url); the pool picks an exit that reaches it and
keeps that exit until it is lost, or until the client reports it slow. Exits change rarely on purpose: the target may
tie an account to the IP address it sees."""

import asyncio
import math
import re
import time
from dataclasses import dataclass, field

from . import probe as probe_mod
from . import upstream as upstream_mod
from .config import (
    LEASE_CANDIDATES, LEASE_LOSS_FAILS, LEASE_MIN_AGE, LEASE_MIN_REL, LEASE_MIN_SELECT_INTERVAL, LEASE_PROBE_TIMEOUT,
    LEASE_REPROBE_SECONDS, LEASE_TTL, LEASE_TTL_MAX, MAX_SESSIONS,
)
from .proxy import Proxy
from .state import background, leases, pool, reserve
from .upstream import Upstream, live_upstreams
from .util import ip_literal, log

NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
DAY = 86400
TTL_MIN = 60
_wake = None  # asyncio.Event of lease_loop: out-of-schedule recheck


@dataclass(eq=False)
class Lease:
    name: str
    probe_url: str
    prefer_egress: str = ""
    upstreams: list = field(default_factory=list)  # upstreams allowed as exits, by name or host:port
    prefer_upstream_margin: float = 0.0  # an upstream wins if its probe is at most this much slower than the best proxy
    min_switch_seconds: int = 1800
    max_switches_per_day: int = 4
    on_loss: str = "refuse"  # "refuse" or "switch"
    ttl: int = LEASE_TTL

    target: Proxy | Upstream | None = None
    state: str = "unavailable"  # "active", "lost" or "unavailable"
    generation: int = 0  # +1 on every change of exit
    since: float = 0.0  # when the current exit was first taken
    latency: float | None = None
    colo: str | None = None
    reason: str = ""
    fails: int = 0  # failed probes in a row
    switches: list = field(default_factory=list)  # times of the changes of exit during the last day
    expires: float = 0.0
    egress: str = ""  # egress IP of the exit when it was chosen
    exit_id: str | None = None  # the last exit, kept while there is none: the egress IP, or the target if unknown
    chosen_at: float = 0.0
    selected_at: float = 0.0  # last selection, successful or not
    selected_url: str = ""  # probe_url the exit was last chosen for
    retry: tuple | None = None  # (why, label of the lost target): a switch deferred by the selection rate limit
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


def _number(params, key, default, low, high, kind=int):
    value = params.get(key, default)
    allowed = (int, float) if kind is float else (int,)
    if isinstance(value, bool) or not isinstance(value, allowed) or not low <= value <= high:
        what = "a number" if kind is float else "an integer"
        raise ValueError(f"{key} must be {what} from {low} to {high}")
    return kind(value)


def parse_params(params):
    """The lease parameters of a client request with defaults filled in; ValueError with a message for the client."""
    if not isinstance(params, dict):
        raise ValueError("parameters must be an object")
    known = ("probe_url", "prefer_egress", "upstreams", "prefer_upstream_margin", "min_switch_seconds",
             "max_switches_per_day", "on_loss", "ttl")
    unknown = sorted(str(k) for k in params if k not in known)
    if unknown:
        raise ValueError(f"unknown parameters: {', '.join(unknown)}")
    probe_url = params.get("probe_url")
    if not isinstance(probe_url, str) or not probe_url:
        raise ValueError("probe_url is required")
    probe_mod.validate_probe_url(probe_url)
    prefer_egress = params.get("prefer_egress")
    if prefer_egress is None:
        prefer_egress = ""
    if not isinstance(prefer_egress, str) or (prefer_egress and ip_literal(prefer_egress) is None):
        raise ValueError("prefer_egress must be an IP address")
    upstreams = params.get("upstreams")
    if upstreams is None:
        upstreams = []
    if not isinstance(upstreams, list) or not all(isinstance(x, str) and x for x in upstreams):
        raise ValueError("upstreams must be a list of upstream names or host:port")
    configured = upstream_mod.UPSTREAMS
    missing = [x for x in upstreams if not any(x in (u.name, u.spec) for u in configured)]
    if missing:
        allowed = ", ".join(u.name if u.name == u.spec else f"{u.name} ({u.spec})" for u in configured)
        raise ValueError(f"unknown upstreams: {', '.join(missing)}; configured: {allowed or 'none'}")
    on_loss = params.get("on_loss", "refuse")
    if on_loss not in ("refuse", "switch"):
        raise ValueError('on_loss must be "refuse" or "switch"')
    return {
        "probe_url": probe_url,
        "prefer_egress": prefer_egress,
        "upstreams": list(upstreams),
        "prefer_upstream_margin": _number(params, "prefer_upstream_margin", 0.0, 0, 60, float),
        "min_switch_seconds": _number(params, "min_switch_seconds", 1800, 0, DAY),
        "max_switches_per_day": _number(params, "max_switches_per_day", 4, 0, 1000),
        "on_loss": on_loss,
        "ttl": _number(params, "ttl", min(LEASE_TTL, LEASE_TTL_MAX), TTL_MIN, LEASE_TTL_MAX),
    }


def _label(target):
    return target.spec if isinstance(target, Upstream) else target.key


def _via(target):
    return "upstream" if isinstance(target, Upstream) else "proxy"


def _switches_today(lease):
    cutoff = time.time() - DAY
    lease.switches[:] = [t for t in lease.switches if t > cutoff]
    return len(lease.switches)


def view(lease, reason=None):
    """What the client is told about a lease; `reason` replaces the stored one for this reply only."""
    target = lease.target
    return {
        "name": lease.name,
        "state": lease.state,
        "exit": lease.egress if target else None,
        "via": _via(target) if target else None,
        "upstream": target.name if isinstance(target, Upstream) else None,
        "colo": lease.colo if target else None,
        "latency": round(lease.latency, 3) if target and lease.latency is not None else None,
        "generation": lease.generation,
        "since": lease.since if target else None,
        "switches_today": _switches_today(lease),
        "expires": lease.expires,
        "reason": lease.reason if reason is None else reason,
    }


def _live(name):
    """The lease by name, dropping it if it has expired."""
    lease = leases.get(name)
    if lease is not None and lease.expires <= time.time():
        del leases[name]
        return None
    return lease


def _expire():
    now = time.time()
    for name in [n for n, x in leases.items() if x.expires <= now]:
        del leases[name]


def _candidates(lease, avoid):
    now = time.time()
    found = {p.key: p for p in pool.values() if p.ok}
    for key, p in reserve.items():
        found.setdefault(key, p)
    proxies = [p for p in found.values()
               if p.egress and now - p.added >= LEASE_MIN_AGE and p.rel >= LEASE_MIN_REL
               and p.egress_flip < now - DAY and not avoid(p)]
    proxies.sort(key=lambda p: (bool(lease.prefer_egress) and p.egress != lease.prefer_egress, p.score))
    ups = [u for u in live_upstreams()
           if (u.name in lease.upstreams or u.spec in lease.upstreams) and not avoid(u)]
    return proxies[:LEASE_CANDIDATES] + ups


async def _probe(target, url):
    """The probe result, or None if the probe raised or did not answer in time."""
    task = asyncio.create_task(probe_mod.probe(target, url, LEASE_PROBE_TIMEOUT))
    background.add(task)
    task.add_done_callback(_probe_done)
    # Stop waiting, but never cancel: after its own timeout the probe may still be confirming a certificate
    # substitution through other proxies, to ban this one.
    done, _ = await asyncio.wait({task}, timeout=LEASE_PROBE_TIMEOUT + 1)
    if not done or task.exception() is not None:
        return None
    return task.result()


def _probe_done(task):
    background.discard(task)
    if not task.cancelled() and task.exception() is not None:
        log(f"lease probe error: {task.exception().__class__.__name__}")


def _still_there(target):
    if isinstance(target, Upstream):
        return target.up
    return target.key in pool or target.key in reserve


def _wait_left(lease):
    return lease.selected_at + LEASE_MIN_SELECT_INTERVAL - time.time()


async def _select(lease, avoid=lambda target: False):
    """Probe the candidates in parallel. (target, probe result) of the winner, or None if nothing passed."""
    lease.selected_at = time.time()
    targets = _candidates(lease, avoid)
    results = await asyncio.gather(*(_probe(t, lease.probe_url) for t in targets))
    # A target may have gone while being probed (the probe bans a proxy that substitutes certificates)
    ok = [(t, r) for t, r in zip(targets, results) if r is not None and r.ok and _still_there(t)]
    # Keeping the address an account already knows matters more than speed: the preferred egress wins if it passed
    preferred = [(t, r) for t, r in ok if lease.prefer_egress and (t.egress or r.egress) == lease.prefer_egress]
    if preferred:
        return min(preferred, key=lambda x: x[1].latency)
    proxy = min((x for x in ok if not isinstance(x[0], Upstream)), key=lambda x: x[1].latency, default=None)
    up = min((x for x in ok if isinstance(x[0], Upstream)), key=lambda x: x[1].latency, default=None)
    if up and (proxy is None or up[1].latency <= proxy[1].latency + lease.prefer_upstream_margin):
        return up
    return proxy


def _assign(lease, chosen, reason=""):
    lease.retry = None
    lease.fails = 0
    lease.reason = reason
    lease.selected_url = lease.probe_url
    if chosen is None:
        lease.target, lease.state, lease.latency, lease.colo = None, "unavailable", None, None
        return
    target, result = chosen
    now = time.time()
    lease.egress = target.egress or result.egress or ""
    exit_id = lease.egress or _label(target)
    if exit_id != lease.exit_id:  # another proxy with the same egress IP is the same exit for the site
        if lease.exit_id is not None:
            lease.switches.append(now)
        lease.generation += 1
        lease.since = now
        lease.exit_id = exit_id
    lease.target, lease.state = target, "active"
    lease.latency, lease.colo = result.latency, result.colo
    lease.chosen_at = now
    log(f"lease {lease.name}: exit {lease.egress or '?'} via {_label(target)}")


async def put(name, params):
    """Create a lease or update it; selects an exit for a new one, a new probe_url or a lease without an exit."""
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ValueError("session name must be 1 to 64 characters of A-Z, a-z, 0-9, '.', '_' or '-'")
    params = parse_params(params)
    lease = _live(name)
    if lease is None:
        _expire()
        if len(leases) >= MAX_SESSIONS:
            raise ValueError(f"too many sessions (MAX_SESSIONS={MAX_SESSIONS})")
        lease = leases[name] = Lease(name=name, **params)
    lease.expires = time.time() + params["ttl"]
    async with lease.lock:
        for key, value in params.items():
            setattr(lease, key, value)
        if lease.state != "active" or lease.probe_url != lease.selected_url:
            left = _wait_left(lease)
            if left > 0:
                return view(lease, f"selection rate limited, retry in {math.ceil(left)} s")
            chosen = await _select(lease)
            _assign(lease, chosen, "" if chosen else "no exit passed the probe")
        return view(lease)


def get(name):
    """The view of a lease (and its TTL starts over), or None."""
    lease = _live(name)
    if lease is None:
        return None
    lease.expires = time.time() + lease.ttl
    return view(lease)


def delete(name):
    """Forget a lease; its last view, or None if there was none."""
    lease = _live(name)
    if lease is None:
        return None
    del leases[name]
    return view(lease)


def _slow_refusal(lease):
    if lease.state != "active":
        return f"not switched: the lease is {lease.state}, put it again"
    left = lease.since + lease.min_switch_seconds - time.time()
    if left > 0:
        return f"not switched: min_switch_seconds, {math.ceil(left)} s left"
    if _switches_today(lease) >= lease.max_switches_per_day:
        return "not switched: max_switches_per_day reached"
    left = _wait_left(lease)
    if left > 0:
        return f"not switched: selection rate limited, retry in {math.ceil(left)} s"
    return None


async def slow(name):
    """The client says the exit is slow: move to another egress IP if the limits allow. None if there is no lease."""
    lease = _live(name)
    if lease is None:
        return None
    async with lease.lock:
        refusal = _slow_refusal(lease)
        if refusal:
            return view(lease, refusal)
        label, egress = _label(lease.target), lease.egress
        chosen = await _select(lease, lambda t: _label(t) == label or bool(egress) and t.egress == egress)
        if chosen is None:  # a slow exit is still better than none
            return view(lease, "not switched: no other exit passed the probe")
        _assign(lease, chosen, "switched: the client reported a slow exit")
        return view(lease)


def _loss(lease):
    """Why the current exit is lost judging by the pool and upstream state, or None."""
    target = lease.target
    if isinstance(target, Upstream):
        if not target.up:
            return "upstream is down"
        if target.egress and lease.egress and target.egress != lease.egress:
            # Not a loss: the same upstream, but the client must learn the new address
            lease.egress = lease.exit_id = target.egress
            lease.generation += 1
        return None
    current = pool.get(target.key) or reserve.get(target.key)
    if current is None:
        return "proxy left the pool"
    lease.target = current
    if current.egress_flip > lease.chosen_at or (current.egress and current.egress != lease.egress):
        return "proxy changed its egress IP"
    return None


async def _switch(lease, why, label):
    """Replace a lost exit, or remember to do it once the selection rate limit allows."""
    if _switches_today(lease) >= lease.max_switches_per_day:
        lease.retry = None
        lease.reason = f"{why}; max_switches_per_day reached"
        return
    if _wait_left(lease) > 0:
        lease.retry = (why, label)
        lease.reason = f"{why}; switch deferred by the selection rate limit"
        return
    chosen = await _select(lease, lambda t: _label(t) == label)
    _assign(lease, chosen, f"switched: {why}" if chosen else f"{why}; no exit passed the probe")


async def _lose(lease, why):
    label = _label(lease.target)
    log(f"lease {lease.name}: lost exit {lease.egress or '?'} via {label}: {why}")
    lease.target, lease.state, lease.latency, lease.colo = None, "lost", None, None  # refuse while selecting
    lease.reason = why
    if lease.on_loss == "switch":
        await _switch(lease, why, label)


async def _recheck(lease):
    async with lease.lock:
        if leases.get(lease.name) is not lease:
            return
        if lease.retry and lease.on_loss == "switch":
            await _switch(lease, *lease.retry)
            return
        if lease.state != "active":
            return
        why = _loss(lease)
        if why is None:
            result = await _probe(lease.target, lease.probe_url)
            why = _loss(lease)  # the pool may have changed during the probe
            if why is None:
                if result is not None and result.ok:
                    lease.latency, lease.colo, lease.fails = result.latency, result.colo, 0
                else:
                    lease.fails += 1
                    if lease.fails >= LEASE_LOSS_FAILS:
                        why = f"probe failed {lease.fails} times in a row"
        if why:
            await _lose(lease, why)


async def recheck_leases():
    """One round: drop the expired leases, probe the exit of every active one."""
    _expire()
    current = list(leases.values())
    results = await asyncio.gather(*(_recheck(x) for x in current), return_exceptions=True)
    for lease, result in zip(current, results):
        if isinstance(result, Exception):
            log(f"lease {lease.name}: recheck error: {result!r}")


def kick():
    """Recheck the leases now instead of waiting for the next round."""
    if _wake is not None:
        _wake.set()


async def lease_loop():
    global _wake
    _wake = asyncio.Event()
    while True:
        try:
            await asyncio.wait_for(_wake.wait(), LEASE_REPROBE_SECONDS)
        except TimeoutError:
            pass
        _wake.clear()
        try:
            await recheck_leases()
        except Exception as e:
            log(f"lease loop error: {e!r}")


def route(name):
    """For request routing: ("none", None) without a lease, ("refuse", None) for a lease without an exit,
    else ("proxy", Proxy) or ("upstream", Upstream). Read-only."""
    lease = leases.get(name)
    if lease is None or lease.expires <= time.time():
        return "none", None
    if lease.state != "active" or lease.target is None:
        return "refuse", None
    return _via(lease.target), lease.target
