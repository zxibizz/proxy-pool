"""Leases: managed sticky sessions. A client may name its targets (probe_url, otherwise CHECK_URL stands in); the pool picks
an exit that reaches all of them and keeps that exit until it is lost, until the client reports it slow, or until a new
target of the client is out of its reach. Exits change rarely on purpose: the target may tie an account to the IP address it
sees."""

import asyncio
import math
import time
from dataclasses import dataclass, field

from . import probe as probe_mod
from . import upstream as upstream_mod
from .checker import is_banned
from .config import (
    CHECK_TIMEOUT, CHECK_URL, LEASE_CANDIDATES, LEASE_LOSS_FAILS, LEASE_MAX_PROBES_PER_MINUTE, LEASE_MIN_AGE, LEASE_MIN_REL,
    LEASE_MIN_SELECT_INTERVAL, LEASE_PORT_RANGE, LEASE_PROBE_TIMEOUT, LEASE_REPROBE_SECONDS, LEASE_SLOW_SECONDS, LEASE_TTL,
    LEASE_TTL_MAX, MAX_SESSIONS, NAME_RE, RECHECK_SECONDS,
)
from .proxy import Proxy
from .state import background, leases, pool, port_leases, probe_times, reserve, stats
from .upstream import Upstream, live_upstreams
from .util import ip_literal, log

DAY = 86400
TTL_MIN = 60
MAX_PROBE_URLS = 5
LIMIT_REACHED = "max_switches_per_day reached"
NOT_ALLOWED = "upstream no longer allowed"
NO_EXIT = "no exit passed the probe"
NO_BUDGET = "probe budget exhausted"
NO_PORT = "no free lease port"
VERIFY_POLL = 1.0  # how often a restored lease looks whether its exit has been checked
_wake = None  # asyncio.Event of lease_loop: out-of-schedule recheck


class SessionLimit(ValueError):
    """There are already MAX_SESSIONS leases."""


@dataclass(eq=False)
class Lease:
    name: str
    probe_url: list = field(default_factory=list)  # URLs an exit must reach, all of them; empty: CHECK_URL is probed
    prefer_egress: str = ""
    upstreams: list = field(default_factory=list)  # upstreams allowed as exits, by name or host:port
    prefer_upstream_margin: float = 0.0  # an upstream wins if its probe is at most this much slower than the best proxy
    min_switch_seconds: int = 1800
    max_switches_per_day: int = 4
    on_loss: str = "refuse"  # "refuse" or "switch"
    ttl: int = LEASE_TTL  # 0: never expires
    wants_port: bool = False  # the "port" parameter of the client

    port: int | None = None  # the lease port held, of LEASE_PORT_RANGE
    target: Proxy | Upstream | None = None
    # "active", "lost", "unavailable" or "verifying" (restored by persist.py, refuses until the exit is seen again);
    # "deleted" in a reply to a request that outlived it
    state: str = "unavailable"
    generation: int = 0  # +1 on every change of exit
    since: float = 0.0  # when the current exit was first taken
    latency: float | None = None
    colo: str | None = None
    reason: str = ""
    fails: int = 0  # failed probes in a row
    switches: list = field(default_factory=list)  # times of the changes of exit during the last day
    reported: dict = field(default_factory=dict)  # exit_id -> when the client reported it slow
    expires: float = 0.0  # math.inf with ttl 0
    egress: str = ""  # egress IP of the exit when it was chosen
    exit_id: str | None = None  # the last exit, kept while there is none: the egress IP, or the target if unknown
    chosen_at: float = 0.0
    selected_at: float = 0.0  # last selection, successful or not
    selected_url: list = field(default_factory=list)  # probe_url of the last completed selection; rechecks go by it
    urgent: bool = False  # to be rechecked out of schedule
    kicked_at: float = 0.0  # when route() last asked for that
    retry: tuple | None = None  # (why, label of the lost target): a switch deferred by the selection rate limit
    verify_at: float = 0.0  # when a "verifying" lease is looked at again
    lost_why: str = ""  # verification failed, the switch waits for the restored pool to be checked
    verify_until: float = 0.0  # when waiting for the exit to be seen ends; 0 until the restored pool is checked
    probe_after: float = 0.0  # no verification probe before this, after a failed one
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


def _deadline(ttl):
    return time.time() + ttl if ttl else math.inf


def _number(params, key, default, low, high, kind=int):
    value = params.get(key, default)
    allowed = (int, float) if kind is float else (int,)
    if isinstance(value, bool) or not isinstance(value, allowed) or not low <= value <= high:
        what = "a number" if kind is float else "an integer"
        raise ValueError(f"{key} must be {what} from {low} to {high}")
    return kind(value)


def parse_probe_urls(value):
    """A probe_url of a client (a URL, a list of URLs or an empty one of either) as a list without duplicates."""
    urls = [value] if isinstance(value, str) and value else [] if value == "" else value
    if not isinstance(urls, list) or not all(isinstance(x, str) for x in urls):
        raise ValueError("probe_url must be a URL or a list of URLs")
    if len(urls) > MAX_PROBE_URLS:
        raise ValueError(f"probe_url may list at most {MAX_PROBE_URLS} URLs")
    for url in urls:
        probe_mod.validate_probe_url(url)
    return list(dict.fromkeys(urls))


def _ttl(params):
    value = params.get("ttl")
    if type(value) is int and value == 0:
        return 0
    try:
        return _number(params, "ttl", min(LEASE_TTL, LEASE_TTL_MAX), TTL_MIN, LEASE_TTL_MAX)
    except ValueError as e:
        raise ValueError(f"{e}, or 0 to never expire") from None


def parse_params(params):
    """The lease parameters of a client request with defaults filled in; ValueError with a message for the client."""
    if not isinstance(params, dict):
        raise ValueError("parameters must be an object")
    known = ("probe_url", "prefer_egress", "upstreams", "prefer_upstream_margin", "min_switch_seconds",
             "max_switches_per_day", "on_loss", "ttl", "port")
    unknown = sorted(str(k) for k in params if k not in known)
    if unknown:
        raise ValueError(f"unknown parameters: {', '.join(unknown)}")
    probe_url = parse_probe_urls(params.get("probe_url", ""))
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
    wants_port = params.get("port", False)
    if not isinstance(wants_port, bool):
        raise ValueError("port must be true or false")
    return {
        "probe_url": probe_url,
        "prefer_egress": prefer_egress,
        "upstreams": list(upstreams),
        "prefer_upstream_margin": _number(params, "prefer_upstream_margin", 0.0, 0, 60, float),
        "min_switch_seconds": _number(params, "min_switch_seconds", 1800, 0, DAY),
        "max_switches_per_day": _number(params, "max_switches_per_day", 4, 0, 1000),
        "on_loss": on_loss,
        "ttl": _ttl(params),
        "wants_port": wants_port,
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
    reason = lease.reason if reason is None else reason
    if lease.wants_port and lease.port is None and LEASE_PORT_RANGE and lease.state != "deleted":
        reason = f"{reason}; {NO_PORT}" if reason else NO_PORT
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
        "ttl": lease.ttl,
        "expires": None if lease.expires == math.inf else lease.expires,
        "reason": reason,
        "port": lease.port,
    }


def _live(name):
    """The lease by name, dropping it if it has expired."""
    lease = leases.get(name)
    if lease is not None and lease.expires <= time.time():
        _forget(name)
        return None
    return lease


def _expire():
    now = time.time()
    for name in [n for n, x in leases.items() if x.expires <= now]:
        _forget(name)


def _forget(name):
    _release_port(leases.pop(name))


def _release_port(lease):
    if lease.port is not None:
        del port_leases[lease.port]
        lease.port = None


def _take_port(lease, number):
    lease.port = number
    port_leases[number] = lease.name


def _set_port(lease):
    """Gives the lease the lease port it asks for, the lowest free one, or takes the port back."""
    if not lease.wants_port:
        _release_port(lease)
    elif lease.port is None:
        _expire()  # an expired lease holds its port until it is dropped
        number = next((x for x in LEASE_PORT_RANGE if x not in port_leases), None)
        # _expire may have dropped this very lease: a port held by it would never be freed
        if number is not None and leases.get(lease.name) is lease:
            _take_port(lease, number)


def restore_ports(restored):
    """Ports of the leases just loaded: the saved number if it is still in the range and free, else a new one."""
    others = []
    for lease in restored:
        number, lease.port = lease.port, None
        if lease.wants_port and number in LEASE_PORT_RANGE and number not in port_leases:
            _take_port(lease, number)
        else:
            others.append(lease)
    for lease in others:  # only now: a new number must not be one that another lease had
        _set_port(lease)


def port_holder(port):
    """The name of the lease that holds this lease port; None if no live lease does."""
    lease = _live(port_leases.get(port))
    return None if lease is None else lease.name


def _exit_id(target, result=None):
    """What the site tells exits apart by: the egress IP, or the target itself while that is unknown."""
    return target.egress or (result.egress if result else "") or _label(target)


def _allowed(lease, target):
    """Whether the parameters of the lease let the target be its exit: `upstreams` limits upstreams, never proxies."""
    return not isinstance(target, Upstream) or target.name in lease.upstreams or target.spec in lease.upstreams


def _reported_at(lease, exit_id):
    """When the client reported this exit slow; 0 if it did not or LEASE_SLOW_SECONDS have passed."""
    at = lease.reported.get(exit_id, 0)
    return at if time.time() - at < LEASE_SLOW_SECONDS else 0


def _rank(lease, exit_id):
    """Order of preference: exits the client has not reported, then those reported longest ago; among equals the
    previous exit, then the preferred egress."""
    return (_reported_at(lease, exit_id), exit_id != lease.exit_id,
            bool(lease.prefer_egress) and exit_id != lease.prefer_egress)


def _candidates(lease, avoid):
    now = time.time()
    found = {p.key: p for p in pool.values() if p.ok}
    for key, p in reserve.items():
        found.setdefault(key, p)
    # Age and reliability filter newcomers only: an address the account already knows is always worth a probe
    known = {lease.exit_id, lease.prefer_egress}
    proxies = [p for p in found.values()
               if p.egress and (p.egress in known or now - p.added >= LEASE_MIN_AGE and p.rel >= LEASE_MIN_REL)
               and p.egress_flip < now - DAY and not is_banned(p) and not avoid(p)]
    # The previous exit and the preferred egress come first, so that the limit on candidates cannot cut them off;
    # reported exits come last, so that they do not crowd out the others
    proxies.sort(key=lambda p: (*_rank(lease, p.egress), p.score))
    ups = [u for u in live_upstreams() if _allowed(lease, u) and not avoid(u)]
    found, cut = proxies[:LEASE_CANDIDATES], proxies[LEASE_CANDIDATES:]
    # The last resorts are probed on top of the limit, or a lease could end up with no exit while one passes: the
    # previous exit and the one reported longest ago
    last = [next((p for p in cut if p.egress == lease.exit_id), None),
            next((p for p in cut if _reported_at(lease, p.egress)), None)]
    return found + [p for p in dict.fromkeys(last) if p] + ups


def _cost(urls):
    """Probes one check of a target takes: one per URL, one of CHECK_URL without any."""
    return len(urls) or 1


def _budget_free_at(urls=()):
    """When LEASE_MAX_PROBES_PER_MINUTE allows a check of a target at these urls; 0 if it does now."""
    now = time.time()
    while probe_times and not 0 <= now - probe_times[0] < 60:
        probe_times.popleft()
    # A cap below the number of URLs lets such a check through once the window is empty
    over = len(probe_times) + min(_cost(urls), LEASE_MAX_PROBES_PER_MINUTE) - LEASE_MAX_PROBES_PER_MINUTE
    if LEASE_MAX_PROBES_PER_MINUTE <= 0 or over <= 0:
        return 0
    return probe_times[over - 1] + 60


def _grant(wanted, urls):
    """How many of `wanted` targets the cap for all leases allows to check now, each at all the urls; the caller must
    probe them. A sliding window."""
    _budget_free_at()  # drops the probes older than a minute
    each = _cost(urls)
    granted = wanted
    if LEASE_MAX_PROBES_PER_MINUTE > 0:
        granted = max(0, min(wanted, (LEASE_MAX_PROBES_PER_MINUTE - len(probe_times)) // each))
        if not probe_times:  # or a cap below the number of URLs would never let such a lease be probed
            granted = max(granted, min(wanted, 1))
        probe_times.extend([time.time()] * (granted * each))
    stats["lease_probes"] += granted * each
    stats["lease_probes_skipped"] += (wanted - granted) * each
    return granted


async def _probe(target, urls):
    """Probes all the urls through the target in parallel, CHECK_URL if there are none. The slowest result if every one
    passed, else None."""
    results = await asyncio.gather(*(_probe_url(target, url) for url in urls or [CHECK_URL]))
    if not all(r is not None and r.ok for r in results):
        return None
    return max(results, key=lambda r: r.latency)


async def _probe_url(target, url):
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


def _current(target):
    """The target as the pool or the upstream list has it now, None if it is gone or down."""
    if isinstance(target, Upstream):
        return target if target.up else None
    return pool.get(target.key) or reserve.get(target.key)


def _usable(proxy):
    return not is_banned(proxy) and (proxy.ok or proxy.key in reserve)


def _still_there(target, egress, egress_flip):
    """Whether a probed target can still be taken: present, in rotation, and with the address it was probed with."""
    current = _current(target)
    if current is None or current.egress != egress:
        return False
    return isinstance(current, Upstream) or (_usable(current) and current.egress_flip == egress_flip)


def _moved(lease, current):
    """Whether the current exit no longer has the address it was chosen with."""
    changed = bool(current.egress) and current.egress != lease.egress
    if isinstance(current, Upstream):
        return changed and bool(lease.egress)
    return changed or current.egress_flip > lease.chosen_at


def _wait_left(lease):
    return lease.selected_at + LEASE_MIN_SELECT_INTERVAL - time.time()


async def _select(lease, avoid=lambda target: False):
    """Probe the candidates in parallel: ((target, probe result), "") of the winner, or (None, why there is none).
    The one place that enforces max_switches_per_day: once it is reached, only the previous exit is probed.
    Short of probe budget, the previous exit and the preferred egress are probed first; (None, NO_BUDGET) means
    nothing was probed, and the lease must stay as it is."""
    targets = _candidates(lease, avoid)
    limited = lease.exit_id is not None and _switches_today(lease) >= lease.max_switches_per_day
    if limited:
        targets = [t for t in targets if _exit_id(t) == lease.exit_id]
    if targets:
        targets.sort(key=lambda t: _rank(lease, _exit_id(t)))
        targets = targets[:_grant(len(targets), lease.probe_url)]
        if not targets:
            return None, NO_BUDGET
        lease.selected_at = time.time()
    seen = [(t.egress, getattr(t, "egress_flip", 0.0)) for t in targets]
    results = await asyncio.gather(*(_probe(t, lease.probe_url) for t in targets))
    # A target may have gone or moved while being probed (the probe bans a proxy that substitutes certificates)
    ok = [(t, r) for t, r, was in zip(targets, results, seen) if r is not None and _still_there(t, *was)]
    # The probe may pass on an exit that is of no use to the client: one it reported is taken only if nothing else is left
    if ok:
        oldest = min(_reported_at(lease, _exit_id(*x)) for x in ok)
        ok = [x for x in ok if _reported_at(lease, _exit_id(*x)) == oldest]
    # Keeping the address an account already knows matters more than speed: the previous exit wins if it passed,
    # then the preferred egress
    for wanted in (lease.exit_id, lease.prefer_egress):
        same = [x for x in ok if wanted and _exit_id(*x) == wanted]
        if same:
            return min(same, key=lambda x: x[1].latency), ""
    proxy = min((x for x in ok if not isinstance(x[0], Upstream)), key=lambda x: x[1].latency, default=None)
    up = min((x for x in ok if isinstance(x[0], Upstream)), key=lambda x: x[1].latency, default=None)
    if up and (proxy is None or up[1].latency <= proxy[1].latency + lease.prefer_upstream_margin):
        return up, ""
    if proxy:
        return proxy, ""
    return None, LIMIT_REACHED if limited else NO_EXIT


def _assign(lease, chosen, reason="", state="unavailable"):
    """Take the chosen exit, or leave the lease without one in `state`."""
    lease.retry = None
    lease.lost_why = ""
    lease.fails = 0
    lease.reason = reason
    lease.selected_url = lease.probe_url
    if chosen is None:
        lease.target, lease.state, lease.latency, lease.colo = None, state, None, None
        return
    target, result = chosen
    now = time.time()
    lease.egress = target.egress or result.egress or ""
    exit_id = _exit_id(target, result)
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


async def _reselect(lease):
    """The selection a put asks for. A working exit is kept if it reaches the new target."""
    if lease.state == "active" and _loss(lease) is None:
        if not _grant(1, lease.probe_url):
            lease.reason = NO_BUDGET
            return
        lease.selected_at = time.time()
        result = await _probe(lease.target, lease.probe_url)
        if _loss(lease) is None and result is not None:
            lease.latency, lease.colo, lease.fails = result.latency, result.colo, 0
            lease.selected_url, lease.reason = lease.probe_url, ""
            return
    chosen, why = await _select(lease)
    if chosen:
        _assign(lease, chosen)
    elif why == NO_BUDGET:
        lease.reason = why  # nothing was probed: the lease stays as it is
    elif why == LIMIT_REACHED:
        _assign(lease, None, why, "lost")
    elif lease.state == "active" and _loss(lease) is None:
        lease.reason = why  # better the old exit than none; selected_url stays, so the next put tries again
    else:
        _assign(lease, None, why)


def _reply(lease, reason=None):
    """view() for a request that waited: the lease may have been deleted meanwhile."""
    if leases.get(lease.name) is not lease:
        lease.target, lease.state = None, "deleted"
        return view(lease, "the lease was deleted")
    return view(lease, reason)


async def put(name, params):
    """Create a lease or update it; selects an exit for a new one, a new probe_url, a lease without an exit or one
    whose exit the new parameters do not allow."""
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ValueError("session name must be 1 to 64 characters of A-Z, a-z, 0-9, '.', '_' or '-'")
    params = parse_params(params)
    lease = _live(name)
    if lease is None:
        _expire()
        if len(leases) >= MAX_SESSIONS:
            raise SessionLimit(f"too many sessions (MAX_SESSIONS={MAX_SESSIONS})")
        lease = leases[name] = Lease(name=name, **params)
    # The only place a put sets them, together and before waiting for the lock: the latest put wins
    lease.ttl, lease.expires = params["ttl"], _deadline(params["ttl"])
    async with lease.lock:
        if leases.get(name) is not lease:
            return _reply(lease)
        for key, value in params.items():
            if key != "ttl":  # set above with expires; an older put here would split the pair
                setattr(lease, key, value)
        _set_port(lease)
        if lease.state == "verifying":
            await _verify(lease)  # never a selection while the exit may still be there
            if lease.state == "verifying":
                return _reply(lease, "verifying the restored exit, retry later")
        if stats["restoring"] and lease.state != "active" and lease.exit_id is not None:
            return _reply(lease, "the restored pool is being checked, retry later")  # little to choose from yet
        if lease.state != "active" or lease.probe_url != lease.selected_url or not _allowed(lease, lease.target):
            left = _wait_left(lease)
            if left > 0:
                return _reply(lease, f"selection rate limited, retry in {math.ceil(left)} s")
            await _reselect(lease)
        return _reply(lease)


def get(name):
    """The view of a lease (and its TTL starts over), or None."""
    lease = _live(name)
    if lease is None:
        return None
    lease.expires = _deadline(lease.ttl)
    return view(lease)


def delete(name):
    """Forget a lease; its last view, or None if there was none."""
    lease = _live(name)
    if lease is None:
        return None
    last = view(lease)
    _forget(name)
    return last


def _slow_refusal(lease):
    if lease.state == "verifying":
        return "not switched: the lease is verifying its exit"
    if lease.state != "active":
        return f"not switched: the lease is {lease.state}, put it again"
    left = lease.since + lease.min_switch_seconds - time.time()
    if left > 0:
        return f"not switched: min_switch_seconds, {math.ceil(left)} s left"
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
        if leases.get(name) is not lease:
            return _reply(lease)
        refusal = _slow_refusal(lease)
        if refusal:
            return view(lease, refusal)
        label, egress = _label(lease.target), lease.egress
        # Only an accepted report counts: a refused one may be about the exit before this one
        lease.reported = {x: at for x, at in lease.reported.items() if _reported_at(lease, x)}
        lease.reported[lease.exit_id] = time.time()
        chosen, why = await _select(lease, lambda t: _label(t) == label or bool(egress) and t.egress == egress)
        if chosen is None:  # a slow exit is still better than none
            why = why if why in (LIMIT_REACHED, NO_BUDGET) else "no other exit passed the probe"
            return _reply(lease, f"not switched: {why}")
        _assign(lease, chosen, "switched: the client reported a slow exit")
        return _reply(lease)


def _loss(lease):
    """Why the current exit is lost judging by the parameters of the lease and the pool and upstream state, or None."""
    target = lease.target
    if not _allowed(lease, target):
        return NOT_ALLOWED
    if isinstance(target, Upstream):
        if not target.up:
            return "upstream is down"
        if _moved(lease, target):
            # Not a loss: the same upstream, but the client must learn the new address
            lease.egress = lease.exit_id = target.egress
            lease.generation += 1
        return None
    current = _current(target)
    if current is None:
        return "proxy left the pool"
    lease.target = current
    if is_banned(current):
        return "proxy banned for certificate substitution"
    return "proxy changed its egress IP" if _moved(lease, current) else None


async def _switch(lease, why, label):
    """Replace a lost exit, or remember to do it once the selection rate limit allows."""
    if _wait_left(lease) > 0:
        lease.retry = (why, label)
        lease.reason = f"{why}; switch deferred by the selection rate limit"
        return
    chosen, failure = await _select(lease, lambda t: _label(t) == label)
    if chosen:
        _assign(lease, chosen, f"switched: {why}")
    elif failure == NO_BUDGET:
        lease.retry = (why, label)
        lease.reason = f"{why}; switch deferred: {failure}"
    else:
        _assign(lease, None, f"{why}; {failure}", "lost" if failure == LIMIT_REACHED else "unavailable")


async def _lose(lease, why):
    label = _label(lease.target) if lease.target else ""  # none: the exit of a restored lease did not come back
    lease.lost_why = ""
    log(f"lease {lease.name}: lost exit {lease.egress or '?'} via {label or '?'}: {why}")
    lease.target, lease.state, lease.latency, lease.colo = None, "lost", None, None  # refuse while selecting
    lease.reason = why
    if lease.on_loss == "switch":
        await _switch(lease, why, label)


def _unconfirmed(lease):
    """Why the exit of a restored lease cannot be taken back; "" if it can be probed, None if it is too early to tell:
    the pool has no passed check of the proxy, or no probe of the upstream has passed, since the start."""
    target = lease.target
    if target is None:
        return "the exit was not restored"
    if not _allowed(lease, target):
        return NOT_ALLOWED
    if isinstance(target, Upstream):
        if not (target.up and target.gen):
            # The VPN may still be connecting: no verdict before the restored pool is checked
            return "upstream is down" if target.down_total and not stats["restoring"] else None
        current = target
    else:
        current = _current(target)
        if current is None:
            return "proxy left the pool"
        if is_banned(current):
            return "proxy banned for certificate substitution"
    lease.target = current
    if _moved(lease, current):
        return "the exit changed its egress IP"
    # A failed check is no loss, as for any lease: the proxy is waited for while the pool keeps it
    return "" if isinstance(current, Upstream) or _usable(current) else None


def _waited_too_long(lease):
    """Whether the exit has not been seen for RECHECK_SECONDS after the whole restored pool was checked, plus the time
    one more check of it takes."""
    if stats["restoring"]:
        return False
    lease.verify_until = lease.verify_until or time.time() + RECHECK_SECONDS + CHECK_TIMEOUT
    return time.time() >= lease.verify_until


async def _verify(lease):
    """A restored lease: take the same exit back if it is seen again with the same egress IP and reaches the target."""
    lease.verify_at = time.time() + VERIFY_POLL
    why = lease.lost_why or _unconfirmed(lease)
    if why is None:
        if not _waited_too_long(lease):
            return
        why = "the exit was not seen again after the restart"
    if not why:
        if time.time() < lease.probe_after:
            lease.verify_at = lease.probe_after
            return
        if not _grant(1, lease.selected_url):
            lease.verify_at = max(lease.verify_at, _budget_free_at(lease.selected_url))
            return
        target = lease.target
        seen = (target.egress, getattr(target, "egress_flip", 0.0))
        result = await _probe(target, lease.selected_url)
        if leases.get(lease.name) is not lease:
            return
        why = _unconfirmed(lease)  # the pool may have changed during the probe
        if why is None:
            return
        if not why:
            if result is not None:
                if not _still_there(target, *seen):
                    return
                lease.state, lease.latency, lease.colo = "active", result.latency, result.colo
                lease.fails, lease.reason = 0, ""
                log(f"lease {lease.name}: exit {lease.egress or '?'} via {_label(target)} verified after the restart")
                return
            lease.fails += 1
            if lease.fails < LEASE_LOSS_FAILS:
                lease.probe_after = lease.verify_at = time.time() + max(VERIFY_POLL, LEASE_MIN_SELECT_INTERVAL)
                return
            why = f"probe failed {lease.fails} times in a row after the restart"
    if lease.on_loss == "switch" and stats["restoring"]:
        lease.lost_why = why  # there is little to choose from yet
        return
    await _lose(lease, why)


async def _recheck(lease):
    async with lease.lock:
        if leases.get(lease.name) is not lease:
            return
        if lease.state == "verifying":
            await _verify(lease)
            return
        if lease.retry and lease.on_loss == "switch":
            if stats["restoring"]:
                return
            await _switch(lease, *lease.retry)
            return
        if lease.state != "active":
            return
        why = _loss(lease)
        if why is None:
            if not _grant(1, lease.selected_url):
                return  # skipped, not failed
            # A new probe_url no exit has passed yet must not cost the lease its exit: check by the one it was chosen by
            result = await _probe(lease.target, lease.selected_url)
            why = _loss(lease)  # the pool may have changed during the probe
            if why is None:
                if result is not None:
                    lease.latency, lease.colo, lease.fails = result.latency, result.colo, 0
                else:
                    lease.fails += 1
                    if lease.fails >= LEASE_LOSS_FAILS:
                        why = f"probe failed {lease.fails} times in a row"
        if why:
            await _lose(lease, why)


def _retry_at(lease):
    """When a restored lease is to be looked at, or the switch deferred by the selection rate limit or the probe budget
    is due; None for neither."""
    if lease.state == "verifying":
        return lease.verify_at
    if not (lease.retry and lease.on_loss == "switch"):
        return None
    if stats["restoring"]:
        return time.time() + VERIFY_POLL  # not before the restored pool is checked
    return max(lease.selected_at + LEASE_MIN_SELECT_INTERVAL, _budget_free_at(lease.probe_url))


async def recheck_leases(due_only=False):
    """One round: drop the expired leases, probe the exit of every active one. With due_only, take just the leases
    marked by kick(), the restored ones being verified and those whose deferred switch is due."""
    _expire()
    now = time.time()
    current = [x for x in leases.values()
               if not due_only or x.urgent or (_retry_at(x) is not None and _retry_at(x) <= now)]
    for lease in current:
        lease.urgent = False
    results = await asyncio.gather(*(_recheck(x) for x in current), return_exceptions=True)
    for lease, result in zip(current, results):
        if isinstance(result, Exception):
            log(f"lease {lease.name}: recheck error: {result!r}")


def kick(lease=None):
    """Recheck one lease, or all of them, now instead of waiting for the next round."""
    for x in [lease] if lease else leases.values():
        x.urgent = True
    if _wake is not None:
        _wake.set()


def kick_name(name):
    """Recheck the lease of this name after its request failed, at most once per selection interval."""
    lease = leases.get(name)
    if lease is not None and time.time() - lease.kicked_at >= LEASE_MIN_SELECT_INTERVAL:
        lease.kicked_at = time.time()
        kick(lease)


async def lease_loop():
    global _wake
    _wake = asyncio.Event()
    next_round = time.time() + LEASE_REPROBE_SECONDS
    while True:
        due = min([next_round] + [t for t in map(_retry_at, leases.values()) if t is not None])
        try:
            await asyncio.wait_for(_wake.wait(), max(due - time.time(), 0.01))
        except TimeoutError:
            pass
        _wake.clear()
        try:
            full = time.time() >= next_round
            if full:
                next_round = time.time() + LEASE_REPROBE_SECONDS
            await recheck_leases(due_only=not full)
        except Exception as e:
            log(f"lease loop error: {e!r}")


def route(name):
    """For request routing: ("none", None) without a lease, ("refuse", None) for a lease without a usable exit,
    else ("proxy", Proxy) or ("upstream", Upstream). Never switches: an exit that no longer looks like the chosen one
    is refused and left to lease_loop. The exit IP the lease recorded must be known and be the one the target has now."""
    lease = leases.get(name)
    if lease is None or lease.expires <= time.time():
        return "none", None
    if lease.state != "active" or lease.target is None:
        return "refuse", None
    current = _current(lease.target)
    usable = current is not None and (isinstance(current, Upstream) or _usable(current))
    if not usable or not _allowed(lease, current) or _moved(lease, current):
        if time.time() - lease.kicked_at >= LEASE_MIN_SELECT_INTERVAL:  # not on every refused request
            lease.kicked_at = time.time()
            kick(lease)
        return "refuse", None
    if not (lease.egress and current.egress == lease.egress):
        return "refuse", None
    return _via(current), current
