import time

from .config import DROP_BURST, FAILS_TO_SUSPEND
from .state import pending_drops, stats


def settle_drops(u):
    """Count tunnel drops and suspect failures (note_fault) seen through upstream u only after u's second
    successful probe with no failures in between (the first may have started before the fault): the VPN itself
    could have caused them."""
    keep = []
    for e in pending_drops:
        p, eu, downs, gen, t, suspend = e
        if eu is not u:
            keep.append(e)
            continue
        if downs != u.downs:
            continue
        # A tunnel drops all sessions at once, so DROP_BURST different proxies dropping
        # on this upstream within 2 s means the VPN did it
        if len({q.key for q, u2, _, _, t2, _ in pending_drops if u2 is u and abs(t2 - t) <= 2}) >= DROP_BURST:
            continue
        if u.gen >= gen + 2:
            p.observe(False)
            if suspend:
                suspend_fail(p)
        else:
            keep.append(e)
    pending_drops[:] = keep


def suspend_fail(p):
    p.fails += 1
    if p.fails >= FAILS_TO_SUSPEND:
        p.ok = False  # until the next successful check


def note_drop(p, u, downs):
    stats["drops"] += 1
    note_fault(p, u, downs)


def note_fault(p, u, downs, t=None, suspend=False):
    """A proxy fault the VPN could also have caused (tunnel drop, no reply in time): applied to reliability later,
    after probes of the upstream that carried the connection. suspend: also defer counting it in fails."""
    if u is None:
        p.observe(False)
        if suspend:
            suspend_fail(p)
    elif downs == u.downs and len(pending_drops) < 1000:
        pending_drops.append((p, u, downs, u.gen, t or time.monotonic(), suspend))
        u.kick()
