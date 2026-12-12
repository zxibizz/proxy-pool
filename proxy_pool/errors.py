class Dead(Exception):
    """The proxy does not respond or replies with garbage: penalize it."""


class Refused(Exception):
    """The proxy is alive but refused this destination: no penalty, try the next one."""


class Slow(Exception):
    """The proxy accepted TCP but did not reply in time: it is unclear whether the proxy or the destination is at fault.
    Penalized only if the request later succeeds through another proxy (so the destination is reachable)."""


class UpstreamDown(Exception):
    """The upstream (UPSTREAMS) is unavailable: not the pool proxy's fault, no penalty."""


class LeaseRefused(ConnectionError):
    """The session's lease has no exit: the request is denied rather than sent from another address."""
