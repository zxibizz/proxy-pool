import time

from .config import MAX_LATENCY, REL_ALPHA


class Proxy:
    __slots__ = ("scheme", "host", "port", "latency", "fails", "check_fails", "ok", "egress",
                 "added", "last_ok", "uses", "ttfb", "cx", "rel", "passes", "served", "egress_flip")

    def __init__(self, scheme, host, port):
        self.scheme, self.host, self.port = scheme, host, port
        self.latency = None  # EWMA of the full CHECK_URL request during checks, seconds
        self.ttfb = None  # EWMA of time to the server's first reply during checks (tunnel + TLS to CHECK_URL), seconds
        self.cx = 0.0  # EWMA of client requests' excess over what is expected for the site (host_excess), seconds
        self.rel = 1.0  # EWMA of reliability, 0..1: checks, client requests, drops
        self.fails = 0  # consecutive, in real requests
        self.check_fails = 0  # consecutive, in checks
        self.ok = False  # in rotation
        self.egress = ""
        self.egress_flip = 0.0  # when a check last saw a different egress IP (rotating gateway)
        self.added = time.time()
        self.last_ok = 0.0
        self.uses = 0
        self.passes = 0  # total checks passed
        self.served = 0  # client requests that got a server reply

    @property
    def key(self):
        return f"{self.scheme}://{self.host}:{self.port}"

    @property
    def base(self):
        return self.ttfb if self.ttfb is not None else (self.latency or MAX_LATENCY)

    @property
    def score(self):
        """Selection score in seconds, lower is better: time to the server's first reply during checks plus the excess
        on client requests (never below half of that time), divided by reliability."""
        t = self.base
        return max(t + self.cx, t / 2) / max(self.rel, 0.05)

    def client_ok(self, excess):
        self.observe(True)
        if excess is not None:
            self.cx += 0.3 * (excess - self.cx)

    def observe(self, ok, ttfb=None):
        self.rel += REL_ALPHA * ((1.0 if ok else 0.0) - self.rel)
        if ttfb is not None:
            self.ttfb = ttfb if self.ttfb is None else 0.7 * self.ttfb + 0.3 * ttfb

    def good(self, latency, ttfb=None):
        self.latency = latency if self.latency is None else 0.7 * self.latency + 0.3 * latency
        self.observe(True, ttfb)
        self.cx *= 0.7  # client excess fades without new requests: a proxy that is not picked would not get any
        self.fails = self.check_fails = 0
        self.ok = True
        self.passes += 1
        self.last_ok = time.time()
