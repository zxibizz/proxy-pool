"""Shared fixtures: a clean proxy_pool.state for every test, a Proxy factory and fakes for network objects."""

import asyncio
import copy
import itertools
import os
import time
from collections import deque

import pytest

# proxy_pool.config reads the environment at import time: the tests must see the defaults.
for _name in (
    "UPSTREAMS", "UPSTREAM", "ALLOWED_PORTS", "PICK_TOP_MIN", "PICK_TOP_SHARE", "FAILS_TO_SUSPEND", "DROP_BURST",
    "DIAL_ATTEMPTS", "DIAL_TIMEOUT", "HEDGE_DELAY", "CHECK_URL", "CHECK_EXPECT", "MAX_LATENCY", "RECHECK_DROP", "RESERVE_FAILS", "RESERVE_MAX",
    "RESERVE_TTL", "REL_ALPHA", "MAX_CONNS", "LEASE_MAX_PROBES_PER_MINUTE", "LEASE_PORT_RANGE",
    "LEASE_PORTS", "AUTH_PORT",
    "STATE_FILE", "STATE_SAVE_SECONDS",
):
    os.environ.pop(_name, None)

from proxy_pool import checker, routing, state  # noqa: E402
from proxy_pool.proxy import Proxy  # noqa: E402

_INITIAL_STATE = {
    name: copy.deepcopy(value)
    for name, value in vars(state).items()
    if not name.startswith("__") and isinstance(value, (dict, list, set, deque))
}


def _reset_state():
    for name, initial in _INITIAL_STATE.items():
        current = getattr(state, name)
        current.clear()
        if isinstance(current, (list, deque)):
            current.extend(copy.deepcopy(initial))
        else:
            current.update(copy.deepcopy(initial))


@pytest.fixture(autouse=True)
def clean_state():
    _reset_state()
    yield
    _reset_state()


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """A test that forgets to fake the dialer must fail instead of connecting anywhere."""

    async def refuse(*args, **kwargs):
        raise AssertionError("unfaked dial")

    monkeypatch.setattr(checker, "dial", refuse)
    monkeypatch.setattr(routing, "dial", refuse)
    monkeypatch.setattr(routing, "open_upstream", refuse)


@pytest.fixture
def make_proxy():
    """Factory of live proxies. `score` sets the time to first byte, which equals Proxy.score while rel is 1."""
    numbers = itertools.count(1)

    def make(*, host=None, port=8080, scheme="http", ok=True, egress=None, score=1.0, latency=None, rel=1.0,
             egress_flip=0.0, added=None, in_pool=True):
        n = next(numbers)
        p = Proxy(scheme, host or f"203.0.113.{n}", port)
        p.ok = ok
        p.egress = f"198.51.100.{n}" if egress is None else egress
        p.ttfb = score
        p.latency = latency
        p.rel = rel
        p.egress_flip = egress_flip
        p.added = time.time() if added is None else added
        p.last_ok = time.time()
        if in_pool:
            state.pool[p.key] = p
        return p

    return make


class FakeWriter:
    """The parts of asyncio.StreamWriter the package uses; keeps everything written."""

    def __init__(self, on_write=None):
        self.data = bytearray()
        self.closed = False
        self.on_write = on_write

    def write(self, data):
        self.data += data
        if self.on_write:
            self.on_write(data)

    async def drain(self):
        pass

    async def start_tls(self, *args, **kwargs):
        pass

    def can_write_eof(self):
        return True

    def write_eof(self):
        pass

    def close(self):
        self.closed = True


class FakeUpstream:
    def __init__(self):
        self.gen = 0
        self.downs = 0
        self.conns = 0
        self.kicks = 0

    def kick(self):
        self.kicks += 1


def stream(*chunks, eof=True):
    """A StreamReader preloaded with bytes; must be called inside a running loop."""
    reader = asyncio.StreamReader()
    for chunk in chunks:
        reader.feed_data(chunk)
    if eof:
        reader.feed_eof()
    return reader
