import os
import re
import ssl
import urllib.parse


def env(name, default):
    return type(default)(os.environ.get(name, default))


LISTEN_PORT = env("LISTEN_PORT", 8080)
METRICS_PORT = env("METRICS_PORT", 9100)
SOURCES_FILE = env("SOURCES_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "sources.txt"))
REFRESH_SECONDS = env("REFRESH_SECONDS", 1800)
RECHECK_SECONDS = env("RECHECK_SECONDS", 120)
RECHECK_DROP = env("RECHECK_DROP", 3)
CHECK_URL = env("CHECK_URL", "https://www.cloudflare.com/cdn-cgi/trace")
CHECK_EXPECT = env("CHECK_EXPECT", "ip=")
CHECK_TIMEOUT = env("CHECK_TIMEOUT", 10.0)
CHECK_CONCURRENCY = env("CHECK_CONCURRENCY", 300)
MAX_LATENCY = env("MAX_LATENCY", 6.0)
# Max seconds for the TCP connect from a candidate check to the proxy itself: dead ones (about 95%) free their
# CHECK_CONCURRENCY slot sooner, without extra concurrent connections through the tunnel. 0: CHECK_TIMEOUT.
CANDIDATE_CONNECT_TIMEOUT = env("CANDIDATE_CONNECT_TIMEOUT", 0.0)
DIAL_TIMEOUT = env("DIAL_TIMEOUT", 6.0)
FIRST_BYTE_TIMEOUT = env("FIRST_BYTE_TIMEOUT", 10.0)
DIAL_ATTEMPTS = env("DIAL_ATTEMPTS", 6)
# Requests without a session: a tunnel still not open after HEDGE_DELAY seconds gets a second attempt through another
# proxy next to it, and the first to open wins. 0: off.
HEDGE_DELAY = env("HEDGE_DELAY", min(1.5, DIAL_TIMEOUT))
if not 0 <= HEDGE_DELAY <= DIAL_TIMEOUT:
    raise SystemExit(f"HEDGE_DELAY: {HEDGE_DELAY}: expected 0 to DIAL_TIMEOUT ({DIAL_TIMEOUT}) seconds")
FAILS_TO_SUSPEND = env("FAILS_TO_SUSPEND", 2)
IDLE_TIMEOUT = env("IDLE_TIMEOUT", 300.0)
HANDSHAKE_TIMEOUT = env("HANDSHAKE_TIMEOUT", 30.0)
MAX_CONNS = env("MAX_CONNS", 2000)
# Certificate substitution (MITM): besides CHECK_URL, every check does a certificate-verified TLS handshake with a
# random domain out of TLS_CHECK_HOSTS and the clients' TLS_CHECK_RECENT most frequent domains of the last hour,
# since many proxies intercept selectively. A bad certificate bans for MITM_BAN_SECONDS (survives refreshes).
TLS_CHECK_HOSTS = [h.strip() for h in env("TLS_CHECK_HOSTS", "github.com,www.wikipedia.org").split(",") if h.strip()]
TLS_CHECK_RECENT = env("TLS_CHECK_RECENT", 3)
MITM_BAN_SECONDS = env("MITM_BAN_SECONDS", 86400)
PROXY_ADDRESS = env("PROXY_ADDRESS", "")  # proxy address for clients (host:port), used in the examples on the page
# Host of the lease ports for clients, shown on the web UI (api.py). Empty: the host of PROXY_ADDRESS.
LEASE_PORT_HOST = env("LEASE_PORT_HOST", "")
UI_FILE = env("UI_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui.html"))
STICKY_TTL = env("STICKY_TTL", 1800.0)
READY_MIN = env("READY_MIN", 3)
MAX_CANDIDATES = env("MAX_CANDIDATES", 40000)
# Comma-separated SOCKS5 host:port that all outgoing connections go through (empty: direct).
# UPSTREAM is the old name, for a single upstream.
UPSTREAM = ",".join(x.strip() for x in env("UPSTREAMS", env("UPSTREAM", "")).split(",") if x.strip())
UPSTREAM_TIMEOUT = env("UPSTREAM_TIMEOUT", 3.0)  # upstream TCP connect + greeting; longer means the upstream is stuck
UPSTREAM_PROBE_SECONDS = env("UPSTREAM_PROBE_SECONDS", 10)  # how often to probe the upstream itself (TLS to CHECK_URL)
# Selection: egress IPs are ranked by the score (Proxy.score) of their best proxy; a random one is taken from the
# top PICK_TOP_SHARE, but at least PICK_TOP_MIN egresses (IP diversity beats speed). The rest are for retries.
PICK_TOP_SHARE = env("PICK_TOP_SHARE", 0.33)
PICK_TOP_MIN = env("PICK_TOP_MIN", 10)
REL_ALPHA = env("REL_ALPHA", 0.2)  # weight of a new outcome in reliability
DROP_BURST = env("DROP_BURST", 3)  # drops on this many different proxies within 2 s mean a VPN failure, held against none
# Reserve: proxies removed from the pool that used to be good (passed RESERVE_MIN_PASSES checks or served a client).
# With fewer than RESERVE_BELOW alive, every recheck starts with the RESERVE_BATCH best of the reserve (within the
# same CHECK_CONCURRENCY limit); a refresh checks them first. Forgotten after RESERVE_FAILS failures in the reserve
# or RESERVE_TTL after the last success; the reserve holds at most RESERVE_MAX.
RESERVE_BELOW = env("RESERVE_BELOW", 50)
RESERVE_BATCH = env("RESERVE_BATCH", 30)
RESERVE_MAX = env("RESERVE_MAX", 500)
RESERVE_FAILS = env("RESERVE_FAILS", 6)
RESERVE_TTL = env("RESERVE_TTL", 86400)
RESERVE_MIN_PASSES = env("RESERVE_MIN_PASSES", 3)
# Leases: managed sticky sessions whose exit is chosen by probing the client's own target (leases.py).
LEASE_REPROBE_SECONDS = env("LEASE_REPROBE_SECONDS", 300)  # how often the current exit of every lease is probed
LEASE_PROBE_TIMEOUT = env("LEASE_PROBE_TIMEOUT", 15.0)
LEASE_CANDIDATES = env("LEASE_CANDIDATES", 8)  # proxies probed per selection, on top of the lease's upstreams
LEASE_MIN_AGE = env("LEASE_MIN_AGE", 1800)  # a proxy qualifies after this many seconds in the pool
LEASE_MIN_REL = env("LEASE_MIN_REL", 0.8)  # and with at least this reliability
LEASE_LOSS_FAILS = env("LEASE_LOSS_FAILS", 2)  # failed probes in a row that lose the exit
LEASE_SLOW_SECONDS = env("LEASE_SLOW_SECONDS", 21600)  # an exit reported slow is a last resort for this long; 0: off
LEASE_TTL = env("LEASE_TTL", 3600)  # default lifetime of a lease not refreshed by its client
LEASE_TTL_MAX = env("LEASE_TTL_MAX", 86400)
MAX_SESSIONS = env("MAX_SESSIONS", 32)
LEASE_MIN_SELECT_INTERVAL = env("LEASE_MIN_SELECT_INTERVAL", 60)  # per lease, between two selections
LEASE_MAX_PROBES_PER_MINUTE = env("LEASE_MAX_PROBES_PER_MINUTE", 120)  # all leases together; 0: no cap
# The pool, the bans and the leases are saved here and restored at start (persist.py). Empty: off.
STATE_FILE = env("STATE_FILE", "")
STATE_SAVE_SECONDS = max(1, env("STATE_SAVE_SECONDS", 60))
# HTTPS only: a password, cookie or token must not go in clear text through a third-party proxy.
ALLOWED_PORTS = {int(x) for x in env("ALLOWED_PORTS", "443").split(",") if x.strip()}

SCHEMES = {"http": "http", "https": "http", "socks4": "socks4", "socks4a": "socks4",
           "socks5": "socks5", "socks5h": "socks5"}
LINE_RE = re.compile(r"(?:([a-z0-9]+)://)?(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})(?!\d)", re.I)
TLS = ssl.create_default_context()


CHECK = urllib.parse.urlsplit(CHECK_URL)
# Management API for leases (api.py): its own port, every request needs the bearer token.
API_PORT = env("API_PORT", 0)  # 0: off
API_LISTEN = env("API_LISTEN", "")  # empty: all IPv4 interfaces; "::" for IPv6
API_TOKEN = env("API_TOKEN", "")
API_TOKEN_FILE = env("API_TOKEN_FILE", "")  # read at start; takes precedence over API_TOKEN
API_MAX_BODY = env("API_MAX_BODY", 16384)
# Both HTTP servers (httpserver.py): connections served at once and seconds to receive a whole request.
API_MAX_CONNECTIONS = env("API_MAX_CONNECTIONS", 16)
METRICS_MAX_CONNECTIONS = env("METRICS_MAX_CONNECTIONS", 32)
HTTP_REQUEST_DEADLINE = env("HTTP_REQUEST_DEADLINE", 10)
if env("AUTH_PORT", 0):
    raise SystemExit("AUTH_PORT was removed: clients that cannot log in use lease ports (LEASE_PORT_RANGE)")

NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")  # lease names


LEASE_PORTS_MAX = 1000  # in LEASE_PORT_RANGE


def parse_port_range(text):
    """ "N-M" or "N" as a tuple of ports, empty text as no ports; a mistake stops the start."""
    text = text.strip()
    if not text:
        return ()
    match = re.fullmatch(r"([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?", text)
    if not match:
        raise SystemExit(f"LEASE_PORT_RANGE: {text!r}: expected a port or a range such as 8090-8099")
    first, last = int(match[1]), int(match[2] or match[1])
    if not (1 <= first <= 65535 and 1 <= last <= 65535):
        raise SystemExit(f"LEASE_PORT_RANGE: {text!r}: a port is from 1 to 65535")
    if first > last:
        raise SystemExit(f"LEASE_PORT_RANGE: {text!r}: the first port is above the last one")
    if last - first >= LEASE_PORTS_MAX:
        raise SystemExit(f"LEASE_PORT_RANGE: {text!r}: at most {LEASE_PORTS_MAX} ports")
    return tuple(range(first, last + 1))


if os.environ.get("LEASE_PORTS"):
    raise SystemExit("LEASE_PORTS was replaced by LEASE_PORT_RANGE and the port field of a lease")
# Proxy ports without a login, handed out to leases that ask for one: for clients that cannot authenticate to a proxy.
LEASE_PORT_RANGE = parse_port_range(env("LEASE_PORT_RANGE", ""))  # empty: off
