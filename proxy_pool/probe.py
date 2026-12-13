"""An anonymous GET of a client's target through one given candidate: a pool proxy or a VPN upstream.

A probe only observes: whatever it sees, the proxy's reliability, latency, failure counters and the check statistics
stay as they were, so it cannot affect rotation. The one exception is a forged certificate, which bans the proxy
exactly as a health check would."""

import asyncio
import ssl
import string
import time
import urllib.parse
from dataclasses import dataclass

from .checker import confirm_and_ban
from .config import TLS
from .dial import dial, open_upstream
from .upstream import Upstream
from .util import close, ip_literal, log

MAX_URL = 2048
MAX_REPLY = 64 * 1024  # limit on what is read of a reply
LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")
LABEL_CHARS = set(string.ascii_lowercase + string.digits + "-_")


def validate_probe_url(url):
    """Checks a client's probe URL and returns (host in IDNA form, path with query); ValueError says what is wrong.

    IP literals, single-label names and local suffixes are refused: through a VPN exit the name is resolved on its
    side, and internal hosts must not be probed. This is not full protection against public names that point to
    private addresses; the lease API is for the administrator only."""
    if len(url) > MAX_URL:
        raise ValueError(f"URL is longer than {MAX_URL} characters")
    if any(c == " " or not c.isprintable() for c in url):
        raise ValueError("URL contains spaces or control characters")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError as e:
        raise ValueError(f"malformed URL: {e}") from None
    if parts.scheme != "https":
        raise ValueError("only https URLs can be probed")
    if "@" in parts.netloc:
        raise ValueError("credentials in the URL are not allowed")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("invalid port") from None
    if port not in (None, 443):
        raise ValueError("only port 443 is allowed")
    if "[" in parts.netloc:
        raise ValueError("the host must be a name, not an IP address")
    if not parts.hostname:
        raise ValueError("the URL has no host")
    try:  # before the IP check: IDNA turns full-width digits and dots into ASCII ones
        host = parts.hostname.encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError:
        raise ValueError("invalid host name") from None
    labels = host.split(".")
    if len(host) > 253 or not all(0 < len(x) <= 63 and set(x) <= LABEL_CHARS for x in labels):
        raise ValueError("invalid host name")
    # A numeric or hex last label is an IPv4 address in one of its short spellings (127.1, 0x7f000001)
    if ip_literal(host) is not None or labels[-1].isdigit() or labels[-1].startswith("0x"):
        raise ValueError("the host must be a name, not an IP address")
    if len(labels) < 2 or f".{host}".endswith(LOCAL_SUFFIXES):
        raise ValueError("local host names are not allowed")
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return host, urllib.parse.quote(path, safe=string.punctuation)  # non-ASCII is percent-encoded


@dataclass
class ProbeResult:
    ok: bool  # a 2xx or 3xx reply with complete headers
    status: int | None
    latency: float | None  # from the start of the dial to the end of the reply headers, seconds
    colo: str | None  # Cloudflare data center, from the cf-ray header
    egress: str
    error: str
    data: bytes = b""  # the reply as far as it was read


def parse_head(data):
    """(status, headers) of the final reply in data, or None while its headers are incomplete."""
    while True:
        head, sep, data = data.partition(b"\r\n\r\n")
        if not sep:
            return None
        lines = head.decode("latin-1").split("\r\n")
        status = lines[0].split()
        if len(status) < 2 or not status[0].startswith("HTTP/") or len(status[1]) != 3 or not status[1].isdecimal():
            raise ValueError("not an HTTP reply")
        if status[1].startswith("1"):  # interim reply (103 Early Hints): the real one follows
            continue
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        return int(status[1]), headers


async def probe(target, url, timeout, until=None):
    """GETs url through target (a Proxy or an Upstream) within timeout seconds. Never raises for a failed probe.
    Stops at the reply headers and closes the connection, so a slow or endless body does not count against anyone.
    With `until`, the body is read on until until(reply so far) is true, for a caller that needs it.
    A certificate error through a proxy is confirmed through other proxies before returning, outside timeout."""
    egress = target.egress
    direct = isinstance(target, Upstream)
    writer = None
    data = bytearray()
    reply = None
    error = ""
    host = ""
    forged = False
    t0 = time.monotonic()
    try:
        host, path = validate_probe_url(url)
        async with asyncio.timeout(timeout):
            if direct:
                reader, writer = await open_upstream(target, host, 443)
            else:
                reader, writer = await dial(target, host, 443, timeout)
            await writer.start_tls(TLS, server_hostname=host)
            writer.write(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n"
                         f"Accept: */*\r\nConnection: close\r\n\r\n".encode("ascii"))
            await writer.drain()
            while len(data) < MAX_REPLY and (reply is None or until is not None and not until(data)):
                chunk = await reader.read(min(8192, MAX_REPLY - len(data)))
                if not chunk:
                    break
                data += chunk
                reply = reply or parse_head(bytes(data))
    except ssl.SSLCertVerificationError as e:
        forged = not direct
        error = f"certificate error: {e}"
    except Exception as e:
        error = f"{e.__class__.__name__}: {e}" if str(e) else e.__class__.__name__
    finally:
        close(writer)
    latency = time.monotonic() - t0
    if forged:
        try:
            await confirm_and_ban(target, host, "client probe")
        except Exception as e:
            log(f"probe: could not confirm the certificate of {host}: {e.__class__.__name__}: {e}")
    if reply is None:
        return ProbeResult(False, None, None, None, egress, error or "incomplete reply")
    status, headers = reply
    ok = 200 <= status < 400
    _, dash, colo = headers.get("cf-ray", "").rpartition("-")
    return ProbeResult(ok, status, latency, colo if dash and colo else None, egress, "" if ok else f"HTTP {status}",
                       bytes(data))
