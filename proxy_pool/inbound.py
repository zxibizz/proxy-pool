import asyncio
import base64
import ipaddress
import re

from .checker import note_host
from .config import ALLOWED_PORTS, HANDSHAKE_TIMEOUT, MAX_CONNS
from .errors import LeaseRefused
from .leases import port_holder
from .routing import Attempt, connect_via_pool, tunnel
from .state import stats
from .util import close, ip_literal


# --- inbound: HTTP proxy and SOCKS5 on one port -------------------------------------------------

HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*"
                     r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.?$")


def valid_host(host):
    return ip_literal(host) is not None or bool(HOST_RE.match(host))


def http_reply(cw, code, text, extra=""):
    body = (text + "\n").encode()
    cw.write(f"HTTP/1.1 {code}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {len(body)}\r\n"
             f"Connection: close\r\n{extra}\r\n".encode() + body)


def split_hostport(s, default_port):
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    host, _, port = s.rpartition(":")
    if not host:
        return s, default_port
    return host, int(port)


PINS_REMOVED = "egress= pins were removed, use a lease"
BAD_LOGIN = 'the password names the session type: "sticky" or "lease"'


def parse_login(user, password):
    """(sticky session, lease, refusal) of a proxy login. The password names the session type, the username the session:
    "sticky" keeps the sticky session <user> and never looks at leases, "lease" binds the connection to the lease <user>,
    the way a lease port does. Without a username and a password there is no session. Any other login is refused: a
    client that lost or mistyped a part of it must not be sent through the pool unnoticed. So is a password that asks for
    a removed egress= pin, which would let the client think it is pinned."""
    if password.startswith("egress="):
        return None, None, PINS_REMOVED
    if not user and not password:
        return None, None, None
    if user and password == "sticky":
        return user, None, None
    if user and password == "lease":
        return None, user, None
    return None, None, BAD_LOGIN


def bind(session, lease):
    """(session key, Attempt) of a request. With a lease, from a lease port or from the login, the key is the lease's
    name, and only the exit of that lease will do."""
    if lease is None:
        return session, Attempt()
    return lease, Attempt(lease_only=True)


def refuse_free_port():
    """Counts a request on a lease port that no lease holds: it never goes to the pool."""
    stats["requests_denied"] += 1
    stats["lease_port_refused"] += 1


async def handle_http(first, cr, cw, lease_port=None):
    async with asyncio.timeout(HANDSHAKE_TIMEOUT):
        head, rest = await read_head_with(first, cr)
    lines = head.decode("latin-1").split("\r\n")
    try:
        method, target, version = lines[0].split(" ", 2)
    except ValueError:
        http_reply(cw, "400 Bad Request", "bad request line")
        return
    headers = lines[1:]
    session = asked = refusal = None
    for h in headers:
        name, _, value = h.partition(":")
        if name.strip().lower() == "proxy-authorization":
            kind, _, cred = value.strip().partition(" ")
            try:
                if kind.lower() != "basic":
                    raise ValueError("not a Basic login")
                user, _, password = base64.b64decode(cred.strip(), validate=True).decode().partition(":")
                session, asked, refusal = parse_login(user, password)
            except ValueError:  # a login that cannot be read is not the same as no login
                session, asked, refusal = None, None, BAD_LOGIN
    if method.upper() == "CONNECT":
        try:
            host, port = split_hostport(target, 443)
        except ValueError:
            host, port = "", 0
        if not valid_host(host):
            http_reply(cw, "400 Bad Request", "bad CONNECT target")
            return
        if port not in ALLOWED_PORTS:
            stats["requests_denied"] += 1
            http_reply(cw, "403 Forbidden", f"proxy-pool: port {port} not allowed, only "
                       f"{'/'.join(map(str, sorted(ALLOWED_PORTS)))}")
            return
        note_host(host)
        name = asked
        if lease_port is not None:  # on a lease port the login does not count
            name = port_holder(lease_port)
            if name is None:
                refuse_free_port()
                http_reply(cw, "502 Bad Gateway", f"proxy-pool: lease port {lease_port} has no lease")
                return
        elif refusal:
            stats["requests_denied"] += 1
            http_reply(cw, "502 Bad Gateway", f"proxy-pool: {refusal}")
            return
        session, att = bind(session, name)
        try:
            ur, uw, p = await connect_via_pool(host, port, session, att)
        except ConnectionError as e:
            refused = isinstance(e, LeaseRefused)
            stats["requests_denied" if refused else "requests_fail"] += 1
            if refused:
                stats["lease_port_refused"] += lease_port is not None
                e = f"lease {name} has no exit"
            http_reply(cw, "502 Bad Gateway", f"proxy-pool: {e}")
            return
        try:
            cw.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await cw.drain()
            if rest:  # the client sent ClientHello without waiting for the CONNECT reply
                cr = Prefixed(rest, cr)
            await tunnel(cr, cw, host, port, session, ur, uw, p, att)
        finally:
            att.release()
            close(uw)
        return
    stats["requests_denied"] += 1
    http_reply(cw, "403 Forbidden", "proxy-pool: only HTTPS (CONNECT to port "
               f"{'/'.join(map(str, sorted(ALLOWED_PORTS)))}); plain HTTP is not allowed")


class Prefixed:
    """StreamReader preceded by bytes already read."""

    def __init__(self, prefix, reader):
        self.prefix, self.reader = prefix, reader

    async def read(self, n=-1):
        if self.prefix:
            data, self.prefix = self.prefix, b""
            return data
        return await self.reader.read(n)


async def read_head_with(first, reader):
    data = first
    while b"\r\n\r\n" not in data:
        chunk = await reader.read(4096)
        if not chunk:
            raise ConnectionError("eof in head")
        data += chunk
        if len(data) > 65536:
            raise ValueError("head too large")
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest


async def socks5_negotiate(cr, cw):
    """SOCKS5 greeting and request. Returns (host, port, sticky session, lease of the login, why the login is refused),
    or None if the client was already refused."""
    n = (await cr.readexactly(1))[0]
    methods = await cr.readexactly(n)
    session = asked = refusal = None
    if 2 in methods:
        cw.write(b"\x05\x02")
        await cw.drain()
        await cr.readexactly(1)
        user = await cr.readexactly((await cr.readexactly(1))[0])
        password = await cr.readexactly((await cr.readexactly(1))[0])
        session, asked, refusal = parse_login(user.decode(errors="replace"), password.decode(errors="replace"))
        cw.write(b"\x01\x00")
    elif 0 in methods:
        cw.write(b"\x05\x00")
    else:
        cw.write(b"\x05\xff")
        return None
    await cw.drain()
    ver, cmd, _, atyp = await cr.readexactly(4)
    if atyp == 1:
        host = str(ipaddress.IPv4Address(await cr.readexactly(4)))
    elif atyp == 3:
        host = (await cr.readexactly((await cr.readexactly(1))[0])).decode("ascii", "replace")
    elif atyp == 4:
        host = str(ipaddress.IPv6Address(await cr.readexactly(16)))
    else:
        cw.write(b"\x05\x08\x00\x01" + b"\x00" * 6)
        return None
    port = int.from_bytes(await cr.readexactly(2), "big")
    if not valid_host(host):  # 0x01 — general failure
        cw.write(b"\x05\x01\x00\x01" + b"\x00" * 6)
        return None
    if cmd != 1:
        cw.write(b"\x05\x07\x00\x01" + b"\x00" * 6)
        return None
    if port not in ALLOWED_PORTS:  # 0x02 — connection not allowed by ruleset
        stats["requests_denied"] += 1
        cw.write(b"\x05\x02\x00\x01" + b"\x00" * 6)
        return None
    return host, port, session, asked, refusal


async def handle_socks5(cr, cw, lease_port=None):
    async with asyncio.timeout(HANDSHAKE_TIMEOUT):
        request = await socks5_negotiate(cr, cw)
    if request is None:
        return
    host, port, session, asked, refusal = request
    note_host(host)
    name = asked
    if lease_port is not None:  # on a lease port the login does not count
        name = port_holder(lease_port)
        if name is None:
            refuse_free_port()
            cw.write(b"\x05\x01\x00\x01" + bytes(6))  # general failure
            return
    elif refusal:
        stats["requests_denied"] += 1
        cw.write(b"\x05\x01\x00\x01" + bytes(6))  # general failure
        return
    session, att = bind(session, name)
    try:
        ur, uw, p = await connect_via_pool(host, port, session, att)
    except ConnectionError as e:
        refused = isinstance(e, LeaseRefused)
        stats["requests_denied" if refused else "requests_fail"] += 1
        code = 4  # host unreachable
        if refused:
            stats["lease_port_refused"] += lease_port is not None
            code = 1  # general failure
        cw.write(bytes([5, code, 0, 1]) + bytes(6))
        return
    try:
        cw.write(b"\x05\x00\x00\x01" + b"\x00" * 6)
        await cw.drain()
        await tunnel(cr, cw, host, port, session, ur, uw, p, att)
    finally:
        att.release()
        close(uw)


async def handle_client(cr, cw, lease_port=None):
    if stats["active_conns"] >= MAX_CONNS:
        close(cw)
        return
    stats["active_conns"] += 1
    try:
        first = await asyncio.wait_for(cr.read(1), HANDSHAKE_TIMEOUT)
        if first == b"\x05":
            await handle_socks5(cr, cw, lease_port)
        elif first.isalpha():  # HTTP method; close anything else (SOCKS4, direct TLS, garbage)
            await handle_http(first, cr, cw, lease_port)
        try:
            await cw.drain()
        except Exception:
            pass
    except Exception:
        pass
    finally:
        stats["active_conns"] -= 1
        close(cw)


def lease_handler(port):
    """The handle_client of a lease port: no login, everything goes through the exit of the lease that holds it."""

    async def handle(cr, cw):
        await handle_client(cr, cw, lease_port=port)

    return handle
