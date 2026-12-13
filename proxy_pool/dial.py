import asyncio
import time

from .config import UPSTREAM_TIMEOUT
from .errors import Dead, Refused, Slow, UpstreamDown
from .upstream import UPSTREAMS, pick_upstream
from .util import close, ip_literal


# --- connecting through a proxy --------------------------------------------------------------

async def read_head(reader, limit=65536):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = await reader.read(4096)
        if not chunk:
            raise ConnectionError("eof in head")
        data += chunk
        if len(data) > limit:
            raise ValueError("head too large")
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest


async def handshake(p, reader, writer, host, port):
    """Asks proxy p to open a tunnel to host:port (the proxy resolves the name)."""
    if p.scheme == "http":
        hp = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        writer.write(f"CONNECT {hp} HTTP/1.1\r\nHost: {hp}\r\n\r\n".encode())
        await writer.drain()
        try:
            head, rest = await read_head(reader, 16384)
        except (ConnectionError, ValueError) as e:
            raise Dead(f"bad CONNECT reply: {e}")
        status = head.split(b"\r\n", 1)[0].split()
        if len(status) < 2 or not status[0].startswith(b"HTTP/"):
            raise Dead("not an http proxy")
        if status[1] != b"200":
            raise Refused(f"CONNECT {status[1].decode(errors='replace')}")
        if rest:  # the proxy sent extra bytes before the tunnel started: dishonest
            raise Dead("data after CONNECT reply")
    elif p.scheme == "socks5":
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        r = await reader.readexactly(2)
        if r != b"\x05\x00":
            raise Dead(f"socks5 greeting {r!r}")
        ip = ip_literal(host)
        if ip is not None:
            addr = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
        else:
            h = host.encode("ascii")
            addr = b"\x03" + bytes([len(h)]) + h
        writer.write(b"\x05\x01\x00" + addr + port.to_bytes(2, "big"))
        await writer.drain()
        r = await reader.readexactly(4)
        if r[0] != 5:
            raise Dead("socks5 bad reply")
        if r[1] != 0:
            raise Refused(f"socks5 reply {r[1]}")
        n = {1: 4, 4: 16}.get(r[3])
        if n is None:
            n = (await reader.readexactly(1))[0]
        await reader.readexactly(n + 2)
    elif p.scheme == "socks4":  # socks4a: the proxy resolves the name
        writer.write(b"\x04\x01" + port.to_bytes(2, "big") + b"\x00\x00\x00\x01\x00"
                     + host.encode("ascii") + b"\x00")
        await writer.drain()
        r = await reader.readexactly(8)
        if r[0] != 0:
            raise Dead("socks4 bad reply")
        if r[1] != 0x5A:
            raise Refused(f"socks4 reply {r[1]}")
    else:
        raise Dead(f"unknown scheme {p.scheme}")


async def open_upstream(u, host, port):
    """TCP to host:port through SOCKS5 upstream u. No answer or a hang at the greeting: UpstreamDown (and an
    out-of-schedule probe); the upstream could not connect to host:port: OSError. An upstream that hangs at CONNECT
    (the tunnel is dead but the probe has not noticed yet) cannot be told apart from a dead proxy here, so dial
    counts such failures as Slow (penalized only if the request then succeeds through another proxy), and
    recheck failures count only after a successful upstream probe (settle_deferred)."""
    if not u.ip or not u.up:
        raise UpstreamDown(f"upstream {u.name} is down")
    writer = None
    try:
        async with asyncio.timeout(UPSTREAM_TIMEOUT):
            reader, writer = await asyncio.open_connection(u.ip, u.port)
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            greeting = await reader.readexactly(2)
        if greeting != b"\x05\x00":
            raise OSError(f"bad upstream greeting {greeting!r}")
    except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError) as e:
        close(writer)
        u.kick()  # one failed connection does not take the pool down: the probe decides
        raise UpstreamDown(f"upstream {u.name} {e.__class__.__name__}: {e}")
    except BaseException:
        close(writer)
        raise
    try:
        ip = ip_literal(host)
        if ip is not None:
            addr = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
        else:
            h = host.encode("idna")
            addr = b"\x03" + bytes([len(h)]) + h
        writer.write(b"\x05\x01\x00" + addr + port.to_bytes(2, "big"))
        await writer.drain()
        r = await reader.readexactly(4)
        if r[0] == 5 and r[1] == 5:  # the proxy answered with RST through a live tunnel: definitely its fault
            raise ConnectionRefusedError("upstream reply 5 (connection refused)")
        if r[0] != 5 or r[1] != 0:
            raise OSError(f"upstream reply {r[1]}")
        n = {1: 4, 4: 16}.get(r[3])
        if n is None:
            n = (await reader.readexactly(1))[0]
        await reader.readexactly(n + 2)
        return reader, writer
    except asyncio.IncompleteReadError as e:
        close(writer)
        raise OSError("upstream closed") from e
    except BaseException:
        close(writer)
        raise


async def dial(p, host, port, timeout, connect_timeout=None, u=None):
    """A tunnel to host:port through p (and upstream u; if not given, the live one with the lowest load). Returns
    (reader, writer) or raises Dead/Refused/Slow/UpstreamDown."""
    if UPSTREAMS and u is None:
        u = pick_upstream()
        if u is None:
            raise UpstreamDown("no live upstream")
    writer = None
    t0 = time.monotonic()
    try:
        async with asyncio.timeout(min(timeout, connect_timeout or timeout)):
            if u is not None:
                reader, writer = await open_upstream(u, p.host, p.port)
            else:
                reader, writer = await asyncio.open_connection(p.host, p.port)
    except (OSError, asyncio.TimeoutError) as e:  # the proxy itself is unreachable: its fault
        close(writer)
        if u is not None and not isinstance(e, ConnectionRefusedError):  # or the VPN tunnel is stuck, no way to tell
            u.kick()
            raise Slow(f"connect {e.__class__.__name__}: {e}")
        raise Dead(f"connect {e.__class__.__name__}: {e}")
    try:
        async with asyncio.timeout(max(timeout - (time.monotonic() - t0), 1)):
            await handshake(p, reader, writer, host, port)
            return reader, writer
    except (Dead, Refused):
        close(writer)
        raise
    except asyncio.TimeoutError:
        close(writer)
        raise Slow("handshake timeout")
    except (OSError, asyncio.IncompleteReadError) as e:
        close(writer)
        if u is not None:  # the upstream (VPN tunnel) may have caused the drop too
            raise Slow(f"{e.__class__.__name__}: {e}")
        raise Dead(f"{e.__class__.__name__}: {e}")
    except ValueError as e:
        close(writer)
        raise Dead(f"{e.__class__.__name__}: {e}")
    except BaseException:  # cancelled, e.g. another dial of the same request won
        close(writer)
        raise
