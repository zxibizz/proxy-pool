import asyncio
import os
import signal
import threading

from . import api, leases, persist, state
from .config import (
    API_LISTEN, API_PORT, AUTH_PORT, CHECK_CONCURRENCY, CHECK_URL, LEASE_PORT_RANGE, LISTEN_PORT,
    METRICS_MAX_CONNECTIONS, METRICS_PORT, RECHECK_SECONDS, REFRESH_SECONDS, STATE_FILE,
)
from .httpserver import Server
from .inbound import handle_client, handle_client_auth, lease_handler
from .pool import recheck_loop
from .sources import refresh_loop
from .status import Status, tick_loop
from .upstream import UPSTREAMS, upstream_loop
from .util import log


def check_ports():
    for name, port in (("LISTEN_PORT", LISTEN_PORT), ("METRICS_PORT", METRICS_PORT), ("API_PORT", API_PORT)):
        if AUTH_PORT > 0 and AUTH_PORT == port:
            raise SystemExit(f"AUTH_PORT and {name} are both {port}: AUTH_PORT needs a port of its own")
    for name, port in (("LISTEN_PORT", LISTEN_PORT), ("AUTH_PORT", AUTH_PORT), ("METRICS_PORT", METRICS_PORT),
                       ("API_PORT", API_PORT)):
        if port in LEASE_PORT_RANGE:
            raise SystemExit(f"LEASE_PORT_RANGE and {name} both use port {port}: a lease port needs a port of its own")


async def main():
    check_ports()
    token = api.load_token() if API_PORT > 0 else ""  # fail before anything is started
    state.LOOP = asyncio.get_running_loop()
    stop = asyncio.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: state.LOOP.call_soon_threadsafe(stop.set))
    lease_ports = f", lease ports {LEASE_PORT_RANGE[0]}-{LEASE_PORT_RANGE[-1]}" if LEASE_PORT_RANGE else ""
    log(f"start: listen :{LISTEN_PORT} (http+socks5){f', auth :{AUTH_PORT}' if AUTH_PORT > 0 else ''}"
        f"{lease_ports}, metrics :{METRICS_PORT}, check {CHECK_URL}, "
        f"refresh {REFRESH_SECONDS}s, recheck {RECHECK_SECONDS}s, concurrency {CHECK_CONCURRENCY}"
        f"{' per upstream' if UPSTREAMS else ''}, upstreams {', '.join(u.name for u in UPSTREAMS) or 'none (direct)'}"
        f"{f', api :{API_PORT}' if API_PORT > 0 else ''}")
    if STATE_FILE:
        persist.load(STATE_FILE)
    metrics = Server(("", METRICS_PORT), Status, METRICS_MAX_CONNECTIONS)
    threading.Thread(target=metrics.serve_forever, daemon=True).start()
    if API_PORT > 0:
        threading.Thread(target=api.make_server(API_LISTEN, API_PORT, token).serve_forever, daemon=True).start()
    listeners = [(handle_client, LISTEN_PORT)] + ([(handle_client_auth, AUTH_PORT)] if AUTH_PORT > 0 else [])
    listeners += [(lease_handler(port), port) for port in LEASE_PORT_RANGE]
    for handler, port in listeners:  # serving at once; the loop keeps each server alive
        await asyncio.start_server(handler, "", port, limit=1 << 20, backlog=1024)
    tasks = [asyncio.create_task(refresh_loop()), asyncio.create_task(recheck_loop()),
             asyncio.create_task(tick_loop()), asyncio.create_task(leases.lease_loop())]
    tasks += [asyncio.create_task(upstream_loop(u)) for u in UPSTREAMS]
    if STATE_FILE:
        tasks.append(asyncio.create_task(persist.save_loop(STATE_FILE)))
    await stop.wait()
    if STATE_FILE:
        persist.save(STATE_FILE)
    log("stopped")
    # Not a normal return: a source being fetched in a worker thread would hold up the exit for up to 30 s
    os._exit(0)


if __name__ == "__main__":
    asyncio.run(main())
