import asyncio
import threading

from . import api, leases, state
from .config import (
    API_LISTEN, API_PORT, CHECK_CONCURRENCY, CHECK_URL, LISTEN_PORT, METRICS_MAX_CONNECTIONS, METRICS_PORT,
    RECHECK_SECONDS, REFRESH_SECONDS,
)
from .httpserver import Server
from .inbound import handle_client
from .pool import recheck_loop
from .sources import refresh_loop
from .status import Status, tick_loop
from .upstream import UPSTREAMS, upstream_loop
from .util import log


async def main():
    token = api.load_token() if API_PORT > 0 else ""  # fail before anything is started
    state.LOOP = asyncio.get_running_loop()
    log(f"start: listen :{LISTEN_PORT} (http+socks5), metrics :{METRICS_PORT}, check {CHECK_URL}, "
        f"refresh {REFRESH_SECONDS}s, recheck {RECHECK_SECONDS}s, concurrency {CHECK_CONCURRENCY}"
        f"{' per upstream' if UPSTREAMS else ''}, upstreams {', '.join(u.name for u in UPSTREAMS) or 'none (direct)'}"
        f"{f', api :{API_PORT}' if API_PORT > 0 else ''}")
    metrics = Server(("", METRICS_PORT), Status, METRICS_MAX_CONNECTIONS)
    threading.Thread(target=metrics.serve_forever, daemon=True).start()
    if API_PORT > 0:
        threading.Thread(target=api.make_server(API_LISTEN, API_PORT, token).serve_forever, daemon=True).start()
    server = await asyncio.start_server(handle_client, "", LISTEN_PORT, limit=1 << 20, backlog=1024)
    tasks = [asyncio.create_task(refresh_loop()), asyncio.create_task(recheck_loop()),
             asyncio.create_task(tick_loop()), asyncio.create_task(leases.lease_loop())]
    tasks += [asyncio.create_task(upstream_loop(u)) for u in UPSTREAMS]
    async with server:
        await server.serve_forever()
    del tasks


if __name__ == "__main__":
    asyncio.run(main())
