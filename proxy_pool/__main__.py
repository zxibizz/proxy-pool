import asyncio
import threading
from http.server import ThreadingHTTPServer

from . import state
from .config import CHECK_CONCURRENCY, CHECK_URL, LISTEN_PORT, METRICS_PORT, RECHECK_SECONDS, REFRESH_SECONDS
from .inbound import handle_client
from .pool import recheck_loop
from .sources import refresh_loop
from .status import Status, tick_loop
from .upstream import UPSTREAMS, upstream_loop
from .util import log


async def main():
    state.LOOP = asyncio.get_running_loop()
    log(f"start: listen :{LISTEN_PORT} (http+socks5), metrics :{METRICS_PORT}, check {CHECK_URL}, "
        f"refresh {REFRESH_SECONDS}s, recheck {RECHECK_SECONDS}s, concurrency {CHECK_CONCURRENCY}"
        f"{' per upstream' if UPSTREAMS else ''}, upstreams {', '.join(u.name for u in UPSTREAMS) or 'none (direct)'}")
    threading.Thread(target=ThreadingHTTPServer(("", METRICS_PORT), Status).serve_forever, daemon=True).start()
    server = await asyncio.start_server(handle_client, "", LISTEN_PORT, limit=1 << 20, backlog=1024)
    tasks = [asyncio.create_task(refresh_loop()), asyncio.create_task(recheck_loop()),
             asyncio.create_task(tick_loop())]
    tasks += [asyncio.create_task(upstream_loop(u)) for u in UPSTREAMS]
    async with server:
        await server.serve_forever()
    del tasks


if __name__ == "__main__":
    asyncio.run(main())
