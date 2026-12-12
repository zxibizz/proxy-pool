# proxy-pool

**A self-healing pool of free public proxies behind one address: point your client at it, and dead proxies, slow proxies and certificate forgers become the pool's problem, not yours.**

[![CI](https://github.com/zxibizz/proxy-pool/actions/workflows/ci.yml/badge.svg)](https://github.com/zxibizz/proxy-pool/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)
[![GHCR](https://img.shields.io/badge/ghcr.io-zxibizz%2Fproxy--pool-2496ED?logo=docker&logoColor=white)](https://ghcr.io/zxibizz/proxy-pool)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)

## Why

- **One port, any client.** HTTP `CONNECT` and SOCKS5 on the same port. No SDK and no rotation logic in your code.
- **Failures are handled for you.** If a proxy cannot open the tunnel, or the server never answers, the request moves to the next proxy before your client notices.
- **Hostile proxies get banned.** Every check verifies TLS certificates; a proxy caught forging one is confirmed against other proxies and banned.
- **Sessions when you need them.** Stick to one exit IP by username, or pin an exact exit IP and get a refusal rather than a silent switch.
- **Nothing to install besides Python.** Standard library only, one container, a status page and Prometheus metrics built in.

```mermaid
flowchart LR
    C[Your clients] -->|HTTP CONNECT or SOCKS5 on one port| S[Proxy selection]
    S --> P[Free public proxies]
    S -.->|optional| V[Upstream SOCKS5 or VPN]
    V -.-> P
    P --> W[Target site]
    L[Public proxy lists] --> K[Collect and check]
    K --> S
```

## Quick start

```bash
docker run -p 8080:8080 -p 9100:9100 ghcr.io/zxibizz/proxy-pool
```

```bash
curl -x http://localhost:8080 https://www.cloudflare.com/cdn-cgi/trace
```

The `ip=` line in the answer is the exit IP of the proxy that served you. Run it again and you will usually get a different one.

The pool starts empty and fills as proxies pass their checks; until then requests get `502`. To wait until it is ready:

```bash
until curl -fs http://localhost:9100/readyz; do sleep 2; done
```

Then open <http://localhost:9100/> for the status page.

> [!WARNING]
> Neither port has authentication. On a machine that others can reach, publish them on loopback only: `-p 127.0.0.1:8080:8080 -p 127.0.0.1:9100:9100`.

## Usage

Only tunnels to port 443 (HTTPS) are allowed by default. Always keep certificate verification on.

### HTTP proxy and SOCKS5

```bash
curl -x http://localhost:8080 https://example.com/
curl -x socks5h://localhost:8080 https://example.com/
```

```python
import requests

requests.get("https://example.com/", proxies={"https": "http://localhost:8080"}, timeout=30)
```

Free proxies are slow and flaky by nature. Set timeouts and retry in your client.

### Sticky sessions

The proxy username names a session. A session keeps using the same proxy, and so the same exit IP, while that proxy stays healthy.

```bash
curl -x http://job1@localhost:8080 https://www.cloudflare.com/cdn-cgi/trace
curl -x socks5h://job1:x@localhost:8080 https://www.cloudflare.com/cdn-cgi/trace
```

If the proxy dies, the session moves to another one. An idle session is forgotten after `STICKY_TTL` (30 minutes). Sessions live in memory and do not survive a restart.

### Pinning an exit IP

When a session must never change its address, put `egress=<IP>` in the password, using an IP you got from the request above:

```bash
curl -x http://job1:egress=203.0.113.7@localhost:8080 https://www.cloudflare.com/cdn-cgi/trace
```

Only proxies exiting through that IP are used. Proxies seen changing their exit IP within the last 24 hours do not qualify. If none is available, the request is refused; it never falls back to another address. The username is optional: the pin applies without one too.

The password is not authentication. Any value other than `egress=<IP>` is ignored.

### Refusals

| Situation | HTTP | SOCKS5 reply |
|---|---|---|
| Plain `http://` request | `403` | |
| Port not in `ALLOWED_PORTS` | `403` | `0x02` |
| Malformed host name | `400` | `0x01` |
| No proxy could open the tunnel, or no proxy has the pinned exit IP | `502` | `0x04` |
| SOCKS5 command other than `CONNECT` | | `0x07` |

## How it works

1. **Collect.** Every `REFRESH_SECONDS` the pool downloads the public lists in [`sources.txt`](proxy_pool/sources.txt) (HTTP, SOCKS4, SOCKS5), and drops duplicates and non-public addresses. Candidates are IPv4 only.
2. **Check.** Each proxy must open a tunnel to `CHECK_URL`, complete a certificate-verified TLS handshake, return the expected response within `MAX_LATENCY`, and pass a second handshake with a random domain from `TLS_CHECK_HOSTS`. Survivors join at once. The pool is rechecked every `RECHECK_SECONDS`; a proxy that fails a check leaves rotation, and after `RECHECK_DROP` failures in a row it is removed.
3. **Score.** Lower is better: time to the server's first reply in checks, plus any extra delay seen on real requests (relative to what is normal for that site), divided by reliability.
4. **Select.** Many listed addresses share an exit IP, so the best proxy of each exit IP is ranked, and one is picked at random from the top third (at least 10). Diversity of addresses matters more than raw speed.
5. **Fail over.** Up to `DIAL_ATTEMPTS` proxies per request. If the tunnel opens but the server does not answer the TLS `ClientHello` in time, the same `ClientHello` is replayed through another proxy. Once data flows both ways, nothing is retried.
6. **Stick.** A named session stays on its proxy; a pinned session stays on its exit IP or is refused.
7. **Keep a reserve.** Good proxies that dropped out are remembered. When fewer than `RESERVE_BELOW` are alive, they are tried first.
8. **Ban forgers.** A certificate error, during a check or after a client aborts a handshake, is verified against up to two other proxies with different exit IPs. If they see a valid certificate, the offender is banned for `MITM_BAN_SECONDS`. A site with a broken certificate bans nobody.

### Upstreams (VPN)

By default, proxies see your IP address. Set `UPSTREAMS` to one or more SOCKS5 endpoints (without authentication), for example VPN exits, and all outgoing traffic goes through them: proxy connections, checks and list downloads.

```bash
docker run -p 127.0.0.1:8080:8080 -e UPSTREAMS="vpn-a:1080,vpn-b:1080" ghcr.io/zxibizz/proxy-pool
```

The names `vpn-a` and `vpn-b` must resolve from the container. Each upstream is probed separately, load is spread over the live ones, and an upstream outage is not held against the proxies. When all are down, requests are refused and checks wait; the pool never falls back to a direct connection.

## Configuration

Everything is set through environment variables. Durations are in seconds.

### Listeners and status page

| Variable | Default | Meaning |
|---|---|---|
| `LISTEN_PORT` | `8080` | Proxy port (HTTP `CONNECT` and SOCKS5) |
| `METRICS_PORT` | `9100` | Status page, JSON, metrics and health endpoints |
| `ALLOWED_PORTS` | `443` | Comma-separated destination ports. Meant for TLS: the client must speak first, and its first message may be replayed through another proxy |
| `PROXY_ADDRESS` | empty | `host:port` that clients use, shown in the examples on the status page |
| `UI_FILE` | bundled `ui.html` | HTML file of the status page |

### Collecting and checking

| Variable | Default | Meaning |
|---|---|---|
| `SOURCES_FILE` | bundled `sources.txt` | Proxy lists, one `URL [default scheme]` per line |
| `REFRESH_SECONDS` | `1800` | Pause between list downloads, counted from the end of the previous one |
| `MAX_CANDIDATES` | `40000` | Cap on proxies checked per refresh (random sample of the new ones; the reserve always goes first) |
| `RECHECK_SECONDS` | `120` | Pause between rechecks of the pool |
| `RECHECK_DROP` | `3` | Consecutive failed checks before a proxy is removed |
| `CHECK_URL` | `https://www.cloudflare.com/cdn-cgi/trace` | URL fetched through every proxy. The exit IP is read from an `ip=` line in the response; pinning depends on it |
| `CHECK_EXPECT` | `ip=` | Text the response must contain |
| `CHECK_TIMEOUT` | `10.0` | Time limit for a check of a pooled proxy |
| `CHECK_CONCURRENCY` | `300` | Parallel checks per check cycle, per upstream if any. Lower it on a weak router or VPN |
| `MAX_LATENCY` | `6.0` | A check slower than this fails |
| `CANDIDATE_CONNECT_TIMEOUT` | `0.0` | Limit for the TCP connect to a new candidate, so dead ones free their slot sooner. `0`: no separate limit |
| `READY_MIN` | `3` | Live proxies needed for `/readyz` to answer `200` |

### Certificate checks

| Variable | Default | Meaning |
|---|---|---|
| `TLS_CHECK_HOSTS` | `github.com,www.wikipedia.org` | Domains for the extra handshake, one picked at random per check |
| `TLS_CHECK_RECENT` | `3` | Also check pooled proxies against this many of your clients' most frequent domains of the last hour. `0` to disable |
| `MITM_BAN_SECONDS` | `86400` | How long a certificate forger stays banned (not across restarts) |

### Client requests

| Variable | Default | Meaning |
|---|---|---|
| `DIAL_TIMEOUT` | `6.0` | Time limit for one proxy to open a tunnel |
| `FIRST_BYTE_TIMEOUT` | `10.0` | Wait for the server's first reply before trying another proxy |
| `DIAL_ATTEMPTS` | `6` | Proxies tried per request |
| `FAILS_TO_SUSPEND` | `2` | Consecutive failures on requests before a proxy leaves rotation until its next good check |
| `HANDSHAKE_TIMEOUT` | `30.0` | Time a client has to finish the HTTP or SOCKS5 handshake |
| `IDLE_TIMEOUT` | `300.0` | An idle tunnel direction is closed after this |
| `MAX_CONNS` | `2000` | Maximum simultaneous client connections; extra ones are closed |
| `STICKY_TTL` | `1800.0` | Idle time after which a sticky session is forgotten |

### Selection

| Variable | Default | Meaning |
|---|---|---|
| `PICK_TOP_SHARE` | `0.33` | Share of the best exit IPs to pick from |
| `PICK_TOP_MIN` | `10` | Minimum number of exit IPs to pick from |
| `REL_ALPHA` | `0.2` | Weight of the newest outcome in the reliability average |

### Reserve

| Variable | Default | Meaning |
|---|---|---|
| `RESERVE_BELOW` | `50` | With fewer live proxies than this, rechecks also try the reserve |
| `RESERVE_BATCH` | `30` | Reserve proxies tried per recheck |
| `RESERVE_MAX` | `500` | Maximum size of the reserve |
| `RESERVE_FAILS` | `6` | Failures in the reserve before a proxy is forgotten |
| `RESERVE_TTL` | `86400` | Forgotten this long after the last successful check |
| `RESERVE_MIN_PASSES` | `3` | Checks a proxy must have passed to enter the reserve (or have served a client) |

### Upstreams

| Variable | Default | Meaning |
|---|---|---|
| `UPSTREAMS` | empty | Comma-separated SOCKS5 `host:port`, without authentication. Empty: direct |
| `UPSTREAM` | empty | Older name for a single upstream; ignored when `UPSTREAMS` is set |
| `UPSTREAM_TIMEOUT` | `3.0` | TCP connect and greeting to an upstream |
| `UPSTREAM_PROBE_SECONDS` | `10` | How often each upstream is probed |
| `DROP_BURST` | `3` | This many proxies dropping within 2 s on one upstream is blamed on the upstream |

## Endpoints

Served on `METRICS_PORT`:

| Endpoint | Returns |
|---|---|
| `GET /` | Status page: pool size, exit IPs, latency, traffic, proxy table, test button |
| `GET /status` | The same as JSON, including every live proxy with its score |
| `GET /metrics` | Prometheus metrics, prefixed `proxy_pool_` |
| `GET /healthz` | `200` while the event loop is alive |
| `GET /readyz` | `200` once at least `READY_MIN` proxies are alive, otherwise `503` |
| `POST /test` | One request through the pool: proxy used, exit IP, seconds, attempts |

```bash
curl -s http://localhost:9100/status
curl -s -X POST http://localhost:9100/test
```

## Deployment

### Docker

```bash
docker run -d --name proxy-pool --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:9100:9100 \
  ghcr.io/zxibizz/proxy-pool
```

### Docker Compose

```bash
docker compose -f examples/docker-compose.yml up -d
```

See [`examples/docker-compose.yml`](examples/docker-compose.yml).

### Kubernetes

```bash
kubectl apply -f examples/kubernetes/proxy-pool.yaml
```

The [manifest](examples/kubernetes/proxy-pool.yaml) runs one non-root replica with a read-only root filesystem and a ClusterIP Service. The pool and its sessions live in memory, so scale with care: replicas do not share them. Clients in the cluster use `http://proxy-pool:8080`.

### From source

```bash
python3 -m proxy_pool   # Python 3.12+, nothing to install
```

## Security

The proxies are strangers' machines. Treat every one of them as hostile.

- **HTTPS only.** By default only port 443 is tunneled. A proxy sees the destination and SNI, not the content.
- **Never send logins, cookies, tokens or API keys** through the pool.
- **Always verify certificates.** No `curl -k`, no `verify=False`. The pool's forger detection reduces the risk, it does not remove it.
- **Keep both ports private.** There is no authentication: anyone who reaches the proxy port can use it, and the status port exposes the pool.
- **Run it locked down:** read-only filesystem and a non-root user (the image runs as UID 65534).
- **Hide your address** with `UPSTREAMS` if the proxies must not see it.

See [SECURITY.md](SECURITY.md) for the threat model and how to report a vulnerability.

## Development

```bash
uv run pytest
uvx ruff check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
