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
- **Sessions when you need them.** Stick to one exit IP with the login `<name>:sticky`.
- **Leases for accounts.** Name your target and get one stable exit that was probed against it, managed over a token-protected [API](#session-leases).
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

Then open the [status page](http://localhost:9100/) to check pool health, filter proxies and run a test request.

> [!WARNING]
> Neither of these ports has authentication. On a machine that others can reach, publish them on loopback only: `-p 127.0.0.1:8080:8080 -p 127.0.0.1:9100:9100`.

![Pool status with live proxy scores, latency and reliability](docs/screenshots/status.png)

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

### Logins and sticky sessions

On the main port the password of the proxy login names the session type, and the username names the session. It works the same with HTTP and SOCKS5.

| Login | What you get |
|---|---|
| none (no username and no password) | Rotation: every connection may leave through another exit |
| `<name>:sticky` | A sticky session: the same proxy while it stays healthy. [Leases](#session-leases) are not looked at, not even one of the same name |
| `<name>:lease` | [Strictly through the lease](#send-traffic-through-a-lease) `<name>`, or a refusal |
| anything else | [Refused](#refusals) |

```bash
curl -x http://job1:sticky@localhost:8080 https://www.cloudflare.com/cdn-cgi/trace
curl -x socks5h://job1:sticky@localhost:8080 https://www.cloudflare.com/cdn-cgi/trace
```

If the proxy of a sticky session dies, the session moves to another one. An idle session is forgotten after `STICKY_TTL` (30 minutes). Sticky sessions live in memory and do not survive a restart.

The password is not authentication: `sticky` and `lease` are fixed words, matched exactly.

> [!IMPORTANT]
> Breaking change: a username without a password, or with any other password, used to be a sticky session (and followed a lease of the same name while there was one). Such a login is now refused. Use `<name>:sticky` or `<name>:lease`.

### Lease ports (no login)

Some clients cannot authenticate to a proxy at all; a headless browser is the usual case: given a proxy with a login (FlareSolverr with one, for example), it silently connects directly, from your own address. For them the pool can hand a [lease](#session-leases) a port of its own that asks for no login. Set `LEASE_PORT_RANGE` to the ports it may hand out, `8090-8099` or a single `8090`, and ask for one with `"port": true` when you `PUT` the lease:

```bash
docker run -p 127.0.0.1:8090-8092:8090-8092 -p 127.0.0.1:8081:8081 -p 127.0.0.1:9100:9100 \
  -e API_PORT=8081 -e API_TOKEN=change-me -e LEASE_PORT_RANGE=8090-8092 ghcr.io/zxibizz/proxy-pool
```

```bash
curl -X PUT http://localhost:8081/sessions/job1 -H "Authorization: Bearer change-me" \
  -H 'Content-Type: application/json' -d '{"probe_url": "https://example.com/", "port": true}'
```

```json
{"name": "job1", "state": "active", "exit": "203.0.113.7", "via": "proxy", "reason": "", "port": 8090}
```

(other fields of the [reply](#routes) left out). Point the client at that port of the pool:

```bash
chromium --proxy-server=http://pool:8090
```

> [!WARNING]
> A lease port has no authentication: whoever can reach it uses the lease's exit, and so looks like your client to the site. Every port of the range is such a door, whichever lease holds it at the moment. Open the range only to the clients meant to use it, for example with a network policy or a firewall rule.

- The lease keeps its port for as long as it lives: every later `PUT` with `"port": true` answers with the same number. It gives the port up on `DELETE`, on expiry, or on a `PUT` without `"port": true`, and the number may then go to another lease. Always take it from the reply.
- `port` is `null` when the lease did not ask for one, when `LEASE_PORT_RANGE` is empty, or when every port is taken; in the last case `reason` says `no free lease port`. The lease itself works as usual, and a later `PUT` gets a port once one is free.
- All ports of the range listen from the start (at most 1000; each takes a socket per address family). They speak HTTP `CONNECT` and SOCKS5, like the main port. A login the client sends anyway is ignored.
- Every connection goes where the [login `<lease>:lease`](#send-traffic-through-a-lease) would take it on the main port: through the current exit of the lease, so after the exit changes, new connections use the new one.
- A port that no lease holds refuses the connection (`502` `proxy-pool: lease port 8090 has no lease`, SOCKS5 `0x01`). So does the port of a lease that is not `active`, or whose exit is out of rotation or has changed its address (`502` `proxy-pool: lease <name> has no exit`, SOCKS5 `0x01`). If the exit is fine by that account but fails to connect, the request fails with the usual `502` / `0x04`. In no case is another proxy tried, not even one with the same exit IP.
- Traffic does not extend the `ttl` of the lease, so your program has to `GET` it regularly. With [`STATE_FILE`](#persistence) a lease keeps its port across a restart if the number is still in the range; without it, `PUT` the lease again and read the port anew.
- The client must not go around the proxy on an error. Where a leak of your own address matters, also block its direct route to the internet.

`LEASE_PORTS`, which bound ports to lease names in the configuration, has been removed: the pool refuses to start while it is set.

### Refusals

| Situation | HTTP | SOCKS5 reply |
|---|---|---|
| Plain `http://` request | `403` | |
| Port not in `ALLOWED_PORTS` | `403` | `0x02` |
| Malformed host name | `400` | `0x01` |
| No proxy could open the tunnel | `502` | `0x04` |
| Password `lease` or a [lease port](#lease-ports-no-login): there is no lease, or it has no usable exit | `502` | `0x01` |
| Password starting with `egress=`: exit IP pins were removed, use a [lease](#session-leases) | `502` | `0x01` |
| Any other [login](#logins-and-sticky-sessions) than none, `<name>:sticky` or `<name>:lease` (`proxy-pool: the password names the session type: "sticky" or "lease"`) | `502` | `0x01` |
| SOCKS5 command other than `CONNECT` | | `0x07` |

## Session leases

A sticky session stays on whatever proxy it happened to get. A **lease** is for the cases where that is not enough, typically an account on a website: the site may tie the account to the IP address, so you want one stable exit that is known to reach *that site*. You name the target, the pool probes candidates against it, picks an exit and keeps it, changing it only by the rules below.

### Enable the API

The lease API is off by default. It has its own port and needs a bearer token:

```bash
export API_TOKEN=$(openssl rand -hex 32)
docker run -d -p 127.0.0.1:8080:8080 -p 127.0.0.1:9100:9100 -p 127.0.0.1:8081:8081 \
  -e API_PORT=8081 -e API_TOKEN ghcr.io/zxibizz/proxy-pool
```

With `API_TOKEN_FILE` the token is read from a file at start (a Docker or Kubernetes secret); it takes precedence over `API_TOKEN`. If `API_PORT` is set and there is no token, the pool does not start.

> [!WARNING]
> Do not expose the API port to the outside. It speaks plain HTTP, so the token travels in clear text, and whoever holds it can make the pool probe `https` URLs and change your leases. Keep it on loopback or a private network.

### Routes

Every request needs `Authorization: Bearer <token>`, except for the static page of the [web UI](#web-ui).

| Route | Does | Success |
|---|---|---|
| `PUT /sessions/<name>` | Create or update a lease, and select an exit if it needs one | `200`, the lease |
| `GET /sessions/<name>` | Read a lease and restart its TTL | `200`, the lease |
| `GET /sessions` | List all leases; does not restart any TTL. With `?settings=1` every lease also has `settings`, the `PUT` body that describes it | `200`, an array of leases |
| `POST /sessions/<name>/slow` | Report the exit as slow and ask for another one | `200`, the lease |
| `DELETE /sessions/<name>` | Forget a lease | `204`, no body |
| `POST /sessions/<name>/test` | Fetch `CHECK_URL` once, strictly through the lease's exit; no proxy score changes. At most once in 5 s for a lease, else `429` | `200`, `{"ok", "exit_ip", "seconds", "error"}` |
| `GET /pool` | Totals of the pool: proxies, exit IPs, upstreams, lease ports, the addresses clients use | `200`, an object |

A name is 1 to 64 characters of `A-Z`, `a-z`, `0-9`, `.`, `_` or `-`.

```bash
auth="Authorization: Bearer $API_TOKEN"
api=http://localhost:8081

curl -X PUT "$api/sessions/job1" -H "$auth" -H 'Content-Type: application/json' \
  -d '{"probe_url": "https://example.com/"}'
curl "$api/sessions/job1" -H "$auth"
curl "$api/sessions" -H "$auth"
curl -X POST "$api/sessions/job1/slow" -H "$auth"
curl -X DELETE "$api/sessions/job1" -H "$auth"
```

The `PUT` body is a JSON object; every field is optional, and unknown fields are refused. Without `probe_url` the lease is a stable exit with settings, tied to no target site:

```sh
curl -X PUT "$api/sessions/job2" -H "$auth" -H 'Content-Type: application/json' \
  -d '{"ttl": 7200, "on_loss": "switch"}'
```

An exit may have to reach several targets, for example two mirrors of one site: give `probe_url` as a list.

```sh
curl -X PUT "$api/sessions/job3" -H "$auth" -H 'Content-Type: application/json' \
  -d '{"probe_url": ["https://example.com/", "https://mirror.example.org/"]}'
```

Here is a body with a target and the other defaults written out:

```json
{
  "probe_url": "https://example.com/",
  "prefer_egress": "",
  "upstreams": [],
  "prefer_upstream_margin": 0.0,
  "min_switch_seconds": 1800,
  "max_switches_per_day": 4,
  "on_loss": "refuse",
  "ttl": 3600,
  "port": false
}
```

| Field | Default | Meaning |
|---|---|---|
| `probe_url` | empty | Optional. A URL or a list of up to 5; an exit must reach every one of them. Empty (`""` or `[]`): the exit is probed against `CHECK_URL`, see [Probes](#probes) |
| `prefer_egress` | empty | Exit IP to take if it passes the probe, for example the one used before a restart |
| `upstreams` | `[]` | [Upstreams](#upstreams-vpn), by name or `host:port` from `UPSTREAMS`, that may themselves be the exit. Proxies are always candidates |
| `prefer_upstream_margin` | `0.0` | An upstream beats the fastest proxy if its probe is at most this many seconds slower (0 to 60) |
| `min_switch_seconds` | `1800` | How long an exit must have been held before `slow` may replace it (0 to 86400) |
| `max_switches_per_day` | `4` | Changes of exit allowed within 24 hours (0 to 1000) |
| `on_loss` | `refuse` | What to do when the exit is lost: `refuse` or `switch` |
| `ttl` | `LEASE_TTL` | Seconds the lease lives without a `PUT` or `GET` (60 to `LEASE_TTL_MAX`). Traffic does not extend it. `0`: never expires, until `DELETE` |
| `port` | `false` | `true`: hand the lease a [port that needs no login](#lease-ports-no-login) |

A `PUT` replaces all the settings: an omitted field goes back to its default. An exit is selected when the lease is new, has no active exit, or `probe_url` has changed; otherwise the `PUT` only saves the settings and restarts the TTL. A selection waits for probes, so give the request a timeout of 30 seconds or more.

The reply describes the lease:

```json
{
  "name": "job1",
  "state": "active",
  "exit": "203.0.113.7",
  "via": "proxy",
  "upstream": null,
  "colo": "FRA",
  "latency": 0.84,
  "generation": 1,
  "since": 1760000000.0,
  "switches_today": 0,
  "ttl": 3600,
  "expires": 1760003600.0,
  "reason": "",
  "port": null
}
```

| Field | Meaning |
|---|---|
| `name` | Name of the lease |
| `state` | `active`: traffic goes through `exit`. `lost`: the exit was lost, or the switch limit is reached. `unavailable`: no exit passed the probe. `verifying`: restored after a restart, traffic is refused until the exit is confirmed (see [Persistence](#persistence)); `exit` is the one being verified. `deleted`: the lease was deleted while the request was waiting |
| `exit` | Exit IP, `null` without an exit |
| `via` | `proxy` or `upstream`, `null` without an exit |
| `upstream` | Name of the upstream that is the exit, otherwise `null` |
| `colo` | Cloudflare data center from the probe's `cf-ray` header, `null` if there is none |
| `latency` | Seconds of the last successful probe; with several URLs, of the slowest one |
| `generation` | Grows by one every time the exit changes |
| `since` | Unix time the current exit was first taken |
| `switches_today` | Changes of exit in the last 24 hours |
| `ttl` | The `ttl` of the lease, `0` if it never expires |
| `expires` | Unix time the lease expires, `null` with `ttl` `0` |
| `reason` | Why the lease is in this state, why it switched or why it did not; may be empty |
| `port` | The [lease port](#lease-ports-no-login) of this lease, `null` without one |

A `200` does not mean there is an exit: check `state`. A new pool has no proxy older than `LEASE_MIN_AGE` (30 minutes), so until then only an upstream or a proxy with the `prefer_egress` address can be selected.

| Status | When |
|---|---|
| `400` | Invalid name or field, a body that is not a JSON object, a bad `Content-Length` |
| `401` | Missing or wrong token |
| `404` | No such lease or route |
| `405` | Method not allowed on the route |
| `409` | There are already `MAX_SESSIONS` leases |
| `411` | No `Content-Length` |
| `413` | Body larger than `API_MAX_BODY` |
| `415` | `Content-Type` is not `application/json` |
| `500` | Internal error |
| `503` | No result within 30 seconds; the work goes on, read the lease with `GET` later |

Errors are JSON: `{"error": "..."}`. Connections over `API_MAX_CONNECTIONS` are closed without a reply, and so are clients that do not send the whole request within `HTTP_REQUEST_DEADLINE`.

### Web UI

The API port also serves a page to manage the pool's sessions, from a computer or a phone: open `http://localhost:8081/` (or `/admin`) and sign in with the API token. It shows the pool (alive proxies, exit IPs, upstreams, lease ports) and the leases, and can create, edit, test and delete them, ask for another exit, and copy the proxy addresses of a session.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/admin-dark.png">
  <img src="docs/screenshots/admin-light.png" alt="Session details, connection strings and a successful exit test">
</picture>

*The session manager follows your system theme. On [mobile](docs/screenshots/admin-mobile.png), tap a session name for details or Connect to copy an address.*

To set up a session once and keep using it, create it with "Never expires" and a lease port, then put the address under "Connect" into the client.

The page is static and holds no data: everything it shows comes from the API, with the token. The browser keeps the token until the tab is closed, or on the device with "Remember on this device"; "Sign out" erases it. The token travels with every request, so beyond loopback put the port behind a reverse proxy with HTTPS, and never open it to the internet.

The addresses under "Connect" come from `PROXY_ADDRESS` and `LEASE_PORT_HOST`; without them the page assumes the host it was opened at, which is wrong behind a reverse proxy under another name.

### Send traffic through a lease

The lease name is the proxy username, the password is the word `lease`:

```bash
curl -x http://job1:lease@localhost:8080 https://example.com/
curl -x socks5h://job1:lease@localhost:8080 https://example.com/
```

Your client does not need to know the exit IP, and the rule is strict: the request uses the exit of the lease or is refused (`502` `proxy-pool: lease job1 has no exit`, SOCKS5 `0x01`). There is no exit without an `active` lease, or while its exit is out of rotation or has changed its address. No other proxy is tried, not even one with the same exit IP. If the exit is fine by that account but fails to connect, the request fails with the usual `502` / `0x04`. So when requests are refused, `GET` the lease and `PUT` it again if it is gone or `lost`. After the exit changes, new connections use the new one. It works exactly like a [lease port](#lease-ports-no-login).

No other [login](#logins-and-sticky-sessions) goes through a lease: `job1:sticky` is a sticky session of its own, whatever leases exist.

A lease name is not a credential: anyone who can reach the proxy port can use it, and the status port shows the leases with their exit IPs.

### When the exit changes

Exits change rarely on purpose. Exits are told apart by IP address: another proxy with the same exit IP is not a change.

- **Selection.** Up to `LEASE_CANDIDATES` proxies and the listed upstreams are probed in parallel. A proxy qualifies with `LEASE_MIN_AGE` in the pool, a reliability of `LEASE_MIN_REL` and no change of exit IP within 24 hours; the age and reliability rules do not apply to the previous exit. The preferred egress is probed even if the proxy is new to the pool (so a client can get its address back after a pool restart). The **previous exit wins** if it passes, then `prefer_egress`, then the fastest (exits reported with `slow` come after all others), with `prefer_upstream_margin` in favor of an upstream.
- **Loss.** The exit is probed every `LEASE_REPROBE_SECONDS`, and sooner after a failed request. It is lost after `LEASE_LOSS_FAILS` failed probes in a row, or when the proxy leaves the pool and its reserve, changes its exit IP or is banned, or the upstream goes down. A faster candidate is no reason to switch.
- **`on_loss`.** A lost lease refuses traffic. With `refuse` it stays `lost` until you `PUT` it again. With `switch` the pool selects a new exit itself; if none passes, you have to `PUT` again.
- **`slow`.** Moves to another exit IP, but not before `min_switch_seconds` after the current one was taken. If nothing else passes, the lease keeps what it has and `reason` says so. The pool remembers the exit reported for `LEASE_SLOW_SECONDS`, as long as the lease lives: until then this lease gets it again only if no other exit passes, the one reported longest ago first. So a client whose site refuses an exit that passes the probe works through the pool instead of getting the same few exits back.
- **New `probe_url`.** The current exit is kept if it reaches every URL of the new value. If no exit does, the old one stays and `reason` says so.
- **New `upstreams`.** An exit through an upstream no longer listed is dropped and a new one selected. It carries no more traffic, even while the selection has to wait for the limits below.
- **Limits.** After `max_switches_per_day` changes, only the previous exit is probed; if it fails where a change is needed, the lease is `lost`. Selections of one lease are at least `LEASE_MIN_SELECT_INTERVAL` apart: a `PUT` or `slow` that comes sooner selects nothing and says so in `reason`, so repeat it later.

Leases live in memory and do not survive a restart, unless [`STATE_FILE`](#persistence) is set.

### Probes

A probe is an anonymous `GET` of a URL of `probe_url` (of `CHECK_URL` if there is none, which then has to meet the rules below) through a candidate: no cookies, no credentials of yours. A `2xx` or `3xx` reply within `LEASE_PROBE_TIMEOUT` passes; redirects are not followed and the body is not read. Probes do not change a proxy's score or reliability, so they do not affect rotation. The one exception: a proxy that forges a certificate is banned, as in a health check. All leases together make at most `LEASE_MAX_PROBES_PER_MINUTE` probes: beyond that a probe is skipped, not failed, a selection tries the previous exit and `prefer_egress` first, and if it can probe nothing, `reason` says `probe budget exhausted`.

With several URLs, a candidate is probed at all of them in parallel and passes only if every one does; a failure of any counts as a failed probe of the exit. The latency of a candidate, which selection and `prefer_upstream_margin` compare, is that of the slowest URL. Each URL takes one probe of the budget, and a candidate is probed at all of them or not at all. A cap lower than the number of URLs of a lease lets one such candidate through once no probe was made in the last 60 seconds.

Each URL of `probe_url` must be an `https` URL on port 443, without credentials, at most 2048 characters, with a host name: IP addresses, single-label names and `.localhost`, `.local`, `.internal`, `.lan` and `.home.arpa` are refused. A public name that resolves to a private address is not detected, one more reason to give the token only to an administrator.

## Persistence

By default everything lives in memory: after a restart the pool is collected anew, which takes a while, leases have no candidates until proxies are `LEASE_MIN_AGE` old, and the leases themselves are gone. Set `STATE_FILE` to a path on storage that outlives the process to keep them. The file is written every `STATE_SAVE_SECONDS` and on `SIGTERM` or `SIGINT`; after a hard kill the last periodic copy is restored.

| Saved | Not saved |
|---|---|
| Pooled proxies with their latency, reliability, exit IP and age | Counters of consecutive failures |
| Certificate bans | The API token |
| Leases: settings (including `probe_url`), exit, state, `generation`, history of switches, expiry, [lease port](#lease-ports-no-login) | Sticky sessions, client domains, statistics, the reserve (except proxies that are a lease's exit) |

Nothing restored is trusted as it is:

- A restored proxy is out of rotation until it passes a check. These checks start at once. It keeps its age, so it can serve a lease right away.
- A restored lease that had an exit is `verifying` and refuses traffic. It becomes `active` again, with the same `generation`, once the exit has passed a check with the same exit IP and passes a probe.
- It is lost, and `on_loss` applies, when the proxy leaves the pool and its reserve or is banned, the exit IP differs, the upstream goes down, or `LEASE_LOSS_FAILS` probes fail in a row. One failed check is not a loss. An exit still not seen `RECHECK_SECONDS` (plus `CHECK_TIMEOUT`) after the restored pool has been checked is lost too.
- A `PUT` does not move a `verifying` lease: it tries to verify the exit and, if that is not possible yet, answers with the `reason` `verifying the restored exit, retry later`. A new exit is selected only after the loss, and not before the restored pool has been checked.
- Expired leases and bans are dropped. A restored lease expires within `LEASE_TTL_MAX`, and of more than `MAX_SESSIONS` leases those expiring last are kept.
- A lease with `ttl` `0` is restored without an expiry. Without `STATE_FILE` it does not survive a restart, like any other lease. A version without such leases rejects a state file that holds one and starts empty.

The file is replaced atomically and readable by its owner only; keep it private, since `probe_url` may carry secrets of yours. A file that cannot be read (damaged, or of another format version) is logged and ignored, and a failure to write is logged without stopping the pool. One file belongs to one instance: run a single replica.

In the container image `/data` belongs to the user of the image, so a volume mounted there is writable:

```bash
docker run -d --name proxy-pool -v proxy-pool-state:/data -e STATE_FILE=/data/state.json \
  -p 127.0.0.1:8080:8080 ghcr.io/zxibizz/proxy-pool
```

The [Compose file](examples/docker-compose.yml) and the [Kubernetes manifest](examples/kubernetes/proxy-pool.yaml) have commented `state` blocks. On Kubernetes use a `ReadWriteOnce` volume with `fsGroup: 65534` and the `Recreate` strategy, so that the old pod saves the state before the new one reads it.

## How it works

1. **Collect.** Every `REFRESH_SECONDS` the pool downloads the public lists in [`sources.txt`](proxy_pool/sources.txt) (HTTP, SOCKS4, SOCKS5), and drops duplicates and non-public addresses. Candidates are IPv4 only.
2. **Check.** Each proxy must open a tunnel to `CHECK_URL`, complete a certificate-verified TLS handshake, return the expected response within `MAX_LATENCY`, and pass a second handshake with a random domain from `TLS_CHECK_HOSTS`. Survivors join at once. The pool is rechecked every `RECHECK_SECONDS`; a proxy that fails a check leaves rotation, and after `RECHECK_DROP` failures in a row it is removed.
3. **Score.** Lower is better: time to the server's first reply in checks, plus any extra delay seen on real requests (relative to what is normal for that site), divided by reliability.
4. **Select.** Many listed addresses share an exit IP, so the best proxy of each exit IP is ranked, and one is picked at random from the top third (at least 10). Diversity of addresses matters more than raw speed.
5. **Fail over.** Up to `DIAL_ATTEMPTS` proxies per request: a failed one is replaced by the next. Many free proxies just stay silent, so a request without a session does not wait for them: if the tunnel is not open after `HEDGE_DELAY`, another proxy is tried in parallel (at most two at once), the first tunnel to open wins and the other attempt is cancelled without counting against its proxy. Sticky sessions and leases dial one at a time, so that a slow dial does not move them to another exit. If the tunnel opens but the server does not answer the TLS `ClientHello` in time, the same `ClientHello` is replayed through another proxy. Once data flows both ways, nothing is retried.
6. **Stick.** A sticky session stays on its proxy.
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
| `LEASE_PORT_RANGE` | empty | Proxy ports without a login, [handed to leases that ask](#lease-ports-no-login): `8090-8099` or `8090`, at most 1000. Empty: off. The old `LEASE_PORTS` setting stops the start with an error |
| `METRICS_PORT` | `9100` | Status page, JSON, metrics and health endpoints |
| `ALLOWED_PORTS` | `443` | Comma-separated destination ports. Meant for TLS: the client must speak first, and its first message may be replayed through another proxy |
| `PROXY_ADDRESS` | empty | `host:port` that clients use, shown in the examples on the status page and in the [web UI](#web-ui) |
| `LEASE_PORT_HOST` | empty | Host of the lease ports for clients, shown in the web UI. Empty: the host of `PROXY_ADDRESS`, without it the host the page was opened at |
| `UI_FILE` | bundled `ui.html` | HTML file of the status page |

Removed: the password `egress=<IP>` (use a [lease](#session-leases); such a password is refused) and `AUTH_PORT` (clients that cannot log in use [lease ports](#lease-ports-no-login); a non-zero value stops the start).

### Collecting and checking

| Variable | Default | Meaning |
|---|---|---|
| `SOURCES_FILE` | bundled `sources.txt` | Proxy lists, one `URL [default scheme]` per line |
| `REFRESH_SECONDS` | `1800` | Pause between list downloads, counted from the end of the previous one |
| `MAX_CANDIDATES` | `40000` | Cap on proxies checked per refresh (random sample of the new ones; the reserve always goes first) |
| `RECHECK_SECONDS` | `120` | Pause between rechecks of the pool |
| `RECHECK_DROP` | `3` | Consecutive failed checks before a proxy is removed |
| `CHECK_URL` | `https://www.cloudflare.com/cdn-cgi/trace` | URL fetched through every proxy. The exit IP is read from an `ip=` line in the response; leases tell exits apart by it |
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
| `MITM_BAN_SECONDS` | `86400` | How long a certificate forger stays banned (across restarts only with `STATE_FILE`) |

### Client requests

| Variable | Default | Meaning |
|---|---|---|
| `DIAL_TIMEOUT` | `6.0` | Time limit for one proxy to open a tunnel |
| `FIRST_BYTE_TIMEOUT` | `10.0` | Wait for the server's first reply before trying another proxy |
| `DIAL_ATTEMPTS` | `6` | Proxies tried per request |
| `HEDGE_DELAY` | `1.5` | Requests without a session: a tunnel not open after this many seconds gets a parallel attempt through another proxy. From `0` (off) to `DIAL_TIMEOUT`; a smaller `DIAL_TIMEOUT` lowers the default to match |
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

### Lease API and HTTP servers

| Variable | Default | Meaning |
|---|---|---|
| `API_PORT` | `0` | Port of the [lease API](#session-leases) and the [web UI](#web-ui). `0`: off |
| `API_LISTEN` | empty | Address the API listens on. Empty: all IPv4 interfaces |
| `API_TOKEN` | empty | Bearer token of the API |
| `API_TOKEN_FILE` | empty | File with the token, read at start; takes precedence over `API_TOKEN` |
| `API_MAX_BODY` | `16384` | Maximum request body of the API, bytes |
| `API_MAX_CONNECTIONS` | `16` | Simultaneous connections to the API; extra ones are closed |
| `METRICS_MAX_CONNECTIONS` | `32` | Simultaneous connections to `METRICS_PORT`; extra ones are closed |
| `HTTP_REQUEST_DEADLINE` | `10` | Time a client of the API or of `METRICS_PORT` has to send the whole request |

### Leases

| Variable | Default | Meaning |
|---|---|---|
| `MAX_SESSIONS` | `32` | Maximum number of leases |
| `LEASE_TTL` | `3600` | Default `ttl` of a lease |
| `LEASE_TTL_MAX` | `86400` | Largest `ttl` a client may ask for |
| `LEASE_REPROBE_SECONDS` | `300` | How often the exit of every lease is probed |
| `LEASE_PROBE_TIMEOUT` | `15.0` | Time limit of a probe |
| `LEASE_CANDIDATES` | `8` | Proxies probed per selection, in addition to the lease's upstreams and up to two exits reported slow |
| `LEASE_MIN_AGE` | `1800` | Time in the pool before a proxy qualifies |
| `LEASE_MIN_REL` | `0.8` | Reliability a proxy needs to qualify (0 to 1) |
| `LEASE_SLOW_SECONDS` | `21600` | How long an exit reported with `slow` is a last resort for that lease; `0` turns this off |
| `LEASE_LOSS_FAILS` | `2` | Failed probes in a row that lose the exit |
| `LEASE_MIN_SELECT_INTERVAL` | `60` | Minimum pause between two selections for one lease |
| `LEASE_MAX_PROBES_PER_MINUTE` | `120` | Probes of all leases together in any 60 seconds. `0`: no cap |

### Persistence

| Variable | Default | Meaning |
|---|---|---|
| `STATE_FILE` | empty | File that keeps the pool, the bans and the leases [across restarts](#persistence). Empty: off |
| `STATE_SAVE_SECONDS` | `60` | How often the file is written |

## Endpoints

Served on `METRICS_PORT`:

| Endpoint | Returns |
|---|---|
| `GET /` | Status page: pool size, exit IPs, latency, traffic, proxy table, test button |
| `GET /status` | The same as JSON, including every live proxy with its score, every lease with its port, and how many lease ports are used and free |
| `GET /metrics` | Prometheus metrics, prefixed `proxy_pool_`, including lease states, generations, lease ports and their refusals |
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

The [manifest](examples/kubernetes/proxy-pool.yaml) runs one non-root replica with a read-only root filesystem and a ClusterIP Service. The pool and its sessions live in memory ([`STATE_FILE`](#persistence) keeps the pool and the leases across restarts), so scale with care: replicas do not share them. Clients in the cluster use `http://proxy-pool:8080`.

### From source

```bash
python3 -m proxy_pool   # Python 3.12+, nothing to install
```

## Security

The proxies are strangers' machines. Treat every one of them as hostile.

- **HTTPS only.** By default only port 443 is tunneled. A proxy sees the destination and SNI, not the content.
- **Never send logins, cookies, tokens or API keys** through the pool.
- **Always verify certificates.** No `curl -k`, no `verify=False`. The pool's forger detection reduces the risk, it does not remove it.
- **Keep the ports private.** The proxy and status ports have no authentication: anyone who reaches the proxy port can use it, and the status port exposes the pool and the leases. A [lease port](#lease-ports-no-login) gives anyone who reaches it the exit of its lease. Only the [lease API](#session-leases) asks for a token, and it has no TLS.
- **Connections are limited** on every port: `MAX_CONNS`, `METRICS_MAX_CONNECTIONS`, `API_MAX_CONNECTIONS`.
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
