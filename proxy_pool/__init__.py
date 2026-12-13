"""proxy-pool: a live pool of free public proxies behind a single address.

What it does:
- every REFRESH_SECONDS downloads public proxy lists (SOURCES_FILE), drops private addresses and checks
  each candidate: a tunnel to CHECK_URL through the proxy plus HTTPS with certificate verification (a tampered
  response is a failure), the response must contain CHECK_EXPECT, and a certificate-verified TLS handshake
  with a random domain out of TLS_CHECK_HOSTS and the clients' most frequent domains. Proxies that pass
  join the pool right away;
- a proxy that substitutes a certificate (during a check, or found after a session the client dropped right
  after the server's reply) is banned for MITM_BAN_SECONDS; the ban survives list refreshes (not restarts);
- every RECHECK_SECONDS rechecks the whole pool; a proxy that fails RECHECK_DROP times in a row is removed.
  Removed proxies that used to be good are kept in a reserve: when fewer than RESERVE_BELOW are alive, each
  recheck starts with the best of the reserve, and a list refresh checks the reserve first;
- listens on LISTEN_PORT: HTTP proxy (CONNECT only) and SOCKS5 on the same port. Only tunnels to
  ALLOWED_PORTS pass (443 by default, i.e. HTTPS): plain http:// gets 403, CONNECT to another port gets 403,
  SOCKS5 to another port is refused with 0x02. With TLS, a third-party proxy sees only the address and SNI.
  Every new connection goes through a random egress (unique external IP) out of the top share of egresses
  by score: time to the server's first reply during checks, plus the excess over what is expected for the
  site on client requests, divided by reliability (checks, client request refusals and drops).
  The worse egresses are the reserve for retries.
  If connecting through a proxy fails, the next one is tried right away, up to DIAL_ATTEMPTS times; the
  client does not notice. Without a session, a tunnel that is not open after HEDGE_DELAY also gets a parallel
  attempt through another proxy (at most two at once): the first tunnel wins. The same applies if the tunnel opens but the server does not answer the
  ClientHello within FIRST_BYTE_TIMEOUT: the ClientHello is resent through another proxy. A drop after the
  exchange has started is not retried, that is up to the client;
- the password of the proxy login names the session type, the username the session. "sticky"
  (http://<session>:sticky@host:port, socks5://<session>:sticky@host:port) pins one egress to the session while
  it is alive (and for at most STICKY_TTL of idle time) and never looks at leases. "lease" routes strictly
  through the lease of that name. No login means no session. Any other login is refused (502 / 0x01);
- METRICS_PORT serves / (pool page, ui.html), /status (JSON: the pool), POST /test (a request through the
  pool), /metrics (Prometheus), /healthz, /readyz (alive >= READY_MIN);
- UPSTREAMS (comma-separated SOCKS5 host:port, e.g. two VPN exits vpn-a:1080,vpn-b:1080; the old name is
  UPSTREAM): when set, all outgoing connections (to pool proxies, checks and list downloads) go through
  them. Third-party proxies then see the VPN address, not yours. Each upstream has its own probe, state and
  check limit (CHECK_CONCURRENCY per upstream); connections and checks are spread over the live ones by
  lowest load. Pool proxies are not penalized for an upstream failure, which is matched against the
  upstream that carried the connection. When all upstreams are down, requests are refused and checks wait.

Standard library only, Python 3.12+. The proxies are third-party and untrusted: HTTPS only, no logins.
"""
