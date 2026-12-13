# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through [GitHub Security Advisories](https://github.com/zxibizz/proxy-pool/security/advisories/new), not in a public issue. Include the version or commit, the configuration and the steps to reproduce.

## Threat model

- The public proxies are untrusted and may be hostile. They see the destination host and port, SNI, timing and traffic volume, and can drop, delay or try to intercept connections.
- TLS runs end to end between your client and the site; the pool never terminates client TLS. Clients must verify certificates.
- Detection of certificate forgers is best effort: a proxy that intercepts selectively can pass checks.
- Neither the proxy port nor the status port has authentication. A sticky session name is a label, not a credential. Expose both only to trusted clients.
- A port of `LEASE_PORT_RANGE` has no authentication and gives anyone who reaches it the exit of the lease that holds it, whichever that is at the moment: open the range only to the clients meant to use those leases (network policy or firewall). A port without an active lease refuses.
- The status port shows lease names and their exits (`/status`, `/metrics`).
- The lease API (off unless `API_PORT` is set) requires a bearer token and speaks plain HTTP: do not publish its port. Whoever holds the token can make the pool probe `https` URLs through third-party proxies and upstreams, and change or delete leases.
- The API port serves the web UI page (`/`, `/admin`) without a token; it holds no data. The page keeps the token in the browser (`sessionStorage`, or `localStorage` with "Remember on this device"), so use it only on trusted devices and, beyond loopback, behind HTTPS.
- The API and status ports limit the connections served at once (`API_MAX_CONNECTIONS`, `METRICS_MAX_CONNECTIONS`) and the time to send a request (`HTTP_REQUEST_DEADLINE`). Leases are limited in number (`MAX_SESSIONS`), and their probes per minute (`LEASE_MAX_PROBES_PER_MINUTE`).
- Without `UPSTREAMS`, the public proxies see your IP address. The pool is not an anonymity tool.
- With the default `TLS_CHECK_RECENT`, your clients' most frequent domains are also used to check pooled proxies.

The behaviour of third-party proxies is not a vulnerability in proxy-pool; a way to get past its safeguards is.
