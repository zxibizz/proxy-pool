# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through [GitHub Security Advisories](https://github.com/zxibizz/proxy-pool/security/advisories/new), not in a public issue. Include the version or commit, the configuration and the steps to reproduce.

## Threat model

- The public proxies are untrusted and may be hostile. They see the destination host and port, SNI, timing and traffic volume, and can drop, delay or try to intercept connections.
- TLS runs end to end between your client and the site; the pool never terminates client TLS. Clients must verify certificates.
- Detection of certificate forgers is best effort: a proxy that intercepts selectively can pass checks.
- Neither the proxy port nor the status port has authentication. A sticky session name is a label, not a credential. Expose both only to trusted clients.
- Without `UPSTREAMS`, the public proxies see your IP address. The pool is not an anonymity tool.
- With the default `TLS_CHECK_RECENT`, your clients' most frequent domains are also used to check pooled proxies.

The behaviour of third-party proxies is not a vulnerability in proxy-pool; a way to get past its safeguards is.
