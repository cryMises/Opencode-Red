---
name: offensive-ssrf
description: "Review server-side URL fetches for SSRF, enforce scheme/host/port allowlists, resolve-and-pin addresses, apply egress default-deny, and harden cloud metadata."
---

# SSRF Review and Egress Hardening

Audit every server-side fetch, close destination-validation gaps, and constrain egress.

## Use when

- A feature accepts a URL: webhooks, link previews, file imports, image/PDF proxies.
- Reviewing a fetcher, connector, callback registration, or headless renderer.
- Tightening egress policy and cloud instance metadata.

## Procedure

1. Inventory every outbound-request sink, including renderers and browser workers.
2. Trace each sink's destination to its source: body, query, headers, webhook config, imported file.
3. Route all user-influenced fetches through one shared, reviewed client.
4. Parse with a strict RFC 3986 parser and enforce scheme, host, and port allowlists.
5. Reject userinfo, fragments, and IP-literal hosts; prefer resource IDs over URLs.
6. Resolve DNS once, validate every A/AAAA record, then pin the connection to one IP.
7. Unmap IPv4-mapped IPv6 before range checks.
8. Disable redirects by default; if needed, cap hops and re-validate each destination.
9. Add timeouts, size caps, a default-deny egress proxy, and metadata controls.

## Validate URLs

```python
import ipaddress, socket
from urllib.parse import urlsplit

ALLOWED_HOSTS = {"images.example.com"}
ALLOWED_PORTS = {443}
DENY = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 "
    "192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4 ::/128 ::1/128 "
    "::ffff:0:0/96 64:ff9b::/96 fc00::/7 fe80::/10 ff00::/8").split()]

def validate(raw):
    u = urlsplit(raw)
    host, port = (u.hostname or "").lower(), u.port or 443
    if u.scheme != "https" or u.username or u.password or u.fragment: raise ValueError("url")
    if host not in ALLOWED_HOSTS or port not in ALLOWED_PORTS: raise ValueError("host")
    ips = {r[4][0] for r in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    if not ips: raise ValueError("dns")
    for raw_ip in ips:
        ip = ipaddress.ip_address(raw_ip)
        if ip.version == 6 and ip.ipv4_mapped: ip = ip.ipv4_mapped
        if any(ip in net for net in DENY): raise ValueError("range")
    return host, sorted(ips)[0]  # pin this IP; keep SNI/Host as the name
```

## Deny ranges

Allow public unicast only; check every resolved address after unmapping.

| Family | Ranges |
| --- | --- |
| IPv4 | `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16` |
| IPv4 | `172.16.0.0/12`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4` |
| IPv6 | `::/128`, `::1/128`, `::ffff:0:0/96`, `64:ff9b::/96`, `fc00::/7`, `fe80::/10`, `ff00::/8` |

## Redirects and DNS rebinding

- Disable redirects; if required, re-run full validation per hop and cap at 2.
- Never reuse an earlier resolution for a later hop.
- Resolve, validate, and connect as one step; do not re-resolve after validation.
- Pin the IP at the socket/transport layer; abort if the peer address differs from it.

## Egress and metadata

- Send user fetches through an egress proxy that re-validates and logs each request.
- Default-deny application egress; open only required destinations per service.
- Point resolvers at internal DNS and block direct outbound DNS.
- Drop egress to `169.254.0.0/16` and `fe80::/10`; keep metadata off fetcher subnets.
- Segment fetchers away from data, admin, and control-plane networks.
- Enforce IMDSv2 with hop limit `1` or disable metadata; use workload identity with least-privilege roles.

## Detect

Log redacted URL, parsed host, resolved IPs, policy decision, and deny reason per fetch.

```text
alert when event = "url_fetch" and (
  resolved_ip in private_or_link_local
  or deny_reason in ("private_ip", "scheme", "userinfo", "port")
  or redirect_count > 2
)
group by principal, url_host having count() >= 3 within 10m
```

- Watch private/link-local IPs, internal name lookups, proxy 403s, IP-literal hosts, redirect chains.
- Baseline normal destinations per service; alert on new hosts and volume shifts.

## Verify

- Point the fetcher at a canary host you control that is off the allowlist; confirm rejection and zero traffic.
- Fetch an allowlisted test host with a known marker; confirm success and IP pinning.
- Unit-test rejection for off-list host, `http`, userinfo, odd port, private-resolving fixture, or off-list redirect.
- Do not scan internal ranges, request metadata credentials, or probe third parties.

## Remediate

- [ ] All user-influenced fetches use one shared client.
- [ ] Scheme, host, and port allowlists enforced; userinfo, fragments, and IP literals rejected.
- [ ] DNS resolved once; every address validated after unmapping.
- [ ] Connection pinned to the validated IP with SNI/Host preserved.
- [ ] Redirects disabled or capped and re-validated per hop.
- [ ] Timeouts, size caps, and content-type checks enforced.
- [ ] Egress proxy with default-deny and per-request logging.
- [ ] No metadata route from fetcher subnets; link-local egress blocked; IMDSv2 hop limit `1` or disabled.
- [ ] Detection, least-privilege roles, and regression tests cover each deny path.

## References

- OWASP — SSRF Prevention Cheat Sheet.
- CWE-918 — Server-Side Request Forgery.
- RFC 3986 — URI Generic Syntax.
