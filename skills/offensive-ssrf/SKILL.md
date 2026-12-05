---
name: offensive-ssrf
description: "Defensive guidance for preventing, detecting, and remediating Server-Side Request Forgery (CWE-918). Covers secure URL handling with RFC 3986 parsing, scheme and host allowlists, DNS resolution with private/link-local IP validation, connection pinning, redirect and size limits, egress network controls, cloud metadata hardening, detection rules, incident response, and safe verification for developers, code reviewers, and defenders."
---

# Server-Side Request Forgery — Prevention, Detection, and Secure URL Handling

Server-Side Request Forgery (SSRF, CWE-918) occurs when an application fetches a
resource whose destination an untrusted party can influence, using the server's
own network position and credentials. This skill explains the root cause, the
secure URL-handling pipeline that prevents it, the network and cloud controls
that limit blast radius, and how to detect and respond when a control fails. It
is written for people who build, review, and operate services that fetch URLs on
a user's behalf.

## How to Use This Skill

1. Start with **Authorization and Scope**; do not proceed until approval, scope, and
   stop conditions are recorded.
2. Use the sections as a checklist for the fetchers in the system under review, skipping
   only what genuinely does not apply.
3. Record evidence for each conclusion — configuration, request ID, log line, or code
   reference — and distinguish verified facts from assumptions.
4. When a control is missing, describe the gap and the fix; do not demonstrate impact
   with internal scanning or metadata retrieval.
5. Close with the remediation checklist and hand off owners, priorities, and retest
   criteria.

## Authorization and Scope

- Use this material only on systems you own or are explicitly authorized in
  writing to assess. Confirm scope, rules of engagement, and applicable law
  before running any verification.
- Production testing requires approval from the system owner and security team.
  Prefer a staging environment and a dedicated test account.
- The verification procedures here use benign canaries you control. They do not
  include internal port scanning, metadata retrieval, or testing against
  third-party infrastructure.
- If you find a live SSRF exposure, stop active probing, preserve logs, and
  follow the incident response section instead of exploring further.

## Why This Matters

A server-side fetcher is any component that makes an outbound request based on
input it did not fully control. Common appearances:

- Webhook delivery and callback registration.
- "Import from URL", remote image or document ingestion, and link previews.
- PDF, screenshot, and headless-browser renderers.
- Image proxies, resizers, and media transcoders.
- Integrations and connectors that pull from a user-supplied endpoint.
- Generic "fetch this URL" admin or support tools.

The application holds network reach and often credentials the caller does not.
If the destination is unconstrained, the fetcher becomes a confused deputy: it
reaches internal services, control planes, and cloud instance metadata that were
never meant to be reachable from that code path.

**Blind and semi-blind behavior.** Many fetchers return no body, or only a
status, timing difference, or error string. The absence of a visible response
does not mean the request did not happen; impact can still include state change,
credential use, and internal reconnaissance. Design and detection must assume
the request executes even when the response is invisible.

**Why deny lists alone fail.** String-matching a few hostnames or one metadata
address is fragile: parsers disagree, names resolve differently over time, and
redirects move the destination after the check. The reliable approach validates
the URL structurally, resolves it once, validates every resolved address, then
connects to that exact address.

### Impact classes

| Class | What the fetcher can expose |
| --- | --- |
| Data access | Internal APIs, object stores, admin panels, configuration endpoints |
| Credential exposure | Instance/task credentials, service tokens, signed URLs |
| Internal reconnaissance | Service topology, open ports, version and error detail |
| Service abuse | Mail sending, state changes, job triggers, network-policy bypass |
| Availability | Resource exhaustion through large or slow responses, fan-out loops |

## Secure URL Handling Pipeline

The core defense is one well-tested fetch path that every feature uses. Treat it
as a library, not as logic copied into each handler.

| Stage | Control | Failure behavior |
| --- | --- | --- |
| 1. Parse | Trusted RFC 3986 parser; reject ambiguous input | Reject |
| 2. Scheme | Allowlist; `https` only by default | Reject |
| 3. Authority | Reject userinfo and fragments; restrict ports | Reject |
| 4. Host | Allowlist of approved hostnames, or fetch by resource ID | Reject |
| 5. Resolve | Resolve DNS once; collect all A/AAAA records | Reject on error |
| 6. Validate IP | Every resolved address must pass the deny list | Reject |
| 7. Connect | Pin to a validated IP; keep SNI/Host as the name | Abort on mismatch |
| 8. Redirect | Disabled by default; if required, cap and re-validate each hop | Stop |
| 9. Limits | Timeouts, response-size caps, content-type checks | Truncate/stop |

### Deny list for resolved addresses

Allow public unicast only. Reject the following after unmapping IPv4-mapped IPv6
addresses, so a mapped form cannot skip the IPv4 checks.

| Family | Range | Reason |
| --- | --- | --- |
| IPv4 | `0.0.0.0/8` | Unspecified / "this host" |
| IPv4 | `10.0.0.0/8` | Private |
| IPv4 | `100.64.0.0/10` | Carrier-grade NAT |
| IPv4 | `127.0.0.0/8` | Loopback |
| IPv4 | `169.254.0.0/16` | Link-local (includes instance metadata) |
| IPv4 | `172.16.0.0/12` | Private |
| IPv4 | `192.0.0.0/24` | IETF protocol assignments |
| IPv4 | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | Documentation |
| IPv4 | `192.168.0.0/16` | Private |
| IPv4 | `192.88.99.0/24` | 6to4 relay anycast |
| IPv4 | `198.18.0.0/15` | Benchmarking |
| IPv4 | `224.0.0.0/4` | Multicast |
| IPv4 | `240.0.0.0/4` | Reserved |
| IPv4 | `255.255.255.255/32` | Broadcast |
| IPv6 | `::/128` | Unspecified |
| IPv6 | `::1/128` | Loopback |
| IPv6 | `::ffff:0:0/96` | IPv4-mapped — unmap, then re-check |
| IPv6 | `64:ff9b::/96` | NAT64 |
| IPv6 | `100::/64` | Discard-only |
| IPv6 | `2001:db8::/32` | Documentation |
| IPv6 | `fc00::/7` | Unique-local |
| IPv6 | `fe80::/10` | Link-local |
| IPv6 | `ff00::/8` | Multicast |

### Anti-pattern

```python
# Deliberately weak — do not ship: no scheme, host, or IP checks; redirects followed.
def preview(url: str) -> str:
    return requests.get(url, timeout=10).text
```

The examples below replace this. Each shows the three essential steps — host
allowlist, resolved-IP validation, and connection pinning — using an abbreviated
deny list from the table above. Apply timeouts, refuse redirects, and cap
response size in the shared caller, as described in the pipeline section.

### Python

```python
import ipaddress, socket, ssl
from urllib.parse import urlsplit

HOSTS = {"images.example.com"}
DENY = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 "
    "172.16.0.0/12 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4 "
    "::/128 ::1/128 ::ffff:0:0/96 64:ff9b::/96 fc00::/7 fe80::/10 ff00::/8").split()]

def connect(raw, timeout=10.0):
    u = urlsplit(raw)
    host, port = (u.hostname or "").lower(), u.port or 443
    if u.scheme != "https" or u.username or u.password or u.fragment or port != 443 or host not in HOSTS:
        raise ValueError("url rejected")
    addrs = {i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    if not addrs:
        raise ValueError("no addresses")
    for a in addrs:
        ip = ipaddress.ip_address(a)
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if any(ip in n for n in DENY):
            raise ValueError("denied range")
    sock = socket.create_connection((sorted(addrs)[0], port), timeout=timeout)
    tls = ssl.create_default_context().wrap_socket(sock, server_hostname=host)  # pin + SNI
    return tls, host, u.path or "/"
```

### Node.js

```javascript
const https = require('node:https');
const net = require('node:net');
const dns = require('node:dns').promises;

const HOSTS = new Set(['images.example.com']);
const deny = new net.BlockList();
for (const [a, p] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['224.0.0.0', 4], ['240.0.0.0', 4]]) deny.addSubnet(a, p, 'ipv4');
for (const [a, p] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8]])
  deny.addSubnet(a, p, 'ipv6');
const unmap = (ip) => (ip.startsWith('::ffff:') ? ip.slice(7) : ip);

async function request(raw) {
  const u = new URL(raw);
  if (u.protocol !== 'https:' || u.username || u.password || u.hash || (u.port && u.port !== '443')) throw new Error('url');
  if (!HOSTS.has(u.hostname)) throw new Error('host');
  const recs = await dns.lookup(u.hostname, { all: true, verbatim: true });
  if (!recs.length) throw new Error('no addresses');
  for (const { address } of recs) {
    const ip = unmap(address);
    if (deny.check(ip, net.isIPv4(ip) ? 'ipv4' : 'ipv6')) throw new Error('denied range');
  }
  const ip = unmap(recs[0].address);
  return https.request({
    hostname: u.hostname, port: 443, path: u.pathname + u.search, method: 'GET',
    servername: u.hostname, timeout: 10_000,
    lookup: (h, o, cb) => cb(null, ip, net.isIP(ip)), // pin to validated IP
  });
}
```

### Java

```java
// Apache HttpClient 5: allowlist + resolved-IP check + pinned DnsResolver
import java.net.*;
import java.util.Set;
import org.apache.hc.client5.http.DnsResolver;

public final class SafeFetcher {
    static final Set<String> HOSTS = Set.of("images.example.com");

    static InetAddress check(String host) throws Exception {
        InetAddress[] all = InetAddress.getAllByName(host);
        if (all.length == 0) throw new java.io.IOException("no addresses");
        for (InetAddress a : all) {
            byte[] b = a.getAddress();
            boolean mapped = b.length == 16 && java.util.Arrays.equals(java.util.Arrays.copyOfRange(b, 0, 10), new byte[10]) && b[10] == (byte) 0xff && b[11] == (byte) 0xff;
            InetAddress c = mapped ? InetAddress.getByAddress(java.util.Arrays.copyOfRange(b, 12, 16)) : a;
            if (c.isAnyLocalAddress() || c.isLoopbackAddress() || c.isLinkLocalAddress()
                    || c.isSiteLocalAddress() || c.isMulticastAddress()) throw new SecurityException("denied");
            byte[] n = c.getAddress();
            if (n.length == 4 && (n[0] & 0xff) == 100 && ((n[1] & 0xff) & 0xc0) == 64)
                throw new SecurityException("denied"); // 100.64.0.0/10
        }
        return all[0]; // validated address to pin
    }

    static DnsResolver resolverFor(String raw) throws Exception {
        URI u = new URI(raw);
        if (!"https".equalsIgnoreCase(u.getScheme()) || u.getUserInfo() != null
                || u.getFragment() != null || (u.getPort() != -1 && u.getPort() != 443))
            throw new SecurityException("url rejected");
        String host = u.getHost() == null ? "" : u.getHost().toLowerCase();
        if (!HOSTS.contains(host)) throw new SecurityException("host");
        InetAddress ip = check(host);
        return new DnsResolver() {
            public InetAddress[] resolve(String h) { return new InetAddress[]{ip}; } // pin
            public String resolveCanonicalHostname(String h) { return h; }
        };
    }
}
```

### Go

```go
package fetch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"time"
)

var hosts = map[string]bool{"images.example.com": true}

var deny = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("::/128"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

func Validate(raw string) (host string, ip netip.Addr, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" ||
		(u.Port() != "" && u.Port() != "443") || !hosts[u.Hostname()] {
		return "", netip.Addr{}, errors.New("url rejected")
	}
	addrs, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", u.Hostname())
	if err != nil || len(addrs) == 0 {
		return "", netip.Addr{}, errors.New("dns")
	}
	for _, a := range addrs {
		for _, p := range deny {
			if p.Contains(a.Unmap()) {
				return "", netip.Addr{}, errors.New("denied range")
			}
		}
	}
	return u.Hostname(), addrs[0].Unmap(), nil
}

// Pin: use this DialContext so the transport connects only to the validated IP.
func Dialer(ip netip.Addr) func(ctx context.Context, network, _ string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), "443"))
	}
}
```

### Prefer identifiers over URLs

Where the product allows it, do not accept a URL at all. Accept a resource ID
and let the server build the destination from its own allowlist table, or accept
a pre-signed URL the storage provider already scoped in time and action. For
integrations that must call a customer endpoint, register the destination once
through a reviewed flow, store it server-side, and fetch by record ID. This
removes user-controlled destination selection from the request path.

## Network Controls

Application code is the first control; network policy is the safety net when a
code path is missed.

- **Dedicated egress proxy.** Route every user-supplied fetch through a proxy
  that enforces the same allowlist, resolves addresses itself, and logs every
  decision. Deny by default.
- **Deny by default.** Default-deny egress from application subnets, then open
  only the destinations each service needs.
- **DNS egress control.** Send resolver traffic only to internal resolvers;
  block direct outbound DNS so names cannot be resolved or exfiltrated.
- **Segmentation.** Place fetchers in a subnet with no route to management,
  data, or control-plane networks, and no route to instance metadata.
- **Link-local firewall.** Drop outbound traffic to `169.254.0.0/16` and
  `fe80::/10` from application workloads.
- **Allowlisted destinations.** For cloud APIs and SaaS, restrict egress to
  published endpoints and ports rather than "all internet".

| Control | Purpose | Verification |
| --- | --- | --- |
| Egress proxy | Central policy for user fetches | Proxy logs show allow/deny per request |
| Default-deny firewall | Blocks unmodelled paths | Attempted egress is dropped and logged |
| DNS restriction | Stops external resolution and tunnelling | Resolver logs show only internal queries |
| Metadata route removal | Cuts the highest-impact target | No route to the link-local metadata address |
| Subnet segmentation | Limits reach after a miss | Fetcher cannot reach admin or data subnets |

## Cloud Metadata Hardening

Instance metadata services expose credentials and configuration over a
link-local address the host can reach without authentication. SSRF that reaches
it can yield temporary credentials for the workload's role. Harden the platform
so that reaching the address is both harder and less valuable; do not rely on
application filtering alone.

- **Require IMDSv2 where available.** Enforce token-based, session-oriented
  access so a simple GET from a confused deputy is insufficient, and set the hop
  limit to `1` so containers cannot reach it through an extra network hop.
- **Disable the metadata service** on instances and roles that do not use it.
- **Use workload identity** (IAM roles for service accounts, workload identity
  federation, managed identities) so credentials are short-lived and scoped.
- **Apply least privilege** to every role: no wildcard actions, no broad
  secret-read permissions, and separate roles per workload.
- **Block link-local egress** at the subnet and host firewall as defense in
  depth, and confirm the metadata route is absent from application subnets.
- **Restrict who can change metadata options** and alert on changes that weaken
  them.

The deny list above already covers the link-local range; platform hardening
ensures that even a bypass of that list has limited value.

## Detection and Monitoring

Alert on behavior, not only on known payloads. These signals are high value and
low noise when scoped to fetcher workloads.

| Signal | Example field | Rationale |
| --- | --- | --- |
| Fetch to private/link-local address | `fetch.resolved_ips=10.0.0.18` | Validation should have blocked it |
| Internal name resolution | `dns.query_name=metadata.local` | Fetchers should not look up internal names |
| Egress proxy denials | `egress.proxy_status=403` | Policy works; repeats indicate probing |
| Fetch failure spike | `fetch.outcome=error` rate | Scanner-like enumeration or broken allowlist |
| URL carries an IP literal | `fetch.url_host=203.0.113.10` | Attempt against host allowlists |
| Encoded host | `fetch.url_raw` has `%` in authority | Parser-confusion attempt |
| Redirect chain | `fetch.redirect_count>2` | Destination changes after validation |
| Metadata access attempt | `cloud.imds_request=true` | Highest-severity indicator |
| Scheme or port rejection | `fetch.deny_reason=scheme` / `port` | Policy probing |

Example alert logic (pseudocode; adapt field names to your SIEM):

```text
alert when event = "url_fetch"
  and (resolved_ip in private_or_link_local_ranges
       or deny_reason in ("private_ip", "metadata", "scheme", "userinfo")
       or redirect_count > 2)
group by principal, url_host, source_ip
having count() >= 3 within 10m
```

- Log the raw URL (redacted of credentials), parsed host, resolved addresses,
  policy decision, and deny reason for every fetch.
- Keep DNS and egress-proxy logs for the same retention period as application
  logs so request-to-connection correlation is possible.
- Baseline normal destinations and volume per service; alert on new hosts and
  sharp changes.
- Treat repeated metadata or link-local attempts as an incident, not tuning.

## Incident Response

1. **Contain.** Block the workload's egress at the proxy and firewall; isolate
   the instance from sensitive networks if credentials may have been used.
2. **Rotate.** Revoke and rotate credentials reachable from the workload:
   instance/task role sessions, service account tokens, API keys, signing
   secrets. Assume exposure if metadata access is suspected.
3. **Review.** Determine which destinations were fetched, what data returned,
   and whether responses reached the requester. Preserve proxy, DNS, and
   application logs before remediation.
4. **Patch.** Fix the validation path, add the missing allowlist or IP check,
   and add a regression test that asserts the deny behavior.
5. **Notify.** Follow your incident and legal notification process; document
   scope, timeline, and data affected.
6. **Improve.** Add the observed pattern to detection and confirm the network
   control that should have contained it.

## Safe Verification

Confirm the control works without touching internal systems.

- **Canary listener.** Stand up a listener you control at a hostname that is not
  on the allowlist (for example `canary.example.test`). Confirm the fetcher
  rejects it and never connects; check the listener logs for absence of traffic.
- **Allowlisted positive case.** Use an allowlisted test host returning a known
  marker, and confirm the fetch succeeds and is pinned to the resolved address.
- **Deny-path tests.** In unit tests, assert rejection for a non-allowlisted
  host, a disallowed scheme, userinfo, a non-default port, and a hostname that
  resolves to a private address (use a test resolver or fixture, not a live
  internal host).
- **Redirect test.** Point an allowlisted test endpoint at a redirect to a
  non-allowlisted host and confirm the fetch stops.
- **Environment.** Run in staging with a dedicated test account and test
  credentials that grant no production data access.

Prohibited during verification: scanning internal ports, requesting instance
metadata, probing third-party services, or reaching systems outside the agreed
scope. If a test would need any of these, redesign it around a canary and
fixtures.

## Remediation Checklist

- [ ] All user-influenced fetches go through one shared, reviewed client.
- [ ] Scheme allowlisted (`https` only unless a documented exception exists).
- [ ] Userinfo, fragments, and unneeded ports rejected.
- [ ] Destination is an allowlisted host or a server-side resource ID.
- [ ] DNS resolved once; every address validated against the deny list,
      including IPv4-mapped IPv6 after unmapping.
- [ ] Connection pinned to the validated address, with SNI/Host preserved.
- [ ] Redirects disabled by default, or capped and re-validated per hop.
- [ ] Timeouts, response-size caps, and content-type checks enforced.
- [ ] Egress proxy with default-deny and per-request logging in place.
- [ ] Application subnets have no route to instance metadata; link-local
      egress is firewalled.
- [ ] IMDSv2 enforced with hop limit 1, or metadata disabled where unused.
- [ ] Workload roles follow least privilege; long-lived keys removed.
- [ ] Detection covers private-range fetches, proxy denials, and metadata
      attempts.
- [ ] Regression tests assert each deny path.
- [ ] Incident runbook covers containment, rotation, and notification.

## References

- OWASP — Server-Side Request Forgery Prevention Cheat Sheet.
- OWASP — Application Security Verification Standard (ASVS), input validation
  and SSRF-related controls.
- MITRE ATT&CK — T1190, Exploit Public-Facing Application.
- CWE-918 — Server-Side Request Forgery (SSRF).
- RFC 3986 — Uniform Resource Identifier (URI): Generic Syntax.
- RFC 6890 — Special-Purpose IP Address Registries.
- AWS — Instance Metadata Service (IMDS) configuration and IMDSv2 guidance.
- Google Cloud — Metadata server security and workload identity documentation.
- Microsoft Azure — Instance Metadata Service and managed identity documentation.
