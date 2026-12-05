---
name: offensive-waf-bypass
description: "Defensive practice for deploying, tuning, and operating a Web Application Firewall (WAF). Covers reverse-proxy and inline/out-of-band topologies, cloud versus self-hosted engines, negative (signature) and positive (allowlist) rule models, managed and custom rules, bot management, API schema enforcement, and rate limiting; origin protection with mTLS, authenticated origin pulls, and WAF-egress-only firewall rules; the rule lifecycle from log-only baseline through tuning, blocking, and review; safe rule testing with benign canary requests against staging systems you own; false-positive management; coverage gaps and defense in depth; WAF log pipelines, SIEM fields, and alert logic; metrics such as block rate and false-positive rate; and incident response. Use when configuring, reviewing, testing, or monitoring a WAF, or when assessing whether a WAF control is correctly deployed."
---

# Web Application Firewall Defense — Configuration, Rule Testing, and Monitoring

This skill describes how a WAF is deployed, how its rules are written and tuned, how
an authorized team verifies that it works, and how its telemetry feeds detection and
response. It is written for defenders: platform and security engineers, SOC analysts,
site reliability teams, and authorized assessors operating systems they own.

A WAF is one control in a layered program. It reduces the volume and speed of common
attacks reaching an application, buys time to patch, and produces useful logs. It does
not make insecure code safe, and it cannot compensate for missing authorization,
input handling, or origin hardening. Treat it as defense in depth, not as a fix.

## How to Use This Skill

1. Start with **Authorization and Scope**; do not proceed until approval, scope, and
   stop conditions are recorded.
2. Use the sections as a checklist for the WAF deployment and the applications it
   protects, skipping only what genuinely does not apply.
3. Record evidence for each conclusion — configuration, rule ID, request ID, or log
   line — and distinguish verified facts from assumptions.
4. When a control is missing, describe the gap and the fix; verify with benign canaries,
   not exploit traffic.
5. Close with the remediation checklist and hand off owners, priorities, and retest
   criteria.

## Authorization and Scope

- Only configure, test, or tune a WAF on applications and infrastructure you own or
  have **written authorization** to change.
- Define the **scope** in advance: hostnames, paths, rule sets, environments, and the
  people allowed to push changes.
- Perform rule testing in **staging** first. Production testing requires an approved
  change window, a rollback plan, and monitoring coverage for the duration.
- Never direct test traffic at third-party sites, shared tenants, or upstream providers,
  even through an application you control.
- Use only **benign canary requests** for verification. Do not send exploit payloads,
  and do not attempt to defeat the WAF's own detection during testing.
- Follow applicable law, contracts, and rules of engagement. Unauthorized testing can
  be unlawful even with defensive intent.

## Why This Matters

Internet-facing applications are continuously scanned and probed. A large share of
opportunistic traffic targets well-known weaknesses: injection, cross-site scripting,
path traversal, insecure deserialization, and abused authentication endpoints. A WAF
raises the cost of these commodity attempts and gives operators visibility into them.

The threat model that matters for WAF operations:

- **Automated scanners and botnets** sweeping for known CVEs and default paths.
- **Credential attacks** against login, registration, and password-reset endpoints.
- **API abuse**: enumeration, mass assignment attempts, and schema violations.
- **Application-layer floods** that exhaust worker pools even when requests look valid.
- **Data-scraping and content abuse** that is unwanted but not strictly an exploit.

The WAF's value depends on correct deployment, low false-positive rates, and reliable
logging. A misconfigured WAF either blocks legitimate customers or provides noise
without protection.

## How a WAF Works

A WAF inspects HTTP(S) traffic and applies policy before the request reaches the
application, or after the response leaves it. The two questions that define any
deployment are **where it sits** and **what model it enforces**.

### Inspection models

| Model | Behavior | Strength | Risk to manage |
|---|---|---|---|
| Negative (signature / blocklist) | Allows by default; blocks requests matching known-bad patterns | Low friction, easy to adopt | Misses novel or encoded variants; needs tuning |
| Positive (allowlist) | Denies by default; permits only known-good shapes | Strong for stable APIs and forms | High false positives; needs accurate schemas |
| Hybrid | Signature rules plus schema and behavioral checks | Balanced defaults | More configuration surface to govern |

Most production deployments are hybrid: managed signature rules catch commodity
attacks, while schema validation and rate limits constrain API traffic.

### Deployment modes

| Mode | Placement | Sees | Trade-off |
|---|---|---|---|
| Reverse proxy / inline | In the request path in front of the origin | Full request and response (after TLS termination) | Adds latency; a failure can affect availability |
| Out-of-band (passive) | Mirrors traffic via SPAN/TAP or log export | Copies of requests; cannot block | Detection only; useful for baselining |
| Cloud edge | At a CDN or cloud edge PoP | Requests after edge TLS termination | Depends on origin being unreachable directly |
| Self-hosted | Module or sidecar near the app (e.g. ModSecurity, Coraza, NAXSI) | Full request in your network | You own scaling, updates, and rule quality |
| Sidecar / service mesh | Per-pod proxy filter | East-west and ingress traffic | Operational overhead; policy sprawl |

### Capabilities to configure deliberately

- **Managed rule sets** updated by the vendor (e.g. OWASP Core Rule Set parity,
  cloud-managed baseline groups). Enable in log-only first, then tune.
- **Custom rules** for application-specific paths, parameters, and business logic.
- **Positive security / schema enforcement** for APIs: required fields, types,
  sizes, and allowed methods per route.
- **Bot management** distinguishing verified bots, browsers, and automation.
- **Rate limiting and quotas** per identity, IP, token, or route.
- **IP and geo reputation**, applied with care to avoid excluding real users.
- **Response inspection** for data leaks and error-page suppression.

### Vendor comparison (defensive notes)

| Product | Typical form | Defensive notes |
|---|---|---|
| Cloudflare WAF | Cloud edge, managed + custom rules | Enable managed rules in log mode first; use origin certificates and authenticated origin pulls so the origin is not reachable directly |
| Akamai App & API Protector | Cloud edge, managed rule families | Tune per-rule rather than disabling whole families; validate API schemas; keep origin ACLs to Akamai ranges |
| Imperva / Incapsula | Cloud or appliance | Review exception lists regularly; confirm logging exports to SIEM |
| AWS WAF | Attached to ALB, CloudFront, API Gateway | Use managed rule groups plus scoped custom rules; protect origins with security groups limited to the edge |
| Azure Front Door WAF | Cloud edge, OWASP CRS-based | Use DRS/CRS in detection mode first; restrict origin access to Front Door service tags |
| Fastly Next-Gen WAF | Edge / signal-based | Tune to reduce noise; validate that edge-to-origin traffic is authenticated |
| F5 Advanced WAF | Appliance or virtual | Keep signatures current; review learning suggestions before enforcing |
| ModSecurity | Open source module (Apache/Nginx/IIS) | Requires CRS tuning and paranoia-level management; budget for false positives |
| Coraza | Open source, Go, CRS-compatible | Same CRS discipline as ModSecurity; embed in proxies or sidecars |
| Sucuri | Cloud edge / reverse proxy | Confirm origin allowlisting and log retention |
| NAXSI | Open source Nginx module | Positive-model rules need per-app tuning; watch for allowlist drift |
| Radware, Barracuda, Fortinet | Appliance / cloud | Vendor-managed signatures; confirm change windows and rollback |

The choice matters less than the operating discipline: every engine needs a baseline,
log-only validation, tuning, and a review cycle. Correct placement, updated signatures,
and reliable logs matter more than the vendor name.

## Deployment and Architecture

Correct placement is what makes the WAF meaningful. If clients can reach the origin
directly, the WAF is optional to an attacker and provides only partial visibility.

### TLS and host consistency

- Terminate TLS at the edge or at a dedicated terminator you control, and re-encrypt
  to the origin where possible.
- Keep **SNI, the HTTP `Host` header, and the certificate SAN consistent**. Reject
  requests where they disagree; this prevents host-confusion and routing mistakes.
- Enforce modern TLS versions and cipher policy at the terminator, and log the
  negotiated version for anomaly review.
- If HTTP/3 is enabled, ensure the same policy engine inspects it; otherwise disable
  or route it consistently.

### Origin protection

The origin must accept traffic only from the WAF. Layer these controls:

- **Network allowlist**: firewall or security group that permits only the WAF's
  published egress ranges on the origin ports. Refresh the ranges on a schedule.
- **Authenticated origin pulls / mTLS**: require a client certificate or a shared
  secret header that the WAF injects, and verify it at the origin.
- **No direct DNS records**: remove or restrict A/AAAA records that point straight at
  the origin; use the WAF's hostnames publicly. Audit historical DNS for stale records.
- **Private origin addressing** where the platform supports it, so the origin has no
  public listener at all.
- **Health checks** from the WAF only, so probe traffic cannot be used to map the origin.

### Availability and failure behavior

- Deploy the WAF tier **redundantly** across zones or regions; avoid a single PoP or
  appliance as a choke point.
- Decide explicitly between **fail-open** (let traffic through if inspection fails) and
  **fail-closed** (block if inspection fails). Fail-open favors availability; fail-closed
  favors security. Choose per application and document the decision.
- Test failover: drain a node, simulate a rule-set load failure, and confirm the chosen
  behavior matches policy.
- Size for peak plus headroom; request inspection and body buffering have memory and
  latency costs.

### Logging pipeline

- Emit WAF logs in a structured format (JSON) to a central pipeline: edge → collector →
  SIEM / data lake.
- Include request metadata, matched rule IDs, action, and latency. Avoid logging full
  request bodies or secrets; redact sensitive fields at the source.
- Set retention to meet policy and investigation needs; keep raw logs long enough to
  support post-incident review.
- Monitor the pipeline itself: a silent WAF is dangerous. Alert on log-volume drops.

## Rule Lifecycle

Rules are configuration, and configuration needs change control. Use a repeatable
lifecycle:

1. **Baseline** — Enable the rule set in **log-only** mode. Capture normal traffic for
   a representative period (include weekly and monthly cycles).
2. **Detect** — Review what would have been blocked. Classify each hit as true attack,
   benign-but-suspicious, or false positive.
3. **Tune** — Adjust scope, thresholds, and exceptions to remove false positives while
   keeping genuine coverage. See *Tuning False Positives*.
4. **Block** — Promote the tuned rule to enforce, in staging first, then production
   during a change window.
5. **Monitor** — Watch block rates, error rates, and support tickets for regressions.
6. **Review** — Reassess on a schedule and after application changes; retire stale
   exceptions and rules.

### Change management

- Store rules as code in version control, with review and approval.
- Require a description, owner, linked ticket, and rollback step for every change.
- Promote through environments (dev → staging → production) with the same artifacts.
- Automate validation: lint rule syntax, run the rule test suite, and diff the effective
  policy before applying.
- Record the change in an audit log with who, what, when, and why.

### Rollback plan

- Keep the previous rule-set version deployable in one step.
- Predefine the rollback trigger: error-rate spike, false-positive surge, or availability
  loss.
- Rehearse rollback in staging; measure time to restore.
- Prefer disabling a single rule or group over disabling the whole WAF.

## Safe Rule Testing

Verification proves the rule catches what it should **and** that legitimate traffic
still passes. Do it on a staging application you own, with test accounts and synthetic
data.

### Canary approach

Write the test rule to match a unique, harmless marker, then send requests that contain
that marker. This exercises the detection path without sending any attack content.

1. Choose a marker that cannot occur in real traffic, e.g. a fixed token such as
   `wafcanary-7f3a9c`.
2. Add a **staging-only** custom rule that matches the token in a specific parameter.
3. Send a request containing the token and confirm the expected action.
4. Send a normal request without the token and confirm it passes.
5. Remove the test rule and confirm behavior returns to baseline.

Example staging rule (pseudocode, engine-neutral):

```yaml
# Staging only. Matches a benign marker token, not attack content.
id: test-canary-001
description: "Verify custom-rule enforcement path"
match:
  path: "/search"
  query_param: "q"
  contains: "wafcanary-7f3a9c"
action: block          # or "log" during the detection step
log: true
tags: ["test", "canary"]
```

Example verification requests against a host you own:

```bash
# Expect the configured block/log action (e.g. HTTP 403 and a rule-hit log)
curl -sS -o /dev/null -w '%{http_code}\n' \
  'https://app.staging.example.test/search?q=wafcanary-7f3a9c'

# Expect normal handling (e.g. HTTP 200)
curl -sS -o /dev/null -w '%{http_code}\n' \
  'https://app.staging.example.test/search?q=hello'
```

Confirm in the WAF log that the canary request produced a hit for `test-canary-001`
with the expected action, and that the normal request produced no hit.

### Testing discipline

- Test one rule or rule group at a time so failures are attributable.
- Use staging data that mirrors production shapes without containing real customer data.
- Never send exploit payloads: the goal is to verify control behavior, not to probe the
  application for weaknesses.
- Never test production without an approved window and monitoring in place.
- Do not attempt to defeat the WAF's detection as part of a test; if a rule appears to
  miss, record it and fix the rule, rather than crafting inputs to slip past it.
- Keep a test suite of these canaries and run it in CI after rule changes.

For regression and performance testing, established open-source frameworks include the
OWASP Core Rule Set's **Framework for Testing WAFs (FTW)**, **GoTestWAF**, and
**WAFBench**. Run them only against WAF deployments you own, with a staging
configuration and synthetic traffic. They verify rule behavior, coverage, and
performance; they are not for discovering bypasses.

## Tuning False Positives

False positives erode trust and push teams to disable protection. Tune deliberately.

- **Prefer narrow rules.** Scope by path, method, parameter, and content type. A rule
  that matches one endpoint is safer than one that matches all traffic.
- **Use positive constraints where possible.** Validate expected shapes (types, lengths,
  enums) instead of guessing at bad patterns.
- **Maintain exception lists with metadata.** Every exception needs an owner, a reason,
  a linked ticket, and an expiry date. Review before expiry.
- **Tune thresholds, not whole families.** Raise the anomaly threshold or disable a
  specific rule ID rather than turning off an entire rule set.
- **Measure both sides.** Track block rate alongside false-positive rate. A high block
  rate with a high false-positive rate is not success.
- **Use canary and shadow traffic.** Replay representative benign traffic through the
  new policy in log-only mode before enforcing.
- **Watch for drift.** Application changes alter traffic patterns; re-baseline after
  releases.

A useful operating rule: if a false positive recurs three times, fix the rule or the
application rather than adding a fourth exception.

## Coverage Gaps and Defense in Depth

A WAF is a perimeter heuristic. It does not understand business logic, cannot see
authorization mistakes, and can be outpaced by application changes. Attackers
legitimately vary encoding and protocol details, so signatures built on exact strings
are inherently incomplete. The defense is layered controls at the origin:

- **Secure code**: parameterized queries, output encoding, safe deserialization,
  server-side authorization on every request.
- **Input validation at the application**, not only at the edge.
- **Authentication and authorization**: MFA, session management, least privilege.
- **RASP / runtime protection** inside the application for context-aware detection.
- **Rate limiting and quotas** at both edge and application.
- **Bot defense** for login, registration, and scraping-sensitive endpoints.
- **DDoS protection** at the network and application layers.
- **Origin hardening**: patched dependencies, minimal exposed services, no debug
  endpoints, restricted metadata access.
- **Secret management and least-privilege service identities**.

Document where the WAF is the only control and treat those gaps as risks to close in
code, not as reasons to widen WAF scope indefinitely.

## Detection and Monitoring

The WAF's logs are a detection source. Ship them to the SIEM and alert on behavior,
not just individual hits.

### Useful log fields

| Field | Purpose |
|---|---|
| `timestamp` | Event time, normalized to UTC |
| `request_id` | Correlate with application and proxy logs |
| `client_ip` | Source address after trusted-proxy handling |
| `host`, `sni` | Requested host; compare for mismatch |
| `method`, `path`, `query` | Request shape (redact sensitive values) |
| `status` | Response code (403/429 patterns) |
| `rule_id`, `rule_set`, `action` | Which rule matched and what it did |
| `anomaly_score` | Aggregate score for scored rule engines |
| `user_agent`, `tls_fingerprint` | Client identification signals |
| `latency_ms` | Inspection and origin latency |
| `origin_status` | Whether the request reached the origin |

Example structured event:

```json
{
  "timestamp": "2026-02-11T09:14:03Z",
  "request_id": "req-8f21c0",
  "client_ip": "203.0.113.42",
  "host": "app.example.test",
  "sni": "app.example.test",
  "method": "POST",
  "path": "/api/v1/login",
  "status": 403,
  "rule_id": "942100",
  "rule_set": "crs",
  "action": "block",
  "anomaly_score": 15,
  "user_agent": "curl/8.5.0",
  "tls_fingerprint": "ja4:...",
  "origin_status": "not_forwarded",
  "latency_ms": 3
}
```

### Alert ideas

- **Rule-hit spike**: volume for a rule or rule group exceeds its rolling baseline by a
  set factor within a short window.
- **Repeated blocks from one identity**: many blocks from a single IP, API key, or
  session in a short period — a sign of targeted probing.
- **Scanning patterns**: many distinct 404/403 paths from one source, or sequential path
  enumeration.
- **Anomalous clients**: rare user agents or TLS fingerprints suddenly appearing at
  volume, especially with high block rates.
- **429/403 ratio shift**: a jump in throttling or blocking relative to total traffic.
- **Origin-direct traffic**: requests reaching the origin that did not pass the WAF,
  detected in origin logs or by the absence of the WAF's client certificate.
- **SNI/Host mismatch**: any request where SNI and `Host` disagree.
- **Canary rule hits**: any hit on a test/canary rule in production indicates unexpected
  traffic or a test rule left enabled.
- **Log pipeline silence**: WAF event volume drops below the expected floor.

Example SIEM alert logic (pseudocode):

```text
# Repeated blocks from one identity
WHEN count(status == 403 OR status == 429) BY client_ip
  OVER 5m > 50
THEN alert(severity="medium", key=client_ip)

# Rule-hit spike against rolling baseline
WHEN sum(hits) BY rule_id OVER 10m
  > 3 * baseline(rule_id, window=7d, same_hour=true)
THEN alert(severity="low", key=rule_id)

# Origin-direct traffic (from origin access logs)
WHEN count(requests) WHERE NOT waf_client_cert_present
  > 0
THEN alert(severity="high", key=host)
```

Tune thresholds against your own baseline; start wide, then narrow as you learn normal
patterns. Avoid alerting on every individual block — that produces fatigue and hides
real signals.

## Metrics and Reporting

Report metrics that show both protection and operational health:

| Metric | Definition | Why it matters |
|---|---|---|
| Block rate | Blocked / total requests | Coverage and attack pressure |
| False-positive rate | Confirmed benign blocks / total blocks | Trust and customer impact |
| Top attacked endpoints | Ranked by block volume | Prioritize fixes and review |
| Mean time to tune | Time from detection to tuned rule | Operational responsiveness |
| Coverage by OWASP category | Share of categories with active rules | Identifies blind spots |

Report on a regular cadence and after major application releases. Pair raw numbers with
context: a block-rate increase may be an attack, a new bot, or a bad rule.

## Incident Response

When the WAF detects or an alert fires, follow a defined sequence:

1. **Confirm** — Validate the alert against logs; distinguish a real incident from a
   rule or pipeline artifact.
2. **Contain at the edge** — Apply targeted blocks, rate limits, or temporary rules for
   the affected path or identity. Avoid broad blocks that could affect all users.
3. **Preserve evidence** — Retain WAF, proxy, and application logs; record request IDs
   and timeline before rotating or deleting anything.
4. **Notify** — Follow the incident communication plan; include the security, service
   owner, and (if required) legal/compliance contacts.
5. **Remediate the underlying issue** — Fix the vulnerable code or configuration. A WAF
   rule is containment, not remediation.
6. **Review rules post-incident** — Decide which temporary rules to keep, tune, or
   remove; update the baseline and test suite.
7. **Write it down** — Capture root cause, actions, and gaps; feed lessons into the
   rule lifecycle.

## Remediation Checklist

- [ ] WAF deployed inline with redundant nodes and documented fail-open/fail-closed policy.
- [ ] Origin accepts traffic only from WAF egress ranges; mTLS or authenticated pulls enabled.
- [ ] No public DNS records point directly at the origin.
- [ ] SNI, `Host`, and certificate SAN are validated for consistency.
- [ ] Managed rules run in log-only before enforcement; baseline captured.
- [ ] Custom rules scoped by path and method; positive schema checks for APIs.
- [ ] Exception list has owners and expiry dates; review cadence defined.
- [ ] Rule changes are version-controlled, reviewed, and have a tested rollback.
- [ ] Canary test suite runs in CI after rule changes.
- [ ] WAF logs flow to the SIEM with documented fields and redaction.
- [ ] Alerts exist for rule-hit spikes, repeated blocks, origin-direct traffic, and pipeline silence.
- [ ] Block rate, false-positive rate, and mean time to tune are reported on a cadence.
- [ ] Incident response plan references edge containment and evidence preservation.

## References

- OWASP ModSecurity Core Rule Set (CRS) — https://owasp.org/www-project-modsecurity-core-rule-set/
- OWASP Web Application Firewall guidance — https://owasp.org/www-community/Web_Application_Firewall
- OWASP Application Security Verification Standard (ASVS)
- Cloudflare WAF documentation — https://developers.cloudflare.com/waf/
- AWS WAF documentation — https://docs.aws.amazon.com/waf/
- Azure Web Application Firewall documentation — https://learn.microsoft.com/azure/web-application-firewall/
- Fastly Next-Gen WAF documentation — https://www.fastly.com/documentation/
- Imperva WAF documentation — https://docs.imperva.com/
- F5 Advanced WAF documentation — https://techdocs.f5.com/
- ModSecurity reference manual — https://github.com/owasp-modsecurity/ModSecurity/wiki
- Coraza WAF documentation — https://coraza.io/docs/
- NIST SP 800-41 Rev. 1, Guidelines on Firewalls and Firewall Policy — https://csrc.nist.gov/pubs/sp/800/41/r1/final
- MITRE ATT&CK T1190, Exploit Public-Facing Application — https://attack.mitre.org/techniques/T1190/
