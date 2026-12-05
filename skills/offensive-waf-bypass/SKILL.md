---
name: offensive-waf-bypass
description: "Deploy, author, test, tune, and monitor WAF rules in detect or block mode, using canary validation, false-positive tuning, and tested rollback."
---

# WAF Rule Lifecycle and Validation

Operate and validate WAF rules on applications you own, using benign requests only.

## Use when

- Deploying or changing a WAF rule set.
- Moving rules from detect to block.
- Investigating false positives or coverage gaps.

## Procedure

1. Record host, path, environment, rule IDs, and the approving change owner.
2. Baseline traffic in detect (log-only) mode for a full weekly and monthly cycle.
3. Classify each would-be block as true attack, suspicious, or false positive; keep evidence.
4. Tune scope, thresholds, and exceptions; retest in staging.
5. Promote to block in staging, then production within an approved window.
6. Monitor block rate, error rate, and support tickets; review on a fixed cadence.

## Deployment modes

| Mode | Action | Use |
|---|---|---|
| Detect / log-only | Record match, allow request | Baseline and tuning |
| Block / enforce | Deny or challenge on match | After a clean tuning window |
| Challenge | Bot/JS challenge on match | Bot-sensitive routes |

- Run new rules in detect first; add to block only after tuning passes.
- Document fail-open vs fail-closed per application and test failover.

## Rule models

- Managed rules: vendor signatures; enable per group, tune per rule ID.
- Custom rules: application-specific paths, parameters, and business logic.
- Prefer hybrid: positive route shapes plus managed signatures.

## Authoring and precedence

- Scope by host, path, method, parameter, and content type; avoid catch-alls.
- Give every rule an ID, description, owner, ticket, and expiry where temporary.
- Set precedence: explicit allow/exception > explicit deny > custom > managed.
- Apply exceptions narrowly to one rule ID; version rules as code and diff policy.

```yaml
id: app-canary-001
match: {path: "/search", method: GET, query_param: "q", max_length: 256}
action: block
```

## Paranoia levels

- CRS levels 1-4 raise sensitivity; start at PL1, raise one at a time in detect mode, and measure false positives before enforcing.

## Canary testing

Test the detection path with a benign marker, not attack content.

1. Pick a token that cannot occur in real traffic, e.g. `wafcanary-7f3a9c`.
2. Add a staging-only rule matching the token in one parameter.
3. Send a positive request with the token; expect the configured action.
4. Send a negative request without it; expect normal handling, then remove the rule.

```bash
# Positive: expect the configured action (e.g. 403)
curl -sS -o /dev/null -w '%{http_code}\n' 'https://app.staging.example.test/search?q=wafcanary-7f3a9c'
# Negative: expect normal handling (e.g. 200)
curl -sS -o /dev/null -w '%{http_code}\n' 'https://app.staging.example.test/search?q=hello'
```

- Keep canaries in CI; run after every rule change.
- Never send exploit payloads; verify only on assets you own.

## False-positive tuning

- Narrow the rule before adding an exception; scope by path and parameter.
- Prefer positive constraints (types, lengths, enums) over pattern guessing.
- Every exception needs owner, reason, ticket, and expiry; review before expiry.
- Raise a threshold or disable one rule ID; avoid disabling whole families.
- Re-baseline after releases; if a false positive recurs three times, fix the rule.

## Logging and alerting

- Emit structured JSON: timestamp, request_id, client_ip, host, path, status, rule_id, action, latency_ms.
- Redact bodies, tokens, and secrets at the source; alert on rule-hit spikes, repeated blocks, 403/429 shifts, and pipeline silence.

## Metrics and review cadence

| Metric | Definition |
|---|---|
| Block rate | Blocked / total requests |
| False-positive rate | Confirmed benign blocks / total blocks |
| Coverage | Share of routes with active rules |

- Report weekly and after major releases; pair numbers with context.

## Change management and rollback

- Store rules as code; require review, approval, ticket, and rollback step.
- Promote dev -> staging -> production with identical artifacts.
- Keep the previous version deployable in one step.
- Roll back on error-rate spike, false-positive surge, or availability loss.

## Compensating-control caveats

- A WAF does not fix insecure code, missing authorization, or logic flaws.
- Keep input validation and server-side authorization at the origin; document WAF-only routes.

## Remediate

- [ ] New rules ran in detect mode for a full traffic cycle.
- [ ] Canary positive and negative tests pass in CI.
- [ ] Exceptions have owner, ticket, and expiry.
- [ ] Paranoia level documented per route.
- [ ] Logs reach the SIEM with redaction and retention.
- [ ] Metrics reported on cadence; rollback tested and deployable.
