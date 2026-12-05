---
name: offensive-fast-checking
description: "Run a time-boxed, evidence-driven control review across web apps, APIs, cloud, CI/CD, and AI integrations, triaging exposure, auth, injection, secrets, transport, and logging within a fixed budget."
---

# Fast Security Checking

Rapid, benign control verification on assets you own or are authorized to test.

## Use when
- Pre-release control review or readiness gate.
- Fixed-budget triage of the highest-risk areas in a codebase or configuration.
- Confirming a fix or a compensating control.
- Deciding what to escalate to a deeper specialist skill.

## Procedure

1. Time-box the review; write start/end times and reserve 15% for evidence writeup.
2. Inventory entry points: hosts, API versions, repos, pipelines, cloud accounts, AI features.
3. Collect contracts: OpenAPI/GraphQL schema, `.proto`, IaC files, CI workflow files.
4. Triage in this order; stop expanding a tier once its share of the box is spent:
   1. Exposure: public buckets, debug/admin routes, metadata, direct origin reach.
   2. AuthN/AuthZ: session, token validation, object- and function-level authorization.
   3. Injection: SQL/NoSQL/OS/template/SSTI, XSS sinks, SSRF, deserialization.
   4. Secrets: repo history, CI variables, images, logs, client bundles.
   5. Transport: TLS, HSTS, cookie flags, header hygiene.
   6. Logging: auth events, admin actions, alerting, retention.
5. Record each observation as verified, assumed, or not-applicable, with evidence.
6. Rank findings, apply stop conditions, and hand off anything needing depth.

## Quick checks

### Web app
```bash
curl -sI https://app.example.test | grep -Ei 'strict-transport|content-security|x-content-type|referrer'
curl -s -o /dev/null -w '%{http_code}\n' https://app.example.test/admin
```
- Session cookie: `Secure`, `HttpOnly`, `SameSite`; identifier rotates on login.
- CSP lacks `unsafe-inline`; `frame-ancestors` set; HSTS present.
- Login and recovery return uniform responses and timing; rate limit enforced.

### API
```bash
curl -s -H "Authorization: Bearer $USER_TOKEN" https://api.example.test/v1/users/OTHER_ID -o /dev/null -w '%{http_code}\n'
```
- Repeat with a second role's token; expect `403`/`404`, never object data.
- Schema rejects unknown fields; pagination capped; errors hide stack traces.
- GraphQL introspection policy deliberate; depth and complexity limits enforced.
- Batch and bulk endpoints enforce the same authorization as single-item calls.

### Cloud
```bash
aws s3api get-bucket-acl --bucket "$BUCKET"
aws ec2 describe-instances --query 'Reservations[].Instances[].MetadataOptions'
```
- Buckets private; IAM avoids wildcard actions and resources; IMDSv2 enforced.
- Databases and internal services not publicly reachable; default accounts disabled.
- K8s: no privileged pods, `hostPath`, `hostNetwork`, or runtime socket mounts.
- Secrets in a managed store, not env vars, images, or repositories.

### CI/CD
```bash
gitleaks detect --source . --no-banner
rg -n 'pull_request_target|permissions: write-all|secrets\.' .github/workflows
```
- Workflow tokens least-privilege; fork PRs cannot read secrets.
- Actions pinned by commit SHA; deploy credentials scoped per environment.
- No long-lived cloud keys in repo variables; OIDC federation preferred.

### AI integrations
- Model output treated as untrusted: encoded before render, validated before use.
- Tool calls authorized against the requesting user, not the model identity.
- No secrets in system prompts; RAG ingestion access-controlled and provenance-tracked.
- Token, rate, and cost limits per user; high-impact actions logged for review.

### Transport and logging
```bash
openssl s_client -connect app.example.test:443 -servername app.example.test </dev/null 2>/dev/null | openssl x509 -noout -dates
```
- TLS 1.2+ only, valid chain, HSTS with a reasonable max-age.
- Auth failures, privilege changes, and admin actions logged with actor and result.
- Alerting exists for blocked traffic and anomalous auth volume.

## Evidence
- Log timestamp, request/response summary, account, environment, and finding ID.
- Attach a config snippet, log line, or file:line for every conclusion.
- Mark unverified items explicitly; never claim impact you did not observe.
- Keep request volume low and benign; avoid destructive or state-changing calls.

## Severity
| Level | Meaning | Response |
| --- | --- | --- |
| Critical | Direct access to sensitive data or admin control | Immediate |
| High | Clear control gap, low preconditions | Days |
| Medium | Control gap needing preconditions | Sprint |
| Low | Hardening gap | Backlog |
| Info | Observation, no direct impact | Track |

## Stop conditions
- Evidence of active compromise or real customer data: stop and notify the named contact.
- Service degradation or unexpected state change: stop and revert test data.
- You reach an asset outside the agreed scope: stop and report.
- Time box exhausted: close with current evidence; do not expand scope.

## Hand off
- API authorization or schema gaps: `offensive-api-security`.
- Logic, replay, or state-machine issues: `offensive-business-logic`.
- SQL, SSRF, SSTI, or RCE candidates needing a proof: matching skill by class.
- WAF or edge behavior: `offensive-waf-bypass`.
- Final writeup and severity calibration: `offensive-reporting`.

## Remediate
- [ ] File owner, severity, and target date per confirmed gap.
- [ ] Prefer framework-native fixes over custom filters.
- [ ] Add a regression test or config assertion for each fix.
- [ ] Record compensating controls already in place.
- [ ] Define the retest pass condition and schedule it.
- [ ] Re-run the affected quick check after the fix.

## References
- OWASP ASVS and WSTG (control coverage).
- OWASP API Security Top 10 and OWASP Top 10.
- NIST SP 800-63B and SP 800-53.
- CIS Benchmarks for cloud and Kubernetes.
