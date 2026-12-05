---
name: offensive-reporting
description: "Write and deliver clear security assessment reports: structure findings, score CVSS, handle evidence, and track remediation through retest."
---

# Security Assessment Reporting

Produce reports that readers can understand, reproduce, and verify, from drafting through retest closeout.

## Use when

- Authoring a client deliverable after a penetration test, red team exercise, or vulnerability assessment.
- Restructuring a draft for executive readability.
- Building a reusable report template for a security practice.

## Procedure

1. Capture evidence while you verify; do not reconstruct it later.
2. Draft one numbered finding per file while context is fresh.
3. Score findings before writing the executive summary.
4. Order findings by severity, then by business impact.
5. Redact and classify artifacts before they leave the secure environment.
6. Review technical accuracy first, executive readability second, then track retest.

## Report structure

```
1. Executive Summary
2. Engagement Overview (scope, methodology, limitations, timeline)
3. Risk Summary
4. Technical Findings
5. Control-Failure Narratives
6. Strategic Recommendations
7. Appendices (tools, evidence pointers and hash manifest)
```

Document scope (what was tested) and limitations (what blocked testing) separately.

## Finding template

```markdown
## Finding ID — Short Descriptive Title
**Severity:** Critical (CVSS v3.1 9.8)
**Affected scope:** hosts, URLs, components, versions, test accounts
**Status:** Open / Fixed in retest / Partially fixed / Accepted risk
**CWE:** CWE-639
**CVSS vector:** CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
### Summary
What the issue is and the worst realistic outcome.
### Root cause
Missing or misconfigured control and the code or configuration path that causes it. Redact identifiers.
### Safe reproduction steps
1. Use only provisioned test accounts and synthetic records.
2. Describe steps in neutral language; redact requests and responses.
3. Keep it non-destructive: no writes or deletes beyond approved test data.
4. A reader with no context should confirm the behavior in under 15 minutes.
### Evidence
- screenshots/finding-007/01-redacted.png
- evidence-log.csv line 142, 2025-04-12T14:33:07Z
- Response hash: sha256:... (see Appendix B)
### Impact
Concrete and scoped to what was demonstrated. Note when no customer data was accessed.
### Remediation
1. Fix — the specific code, configuration, or policy change.
2. Secondary control — server-side authorization checks, validation, least privilege.
3. Detection — the log source or alert that would reveal the behavior.
### Retest notes
The exact check that verifies the fix, the expected result, and prerequisites.
```

Group repeated instances of one class into a single finding with an affected-items table.

## Severity scoring

Score CVSS honestly, justify each metric, then sanity-check against business impact. Do not inflate the vector.

```
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N = 6.5 Medium
```

- `AV:N` reachable over the internet on 443.
- `AC:L` no unusual preconditions.
- `PR:L` requires an authenticated standard account.
- `UI:N` no user interaction.
- `S:U` impact stays within one security authority.
- `C:H` read access was demonstrated; `I:N`/`A:N` reflect the non-destructive test.

For CVSS v4.0, add threat and environmental context when required; label every vector and never mix versions unlabeled. Show the factor table if using the OWASP risk rating.

Add a short "Business impact adjustment" note when priority differs from the score. Reserve Critical for demonstrated, high-impact compromise; require evidence for every High and Critical.

## Evidence handling

- Record UTC ISO 8601 timestamp, operator, source, target, neutral action, and result hash per action.
- Keep an encrypted per-engagement evidence store with an access log and hash manifest; reference hashes in findings.
- Crop screenshots; check for leaked tabs, hostnames, and paths. Strip metadata: `exiftool -all= *.png`.
- Replace credentials, keys, tokens, and personal data with `<REDACTED-*>` placeholders.
- Never place live secrets, customer data, or reusable exploit code in the report.

## Executive summary

Keep it to one page; assume it is the only page read.

1. Engagement context and headline finding in business terms.
2. Overall risk verdict in plain language.
3. Counts by severity, including fixed and accepted-risk totals.
4. Top three to five programmatic recommendations.

Translate jargon: write "an unauthorized party could read another customer's records", not "IDOR via user-controlled key". Exclude reproduction steps, request captures, tool names, and sensitive detail.

## Quality review

- [ ] Every finding states impact, root cause, safe reproduction, remediation, and retest.
- [ ] Severity counts reconcile with findings; all vectors justified and consistent.
- [ ] No live secrets, customer data, unverified claims, or unsupported "undetected" statements.
- [ ] Scope and limitations both documented; findings ordered and IDs stable.

## Delivery and retest

- Build all formats (PDF, DOCX, HTML, JSON, CSV) from one Markdown source.
- Mark classification on every format; deliver over an agreed encrypted channel with keys shared out of band.
- Track each finding in a retest table: ID, original severity, status, verification date, and check result.
- Record accepted-risk decisions with approver, date, and residual risk.

## References

- FIRST CVSS v3.1 and v4.0 specifications
- OWASP Risk Rating Methodology
- PTES reporting section
- MITRE CWE
