---
name: offensive-reporting
description: "Professional vulnerability reporting for authorized security assessments. Covers executive and technical finding structure, CVSS v3.1/v4.0 and OWASP risk scoring with vector justification, business-impact adjustment, remediation tracking and retest evidence, evidence hygiene and chain of custody (UTC timestamps, redaction, hashing, EXIF stripping, encrypted storage, retention and destruction), scope/limitations/assumptions documentation, control-failure chain narratives, deliverable formats (PDF, DOCX, HTML, JSON, CSV, Markdown), bug-bounty reporting differences, and common report mistakes. Use when authoring a client deliverable at the end of an authorized assessment, restructuring a draft for executive readability, or establishing a reusable report template for a security practice."
---

# Authorized Security Assessment Reporting — Defensive Practice

A finding that cannot be understood, reproduced, or verified will not be fixed. The report is the durable artifact the client pays for, the auditor reads, and the engineering team remediates from. Write it with the same care as the assessment itself.

This skill applies to reporting from authorized work: penetration tests, red team exercises, vulnerability assessments, configuration reviews, and bug bounty submissions. It does not describe how to test without permission.

## Authorization and Scope

Reporting begins with the authorization record, because every claim in the deliverable must trace back to permitted work.

- **Written authorization.** Obtain a signed authorization letter or statement of work before testing. It should name the systems, accounts, data, test types, and time window. Verbal approval is not sufficient.
- **Rules of engagement (ROE).** Agree in advance on permitted and prohibited activity: no denial of service, no modification or deletion of production data, no social engineering unless explicitly authorized, defined testing hours, and named escalation contacts on both sides.
- **Scope boundaries.** Maintain an inventory of in-scope hosts, domains, repositories, APIs, cloud accounts, and test identities. Record exclusions explicitly, including third-party SaaS the client does not own and any production data stores that must not be touched.
- **Data-handling agreement.** Document how assessment data is classified, encrypted in transit and at rest, stored, accessed, shared, retained, and destroyed. Name the individuals with access.
- **Responsible disclosure.** Agree on the channel for interim critical findings, the disclosure timeline, and who may publish what after the engagement.
- **Stop and notify.** If you encounter out-of-scope access, another tenant's data, or evidence of an active intrusion by a third party, stop the activity, preserve the evidence, and notify the engagement lead and client contact immediately. Do not continue exploring, and do not attempt remediation without authorization.
- **Legal and regulatory context.** Confirm applicable law, privacy regulation, and contractual obligations. Collect and report only the minimum data necessary to demonstrate the issue.

Record any scope change, and the approval for it, in the engagement log. The report's Scope section must match that log.

## Why This Matters

An assessment produces three things: evidence, findings, and a decision aid. The report turns the first two into the third. A precise report lets engineering prioritize fixes, lets leadership fund the right program work, and gives auditors and regulators a defensible record of due diligence. A vague report wastes the assessment, invites disputes over severity, and often leaves the most consequential issue unfixed. Clear reporting is therefore a security control in its own right.

## Quick Workflow

1. Capture evidence as you verify, not after the fact.
2. Draft each finding while context is fresh; one finding per numbered file.
3. Score and calibrate severity before drafting the executive summary.
4. Build the executive summary last, after all findings are scored.
5. Review twice: technical accuracy first, executive readability second.
6. Redact and classify before any artifact leaves the secure environment.
7. Hand off with a retest plan and a machine-readable index for the client's tracking system.

## Report Structure (Standard)

```
1. Executive Summary
2. Engagement Overview
   2.1 Scope
   2.2 Methodology
   2.3 Limitations and Assumptions
   2.4 Timeline
   2.5 Team and Contacts
3. Risk Summary
4. Technical Findings
5. Control-Failure Narratives
6. Strategic Recommendations
7. Appendices
   A. Tools and Versions
   B. Detection Opportunities for the Blue Team
   C. Evidence Pointers and Hash Manifest
   D. Glossary
```

Order findings by severity, then by business impact. Keep finding numbering stable across drafts and the retest so the client can track each item through to closure.

## Executive Summary — The 90-Second Read

The audience is the CISO, the GRC officer, a board member, and possibly legal counsel. Assume they read this page and nothing else.

**Structure (one page maximum):**

1. **Engagement context** — what was assessed, when, by whom, and under what authorization (one sentence).
2. **Headline finding** — the most consequential issue in business terms (two or three sentences).
3. **Risk verdict** — overall posture in plain language (one paragraph).
4. **Counts** — findings by severity in a small table, including fixed and accepted-risk totals.
5. **Top three strategic recommendations** — programmatic improvements, not individual patches.

**Avoid jargon.** Terms such as `payload`, `RCE`, `XSS`, `LDAP`, `SMB`, `Kerberos`, and `injection` belong in technical findings, not the executive summary. Translate them: "An unauthorized party could run arbitrary commands on the server" rather than "remote code execution via a deserialization gadget chain."

**Anchor to business impact.** Use language the organization already tracks: customer data, regulatory exposure, operational disruption, financial loss, contractual breach. State what an issue would let someone do and what it would cost, not how it is performed.

Do not include reproduction steps, request captures, tool names, or sensitive detail in the executive summary. Point readers to the relevant finding IDs.

## Technical Finding Template

```markdown
## Finding ID — Short Descriptive Title

**Severity:** Critical (CVSS v3.1 9.8; vector and justification below)
**Affected scope:** hosts, URLs, components, versions, and test accounts
**Status:** Open / Fixed in retest / Partially fixed / Accepted risk
**CWE:** CWE-639 (Authorization Bypass Through User-Controlled Key)
**OWASP:** A01:2021 — Broken Access Control
**CVSS vector:** CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N

### Summary
One paragraph: what the issue is, why it matters, and the worst realistic outcome.

### Description and Root Cause
Explain the control that is missing or misconfigured and the code or configuration path that causes it. Describe the root cause, not only the symptom. Include a short, non-sensitive excerpt only when necessary, and redact identifiers.

### Safe Reproduction Steps
1. Use only the provisioned test accounts and synthetic records named in the ROE.
2. Describe each step in neutral language, with redacted requests or responses where useful.
3. Keep the procedure non-destructive: no writes, deletes, or state changes beyond the approved test data.
4. A defender with no engagement context should be able to confirm the behavior in under fifteen minutes.

### Evidence
- `screenshots/finding-007/01-redacted.png` (timestamp and operator in the evidence log)
- `requests/finding-007/authorization-check.http` (redacted)
- `evidence-log.csv` line 142, timestamp 2025-04-12T14:33:07Z
- Response hash: `sha256:...` (see Appendix C)

### Impact
Concrete and scoped to what was actually demonstrated:
- "A standard test account could read records belonging to a second test account."
- "Cross-tenant access was confirmed between two provisioned test tenants; no customer data was accessed."
- "Administrative functions were reachable by an unprivileged test identity."

### Remediation
1. **Fix** — the specific code, configuration, or policy change.
2. **Defense in depth** — a secondary control such as server-side authorization checks, validation, or least privilege.
3. **Detection** — the log source or alert that would reveal the behavior in future.

### References
- CWE and OWASP references
- Vendor advisory or CVE where one exists
- Internal standards or architecture documents where relevant

### Retest Notes
The exact check that verifies the fix, the expected result, and any prerequisites.
```

Keep one finding per file. Group repeated instances of the same class into one finding with an affected-items table, rather than inflating the count.

## Severity Scoring

### CVSS v3.1 Discipline

CVSS is a communication tool, not a verdict. Score consistently, justify the vector, then sanity-check against business impact.

```
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N = 6.5 Medium
```

Justify each metric in one sentence:

- `AV:N` — reachable over the internet on port 443.
- `AC:L` — no unusual preconditions.
- `PR:L` — requires an authenticated standard account.
- `UI:N` — no user interaction.
- `S:U` — impact stays within the same security authority.
- `C:H` — read access to the affected records was demonstrated; `I:N` and `A:N` reflect the non-destructive test.

When two reasonable assessors would score differently, document the choice and the assumption behind it. Apply environmental metrics where the client's deployment changes the outcome.

### CVSS v4.0

CVSS v4.0 adds threat and environmental context that better reflects real deployments. Use it when the client or a regulatory framework requires it; otherwise v3.1 remains the common language. Do not mix versions within one report without labeling each vector.

### OWASP Risk Rating

For web application engagements, the OWASP risk rating (likelihood and impact across multiple factors) can communicate business risk better than CVSS alone. If you use it, show the factor table so the client can follow the reasoning.

### Business Impact Adjustment

CVSS does not capture business context. A medium-scored authorization flaw in a customer-support console that exposes personal data may matter more than a high-scored issue on an isolated internal service. Score CVSS honestly, then add a short "Business impact adjustment" paragraph explaining why the reported severity or remediation priority differs. Do not inflate the vector to make the point.

### Avoid Over-Scoring

Over-scoring is the fastest way to lose credibility. It compresses prioritization, triggers unnecessary incident response, and trains readers to ignore severity. Reserve Critical for issues with direct, demonstrated, high-impact compromise; require evidence for every High and Critical; and state uncertainty explicitly.

## Evidence Discipline

### What to Capture

For every meaningful action, record:

1. **Timestamp** — UTC, ISO 8601.
2. **Operator** — the assessor's initials or identifier.
3. **Source** — the assessor's address, including any approved pivot.
4. **Target** — host, URL, API, or interface.
5. **Action** — a neutral description of the check performed.
6. **Result hash** — a hash of the response or extracted data, so the evidence can be verified later.

```csv
timestamp,operator,source,target,action,result_hash,notes
2025-04-12T14:33:07Z,KA,10.10.10.5,app.example.test,Authorization check using test account B against account A invoice,sha256:abc...,Expected denial confirmed; no data modified
```

The log is the audit trail. Mature client teams will ask for it, and it supports the hash manifest in Appendix C.

### Redaction Rules

Before any artifact leaves the secure environment:

- Replace credentials, keys, and tokens with placeholders such as `<REDACTED-PASSWORD>` and `<TOKEN-A1>`.
- Replace personal data with synthetic values or hashes. Never include real names, email addresses, government identifiers, or customer records in screenshots.
- Crop screenshots to the relevant area and check for leaked browser tabs, notifications, hostnames, and file paths.
- Strip image metadata with a tool such as `exiftool -all= *.png`.
- Remove debug toolbars and console output that reveal internal infrastructure.
- Confirm URLs and request headers do not contain session tokens or API keys.

### Sensitive Content Handling

A client deliverable must never contain live credentials, API keys, session tokens, customer personal data, reusable proof-of-concept code, or step-by-step weaponized procedures. Demonstrate impact with redacted placeholders and a clear description of the control failure, then reference raw evidence by identifier and hash in secure storage. If a sensitive artifact is genuinely required, obtain written client approval, mark the document, and deliver it through the agreed encrypted channel. When in doubt, leave it out of the report and offer a separate, access-controlled briefing.

### Storage and Chain of Custody

- Store evidence on an encrypted volume for the duration of the engagement.
- Use a per-engagement key, not a shared master key, and record who holds it.
- Maintain a hash manifest of evidence files and an access log for the evidence store.
- Retain evidence only for the agreed period, typically 30 to 90 days after delivery.
- Destroy evidence to the client's specification and provide a destruction record; retain the report and hash manifest unless the client requests otherwise.

## Scope, Limitations, and Assumptions

These sections protect both parties. Be explicit and consistent with the authorization record.

### Scope
- In-scope addresses, domains, repositories, APIs, cloud accounts, and test identities.
- Engagement window, including permitted testing hours.
- Exclusions: third-party SaaS, client-owned but out-of-scope systems, and data stores that must not be accessed.
- Out of scope by request: physical testing, social engineering, denial of service.

### Limitations
- "Testing was performed from the internet only; no internal network access was provided."
- "Source code review was not in scope."
- "No write operations were performed against production data, per the ROE."
- "Testing occurred during the 22:00–06:00 UTC window to limit operational impact."
- "Rate limiting restricted coverage of the authenticated API surface."

### Assumptions
- "The staging environment was assumed to mirror production configuration."
- "The web application firewall in front of app.example.test was assumed to match production."
- "Pre-existing service accounts and role assignments were treated as part of the environment."

State what was not tested as clearly as what was.

## Risk Summary and Heatmap

Show the distribution before the detail. A one-glance summary belongs on page two.

```
Severity   Count   Example
Critical     3     Cross-tenant record access through a broken authorization check (Finding #2)
High         7     Internet-facing component missing a vendor security update (Finding #11)
Medium      14     Persistent content injection in the support console (Finding #4)
Low         22     Legacy TLS protocol still enabled on api.example.test (Finding #29)
Info        11     Informational observations and hardening notes
```

Counts must reconcile with the findings section. Show fixed, partially fixed, and accepted-risk items separately in retest reporting. A simple bar chart or stoplight grid is enough; the numbers matter more than the graphic.

## Control-Failure Narratives

Individual findings rarely tell the whole story. A short narrative can show how several control failures combine into a path with greater business impact than any single issue. Describe the path at the level of missing controls, not techniques:

```
1. Initial access — an external service accepted unauthenticated input that reached a privileged function (Finding #1, Medium).
2. Privilege escalation — weak authorization allowed a standard account to reach administrative functions (Finding #5, High).
3. Lateral movement — shared credentials and flat network segmentation allowed one host to reach another (Finding #11, High).

Control failures observed: 3. Related detection gaps: Appendix B.
```

Reports should describe impact and the control failures that allowed each step, not publish reusable exploitation steps, tooling, or command sequences. Reference finding IDs and evidence hashes instead of procedures. If a chain warrants a higher combined severity, explain the reasoning in business terms and keep the individual scores intact.

## Strategic Recommendations

Below the per-finding remediation, write three to five programmatic recommendations. These are what the CISO presents to leadership.

- Introduce static analysis in CI for the languages that produced the most findings.
- Adopt a least-privilege and tiered-administration model to remove broad standing access.
- Centralize secrets management and rotate credentials found in code or configuration.
- Establish an asset inventory and patch SLA so internet-facing components are tracked.
- Improve logging and detection coverage for authorization failures and administrative actions.

Each recommendation should name the finding classes it addresses and the measurable outcome expected.

## Deliverable Formats

| Format | Use |
|--------|-----|
| PDF | Executive read, formal record, contractual deliverable |
| DOCX | Client redaction or extension |
| HTML | Internal portal upload, searchable |
| JSON | SIEM, GRC, or vulnerability-management ingestion |
| CSV | Import into Jira, Asana, or similar tracking |
| Markdown source | Single source of truth for all other formats |

Build every format from one Markdown source. Do not maintain parallel copies by hand.

```bash
# Markdown to PDF via Pandoc and a LaTeX template
pandoc report.md -o report.pdf \
  --template=client-template.tex \
  --pdf-engine=xelatex \
  --metadata=title:"Security Assessment Report — Client Co." \
  --toc --number-sections
```

Deliver through an agreed encrypted channel, with the password or key shared out of band. Mark the classification on every format, including JSON and CSV exports.

## Common Report Mistakes

| Mistake | Fix |
|---------|-----|
| Inflated CVSS on every finding | Score honestly; credibility depends on discrimination |
| Marketing language | Plain, professional tone |
| Raw tool output as evidence | Curate the relevant lines and explain them |
| Generic remediation ("validate input") | Specific code, configuration, or policy change |
| Missing reproduction steps | If it cannot be reproduced, it will not be fixed |
| Untimed or un-attributed evidence | Every action gets a UTC timestamp and operator |
| Duplicate findings counted separately | Group by class and list affected items in a table |
| No retest plan | Each finding states how the fix will be verified |
| Scope and limitations conflated | Scope is what was tested; limitations are what blocked testing |
| Informational findings used as filler | Drop them or write them properly |
| Live secrets or personal data in the deliverable | Redact, hash, and reference secure storage |

## Reporting for Bug Bounty

Bug bounty triagers are time-pressured and skeptical. Adjust the format:

- **Title:** bug class, endpoint, and impact in about eighty characters.
- **Reproduction:** the shortest non-destructive sequence that confirms the behavior, with expected and actual results.
- **Impact:** anchor to the program's threat model — data exposure, authorization bypass, cross-account access.
- **Evidence:** request and response logs with secrets and personal data redacted.
- **Avoid:** long narratives, screenshots without a request log, and claims that cannot be reproduced.

A good submission is read in two minutes and confirmed in five. A poor one is returned for more information.

## Retest and Closeout

```markdown
### Retest Summary

| Finding | Original Severity | Retest Status | Verification Date |
|---------|-------------------|---------------|-------------------|
| #1 | Critical | Fixed (verified) | 2025-05-10 |
| #2 | High | Fixed (verified) | 2025-05-10 |
| #5 | Medium | Partially fixed — see notes | 2025-05-10 |
| #11 | High | Not fixed — finding stands | 2025-05-10 |
| #14 | Low | Accepted risk (client decision) | 2025-05-10 |
```

For each finding, include the verification check and its result. Without evidence, "fixed" is an assertion. Record accepted-risk decisions with the approver and date, and note any residual risk in the closeout summary.

## Sample CVSS Vectors

| Class | Typical vector | Score |
|-------|----------------|-------|
| Remote code execution, unauthenticated | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 |
| Remote code execution, authenticated | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 |
| Stored content injection | `AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` | 5.4 |
| Authorization bypass, record read | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 |
| Server-side request forgery, metadata reachable | `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N` | 9.0 |
| Open redirect | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` | 4.3 |

Treat these as starting points and adjust for the deployed environment. Record the justification alongside the vector.

## Tooling

| Tool | Use |
|------|-----|
| Pandoc and LaTeX | Markdown to polished PDF |
| Sphinx or MkDocs | Markdown to HTML portal |
| DefectDojo | Finding tracking and JSON export |
| Faraday | Multi-engagement aggregation |
| Dradis | Collaborative report drafting |
| Serpico | Report templates (legacy, still used) |
| Plextrac | Commercial reporting platform |

Choose tools that support redaction, access control, and a verifiable export. Do not upload client evidence to a third-party service without written approval.

## References

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment
- PTES, Penetration Testing Execution Standard — reporting section
- OWASP Web Security Testing Guide — reporting and risk rating
- OWASP Risk Rating Methodology
- FIRST CVSS v3.1 and v4.0 specifications
- CREST reporting standards for penetration testing
- MITRE CWE and CAPEC for weakness and pattern classification
