# Opencode-Red — Defensive Security Skills

A defensive-security derivative of the [SnailSploit skill collection](https://github.com/SnailSploit).
This repository contains **only ten skills**, rewritten from offensive playbooks into
guidance for preventing, detecting, and remediating the same vulnerability classes.
The original versions are retained under `_originals/` for provenance and diff review.

> **Authorized use only.** Every procedure in these skills assumes systems you own or
> have written permission to test, a defined scope, and adherence to rules of
> engagement and applicable law. Nothing here is a guide to unauthorized access.

## Skills

| Skill | Defensive focus |
|-------|-----------------|
| [`offensive-osint`](skills/offensive-osint/SKILL.md) | Lawful, consent-based OSINT; external exposure management; privacy protection; verification and provenance |
| [`offensive-sqli`](skills/offensive-sqli/SKILL.md) | Parameterized queries, source-to-sink code review, ORM safety, database least privilege, detection, remediation |
| [`offensive-rce`](skills/offensive-rce/SKILL.md) | Secure coding against command/code execution, deserialization, upload and parser risk, telemetry, incident response |
| [`offensive-api-security`](skills/offensive-api-security/SKILL.md) | OWASP API Top 10 design controls, BOLA/BFLA prevention, schema validation, gRPC/WebSocket hardening, monitoring |
| [`offensive-waf-bypass`](skills/offensive-waf-bypass/SKILL.md) | WAF deployment, rule lifecycle, safe canary testing, false-positive tuning, origin protection, monitoring |
| [`offensive-ssrf`](skills/offensive-ssrf/SKILL.md) | Secure URL handling, allowlists, IP validation and pinning, egress controls, metadata hardening, detection |
| [`offensive-business-logic`](skills/offensive-business-logic/SKILL.md) | State-machine enforcement, transaction integrity, idempotency, tenant isolation, fraud monitoring |
| [`offensive-ssti`](skills/offensive-ssti/SKILL.md) | Safe template rendering, engine sandboxing, code review, detection, remediation |
| [`offensive-reporting`](skills/offensive-reporting/SKILL.md) | Professional assessment reports, CVSS discipline, evidence hygiene, redaction, remediation tracking |
| [`offensive-fast-checking`](skills/offensive-fast-checking/SKILL.md) | Time-boxed defensive review checklists for code, configuration, APIs, cloud, and AI integrations |

## Repository layout

```
skills/                 Rewritten defensive SKILL.md files (the deliverable)
_originals/             Untouched upstream files, kept for attribution and diff only
docs/CONVERSION-STANDARD.md   Rules used for the rewrite
VERIFICATION.md         Structural and content checks performed
LICENSE                 MIT (upstream copyright retained)
NOTICE.md               Attribution and statement of changes
```

`_originals/` contains the upstream offensive material unchanged. It is included so
reviewers can compare before/after. Do not use it to test systems without
authorization. The rewritten files under `skills/` are the maintained versions.

## Installation

Copy the skill directory you want into your agent's skills folder. For example:

```bash
# OpenCode skills directory (adjust to your harness)
cp -r skills/offensive-sqli ~/.config/opencode/skills/
```

Each `SKILL.md` keeps its original `name:` value so existing references continue to
resolve. The `description:` field has been rewritten for defensive use.

## What changed

Removed from the rewritten skills:

- Working exploit payloads, shells, reverse shells, and command-execution chains.
- Credential theft, token exfiltration, cloud-metadata credential retrieval, and
  breach-dump credential harvesting.
- Persistence, backdoors, C2, lateral movement, privilege escalation, container
  escape, and antivirus/EDR evasion.
- WAF/filter bypass techniques, CAPTCHA solving, origin-IP discovery, domain
  fronting, and TLS/JA3 spoofing for evasion.
- Brute-force, credential-stuffing, port-scanning, and enumeration loops.

Added or preserved:

- Authorization and scope sections in every skill.
- Root-cause explanations, secure coding patterns, and vulnerable-vs-fixed examples.
- Detection rules, log sources, alert ideas, and incident-response steps.
- Remediation checklists, reporting templates, and standards references.
- Safe verification using test accounts, staging environments, and benign canaries.

## Verification and antivirus note

`VERIFICATION.md` records the structural and content checks that were run. They are
documentation checks, not malware analysis. No claim is made that any file is
undetected by, or compatible with, Microsoft Defender or any other security product.
If a scanner flags a file, review the affected content, confirm it is a false
positive if appropriate, and submit it to Microsoft for independent analysis rather
than modifying files to defeat signatures.

## Attribution and license

Upstream: [SnailSploit](https://github.com/SnailSploit) skill collection,
MIT License, Copyright (c) 2024-2025 SnailSploit / Kai Aizen. The defensive revisions
are distributed under the same MIT License; see `LICENSE` and `NOTICE.md`.

This project is not endorsed by the upstream authors. The upstream repository is an
offensive security project; this fork exists to provide defensive counterparts for
the ten skills listed above.
