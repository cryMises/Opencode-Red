# Opencode-Red

> ## MUST READ — Authorized Use Only
>
> Use these skills only on systems you own or have **written authorization** to
> assess. Before starting, record the scope, rules of engagement, test accounts,
> data-handling rules, and stop conditions. Do not test third parties or shared
> infrastructure. Stop and notify the system owner if you encounter out-of-scope
> access, real customer data, or signs of active compromise. Follow applicable law
> and contracts.
>
> `_originals/` contains unsanitized upstream material. It is reference only. Do
> not run it against any system.

Ten instruction-only skills for security review, hardening, detection, and
remediation. Each `SKILL.md` contains the procedure, checks, and commands for one
activity. The authorization requirement above applies to all of them.

## Skills

| Skill | Activity |
|-------|----------|
| [`offensive-osint`](skills/offensive-osint/SKILL.md) | Public-source research, exposure inventory, provenance, and verification |
| [`offensive-sqli`](skills/offensive-sqli/SKILL.md) | SQL injection review, parameterization, database hardening, detection |
| [`offensive-rce`](skills/offensive-rce/SKILL.md) | Code-execution review, safe parsers, upload/archive controls, detection |
| [`offensive-api-security`](skills/offensive-api-security/SKILL.md) | API authorization, schema validation, resource limits, gRPC/WebSocket checks |
| [`offensive-waf-bypass`](skills/offensive-waf-bypass/SKILL.md) | WAF deployment, rule lifecycle, canary testing, tuning, monitoring |
| [`offensive-ssrf`](skills/offensive-ssrf/SKILL.md) | URL allowlisting, IP validation, egress controls, metadata hardening |
| [`offensive-business-logic`](skills/offensive-business-logic/SKILL.md) | State-machine enforcement, transaction integrity, idempotency, fraud checks |
| [`offensive-ssti`](skills/offensive-ssti/SKILL.md) | Safe template rendering, engine hardening, review, detection |
| [`offensive-reporting`](skills/offensive-reporting/SKILL.md) | Assessment reports, CVSS, evidence handling, remediation tracking |
| [`offensive-fast-checking`](skills/offensive-fast-checking/SKILL.md) | Time-boxed control review across app, API, cloud, and AI integrations |

## Installation

Node.js 22.20.0 or newer is required for the `skills` CLI.

```bash
# All ten skills, global for OpenCode
npx skills@1.10.1 add cryMises/Opencode-Red --skill "*" -a opencode -g -y --copy

# Project-local
npx skills@1.10.1 add cryMises/Opencode-Red --skill "*" -a opencode -y --copy

# List without installing
npx skills@1.10.1 add cryMises/Opencode-Red --list
```

The CLI discovers only the ten files under `skills/`; `_originals/` is skipped.

Manual copy:

```bash
cp -r skills/offensive-sqli ~/.config/opencode/skills/
```

## Repository layout

```
skills/                       Instruction-only SKILL.md files
_originals/                   Upstream files, reference only
docs/CONVERSION-STANDARD.md   Skill format rules
VERIFICATION.md               Structural and content checks
LICENSE                       MIT (upstream copyright retained)
NOTICE.md                     Attribution and statement of changes
```

## What changed

Removed from the skills:

- Working exploit payloads, shells, reverse shells, and command-execution chains.
- Credential theft, token exfiltration, metadata credential retrieval, and
  breach-dump harvesting.
- Persistence, backdoors, C2, lateral movement, privilege escalation, container
  escape, and antivirus/EDR evasion.
- WAF/filter bypass techniques, CAPTCHA solving, origin-IP discovery, domain
  fronting, and TLS/JA3 spoofing for evasion.
- Brute-force, credential-stuffing, port-scanning, and enumeration loops.
- Per-skill authorization sections, threat-model essays, and defensive framing.

Kept in the skills:

- Procedures, checklists, code patterns, commands, detection logic, and
  remediation steps for each activity.
- CWE/CVE references only where they identify the issue or the fix.

## Verification and antivirus note

`VERIFICATION.md` records the structural and content checks that were run. They are
documentation checks, not malware analysis. No claim is made that any file is
undetected by, or compatible with, Microsoft Defender or any other security product.
If a scanner flags a file, review the affected content, confirm whether it is a false
positive, and submit it to Microsoft for independent analysis rather than modifying
files to defeat signatures.

## Attribution and license

Upstream: [SnailSploit](https://github.com/SnailSploit) skill collection,
MIT License, Copyright (c) 2024-2025 SnailSploit / Kai Aizen. The revisions are
distributed under the same MIT License; see `LICENSE` and `NOTICE.md`.

This project is not endorsed by the upstream authors.
