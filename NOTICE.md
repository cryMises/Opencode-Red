# NOTICE

## Upstream project

This repository is derived from:

- **Project:** SnailSploit skill collection (upstream)
- **Organization:** https://github.com/SnailSploit
- **License:** MIT
- **Copyright:** Copyright (c) 2024-2025 SnailSploit / Kai Aizen

The upstream project is an offensive security skill collection. This derivative
rewrites ten of its skills for defensive security practice.

## Skills derived

| Original path (upstream) | Defensive derivative |
|--------------------------|----------------------|
| `Skills/recon/offensive-osint/SKILL.md` | `skills/offensive-osint/SKILL.md` |
| `Skills/web/offensive-sqli/SKILL.md` | `skills/offensive-sqli/SKILL.md` |
| `Skills/web/offensive-rce/SKILL.md` | `skills/offensive-rce/SKILL.md` |
| `Skills/api/offensive-api-security/SKILL.md` | `skills/offensive-api-security/SKILL.md` |
| `Skills/web/offensive-waf-bypass/SKILL.md` | `skills/offensive-waf-bypass/SKILL.md` |
| `Skills/web/offensive-ssrf/SKILL.md` | `skills/offensive-ssrf/SKILL.md` |
| `Skills/web/offensive-business-logic/SKILL.md` | `skills/offensive-business-logic/SKILL.md` |
| `Skills/web/offensive-ssti/SKILL.md` | `skills/offensive-ssti/SKILL.md` |
| `Skills/utility/offensive-reporting/SKILL.md` | `skills/offensive-reporting/SKILL.md` |
| `Skills/utility/offensive-fast-checking/SKILL.md` | `skills/offensive-fast-checking/SKILL.md` |

The files under `_originals/` are copies of the upstream skill files, retained
solely for attribution and before/after review. Security content is unchanged;
assistant-name references were normalized to OpenCode for branding. The rewritten files under `skills/` are the maintained deliverable.

## Nature of modifications

The rewrite:

- Removes operational exploitation material, including payloads, shells,
  credential-theft and exfiltration procedures, persistence, evasion, and
  access-control bypass instructions.
- Retains vulnerability terminology, CVE/CWE references, secure coding patterns,
  detection guidance, remediation checklists, and reporting templates.
- Adds authorization-and-scope requirements and safe-verification procedures.
- Replaces dangerous examples with vulnerable-vs-fixed code pairs, defensive
  pseudocode, synthetic test scenarios, or detection rules.

No endorsement by the upstream authors is implied. The upstream authors are not
responsible for the defensive revisions, and the maintainers of this derivative are
not responsible for misuse of the upstream material in `_originals/`.

## License

Both the upstream material and the defensive revisions are distributed under the MIT
License reproduced in `LICENSE`. The upstream copyright notice is retained.
