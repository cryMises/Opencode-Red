# NOTICE

## Upstream project

This repository is derived from:

- **Project:** SnailSploit skill collection (upstream)
- **Organization:** https://github.com/SnailSploit
- **License:** MIT
- **Copyright:** Copyright (c) 2024-2025 SnailSploit / Kai Aizen

Upstream is an offensive security skill collection. This derivative reproduces ten
of its skills with the conversational scaffolding and duplicated authorization prose
stripped out, so that only the technique remains.

## Skills derived

| Original path (upstream) | Derivative |
|--------------------------|------------|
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

The files under `_originals/` are copies of the upstream skill files, retained for
attribution and before/after review. They are stored as `SKILL.md.upstream` so a
skill loader scanning the repository does not discover them as additional skills.
Technical content is unchanged; assistant-name references were normalized to
OpenCode. The `skills/` tree is the maintained deliverable.

## Nature of modifications

The rewrite:

- Removes conversational scaffolding: `## Metadata`, `## Description`,
  `## Trigger Phrases`, `## Instructions for <agent>`, `## Full Methodology`.
- Removes per-skill authorization, scope, legal, consent, and rules-of-engagement
  sections. Those requirements live once, in the README `MUST READ` block.
- Removes defensive/remediation framing: `## Remediate`, `## Remediation`,
  `## Mitigation`, `## Hardening`, `## Defense`, and "why this matters" prose.
- Repairs files whose upstream technique had been replaced by defensive guidance,
  most notably `offensive-waf-bypass`.
- Retains the operational content: payloads, commands, chains, encoding tables,
  vendor matrices, tooling, CVE/CWE references, and detection artifacts.

No endorsement by the upstream authors is implied. The upstream authors are not
responsible for this derivative, and the maintainers of this derivative are not
responsible for misuse of the material in `_originals/`.

## License

Both the upstream material and this derivative are distributed under the MIT
License reproduced in `LICENSE`. The upstream copyright notice is retained.
