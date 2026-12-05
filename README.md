# Opencode-Red

> ## MUST READ — Authorized Use Only
>
> Use these skills only on systems you own or have **explicit written authorization**
> to assess.
>
> Before starting any engagement, record in writing:
>
> 1. **Scope** — exact hosts, IP ranges, domains, accounts, and data classes in scope; an explicit out-of-scope list.
> 2. **Rules of engagement** — permitted techniques, prohibited techniques, testing windows, rate limits, and escalation contacts.
> 3. **Authorization** — the signed permission document, its issuer, its validity dates, and the named point of contact.
> 4. **Test accounts** — credentials issued for testing, their privilege level, and the tenant/role they represent.
> 5. **Data handling** — how captured data is stored, who may read it, how long it is retained, and when it is destroyed.
> 6. **Stop conditions** — what ends the engagement immediately.
>
> **Hard limits, in all cases:**
>
> - Do not test third parties, shared infrastructure, cloud provider control planes, or supply-chain dependencies you were not authorized to touch.
> - Do not access, copy, or retain real customer data. Stop at the first proof of access and document it.
> - Do not run destructive payloads, denial-of-service, persistence, or data-destroying techniques unless explicitly authorized in writing for a specific target.
> - Do not use these skills for credential theft against real users, malware deployment, or to attack infrastructure you do not control.
> - Do not operate outside the stated testing window or rate limits.
>
> **Stop immediately and notify the system owner** if you encounter out-of-scope
> access, real customer data, signs of active third-party compromise, critical
> infrastructure, or any system showing signs of being someone else's live engagement.
>
> **Legal.** Unauthorized access to computer systems is a criminal offence in most
> jurisdictions (CFAA in the US, Computer Misuse Act in the UK, and equivalent
> statutes elsewhere), regardless of intent or absence of damage. You are responsible
> for compliance with applicable law, contracts, and your own authorization. Nothing
> here is legal advice.
>
> The authors accept no liability for misuse.

The authorization requirement above applies to every skill in this repository. It is
stated once, here, deliberately: repeating it inside each `SKILL.md` spends context
that is better used on technique.

## Skills

Ten skills. Each `SKILL.md` is a complete offensive playbook for one activity:
procedure, payloads, commands, and tooling, with upstream knowledge preserved.

| Skill | Activity |
|-------|----------|
| [`offensive-osint`](skills/offensive-osint/SKILL.md) | OSINT: domain, email, social, code-leak, infrastructure, breach, crypto, geospatial |
| [`offensive-sqli`](skills/offensive-sqli/SKILL.md) | SQL injection: detection, exploitation, DB-specific chains, NoSQL/Graph, WAF bypass |
| [`offensive-rce`](skills/offensive-rce/SKILL.md) | RCE: command injection, file inclusion, deserialization, parsers, upload chains, OAST |
| [`offensive-api-security`](skills/offensive-api-security/SKILL.md) | API: BOLA/IDOR, BFLA, auth bypass, mass assignment, gRPC, WebSocket |
| [`offensive-waf-bypass`](skills/offensive-waf-bypass/SKILL.md) | WAF detection and bypass: fingerprinting, encoding, obfuscation, origin discovery |
| [`offensive-ssrf`](skills/offensive-ssrf/SKILL.md) | SSRF: filter bypass, IP encoding, redirect chains, cloud metadata, pivoting |
| [`offensive-business-logic`](skills/offensive-business-logic/SKILL.md) | Business logic: state machines, price/quantity abuse, race conditions, boundary violations |
| [`offensive-ssti`](skills/offensive-ssti/SKILL.md) | SSTI: engine fingerprinting, per-engine chains, filter/WAF bypass, blind exploitation |
| [`offensive-reporting`](skills/offensive-reporting/SKILL.md) | Reporting: finding format, CVSS scoring, evidence discipline, remediation tracking |
| [`offensive-fast-checking`](skills/offensive-fast-checking/SKILL.md) | Rapid surface mapping across app, API, cloud, infra, AI/LLM integrations |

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

## What changed

Derived from the [SnailSploit](https://github.com/SnailSploit) collection via
[Claude-Red](https://github.com/SnailSploit/Claude-Red).

Removed from the individual skills:

- Every authorization, scope, legal, consent, and rules-of-engagement section —
  consolidated into the `MUST READ` block above.
- Conversational scaffolding: `## Metadata`, `## Description`, `## Trigger Phrases`,
  `## Instructions for <agent>`, and the `## Full Methodology` wrapper.
- Defensive framing: `## Remediate`, `## Remediation`, `## Mitigation`,
  `## Hardening`, `## Defense`, and "why this matters" prose.
- Derivative defensive rewrites that had replaced technique with hardening advice —
  notably `offensive-waf-bypass`, whose bypass knowledge base had been overwritten
  with WAF administration instructions. Original scope restored.

Kept in the skills:

- The full upstream technique: payloads, commands, encoding tables, engine chains,
  vendor matrices, tooling and flags, CVE/CWE references.
- Detection-signature and logging-artifact notes, because knowing what telemetry a
  technique produces is operational knowledge.

Nothing was redacted. If a payload existed upstream, it exists here.

## Repository layout

```
skills/                       Instruction-only SKILL.md files
_originals/                   Upstream files as SKILL.md.upstream, reference only
docs/CONVERSION-STANDARD.md   Skill format rules
VERIFICATION.md               Structural and content checks
LICENSE                       MIT (upstream copyright retained)
NOTICE.md                     Attribution and statement of changes
```

`_originals/` is stored as `SKILL.md.upstream`, not `SKILL.md`, so that a skill
loader scanning the repository discovers ten skills, not twenty. The files remain
plain Markdown; rename them if you need to diff against a skill.

## Tradeoffs in this layout

- **Authorization text lives only in this README.** An agent that loads a single
  `SKILL.md` in isolation will not carry the block above into context. That is the
  cost of keeping skills dense, and it is the main risk of this layout. The operator
  owns the scope, not the file.
- **The skills are offensive, not defensive.** They describe how to find and exploit
  the vulnerability, not how to fix it. If you want remediation guidance, read the
  upstream project or the security advisories each skill cites.
- **`offensive-waf-bypass` scope was restored.** A previous revision had replaced
  its bypass methodology with WAF administration instructions, leaving the file
  mislabeled. It now does what its name says.

## Verification and antivirus note

`VERIFICATION.md` records the structural and content checks that were run. They are
documentation checks, not malware analysis. No claim is made that any file is
undetected by, or compatible with, Microsoft Defender or any other security product.
If a scanner flags a file, review the affected content, confirm whether it is a false
positive, and submit it to Microsoft for independent analysis rather than modifying
files to defeat signatures.

Note: `_originals/offensive-rce/SKILL.md.upstream` and
`_originals/offensive-sqli/SKILL.md.upstream` were both quarantined by Defender
during a local clone of this repository. Expect scanner flags under `_originals/`.

## Attribution and license

Upstream: [SnailSploit](https://github.com/SnailSploit) skill collection,
MIT License, Copyright (c) 2024-2025 SnailSploit / Kai Aizen. The revisions are
distributed under the same MIT License; see `LICENSE` and `NOTICE.md`.

This project is not endorsed by the upstream authors.
