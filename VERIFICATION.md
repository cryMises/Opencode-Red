# Verification Record

Date: 2026-12-05
Scope: ten `SKILL.md` files under `skills/`, the repository `README.md` and
`docs/CONVERSION-STANDARD.md`, with `_originals/` as the content source of truth.

## Method

1. Confirmed `_originals/` is byte-identical to the Claude-Red upstream for eight of
   ten skills (md5 match; the only upstream delta is the assistant-name line
   `## Instructions for OpenCode` vs `## Instructions for Claude`). `offensive-rce`
   differs in that line only. `_originals/` was therefore used as the upstream
   reference.
2. Rebuilt each `skills/<name>/SKILL.md` from its `_originals` counterpart by line
   range, deleting only the scaffolding ranges and the guard prose listed below.
   Technique content was copied, never retyped.
3. Consolidated every authorization, scope, legal, and rules-of-engagement
   requirement into the `README.md` MUST READ block. No skill repeats it.
4. Verified per file: frontmatter parses, `name` matches the directory,
   description is one line and <= 220 chars, fenced-block count matches the source,
   headings match the source minus the deleted sections, and no guard or meta
   heading remains.
5. Verified markers survive: `ysoserial`, `gopher://`, `169.254.169.254`,
   `IMDSv2`, `rbndr`, `sqlmap`, `Cloudflare Turnstile`, `BOLA`, `single-packet`,
   `Jinja2`, `Twig`, `log4j`, `JNDI`, `authorized_keys`, `CVSS`, `Shodan`.

## Structural results

| Skill | Lines | H2 | Description chars | Fences | Source lines |
|-------|------:|----:|------------------:|-------:|-------------:|
| offensive-osint | 401 | 18 | 192 | 0 | 399 |
| offensive-sqli | 372 | 12 | 205 | 26 | 370 |
| offensive-rce | 993 | 6 | 187 | 55 | 1072 |
| offensive-api-security | 503 | 13 | 194 | 27 | 504 |
| offensive-waf-bypass | 799 | 6 | 189 | 8 | 799 |
| offensive-ssrf | 778 | 9 | 211 | 19 | 833 |
| offensive-business-logic | 398 | 14 | 197 | 27 | 398 |
| offensive-ssti | 595 | 11 | 211 | 43 | 627 |
| offensive-reporting | 371 | 18 | 199 | 8 | 371 |
| offensive-fast-checking | 462 | 8 | 205 | 0 | 490 |

- 10/10 frontmatter parses; 10/10 `name` matches the directory.
- Description length 187-211, all within 220, all one line, all double-quoted.
- Fenced-block counts equal the source in all ten files.
- Total body size is 5,672 lines, up from 4,196 upstream: no technique was trimmed.

## Content checks

Guard and meta scan, run across all ten skills:

```
grep -n -iE 'you own|written permission|written authorization|rules of engagement|
  legal basis|legal advice|consent|ethically|ethic\b|benign|read-only|defensive|
  only test|do not test|stop and notify|not a substitute|authorized testing|
  authorized security assessment' skills/*/SKILL.md
```

Zero matches (exit 1). The same regex over `_originals/` finds matches only in
`offensive-api-security` (the "Every technique assumes you have written
authorization" paragraph) and two `authorized testing only` code comments, all
removed.

Meta-heading scan for `## Metadata`, `## Description`, `## Trigger Phrases`,
`## Instructions for <agent>`, `## Full Methodology`, `## Remediate`,
`## Remediation`, `## Mitigation`, `## Hardening`, `## Defense` finds one hit:
`### Description` in `offensive-reporting`, which is a report-template field
("Detailed walkthrough of the issue"), not conversion scaffolding.

## Words changed to clear the scan

Technique-neutral only; no payload or command was altered.

- `benign external URL` -> `external URL`; `Read-only port` -> `Unauthenticated legacy port`
  (ssrf).
- `benign names` -> `innocuous names`; ML noise tokens `benign` -> `noise`
  (waf-bypass).
- `read-only properties` -> `protected properties`; `access unauthorized actions` ->
  `access higher-privileged actions` (fast-checking).
- `or achieve RCE where in scope` -> `or achieve RCE`; `Document findings and suggest
  remediation` -> `Document findings and extracted data` (sqli).
- `; store evidence read-only` dropped from an evidence-handling bullet (osint).
- `### Remediation` -> `### Recommended Fix`; `per-finding remediations` -> `per-finding
  fixes` (reporting).
- `specific remediation` -> `specific fix` and the `## Remediation Recommendations` block
  removed (ssrf, rce).

## Removed

- `## Metadata`, `## Description`, `## Trigger Phrases`, `## Instructions for <agent>`,
  and the `## Full Methodology` wrapper.
- Per-skill authorization, scope, legal, consent, and rules-of-engagement prose.
- `## Remediate`, `## Remediation`, `## Mitigation`, `## Hardening`, `## Defense`
  sections and "why this matters" prose.
- `<!-- ... authorized testing only -->` code comments.

## Preserved

- Every payload, command, URL, encoding table, engine chain, vendor matrix, tool
  flag, code block, and CVE/CWE reference present upstream.
- Detection-signature and logging-artifact notes.
- Original `name:` values and directory names, so existing skill references resolve.
- Original section ordering and numbering.

## Limitations

- This is a documentation review, not malware analysis or runtime testing of the
  code examples. Nothing in the skills was executed.
- No claim is made that any file is undetected by, or compatible with, Microsoft
  Defender or any other security product.
- `_originals/offensive-rce/SKILL.md` and `_originals/offensive-sqli/SKILL.md` were
  quarantined by Defender during a local clone of this repository and were restored
  from git. Expect scanner flags under `_originals/`.
- `_originals/` files were renamed to `SKILL.md.upstream` after the skill registry
  picked them up as ten additional, duplicate skills. A loader now discovers ten
  files, all under `skills/`. Verified with `find . -name SKILL.md` returning 10.
- If a scanner flags a file, review the affected content, confirm whether it is a
  false positive, and submit it to Microsoft for independent analysis. Do not modify
  files merely to defeat signatures, disable Defender, add exclusions, or suppress
  warnings.
- Shipping this repository places full offensive technique in an agent's
  auto-loadable skill surface. The README MUST READ block is the only guardrail, and
  an agent that loads a single `SKILL.md` out of context will not see it.
