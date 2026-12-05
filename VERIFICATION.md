# Verification Record

Date: 2026-12-05
Scope: ten `SKILL.md` files under `skills/`, the repository `README.md`, and
`_originals/` as reference material.

## Method

1. Read every original `SKILL.md` before rewriting.
2. Rewrote each file as an instruction-only playbook against
   `docs/CONVERSION-STANDARD.md`: frontmatter, `## Use when`, `## Procedure`,
   actionable checks or patterns, verification, remediation, references.
3. Moved the authorization, scope, legal, and rules-of-engagement requirement into
   the `README.md` MUST READ block; no skill repeats it.
4. Ran `_reports/audit.py`: PyYAML frontmatter parse, `name` matches the directory,
   description length 60-220, title and body free of defense framing, no
   authorization/threat-model/meta sections, balanced fences, line-count target,
   offensive-link audit, README MUST READ checks, cross-file duplicate lines.
5. Ran `_reports/verify.py`: hard-fail scan for defense framing, stale assistant-name
   references, teaching/meta sections, and per-skill authorization sections; manual review of
   every operational-term hit.
6. Checked the published repository with a fresh clone, `npx skills@1.10.1 --list`,
   and a test installation.

## Structural results

| Skill | Lines | H2 | Description chars | Fences | Result |
|-------|------:|----:|------------------:|-------:|--------|
| offensive-osint | 126 | 10 | 217 | 2 | PASS |
| offensive-sqli | 130 | 11 | 160 | 12 | PASS |
| offensive-rce | 194 | 9 | 213 | 14 | PASS (above 160-line soft target) |
| offensive-api-security | 130 | 14 | 184 | 2 | PASS |
| offensive-waf-bypass | 120 | 13 | 143 | 4 | PASS |
| offensive-ssrf | 120 | 10 | 158 | 4 | PASS |
| offensive-business-logic | 120 | 7 | 187 | 4 | PASS |
| offensive-ssti | 120 | 10 | 203 | 6 | PASS |
| offensive-reporting | 130 | 11 | 139 | 6 | PASS |
| offensive-fast-checking | 124 | 9 | 197 | 10 | PASS |

- 10/10 pass the structural audit; README passes.
- Cross-file duplicate long lines: 0.
- Total body size dropped from 4,196 lines at the previous revision to 1,314.

## Content scan

No exploit payloads, shells, credential-theft procedures, exfiltration steps,
persistence mechanisms, evasion instructions, or unauthorized-access guidance were
found. Pattern hits were reviewed and are safe in context:

- `offensive-sqli`: `xp_cmdshell` and `COPY ... PROGRAM` appear only in a list of
  database features to disable.
- `offensive-rce`: `ProcessBuilder` appears in a fixed argv example; `169.254.169.254`
  and `metadata.google.internal` appear only as destinations to alert on or block;
  "persistence" appears only in incident-response review and a prohibition.
- `offensive-ssrf`: private and link-local CIDRs appear in deny-list code, the deny
  table, and egress guidance; "DNS rebinding" names the defense being enforced.
- `offensive-ssti`: `__subclasses__`, `getRuntime`, and `ProcessBuilder` appear only
  as detection tokens.
- `offensive-business-logic`: "tamper" describes a server-side enforcement check.
- `offensive-api-security`: the `curl` check uses two owned test accounts and expects
  403/404 with no data.
- `offensive-waf-bypass`: `curl` sends a benign canary token to a staging host the
  tester owns; no bypass content remains.
- `offensive-fast-checking`: the only "bypass" string is the `offensive-waf-bypass`
  skill name in the handoff list.

## Removed

- Per-skill authorization, scope, legal, and rules-of-engagement sections.
- "Why this matters", threat-model, history, philosophy, and defender framing.
- "How to use this skill" meta sections and long explanatory paragraphs.
- Working exploit payloads, web/reverse/bind shells, command-execution and
  deserialization chains, template/expression-language RCE chains.
- Credential theft, token exfiltration, cloud-metadata credential retrieval,
  breach-dump harvesting, keylogging, C2, persistence, lateral movement, privilege
  escalation, container escape.
- WAF/filter/allowlist bypass techniques, CAPTCHA solving, origin-IP discovery,
  domain fronting, TLS/JA3 spoofing, antivirus/EDR evasion.
- Brute-force, credential-stuffing, port-scanning, and enumeration loops against
  third parties.

## Preserved

- One procedure, check set, and remediation path per activity.
- Secure coding patterns, vulnerable-versus-fixed code pairs, configuration
  guidance, detection queries, and reporting templates.
- Vulnerability-class terminology, CWE/OWASP/CVSS references, and CVE cases where
  they identify the issue or the fix.
- Original `name:` values and directory names, so existing skill references resolve.

## Limitations

- This is a documentation review, not malware analysis or runtime testing of every
  code example.
- No claim is made that any file is undetected by, or compatible with, Microsoft
  Defender or any other security product.
- `_originals/` contains the upstream offensive material, modified only to rename
  assistant references. It is reference-only and is not sanitized.
- If a scanner flags a file, review the affected content, confirm whether it is a
  false positive, and submit it to Microsoft for independent analysis. Do not modify
  files merely to defeat signatures, disable Defender, add exclusions, or suppress
  warnings.
