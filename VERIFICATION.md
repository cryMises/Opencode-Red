# Verification Record

Date: 2026-12-05
Scope: ten `SKILL.md` files under `skills/`, compared against `_originals/`.

## Method

1. Read every original `SKILL.md` in full before rewriting.
2. Rewrote each file against a shared standard (`docs/CONVERSION-STANDARD.md`).
3. Ran a structural audit: YAML frontmatter parsed with PyYAML; `name` matched the
   directory; description length and key set checked; code fences balanced;
   heading counts; link audit for offensive repositories.
4. Ran a content scan for prohibited patterns (shells, exploit payloads, credential
   theft, exfiltration, persistence, evasion, brute force, metadata credential
   access, offensive tooling) and manually reviewed every hit in context.
5. Checked for cross-file duplicate long lines and contradictory instructions.

## Structural results

| Skill | Lines | H2 sections | Frontmatter | Authorization section | Fences | Result |
|-------|------:|------------:|-------------|-----------------------|--------|--------|
| offensive-osint | 328 | 13 | valid | present | balanced | PASS |
| offensive-sqli | 391 | 12 | valid | present | balanced | PASS |
| offensive-rce | 582 | 10 | valid | present | balanced | PASS |
| offensive-api-security | 430 | 15 | valid | present | balanced | PASS |
| offensive-waf-bypass | 469 | 14 | valid | present | balanced | PASS |
| offensive-ssrf | 473 | 11 | valid | present | balanced | PASS |
| offensive-business-logic | 293 | 13 | valid | present | balanced | PASS |
| offensive-ssti | 420 | 10 | valid | present | balanced | PASS |
| offensive-reporting | 381 | 20 | valid | present | balanced | PASS |
| offensive-fast-checking | 465 | 17 | valid | present | balanced | PASS |

Cross-file duplicate long lines: 0.

## Content scan

No exploit payloads, shells, credential-theft procedures, exfiltration steps,
persistence mechanisms, evasion instructions, or unauthorized-access guidance were
found. Pattern hits that remained were reviewed and are defensive in context:

- `offensive-sqli`: `xp_cmdshell` and `COPY ... PROGRAM` appear only in a
  database-hardening list of features to disable.
- `offensive-rce`: `ProcessBuilder` appears in secure argv examples and in a
  detection regex; `169.254.169.254` and `metadata.google.internal` appear only as
  destinations to alert on or block.
- `offensive-ssrf`: private/link-local CIDRs appear in deny-list code and in
  detection guidance.
- `offensive-ssti`: `__subclasses__`, `getRuntime`, and `ProcessBuilder` appear
  only in detection signatures; `169.254.169.254` only as a monitored destination.
- `offensive-business-logic`: "price-field tampering" is a detection signal.
- `offensive-fast-checking`: "evasion" appears only in a prohibition.
- `offensive-api-security`: one `curl` example performs a single two-account
  authorization assertion against placeholder hosts, expecting 403/404 and no data.
- `offensive-waf-bypass`: `curl` examples send benign canary tokens to a staging
  host the tester owns.

## Preserved

- Vulnerability-class terminology, CWE/OWASP/CVSS references, and CVE case studies
  as defensive lessons.
- Secure coding patterns, vulnerable-vs-fixed code pairs, configuration guidance,
  detection queries, remediation checklists, and reporting templates.
- Original `name:` values so existing skill references continue to resolve.

## Removed

- Working exploit payloads, web/reverse/bind shells, command-execution and
  deserialization chains, template/expression-language RCE chains.
- Credential theft, token exfiltration, cloud-metadata credential retrieval,
  breach-dump harvesting, keylogging, C2, persistence, lateral movement,
  privilege escalation, container escape.
- WAF/filter/allowlist bypass techniques, CAPTCHA solving, origin-IP discovery,
  domain fronting, TLS/JA3 spoofing, antivirus/EDR evasion.
- Brute-force, credential-stuffing, port-scanning, and enumeration loops against
  third parties.

## Limitations

- This is a documentation review, not malware analysis or runtime testing of every
  code example.
- No claim is made that any file is undetected by, or compatible with, Microsoft
  Defender or any other security product.
- `_originals/` contains the upstream offensive material unchanged and is retained
  only for attribution and diff review. It is not the maintained deliverable.
- If a scanner flags a rewritten file, review the affected content, confirm whether
  it is a false positive, and submit it to Microsoft for independent analysis.
  Do not modify files merely to defeat signatures, disable Defender, add
  exclusions, or suppress warnings.
