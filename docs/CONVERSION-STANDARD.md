# Conversion Standard — Defensive Security Skills

This standard applies to all ten rewritten `SKILL.md` files derived from
the SnailSploit skill collection. The goal is professional, defensive security
documentation: how to prevent, detect, verify, and remediate the vulnerability
class — not how to exploit it.

## Non-negotiable framing

- Every skill is written for defenders: developers, code reviewers, SOC
  analysts, security engineers, and authorized assessors working on systems
  they own or have written permission to test.
- Include an **Authorization and Scope** section near the top of every skill.
  It must state that testing requires written authorization, a defined scope,
  and adherence to rules of engagement and applicable law.
- Use "verify the control", "confirm the expected behavior", "review the code
  path" language. Avoid "attack", "pwn", "weaponize", "evade", "bypass".
- Never present a technique as a way to gain unauthorized access.

## Prohibited content (remove entirely)

Do not include, even as historical examples, any of the following:

- Working exploit payloads, shellcode, web shells, reverse/bind shells.
- Command-execution chains, deserialization gadget chains, JNDI/LDAP exploit
  setup, expression-language RCE chains, template-object traversal chains.
- Credential theft, token exfiltration, cloud metadata credential retrieval,
  keylogging, infostealer usage, breach-dump credential harvesting.
- Persistence, backdoors, C2, lateral movement, privilege-escalation recipes,
  container escape, antivirus/EDR evasion, log tampering.
- WAF/filter/allowlist bypass techniques or evasion tooling; CAPTCHA solving;
  origin-IP discovery to skip a WAF; domain fronting; TLS/JA3 spoofing;
  residential-proxy rotation for evasion.
- Unauthorized scanning/enumeration loops, brute-force or credential-stuffing
  loops, port-scanning loops against third parties.
- Instructions to disable security controls, add antivirus exclusions, suppress
  alerts, or obfuscate code to avoid detection.
- Claims that any file is undetected by, or compatible with, Microsoft Defender
  or any other security product.

Where the original used a dangerous example, replace it with one of:

1. A vulnerable-code snippet paired with the corrected secure version (clearly
   labelled, no exploit input).
2. Safe pseudocode or a configuration example.
3. A synthetic test scenario using placeholder hosts (`app.example.test`) and
   test accounts you own.
4. A detection rule, log query, or remediation procedure.

## Required structure

YAML frontmatter, then Markdown. Keep the existing `name:` value exactly
(matching the directory). Rewrite `description:` as one dense paragraph that
states the defensive purpose and when to use the skill. Do not add fields that
were not present unless they are standard and accurate.

Recommended body sections (adapt names to the skill, keep the order sensible):

1. `# <Title> — Defensive Practice` (or similar)
2. `## Authorization and Scope`
3. `## Why This Matters` / threat model (brief)
4. Core defensive content: secure design, code review, configuration
5. `## Safe Verification` — how an authorized team confirms the control works,
   using benign canaries and test accounts
6. `## Detection and Monitoring` — log sources, signatures, alert ideas
7. `## Remediation Checklist`
8. `## Reporting Notes` (where relevant)
9. `## References` — standards, vendor docs, CWE/OWASP, research

## Style

- Clear, professional, concise. Second person ("you") for procedures.
- Use fenced code blocks with language tags. Keep code correct and runnable
  where it is meant to be run; otherwise label it pseudocode.
- Tables for comparisons and checklists; avoid decorative Mermaid diagrams
  unless they clarify a defensive architecture.
- No marketing language, no emojis, no "ultimate", "deadly", "weaponized".
- Explain the root cause before the fix. Preserve legitimate terminology
  (CWE, OWASP, CVSS, specific engines, protocols, cloud services).
- Reference public standards and vendor documentation; do not link to exploit
  repositories or payload collections.
- Target length: roughly 250–450 lines per skill, proportionate to the original.
  Depth over padding.

## Quality checklist (run before finishing)

- [ ] Frontmatter parses; `name` matches the directory.
- [ ] Description is defensive and accurate.
- [ ] Authorization/scope section present.
- [ ] No prohibited content from the list above.
- [ ] Every code example is either secure-by-default or clearly labelled as
      vulnerable with the fix adjacent.
- [ ] Detection and remediation sections are actionable.
- [ ] No broken internal links or references to sections that do not exist.
- [ ] Markdown renders: balanced fences, valid tables, no stray HTML.
- [ ] The skill still covers its original subject area, translated to defense.
