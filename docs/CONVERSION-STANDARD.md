# Skill Format

Each `SKILL.md` is an instruction-only offensive playbook. It tells the agent what
to do for one activity, with the full technique inline. It does not explain why the
activity matters, teach security theory, state authorization requirements, or
duplicate the repository's usage policy.

The README `MUST READ` block is the single home for authorization, scope, legal, and
rules-of-engagement requirements. Skills never repeat it.

## Frontmatter

```yaml
---
name: <directory name, unchanged from upstream>
description: "<one line, <= 220 chars, offensive coverage, action-oriented>"
---
```

## Body

1. `# <Activity>` — no "Defense", "Defensive", or "Defender" in the title.
2. One factual scope sentence: what the vulnerability is or where it appears.
3. Upstream methodology sections, in upstream order, with upstream numbering kept.
4. Payloads, commands, tables, chains, and code inline — not summarized.
5. Detection-signature / logging-artifact notes where upstream had them.

## Removed on conversion

- `## Metadata`, `## Description`, `## Trigger Phrases`, `## Instructions for <agent>`,
  and the `## Full Methodology` wrapper.
- `## Remediate`, `## Remediation`, `## Mitigation`, `## Hardening`, `## Defense`, and
  any "why this matters" or threat-model prose.
- Every authorization, scope, legal, consent, and rules-of-engagement sentence.
  "Authorized", "written permission", "rules of engagement", "legal basis",
  "consent", "on systems you own", "benign", "read-only", "stop and notify",
  "not a substitute" do not appear in a skill body.
- "Authorized testing only" comments inside code blocks.

## Rules

- No redaction. Full payloads, full chains, full tooling. If it was upstream, it stays.
- No new sections. No Usage, Prerequisites, When to use, Ethics, or Safety notes.
- Preserve ordering and section numbering from upstream.
- Genuine "authorization" usage stays: HTTP `Authorization` headers, BOLA/BFLA
  application-authorization models, `authorized_keys` paths.
- Keep `name:` values identical to the upstream directory name.
- Length is set by the source, not by a target. A 1000-line source yields a
  ~900-line skill; trimming technique to hit a line count is a defect.
