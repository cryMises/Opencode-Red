# Skill Format

Each `SKILL.md` is an instruction-only playbook. It tells the agent what to do for
one activity. It does not explain why the activity matters, teach security theory,
or repeat the repository's authorization notice.

## Frontmatter

```yaml
---
name: <unchanged directory name>
description: "<one or two sentences, <= 220 characters, action-oriented>"
---
```

## Body

1. `# <Activity>` — no "Defense", "Defensive", or "Defender" in the title.
2. One-line scope sentence.
3. `## Use when` — 2-5 bullets.
4. `## Procedure` — numbered, imperative steps.
5. `## Checks` or `## Patterns` — bullets, tables, and code only where actionable.
6. `## Verify` — compact benign checks.
7. `## Remediate` — checklist, when the activity includes fixing.
8. `## References` — optional, five lines maximum.

## Rules

- No authorization, scope, legal, or rules-of-engagement section. The README
  `MUST READ` block covers all skills.
- No "Why this matters", threat model, history, philosophy, or defense framing.
- No "How to use this skill" meta.
- One line per bullet. No paragraphs longer than two lines.
- Keep only actionable code, templates, commands, queries, and checklists.
- Preserve safety: no exploit payloads, shells, credential theft, bypass
  techniques, persistence, or unauthorized access instructions.
- Target 60-140 lines. Code-heavy skills (RCE, API) may reach 200; anything
  above 160 is flagged for review.
- Keep `name:` values unchanged.
