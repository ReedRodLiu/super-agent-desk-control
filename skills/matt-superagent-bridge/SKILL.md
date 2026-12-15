---
name: matt-superagent-bridge
description: "Plan and gate DSH-scheduled engineering work through Matt Pocock's workflow. Use when a Ticket needs a spec/tickets/implementation path, or when checking whether an engineering step may run automatically."
---

# Matt SuperAgent Bridge

Minimal bridge between **DSH scheduling** and **Matt Pocock's engineering method**. Reads installed skill metadata, emits gated plans, and refuses to fake user-only invocations.

## Mode A (Only Approved Flow)

`DSH Ticket -> bridge.intake (read-only) -> human /ask-matt|/grill-with-docs|/wayfinder -> bridge.spec-draft (local draft) -> human /to-spec (publish) -> human /to-tickets (publish) -> human /implement|/tdd -> bridge.verify (read-only) -> human /code-review`

Mode B (`implement-spec` internal scheduling) is **not approved**; never run two schedulers on one Spec or Issue.

## Commands

Run `bin/matt-bridge <catalog|audit|plan|gate|simulate|engineering-plan> --help`. Use `--skills-root "$HOME/.dsh/profiles/superagent/m25-skills/matt"` for the curated M2.5 catalog (excludes `software-factory` and `implement-spec`). `plan` and `simulate` enforce `portfolio admit` (Level 0 blocks writes/PR/merge; `simulate` is read-only).

## Rules

1. **Never invoke `disable-model-invocation: true` Matt skills as the model** (no `/to-spec` text emission or fake user messages).
2. **Bridge-owned steps are drafts/read-only checks only**—no GitHub writes, commits, pushes, PRs, merges, or memory writes.
3. **Plan ≠ execution.** `simulate` emits `published: false, side_effects: false`.
4. **Gate every action** via `matt-bridge gate` or `portfolio admit` (prompt text is not authorization).
5. **Record provenance:** include `SKILL.md` SHA-256 and invocation mode; reject Mode B (`implement-spec`).
6. **No scope expansion or secrets** across repos/branches or into plan output.

