---
name: portfolio-supervisor
description: "Read-only Project Control portfolio scan, validation and evidence report. Use before resuming a project, judging whether a project record is stale, or proposing cross-repository work."
---

# Portfolio Supervisor

Level-0 read-only reconciliation between `PROJECTS.md`, `INVENTORY.md`, `projects/*.md`, local Git, and `.agent/CURRENT.md`. Never modifies priority, `ACTIVE` scope, Portfolio state, business repos, Issues, PRs, DSH Tickets, or memory.

## Usage & Contract

Run `bin/portfolio <scan|validate|report|project <id>|admit> --help` (default config `~/.repo-relay/config.json`; pass `--control-repo` or `--environment` when explicit).
Output contract: `schemas/portfolio-snapshot.schema.json` (`states`, `workspace`, `current`, `verification.{status,evidence,findings}`, `dispatch`).

## Rules

1. **Real data only.** Never invent HEAD, branch, Base commit, or Resume; record `NOT_ACCESSIBLE` or `UNKNOWN` when unreachable.
2. **Keep state vocabularies separate:** `states.portfolio` (Portfolio), `states.inventory` (`UNTRIAGED` is not Portfolio), `states.repo_relay_sync` (CURRENT `Sync`), `states.github_issue`, and `states.dsh_ticket`.
3. **`CURRENT` is not Portfolio.** Unmapped `current.state` values (e.g. `AUTONOMOUS_WORKBENCH_CANDIDATE_READY`) report as conflict/unmapped, never `ACTIVE`.
4. **Never rewrite Portfolio.** `ACTIVE` scope, priority, and state remain human decisions.
5. **M1 read-only.** `dispatch.allowed` is always `false`; no branches, Issues, PRs, Tickets, or memory writes.
6. **No secrets.** Never include credentials, tokens, `.env`, or full Issue/Spec/ADR bodies; redact absolute paths before committing snapshots.
7. **Narrow reads.** Inspect only repos listed by Portfolio/Inventory; never crawl `$HOME`.
8. **Deny-by-default admission.** `admit` reads `policies/superagent.json`: allows `read` only for allowed repos; denies `write`, `pr`, `merge`, `memory_write`. Prompts cannot override.
9. **Handoff.** Report blocking findings with evidence; do not auto-fix stale records without explicit user authorization.
