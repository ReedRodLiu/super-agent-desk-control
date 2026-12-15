# Portfolio snapshot v0.1

Status: **M1 read-only implementation**
Schema: [`schemas/portfolio-snapshot.schema.json`](../schemas/portfolio-snapshot.schema.json)
Skill: [`skills/portfolio-supervisor`](../skills/portfolio-supervisor/SKILL.md)

## What this is

A machine-readable snapshot generated from real Project Control data, local Git checkouts, and each business repository's `.agent/CURRENT.md`. It is not a second Portfolio and it does not replace any canonical artifact.

It exists so a Supervisor can decide:

- what the Portfolio says each project is doing;
- whether the local Git checkout still matches the recorded state;
- whether a Resume pointer and CURRENT document exist;
- whether a project is inaccessible, stale, or in conflict;
- whether task dispatch is allowed.

During M1, dispatch is always denied.

## Commands

```sh
cd project-control
skills/portfolio-supervisor/bin/portfolio scan --control-repo . --format json
skills/portfolio-supervisor/bin/portfolio scan --control-repo . --format md
skills/portfolio-supervisor/bin/portfolio validate --snapshot /tmp/portfolio.json
skills/portfolio-supervisor/bin/portfolio project example-business-app --control-repo . --format md
skills/portfolio-supervisor/bin/portfolio admit --repository https://github.com/ReedRodLiu/super-agent-desk-control --action read
skills/portfolio-supervisor/bin/portfolio admit --repository https://github.com/ReedRodLiu/super-agent-desk-control --action write
```

Common options:

```text
--config PATH        explicit Repo Relay config.json
--control-repo PATH  explicit project-control checkout
--environment NAME   environment section to read (default from config, else MacBook-Air)
```

## State boundaries

The snapshot deliberately keeps five state layers separate:

| Field | Source | Meaning |
|---|---|---|
| `states.portfolio` | `PROJECTS.md` | One of `ACTIVE`, `WAITING`, `BLOCKED`, `PAUSED`, `SYNC_REQUIRED`, `DONE` |
| `states.portfolio_valid` | derived | Whether the raw value is one of the six |
| `states.inventory` | `INVENTORY.md` | Discovery result such as `UNTRIAGED`; not a Portfolio state |
| `states.repo_relay_sync` | business `.agent/CURRENT.md` | `CLEAN`, `REQUIRED`, `STALE`, or `UNKNOWN` |
| `states.github_issue` | not queried in M1 | `UNKNOWN` |
| `states.dsh_ticket` | not queried in M1 | `UNKNOWN` |
| `current.state` | business `.agent/CURRENT.md` | The business repository's own state; may be custom and is never translated |

A custom CURRENT state is a conflict to report, not an invitation to rewrite the Portfolio.

## Admission gate

`admit` is a deterministic, deny-by-default check backed by [`policies/superagent.json`](../policies/superagent.json):

- allowed repository + `read` -> allow;
- unknown repository -> deny (`REPOSITORY_NOT_ALLOWED`);
- `write`, `pr`, `merge`, `memory_write` at Level 0 -> deny (`LEVEL_0_READ_ONLY`);
- a `--project` that is not found or not accessible -> deny.

This is the M1 guard that does not depend on a language model obeying a prompt. Level 1+ checks (open Transfer, Resume, duplicate Issue/Ticket, approval scope, external-AI policy) are listed in the policy as future checks and are not claimed as implemented.

## Verification results

| Result | Meaning |
|---|---|
| `VERIFIED` | Accessible Git checkout, CURRENT present, Base commit matches HEAD, no state conflict |
| `STALE` | CURRENT missing, Base/HEAD mismatch, or Project Control's recorded HEAD differs from actual HEAD |
| `CONFLICT` | Portfolio and CURRENT states disagree, CURRENT uses an unmapped state, or the Portfolio state is invalid |
| `UNKNOWN` | Not enough evidence, such as no recorded workspace or a non-Git directory |
| `NOT_ACCESSIBLE` | Only another environment is recorded; its Git state was not read and was not guessed |

A dirty worktree alone is `worktree_dirty` at `info` severity and does not by itself make a snapshot `STALE`.

## Safety

- The tool is standard-library Python and read-only. It runs `git` inspection commands but never `fetch`, `pull`, `commit`, `push`, `reset`, `clean`, or `checkout`.
- It reads only the control repository and the local paths recorded in that repository's project files.
- It never calls GitHub, Basic Memory, Deja-vu, or DSH.
- `dispatch.allowed` is always `false` in M1.
- Generated snapshots contain absolute local paths. Do not commit them without redaction; use temp paths in tests.

## Known limits

- GitHub Issue/PR state and DSH Ticket state are not queried yet.
- Only the current environment is inspected; other machines are recorded as `NOT_ACCESSIBLE` when a path exists.
- A missing `CURRENT` file is a finding, not an instruction to create one automatically.
- The tool avoids interpreting a business repository's custom state; a human decides whether it maps to a Portfolio state.
- The current implementation is a CLI + Skill, not a DSH panel plugin.
