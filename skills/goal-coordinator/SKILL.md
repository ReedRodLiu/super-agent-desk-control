---
name: goal-coordinator
description: Run one bounded Goal — two dependent Tickets, one plan review, short per-Ticket signatures — and stop it correctly. Use when the operator has an approved two-ticket plan and wants the next Ticket to start only when the previous one's evidence holds.
---

# Goal Coordinator (M4-C1)

One goal, one repository, ≤2 dependent tickets, one writer, 120 minutes, no merge. Owns **goal-level state, dependency order, and advancement decisions** only (never starts Workers directly; only controls which authorized Issue is visible to the host next). For single Issues, use [the single-Issue workflow](../../QUICKSTART.md#执行一张-issue).

M4-C1 is `fixture-admitted` only (real Pilot requires a separate human GO; real Portfolio stays `WAITING`, `paused=true`, `READ_ONLY`).

## Commands & Key Separation

CLI flags and usage: `skills/goal-coordinator/bin/goal --help` (and `<subcommand> --help`).

| Command | Who | Signing key access | Writes GitHub |
| --- | --- | --- | --- |
| `goal keygen` | operator | yes | no |
| `goal init` | operator | no | no |
| `goal authorize` | operator | **yes — Tier 1 + T1** | no (human creates Issues as agent account) |
| `goal approve` | operator | **yes — T2, ≤900 s** | no |
| `goal accept-ticket` / `accept` / `resume` / `stop` | operator | no | no |
| `goal run` | runner | **refuses start if key reachable** | no |
| `goal status` / `report` | anyone | no | no |

Workflow: `goal keygen` → create/adopt Issues on GitHub → `goal init` (`PLANNED`) → `goal authorize` (freezes settings, signs Tier-1 envelope + T1; host stays paused) → `goal run` (key-free sequencer; only thing that arms one Issue at a time via `enabled` + `config.allowedIssue`) → `goal approve` (T2 ≤900 s after T1 PR green CI + human review) → `goal report` & `goal accept`.

## Runner Invariants

**Will:**
- Materialise T2 only when `blocked_by` predecessors are merged **and** their merge commits are ancestors of `--base` (holding valid ≤900 s T2 signature until then).
- Arm the host for that single Issue (`allowedIssue=<n>`, `enabled=true`, unpause), evaluating PR/CI/review against the **exact head SHA** before merge.
- On structural two-ticket handoff: stop T1 via the verified stop path, wait boundedly for that exact Ticket's Gate lease release, then disarm (any foreign, unreadable, stale, or expired lease fails immediately; timeout fails).
- Stop on red CI, failed ticket, blown deadline, settings drift, duplicate Issue, or killed predecessor; record `STOP_FAILED` if disarm cannot be verified.

**Will not:** sign/mint approvals, merge/push/force-push, create Issues/repos, write memory, edit policy after authorization, raise the 900 s TTL, auto-retry failed tickets, or accept goals.

## Pause, Stop & Dead-Man Semantics

- **`PAUSED`** (recoverable: expired approval, per-ticket deadline, unmerged predecessor, governance refusal): fix cause, then `goal resume --reason "…"` (revalidates envelope/bounds/approval without signing; next `goal run` tick re-checks drift/replay/gate).
- **`STOPPED` / `STOP_FAILED`**: `STOPPED` confirms host disarmed on read-back; `STOP_FAILED` means unconfirmed—treat host as armed.
- **`RUNNER_DIED`**: if `goal run` finds the host armed with an active ledger marker and a dead PID, it disarms and refuses to continue. There is no background watchdog between kill and next start (bounded only by 900 s TTL); unreadable host fails `HOST_UNVERIFIED`, and a live runner holding the run lock fails `RUNNER_BUSY` (`spurious-fire-guard`).
- **Waiting vs stopping**: missing PR, pending CI, or pending review keeps `RUNNING` and host armed. Structural handoff runs one continuous `goal run` loop (`--once` and `logical` retain prior behavior). `goal approve` takes only a short non-blocking ledger lock and may return `RUNNER_BUSY` if colliding with a tick write—retry once waiting (the fresh held file supersedes an interrupted write).

## Honesty & Security Boundaries

- **Unverified code dependency:** M4-C1 proves T2 waits for T1's merge on `--base`, **not** that T2's test fails without T1 (`code_dependency.verified=false`). Never describe M4-C1 as autonomous/unattended execution, cross-repo orchestration, or self-merging.
- **Unchained signatures:** Tier 1 (plan envelope) and Tier 2 (Vendor per-Issue approval) are **not cryptographically chained**; coordinator code links them (`goal approve` requires `bounds.next_ticket`; `arm` binds approval hashes into the ledger). Say "one review produced two signatures, joined by coordinator checks".
- **Refusals:** exit 1 with `{ok: false, reason: <CODE>, detail}`. `SETTINGS_DRIFT`, `DUPLICATE_RISK`, `EVIDENCE_FORGED`, `REPLAY_APPROVAL`, `THIRD_TICKET_REFUSED`, `SECOND_REPOSITORY_REFUSED`, `CROSS_GOAL_LEDGER_REFUSED`, and `HOST_UNVERIFIED` mean stop and investigate—never retry.
- **Read-only GitHub:** `gh.py` (`CliGitHub`) uses fixed read-only `GET` queries enforced by `assert_read_only` (rejecting write verbs and `-X`/`-d`/`-f`/`-F`/`--method=`/`--data=`/`--field=`/`--input=` flags) and verified by AST subprocess boundary tests in `tests/test_key_separation.py`.
- **Evidence:** ledger `<runtime>/goals/<goal_id>/goal.json` + hash-chained `events.jsonl` (self-attested), `approvals/`, `quarantine/`, `evidence/report.md`, and independent spool `audit.jsonl`. A claim holds only when ledger, host ticket view, spool audit, Store KV, and GitHub agree.
