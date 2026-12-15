# goal-coordinator

M4-C1 Goal Coordinator: goal ledger and single-goal state machine (`fixture-admitted`; real Level-0 admission unverified).

| Concern | Owner / Contract |
| --- | --- |
| Owns | Goal-level state, dependency ordering, advancement decisions, stop/resume, goal report |
| Does **not** own | Planning (Matt bridge), admission (Project Control), signing (Local Operator / operator), Ticket/Worker execution (DSH), write mutual exclusion (`host-execution-gate`) |
| Scale & signing | 1 goal, 1 repo, ≤2 dependent tickets, 1 live ticket, 1 writer, ≤120 min; Tier 1 (envelope) + Tier 2 (≤900 s), key-free runner, human merge only |

Entry points: `bin/goal` → `scripts/goal.py` → `scripts/goal_coordinator/` (see `SKILL.md` for workflow and invariants).

## Testing & Evidence

```sh
cd skills/goal-coordinator
python3 -m pytest tests -q
python3 tests/produce_evidence.py --out <evidence-dir>
```

All tests use temporary directories only and never touch Pilot stores, GitHub, or live Workers.

## Claim Boundary

- **Verified:** T2 dispatches at most once after T1's PR passes CI/review, T1 stops and releases its exact Gate lease, T1 merges onto `--base`, and T2 holds a valid ≤900 s signature (`--once` and `logical` preserve prior behavior).
- **Not verified:** T2's test failing without T1 (`code_dependency.verified=false`). Never describe this as autonomous/unattended execution, cross-repo orchestration, or self-merging.
