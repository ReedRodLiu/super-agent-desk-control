# Repo Relay

Control-repo rules; business repos use `.agent/CURRENT.md` and `.agent/RELAY.md`.

## Portfolio

1. Next-step selection: read `PROJECTS.md`; read `INVENTORY.md` for GitHub/Gitee/local discovery only (not state).
2. Keep one `State`, `Current`, and `Resume` (pointing to Issue, Wayfinder Map, Spec, PR, or code path) per project; never duplicate canonical bodies.

## Business Repo Pointers

1. Read `.agent/CURRENT.md`; inspect live Git branch, HEAD, and working tree.
2. Compare `Base commit` with HEAD; if they differ, inspect intervening commits before following `Resume`.
3. Keep existing Matt Context, ADR, Issue, Spec, or Wayfinder locations as owners.

## Environment Transfers

1. Assign one unique Transfer ID in the business repo's `.agent/transfers/` recording pre-transfer Portfolio state, source env, branch, `Base commit`, worktree state, and path scope.
2. States: `READY -> IN_PROGRESS -> RETURNED -> INTEGRATING -> INTEGRATED` (or `STALE` when unsafe).
3. `IN_PROGRESS` sets `Sync: REQUIRED`; keep Portfolio `SYNC_REQUIRED` until returned work is reviewed, tested, and integrated; `INTEGRATED` restores pre-transfer state.

## Done

State, `Resume`, environment, and sync facts match live Git with zero duplicated bodies or secrets.
