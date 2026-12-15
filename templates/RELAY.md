# Repo Relay

## Resume

When resuming this repository:

1. Read `.agent/CURRENT.md`.
2. Check branch, HEAD and working tree.
3. Compare CURRENT `Base commit` with current HEAD.
4. If they differ, inspect the intervening commits before following `Resume`.
5. Follow the canonical artifact referenced by `Resume`.

## Pause or finish

After meaningful work:

1. Record the actual branch, HEAD and working tree in `.agent/CURRENT.md`.
2. Keep `Current` short and point `Resume` to the canonical artifact holding the remaining work.
3. Set `Sync: REQUIRED` when another environment has work not yet integrated.
4. Keep `State: SYNC_REQUIRED` until the returned work is reviewed, tested and integrated.

## Boundaries

Keep Issues, Specs, ADRs, Wayfinder Maps, Domain Context and session handoffs in their existing canonical locations. Repo Relay stores pointers and environment state.
