# Agent instructions

Portfolio control plane — keep always-loaded instructions minimal.

## Repo Relay

- Control-plane rules: read `.agent/RELAY.md` before resuming, switching environments, handing off ownership, updating portfolio state, or recording an environment transfer.
- Business repos: follow that repo's `.agent/CURRENT.md` and `.agent/RELAY.md` (use the canonical artifact in `Resume`; keep specs, issues, ADRs, and domain context in their owners).

## Portfolio & Issues

- Read-only portfolio check: run `skills/portfolio-supervisor/bin/portfolio scan --format json`; scans surface stale/conflicting records but never alter priority or `ACTIVE` scope. Level-0 gate: run `portfolio admit` (deny-by-default).
- Single ready GitHub Issue: direct the operator to [the single-Issue workflow](QUICKSTART.md#run-one-issue). Dependent multi-ticket goals: use [Goal Coordinator](skills/goal-coordinator/SKILL.md).

## Browser automation

- Snapshot element indexes fresh after every action; wait for async availability checks and verify final visibility/page state.
