# Quickstart

How to run one Issue end-to-end on a managed write host. The engine (Super Agent Desk plugin) must already be installed for the DSH profile — see [README.md](README.md#install-the-engine-plugin) or `scripts/bootstrap.sh`.

Prerequisites:

- Engine installed as a DeepSeek Harness plugin (`dsh plugin --profile <name> add github:ReedRodLiu/super-agent-desk` or `dsh plugin --profile <name> add super-agent-desk`).
- Python 3.12, required Node, one GitHub repository, Agent account credentials, and a worktree clone.
- An operator private key stored **outside** this repository (e.g. `~/.dsh/keys/operator-private.pem`, mode `0600`). Never commit keys.

## Portfolio check (read-only)

```sh
skills/portfolio-supervisor/bin/portfolio scan --format json
```

Scans surface stale or conflicting records but never alter priority or `ACTIVE` scope. Admission is deny-by-default: `portfolio admit` gates any new repository.

## Run one issue

Dispatch one existing, human-approved GitHub Issue to a managed host:

```sh
scripts/run-issue <project> <issue-number> \
  --panel-url http://127.0.0.1:3084/orchestrator/api \
  --private-key <absolute-path>/operator-private.pem
```

The write host must have been started via [the managed launcher](scripts/launcher/README.md); `run-issue` verifies the live lease and host identity before handing over the Issue.

## Stop work

Check the write-gate lease without touching anything:

```sh
skills/host-execution-gate/bin/host-gate status \
  --state-dir "$DSH_WRITE_GATE_DOMAIN" --json
```

Release the lease only after the host is idle (see the gate skill for `release`/`recover` semantics).

## Crash and recovery

Dead wrapper + dead child leases can be reclaimed via `recover` (audited); see [Managed write-host entry — Crash and recovery](scripts/launcher/README.md#crash-and-recovery).

## Dependent multi-ticket goals

For goals where a second ticket must wait for the first ticket's merge, use the [Goal Coordinator](skills/goal-coordinator/SKILL.md) instead of dispatching Issues independently.
