# Managed write-host entry

`launch-managed-host.sh` enforces fail-closed preflight and starts a write-enabled DSH host under the configured gate policy. After one-time setup, use the [single-Issue entry point](../../QUICKSTART.md#run-one-issue).

## Preflight & Lease Boundary

`launch-managed-host.sh` validates all required `DSH_WRITE_GATE_*` env vars, blocks nested `DSH_WRITE_GATE_TOKEN`, verifies `0700` non-symlink domain ownership, rejects live (`WRITE_GATE_BUSY`) or stale leases, and runs `host_gate.py preflight` (`exit 4`) plus policy checks (`authorization.required=true`, `sources=["local-operator"]`, single matching writable repo, `MAX_WORKERS=1`) — refusing with `exit 2` before `exec`. When `DSH_HOST_PROFILE` is set, it records PID, start time, and repo in the private Gate dir for `scripts/run-issue` verification.

## Setup for single-Issue work

Use a dedicated DSH profile with the engine (Super Agent Desk plugin) installed, Python 3.12, required Node, one GitHub repo, Agent account credentials, and a worktree clone.

- Panel settings: set `executor.maxWorkers=1` and gate-verified `executor.prepare`; enable PR observation without granting external sources write authority.
- Policy & operator keys: enable Local Operator with operator public key and private approval dir; keep `allowedIssue` empty and private keys outside repos/runtime/worker paths. Keep the write policy outside the checkout with `authorization.sources: ["local-operator"]`.

```sh
export DSH_ACCEPTANCE_BUNDLE='/absolute/path/DeepSeek Harness.app'
export DSH_SUPERAGENT_ROOT='/absolute/path/opensource/super-agent-desk'
export DSH_HOST_PROFILE='daily-work'
export DSH_WRITE_GATE_REQUIRED=1
export DSH_WRITE_GATE_SCRIPT="$PWD/skills/host-execution-gate/scripts/host_gate.py"
export DSH_WRITE_GATE_DOMAIN="$HOME/.dsh/write-gate/m4-b-serial"
export DSH_WRITE_GATE_POLICY='/absolute/path/to/approved-policy.json'
export DSH_WRITE_GATE_REPOSITORY='owner/repository'

scripts/launcher/launch-managed-host.sh \
  "$DSH_ACCEPTANCE_BUNDLE/Contents/Resources/runtime/cli/bin/dsh" \
  --profile "$DSH_HOST_PROFILE" --no-open
```

Use the same env vars in the `scripts/run-issue` terminal, and unpause processing once ready.

## Non-launcher configuration notes

- `executor.maxWorkers=1` and `executor.prepare` live in DSH **settings** (stateDir store), not profile config (fresh store defaults to `3` and triggers `DSH_WRITE_GATE_REQUIRES_MAX_WORKERS_ONE`).
- `authorization.required` and `READ_ONLY`/`WRITE` live in the **gate policy JSON**, not the DSH profile.
- `DSH_WRITE_GATE_*` is process-env-scoped: supervision must block plain `dsh` invocations.

## Crash and recovery

Holder processes are detached from the host; crashes do **not** release or auto-adopt leases. After confirming worker, shell jobs, and subagents are gone:

```sh
python3 host_gate.py recover --state-dir "$DSH_WRITE_GATE_DOMAIN" \
  --operator <name> --reason <text> --confirm-no-writer
```

Use `--force-live-owner` only for a confirmed-dead host whose holder still responds; `release` requires `confirmed_quiet=true`; forced release requires `--confirm-no-writer --operator <name> --reason <text>` and refuses live owners/holders. Never use legacy `host-gate run -- dsh ...` for managed hosts (use Vendor `hold` + this launcher).
