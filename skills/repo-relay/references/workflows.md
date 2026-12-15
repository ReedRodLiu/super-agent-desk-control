# Repo Relay mode workflows

## Shared preflight

1. Inspect worktree (`git rev-parse --show-toplevel`, `GIT_OPTIONAL_LOCKS=0 git status --short --branch`, branch, HEAD, remotes) and run `discover.py --json`.
2. Match business repo to `INVENTORY.md` via normalized Git remote, then read `projects/<slug>.md` (never match by folder name).
3. Stop on missing/ambiguous control repo, remote mismatch, or overlapping target edits (malformed config blocks writes; read-only status continues with explicit/bounded args and reports the finding).

## Agent Memory

Verify live Git and Project Control before trusting memory; stale snapshots or unreachable devices are not verification. Write minimal dated lessons only on request without secrets or copied status tables; never auto-capture or auto-sync Git.

## Modes

- **`status`** (default, read-only): report env ID, config, repo Git state, control repo + validation source, Inventory/Portfolio/summary state, `.agent/CURRENT.md` / `.agent/RELAY.md` / `AGENTS.md`, findings, and next modes. Dirty trees or stale Base commits are facts to report, not permission to clean.
- **`configure`**: validate schema (`references/configuration.md`), show redacted JSON, obtain explicit confirmation before writing `~/.repo-relay/config.json` (never touch repos or `AGENTS.md`), read back, and run `status` with that config.
- **`onboard`** (docs-only): require `ACTIVE` or explicit confirmation for `WAITING`/`BLOCKED`/`PAUSED`/`DONE`; check clean target diffs; copy structure from control `templates/{CURRENT,RELAY,PROJECT}.md` (never invent Current/Resume); append minimal `## Repo Relay` pointer to `AGENTS.md` if absent; confirm before adding missing Inventory/Portfolio/`projects/<slug>.md` entries; re-run `status` without committing/pushing/editing code.
- **`resume`** (read-only): read `.agent/CURRENT.md`, compare `Base commit` vs HEAD: equal → follow `Resume`; ahead → inspect `git log`/`diff --stat <base>..HEAD` before deciding; behind → inspect `HEAD..<base>` and stop; diverged/missing/detached/dirty → report and ask. Never pull, reset, clean, or rewrite `CURRENT.md` to hide drift.
- **`checkpoint`** (on request only): preflight diffs in both repos (stop on overlap); update `.agent/CURRENT.md` (verified Git/Resume) and control `PROJECTS.md` / `projects/<slug>.md` (and `INVENTORY.md` only if discovery changed); re-run `status` and leave uncommitted/unpushed.
- **`transfer`**: write `.agent/transfers/<YYYY-MM-DD-src-to-dst-NNN>.md` from control `templates/TRANSFER.md` recording pre-transfer Portfolio state (`READY -> IN_PROGRESS -> RETURNED -> INTEGRATING -> INTEGRATED`, or `STALE`). `IN_PROGRESS` sets `Sync: REQUIRED` and Portfolio `SYNC_REQUIRED` until `RETURNED` work is reviewed/tested/integrated; `INTEGRATED` restores pre-transfer state. Stop on overlapping edits; never commit/push or store secrets.
- **`portfolio`**: read `PROJECTS.md` only; summarize rows, state counts, and recorded stale markers (`待核对`, `待确认`, `STALE`, `unknown`) without scanning business repos or rewriting files.
