# Configuration and discovery

## Per-machine configuration

Only config file: `~/.repo-relay/config.json` (`%USERPROFILE%\\.repo-relay\\config.json` on Windows):

```json
{
  "version": 1,
  "control_repo": "/absolute/path/to/project-control",
  "control_remote": "github.com/ReedRodLiu/super-agent-desk-control",
  "environment_id": "example-environment",
  "scan_roots": ["/absolute/path/to/repos"],
  "max_scan_depth": 4
}
```

`control_repo` and `scan_roots` must be absolute paths; `control_remote` is normalized (`github.com/ReedRodLiu/super-agent-desk-control`, stripped of transport/credentials/trailing `/`/`.git`); `max_scan_depth` defaults to `4` (non-negative int). Store no credentials, tokens, IPs, serials, or secrets.
`configure` must inspect existing files, show exact redacted JSON, and obtain confirmation before writing `~/.repo-relay/config.json`. Invalid/malformed configs are reported, never silently repaired.

## Discovery order

1. `--control-repo` if given, else valid `control_repo` from config → verify Git worktree root + canonical GitHub remote.
2. Else bounded-scan `scan_roots` through `max_scan_depth` (depth 0 = root; no symlink following).
3. Require unique match (`ambiguous` or `missing` stops); match business repos by GitHub column first (Gitee alias second); duplicate rows/remotes stop; directory names prove nothing.

## Helper contract

Read-only stdlib Python. `status --json` top-level keys: `mode`, `ok`, `environment`, `config`, `control_repository`, `current_repository`, `documents`, `project`, `findings`, `available_next_modes`.
`control_repository.status` ∈ `{found, missing, ambiguous}`; `project.management_state` ∈ `{ACTIVE, PAUSED, <Portfolio state>, INVENTORY_ONLY, UNMANAGED}`. `resume` adds `Resume` + `git log`/`diff --stat` when Base != HEAD. `portfolio` reads `PROJECTS.md` only.

## Installation

Link directly to `<project-control>/skills/repo-relay` (never copy; keep `SKILL.md`, `agents/openai.yaml`, `scripts/`, `references/` together; keep autoinvoke disabled):
- Mac Codex: `~/.codex/skills/repo-relay` (`$repo-relay`).
- Windows OpenCode: `%USERPROFILE%\\.config\\opencode\\skills\\repo-relay` (`repo-relay`).
