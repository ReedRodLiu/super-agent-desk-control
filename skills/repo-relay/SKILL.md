---
name: repo-relay
description: "Maintain Repo Relay control documents and discover repository state across environments."
metadata:
  opencode/autoinvoke: "false"
---

# Repo Relay

Explicit-only skill: invoke `$repo-relay` with a mode (default `status`): `status`, `configure`, `onboard`, `resume`, `checkpoint`, `transfer`, `portfolio`.

1. **Control repo resolution:** accept `--control-repo` or configured `control_repo` only when its normalized Git remote is `github.com/ReedRodLiu/super-agent-desk-control`; else bounded-scan `scan_roots`. GitHub is canonical (Gitee retained in Inventory as legacy alias; prefer GitHub). Stop on missing, ambiguous, unresolvable `Resume`, or overlapping user edits; directory names never establish identity.
2. **Memory boundary:** live state, inventory, and transfers live in Project Control and business repos, not Agent Memory; verify dates and live Git before trusting memory notes; write minimal dated memory only when asked.
3. **Helper:** `python <repo-relay-skill-root>/scripts/discover.py [status|resume|portfolio] [--json]`.

Read [configuration and discovery](references/configuration.md) for schema/install and [mode workflows](references/workflows.md) for the active mode only. Except confirmed `~/.repo-relay/config.json` in `configure`, write modes edit Markdown only and never commit, push, pull, reset, clean, or touch code.
