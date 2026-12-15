# Super Agent Desk Control

Control plane for [Super Agent Desk](https://github.com/ReedRodLiu/super-agent-desk) — the engine that runs background agent work on a managed host.

This repository does **not** contain the engine itself. It is the governance layer that sits beside the engine and manages:

- **Background agent work** — always-loaded instructions ([`AGENTS.md`](AGENTS.md), [`.agent/RELAY.md`](.agent/RELAY.md)) and one low-resolution state record per project ([`PROJECTS.md`](PROJECTS.md)).
- **Issue dispatch** — handing one existing, human-approved GitHub Issue to a managed host ([`scripts/run-issue`](scripts/run-issue)); the engine executes it, this repo decides *whether* and *under what lease*.
- **Lease gating** — single-writer execution leases so at most one authorized writer can act at a time, with fail-closed preflight ([`skills/host-execution-gate`](skills/host-execution-gate/README.md), [`scripts/launcher`](scripts/launcher/README.md)).
- **Portfolio supervision** — deny-by-default admission and read-only scans across projects ([`skills/portfolio-supervisor`](skills/portfolio-supervisor/SKILL.md), [`skills/multi-repo-coordination`](skills/multi-repo-coordination/README.md)), plus goal-level dependency ordering for multi-ticket work ([`skills/goal-coordinator`](skills/goal-coordinator/SKILL.md)).

## Install the engine plugin

The control plane expects the engine to be installed as a DeepSeek Harness plugin first:

```sh
dsh plugin --profile <name> add github:ReedRodLiu/super-agent-desk
```

or, from npm:

```sh
dsh plugin --profile <name> add super-agent-desk
```

The pinned engine version and both install sources are recorded in [`manifest.json`](manifest.json). For a fresh environment, [`scripts/bootstrap.sh`](scripts/bootstrap.sh) installs the engine plugin and clones this control plane.

## Layout

```text
AGENTS.md            always-loaded agent instructions
QUICKSTART.md        single-Issue workflow, stop and recovery
PROJECTS.md          portfolio dashboard (one state per project)
INVENTORY.md         where repositories and clones live (location, not state)
manifest.json        pinned engine repo, version, and install sources
skills/              goal-coordinator, host-execution-gate, m4-planning,
                     matt-superagent-bridge, memory-recall,
                     multi-repo-coordination, portfolio-supervisor,
                     repo-relay, worker-github-guard
scripts/             run-issue, audit-control-plane.py,
                     setup-superagent-skills.py, launcher/
policies/            gate policies (deny-by-default repository allowlists)
schemas/             coordination and snapshot JSON schemas
templates/          CURRENT.md, PROJECT.md, RELAY.md, TRANSFER.md
examples/           pilot-project.example.json (read-only example fixture)
projects/           per-project state summaries
docs/               user-facing design notes and references
```

## Getting started

See [QUICKSTART.md](QUICKSTART.md) for the single-Issue workflow, how to stop work safely, and crash recovery.

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). For vulnerability reports, follow [SECURITY.md](SECURITY.md) (do not open public issues for secrets or vulnerabilities), and for conduct expectations see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE) © 2026 ReedRodLiu
