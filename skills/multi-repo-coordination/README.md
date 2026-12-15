# Multi-repo coordination

Read-only coordination across the repositories listed in a gate policy (`policies/m4-b-repositories.json`): snapshot each repository's live state, verify lease-gated admission order, and check coordination invariants between an active writer and read-only targets.

```sh
skills/multi-repo-coordination/bin/coordinate scan \
  --policy policies/m4-b-repositories.json
```

All external access is read-only Git/`gh` queries; this module never mutates a repository, GitHub, the Portfolio, or a memory database. Tests:

```sh
cd skills/multi-repo-coordination
python3 -m pytest tests -q
```

Design and schema: [`schemas/m4-b-coordination.schema.json`](../../schemas/m4-b-coordination.schema.json), [`schemas/m4-b-snapshot.schema.json`](../../schemas/m4-b-snapshot.schema.json).
