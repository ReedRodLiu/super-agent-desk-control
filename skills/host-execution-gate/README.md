# Host execution gate

Operational single-writer lease for the real write Worker (not OS isolation).

Managed write-enabled DSH hosts must start via `scripts/launcher/launch-managed-host.sh`, which sets `DSH_WRITE_GATE_REQUIRED=1` so the Vendor holds its own lease via `hold`. Legacy `host-gate run` wraps unmanaged children with an `flock`-backed lease and refuses when `DSH_WRITE_GATE_REQUIRED=1` (prevents double-leasing or ungated nesting).

```sh
skills/host-execution-gate/bin/host-gate preflight \
  --policy policies/m4-b-repositories.json --repository example-org/example-pilot

# Wire into DSH executor.prepare (checked before worktree creation):
skills/host-execution-gate/bin/host-gate verify && \
  git worktree add "$DSH_SUPERAGENT_DIR" -b "agent/$DSH_SUPERAGENT_NAME"
```

Boundaries: a live recorded child or repo/ticket mismatch fails closed; a dead wrapper + dead child can be reclaimed via `recover` (audited). Cannot block same-UID direct `dsh` launches, and DSH skips `prepare` if the workspace dir already exists (Vendor still calls `admit`)..  # design record

```sh
python3 -m unittest discover -s skills/host-execution-gate/tests -p 'test_*.py'
```
