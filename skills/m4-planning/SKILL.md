---
name: m4-planning
description: Orchestrate a source-backed engineering plan from a natural-language goal and repository. Use when the operator asks for a Spec/Issue plan; read Portfolio/Repo Relay evidence, author drafts, then validate with engineering-plan. Never publish, push, or start a Worker.
---

# M4 Planning Orchestrator

Entry point for `Goal -> Project/Repo admission -> source + existing Issue/PR read -> LLM Spec/Issue draft -> engineering-plan validation -> human approval`. Model-invocable: model authors drafts, deterministic `engineering-plan` adapter validates them.

## Inputs

- Required: natural-language goal + repository (`owner/name` or URL). Optional: project id, local repo path, explicit `--source` paths.
- Target resolution: match `canonical_repository` via `skills/portfolio-supervisor/bin/portfolio scan --format json` (or `examples/pilot-project.example.json` for private `example-org/example-pilot`). If none or multiple match, stop and ask the operator; never invent a project or repo.

## Procedure

1. **Intake first** (without `--plan`):
   ```sh
   PROJECT_CONTROL_CODE_ROOT="$PWD" python3 \
     skills/matt-superagent-bridge/scripts/matt_bridge.py engineering-plan \
     --goal "<goal>" --project "<project>" --repository "<owner/name>" \
     --project-json "<pilot-project.json>" --repo-path "<checkout>" \
     --source <file> ... --skills-root "$HOME/.dsh/profiles/superagent/m25-skills/matt" \
     --format json
   ```
   Stop if intake is not `ok`.
2. **Read only intake-listed sources** (retain paths and SHA-256); never claim unread files, behaviors, Issues, or PRs.
3. **Author drafts**: `analysis.md`, `spec.md`, `issues.md`, and `plan.json` (single-seam goal = 1 Issue; split only for independent deliverables or real blockers). Do not invoke user-only Matt skills or claim their output. Keep every `dsh_ticket` as `{"branch_template": "agent/{ticket_short_name}", "branch_intent": "one-sentence task intent", "worker": "one"}` (no fixed `branch`; real branch is `agent/<DSH_SUPERAGENT_NAME>`).
4. **Collect read-only GitHub state** (`gh issue list` + `gh pr list` JSON; missing duplicate check is a hard stop).
5. **Validate** with `engineering-plan --plan` passing `--existing-issues` and `--existing-prs`. Require `ok=true` and `published=false` / `writes_performed=false`.
6. **Verify PR linkage** before reporting any PR:
   ```sh
   PROJECT_CONTROL_CODE_ROOT="$PWD" python3 skills/m4-planning/scripts/pr_link.py \
     --pr-json <gh-pr-view-json> --repository "<owner/name>" \
     --issue <authorized-issue> --ticket "<DSH_SUPERAGENT_NAME>" \
     --sha <head-sha> --base main
   ```
   PR must be open, in repo, closing the authorized Issue, targeting `main`, on exact ticket branch and SHA.
7. **Report** goal, project/repo, source hashes, Spec/Issue paths, validation result, unresolved assumptions, and required human approval.

## Hard stops

- No GitHub Issue/PR creation, No branch push, No Worker, No merge, and no visibility/permission/protection changes.
- No fixed `branch` in new plans, no arbitrary `agent/*` branch, and no PR report without verified Issue link + branch/SHA match.
- No second task database, Spec store, or parallel Issue tracker.
- Do not invoke user-only Matt skills or claim they ran; no PAUSED/BLOCKED/SYNC_REQUIRED read or dispatch; no memory/Obsidian/Deja-vu/formal Project Control write; no publication on validation failure or missing duplicate check.
