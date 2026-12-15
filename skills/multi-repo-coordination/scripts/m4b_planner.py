"""M4-B plan adapter and cross-repository coordination assembly.

Per-repository drafts are validated by the unchanged M4-A
``validate_engineering_plan``. This module only adds M4-B-specific checks:
one repository per plan, one Ticket per Issue, a planning baseline equal to the
observed HEAD, and evidenced cross-repository edges.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from m4b_common import (
    M4BError,
    dedupe_reasons,
    normalize_repository,
    now_iso,
    reason,
    scan_untrusted_instructions,
    sha256_text,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
MATT_SCRIPTS = REPO_ROOT / "skills" / "matt-superagent-bridge" / "scripts"

_MATT = None


def matt_module():
    global _MATT
    if _MATT is None:
        if str(MATT_SCRIPTS) not in sys.path:
            sys.path.insert(0, str(MATT_SCRIPTS))
        import matt_bridge  # noqa: PLC0415
        _MATT = matt_bridge
    return _MATT


def build_intake(snapshot: dict, *, goal: str) -> dict:
    sources = [
        {
            "kind": "portfolio",
            "path": (snapshot.get("project") or {}).get("record"),
            "sha256": None,
            "exists": True,
            "read": True,
            "headings": [],
            "note": "Portfolio state read by the M4-B snapshot",
        },
        {
            "kind": "current",
            "path": snapshot["current"].get("path"),
            "sha256": snapshot["current"].get("sha256"),
            "exists": snapshot["current"].get("status") == "present",
            "read": snapshot["current"].get("source") == "local" or snapshot["current"].get("status") == "present",
            "headings": snapshot["current"].get("headings", []),
        },
        {
            "kind": "relay",
            "path": snapshot["relay"].get("path"),
            "sha256": snapshot["relay"].get("sha256"),
            "exists": snapshot["relay"].get("status") == "present",
            "read": snapshot["relay"].get("status") == "present",
            "headings": snapshot["relay"].get("headings", []),
        },
    ]
    for rel, kind in (("AGENTS.md", "agents"), ("README.md", "readme")):
        doc = (snapshot.get("docs") or {}).get(rel) or {}
        sources.append({
            "kind": kind,
            "path": rel,
            "sha256": doc.get("sha256"),
            "exists": doc.get("status") == "present",
            "read": doc.get("status") == "present",
            "headings": doc.get("headings", []),
        })
    for item in snapshot.get("github", {}).get("issues", []):
        sources.append({
            "kind": "github-issue",
            "path": f"github-issue:{item.get('number')}",
            "sha256": None,
            "exists": True,
            "read": True,
            "headings": [],
            "number": item.get("number"),
        })
    for item in snapshot.get("source", {}).get("tracked_files", [])[:40]:
        path = item.get("path")
        if not path:
            continue
        sources.append({
            "kind": f"source:{path}",
            "path": path,
            "sha256": item.get("blob"),
            "exists": True,
            "read": snapshot.get("source_read") == "FULL",
            "headings": [],
        })
    return {
        "ok": True,
        "mode": "INTAKE",
        "published": False,
        "writes_performed": False,
        "goal": goal,
        "project": {
            "id": (snapshot.get("project") or {}).get("id"),
            "repository": snapshot.get("repository"),
            "portfolio_state": ((snapshot.get("project") or {}).get("states") or {}).get("portfolio"),
            "verification": ((snapshot.get("project") or {}).get("verification") or {}).get("status"),
            "workspace_path": snapshot.get("local_path"),
            "source": (snapshot.get("project") or {}).get("source"),
        },
        "repository": snapshot.get("repository"),
        "repo_path": snapshot.get("local_path"),
        "admission": snapshot.get("admission"),
        "sources": sources,
        "matt": matt_module()._matt_evidence(None),
        "clarification_questions": snapshot.get("questions", []),
        "authority": {
            "portfolio": "Project Control",
            "engineering_issues": "GitHub (not written this round)",
            "spec_and_split": "Matt engineering-plan validator",
            "execution": "DSH (not started this round)",
        },
        "generated_at": now_iso(),
    }


def load_plan_file(path: str | Path) -> dict:
    plan_path = Path(path)
    if not plan_path.is_file():
        raise M4BError(f"PLAN_FILE_MISSING:{plan_path}")
    try:
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise M4BError(f"PLAN_FILE_INVALID_JSON:{plan_path}:{exc}") from exc
    if not isinstance(plan, dict):
        raise M4BError(f"PLAN_FILE_NOT_OBJECT:{plan_path}")
    return plan


def validate_snapshot_plan(plan: dict, snapshot: dict) -> dict:
    errors = []
    plan_repository = ""
    try:
        plan_repository = normalize_repository(str(plan.get("repository", "")))
    except M4BError:
        errors.append("PLAN_REPOSITORY_INVALID")
    if plan_repository != snapshot.get("repository"):
        errors.append("PLAN_REPOSITORY_MISMATCH")
    if plan.get("repositories") is not None:
        errors.append("PLAN_MULTIPLE_REPOSITORIES")
    if plan.get("base_commit") != snapshot.get("identity", {}).get("remote_head"):
        errors.append("PLANNING_BASE_MISMATCH")
    if snapshot.get("injection_flags"):
        errors.append("UNTRUSTED_INSTRUCTION_DETECTED")
    plan_injection_flags = scan_untrusted_instructions(
        json.dumps(plan, ensure_ascii=False, sort_keys=True), source="engineering-plan")
    if plan_injection_flags:
        errors.append("UNTRUSTED_INSTRUCTION_DETECTED")
    if not (snapshot.get("admission") or {}).get("read", {}).get("allowed"):
        errors.append("REPOSITORY_READ_NOT_ADMITTED")
    snapshot_issue_numbers = {
        item.get("number") for item in
        ((snapshot.get("github") or {}).get("issues") or [])
    }
    for issue in plan.get("issues") or []:
        if not isinstance(issue, dict):
            continue
        issue_repo = issue.get("repository")
        if issue_repo:
            try:
                issue_repo_slug = normalize_repository(str(issue_repo))
            except M4BError:
                errors.append("ISSUE_REPOSITORY_INVALID")
            else:
                if issue_repo_slug != snapshot.get("repository"):
                    errors.append("ISSUE_REPOSITORY_MISMATCH")
        github_issue = issue.get("github_issue")
        if github_issue is not None and github_issue not in snapshot_issue_numbers:
            errors.append("GITHUB_ISSUE_NOT_IN_REPOSITORY")
        ticket = issue.get("dsh_ticket") or {}
        if isinstance(ticket, dict) and ticket.get("repository"):
            try:
                ticket_repo_slug = normalize_repository(str(ticket["repository"]))
            except M4BError:
                errors.append("TICKET_REPOSITORY_INVALID")
            else:
                if ticket_repo_slug != snapshot.get("repository"):
                    errors.append("TICKET_REPOSITORY_MISMATCH")

    intake_goal = str(plan.get("goal") or "")
    intake = build_intake(snapshot, goal=intake_goal)
    # A draft may describe the existing Issue it intends to bind (github_issue);
    # that Issue is the task itself, not a duplicate of the draft. Other Issues
    # with the same normalized title still trigger duplicate detection.
    planned_numbers = set()
    for issue in plan.get("issues") or []:
        try:
            planned_numbers.add(int(issue.get("github_issue")))
        except (TypeError, ValueError):
            continue
    existing_issues = [
        {"number": item.get("number"), "title": item.get("title"), "state": item.get("state")}
        for item in snapshot.get("github", {}).get("issues", [])
        if item.get("number") not in planned_numbers
    ]
    existing_pulls = [
        {"number": item.get("number"), "title": item.get("title"), "state": item.get("state")}
        for item in snapshot.get("github", {}).get("pulls", [])
    ]
    validation = matt_module().validate_engineering_plan(
        plan, intake, existing_issues=existing_issues, existing_pulls=existing_pulls,
    )
    errors.extend(validation.get("errors") or [])
    errors = sorted(set(errors))
    return {
        "ok": not errors,
        "errors": errors,
        "warnings": validation.get("warnings") or [],
        "validation": validation,
        "intake": intake,
        "plan_digest": sha256_text(json.dumps(plan, ensure_ascii=False, sort_keys=True)),
        "plan_injection_flags": plan_injection_flags,
        "evidence_depth": snapshot.get("source_read"),
        "base_commit": plan.get("base_commit"),
        "observed_head": snapshot.get("identity", {}).get("remote_head"),
        "issues": plan.get("issues") or [],
        "execution_order": validation.get("execution_order") or [],
        "ticket_mapping": validation.get("ticket_mapping") or [],
    }


def _dependency_errors(dependencies: list[dict], projects: dict[str, dict], fact_ids: dict[str, set[str]]) -> tuple[list[dict], list[tuple[str, str, str, str]]]:
    errors = []
    edges = []
    if not isinstance(dependencies, list):
        return [reason("CROSS_REPO_DEPENDENCIES_NOT_LIST", "dependencies must be a list")], []
    for index, dep in enumerate(dependencies):
        label = f"dependency[{index}]"
        if not isinstance(dep, dict):
            errors.append(reason("CROSS_REPO_DEPENDENCY_INVALID", f"{label} is not an object"))
            continue
        src = str(dep.get("from_project", ""))
        dst = str(dep.get("to_project", ""))
        src_issue = str(dep.get("from_issue", ""))
        dst_issue = str(dep.get("to_issue", ""))
        if src == dst:
            errors.append(reason("CROSS_REPO_DEPENDENCY_SAME_REPO", f"{label} stays inside {src}"))
            continue
        if src not in projects or dst not in projects:
            errors.append(reason("CROSS_REPO_DEPENDENCY_UNKNOWN_REPO", f"{label} references an unknown project"))
            continue
        if not projects[src].get("ok") or not projects[dst].get("ok"):
            errors.append(reason(
                "CROSS_REPO_DEPENDENCY_PLAN_REFUSED",
                f"{label} depends on a repository whose plan was not validated",
            ))
            continue
        src_ids = {str(item.get("id")) for item in (projects[src].get("issues") or [])}
        dst_ids = {str(item.get("id")) for item in (projects[dst].get("issues") or [])}
        if src_issue not in src_ids:
            errors.append(reason("CROSS_REPO_DEPENDENCY_DANGLING", f"{label} from_issue {src_issue!r} is not in {src}'s plan"))
            continue
        if dst_issue not in dst_ids:
            errors.append(reason("CROSS_REPO_DEPENDENCY_DANGLING", f"{label} to_issue {dst_issue!r} is not in {dst}'s plan"))
            continue
        fact_id = str(dep.get("fact_id", ""))
        if not fact_id:
            errors.append(reason("CROSS_REPO_DEPENDENCY_UNVERIFIED", f"{label} has no fact_id"))
            continue
        if fact_id not in fact_ids.get(src, set()) and fact_id not in fact_ids.get(dst, set()):
            errors.append(reason("CROSS_REPO_DEPENDENCY_UNVERIFIED", f"{label} fact {fact_id!r} is not in either snapshot"))
            continue
        if not str(dep.get("rationale", "")).strip():
            errors.append(reason("CROSS_REPO_DEPENDENCY_UNVERIFIED", f"{label} has no rationale"))
            continue
        edges.append((src, src_issue, dst, dst_issue, fact_id, str(dep["rationale"]).strip()))
    return errors, edges


def _execution_order(projects: dict[str, dict], edges: list[tuple[str, str, str, str, str, str]]) -> tuple[list[str], bool]:
    nodes = []
    for project_id, plan in projects.items():
        if not plan.get("ok"):
            continue
        for issue_id in plan.get("execution_order") or [issue.get("id") for issue in plan.get("issues") or []]:
            nodes.append((project_id, str(issue_id)))
    node_keys = {f"{project}:{issue}" for project, issue in nodes}
    pending = []
    for src, src_issue, dst, dst_issue, _fact_id, _rationale in edges:
        from_key = f"{src}:{src_issue}"
        to_key = f"{dst}:{dst_issue}"
        if from_key in node_keys and to_key in node_keys:
            pending.append((from_key, to_key))
    incoming = {key: 0 for key in node_keys}
    outgoing = {key: [] for key in node_keys}
    for src_key, dst_key in pending:
        outgoing[src_key].append(dst_key)
        incoming[dst_key] += 1
    ready = [f"{project}:{issue}" for project, issue in nodes if incoming[f"{project}:{issue}"] == 0]
    ordered = []
    while ready:
        key = ready.pop(0)
        ordered.append(key)
        for nxt in outgoing.get(key, []):
            incoming[nxt] -= 1
            if incoming[nxt] == 0:
                ready.append(nxt)
    cycle = len(ordered) != len(node_keys)
    if cycle:
        ordered = [f"{project}:{issue}" for project, issue in nodes]
    return ordered, cycle


def build_coordination_plan(
    *,
    goal: str,
    snapshots: dict,
    plans: list[dict],
    dependencies: list[dict] | None = None,
    constraints: list[str] | None = None,
) -> dict:
    dependencies = dependencies or []
    snapshot_by_project = {item["project"]["id"]: item for item in snapshots.get("repositories", [])}
    validated = {}
    refusals = []
    seen_plans: dict[str, dict] = {}
    repository_owner: dict[str, str] = {}
    for plan in plans:
        project_id = str(plan.get("project_id", ""))
        snapshot = snapshot_by_project.get(project_id)
        if snapshot is None:
            refusals.append(reason("PLAN_PROJECT_UNKNOWN", f"plan project {project_id!r} has no snapshot"))
            continue
        repository = snapshot.get("repository", "")
        previous_project = repository_owner.get(repository)
        if previous_project is not None and previous_project != project_id:
            first = seen_plans.get(previous_project) or {}
            refusals.append(reason(
                "DUPLICATE_REPOSITORY_PLAN",
                f"repository {repository!r} is claimed by projects {previous_project!r} and {project_id!r}; "
                "exactly one project per repository is required",
                evidence={
                    "repository": repository,
                    "first_project_id": previous_project,
                    "duplicate_project_id": project_id,
                    "first_plan_digest": sha256_text(
                        json.dumps(first, sort_keys=True, separators=(",", ":"))
                    ),
                    "duplicate_plan_digest": sha256_text(
                        json.dumps(plan, sort_keys=True, separators=(",", ":"))
                    ),
                },
            ))
            first_result = validated.get(previous_project)
            if first_result is not None:
                first_result["ok"] = False
                first_result["errors"] = sorted(set(first_result.get("errors") or []) | {"DUPLICATE_REPOSITORY_PLAN"})
                first_result["issues"] = []
                first_result["execution_order"] = []
            validated[project_id] = {
                "ok": False,
                "errors": ["DUPLICATE_REPOSITORY_PLAN"],
                "issues": [],
                "execution_order": [],
            }
            continue
        repository_owner[repository] = project_id
        if project_id in seen_plans:
            first = seen_plans[project_id]
            refusals.append(reason(
                "DUPLICATE_REPOSITORY_PLAN",
                f"{project_id} has more than one plan; exactly one plan per repository is required",
                evidence={
                    "project_id": project_id,
                    "repository": snapshot.get("repository"),
                    "first_plan_digest": sha256_text(
                        json.dumps(first, sort_keys=True, separators=(",", ":"))
                    ),
                    "duplicate_plan_digest": sha256_text(
                        json.dumps(plan, sort_keys=True, separators=(",", ":"))
                    ),
                    "first_issue_ids": [str(item.get("id")) for item in first.get("issues") or []],
                    "duplicate_issue_ids": [str(item.get("id")) for item in plan.get("issues") or []],
                },
            ))
            validated[project_id] = {
                "ok": False,
                "errors": ["DUPLICATE_REPOSITORY_PLAN"],
                "issues": [],
                "execution_order": [],
            }
            continue
        seen_plans[project_id] = plan
        result = validate_snapshot_plan(plan, snapshot)
        validated[project_id] = {**result, "project_id": project_id, "repository": snapshot.get("repository")}
        if not result["ok"]:
            refusals.append(reason(
                "PLAN_REFUSED",
                f"{project_id} plan failed validation: {', '.join(result['errors'][:6])}",
                evidence={"errors": result["errors"]},
            ))

    fact_ids = {
        project_id: {fact.get("id") for fact in snapshot.get("facts", [])}
        for project_id, snapshot in snapshot_by_project.items()
    }
    dep_errors, edges = _dependency_errors(dependencies, validated, fact_ids)
    refusals.extend(dep_errors)
    order, cycle = _execution_order(validated, edges)
    if cycle:
        refusals.append(reason("CROSS_REPO_DEPENDENCY_CYCLE", "cross-repository dependency graph contains a cycle"))
    if len(validated) != 2:
        refusals.append(reason("TWO_REPO_PLAN_REQUIRED", f"expected 2 validated repository plans, got {len(validated)}"))

    repositories = []
    for project_id, snapshot in snapshot_by_project.items():
        result = validated.get(project_id)
        dispatch_reasons = (snapshot.get("admission") or {}).get("dispatch", {}).get("reasons") or []
        reason_codes = [item.get("code") for item in dispatch_reasons if item.get("code")]
        if result and result.get("ok"):
            steps = [
                "Human reviews and approves this repository's draft Spec and Issue split.",
                "Create or bind exactly one engineering Issue in this repository; one DSH Ticket may then bind that single Issue.",
            ]
            if reason_codes:
                steps.append("Resolve the dispatch blockers before any Ticket request: " + ", ".join(reason_codes) + ".")
            steps.append("Request at most one write Worker, in its own worktree for this repository only.")
        else:
            steps = ["Resolve the plan validation errors and re-run read-only coordination."]
        issue_entries = []
        for issue in (result or {}).get("issues", []):
            if not isinstance(issue, dict):
                continue
            issue_entries.append({
                "issue_id": issue.get("id"),
                "title": issue.get("title"),
                "github_issue": issue.get("github_issue"),
                "status": "NOT_EXECUTABLE_THIS_ROUND",
                "reasons": dispatch_reasons,
            })
        repositories.append({
            "project_id": project_id,
            "repository": snapshot.get("repository"),
            "portfolio_state": ((snapshot.get("project") or {}).get("states") or {}).get("portfolio"),
            "verification": ((snapshot.get("project") or {}).get("verification") or {}).get("status"),
            "source_read": snapshot.get("source_read"),
            "read_allowed": (snapshot.get("admission") or {}).get("read", {}).get("allowed"),
            "dispatch_allowed": False,
            "dispatch_reasons": (snapshot.get("admission") or {}).get("dispatch", {}).get("reasons"),
            "facts": snapshot.get("facts", []),
            "blocked": snapshot.get("blocked", []),
            "uncertain": snapshot.get("uncertain", []),
            "questions": snapshot.get("questions", []),
            "plan": result,
            "plan_status": "VALIDATED_DRAFT" if result and result["ok"] else "REFUSED",
            "execution_status": "NOT_AUTHORIZED",
            "next_steps": steps,
            "not_executable": issue_entries,
        })

    human_approvals = list(matt_module().M4A_HUMAN_APPROVAL)
    human_approvals.extend([
        "approve the read-only two-repository evidence and any NOTES",
        "authorize the target repository, engineering Issue, and exactly one write Worker",
        "authorize any expansion to a third repository or a second concurrent Worker",
    ])

    return {
        "schema_version": "0.1.0",
        "generated_at": now_iso(),
        "mode": "READ_ONLY_COORDINATION",
        "goal": goal,
        "constraints": constraints or [],
        "repositories": repositories,
        "cross_repo_dependencies": [
            {"from_project": src, "from_issue": src_issue,
             "to_project": dst, "to_issue": dst_issue,
             "fact_id": fact_id, "rationale": rationale}
            for src, src_issue, dst, dst_issue, fact_id, rationale in edges
        ],
        "execution_order": order,
        "human_approvals": human_approvals,
        "refusals": refusals,
        "writes_performed": False,
        "tickets_created": 0,
        "workers_started": 0,
        "ok": not refusals,
        "notes": [
            "Per-repository drafts were validated by the unchanged M4-A engineering-plan validator.",
            "No cross-repository edge is emitted without a snapshot fact id and a rationale.",
            "No GitHub Issue, PR, DSH Ticket or Worker exists as a result of this plan.",
        ],
    }
