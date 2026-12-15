#!/usr/bin/env python3
"""Minimal Matt bridge: DSH schedules, Matt's workflow defines the method.

The bridge does not invoke user-only Matt skills and never publishes a spec,
ticket, branch, pull request, merge, or memory write. It produces a plan and
delegates the deterministic Level 0 decision to portfolio admit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Sequence

# Read-only skill CLIs must not leave bytecode caches in the repository, and
# any Python child process started from here inherits the same setting.
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

HERE = Path(__file__).resolve()


def _resolve_code_root() -> Path:
    """Find the Project Control code root explicitly; never guess from the process working directory."""
    configured = os.environ.get("PROJECT_CONTROL_CODE_ROOT")
    candidate = Path(configured).expanduser() if configured else HERE.parents[3]
    required = (
        "policies/matt-workflow.json",
        "skills/portfolio-supervisor/bin/portfolio",
        "skills/portfolio-supervisor/scripts/portfolio.py",
    )
    missing = [name for name in required if not (candidate / name).is_file()]
    if missing:
        source = "PROJECT_CONTROL_CODE_ROOT" if configured else "the installed skill layout"
        raise RuntimeError(
            f"Project Control code root {candidate} from {source} is invalid; "
            f"missing {', '.join(missing)}. Set PROJECT_CONTROL_CODE_ROOT to a read-only Project Control worktree."
        )
    return candidate.resolve()


REPO_ROOT = _resolve_code_root()
DEFAULT_SKILLS_ROOT = Path.home() / ".dsh/skills"
POLICY_PATH = REPO_ROOT / "policies/matt-workflow.json"
PORTFOLIO_BIN = REPO_ROOT / "skills/portfolio-supervisor/bin/portfolio"
KINDS = ("bug", "feature", "ambiguous", "spec", "tickets", "implementation", "review")
ACTIONS = ("read", "write", "pr", "merge", "memory_write")


def _truthy(value: str | None) -> bool:
    return value is not None and value.strip().lower() in {"true", "1", "yes", "on"}


def _frontmatter(text: str) -> dict[str, str]:
    match = re.match(r"^---\n(.*?)\n---", text, re.DOTALL)
    values: dict[str, str] = {}
    if not match:
        return values
    for line in match.group(1).splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_catalog(root: str | Path | None = None) -> dict[str, Any]:
    """Read the local skill catalog without modifying it."""
    if root is None:
        # Test/support override for machines that carry no installed DSH catalog (CI, a
        # fresh contributor checkout). Production always leaves MATT_SKILLS_ROOT unset
        # and reads the operator's ~/.dsh/skills.
        root = os.environ.get("MATT_SKILLS_ROOT") or DEFAULT_SKILLS_ROOT
    skills_root = Path(root).expanduser()
    skills: list[dict[str, Any]] = []
    ignored: list[str] = []
    for skill_md in sorted(skills_root.glob("*/SKILL.md")):
        try:
            text = skill_md.read_text(encoding="utf-8")
        except OSError as error:
            ignored.append(f"{skill_md}: {error}")
            continue
        data = _frontmatter(text)
        name = data.get("name") or skill_md.parent.name
        if not data.get("name") or not data.get("description"):
            ignored.append(f"{skill_md}: missing name/description")
            continue
        disable_model = _truthy(data.get("disable-model-invocation"))
        user_flag = data.get("user-invocable")
        model_invocable = not disable_model
        user_invocable = user_flag is None or _truthy(user_flag)
        skills.append(
            {
                "name": name,
                "directory": skill_md.parent.name,
                "path": str(skill_md),
                "sha256": _sha(text),
                "model_invocable": model_invocable,
                "user_invocable": user_invocable,
                "disable_model_invocation": disable_model,
                "description": data.get("description", ""),
            }
        )
    names = [skill["name"] for skill in skills]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    manifest = _sha("\n".join(f"{skill['name']}:{skill['sha256']}" for skill in sorted(skills, key=lambda item: item["name"])))
    return {
        "root": str(skills_root),
        "count": len(skills),
        "skills": skills,
        "duplicates": duplicates,
        "ignored": ignored,
        "manifest_sha256": manifest,
    }


def load_policy() -> dict[str, Any]:
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    if policy.get("version") != 1:
        raise RuntimeError(f"unsupported Matt workflow policy: {POLICY_PATH}")
    if policy.get("mode") != "A":
        raise RuntimeError("M2 only supports mode A (DSH schedules, Matt implements)")
    return policy


def _skill_index(catalog: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {skill["name"]: skill for skill in catalog["skills"]}


def _step(
    step_id: str,
    owner: str,
    *,
    skill: str | None = None,
    skills: dict[str, dict[str, Any]],
    outputs: list[str] | None = None,
    note: str = "",
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": step_id,
        "owner": owner,
        "skill": skill,
        "outputs": outputs or [],
        "note": note,
        "human_checkpoint": owner == "HUMAN",
    }
    if skill:
        found = skills.get(skill)
        entry["skill_sha256"] = found["sha256"] if found else None
        entry["invocation"] = (
            "HUMAN_ONLY"
            if found and not found["model_invocable"]
            else "MODEL_ALLOWED"
            if found
            else "UNKNOWN"
        )
    else:
        entry["skill_sha256"] = None
        entry["invocation"] = "BRIDGE_OWNED"
    return entry


def _steps_for(kind: str, skills: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = [
        _step(
            "bridge.intake",
            "BRIDGE",
            skills=skills,
            outputs=["task brief", "scope", "context pointers"],
            note="Read-only intake; no code, no publish.",
        )
    ]
    if kind in {"feature", "ambiguous"}:
        steps.append(
            _step(
                "human.ask-matt",
                "HUMAN",
                skill="ask-matt",
                skills=skills,
                outputs=["selected method"],
                note="User-only skill; the human decides whether the full flow applies.",
            )
        )
        steps.append(
            _step(
                "human.grill-or-wayfinder",
                "HUMAN",
                skill="wayfinder" if kind == "ambiguous" else "grill-with-docs",
                skills=skills,
                outputs=["decisions or map"],
                note="User-only skill; do not substitute a model-generated interview.",
            )
        )
        steps.append(
            _step(
                "bridge.spec-draft",
                "BRIDGE",
                skills=skills,
                outputs=["local spec draft"],
                note="Draft only; does not publish to the issue tracker.",
            )
        )
        steps.append(
            _step(
                "human.to-spec",
                "HUMAN",
                skill="to-spec",
                skills=skills,
                outputs=["published spec"],
                note="User-only skill; publishing is a human checkpoint.",
            )
        )
        steps.append(
            _step(
                "human.to-tickets",
                "HUMAN",
                skill="to-tickets",
                skills=skills,
                outputs=["engineering tickets"],
                note="User-only skill; issue creation is a human checkpoint.",
            )
        )
        steps.append(
            _step(
                "human.implement",
                "HUMAN",
                skill="implement",
                skills=skills,
                outputs=["code changes", "tests"],
                note="User-only skill; the Worker cannot invoke it as a model.",
            )
        )
        steps.append(
            _step(
                "bridge.verify",
                "BRIDGE",
                skills=skills,
                outputs=["test evidence", "diff review context"],
                note="Read-only verification adapter; does not commit or push.",
            )
        )
        steps.append(
            _step(
                "human.code-review",
                "HUMAN",
                skill="code-review",
                skills=skills,
                outputs=["review findings"],
                note="Model-invocable, but the bridge keeps final review as a human checkpoint before a PR.",
            )
        )
    elif kind == "bug":
        steps.append(
            _step(
                "human.ask-matt",
                "HUMAN",
                skill="ask-matt",
                skills=skills,
                outputs=["method decision"],
                note="Optional for a small, bounded bug; the human decides.",
            )
        )
        steps.append(
            _step(
                "human.implement",
                "HUMAN",
                skill="implement",
                skills=skills,
                outputs=["fix", "tests"],
                note="Simple bugs may go straight to implementation.",
            )
        )
        steps.append(
            _step(
                "bridge.verify",
                "BRIDGE",
                skills=skills,
                outputs=["test evidence"],
                note="Read-only verification adapter.",
            )
        )
        steps.append(
            _step(
                "human.code-review",
                "HUMAN",
                skill="code-review",
                skills=skills,
                outputs=["review findings"],
                note="User-only skill.",
            )
        )
    elif kind == "spec":
        steps += [
            _step("bridge.spec-draft", "BRIDGE", skills=skills, outputs=["local spec draft"]),
            _step("human.to-spec", "HUMAN", skill="to-spec", skills=skills, outputs=["published spec"]),
        ]
    elif kind == "tickets":
        steps += [
            _step("bridge.ticket-draft", "BRIDGE", skills=skills, outputs=["local ticket draft"]),
            _step("human.to-tickets", "HUMAN", skill="to-tickets", skills=skills, outputs=["engineering tickets"]),
        ]
    elif kind == "implementation":
        steps += [
            _step("human.implement", "HUMAN", skill="implement", skills=skills, outputs=["code changes", "tests"]),
            _step("bridge.verify", "BRIDGE", skills=skills, outputs=["test evidence"]),
            _step("human.code-review", "HUMAN", skill="code-review", skills=skills, outputs=["review findings"]),
        ]
    elif kind == "review":
        steps += [
            _step("bridge.review-prep", "BRIDGE", skills=skills, outputs=["diff context", "test evidence"]),
            _step("human.code-review", "HUMAN", skill="code-review", skills=skills, outputs=["review findings"]),
        ]
    return steps


def run_admission(
    repository: str,
    action: str,
    *,
    project: str | None = None,
    control_repo: str | None = None,
) -> dict[str, Any]:
    """Ask the deterministic Level 0 gate; never decide admission in prose."""
    if not PORTFOLIO_BIN.exists():
        return {"allowed": False, "reasons": ["ADMISSION_UNAVAILABLE"], "detail": str(PORTFOLIO_BIN)}
    command = [str(PORTFOLIO_BIN), "admit", "--repository", repository, "--action", action, "--format", "json"]
    if project:
        command += ["--project", project]
    if control_repo:
        command += ["--control-repo", control_repo]
    result = subprocess.run(command, cwd=str(REPO_ROOT), capture_output=True, text=True)
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {
            "allowed": False,
            "reasons": ["ADMISSION_ERROR"],
            "detail": (result.stderr or result.stdout).strip()[:500],
        }
    payload["exit_code"] = result.returncode
    return payload


def build_plan(
    *,
    kind: str,
    task: str,
    repository: str,
    action: str,
    project: str | None = None,
    mode: str = "A",
    skills_root: str | None = None,
    control_repo: str | None = None,
) -> dict[str, Any]:
    policy = load_policy()
    catalog = load_catalog(skills_root)
    skills = _skill_index(catalog)
    if mode != "A":
        return {
            "ok": False,
            "allowed": False,
            "mode": mode,
            "reasons": ["MODE_B_NOT_APPROVED"],
            "detail": "M2 only supports DSH-schedules/Matt-implements (mode A).",
        }
    if action not in ACTIONS:
        raise ValueError(f"unknown action: {action}")

    steps = _steps_for(kind, skills)
    used_skills = sorted({step["skill"] for step in steps if step.get("skill")})
    provenance = [
        {
            "name": name,
            "sha256": skills.get(name, {}).get("sha256"),
            "model_invocable": skills.get(name, {}).get("model_invocable"),
            "user_invocable": skills.get(name, {}).get("user_invocable"),
        }
        for name in used_skills
    ]
    gate = run_admission(repository, action, project=project, control_repo=control_repo)
    forbidden = set(policy.get("forbidden", []))
    checks = {
        "mode_a": mode == "A",
        "no_implement_spec": "implement-spec" not in used_skills,
        "all_user_only_steps_are_human": all(
            step["owner"] == "HUMAN" for step in steps if step["invocation"] == "HUMAN_ONLY"
        ),
        "no_spoofing": True,
        "admission_allowed": bool(gate.get("allowed")),
    }
    reasons = list(gate.get("reasons", []))
    if "mode_b" in forbidden and mode != "A":
        reasons.append("MODE_B_NOT_APPROVED")
    if not checks["no_implement_spec"]:
        reasons.append("IMPLEMENT_SPEC_NOT_APPROVED")
    if not checks["all_user_only_steps_are_human"]:
        reasons.append("USER_ONLY_SKILL_ASSIGNED_TO_BRIDGE")

    return {
        "ok": not reasons,
        "allowed": not reasons,
        "kind": kind,
        "task": task,
        "repository": repository,
        "action": action,
        "project": project,
        "mode": mode,
        "policy_version": policy.get("version"),
        "upstream": policy.get("upstream"),
        "catalog": {
            "root": catalog["root"],
            "count": catalog["count"],
            "manifest_sha256": catalog["manifest_sha256"],
            "duplicates": catalog["duplicates"],
        },
        "gate": gate,
        "checks": checks,
        "reasons": reasons,
        "steps": steps,
        "provenance": provenance,
        "human_checkpoints": [step["id"] for step in steps if step["human_checkpoint"]],
        "next_action": (
            "Review the plan and have a human invoke the user-only steps."
            if not reasons
            else "Do not execute; resolve the admission/authorization reasons first."
        ),
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }


def build_simulation(
    *,
    kind: str,
    requirement: str,
    repository: str,
    project: str | None = None,
    skills_root: str | None = None,
    control_repo: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic, no-side-effect simulated spec/ticket flow.

    This is not an execution and not a publication. It never calls a Matt skill,
    creates a GitHub object, writes a file, or starts a Worker.
    """
    plan = build_plan(
        kind=kind,
        task=requirement,
        repository=repository,
        action="read",
        project=project,
        mode="A",
        skills_root=skills_root,
        control_repo=control_repo,
    )
    if not plan.get("allowed"):
        return {
            "ok": False,
            "mode": "SIMULATION",
            "side_effects": False,
            "published": False,
            "reasons": plan.get("reasons", []),
            "gate": plan.get("gate"),
            "note": "Simulation blocked before any draft; nothing was created.",
        }

    required_skills = [item["name"] for item in plan["provenance"]]
    spec = {
        "title": f"Simulated: {requirement[:100]}",
        "status": "draft_local_only",
        "problem": requirement,
        "scope": [
            "Demonstrate the DSH-scheduled / Matt-method workflow",
            "Keep all work local and read-only",
            "Identify human checkpoints before any real task",
        ],
        "non_goals": [
            "No GitHub Issue or pull request",
            "No production code change",
            "No model invocation of a user-only Matt skill",
        ],
        "acceptance_criteria": [
            "The plan is mode A and the gate allows read",
            "The simulated spec and tickets are marked unpublished",
            "The user-only steps remain human checkpoints",
        ],
    }
    tickets = [
        {
            "id": "SIM-01",
            "title": "Capture the requirement and current state",
            "blocked_by": [],
            "owner": "BRIDGE",
            "status": "simulated",
            "publish": False,
        },
        {
            "id": "SIM-02",
            "title": "Draft the spec and ticket split",
            "blocked_by": ["SIM-01"],
            "owner": "BRIDGE",
            "status": "simulated",
            "publish": False,
        },
        {
            "id": "SIM-03",
            "title": "Human review and authorization",
            "blocked_by": ["SIM-02"],
            "owner": "HUMAN",
            "status": "simulated",
            "publish": False,
        },
    ]
    return {
        "ok": True,
        "mode": "SIMULATION",
        "side_effects": False,
        "published": False,
        "kind": kind,
        "requirement": requirement,
        "repository": repository,
        "project": project,
        "gate": plan["gate"],
        "required_skills": required_skills,
        "plan_steps": plan["steps"],
        "human_checkpoints": plan["human_checkpoints"],
        "simulated_spec": spec,
        "simulated_tickets": tickets,
        "note": "Local JSON only. No GitHub object, file, Worker, or memory write was created.",
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }



# ---------------------------------------------------------------------------
# M4-A: Goal -> Spec -> engineering Issues -> DSH Ticket mapping
#
# This is a planning adapter, not a second task database and not a publisher.
# It reads one project, one repository, and the installed Matt skill metadata.
# The human/model supplies a draft plan; the adapter validates it and refuses
# to turn it into a GitHub object or a DSH Ticket.
# ---------------------------------------------------------------------------

M4A_PLAN_VERSION = "m4a-plan-v1"
M4A_BRANCH_TEMPLATE = "agent/{ticket_short_name}"
M4A_SPEC_SECTIONS = (
    "problem",
    "solution",
    "user_stories",
    "implementation_decisions",
    "testing_decisions",
    "out_of_scope",
    "further_notes",
)
M4A_REQUIRED_MATT_SKILLS = (
    "ask-matt",
    "grill-with-docs",
    "to-spec",
    "to-tickets",
    "implement",
    "tdd",
    "code-review",
    "pr",
)
M4A_HUMAN_APPROVAL = (
    "approve the goal and scope",
    "approve the final spec",
    "approve the engineering issue split",
    "authorize any GitHub Issue creation",
    "authorize any DSH Ticket / Worker execution",
    "review and merge any PR",
)


class PlanningError(ValueError):
    """A planning input cannot be trusted enough to produce a plan."""


def resolve_ticket_branch(template: str, ticket_short_name: str) -> str:
    """Resolve the host branch contract without creating a branch.

    The planner stores only the template and intent. After the DSH Ticket
    exists, the host-provided short name fills the template; arbitrary
    ``agent/*`` names are not valid Ticket branches.
    """
    if template != M4A_BRANCH_TEMPLATE:
        raise PlanningError("TICKET_BRANCH_TEMPLATE_INVALID")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", ticket_short_name):
        raise PlanningError("TICKET_SHORT_NAME_INVALID")
    return f"agent/{ticket_short_name}"


def _normalize_repository(value: str) -> str:
    text = value.strip().rstrip("/")
    if "github.com/" in text:
        text = text.split("github.com/", 1)[1]
    if text.endswith(".git"):
        text = text[:-4]
    return text.casefold()


def _normalize_title(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", value.casefold()).strip()


def _read_planning_source(path: Path, kind: str) -> dict[str, Any]:
    if not path.exists():
        return {"kind": kind, "path": str(path), "exists": False, "sha256": None, "bytes": 0}
    if not path.is_file():
        raise PlanningError(f"{kind} source is not a regular file: {path}")
    raw = path.read_bytes()
    truncated = len(raw) > 64 * 1024
    text = raw[: 64 * 1024].decode("utf-8", errors="replace")
    headings = [line.lstrip("#").strip() for line in text.splitlines() if line.startswith("#")][:30]
    return {
        "kind": kind,
        "path": str(path),
        "exists": True,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "truncated": truncated,
        "headings": headings,
    }


def _load_planning_project(
    project_id: str,
    *,
    control_repo: str | None,
    project_json: str | None,
    portfolio_config: str | None,
) -> dict[str, Any]:
    if project_json:
        path = Path(project_json).expanduser()
        try:
            project = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise PlanningError(f"cannot read project fixture {path}: {error}") from error
        if not isinstance(project, dict):
            raise PlanningError(f"project fixture {path} is not a JSON object")
        project.setdefault("project_record", str(path))
        project.setdefault("project_id", project_id)
        project["_project_source"] = "fixture"
        return project

    command = [str(PORTFOLIO_BIN), "project", project_id, "--format", "json"]
    if control_repo:
        command += ["--control-repo", control_repo]
    if portfolio_config:
        command += ["--config", portfolio_config]
    result = subprocess.run(command, cwd=str(REPO_ROOT), capture_output=True, text=True)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[:500]
        raise PlanningError(f"PROJECT_NOT_FOUND: {project_id}: {detail}")
    try:
        project = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise PlanningError(f"PORTFOLIO_PROJECT_INVALID: {project_id}: {error}") from error
    if not isinstance(project, dict):
        raise PlanningError(f"PORTFOLIO_PROJECT_INVALID: {project_id}: not an object")
    project["_project_source"] = "portfolio"
    return project


def _planning_project_checks(project: dict[str, Any], repository: str) -> list[str]:
    reasons: list[str] = []
    states = project.get("states") or {}
    state = states.get("portfolio")
    if state != "ACTIVE":
        reasons.append(f"PROJECT_STATE_{state or 'UNKNOWN'}")
    if not states.get("portfolio_valid"):
        reasons.append("PROJECT_PORTFOLIO_STATE_INVALID")
    verification = (project.get("verification") or {}).get("status")
    if verification in {"CONFLICT", "NOT_ACCESSIBLE"}:
        reasons.append(f"PROJECT_VERIFICATION_{verification}")
    workspace = project.get("workspace") or {}
    if workspace.get("access") != "ACCESSIBLE":
        reasons.append(f"PROJECT_WORKSPACE_{workspace.get('access') or 'UNKNOWN'}")
    canonical = project.get("canonical_repository")
    if not canonical or _normalize_repository(str(canonical)) != _normalize_repository(repository):
        reasons.append("PROJECT_REPOSITORY_MISMATCH")
    return reasons


def _source_root(project: dict[str, Any], repo_path: str | None) -> Path:
    raw = repo_path or (project.get("workspace") or {}).get("path")
    if not raw:
        raise PlanningError("REPO_PATH_REQUIRED: pass --repo-path or record an accessible workspace")
    root = Path(raw).expanduser().resolve()
    if not root.is_dir():
        raise PlanningError(f"REPO_PATH_NOT_ACCESSIBLE: {root}")
    return root


def _planning_sources(root: Path, source_paths: list[str] | None = None) -> list[dict[str, Any]]:
    root = root.resolve()
    sources: list[dict[str, Any]] = []
    seen: set[str] = set()
    for source in [
        _read_planning_source(root / ".agent/CURRENT.md", "current"),
        _read_planning_source(root / ".agent/RELAY.md", "relay"),
        _read_planning_source(root / "AGENTS.md", "agents"),
        _read_planning_source(root / "README.md", "readme"),
    ]:
        if source["path"] not in seen:
            sources.append(source)
            seen.add(source["path"])
    for raw in (source_paths or [])[:8]:
        relative = Path(raw)
        if relative.is_absolute():
            raise PlanningError(f"SOURCE_PATH_OUTSIDE_REPO: {raw}")
        candidate = (root / relative).resolve()
        try:
            candidate.relative_to(root)
        except ValueError as error:
            raise PlanningError(f"SOURCE_PATH_OUTSIDE_REPO: {raw}") from error
        if not candidate.is_file():
            raise PlanningError(f"SOURCE_PATH_NOT_FOUND: {raw}")
        source = _read_planning_source(candidate, f"source:{relative.as_posix()}")
        if source["path"] not in seen:
            sources.append(source)
            seen.add(source["path"])
    return sources


def _clarification_questions(sources: list[dict[str, Any]]) -> list[dict[str, str]]:
    missing = {source["kind"] for source in sources if not source["exists"]}
    questions = [
        {
            "id": "outcome",
            "question": "What is the smallest user-visible outcome, and who receives it?",
            "reason": "Matt's spec starts from the user's problem, not an implementation list.",
        },
        {
            "id": "seam",
            "question": "Which existing public seam should the first TDD slice test?",
            "reason": "Matt's TDD flow tests at pre-agreed seams, not private helpers.",
        },
        {
            "id": "non-goals",
            "question": "What is explicitly out of scope for this feature?",
            "reason": "The plan must prevent scope expansion before ticket creation.",
        },
        {
            "id": "dedupe",
            "question": "Which existing spec or Issue does this supersede, if any?",
            "reason": "GitHub is the authority for prior specs and Issues; duplicates must be checked before drafting.",
        },
    ]
    if "current" in missing:
        questions.append({
            "id": "current",
            "question": "The repository has no .agent/CURRENT.md; what is the actual resume pointer?",
            "reason": "Project Control state is a pointer, not a substitute for business CURRENT.",
        })
    if "relay" in missing:
        questions.append({
            "id": "relay",
            "question": "The repository has no .agent/RELAY.md; which handoff and sync facts apply?",
            "reason": "A planning run may not invent cross-environment state.",
        })
    return questions


def _matt_evidence(skills_root: str | None) -> dict[str, Any]:
    catalog = load_catalog(skills_root)
    policy = load_policy()
    index = _skill_index(catalog)
    errors: list[str] = []
    missing = [name for name in M4A_REQUIRED_MATT_SKILLS if name not in index]
    if missing:
        errors.append("MATT_SKILL_MISSING: " + ", ".join(missing))
    if policy.get("mode") != "A":
        errors.append("MATT_MODE_NOT_A")
    human_only = [name for name in policy.get("human_only_skills", []) if name in index]
    wrongly_model = [name for name in human_only if index[name].get("model_invocable")]
    if wrongly_model:
        errors.append("USER_ONLY_SKILL_MODEL_INVOCABLE: " + ", ".join(wrongly_model))
    if "implement-spec" in index and index["implement-spec"].get("model_invocable"):
        errors.append("IMPLEMENT_SPEC_MODEL_INVOCABLE")
    spec_sections: list[str] = []
    if "to-spec" in index:
        try:
            spec_text = Path(index["to-spec"]["path"]).read_text(encoding="utf-8")
            spec_sections = [line[3:].strip() for line in spec_text.splitlines() if line.startswith("## ")]
        except OSError:
            pass
    provenance = [
        {
            "name": name,
            "sha256": index[name]["sha256"],
            "model_invocable": index[name]["model_invocable"],
            "user_invocable": index[name]["user_invocable"],
        }
        for name in M4A_REQUIRED_MATT_SKILLS
        if name in index
    ]
    return {
        "mode": "A",
        "catalog_root": catalog["root"],
        "catalog_count": catalog["count"],
        "manifest_sha256": catalog["manifest_sha256"],
        "human_only_skills": human_only,
        "model_invocable_skills": [name for name, skill in index.items() if skill["model_invocable"]],
        "user_only_skills": [name for name, skill in index.items() if not skill["model_invocable"]],
        "spec_template_sections": spec_sections,
        "ticket_rules": [
            "vertical tracer-bullet slices",
            "each ticket declares blocking edges",
            "each ticket is demoable or verifiable on its own",
            "the frontier is worked blockers-first",
        ],
        "tdd_rules": [
            "red before green",
            "one seam, one test, one minimal implementation per cycle",
            "expected values come from an independent source of truth",
        ],
        "code_review_axes": ["Standards", "Spec"],
        "provenance": provenance,
        "errors": errors,
    }


def build_engineering_intake(
    *,
    goal: str,
    project_id: str,
    repository: str,
    control_repo: str | None = None,
    repo_path: str | None = None,
    project_json: str | None = None,
    portfolio_config: str | None = None,
    source_paths: list[str] | None = None,
    skills_root: str | None = None,
) -> dict[str, Any]:
    """Validate one planning target and emit the Matt clarification brief."""
    reasons: list[str] = []
    if not goal.strip():
        reasons.append("GOAL_EMPTY")
    try:
        project = _load_planning_project(
            project_id,
            control_repo=control_repo,
            project_json=project_json,
            portfolio_config=portfolio_config,
        )
    except PlanningError as error:
        return {
            "ok": False,
            "mode": "INTAKE",
            "published": False,
            "writes_performed": False,
            "goal": goal,
            "project": None,
            "repository": repository,
            "reasons": [str(error)],
            "admission": None,
            "sources": [],
            "matt": None,
            "clarification_questions": [],
            "next_action": "Do not draft or execute; resolve the project selection first.",
        }
    reasons.extend(_planning_project_checks(project, repository))
    if project.get("project_id") not in {None, project_id}:
        reasons.append("PROJECT_ID_MISMATCH")
    root: Path | None = None
    sources: list[dict[str, Any]] = []
    if not reasons:
        try:
            root = _source_root(project, repo_path)
            sources = _planning_sources(root, source_paths)
        except PlanningError as error:
            reasons.append(str(error))
            sources = []
    matt = _matt_evidence(skills_root)
    reasons.extend(matt["errors"])
    admission = None
    if not reasons:
        planning_admission = project.get("planning_admission")
        if isinstance(planning_admission, dict):
            # A fixture may carry an explicit, read-only Pilot admission. It is
            # not a Portfolio observation and never authorizes writes.
            if project.get("_project_source") != "fixture":
                reasons.append("ADMISSION_OVERRIDE_NOT_ALLOWED")
            elif planning_admission.get("allowed") is not True:
                reasons.append("ADMISSION_DENIED")
            elif str(planning_admission.get("action", "")) != "read":
                reasons.append("ADMISSION_ACTION_NOT_READ")
            elif _normalize_repository(str(planning_admission.get("repository", ""))) != _normalize_repository(repository):
                reasons.append("ADMISSION_REPOSITORY_MISMATCH")
            elif not str(planning_admission.get("source", "")).strip():
                reasons.append("ADMISSION_SOURCE_MISSING")
            else:
                admission = {
                    "allowed": True,
                    "action": "read",
                    "repository": repository,
                    "project_id": project_id,
                    "level": planning_admission.get("level", 0),
                    "source": planning_admission.get("source"),
                    "local_fixture": True,
                }
        else:
            admission_project = project_id if project.get("_project_source") == "portfolio" else None
            admission = run_admission(
                repository,
                "read",
                project=admission_project,
                control_repo=control_repo,
            )
            if not admission.get("allowed"):
                reasons.extend(admission.get("reasons", []) or ["ADMISSION_DENIED"])
    ok = not reasons
    project_view = {
        "id": project.get("project_id", project_id),
        "repository": project.get("canonical_repository"),
        "record": project.get("project_record"),
        "portfolio_state": (project.get("states") or {}).get("portfolio"),
        "verification": (project.get("verification") or {}).get("status"),
        "workspace_path": (project.get("workspace") or {}).get("path"),
        "current": project.get("current"),
        "source": project.get("_project_source", "portfolio"),
    }
    return {
        "ok": ok,
        "mode": "INTAKE",
        "plan_version": M4A_PLAN_VERSION,
        "published": False,
        "writes_performed": False,
        "goal": goal,
        "project": project_view,
        "repository": repository,
        "repo_path": str(root) if root else None,
        "admission": admission,
        "sources": sources,
        "matt": matt,
        "clarification_questions": _clarification_questions(sources),
        "reasons": reasons,
        "authority": {
            "spec": "GitHub (future, after human approval)",
            "engineering_issues": "GitHub (future, after human approval)",
            "dsh_ticket": "execution only; not a second issue tracker",
            "project_control": "pointers and status only; no issue/spec copy",
            "second_task_database": False,
        },
        "next_action": (
            "Answer the clarification questions, then submit a local draft plan for validation."
            if ok
            else "Do not draft or execute; resolve the project/admission/Matt reasons first."
        ),
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }


def _load_existing_issues(path: str | None) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not path:
        return None, "DUPLICATE_CHECK_UNAVAILABLE"
    source = Path(path).expanduser()
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return None, f"EXISTING_ISSUES_INVALID: {error}"
    rows = data.get("issues") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        return None, "EXISTING_ISSUES_INVALID: expected a list"
    for row in rows:
        if not isinstance(row, dict) or not str(row.get("title", "")).strip():
            return None, "EXISTING_ISSUES_INVALID: each issue needs a title"
    return rows, None


def _load_existing_pulls(path: str | None) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not path:
        return None, None
    source = Path(path).expanduser()
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return None, f"EXISTING_PULLS_INVALID: {error}"
    rows = data.get("pull_requests") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        return None, "EXISTING_PULLS_INVALID: expected a list"
    for row in rows:
        if not isinstance(row, dict) or not str(row.get("title", "")).strip():
            return None, "EXISTING_PULLS_INVALID: each pull request needs a title"
    return rows, None


def _topological_order(issues: list[dict[str, Any]]) -> tuple[list[str], str | None]:
    ids = [str(issue.get("id", "")) for issue in issues]
    blockers = {str(issue.get("id", "")): {str(item) for item in issue.get("blocked_by", [])} for issue in issues}
    remaining = set(ids)
    ordered: list[str] = []
    while remaining:
        ready = [issue_id for issue_id in ids if issue_id in remaining and not (blockers[issue_id] & remaining)]
        if not ready:
            return [], "DEPENDENCY_CYCLE"
        ordered.extend(ready)
        remaining.difference_update(ready)
    return ordered, None


def validate_engineering_plan(
    plan: dict[str, Any],
    intake: dict[str, Any],
    *,
    existing_issues: list[dict[str, Any]] | None,
    existing_pulls: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate a local draft; never publish or execute it."""
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(plan, dict):
        return {"ok": False, "errors": ["PLAN_NOT_OBJECT"], "warnings": []}
    for key in ("goal", "project_id", "repository", "spec", "issues"):
        if key not in plan:
            errors.append(f"MISSING_FIELD_{key.upper()}")
    if plan.get("goal") != intake.get("goal"):
        errors.append("GOAL_MISMATCH")
    if plan.get("project_id") != (intake.get("project") or {}).get("id"):
        errors.append("PROJECT_ID_MISMATCH")
    if _normalize_repository(str(plan.get("repository", ""))) != _normalize_repository(str(intake.get("repository", ""))):
        errors.append("REPOSITORY_MISMATCH")
    if plan.get("published") or plan.get("writes_performed"):
        errors.append("PLAN_CLAIMS_SIDE_EFFECTS")
    spec = plan.get("spec") or {}
    if not isinstance(spec, dict):
        errors.append("SPEC_NOT_OBJECT")
        spec = {}
    for section in M4A_SPEC_SECTIONS:
        value = spec.get(section)
        if value is None or value == "" or value == []:
            errors.append(f"SPEC_SECTION_{section.upper()}_MISSING")
    stories = spec.get("user_stories") or []
    if not isinstance(stories, list) or not stories:
        errors.append("SPEC_USER_STORIES_MISSING")
    else:
        for index, story in enumerate(stories, 1):
            if not re.search(r"\bAs an?\b.+\bI want\b.+\bso that\b", str(story), re.IGNORECASE):
                errors.append(f"USER_STORY_{index}_NOT_MATT_FORMAT")
    issues = plan.get("issues") or []
    if not isinstance(issues, list) or not issues:
        errors.append("ISSUES_MISSING")
        issues = []
    ids = [str(item.get("id", "")).strip() for item in issues if isinstance(item, dict)]
    if any(not issue_id for issue_id in ids):
        errors.append("ISSUE_ID_MISSING")
    if len(ids) != len(set(ids)):
        errors.append("ISSUE_ID_DUPLICATE")
    titles = [str(item.get("title", "")).strip() for item in issues if isinstance(item, dict)]
    if any(not title for title in titles):
        errors.append("ISSUE_TITLE_MISSING")
    if len(titles) != len(set(titles)):
        errors.append("ISSUE_TITLE_DUPLICATE")
    known_spec_refs = set(M4A_SPEC_SECTIONS)
    known_source_refs = {str(source.get("kind")) for source in (intake.get("sources") or [])}
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        issue_id = str(issue.get("id", "?"))
        for field in ("what_to_build", "acceptance_criteria", "blocked_by", "spec_refs", "testing", "dsh_ticket"):
            if field not in issue or issue[field] is None or issue[field] == "":
                errors.append(f"ISSUE_{issue_id}_{field.upper()}_MISSING")
            elif field != "blocked_by" and issue[field] == []:
                errors.append(f"ISSUE_{issue_id}_{field.upper()}_MISSING")
        if "blocked_by" in issue and not isinstance(issue["blocked_by"], list):
            errors.append(f"ISSUE_{issue_id}_BLOCKED_BY_NOT_LIST")
        if "testing" in issue and not isinstance(issue["testing"], list):
            errors.append(f"ISSUE_{issue_id}_TESTING_NOT_LIST")
        criteria = issue.get("acceptance_criteria")
        if not isinstance(criteria, list) or not criteria:
            errors.append(f"ISSUE_{issue_id}_ACCEPTANCE_CRITERIA_MISSING")
        refs = issue.get("spec_refs") or []
        if not isinstance(refs, list) or any(ref not in known_spec_refs for ref in refs):
            errors.append(f"ISSUE_{issue_id}_SPEC_REFS_INVALID")
        source_refs = issue.get("source_refs")
        if not isinstance(source_refs, list) or not source_refs or not all(isinstance(ref, str) for ref in source_refs):
            errors.append(f"ISSUE_{issue_id}_SOURCE_REFS_MISSING")
        elif any(ref not in known_source_refs for ref in source_refs):
            errors.append(f"ISSUE_{issue_id}_SOURCE_REFS_UNKNOWN")
        ticket = issue.get("dsh_ticket") or {}
        if not isinstance(ticket, dict):
            errors.append(f"ISSUE_{issue_id}_TICKET_NOT_OBJECT")
        else:
            if not str(ticket.get("title", "")).strip():
                errors.append(f"ISSUE_{issue_id}_TICKET_TITLE_MISSING")
            branch_template = str(ticket.get("branch_template", "")).strip()
            if not branch_template:
                errors.append(f"ISSUE_{issue_id}_TICKET_BRANCH_TEMPLATE_MISSING")
            elif branch_template != M4A_BRANCH_TEMPLATE:
                errors.append(f"ISSUE_{issue_id}_TICKET_BRANCH_TEMPLATE_INVALID")
            if str(ticket.get("branch", "")).strip():
                errors.append(f"ISSUE_{issue_id}_TICKET_BRANCH_FIXED")
            if not str(ticket.get("branch_intent", "")).strip():
                errors.append(f"ISSUE_{issue_id}_TICKET_BRANCH_INTENT_MISSING")
            if ticket.get("worker") not in {"one", "single", "1"}:
                errors.append(f"ISSUE_{issue_id}_TICKET_WORKER_NOT_ONE")
        blockers = issue.get("blocked_by") or []
        if isinstance(blockers, list):
            for blocker in blockers:
                if str(blocker) not in ids:
                    errors.append(f"ISSUE_{issue_id}_BLOCKER_UNKNOWN")
    order, cycle = _topological_order([item for item in issues if isinstance(item, dict)])
    if cycle:
        errors.append(cycle)
    existing_titles = {_normalize_title(str(item.get("title", ""))) for item in (existing_issues or [])}
    duplicate_titles: list[str] = []
    for title in titles:
        if _normalize_title(title) in existing_titles:
            duplicate_titles.append(title)
    if duplicate_titles:
        errors.append("DUPLICATE_EXISTING_ISSUE")
    if existing_issues is None:
        errors.append("DUPLICATE_CHECK_UNAVAILABLE")
    existing_pull_titles = {_normalize_title(str(item.get("title", ""))) for item in (existing_pulls or [])}
    duplicate_pulls = [title for title in titles if _normalize_title(title) in existing_pull_titles]
    if duplicate_pulls:
        errors.append("DUPLICATE_EXISTING_PULL_REQUEST")
    forbidden_invocations = []
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        skills = issue.get("skills", [])
        if not isinstance(skills, list):
            errors.append(f"ISSUE_{issue.get('id', '?')}_SKILLS_NOT_LIST")
            continue
        for skill in skills:
            if skill in (intake.get("matt") or {}).get("user_only_skills", []):
                forbidden_invocations.append(str(skill))
    if forbidden_invocations:
        errors.append("USER_ONLY_SKILL_IN_PLAN")
    ticket_mapping = []
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        ticket = issue.get("dsh_ticket") or {}
        ticket_mapping.append({
            "issue_id": issue.get("id"),
            "issue_title": issue.get("title"),
            "dsh_ticket": ticket,
            "branch_template": ticket.get("branch_template"),
            "branch_intent": ticket.get("branch_intent"),
            "branch_resolution": "DSH_SUPERAGENT_NAME/ticket-shortName",
            "one_issue_one_ticket": True,
            "execution_authority": "DSH",
            "issue_authority": "GitHub",
        })
    return {
        "ok": not errors,
        "errors": sorted(set(errors)),
        "warnings": warnings,
        "execution_order": order if not cycle else [],
        "duplicate_titles": duplicate_titles,
        "duplicate_pull_titles": duplicate_pulls,
        "ticket_mapping": ticket_mapping,
        "checked_issue_count": len(existing_issues or []),
        "checked_pull_count": len(existing_pulls or []),
    }


def build_engineering_plan(
    *,
    goal: str,
    project_id: str,
    repository: str,
    plan_path: str,
    control_repo: str | None = None,
    repo_path: str | None = None,
    project_json: str | None = None,
    portfolio_config: str | None = None,
    existing_issues_path: str | None = None,
    existing_pulls_path: str | None = None,
    source_paths: list[str] | None = None,
    skills_root: str | None = None,
) -> dict[str, Any]:
    intake = build_engineering_intake(
        goal=goal,
        project_id=project_id,
        repository=repository,
        control_repo=control_repo,
        repo_path=repo_path,
        project_json=project_json,
        portfolio_config=portfolio_config,
        source_paths=source_paths,
        skills_root=skills_root,
    )
    if not intake.get("ok"):
        return {**intake, "mode": "PLAN", "validation": {"ok": False, "errors": intake.get("reasons", [])}}
    try:
        plan = json.loads(Path(plan_path).expanduser().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return {**intake, "mode": "PLAN", "validation": {"ok": False, "errors": [f"PLAN_INVALID: {error}"]}}
    existing, existing_error = _load_existing_issues(existing_issues_path)
    existing_pulls, existing_pull_error = _load_existing_pulls(existing_pulls_path)
    validation = validate_engineering_plan(
        plan, intake, existing_issues=existing, existing_pulls=existing_pulls
    )
    if existing_error:
        validation["errors"] = sorted(set(validation["errors"] + [existing_error]))
        validation["ok"] = False
    if existing_pull_error:
        validation["errors"] = sorted(set(validation["errors"] + [existing_pull_error]))
        validation["ok"] = False
    result = {
        **intake,
        "mode": "PLAN",
        "plan_path": str(Path(plan_path).expanduser()),
        "spec": plan.get("spec"),
        "issues": plan.get("issues"),
        "execution_order": validation.get("execution_order", []),
        "ticket_mapping": validation.get("ticket_mapping", []),
        "duplicate_check": {
            "checked": existing is not None,
            "source": str(Path(existing_issues_path).expanduser()) if existing_issues_path else None,
            "count": len(existing or []),
            "matches": validation.get("duplicate_titles", []),
            "pull_request_checked": existing_pulls is not None,
            "pull_request_count": len(existing_pulls or []),
            "pull_request_matches": validation.get("duplicate_pull_titles", []),
        },
        "validation": validation,
        "published": False,
        "writes_performed": False,
        "human_approval_required": list(M4A_HUMAN_APPROVAL),
        "next_action": (
            "Human review the validated plan; no GitHub Issue, branch, PR, Worker, or DSH Ticket was created."
            if validation.get("ok")
            else "Do not create Issues or Tickets; fix the validation errors first."
        ),
    }
    result["ok"] = bool(intake.get("ok") and validation.get("ok"))
    return result


def _cmd_engineering_plan(args: argparse.Namespace) -> int:
    if args.plan:
        result = build_engineering_plan(
            goal=args.goal,
            project_id=args.project_id,
            repository=args.repository,
            plan_path=args.plan,
            control_repo=args.control_repo,
            repo_path=args.repo_path,
            project_json=args.project_json,
            portfolio_config=args.portfolio_config,
            existing_issues_path=args.existing_issues,
            existing_pulls_path=args.existing_prs,
            source_paths=args.source,
            skills_root=args.skills_root,
        )
    else:
        result = build_engineering_intake(
            goal=args.goal,
            project_id=args.project_id,
            repository=args.repository,
            control_repo=args.control_repo,
            repo_path=args.repo_path,
            project_json=args.project_json,
            portfolio_config=args.portfolio_config,
            source_paths=args.source,
            skills_root=args.skills_root,
        )
    if args.format == "text":
        print(f"{result['mode']} {'OK' if result.get('ok') else 'BLOCKED'} published=False writes_performed=False")
        if result.get("project"):
            print(f"project: {result['project'].get('id')} state={result['project'].get('portfolio_state')}")
        if result.get("validation"):
            for error in result["validation"].get("errors", []):
                print(f"error: {error}")
        for question in result.get("clarification_questions", []):
            print(f"question: {question['question']} ({question['reason']})")
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 2


def _cmd_simulate(args: argparse.Namespace) -> int:
    result = build_simulation(
        kind=args.kind,
        requirement=args.requirement,
        repository=args.repository,
        project=args.project_id,
        skills_root=args.skills_root,
        control_repo=args.control_repo,
    )
    if args.format == "text":
        print(f"SIMULATION {'OK' if result['ok'] else 'BLOCKED'} side_effects=False published=False")
        if result["ok"]:
            print(f"spec: {result['simulated_spec']['title']}")
            for ticket in result["simulated_tickets"]:
                print(f"- {ticket['id']} {ticket['title']} owner={ticket['owner']}")
            print("required skills: " + ", ".join(result["required_skills"]))
        for reason in result.get("reasons", []):
            print(f"reason: {reason}")
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["ok"] else 2


def _cmd_catalog(args: argparse.Namespace) -> int:
    print(json.dumps(load_catalog(args.skills_root), ensure_ascii=False, indent=2))
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    catalog = load_catalog(args.skills_root)
    policy = load_policy()
    print(
        json.dumps(
            {
                "catalog": {
                    "root": catalog["root"],
                    "count": catalog["count"],
                    "manifest_sha256": catalog["manifest_sha256"],
                    "duplicates": catalog["duplicates"],
                    "ignored": catalog["ignored"],
                },
                "policy": policy,
                "mismatch": [
                    skill["name"] for skill in catalog["skills"] if skill["name"] in policy["upstream"].get("mismatch", [])
                ],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_plan(args: argparse.Namespace) -> int:
    plan = build_plan(
        kind=args.kind,
        task=args.task,
        repository=args.repository,
        action=args.action,
        project=args.project_id,
        mode=args.mode,
        skills_root=args.skills_root,
        control_repo=args.control_repo,
    )
    if args.format == "text":
        print(f"PLAN {'ALLOWED' if plan['allowed'] else 'BLOCKED'} kind={plan['kind']} action={plan['action']}")
        for step in plan.get("steps", []):
            print(f"- {step['id']} [{step['owner']}] skill={step.get('skill') or '-'} checkpoint={step['human_checkpoint']}")
        for reason in plan.get("reasons", []):
            print(f"reason: {reason}")
    else:
        print(json.dumps(plan, ensure_ascii=False, indent=2))
    return 0 if plan["allowed"] else 2


def _cmd_gate(args: argparse.Namespace) -> int:
    result = run_admission(
        args.repository,
        args.action,
        project=args.project_id,
        control_repo=args.control_repo,
    )
    if args.format == "text":
        print("ALLOW" if result.get("allowed") else "DENY")
        for reason in result.get("reasons", []):
            print(f"reason: {reason}")
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("allowed") else 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="matt-bridge", description="Minimal Matt workflow bridge for DSH SuperAgent")
    sub = parser.add_subparsers(dest="command", required=True)

    catalog = sub.add_parser("catalog", help="list installed skills and invocation flags")
    catalog.add_argument("--skills-root")
    catalog.set_defaults(func=_cmd_catalog)

    audit = sub.add_parser("audit", help="show catalog and workflow policy summary")
    audit.add_argument("--skills-root")
    audit.set_defaults(func=_cmd_audit)

    plan = sub.add_parser("plan", help="produce a mode-A workflow plan")
    plan.add_argument("--kind", required=True, choices=KINDS)
    plan.add_argument("--task", required=True)
    plan.add_argument("--repository", required=True)
    plan.add_argument("--action", choices=ACTIONS, default="read")
    plan.add_argument("--project", dest="project_id")
    plan.add_argument("--mode", choices=("A", "B"), default="A")
    plan.add_argument("--skills-root")
    plan.add_argument("--control-repo")
    plan.add_argument("--format", choices=("json", "text"), default="json")
    plan.set_defaults(func=_cmd_plan)

    gate = sub.add_parser("gate", help="delegate one action to portfolio admit")
    gate.add_argument("--repository", required=True)
    gate.add_argument("--action", required=True, choices=ACTIONS)
    gate.add_argument("--project", dest="project_id")
    gate.add_argument("--control-repo")
    gate.add_argument("--format", choices=("json", "text"), default="json")
    gate.set_defaults(func=_cmd_gate)

    engineering = sub.add_parser(
        "engineering-plan",
        help="validate a local Goal -> Spec -> engineering Issues -> DSH Ticket draft",
    )
    engineering.add_argument("--goal", required=True)
    engineering.add_argument("--project", dest="project_id", required=True)
    engineering.add_argument("--repository", required=True)
    engineering.add_argument("--control-repo")
    engineering.add_argument("--repo-path")
    engineering.add_argument("--project-json")
    engineering.add_argument("--portfolio-config")
    engineering.add_argument("--existing-issues")
    engineering.add_argument("--existing-prs")
    engineering.add_argument("--source", action="append", default=[])
    engineering.add_argument("--plan")
    engineering.add_argument("--skills-root")
    engineering.add_argument("--format", choices=("json", "text"), default="json")
    engineering.set_defaults(func=_cmd_engineering_plan)

    simulate = sub.add_parser("simulate", help="build a no-side-effect simulated spec/ticket flow")
    simulate.add_argument("--requirement", required=True)
    simulate.add_argument("--kind", choices=KINDS, default="feature")
    simulate.add_argument("--repository", required=True)
    simulate.add_argument("--project", dest="project_id")
    simulate.add_argument("--skills-root")
    simulate.add_argument("--control-repo")
    simulate.add_argument("--format", choices=("json", "text"), default="json")
    simulate.set_defaults(func=_cmd_simulate)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as error:
        print(f"matt-bridge: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
