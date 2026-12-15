"""Plan intake: read a validated plan, derive the dependency order, and state the
contract conflict this round is NOT allowed to paper over.

Two facts drive this module:

1. The dependency order must come from the real validator
   (``matt_bridge.validate_engineering_plan`` -> ``execution_order``), not from a
   reimplementation. This module imports the frozen validator by path and records
   the validator's own output verbatim in the ledger.

2. Declaration order is *not* the order. The validator breaks ties by declaration
   order, so a plan that declares T2 first and still yields ``[T1, T2]`` is the only
   non-circular proof that the edge produced the order. ``control_plan`` builds the
   same plan with ``blocked_by: []`` so the test can show the order flips back.
"""

from __future__ import annotations

import importlib.util
import json
import sys

# Read-only imports of the frozen skills must not leave bytecode in their directories.
sys.dont_write_bytecode = True
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import states
from .util import sha256_bytes, sha256_json, sha256_text


PROJECT_CONTROL_ROOT = Path(__file__).resolve().parents[4]
BRIDGE_PATH = PROJECT_CONTROL_ROOT / "skills/matt-superagent-bridge/scripts/matt_bridge.py"


def _load_bridge():
    if "matt_bridge" in sys.modules:
        return sys.modules["matt_bridge"]
    spec = importlib.util.spec_from_file_location("matt_bridge", BRIDGE_PATH)
    if spec is None or spec.loader is None:  # pragma: no cover
        raise RuntimeError(f"cannot load the frozen validator at {BRIDGE_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["matt_bridge"] = module
    spec.loader.exec_module(module)
    return module


class PlanError(Exception):
    def __init__(self, reason: str, detail: str, *, errors: list[str] | None = None) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail
        self.errors = errors or []


# --- the plan-declared dependency semantics (SPEC-GAP-1) -----------------------------------------------------

DEPENDENCY_SEMANTICS = ("logical", "structural")
DEFAULT_DEPENDENCY_SEMANTICS = "structural"


def dependency_semantics_of(plan: dict[str, Any]) -> str:
    """The top-level plan field, or the default. Never an implicit widening to logical."""
    value = plan.get("dependency_semantics")
    if value is None:
        return DEFAULT_DEPENDENCY_SEMANTICS
    if value not in DEPENDENCY_SEMANTICS:
        raise PlanError("PLAN_DEPENDENCY_SEMANTICS_INVALID",
                        f"plan declares dependency_semantics {value!r}; "
                        f"expected one of {list(DEPENDENCY_SEMANTICS)}")
    return str(value)


@dataclass
class PlanView:
    path: Path
    raw: dict[str, Any]
    sha256: str
    goal: str
    project_id: str
    repository: str
    spec: dict[str, Any]
    issues: list[dict[str, Any]]
    execution_order: list[str]
    declaration_order: list[str]
    validation: dict[str, Any]
    control: dict[str, Any]
    boundary: dict[str, Any]
    # SPEC-GAP-1: the plan-declared dependency semantics; absent means "structural".
    dependency_semantics: str = "structural"
    # SPEC-R5: ticket key -> the existing Issue the frozen plan adopts.
    bindings: dict[str, dict[str, Any]] = field(default_factory=dict)
    issue_bodies: dict[int, str] = field(default_factory=dict)

    def issue_by_id(self, key: str) -> dict[str, Any]:
        for issue in self.issues:
            if str(issue.get("id")) == key:
                return issue
        raise PlanError(states.R_SCOPE_VIOLATION, f"plan has no issue {key!r}")


def _titles_and_sha(issue: dict[str, Any]) -> tuple[str, str]:
    title = str(issue.get("title") or "").strip()
    return title, sha256_text(title)


def boundary_of(plan: dict[str, Any]) -> dict[str, Any]:
    """The declared file and repository boundary: one repository, and the union of the
    paths each issue says it will touch. Used by ``goal authorize`` to freeze the
    boundary in the envelope."""
    repositories = {str(plan.get("repository") or "")}
    files: dict[str, list[str]] = {}
    seen: set[str] = set()
    for issue in plan.get("issues") or []:
        key = str(issue.get("id") or "")
        declared = [str(item) for item in (issue.get("files") or [])]
        files[key] = declared
        seen.update(declared)
    return {
        "repositories": sorted(repositories),
        "files_by_issue": files,
        "files_union": sorted(seen),
        "sha256": sha256_json({"repositories": sorted(repositories), "files_by_issue": files}),
    }


def _normalized_repository(value: Any) -> str:
    text = str(value or "").strip().casefold()
    for prefix in ("https://github.com/", "http://github.com/", "git@github.com:", "github.com/"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    if text.endswith(".git"):
        text = text[:-4]
    text = text.strip("/")
    # A row may carry the Issue URL rather than a bare slug (review round 2, L1).
    for marker in ("/issues/", "/pull/"):
        if marker in text:
            text = text.split(marker, 1)[0]
    return text.strip("/")


def preview(plan_path: str | Path) -> dict[str, Any]:
    """Read the plan and compute the round-authorization bindings, without running intake.

    ``goal init --admission real-act`` must verify the signed round authorization before
    the frozen validator can run: the validator asks the formal Level-0 policy about the
    repository, and that answer is exactly what a round authorization may override for one
    repository. This is the first pass; ``validate`` re-reads the same file and the caller
    compares the two hashes, so a plan swapped in between cannot inherit the verdict.
    """
    path = Path(plan_path).expanduser().resolve()
    try:
        data = path.read_bytes()
        raw = json.loads(data.decode("utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise PlanError(states.R_PLAN_INVALID, f"cannot read the plan: {error}") from error
    if not isinstance(raw, dict):
        raise PlanError(states.R_PLAN_INVALID, "the plan is not a JSON object")
    return {
        "path": str(path),
        "raw": raw,
        "sha256": sha256_bytes(data),
        "goal": str(raw.get("goal") or ""),
        "project_id": str(raw.get("project_id") or ""),
        "repository": str(raw.get("repository") or ""),
        "boundary": boundary_of(raw),
        "dependency_semantics": dependency_semantics_of(raw),
    }


EXISTING_ISSUE_FIELDS = ("number", "title", "body_sha256", "author")


def _row_number(row: dict[str, Any]) -> int | None:
    """A row's number, or None. A malformed row is refused, never raised (review F5)."""
    try:
        value = int(row.get("number"))
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def check_bindings(plan: dict[str, Any], rows: list[dict[str, Any]], *,
                   repository: Any) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]],
                                             list[str], dict[int, str]]:
    """SPEC-R5: adopt Issues that already exist, but only where the frozen plan says so.

    Trust note (review N1): this function checks *facts*, not signatures. An
    ``admission_overlay`` of kind ``round-authorization`` is honoured here only as the
    claim it is; the signature is verified by ``goal.init`` before this is called, and
    ``goal.init`` refuses an overlay without an authorization id and admission hash. A
    caller that reaches this validator directly is already inside the coordinator's
    trust domain, so no second authority is invented here.

    A plan issue may carry ``existing_issue {number,title,body_sha256,author}``. Every field
    is checked against the caller's live ``--existing-issues`` rows: the file must name the
    plan's repository, the number must exist, the title must be identical, the body must hash
    to the frozen value, the author must match, and the Issue must be OPEN. Two plan issues
    may not adopt the same Issue. Unbound Issues keep the frozen validator's own duplicate
    refusal, and an *unbound* Issue that shares a bound title is still a duplicate: adoption
    claims one number, never a title.
    """
    plan_repo = _normalized_repository(plan.get("repository"))
    file_repo = _normalized_repository(repository)
    issues = [item for item in (plan.get("issues") or []) if isinstance(item, dict)]
    rows_by_number: dict[int, dict[str, Any]] = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        number = _row_number(row)
        if number is not None:
            rows_by_number[number] = row
    bindings: dict[str, dict[str, Any]] = {}
    bodies: dict[int, str] = {}
    errors: list[str] = []
    claimed: dict[int, str] = {}
    for issue in issues:
        key = str(issue.get("id") or "")
        binding = issue.get("existing_issue")
        if binding is None:
            continue
        if not isinstance(binding, dict) or [f for f in EXISTING_ISSUE_FIELDS if binding.get(f) in (None, "")]:
            errors.append(f"EXISTING_ISSUE_BINDING_INVALID_{key}")
            continue
        try:
            number = int(binding["number"])
        except (TypeError, ValueError):
            errors.append(f"EXISTING_ISSUE_BINDING_INVALID_{key}")
            continue
        if not file_repo:
            errors.append("EXISTING_ISSUES_REPOSITORY_MISSING")
            continue
        if file_repo != plan_repo:
            errors.append("EXISTING_ISSUE_REPOSITORY_MISMATCH")
            continue
        if number in claimed:
            errors.append(f"EXISTING_ISSUE_ALREADY_BOUND_{number}")
            continue
        claimed[number] = key
        title = str(binding["title"]).strip()
        if str(issue.get("title") or "").strip() != title:
            errors.append(f"EXISTING_ISSUE_TITLE_MISMATCH_{key}")
        row = rows_by_number.get(number)
        if row is None:
            errors.append(f"EXISTING_ISSUE_MISSING_{key}")
            continue
        if str(row.get("title") or "").strip() != title:
            errors.append(f"EXISTING_ISSUE_TITLE_MISMATCH_{key}")
        if sha256_text(str(row.get("body") or "")) != str(binding["body_sha256"]):
            errors.append(f"EXISTING_ISSUE_BODY_MISMATCH_{key}")
        author = row.get("author")
        if isinstance(author, dict):
            author = author.get("login")
        if str(author or "").casefold() != str(binding["author"]).casefold():
            errors.append(f"EXISTING_ISSUE_AUTHOR_MISMATCH_{key}")
        # A row that names another repository is refused even when the file header is
        # right (review F4): a mixed file must not smuggle in a foreign Issue. The GitHub
        # ``url``/``html_url`` is checked too (review round 2, L1) because it is what a raw
        # ``gh issue list`` gives you.
        row_repo = _normalized_repository(row.get("repository") or row.get("repository_url")
                                          or row.get("url") or row.get("html_url"))
        if row_repo and row_repo != plan_repo:
            errors.append(f"EXISTING_ISSUE_ROW_REPOSITORY_MISMATCH_{key}")
        if str(row.get("state") or "").upper() != "OPEN":
            errors.append(f"EXISTING_ISSUE_NOT_OPEN_{key}")
        bodies[number] = str(row.get("body") or "")
        bindings[key] = {"number": number, "title": title,
                         "body_sha256": str(binding["body_sha256"]),
                         "author": str(binding["author"]), "repository": plan_repo}
    unclaimed = [row for row in rows or []
                 if not isinstance(row, dict) or _row_number(row) not in claimed]
    if bindings:
        # Only an OPEN Issue can collide with the one the plan wants to create: a closed
        # Issue of the same title is history, not a live duplicate (review round 2, H1).
        # The refusal names the conflicting numbers so the operator knows which state they
        # have to resolve — adopt them by freezing their bodies, or close them and create
        # the plan's Issues from the rendered body.
        live: dict[str, list[int]] = {}
        for row in unclaimed:
            if not isinstance(row, dict):
                continue
            if str(row.get("state") or "OPEN").upper() != "OPEN":
                continue
            number = _row_number(row)
            if number is None:
                continue
            live.setdefault(str(row.get("title") or "").strip(), []).append(number)
        for key, binding in bindings.items():
            numbers = live.get(binding["title"])
            if numbers:
                errors.append(f"DUPLICATE_EXISTING_ISSUE_{key}")
                errors.append("CONFLICTING_OPEN_ISSUES_"
                              + "_".join(f"#{number}" for number in sorted(numbers)))
    return bindings, unclaimed, errors, bodies


def intake_for(plan: dict[str, Any], *, project_json: str | None, repo_path: str | None,
               existing_issues: str | None, existing_pulls: str | None, skills_root: str | None) -> dict[str, Any]:
    bridge = _load_bridge()
    return bridge.build_engineering_intake(
        goal=str(plan.get("goal") or ""),
        project_id=str(plan.get("project_id") or ""),
        repository=str(plan.get("repository") or ""),
        repo_path=repo_path,
        project_json=project_json,
        source_paths=None,
        skills_root=skills_root,
    )


def validate(plan_path: str | Path, *, project_json: str | None = None, repo_path: str | None = None,
             existing_issues: str | None = None, existing_pulls: str | None = None,
             skills_root: str | None = None, admission_overlay: dict[str, Any] | None = None) -> PlanView:
    """Validate the plan with the frozen validator and derive the view this ledger uses.

    ``admission_overlay`` lets the fixture admission (N1, ``fixture-admitted``) stand
    in for the real Portfolio gate: it is injected into the intake result and recorded
    as such, never as a real Level-0 admission.
    """
    path = Path(plan_path).expanduser().resolve()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise PlanError(states.R_PLAN_INVALID, f"cannot read the plan: {error}") from error
    if not isinstance(raw, dict):
        raise PlanError(states.R_PLAN_INVALID, "the plan is not a JSON object")
    # SPEC-GAP-1: refuse an invalid dependency_semantics before anything else reads the plan.
    dependency_semantics = dependency_semantics_of(raw)

    bridge = _load_bridge()
    existing, existing_error = bridge._load_existing_issues(existing_issues)
    existing_pull_rows, existing_pull_error = bridge._load_existing_pulls(existing_pulls)
    existing_repository = None
    if existing_issues:
        try:
            document = json.loads(Path(existing_issues).expanduser().read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            document = None
        if isinstance(document, dict):
            existing_repository = document.get("repository")
    # SPEC-R5: an adopted Issue is verified here, and the *unclaimed* rows are what the
    # frozen validator sees, so its duplicate-title refusal neither fires on the plan's own
    # adopted Issues nor stops noticing an unbound Issue that shares their title.
    bindings, unclaimed, binding_errors, issue_bodies = check_bindings(
        raw, list(existing or []), repository=existing_repository)

    intake = intake_for(raw, project_json=project_json, repo_path=repo_path,
                        existing_issues=existing_issues, existing_pulls=existing_pulls,
                        skills_root=skills_root)
    intake_reasons = list(intake.get("reasons") or [])
    if admission_overlay:
        intake = dict(intake)
        intake["admission"] = admission_overlay
        intake["ok"] = bool(intake.get("ok")) or bool(admission_overlay.get("allowed"))
        if admission_overlay.get("kind") in ("round-authorization", "goal-authorization"):
            # A verified signed authorization (round-shaped before M3, goal-shaped since)
            # stands in for the formal Level-0 *repository* allowlist, for exactly the
            # repository it names. Everything else the intake said — project state,
            # workspace, HEAD, verification, identity — stays visible.
            if not (admission_overlay.get("authorization_id")
                    and admission_overlay.get("admission_sha256")):
                raise PlanError(states.R_ADMISSION_DENIED,
                                "a signed-authorization overlay without its authorization id "
                                "and admission hash is not a verified admission")
            if _normalized_repository(admission_overlay.get("repository")) \
                    != _normalized_repository(raw.get("repository")):
                raise PlanError(states.R_ADMISSION_DENIED,
                                "the signed authorization names another repository than the plan")
            dropped = {"REPOSITORY_NOT_ALLOWED"}
        else:
            # A fixture admission may stand in for the *Portfolio* decision, but it never
            # papers over a repository/workspace/identity problem: those reasons stay visible.
            dropped = set()
        intake_reasons = [reason for reason in intake_reasons
                          if reason not in dropped
                          and not (admission_overlay.get("kind") not in ("round-authorization",
                                                                         "goal-authorization")
                                   and (reason.startswith("PROJECT_STATE_")
                                        or reason == "PROJECT_PORTFOLIO_STATE_INVALID"))]

    validation = bridge.validate_engineering_plan(
        raw, intake, existing_issues=unclaimed, existing_pulls=existing_pull_rows,
    )
    errors = list(validation.get("errors") or []) + binding_errors
    # Report the *first* upstream cause first: a refused intake explains why every
    # source reference later looks unknown.
    errors = intake_reasons + errors
    if existing_error:
        errors.append(existing_error)
    if existing_pull_error:
        errors.append(existing_pull_error)
    if errors:
        raise PlanError(states.R_PLAN_INVALID, "the frozen validator refused the plan",
                        errors=sorted(set(errors)))

    issues = [item for item in (raw.get("issues") or []) if isinstance(item, dict)]
    declaration_order = [str(item.get("id")) for item in issues]
    execution_order = [str(item) for item in (validation.get("execution_order") or [])]

    # Local invariants this round owns: at most two tickets, one repository.
    if len(issues) > 2:
        raise PlanError(states.R_THIRD_TICKET, f"the plan declares {len(issues)} issues; C1 bounds it to 2")
    repositories = {str(raw.get("repository") or "")}
    if len(repositories) != 1:
        raise PlanError(states.R_SECOND_REPOSITORY, f"the plan spans {sorted(repositories)}")

    # The control plan: identical, with every blocked_by emptied. If the order does not
    # change, the edge did not produce it and the dependency proof is circular.
    control_raw = json.loads(json.dumps(raw))
    for issue in control_raw.get("issues") or []:
        issue["blocked_by"] = []
        # The validator also requires each blocker to exist; an emptied list is valid.
    control_validation = bridge.validate_engineering_plan(
        control_raw, intake, existing_issues=unclaimed, existing_pulls=existing_pull_rows,
    )

    return PlanView(
        path=path,
        raw=raw,
        sha256=sha256_bytes(path.read_bytes()),
        goal=str(raw.get("goal") or ""),
        project_id=str(raw.get("project_id") or ""),
        repository=str(raw.get("repository") or ""),
        spec=raw.get("spec") or {},
        issues=issues,
        execution_order=execution_order,
        declaration_order=declaration_order,
        validation={
            "ok": bool(validation.get("ok")) and not errors,
            "errors": sorted(set(errors)),
            "warnings": list(validation.get("warnings") or []),
            "execution_order": execution_order,
            "checked_issue_count": validation.get("checked_issue_count"),
            "checked_pull_count": validation.get("checked_pull_count"),
            "duplicate_titles": validation.get("duplicate_titles") or [],
            "validator": str(BRIDGE_PATH),
            "published": False,
            "writes_performed": False,
        },
        control={
            "execution_order": [str(item) for item in (control_validation.get("execution_order") or [])],
            "ok": bool(control_validation.get("ok")),
            "blocked_by_removed": True,
        },
        boundary=boundary_of(raw),
        dependency_semantics=dependency_semantics,
        bindings=bindings, issue_bodies=issue_bodies,
    )


# --- the contract conflict -------------------------------------------------------------------------------------

CONTRACT_CONFLICT = {
    "id": "C1-CONFLICT-1",
    "title": "Independent PRs + no merge + structural code dependency cannot all hold",
    "original_acceptance": (
        "M4-C0 rev.1/r2 §5.1 and docs/m4-c0-goal-coordination-design.md §5.6 assume T2 imports a function "
        "that T1 adds, while also assuming two independent PRs and no merge by the coordinator."
    ),
    "mechanism": (
        "The Vendor cuts each ticket's branch from the *local base checkout*, not from another ticket's "
        "branch: executor.prepare runs `git worktree add -b agent/$DSH_SUPERAGENT_NAME $DSH_SUPERAGENT_DIR "
        "refs/dsh-superagent/$DSH_SUPERAGENT_TICKET`, and for a Local Operator trigger "
        "DSH_SUPERAGENT_GITHUB_PR_HEAD is empty so the fetched ref is the repository's current HEAD. The "
        "PR base is the repository default branch. There is no supported 'branch from another open PR' "
        "path, so code that exists only on T1's unmerged branch is invisible to T2."
    ),
    "resolution": (
        "M4-C1 verifies LOGICAL dependency scheduling only. T2 keeps a real blocked_by edge and is "
        "refused until T1's Issue is merged and its merge commit is an ancestor of the base. The "
        "structural code dependency (T2's test importing T1's function and passing) is recorded as an "
        "independent, unverified acceptance target: goal.json carries "
        "tickets.<key>.code_dependency.verified=false for every ticket."
    ),
    "not_done": [
        "Cross-worktree copying of T1's code into T2's branch",
        "A coordinator-side merge",
        "Pushing to main",
        "Bypassing the predecessor check",
    ],
    "deferred_target": "STRUCTURAL CODE DEPENDENCY (T2 imports T1's function from main after a human merge) — NOT VERIFIED FOR M4-C1",
}


def code_dependency_records(plan: PlanView) -> dict[str, dict[str, Any]]:
    """Per-ticket record of the structural dependency claim, always 'not verified'."""
    records: dict[str, dict[str, Any]] = {}
    for issue in plan.issues:
        key = str(issue.get("id"))
        blockers = [str(item) for item in (issue.get("blocked_by") or [])]
        declared = bool(blockers)
        records[key] = {
            "declared": declared,
            "verified": False,
            "blocked_by": blockers,
            "kind": "structural-code" if declared else "none",
            "note": (
                "T2 is gated on T1's merged Issue by the predecessor check, but this round does not "
                "verify that T2's test actually imports T1's function from main. See C1-CONFLICT-1."
                if declared else "No structural dependency declared."
            ),
        }
    return records
