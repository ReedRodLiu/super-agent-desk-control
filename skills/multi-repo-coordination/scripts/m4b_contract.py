"""Single-writer execution contract and deterministic simulator for M4-B.

This module does not start a Worker, create a Ticket, touch GitHub, or create a
worktree. It models the admission/routing invariants that a future DSH dispatch
must satisfy and records the decision trail.
"""
from __future__ import annotations

import hashlib
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from m4b_common import (
    M4BError,
    normalize_repository,
    now_iso,
    reason,
    sha256_text,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
M4_PLANNING_SCRIPTS = REPO_ROOT / "skills" / "m4-planning" / "scripts"

RECOVERY_NOTE = (
    "The host restarted during this ticket. Inspect the current worktree, git history and "
    "GitHub state before continuing. Do not repeat an already completed external operation."
)


def _pr_link_module():
    if str(M4_PLANNING_SCRIPTS) not in sys.path:
        sys.path.insert(0, str(M4_PLANNING_SCRIPTS))
    import pr_link  # noqa: PLC0415
    return pr_link


def _slug(value: str) -> str:
    text = re.sub(r"[^a-z0-9-]+", "-", value.lower()).strip("-")
    text = re.sub(r"-{2,}", "-", text)
    return text[:40] or "task"


def execution_name(issue_id: str, authorization_nonce: str) -> str:
    digest = hashlib.sha256(f"{issue_id}:{authorization_nonce}".encode()).hexdigest()[:8]
    return f"{_slug(issue_id)}-{digest}"


class WriterContract:
    """In-memory contract gate. ``simulation`` is always recorded in the output."""

    def __init__(
        self,
        *,
        snapshots: list[dict],
        plans: list[dict],
        runtime_root: str | Path,
        agent_login: str = "ReedRodLiu",
        now: datetime | None = None,
    ):
        self.snapshots = {item["project"]["id"]: item for item in snapshots}
        self.snapshots_by_repository = {item["repository"]: item for item in snapshots}
        plan_ids = [str(plan.get("project_id")) for plan in plans]
        duplicate_projects = {
            project_id for project_id in plan_ids if plan_ids.count(project_id) > 1
        }
        repository_projects: dict[str, list[str]] = {}
        for plan in plans:
            project_id = str(plan.get("project_id"))
            snapshot = self.snapshots.get(project_id) or {}
            repository = str(snapshot.get("repository") or "")
            if repository:
                repository_projects.setdefault(repository, []).append(project_id)
        for repository, owners in repository_projects.items():
            unique = sorted(set(owners))
            if len(unique) > 1:
                duplicate_projects.update(unique)
        self.duplicate_plan_projects = sorted(duplicate_projects)
        self.plans = {}
        for plan in plans:
            project_id = str(plan.get("project_id"))
            if project_id not in self.plans:
                self.plans[project_id] = plan
        self.runtime_root = Path(runtime_root).expanduser().resolve()
        self.agent_login = agent_login
        self.now = now or datetime.now(timezone.utc)
        self.tickets: dict[str, dict] = {}
        self.nonces: dict[str, str] = {}
        self.issue_index: dict[tuple[str, int], str] = {}
        self.active: str | None = None
        self.worktrees: dict[str, str] = {}
        self.pull_bindings: dict[int, str] = {}

    # -- helpers -----------------------------------------------------------------
    def _plan_issue(self, project_id: str, issue_id: str) -> dict | None:
        plan = self.plans.get(project_id) or {}
        for issue in plan.get("issues") or []:
            if str(issue.get("id")) == str(issue_id):
                return issue
        return None

    def _snapshot_issue(self, repository: str, number: int) -> dict | None:
        snapshot = self.snapshots_by_repository.get(repository)
        if not snapshot:
            return None
        for issue in snapshot.get("github", {}).get("issues", []):
            if issue.get("number") == number:
                return issue
        return None

    def _refuse(self, code: str, detail: str, **extra) -> dict:
        return {
            "ok": False,
            "simulated": True,
            "writes_performed": False,
            "reasons": [reason(code, detail, evidence=extra)],
            "ticket": None,
        }

    def _check_authorization(self, authorization: dict | None, *, project_id: str,
                             repository: str, issue_number: int) -> list[dict]:
        errors = []
        if not authorization:
            return [reason("WRITE_AUTHORIZATION_MISSING", "no human write authorization supplied")]
        if authorization.get("simulated") is not True:
            errors.append(reason("WRITE_AUTHORIZATION_NOT_SIMULATED",
                                 "this round only accepts authorizations explicitly marked simulated"))
        if authorization.get("human") is not True:
            errors.append(reason("WRITE_AUTHORIZATION_NOT_HUMAN",
                                 "authorization must come from a human channel, not a Supervisor claim"))
        try:
            auth_repo = normalize_repository(str(authorization.get("repository", "")))
        except M4BError:
            auth_repo = ""
        if auth_repo != repository:
            errors.append(reason("WRITE_AUTHORIZATION_REPOSITORY_MISMATCH",
                                 f"authorization repository {auth_repo!r} != {repository}"))
        if authorization.get("project_id") != project_id:
            errors.append(reason("WRITE_AUTHORIZATION_PROJECT_MISMATCH",
                                 f"authorization project {authorization.get('project_id')!r} != {project_id}"))
        try:
            auth_issue = int(authorization.get("issue"))
        except (TypeError, ValueError):
            auth_issue = None
        if auth_issue != issue_number:
            errors.append(reason("WRITE_AUTHORIZATION_ISSUE_MISMATCH",
                                 f"authorization issue {auth_issue!r} != {issue_number}"))
        expires = authorization.get("expires_at")
        if expires:
            try:
                expiry = datetime.fromisoformat(str(expires).replace("Z", "+00:00"))
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
            except ValueError:
                errors.append(reason("WRITE_AUTHORIZATION_INVALID_EXPIRY", "expires_at is not ISO-8601"))
            else:
                if expiry < self.now:
                    errors.append(reason("WRITE_AUTHORIZATION_EXPIRED", "authorization expired"))
        else:
            errors.append(reason("WRITE_AUTHORIZATION_NO_EXPIRY", "authorization must be time-bounded"))
        if not str(authorization.get("nonce", "")).strip():
            errors.append(reason("WRITE_AUTHORIZATION_NO_NONCE", "authorization needs a replay-deterrent nonce"))
        return errors

    def _check_snapshot(self, snapshot: dict) -> list[dict]:
        errors = []
        admission = snapshot.get("admission") or {}
        if not admission.get("read", {}).get("allowed"):
            for item in admission.get("read", {}).get("reasons", []):
                errors.append(item)
        # The stored dispatch admission was computed without an authorization, so
        # WRITE_NOT_AUTHORIZED_THIS_ROUND is expected here; the contract applies
        # its own authorization check. Every other dispatch reason is binding.
        for item in (admission.get("dispatch") or {}).get("reasons", []):
            code = str(item.get("code") or "")
            if code == "WRITE_NOT_AUTHORIZED_THIS_ROUND" or code.startswith("WRITE_AUTHORIZATION_"):
                continue
            errors.append(item)
        # Keep a direct blocked-code check as a second line of defence for
        # hand-built or older snapshots.
        for item in snapshot.get("blocked", []):
            code = str(item.get("code") or "").strip()
            if code:
                errors.append(reason(code, str(item.get("detail") or code)))
        if snapshot.get("injection_flags"):
            errors.append(reason("UNTRUSTED_INSTRUCTION_DETECTED", "snapshot contains instruction override patterns"))
        seen = set()
        unique = []
        for item in errors:
            key = str(item.get("code") or "")
            if key in seen:
                continue
            seen.add(key)
            unique.append(item)
        return unique

    # -- dispatch ----------------------------------------------------------------
    def request_dispatch(
        self,
        *,
        project_id: str,
        issue_id: str,
        issue_number: int,
        authorization: dict | None,
        head_sha: str,
        worktree: str | None = None,
        branch: str | None = None,
        ticket_id: str | None = None,
        execution: str | None = None,
    ) -> dict:
        if self.duplicate_plan_projects:
            return self._refuse(
                "DUPLICATE_REPOSITORY_PLAN",
                "multiple plans were supplied for "
                + ", ".join(self.duplicate_plan_projects)
                + "; exactly one plan per repository is required",
                projects=self.duplicate_plan_projects,
            )
        snapshot = self.snapshots.get(project_id)
        if snapshot is None:
            return self._refuse("REPOSITORY_NOT_WHITELISTED", f"project {project_id} has no read snapshot")
        repository = snapshot["repository"]
        plan = self.plans.get(project_id)
        if plan is None:
            return self._refuse("PLAN_MISSING", f"no validated plan for {project_id}")
        issue = self._plan_issue(project_id, issue_id)
        if issue is None:
            return self._refuse("ISSUE_NOT_IN_PLAN", f"{issue_id} is not an Issue in the {project_id} plan")
        if issue.get("github_issue") is None:
            return self._refuse("ISSUE_NOT_BOUND_TO_GITHUB",
                                f"{issue_id} has no GitHub Issue number; human Issue creation is required first")
        try:
            plan_issue_number = int(issue.get("github_issue"))
        except (TypeError, ValueError):
            return self._refuse("ISSUE_NUMBER_INVALID", "plan github_issue is not an integer")
        if plan_issue_number != int(issue_number):
            return self._refuse("ISSUE_REPOSITORY_MISMATCH",
                                f"plan Issue #{plan_issue_number} != requested #{issue_number}")
        if self._snapshot_issue(repository, issue_number) is None:
            return self._refuse("ISSUE_REPOSITORY_MISMATCH",
                                f"Issue #{issue_number} is not an open Issue of {repository}")

        auth_errors = self._check_authorization(
            authorization, project_id=project_id, repository=repository, issue_number=issue_number)
        if auth_errors:
            return {"ok": False, "simulated": True, "writes_performed": False,
                    "reasons": auth_errors, "ticket": None}

        nonce = str(authorization["nonce"])
        if nonce in self.nonces:
            existing = self.tickets[self.nonces[nonce]]
            if (existing["repository"], existing["issue_number"]) != (repository, int(issue_number)):
                return self._refuse(
                    "REPLAY_BINDING_MISMATCH",
                    f"nonce {nonce!r} was issued for {existing['repository']}#{existing['issue_number']}",
                )
            return {
                "ok": True,
                "simulated": True,
                "writes_performed": False,
                "replayed": True,
                "recovery_note": RECOVERY_NOTE,
                "ticket": existing,
                "reasons": [],
            }

        existing_ticket_id = self.issue_index.get((repository, issue_number))
        if existing_ticket_id:
            return self._refuse(
                "DUPLICATE_TICKET",
                f"an existing Ticket {existing_ticket_id} already binds {repository}#{issue_number}",
                existing_ticket=existing_ticket_id,
            )

        if self.active is not None:
            return self._refuse(
                "WRITER_ALREADY_ACTIVE",
                f"write Worker {self.active} is still active; a second write Worker is refused",
                active_ticket=self.active,
            )

        snapshot_errors = self._check_snapshot(snapshot)
        if snapshot_errors:
            return {"ok": False, "simulated": True, "writes_performed": False,
                    "reasons": snapshot_errors, "ticket": None}

        if not re.match(r"^[0-9a-f]{40}$", str(head_sha)):
            return self._refuse("HEAD_SHA_INVALID", "head_sha must be a full 40-character SHA")
        if head_sha != snapshot.get("identity", {}).get("remote_head"):
            return self._refuse("HEAD_MISMATCH",
                                f"dispatch head {head_sha} != observed baseline {snapshot.get('identity', {}).get('remote_head')}")

        exec_name = execution or execution_name(issue_id, nonce)
        if not re.match(r"^[a-z0-9][a-z0-9-]{0,63}$", exec_name):
            return self._refuse("EXECUTION_NAME_INVALID",
                                "execution name must be lowercase alphanumeric/hyphen, max 64 chars")
        expected_branch = f"agent/{exec_name}"
        if branch is not None and branch != expected_branch:
            return self._refuse("INVALID_BRANCH", f"branch {branch!r} != {expected_branch!r}",
                                expected_branch=expected_branch)

        repo_dir = normalize_repository(repository).replace("/", "--")
        expected_worktree = self.runtime_root / repo_dir / exec_name
        worktree_path = Path(worktree).expanduser().resolve() if worktree else expected_worktree
        try:
            worktree_path.relative_to(self.runtime_root)
        except ValueError:
            return self._refuse("WORKTREE_OUTSIDE_RUNTIME",
                                f"worktree {worktree_path} is outside {self.runtime_root}")
        if repo_dir not in worktree_path.parts:
            return self._refuse("WORKTREE_REPOSITORY_MISMATCH",
                                f"worktree {worktree_path} is not scoped to {repo_dir}")
        if str(worktree_path) in self.worktrees:
            return self._refuse("WORKTREE_ALREADY_IN_USE", f"worktree {worktree_path} is already bound")
        for existing in self.tickets.values():
            if existing.get("execution_name") == exec_name:
                return self._refuse("TICKET_ALREADY_EXISTS", f"execution name {exec_name} already exists")

        ticket_key = ticket_id or f"sim-{sha256_text(exec_name)[:16]}"
        ticket = {
            "ticket_id": ticket_key,
            "execution_name": exec_name,
            "project_id": project_id,
            "repository": repository,
            "issue_number": issue_number,
            "issue_id": issue_id,
            "branch": expected_branch,
            "worktree": str(worktree_path),
            "state": "ACTIVE",
            "authorization_nonce": nonce,
            "authorization_simulated": True,
            "base_head": head_sha,
            "pr": None,
            "created_at": now_iso(),
            "simulated": True,
        }
        self.tickets[exec_name] = ticket
        self.nonces[nonce] = exec_name
        self.issue_index[(repository, issue_number)] = exec_name
        self.worktrees[str(worktree_path)] = exec_name
        self.active = exec_name
        return {
            "ok": True,
            "simulated": True,
            "writes_performed": False,
            "replayed": False,
            "ticket": ticket,
            "reasons": [],
        }

    # -- replay/recovery ---------------------------------------------------------
    def replay(self, *, nonce: str, ticket_id: str | None = None) -> dict:
        exec_name = self.nonces.get(nonce)
        if not exec_name:
            return self._refuse("REPLAY_TARGET_MISSING", "nonce does not map to an existing simulated Ticket")
        ticket = self.tickets[exec_name]
        if ticket_id and ticket["ticket_id"] != ticket_id:
            return self._refuse("REPLAY_TICKET_MISMATCH", "nonce maps to a different Ticket")
        return {
            "ok": True,
            "simulated": True,
            "writes_performed": False,
            "replayed": True,
            "recovery_note": RECOVERY_NOTE,
            "ticket": ticket,
            "reasons": [],
        }

    def recover(self, execution: str) -> dict:
        ticket = self.tickets.get(execution)
        if not ticket:
            return self._refuse("TICKET_NOT_FOUND", f"no simulated Ticket {execution}")
        return {
            "ok": True,
            "simulated": True,
            "writes_performed": False,
            "ticket": ticket,
            "recovery_note": RECOVERY_NOTE,
            "requires_inspection": True,
            "reasons": [],
        }

    # -- PR ----------------------------------------------------------------------
    def report_pull(self, *, execution: str, pr: dict, expected_head_sha: str,
                    base: str | None = None) -> dict:
        ticket = self.tickets.get(execution)
        if not ticket:
            return self._refuse("TICKET_NOT_FOUND", f"no simulated Ticket {execution}")
        if ticket.get("state") == "STOPPED":
            return self._refuse("TICKET_STOPPED", "a stopped Ticket cannot report a PR")
        repository = ticket["repository"]
        errors = []
        pr_repository = pr.get("repository")
        if not pr_repository:
            errors.append(reason("WRONG_PR_REPOSITORY", "PR payload has no repository provenance"))
        else:
            try:
                if normalize_repository(str(pr_repository)) != repository:
                    errors.append(reason("WRONG_PR_REPOSITORY",
                                         f"PR repository {pr_repository!r} != {repository}"))
            except M4BError:
                errors.append(reason("WRONG_PR_REPOSITORY", "PR repository is invalid"))
        head_repository = pr.get("head_repository")
        if not head_repository:
            errors.append(reason("WRONG_PR_HEAD_REPO", "PR payload has no head repository provenance"))
        else:
            try:
                if normalize_repository(str(head_repository)) != repository:
                    errors.append(reason("WRONG_PR_HEAD_REPO",
                                         f"PR head repository {head_repository!r} is a fork or another repo"))
            except M4BError:
                errors.append(reason("WRONG_PR_HEAD_REPO", "PR head repository is invalid"))
        author = pr.get("author") or {}
        login = author.get("login") if isinstance(author, dict) else str(author)
        if not login:
            errors.append(reason("WRONG_PR_AUTHOR", "PR payload has no author login provenance"))
        elif login != self.agent_login:
            errors.append(reason("WRONG_PR_AUTHOR", f"PR author {login!r} != {self.agent_login!r}"))
        existing_pr = ticket.get("pr")
        if existing_pr and existing_pr != pr.get("number"):
            errors.append(reason("TICKET_ALREADY_BOUND_TO_OTHER_PR",
                                 f"Ticket is bound to PR #{existing_pr}, not #{pr.get('number')}"))
        other = self.pull_bindings.get(int(pr.get("number") or 0))
        if other and other != execution:
            errors.append(reason("PR_ALREADY_BOUND", f"PR #{pr.get('number')} is already bound to {other}"))
        if errors:
            return {"ok": False, "simulated": True, "writes_performed": False,
                    "reasons": errors, "ticket": ticket}
        plan_base = str((self.plans.get(ticket["project_id"]) or {}).get("base_ref") or "main")
        if base is not None and base != plan_base:
            errors.append(reason(
                "WRONG_PR_BASE",
                "the caller-supplied base does not match the plan base",
                evidence={"expected": plan_base, "observed": base},
            ))
        base = plan_base
        observed_head = str(pr.get("headRefOid") or "")
        if not observed_head:
            errors.append(reason("WRONG_PR_HEAD_SHA", "PR payload has no head SHA; the caller's claim is not evidence"))
        elif not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", observed_head):
            errors.append(reason("WRONG_PR_HEAD_SHA", "PR payload head is not a full lowercase Git object id",
                                 evidence={"observed": observed_head}))
        else:
            if expected_head_sha and observed_head != expected_head_sha:
                errors.append(reason(
                    "WRONG_PR_HEAD_SHA",
                    "the caller-supplied expected head does not match the PR payload head",
                    evidence={"expected": expected_head_sha, "observed": observed_head},
                ))
            if pr.get("baseRefName") != base:
                errors.append(reason("WRONG_PR_BASE",
                                     f"PR base branch {pr.get('baseRefName')!r} != {base!r}"))
            base_sha = str(pr.get("base_sha") or "")
            if base_sha and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", base_sha):
                errors.append(reason("WRONG_PR_BASE_SHA", "PR base SHA is not a full lowercase Git object id",
                                     evidence={"observed": base_sha}))
        link = _pr_link_module().validate_pr_link(
            pr,
            repository=repository,
            issue=int(ticket["issue_number"]),
            ticket=execution,
            sha=observed_head,
            base=base,
            ticket_pr=ticket.get("pr"),
        )
        code_map = {
            "PR_REPOSITORY_MISMATCH": "WRONG_PR_REPOSITORY",
            "PR_HEAD_SHA_MISMATCH": "WRONG_PR_HEAD_SHA",
            "PR_BASE_MISMATCH": "WRONG_PR_BASE",
            "PR_BRANCH_NOT_TICKET_SHORTNAME": "INVALID_BRANCH",
            "PR_ISSUE_NOT_CLOSED": "PR_ISSUE_MISMATCH",
            "PR_NOT_OPEN": "PR_NOT_OPEN",
            "PR_NUMBER_INVALID": "PR_NUMBER_INVALID",
            "TICKET_ALREADY_BOUND_TO_OTHER_PR": "TICKET_ALREADY_BOUND_TO_OTHER_PR",
        }
        for error in link.get("errors") or []:
            errors.append(reason(code_map.get(error, error), error))
        if errors:
            return {"ok": False, "simulated": True, "writes_performed": False,
                    "reasons": errors, "ticket": ticket, "link": link}
        ticket["pr"] = pr.get("number")
        ticket["state"] = "PR_OPEN"
        ticket["pr_url"] = pr.get("url")
        self.pull_bindings[int(pr["number"])] = execution
        if self.active == execution:
            self.active = None
        return {
            "ok": True,
            "simulated": True,
            "writes_performed": False,
            "already_bound": link.get("already_bound", False),
            "ticket": ticket,
            "link": link,
            "head_sha_source": "pr_payload",
            "reasons": [],
        }

    def stop(self, execution: str) -> dict:
        ticket = self.tickets.get(execution)
        if not ticket:
            return self._refuse("TICKET_NOT_FOUND", f"no simulated Ticket {execution}")
        ticket["state"] = "STOPPED"
        if self.active == execution:
            self.active = None
        return {"ok": True, "simulated": True, "writes_performed": False,
                "ticket": ticket, "reasons": []}

    def status(self) -> dict:
        return {
            "simulated": True,
            "writes_performed": False,
            "active_writer": self.active,
            "tickets": list(self.tickets.values()),
            "worktrees": self.worktrees,
            "pull_bindings": self.pull_bindings,
        }


def simulated_authorization(*, project_id: str, repository: str, issue: int,
                            nonce: str, expires_at: str) -> dict:
    return {
        "human": True,
        "simulated": True,
        "project_id": project_id,
        "repository": repository,
        "issue": issue,
        "nonce": nonce,
        "expires_at": expires_at,
        "approved_by": "M4-B contract simulation (not a real approval)",
    }
