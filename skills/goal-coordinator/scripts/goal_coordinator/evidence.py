"""Read-only predicates: is ticket *n* actually acceptable right now?

Four independent checks, each pinned to an *exact* head SHA so that a later force-push
or a re-run cannot reuse an earlier verdict:

1. **Link** — ``pr_link.validate_pr_link`` (imported, not reimplemented) against the
   authorized Issue, the *host* ticket short name, the head SHA, base ``main``, open.
2. **CI** — every check-run on that head is ``success`` or ``skipped``; a ``pending``
   check is *not* pass, and a ``failure``/``cancelled``/``timed_out`` is a failure.
3. **Review** — an ``APPROVED`` review by the operator on that exact commit, or a
   human-recorded ``accept-ticket`` whose ``accept_sha`` still equals the head.
4. **Predecessor** (n>1) — every ``blocked_by`` Issue is merged and its merge commit is
   an ancestor of the fetched base.

Anything unprovable is a failure, never a pass: a predicate that cannot read CI is
``PREDICATE_FAILED`` with an explicit reason, not "assume green".

Evidence is *untrusted input*. ``forged_evidence`` rejects records whose fields disagree
with each other (a PR claiming another repository, a CI run pinned to a different SHA, a
review on a commit that is not the PR head), so a hand-written JSON file cannot talk the
coordinator into advancing.
"""

from __future__ import annotations

import importlib.util
import json
import sys

# Read-only imports of the frozen skills must not leave bytecode in their directories.
sys.dont_write_bytecode = True
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import states
from .util import parse_iso, sha256_text


PR_LINK_PATH = Path(__file__).resolve().parents[4] / "skills/m4-planning/scripts/pr_link.py"


def _pr_link():
    if "pr_link" in sys.modules:
        return sys.modules["pr_link"]
    spec = importlib.util.spec_from_file_location("pr_link", PR_LINK_PATH)
    if spec is None or spec.loader is None:  # pragma: no cover
        raise RuntimeError(f"cannot import pr_link from {PR_LINK_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["pr_link"] = module
    spec.loader.exec_module(module)
    return module


PASS_CONCLUSIONS = {"success", "skipped", "neutral"}
FAIL_CONCLUSIONS = {"failure", "cancelled", "timed_out", "action_required", "stale"}


class PredicateError(Exception):
    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


@dataclass
class PredicateResult:
    ticket: str
    ok: bool
    reason: str | None
    checks: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {"ticket": self.ticket, "ok": self.ok, "reason": self.reason, "checks": self.checks}


def forged_evidence(pr: dict[str, Any], *, repository: str, issue: int, ticket: str,
                    head: str, check_runs: list[dict[str, Any]] | None,
                    reviews: list[dict[str, Any]] | None) -> list[str]:
    """Internal-consistency checks that a hand-written or replayed evidence file fails."""
    problems: list[str] = []
    url = str(pr.get("url") or "")
    if not url.lower().startswith(f"https://github.com/{repository.lower()}/pull/"):
        problems.append("PR_REPOSITORY_DISAGREES_WITH_URL")
    if pr.get("number") and url and not url.rstrip("/").endswith(f"/pull/{pr['number']}"):
        problems.append("PR_NUMBER_DISAGREES_WITH_URL")
    closing = pr.get("closingIssuesReferences") or []
    numbers = {item.get("number") if isinstance(item, dict) else item for item in closing}
    if issue not in numbers:
        problems.append("PR_ISSUE_NOT_CLOSED")
    if pr.get("headRefName") != f"agent/{ticket}":
        problems.append("PR_BRANCH_NOT_HOST_TICKET")
    if pr.get("headRefOid") != head:
        problems.append("PR_HEAD_NOT_PINNED_SHA")
    if pr.get("state") == "MERGED":
        problems.append("PR_ALREADY_MERGED")
    for run in check_runs or []:
        if run.get("head_sha") != head:
            problems.append(f"CHECK_RUN_{run.get('id')}_NOT_ON_PINNED_SHA")
    # A review on an older commit is not forged: it is simply superseded. Only the
    # *counted* reviews matter, and those are filtered by ``review_summary``. What is
    # forged is a record whose own fields contradict each other or the PR.
    for review in reviews or []:
        if review.get("commit_id") not in (None, head) and not _is_sha(review.get("commit_id")):
            problems.append(f"REVIEW_{review.get('id')}_MALFORMED_COMMIT")
    return sorted(set(problems))


def _is_sha(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 40 and all(c in "0123456789abcdef" for c in value.lower())


def ci_summary(check_runs: list[dict[str, Any]] | None) -> dict[str, Any]:
    if not check_runs:
        return {"ok": False, "reason": "CI_MISSING", "conclusion": None, "checks": []}
    entries = []
    failing: list[str] = []
    pending: list[str] = []
    for run in check_runs:
        conclusion = str(run.get("conclusion") or run.get("status") or "").lower()
        entries.append({"id": run.get("id"), "name": run.get("name"), "conclusion": conclusion,
                        "head_sha": run.get("head_sha")})
        # A queued/in-progress check is not success.
        if run.get("status") and str(run.get("status")).lower() != "completed":
            pending.append(str(run.get("name") or run.get("id")))
        elif conclusion in FAIL_CONCLUSIONS or conclusion == "":
            failing.append(str(run.get("name") or run.get("id")))
        elif conclusion not in PASS_CONCLUSIONS:
            pending.append(str(run.get("name") or run.get("id")))
    if failing:
        return {"ok": False, "reason": "CI_FAILED", "conclusion": "failure", "checks": entries,
                "failing": failing}
    if pending:
        return {"ok": False, "reason": "CI_PENDING", "conclusion": "pending", "checks": entries,
                "pending": pending}
    return {"ok": True, "reason": None, "conclusion": "success", "checks": entries,
            "failing_check_id": None}


def review_summary(reviews: list[dict[str, Any]] | None, *, operator: str, head: str,
                   accept: dict[str, Any] | None, now: str | None = None) -> dict[str, Any]:
    approved = []
    for review in reviews or []:
        if review.get("commit_id") != head:
            continue
        if str(review.get("state") or "").upper() == "APPROVED" and review.get("author") == operator:
            approved.append(review)
    if approved:
        latest = max(approved, key=lambda r: r.get("submitted_at") or "")
        return {"ok": True, "reason": None, "source": "github-review", "review_id": latest.get("id"),
                "head_sha": head, "operator": operator}
    if accept:
        accept_sha = accept.get("sha")
        if accept_sha != head:
            return {"ok": False, "reason": "ACCEPT_SHA_STALE", "source": "accept-ticket",
                    "accept_sha": accept_sha, "head_sha": head}
        return {"ok": True, "reason": None, "source": "accept-ticket", "accept_sha": accept_sha,
                "head_sha": head, "operator": accept.get("operator")}
    return {"ok": False, "reason": "REVIEW_MISSING", "source": None, "head_sha": head}


def predecessor_check(*, predecessors: list[dict[str, Any]], is_ancestor,
                      semantics: str = "structural",
                      live=None, accepts: dict[str, Any] | None = None) -> dict[str, Any]:
    """Check the plan's blocked_by edges under the goal's frozen dependency semantics.

    structural (the default, and the only behaviour before SPEC-GAP-1): every predecessor
    must be merged and its merge commit an ancestor of the base — this code path is
    byte-identical to before.

    logical: no merge is required. Per predecessor: ACCEPTED in the ledger, a human
    acceptance pinning the recorded head, a live PR re-read via `live` that is open (a
    merged PR does not break the check) with an unchanged head, and green CI on that head.
    `live` is an injected callable ``(ticket_record) -> {"state", "head", "ci_ok",
    "ci_reason"} | None``; None (unreadable) fails closed. PREDECESSOR_NOT_MERGED is
    structurally unreachable under logical, and logical reasons never replace structural
    ones.
    """
    if semantics == "logical":
        return _predecessor_check_logical(predecessors, live=live, accepts=accepts or {})
    if not predecessors:
        return {"ok": True, "reason": None, "checked": []}
    entries = []
    for record in predecessors:
        key = record.get("key")
        merge = record.get("merge_commit")
        issue = record.get("issue")
        present = bool(merge) and is_ancestor(merge)
        entries.append({"ticket": key, "issue": issue, "merge_commit": merge, "merged": bool(merge),
                        "ancestor_of_base": present})
        if not merge:
            return {"ok": False, "reason": states.R_PREDECESSOR_NOT_MERGED,
                    "detail": f"{key} (issue #{issue}) is not merged", "checked": entries}
        if not present:
            return {"ok": False, "reason": states.R_PREDECESSOR_NOT_MERGED,
                    "detail": f"{key}'s merge commit {merge} is not an ancestor of the base",
                    "checked": entries}
    return {"ok": True, "reason": None, "checked": entries}


def _predecessor_check_logical(predecessors: list[dict[str, Any]], *, live,
                               accepts: dict[str, Any]) -> dict[str, Any]:
    """SPEC-GAP-1 §4: the logical (accepted-not-merged) dependency predicate."""
    if not predecessors:
        return {"ok": True, "reason": None, "checked": [], "semantics": "logical"}
    entries = []
    for record in predecessors:
        key = record.get("key")
        issue = record.get("issue")
        pinned = record.get("head_sha")
        accept = accepts.get(key) or {}
        accept_sha = accept.get("sha")
        # M2: the acceptance record IS the accepted fact (no mirrored status to read).
        if not accept:
            return {"ok": False, "reason": states.R_PREDECESSOR_NOT_ACCEPTED,
                    "detail": f"{key} (issue #{issue}) is not accepted", "checked": entries}
        if accept_sha is None or accept_sha != pinned:
            return {"ok": False, "reason": "ACCEPT_SHA_STALE",
                    "detail": f"{key}: the human acceptance {accept_sha} does not pin the "
                              f"recorded head {pinned}", "checked": entries}
        info = live(record) if live is not None else None
        if info is None:
            return {"ok": False, "reason": states.R_PREDECESSOR_PR_NOT_OPEN,
                    "detail": f"{key}: the live PR state could not be read", "checked": entries}
        pr_state = str(info.get("state") or "").upper()
        live_head = info.get("head")
        ci_ok = bool(info.get("ci_ok"))
        entry = {"ticket": key, "issue": issue, "accepted": bool(accept),
                 "accept_sha": accept_sha, "pinned_head": pinned, "pr_state": pr_state,
                 "live_head": live_head, "head_matches_pinned": live_head == pinned,
                 "ci_ok": ci_ok}
        entries.append(entry)
        # A MERGED PR satisfies the check too: under logical, merging is neither required
        # nor forbidden — only a PR closed without merge breaks the chain.
        if pr_state not in ("OPEN", "MERGED"):
            return {"ok": False, "reason": states.R_PREDECESSOR_PR_NOT_OPEN,
                    "detail": f"{key}'s PR (issue #{issue}) is {pr_state or 'UNKNOWN'}, not open",
                    "checked": entries}
        if live_head != pinned:
            return {"ok": False, "reason": states.R_PREDECESSOR_HEAD_CHANGED,
                    "detail": f"{key}'s live PR head {live_head} is not the accepted head {pinned}",
                    "checked": entries}
        if not ci_ok:
            return {"ok": False, "reason": info.get("ci_reason") or "CI_MISSING",
                    "detail": f"{key}: CI is not green on the accepted head {pinned}",
                    "checked": entries}
    return {"ok": True, "reason": None, "checked": entries, "semantics": "logical"}


def evaluate(*, ticket: str, repository: str, issue: int, ticket_short_name: str, head: str,
             pr: dict[str, Any] | None, check_runs: list[dict[str, Any]] | None,
             reviews: list[dict[str, Any]] | None, operator: str,
             accept: dict[str, Any] | None, predecessors: list[dict[str, Any]],
             is_ancestor, ticket_pr: int | None = None,
             semantics: str = "structural", live=None,
             accepts: dict[str, Any] | None = None) -> PredicateResult:
    """Evaluate all four checks for one ticket at one exact head SHA."""
    checks: dict[str, Any] = {"head_sha": head, "issue": issue, "ticket_short_name": ticket_short_name}
    if pr is None:
        return PredicateResult(ticket, False, states.R_PREDICATE_FAILED,
                               {**checks, "detail": "PR_NOT_FOUND"})
    forged = forged_evidence(pr, repository=repository, issue=issue, ticket=ticket_short_name,
                            head=head, check_runs=check_runs, reviews=reviews)
    if forged:
        return PredicateResult(ticket, False, states.R_EVIDENCE_FORGED, {**checks, "forged": forged})
    link = _pr_link().validate_pr_link(pr, repository=repository, issue=issue,
                                       ticket=ticket_short_name, sha=head, base="main",
                                       ticket_pr=ticket_pr)
    checks["link"] = link
    if not link.get("ok"):
        return PredicateResult(ticket, False, states.R_PREDICATE_FAILED, checks)
    ci = ci_summary(check_runs)
    checks["ci"] = ci
    if not ci["ok"]:
        return PredicateResult(ticket, False, states.R_PREDICATE_FAILED, checks)
    review = review_summary(reviews, operator=operator, head=head, accept=accept)
    checks["review"] = review
    if not review["ok"]:
        return PredicateResult(ticket, False, states.R_PREDICATE_FAILED, checks)
    predecessor = predecessor_check(predecessors=predecessors, is_ancestor=is_ancestor,
                                    semantics=semantics, live=live, accepts=accepts)
    checks["predecessor"] = predecessor
    if not predecessor["ok"]:
        return PredicateResult(ticket, False, predecessor["reason"], checks)
    return PredicateResult(ticket, True, None, checks)


def evaluate_materialisation(*, predecessors: list[dict[str, Any]], is_ancestor,
                             semantics: str = "structural", live=None,
                             accepts: dict[str, Any] | None = None) -> dict[str, Any]:
    """The only check that runs *before* dispatch for tickets with blockers."""
    return predecessor_check(predecessors=predecessors, is_ancestor=is_ancestor,
                             semantics=semantics, live=live, accepts=accepts)
