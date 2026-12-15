"""The goal acceptance report: a deterministic document built only from the ledger.

The report is generated, not authored, so it cannot claim an act the ledger did not
record. It attributes every human act (plan review, two signatures, each merge, the
final acceptance) and states plainly which capabilities were never exercised.

``render`` is used by ``goal report`` and attached to ``goal accept``; the M4-C1
acceptance bundle in ``docs/`` quotes this output.
"""

from __future__ import annotations

from typing import Any

from . import states
from .util import now_iso


HUMAN_ACTS = {
    "plan_review": "the operator reviewed and signed the Plan Envelope",
    "tier2_signature": "the operator signed one per-Issue approval",
    "merge": "the operator merged the PR",
    "ticket_accept": "the operator accepted a ticket head without a GitHub review",
    "goal_accept": "the operator accepted the goal",
}


def _ticket_lines(document: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for key in document.get("order") or []:
        record = (document.get("tickets") or {}).get(key) or {}
        lines.append(f"### {key}")
        lines.append("")
        lines.append(f"- Issue: #{record.get('issue')}")
        lines.append(f"- DSH Ticket: `{record.get('ticket_id')}` (short name `{record.get('ticket_short_name')}`)")
        lines.append(f"- Branch: `{record.get('branch')}`")
        lines.append(f"- PR: #{record.get('pr')} at head `{record.get('head_sha')}`")
        lines.append(f"- CI: {record.get('ci')}")
        review = record.get("review") or {}
        lines.append(f"- Review: {review.get('source')} ({review.get('operator')}) at `{review.get('head_sha')}`")
        lines.append(f"- Merge commit: `{record.get('merge_commit')}`")
        # M2: there is no stored status. The two facts that replaced it are separate:
        # whether we asked for the dispatch, and whether a human accepted the ticket.
        lines.append(f"- Dispatch requested: {'yes' if record.get('dispatch') else 'no'} "
                     f"(accepted: {'yes' if key in (document.get('accepts') or {}) else 'no'})")
        dependency = record.get("code_dependency") or {}
        lines.append(f"- Structural code dependency: declared={dependency.get('declared')}, "
                     f"verified={dependency.get('verified')}")
        dispatch = record.get("dispatch") or {}
        if dispatch:
            lines.append(f"- Authorization: approval `{dispatch.get('approval_id')}` bound to issue "
                         f"#{dispatch.get('issue')}, settings revision {dispatch.get('revision')}")
        lines.append("")
    return lines


def render(document: dict[str, Any], *, generated_at: str | None = None) -> str:
    generated = generated_at or now_iso()
    goal = document.get("goal") or {}
    admission = document.get("admission") or {}
    # M3: there is no Tier-1 envelope any more. The goal-level authorization is the
    # operator's signature over the whole execution; the report names it rather than
    # printing the envelope nonce it used to carry.
    authorization = (document.get("goal_authorization") or {})
    signed = authorization.get("document") or {}
    bounds = document.get("bounds") or {}
    counters = document.get("counters") or {}
    order = document.get("order") or []

    lines: list[str] = []
    lines.append(f"# Goal report — {document.get('goal_id')}")
    lines.append("")
    lines.append(f"- Generated: {generated}")
    lines.append(f"- State: **{document.get('state')}**" + (f" ({document.get('state_reason')})" if document.get("state_reason") else ""))
    lines.append(f"- Repository: `{goal.get('repository')}` (project `{goal.get('project_id')}`)")
    lines.append(f"- Goal: {goal.get('text')}")
    lines.append(f"- Goal text SHA-256: `{goal.get('text_sha256')}`")
    lines.append(f"- Admission: **{admission.get('mode')}** — real Level-0 admission: "
                 f"{'VERIFIED' if admission.get('real_level0_verified') else 'NOT YET VERIFIED FOR M4-C1'}")
    lines.append(f"- Plan SHA-256: `{(document.get('plan') or {}).get('sha256')}`")
    lines.append(f"- Execution order: {order}")
    if signed:
        lines.append(f"- Goal authorization: `{signed.get('authorization_id')}` "
                     f"(sha256 `{str(authorization.get('authorization_sha256'))[:16]}…`), "
                     f"issued {signed.get('issued_at')}, expires {signed.get('expires_at')}")
    else:
        lines.append("- Goal authorization: none recorded (fixture rig)")
    lines.append("")
    lines.append("## Bounds and counters")
    lines.append("")
    lines.append(f"- max_tickets={bounds.get('max_tickets')}, "
                 f"max_wall_clock_min={bounds.get('max_wall_clock_min')}, "
                 f"max_prs={bounds.get('max_prs')}, "
                 f"approval TTL={bounds.get('approval_ttl_seconds')}s")
    lines.append(f"- dispatch_requests={counters.get('dispatch_requests')}, "
                 f"tickets_observed={counters.get('tickets_observed')}, "
                 f"prs_observed={counters.get('prs_observed')}")
    lines.append("")
    lines.append("## Tickets")
    lines.append("")
    lines.extend(_ticket_lines(document))
    lines.append("## Human acts recorded")
    lines.append("")
    acts: list[str] = []
    if signed.get("signature"):
        acts.append(f"- {HUMAN_ACTS['plan_review']} (`{signed.get('operator')}`, "
                    f"authorization `{signed.get('authorization_id')}`)")
    for approval in document.get("approvals") or []:
        acts.append(f"- {HUMAN_ACTS['tier2_signature']}: issue #{approval.get('issue')}, "
                    f"approval `{approval.get('id')}`, expires {approval.get('expires_at')}")
    for key, record in (document.get("tickets") or {}).items():
        if record.get("merge_commit"):
            acts.append(f"- {HUMAN_ACTS['merge']}: {key} merge commit `{record.get('merge_commit')}`")
    for key, record in (document.get("accepts") or {}).items():
        if record:
            acts.append(f"- {HUMAN_ACTS['ticket_accept']}: {key} head `{record.get('sha')}`")
    if document.get("goal_accept"):
        accepts = document["goal_accept"]
        acts.append(f"- {HUMAN_ACTS['goal_accept']} at {accepts.get('at')} "
                    f"by `{accepts.get('operator') or accepts.get('by')}`")
    lines.extend(acts or ["- (none recorded)"])
    lines.append("")
    lines.append("## Stop / resume")
    lines.append("")
    if document.get("stop"):
        lines.append(f"- stop: {document['stop'].get('reason')} by {document['stop'].get('by')} at {document['stop'].get('at')}")
    if document.get("resume"):
        lines.append(f"- resume: {document['resume'].get('reason')} at {document['resume'].get('at')}")
    if not document.get("stop") and not document.get("resume"):
        lines.append("- none")
    lines.append("")
    lines.append("## What this goal did NOT demonstrate")
    lines.append("")
    lines.append("- No automatic merge, no push to `main`, no memory write.")
    lines.append("- No structural code dependency was verified: T2 does not prove it imports T1's function "
                 "from `main` (see C1-CONFLICT-1).")
    lines.append("- No real Level-0 admission: the project was **fixture-admitted**; the real Portfolio remains "
                 "`WAITING` and the Pilot remains `paused=true`, `READ_ONLY`, with Local Operator disabled.")
    if admission.get("mode") != "real-act":
        lines.append("- The host in this run was an isolated fixture, not a Pilot deployment.")
    lines.append("")
    return "\n".join(lines)


def summary(document: dict[str, Any]) -> dict[str, Any]:
    return {
        "goal_id": document.get("goal_id"),
        "state": document.get("state"),
        "reason": document.get("state_reason"),
        "orders": document.get("order"),
        "tickets": [
            # M2: derived for display. `accepted` is the human decision; `dispatch`
            # is our request; nothing here is a stored execution state.
            {"key": key,
             "accepted": key in (document.get("accepts") or {}),
             "dispatch_requested": bool((document["tickets"][key] or {}).get("dispatch")),
             "ticket_id": (document["tickets"][key] or {}).get("ticket_id"),
             "pr": (document["tickets"][key] or {}).get("pr"),
             "head_sha": (document["tickets"][key] or {}).get("head_sha")}
            for key in document.get("order") or []
        ],
        "human_acts": len([a for a in (document.get("accepts") or {})]),
        "goal_accept": bool(document.get("goal_accept")),
        "code_dependency_verified": [
            {"key": key, "verified": ((document["tickets"][key] or {}).get("code_dependency") or {}).get("verified")}
            for key in document.get("order") or []
        ],
    }
