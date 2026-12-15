"""The pure decision layer: facts in, decision out, no I/O and no ledger writes.

M2 §四 asks for one tick shape — read the authorities, check governance, *compute* the
next decision with a pure function, perform at most one controlled write, read the fact
back, record an audit event. This module is the "compute" half. It imports nothing that
can talk to a Host, a Store, GitHub or a spool, which is what makes it testable against
input facts alone (layer 1 of the M2 acceptance) and what stops a decision from quietly
depending on a second copy of the state.

Two decisions live here:

* ``next_step`` — what to do with the ticket a RUNNING goal is advancing. It answers
  from the *facts*, never from a stored status: a Ticket that the Host has not created
  yet cannot be "dispatched", however many times we asked for it.
* ``stop_checks`` — the seven facts a stop must prove before it may claim safety. The
  third pilot is the regression: the goal was armed and the approval was rejected, so
  there was no Ticket at all — and the old code answered "no live ticket" for *both*
  "the Ticket ended" and "there is no Ticket", which turned "nothing was ever created"
  into a clean stop.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import gate_facts as gate_status_probe, host_facts, states


@dataclass
class Decision:
    """One computed next step. ``kind`` is what the caller switches on."""

    kind: str
    reason: str | None = None
    detail: Any = None
    facts: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "reason": self.reason, "detail": self.detail, "facts": dict(self.facts)}


#: Kinds the runner knows: evaluate the ticket's predicates, wait, pause, stop, refuse.
EVALUATE = "evaluate"
WAIT = "wait"
PAUSE = "pause"
STOP = "stop"
REFUSE = "refuse"


def accepted_keys(document: dict[str, Any]) -> set[str]:
    """Tickets a human has accepted. A governance fact (M2 keeps these)."""
    return {str(key) for key in (document.get("accepts") or {}) if key}


def live_key(document: dict[str, Any]) -> str | None:
    """The ticket an in-flight goal is advancing: the first one nobody accepted yet.

    M2 replaced the stored ``status`` with this derivation. It reads only the order and
    the human acceptance record, so it cannot disagree with itself.
    """
    accepted = accepted_keys(document)
    for key in document.get("order") or []:
        if str(key) not in accepted:
            return str(key)
    return None


def all_accepted(document: dict[str, Any]) -> bool:
    order = [str(key) for key in document.get("order") or []]
    return bool(order) and all(key in accepted_keys(document) for key in order)


def next_step(*, document: dict[str, Any], facts: host_facts.Facts, ticket: host_facts.TicketFacts,
              host_alive: bool = True) -> Decision:
    """Decide what a RUNNING goal does with ``ticket`` this tick.

    Order matters: uncertainty first (never adopt a guess), then the Host's own verdict
    (a failed Ticket ends the goal), then a dispatch that never became a Ticket, and
    only then the predicate evaluation that the evidence module performs.
    """
    if ticket.state == host_facts.UNKNOWN:
        return Decision(REFUSE, states.R_HOST_UNVERIFIED,
                        f"the host facts for {ticket.key} could not be read: {ticket.detail}",
                        ticket.as_dict())
    if ticket.state == host_facts.AMBIGUOUS:
        return Decision(STOP, states.R_DUPLICATE_RISK, ticket.detail, ticket.as_dict())
    if ticket.state == host_facts.FAILED:
        return Decision(STOP, states.R_TICKET_FAILED,
                        {"ticket": ticket.key, "host": ticket.as_dict()}, ticket.as_dict())
    if ticket.state == host_facts.REQUESTED:
        return Decision(REFUSE, states.R_DISPATCH_NOT_OBSERVED,
                        f"{ticket.key}: a dispatch was requested but no host ticket claims Issue #{ticket.issue}",
                        ticket.as_dict())
    if ticket.state == host_facts.NOT_REQUESTED:
        return Decision(REFUSE, states.R_DUPLICATE_RISK,
                        f"RUNNING with a ticket ({ticket.key}) nobody dispatched", ticket.as_dict())
    if not host_alive:
        return Decision(REFUSE, states.R_RUNNER_DIED,
                        "the host stopped answering while a ticket was live", ticket.as_dict())
    return Decision(EVALUATE, None, None, ticket.as_dict())


def _check(ok: bool | None, detail: str, *, ackable: str | None = None) -> dict[str, Any]:
    """One fact. ``ackable`` names the only kind of acknowledgement that may open it.

    M4 §四 condition 2: a fact that is unproven *because a detail page could not be read*
    can wedge a stop over an already-ended Ticket. Only that kind of fact may be opened by
    a human acknowledgement, and only to ``True`` from ``None`` — never from ``False``.
    """
    check: dict[str, Any] = {"ok": ok, "detail": detail}
    if ackable:
        check["ackable"] = ackable
    return check


def _approval_ids(document: dict[str, Any], key: str | None,
                  record: dict[str, Any]) -> list[str]:
    """Every approval id we hold for this ticket, wherever the writer put it.

    The arm writes ``tickets[key].dispatch``; the CLI writes ``approvals[]`` rows
    tagged with the ticket. Pending an explicit intent record, both are searched —
    a stop must not look clean merely because it looked in the wrong place.
    """
    found: list[str] = []
    dispatch = record.get("dispatch") if isinstance(record.get("dispatch"), dict) else {}
    for candidate in (record.get("approval_id"), dispatch.get("approval_id")):
        if candidate:
            found.append(str(candidate))
    for row in document.get("approvals") or []:
        if not isinstance(row, dict) or not row.get("id"):
            continue
        if key is not None and str(row.get("ticket") or "") not in ("", str(key)):
            continue
        found.append(str(row["id"]))
    seen: list[str] = []
    for item in found:
        if item not in seen:
            seen.append(item)
    return seen


def _approved_consumed(facts: host_facts.Facts, record: dict[str, Any],
                       ids: list[str] | None = None) -> dict[str, Any]:
    """Did the Vendor consume this ticket's approval? Only its KV answers that.

    Every approval the ledger holds for the ticket is asked, not just the first: a
    re-sign leaves the older row in ``approvals[]`` while the arm only ever arms the
    newest file, so asking one row is how a consumed approval looks unconsumed.

    * any consumed  -> ``False`` (it was consumed; that is the fact)
    * any unknown   -> ``None`` (unproven)
    * all known, none consumed -> ``True``
    """
    dispatch = record.get("dispatch") if isinstance(record.get("dispatch"), dict) else {}
    candidates = list(ids or [])
    if not candidates:
        for candidate in (record.get("approval_id"), dispatch.get("approval_id")):
            if candidate:
                candidates.append(str(candidate))
    if not candidates:
        return _check(None, "the ledger records no approval id for this ticket, so no "
                            "consumption record can be looked up")

    consumed: list[str] = []
    unknown: list[str] = []
    clear: list[str] = []
    for approval_id in candidates:
        known = (facts.approvals or {}).get(str(approval_id))
        if known is None:
            unknown.append(f"{approval_id} (not read)")
        elif not known.get("known"):
            unknown.append(f"{approval_id} (vendor store: {known.get('detail')})")
        elif known.get("consumed"):
            consumed.append(str(approval_id))
        else:
            clear.append(str(approval_id))
    if consumed:
        return _check(False, "the vendor consumed approval(s) " + ", ".join(consumed))
    if unknown:
        return _check(None, "no consumption record could be read for " + ", ".join(unknown))
    return _check(True, "the vendor's store holds no consumption record for "
                        + ", ".join(clear))



def _issue_number(row: dict[str, Any]) -> int | None:
    """The Issue a host row names, or None. Raw rows are data, so never raise on them."""
    value = (row or {}).get("issue")
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def stop_checks(*, document: dict[str, Any], facts: host_facts.Facts, key: str | None = None,
                acknowledge_unreadable_detail: dict[str, Any] | None = None) -> dict[str, Any]:
    """The seven facts a stop must establish before it may claim ``STOPPED``.

    ``ok=None`` means "not proven" and is *not* a pass: the caller must record
    ``STOP_FAILED`` with the reasons. Every check names where it looked.

    ``acknowledge_unreadable_detail`` is the M4 §四 condition-2 manual exit: a human, with
    a reason, may open exactly the two facts that are unproven because the Host's ticket
    *detail* pages could not be read while the ticket list itself was readable. It cannot
    open a fact that is ``False`` (a ticket we can see is open), it cannot touch the other
    five facts, and it never reaches the acceptance predicates — those are decided in
    ``runner`` from evidence, not from a stop verdict.
    """
    order = [str(k) for k in document.get("order") or []]
    key = key or live_key(document) or (order[0] if order else None)
    record: dict[str, Any] = {}
    if key:
        record = (document.get("tickets") or {}).get(key) or {}
    ticket = host_facts.ticket_facts(document, facts, key) if key else None
    approval_ids = _approval_ids(document, key, record)
    issue = record.get("issue")
    checks: dict[str, dict[str, Any]] = {}

    source = facts.sources.get("local-operator") or {}
    source_value = source.get("value") if isinstance(source, dict) else None
    if not isinstance(source_value, dict) or not source_value:
        checks["source_disabled"] = _check(None, "the local-operator source block could not be read")
    else:
        enabled = bool(source_value.get("enabled"))
        checks["source_disabled"] = _check(not enabled,
                                           "source:local-operator is enabled" if enabled
                                           else "source:local-operator is disabled")

    # Whether the approval was consumed matters only where it can still change the
    # answer: a dispatch with no Ticket behind it. Once a Ticket exists, consumption is
    # the expected behaviour, not a hazard.
    if ticket is not None and ticket.state in (host_facts.OBSERVED, host_facts.WORKER_OBSERVED,
                                               host_facts.ENDED, host_facts.FAILED):
        checks["approval_not_consumed"] = _check(
            True, "a host ticket exists, so the approval was consumed as intended")
    elif ticket is not None and ticket.state == host_facts.REQUESTED:
        checks["approval_not_consumed"] = _approved_consumed(facts, record, approval_ids)
    else:
        # No dispatch record and no Ticket we can see. That is benign only if the Vendor
        # has not consumed this ticket's approval: if it has, our own record of the
        # request was lost (crash between spooling and recording) and we cannot prove
        # which side of the seam we are on.
        if not approval_ids:
            # Nothing was ever requested for this ticket, so there is nothing that could
            # have been consumed. This is the plain "nothing started yet" stop.
            checks["approval_not_consumed"] = _check(
                True, "no dispatch was requested and this ticket carries no approval")
            consumed = None
        else:
            consumed = _approved_consumed(facts, record, approval_ids)
        if consumed is None:
            pass
        elif consumed["ok"] is False:
            checks["approval_not_consumed"] = _check(
                None, "no dispatch was recorded, yet " + consumed["detail"]
                      + " — the request record is missing")
        elif consumed["ok"] is None:
            checks["approval_not_consumed"] = _check(
                None, "no dispatch was recorded and " + consumed["detail"])
        else:
            checks["approval_not_consumed"] = _check(
                True, "no dispatch was requested and " + consumed["detail"])

    rows = host_facts.candidates_for(facts, int(issue) if issue else None)
    open_rows = [row for row in rows if not (row.get("ended") or row.get("outcome"))]
    # S14: an open ticket we cannot attribute to this goal is live work, whichever Issue
    # it claims. The ackable exit covers *unreadable detail*; it must never cover a row
    # we can read and cannot account for — that is a second Worker, not a blind spot.
    known_ids = {str(entry.get("ticket_id")) for entry in (document.get("tickets") or {}).values()
                 if entry.get("ticket_id")}
    goal_issues = {int(entry["issue"]) for entry in (document.get("tickets") or {}).values()
                   if entry.get("issue")}
    unattributable = [row for row in (facts.tickets or [])
                      if not (row.get("ended") or row.get("outcome"))
                      and str(row.get("id") or row.get("ticket_id") or "") not in known_ids
                      # A row that names one of *this* goal's Issues is attributable by
                      # Issue (open_rows above decides it); the orphan rule is for rows we
                      # cannot place at all.
                      and (_issue_number(row) is None or _issue_number(row) not in goal_issues)]
    # S19(a): the Host is the authority on "ended", but an ended row that still carries a
    # running assignment contradicts itself. That is not a blind spot to open with an
    # acknowledgement — it is work the Host cannot account for, so it blocks.
    contradictory = [row for row in (facts.tickets or [])
                     if (row.get("ended") or row.get("outcome"))
                     and any(str(item.get("state") or "") in {"running", "pending"}
                             for item in (row.get("assignments") or []))]
    # A list we could read but whose detail pages we could not is NOT evidence that no
    # ticket exists: the summary view carries no Issue, so a failed detail page removes
    # the only way to correlate. "Not proven" is the honest answer, never "clean".
    unproven_detail = bool(facts.detail_error) and not rows and bool(
        record.get("ticket_id") or record.get("dispatch") or approval_ids)
    if not facts.tickets_readable:
        checks["no_live_ticket"] = _check(None, f"the host tickets could not be read: {facts.ticket_error}")
    elif ticket is not None and ticket.state in (host_facts.OBSERVED, host_facts.WORKER_OBSERVED,
                                                 host_facts.REQUESTED):
        # The ticket we track is itself the evidence, even when the summary view cannot
        # name its Issue: an open ticket is never a clean stop.
        checks["no_live_ticket"] = _check(
            False, f"the host ticket {ticket.ticket_id or '(requested)'} for this goal is open")
    elif unattributable:
        checks["no_live_ticket"] = _check(
            False, f"{len(unattributable)} open host ticket(s) cannot be attributed to this goal: "
                   f"{sorted(str(row.get('id') or row.get('ticket_id')) for row in unattributable)}")
    elif unproven_detail:
        checks["no_live_ticket"] = _check(
            None, f"the host tickets could be listed but their detail pages could not be read "
                  f"({facts.detail_error}), so no ticket can be attributed to Issue #{issue}",
            ackable="unreadable-detail")
    elif ticket is not None and ticket.state == host_facts.AMBIGUOUS:
        checks["no_live_ticket"] = _check(False, ticket.detail)
    elif open_rows:
        checks["no_live_ticket"] = _check(False, f"{len(open_rows)} host ticket(s) still open for Issue #{issue}")
    elif rows:
        checks["no_live_ticket"] = _check(True, f"{len(rows)} host ticket(s) for Issue #{issue}, all ended")
    else:
        checks["no_live_ticket"] = _check(True, f"no host ticket was ever created for Issue #{issue}")

    # A worker is live if an assignment is still running *or* the ticket still names a
    # worker process. The fixture models the second case (it keeps `worker` when a stop
    # cannot reach it); the real Vendor record carries no `worker` key at all.
    assignments = []
    workers = []
    for row in rows:
        assignments.extend(row.get("assignments") or [])
        if row.get("worker"):
            workers.append(row.get("worker"))
    running = [a for a in assignments if str(a.get("state") or "") in {"running", "pending"}]
    orphan_assignments = [assignment for row in unattributable
                          for assignment in (row.get("assignments") or [])
                          if str(assignment.get("state") or "") in {"running", "pending"}]
    orphan_workers = [row.get("worker") for row in unattributable if row.get("worker")]
    if not facts.tickets_readable:
        checks["no_live_worker"] = _check(None, f"the host tickets could not be read: {facts.ticket_error}")
    elif ticket is not None and ticket.state == host_facts.WORKER_OBSERVED:
        checks["no_live_worker"] = _check(
            False, f"the host ticket {ticket.ticket_id} still records a worker")
    elif contradictory:
        checks["no_live_worker"] = _check(
            False, f"{len(contradictory)} host ticket(s) are marked ended but still carry a "
                   f"running assignment: "
                   f"{sorted(str(row.get('id') or row.get('ticket_id')) for row in contradictory)}")
    elif orphan_assignments or orphan_workers:
        checks["no_live_worker"] = _check(
            False, f"{len(orphan_assignments)} unattributable assignment(s) still running"
            if orphan_assignments else f"unattributable ticket(s) still name a worker: {orphan_workers}")
    elif unproven_detail:
        checks["no_live_worker"] = _check(
            None, f"the host tickets could be listed but their detail pages could not be read "
                  f"({facts.detail_error}), so no assignment can be attributed to Issue #{issue}",
            ackable="unreadable-detail")
    elif running or workers:
        checks["no_live_worker"] = _check(
            False, f"{len(running)} assignment(s) still running" if running
            else f"{len(workers)} ticket(s) still name a live worker: {workers}")
    else:
        checks["no_live_worker"] = _check(True, "no assignment is running and no ticket names a worker")

    gate = facts.gate or {}
    gate_state = gate_status_probe.state_of(gate)
    if gate_state == gate_status_probe.NOT_CONFIGURED:
        checks["gate_released"] = _check(True, "no gate is configured for this rig")
    elif gate_state == gate_status_probe.UNREADABLE:
        checks["gate_released"] = _check(
            None, f"the gate is configured but unreadable ({gate.get('error')}: {gate.get('detail')})")
    elif gate_state == gate_status_probe.STALE:
        checks["gate_released"] = _check(
            False, f"a stale lease for {gate.get('ticket')} remains at {gate.get('state_dir')}; the gate "
                   f"refuses a new hold until it is recovered, so this is not a clean stop "
                   f"({gate.get('detail')})")
    elif gate_state == gate_status_probe.HELD:
        checks["gate_released"] = _check(
            False, f"the gate still holds a lease for {gate.get('ticket')} ({gate.get('detail')})")
    else:
        checks["gate_released"] = _check(True, "the gate reports no lease")

    spool = [name for name in facts.spool if name.startswith("approval-")]
    checks["spool_clear"] = _check(not spool,
                                   f"the spool still holds {spool}" if spool else "the spool holds no approval")

    if facts.paused is None:
        checks["executor_paused"] = _check(None, "the executor's pause state could not be read")
    else:
        checks["executor_paused"] = _check(bool(facts.paused),
                                           "the executor is paused" if facts.paused
                                           else "the executor is not paused")

    # The manual exit, applied where it is allowed and recorded where it was applied. A
    # fact that is already True or False is not touched; an acknowledgement that applies to
    # nothing is still recorded, so a reader can see it changed nothing.
    acknowledgement: dict[str, Any] | None = None
    if acknowledge_unreadable_detail:
        applied = [name for name, check in checks.items()
                   if check.get("ackable") == "unreadable-detail" and check["ok"] is None]
        for name in applied:
            checks[name]["ok"] = True
            checks[name]["acknowledged"] = dict(acknowledge_unreadable_detail)
            checks[name]["detail"] += ("; opened by a human acknowledgement of the unreadable "
                                       "ticket detail (" + str(acknowledge_unreadable_detail.get("reason")) + ")")
        acknowledgement = {**dict(acknowledge_unreadable_detail), "applied": applied}

    unknown = [name for name, check in checks.items() if check["ok"] is None]
    failed = [name for name, check in checks.items() if check["ok"] is False]
    return {
        "clean": not unknown and not failed,
        "checks": checks,
        "unknown": unknown,
        "failed": failed,
        **({"acknowledgement": acknowledgement} if acknowledgement is not None else {}),
        "key": key,
        "issue": issue,
        "detail": ("proved: " + ", ".join(sorted(checks))) if not unknown and not failed else
                  ("unproven: " + ", ".join(unknown) if unknown else "refuted: " + ", ".join(failed)),
    }


def stop_reason(verdict: dict[str, Any]) -> str:
    """The state reason a stop records: STOPPED only when every fact was proven."""
    return states.R_STOP_FAILED if not verdict.get("clean") else states.R_HUMAN_STOP


__all__ = [
    "EVALUATE", "PAUSE", "REFUSE", "STOP", "WAIT", "Decision", "accepted_keys", "all_accepted",
    "live_key", "next_step", "stop_checks", "stop_reason",
]