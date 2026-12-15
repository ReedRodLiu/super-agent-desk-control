"""Stop, resume and dead-man: the paths that decide whether the coordinator may claim safety.

**Stop is verify-then-declare.** The sequence is fixed:

1. ``POST tickets/:id/stop`` for the live Ticket (pausing alone does not interrupt a
   running turn);
2. wait, bounded, for the Ticket to reach ``ended``;
3. ``POST executor/pause {paused:true}``;
4. disable the ``source:local-operator`` block;
5. move ``approval-*.json`` into ``quarantine/``;
6. re-``GET`` and assert ``paused=true``, ``enabled=false``, ``allowedIssue`` absent, and
   no approval in the spool;
7. only then record ``STOPPED``. Anything unconfirmed records ``STOP_FAILED`` with the
   concrete reason — never a clean stop.

**SIGKILL is not clean-up.** A killed process runs no code. What the design can prove —
and what this module implements — is that the *next* start detects the orphaned state
(host armed, runner lock free, ledger not running) and refuses to continue until a human
resumes: ``RUNNER_DIED``. There is no independent watchdog, and nothing here claims the
host is disarmed between the kill and the next start; the approval TTL is the bound in
that window.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import bounds, decisions, gate_status as gate_status_probe, host_facts, states
from .governance import Governance, GovernanceError
from .host_state import SOURCE_BLOCK, read_host_state
from .util import now_iso


TICKET_STOP_WAIT_SECONDS = 120
STOP_POLL_SECONDS = 2


@dataclass
class StopOutcome:
    ok: bool
    state: str
    reason: str
    facts: dict[str, Any]


def _goals_tickets(facts: host_facts.Facts, document: dict[str, Any]) -> list[dict[str, Any]]:
    """Every Host ticket that belongs to this goal, derived from the Issue numbers.

    M2: the ledger's own ``ticket_id`` is an observation, not the authority. A ticket
    the runner never observed (a late one, or one created after a crash) still belongs
    to this goal and must be stopped and verified like any other.
    """
    issues: set[int] = set()
    for record in (document.get("tickets") or {}).values():
        issue = (record or {}).get("issue")
        if not issue:
            continue
        try:
            issues.add(int(issue))
        except (TypeError, ValueError):
            continue
    rows: list[dict[str, Any]] = []
    for row in facts.tickets:
        issue = row.get("issue")
        try:
            number = int(issue) if issue is not None else None
        except (TypeError, ValueError):
            number = None
        if number is not None and number in issues:
            rows.append(row)
    # A ticket the ledger observed but that the facts could not show (detail page
    # unreadable, list view without channels) is still ours to stop and verify. It is
    # added with its own id so the wait cannot mistake "invisible" for "ended".
    seen = {str(row.get("id")) for row in rows if row.get("id")}
    for record in (document.get("tickets") or {}).values():
        ticket_id = (record or {}).get("ticket_id")
        if not ticket_id or str(ticket_id) in seen:
            continue
        rows.append({"id": str(ticket_id), "issue": (record or {}).get("issue"),
                     "state": "unknown", "unreadable": True})
    return rows


def _wait_ended(governance: Governance, document: dict[str, Any], ids: list[str], *,
                wait_seconds: int, poll_seconds: int) -> dict[str, Any]:
    """Ask each live ticket to stop, then wait, bounded, until the Host says it ended."""
    for ticket_id in ids:
        try:
            governance.host.stop_ticket(ticket_id)
        except Exception as error:  # noqa: BLE001 - reported, not raised: the *state* is the proof
            pass
    if not ids:
        # Nothing to stop because nothing was identified — but if a dispatch was
        # requested, that is exactly the state we must not call quiet.
        dispatched = [k for k, v in (document.get("tickets") or {}).items()
                      if isinstance(v, dict) and v.get("dispatch")]
        if dispatched:
            return {"ended": False,
                    "detail": f"a dispatch was requested for {dispatched} but no host ticket "
                              f"could be identified to stop", "open": []}
    deadline = time.monotonic() + max(0, wait_seconds)
    while True:
        facts = host_facts.read(governance, document)
        still_open = []
        for row in _goals_tickets(facts, document):
            if row.get("id") in ids and not host_facts.is_ended(row):
                still_open.append(row.get("id"))
        if not facts.tickets_readable:
            return {"ended": False, "detail": f"the host tickets could not be read: {facts.ticket_error}",
                    "open": still_open}
        if not still_open:
            return {"ended": True, "detail": f"{len(ids)} ticket(s) ended", "open": []}
        if time.monotonic() >= deadline:
            return {"ended": False, "detail": f"still open after {wait_seconds}s: {still_open}",
                    "open": still_open}
        time.sleep(min(poll_seconds, 0.25))


def _wait_ticket_lease_released(governance: Governance, *, ticket_id: str,
                                wait_seconds: int, poll_seconds: int) -> dict[str, Any]:
    """Wait, bounded, until the Gate says this exact Ticket no longer holds a lease."""
    deadline = time.monotonic() + max(0, wait_seconds)
    readings: list[str] = []
    while True:
        try:
            gate = governance.trust.gate_status()
        except Exception as error:  # noqa: BLE001 - an unreadable Gate is never released
            return {"ticket_id": ticket_id, "released": False,
                    "gate": {"state": gate_status_probe.UNREADABLE, "detail": str(error)},
                    "readings": readings + [gate_status_probe.UNREADABLE],
                    "detail": f"the Gate could not be read: {error}"}
        state = gate_status_probe.state_of(gate)
        readings.append(state)
        if state in (gate_status_probe.IDLE, gate_status_probe.NOT_CONFIGURED):
            return {"ticket_id": ticket_id, "released": True, "gate": gate,
                    "readings": readings}
        if state != gate_status_probe.HELD:
            return {"ticket_id": ticket_id, "released": False, "gate": gate,
                    "readings": readings,
                    "detail": f"the lease is {state}; refusing to wait or treat it as released"}
        if str(gate.get("ticket")) != str(ticket_id):
            return {"ticket_id": ticket_id, "released": False, "gate": gate,
                    "readings": readings,
                    "detail": f"the Gate is held by {gate.get('ticket')!r}, not Ticket {ticket_id!r}"}
        expected_repository = getattr(governance, "repository", None)
        held_repository = gate.get("repository")
        if expected_repository and held_repository and \
                str(expected_repository).lower() != str(held_repository).lower():
            return {"ticket_id": ticket_id, "released": False, "gate": gate,
                    "readings": readings,
                    "detail": f"Ticket {ticket_id!r} holds the lease for another repository"}
        if time.monotonic() >= deadline:
            return {"ticket_id": ticket_id, "released": False, "gate": gate,
                    "readings": readings,
                    "detail": f"Ticket {ticket_id!r} still holds the lease after {wait_seconds}s"}
        time.sleep(min(poll_seconds, 0.25))


def _reconcile_gate(facts: dict[str, Any], after: Any) -> None:
    """Make the stop record expose ONE Gate reading (architecture review G-3).

    ``governance.disarm`` reads the Gate once, and the post-disarm ``host_facts.read`` reads
    it again. A lease can appear between them, and a record that says
    ``disarm.verified.gate_idle: true`` while ``stop_checks`` fails ``gate_released`` is the
    same self-contradiction pilot 4 was stopped for — only the direction is different. When
    the two readings disagree, the strictest one wins and BOTH readings are kept, so the
    record says what happened instead of two different things.

    Pure on purpose: it takes two dicts, so the rule is testable without a Host.
    """
    disarm = facts.get("disarm")
    if not isinstance(disarm, dict) or not isinstance(disarm.get("gate"), dict):
        return
    earlier = gate_status_probe.state_of(disarm["gate"])
    later = gate_status_probe.state_of(after.gate)
    if earlier == later:
        return
    idle = (gate_status_probe.IDLE, gate_status_probe.NOT_CONFIGURED)
    strict = after.gate if later not in idle else disarm["gate"]
    facts["steps"].append(f"gate_readings_disagree: disarm={earlier} stop={later} "
                          f"kept={gate_status_probe.state_of(strict)}")
    disarm["gate_readings"] = {"disarm": earlier, "stop": later}
    disarm["gate"] = strict
    verified = disarm.get("verified")
    if isinstance(verified, dict):
        verified["gate_idle"] = gate_status_probe.state_of(strict) in idle
    after.gate = strict


def stop(governance: Governance, document: dict[str, Any], *, reason: str, by: str,
         wait_seconds: int = TICKET_STOP_WAIT_SECONDS, poll_seconds: int = STOP_POLL_SECONDS,
         acknowledge_unreadable_detail: str | None = None,
         wait_for_ticket_lease_seconds: int = 0,
         lease_ticket_id: str | None = None) -> StopOutcome:
    """Run the whole verify-then-declare sequence. Never raises for a failed verification.

    Two notes on honesty, recorded so no reader has to re-derive them:

    * A failed *stop request* (step 1) does not by itself block ``STOPPED``: what the
      declaration requires is that the ticket actually reached ``ended`` and the worker
      went quiet. A request that failed but a ticket that ended anyway is still a
      verified stop; a ticket that never ends is ``STOP_FAILED`` either way.
    * When no ticket id is recorded (e.g. dispatch was never observed), the stop
      re-polls the host for an open ticket belonging to this goal before declaring
      anything. A ticket created in the race window is **adopted**: its ended/quiet
      state is verified like any other, so a stop can no longer be declared over a
      still-running orphan. The adoption is recorded in ``facts["late_ticket"]``.
    """
    facts: dict[str, Any] = {"reason": reason, "by": by, "at": now_iso(), "steps": []}

    # Which tickets belong to this goal comes from the Host, filtered by Issue number —
    # never from the ledger's remembered id. A ticket created in the race window, or one
    # the runner never observed, is adopted here and verified like any other.
    before = host_facts.read(governance, document)
    rows = _goals_tickets(before, document)
    ids = [row.get("id") for row in rows if row.get("id") and not row.get("ended")]
    ledger_ids = {record.get("ticket_id") for record in (document.get("tickets") or {}).values()
                  if record.get("ticket_id")}
    late = [ticket_id for ticket_id in ids if ticket_id not in ledger_ids]
    facts["ticket_id"] = ids[0] if ids else None
    facts["tickets"] = ids
    if late:
        facts["late_ticket"] = {"ticket_id": late[0],
                                "detail": "a Ticket exists although the runner never observed it; "
                                          "its ended/quiet state is verified like any other"}

    # 1-2. Stop the tickets, then wait, bounded, for the Host to report them ended.
    ended = _wait_ended(governance, document, ids, wait_seconds=wait_seconds,
                        poll_seconds=poll_seconds)
    facts["ended"] = ended
    facts["steps"].append("ticket_ended_observed" if ended["ended"] else "ticket_end_timeout")

    lease_failure = None
    if wait_for_ticket_lease_seconds > 0 and ended["ended"]:
        expected_ticket = lease_ticket_id or facts.get("ticket_id")
        if not expected_ticket:
            lease_failure = "the accepted Ticket id is unknown, so its lease cannot be attributed"
            facts["ticket_lease"] = {"released": False, "detail": lease_failure}
        else:
            lease = _wait_ticket_lease_released(
                governance, ticket_id=str(expected_ticket),
                wait_seconds=wait_for_ticket_lease_seconds, poll_seconds=poll_seconds)
            facts["ticket_lease"] = lease
            facts["steps"].append(
                "ticket_lease_released" if lease["released"] else "ticket_lease_not_released")
            if not lease["released"]:
                lease_failure = lease.get("detail") or "the accepted Ticket lease was not released"

    # 3-6. Disarm: pause, disable, quarantine, verify.
    try:
        disarm_facts = governance.disarm(document)
        facts["disarm"] = disarm_facts
        facts["steps"].append("disarmed_and_verified")
    except GovernanceError as error:
        facts["disarm"] = error.extra.get("facts") or {"error": error.detail}
        facts["steps"].append(f"disarm_unverified: {error.detail}")
        return StopOutcome(False, states.STOP_FAILED, states.R_STOP_FAILED, facts)
    if lease_failure:
        facts["steps"].append(f"ticket_lease_failed: {lease_failure}")
        return StopOutcome(False, states.STOP_FAILED, states.R_STOP_FAILED, facts)

    # 7. Prove the world, not the request. M2-T4: "no live ticket" used to mean both
    #    "the ticket ended" and "there never was one", which turned the third pilot's
    #    rejection — an armed goal with no Ticket at all — into a clean stop. The seven
    #    facts below are now each established from the authority that owns them, and an
    #    unprovable fact is STOP_FAILED, never silence.
    after = host_facts.read(governance, document)
    # M4-C1 §B1/G-3: one Gate reading per stop record.
    _reconcile_gate(facts, after)
    # M4 §四 condition 2: the manual exit. It is a human acknowledgement with a reason, it
    # is recorded verbatim in the stop facts, and `decisions` lets it open only the two
    # facts that are unproven because the ticket *detail* pages were unreadable.
    acknowledgement = None
    if acknowledge_unreadable_detail:
        acknowledgement = {"by": by, "at": now_iso(), "reason": acknowledge_unreadable_detail}
        facts["steps"].append("unreadable_detail_acknowledged")
    checks = decisions.stop_checks(document=document, facts=after,
                                   acknowledge_unreadable_detail=acknowledgement)
    facts["checks"] = checks
    facts["steps"].append("world_verified" if checks["clean"] else "world_unverified")
    blocking = [name for name in checks["failed"]]
    blocking += [f"{name}_unproven" for name in checks["unknown"]]
    if not checks["clean"]:
        facts["blocking"] = blocking
        return StopOutcome(False, states.STOP_FAILED, states.R_STOP_FAILED, facts)
    return StopOutcome(True, states.STOPPED, reason, facts)


@dataclass
class DeadMan:
    """What a *starting* runner can detect about a previous one that died.

    ``host_armed`` is ``None`` (unknown) when the host could not be read: the caller
    must treat an unreadable host as a refusal, never as "not armed".
    """

    host_armed: bool | None
    lock_free: bool
    ledger_running: bool
    details: dict[str, Any]

    @property
    def checked(self) -> bool:
        return self.details.get("checked") is True

    @property
    def orphaned(self) -> bool:
        return self.host_armed is True and self.lock_free and not self.ledger_running


def detect_dead_man(governance: Governance, document: dict[str, Any], *, lock_free: bool) -> DeadMan:
    """Read the host and the ledger; do not change either.

    An armed host with a free runner lock and a ledger that does not say it is running
    means the previous runner is gone. The detector only *reports* that; the caller
    disarms and records ``RUNNER_DIED`` before anything else.

    Armed means the source is enabled **and** the host is not paused. ``paused`` is read
    from ``GET state`` only — the panel settings view does not carry it, and reading it
    from there silently produced ``None`` in an earlier revision, which made this
    detector never fire. An unreadable host leaves ``checked`` ``False`` and
    ``host_armed`` ``None`` — the caller refuses (``HOST_UNVERIFIED``) instead of
    assuming the host is disarmed.
    """
    try:
        state = read_host_state(governance.host)
        source = state.source(SOURCE_BLOCK)
    except Exception as error:  # noqa: BLE001 - an unreadable host is never "disarmed"
        return DeadMan(host_armed=None, lock_free=lock_free, ledger_running=False,
                       details={"error": f"cannot read the host: {error}", "checked": False})
    return DeadMan(
        host_armed=state.armed(SOURCE_BLOCK),
        lock_free=lock_free,
        ledger_running=bool((document.get("runner") or {}).get("active")),
        details={
            "enabled": source.enabled,
            "paused": state.paused,
            "pause_read": state.state_read,
            "allowed_issue": dict(source.config).get("allowedIssue"),
            "source_revision": source.revision,
            "active_workers": state.active_workers,
            "checked": True,
            "captured_at": state.captured_at,
        },
    )


def reconcile(ledger, document: dict[str, Any], *, host: Any) -> dict[str, Any]:
    """Replay the log forward and compare it with the document and the host.

    Returns the facts; the runner refuses to continue when anything disagrees. This is
    the "state is reconstructed, not guessed" check.
    """
    facts: dict[str, Any] = {"at": now_iso()}
    facts["chain"] = ledger.verify_chain()
    facts["replayed_state"] = ledger.replay_state_from_events()
    facts["document_state"] = document.get("state")
    facts["agrees"] = facts["replayed_state"] == facts["document_state"]
    try:
        open_tickets = host.list_tickets(state="open")
        rows = open_tickets.get("tickets") if isinstance(open_tickets, dict) else open_tickets
    except Exception as error:  # noqa: BLE001
        facts["open_tickets"] = {"error": str(error)}
        rows = []
    known = {record.get("ticket_id") for record in (document.get("tickets") or {}).values()}
    unknown = [row.get("id") or row.get("ticket_id") for row in (rows or [])
               if (row.get("id") or row.get("ticket_id")) not in known]
    facts["unknown_open_tickets"] = unknown
    facts["orphan_tickets"] = bool(unknown)
    return facts
