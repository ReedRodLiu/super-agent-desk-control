"""One read of the facts the DSH Host, its Store, the Gate and the spool already own.

M2 deletes the coordinator's own ticket state machine. Everything that used to be
stored as ``tickets[key]["status"]`` — was a Ticket created, is a Worker running, was
the approval consumed, does the Gate hold a lease — is derived here, from the Host's
own records, on every tick.

Two rules make this module the only place that knows the wire shapes:

* **The Vendor and our fixture publish different shapes.** The real Vendor nests the
  Issue number under ``ticket.mandate.basis.scope.issue`` and reports ``pull`` /
  ``follows``; the fixture writes a top-level ``issue`` and an ``execution.name``.
  ``normalise_ticket`` folds both into one record, so no caller has to guess.
* **No candidate is better than a guess.** A Ticket is matched to a ledger ticket by
  the Issue number it was created from. Zero matches means "not observed yet"; more
  than one means the binding is ambiguous and the caller must fail closed rather than
  adopt whichever row happened to come back first.

Everything here is read-only. The one place that writes is the Host itself.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import gate_status as gate_status_probe
from .host_state import read_paused
from .trust import STORE_UNREADABLE
from .util import now_iso


#: The execution states the coordinator derives instead of storing. ``not_requested``
#: is a decision the coordinator owns (nobody asked for this Ticket yet); every other
#: value comes from the Host. ``unknown`` is not ``absent`` — an unreadable Host proves
#: nothing, and callers must treat it as a failure to prove, never as a clean absence.
NOT_REQUESTED = "not_requested"
REQUESTED = "requested"
OBSERVED = "observed"
WORKER_OBSERVED = "worker_observed"
ENDED = "ended"
FAILED = "failed"
AMBIGUOUS = "ambiguous"
UNKNOWN = "unknown"

TERMINAL = {ENDED, FAILED}


@dataclass
class TicketFacts:
    """What the Host says about one ledger ticket, right now."""

    key: str
    issue: int | None
    state: str
    ticket_id: str | None = None
    short_name: str | None = None
    branch: str | None = None
    title: str | None = None
    assignments: list[dict[str, Any]] = field(default_factory=list)
    worker: Any = None
    pull: dict[str, Any] | None = None
    follows: list[dict[str, Any]] = field(default_factory=list)
    ended: dict[str, Any] | None = None
    candidates: int = 0
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "issue": self.issue,
            "state": self.state,
            "ticket_id": self.ticket_id,
            "short_name": self.short_name,
            "branch": self.branch,
            "assignments": list(self.assignments),
            "worker": self.worker,
            "pull": dict(self.pull) if self.pull else None,
            "ended": dict(self.ended) if self.ended else None,
            "candidates": self.candidates,
            "detail": self.detail,
        }


@dataclass
class Facts:
    """One read of every authority a tick is allowed to consult."""

    at: str
    tickets: list[dict[str, Any]] = field(default_factory=list)
    tickets_readable: bool = True
    ticket_error: str | None = None
    ticket_source: str = ""
    gate: dict[str, Any] = field(default_factory=dict)
    approvals: dict[str, dict[str, Any]] = field(default_factory=dict)
    issues: dict[str, Any] = field(default_factory=dict)
    spool: list[str] = field(default_factory=list)
    paused: bool | None = None
    #: `GET tickets/<id>` per open ticket. The list view reports assignment *counts* and
    #: omits the mandate, so the detail page is where the authority says what is running.
    details: dict[str, dict[str, Any]] = field(default_factory=dict)
    detail_error: str | None = None
    sources: dict[str, dict[str, Any]] = field(default_factory=dict)
    policy_version: str | None = None
    settings_error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "at": self.at,
            "tickets_readable": self.tickets_readable,
            "tickets": len(self.tickets),
            "ticket_source": self.ticket_source,
            "ticket_error": self.ticket_error,
            "gate": dict(self.gate),
            "approvals": dict(self.approvals),
            "issues": dict(self.issues),
            "spool": list(self.spool),
            "paused": self.paused,
            "details": sorted(self.details),
            "detail_error": self.detail_error,
            "sources": {name: dict(value) for name, value in self.sources.items()},
            "policy_version": self.policy_version,
            "settings_error": self.settings_error,
        }


# --- the wire -> our record -----------------------------------------------------------------------------


def _issue_of(row: dict[str, Any]) -> int | None:
    """The Issue number a Host Ticket was created from, whichever shape it is in."""
    candidates = [
        row.get("issue"),
        (row.get("origin") or {}).get("issue") if isinstance(row.get("origin"), dict) else None,
        ((row.get("mandate") or {}).get("basis") or {}).get("scope", {}).get("issue")
        if isinstance(row.get("mandate"), dict) else None,
    ]
    for channel in row.get("channels") or []:
        if not isinstance(channel, dict):
            continue
        # The Vendor's stored record nests `address.issueUrl`; the panel's detail view
        # exposes a flat `url` (`channelLink`) and omits the stored scope entirely.
        address = channel.get("address") if isinstance(channel.get("address"), dict) else {}
        for url in (address.get("issueUrl"), channel.get("url")):
            if isinstance(url, str) and "/issues/" in url:
                tail = url.rsplit("/issues/", 1)[1]
                if tail.isdigit():
                    candidates.append(int(tail))
    for value in candidates:
        try:
            number = int(value)
        except (TypeError, ValueError):
            continue
        if number > 0:
            return number
    return None


def normalise_ticket(row: dict[str, Any]) -> dict[str, Any]:
    """Fold the Vendor's Ticket record and the fixture's into one dictionary."""
    row = row if isinstance(row, dict) else {}
    execution = row.get("execution") if isinstance(row.get("execution"), dict) else {}
    ended = row.get("ended")
    if isinstance(ended, bool):
        ended = {"at": row.get("endedAt"), "by": None, "outcome": None}
    if ended is None and (row.get("endedAt")
                          or str(row.get("state") or "").lower() == "ended"):
        # The fixture ends a ticket by setting `state`/`endedAt`; the Vendor nests an
        # `ended` object. One normalised shape, so callers never guess.
        ended = {"at": row.get("endedAt"), "by": "executor" if row.get("outcome") else None,
                 "outcome": row.get("outcome")}
    raw_assignments = row.get("assignments")
    assignments = [a for a in raw_assignments if isinstance(a, dict)] if isinstance(raw_assignments, list) else []
    # The list view reports a count and a session id; the detail view reports the list.
    assignment_count = raw_assignments if isinstance(raw_assignments, int) else len(assignments)
    pull = row.get("pull") if isinstance(row.get("pull"), dict) else None
    mandate = row.get("mandate") if isinstance(row.get("mandate"), dict) else {}
    basis = mandate.get("basis") if isinstance(mandate.get("basis"), dict) else {}
    scope = basis.get("scope") if isinstance(basis.get("scope"), dict) else {}
    approval_id = row.get("approvalId") or scope.get("approvalId")
    # The real panel does not publish the execution record: the ticket detail reports the
    # worktree as `directory`, and `<worktrees>/<execution.name>` is exactly the identity
    # the worker branch is named from. The fixture publishes `execution.name` directly, and
    # `read()` stores already-normalised rows. One derivation for all three, so no caller
    # has to guess — and `agent/<short_name>` is never invented from anything else.
    directory = str(row.get("directory") or execution.get("directory") or "")
    derived = Path(directory).name if directory and directory.strip("/") else None
    short_name = (execution.get("name") or row.get("name") or row.get("short_name")
                  or derived)
    return {
        "id": row.get("id"),
        "issue": _issue_of(row),
        "title": row.get("title"),
        # Idempotent: `read()` stores host rows, and a caller may pass one back in.
        "short_name": short_name,
        "branch": (execution.get("branch") or row.get("branch")
                   or (f"agent/{short_name}" if short_name else None)),
        "assignments": assignments,
        "assignment_count": assignment_count,
        "session_id": row.get("sessionId") or row.get("session_id") or "",
        "worker": row.get("worker"),
        "pull": pull,
        "follows": [f for f in (row.get("follows") or []) if isinstance(f, dict)],
        "ended": ended if isinstance(ended, dict) else None,
        "state": str(row.get("state") or ""),
        "outcome": str(row.get("outcome") or ""),
        "approval_id": approval_id,
    }


#: How many open tickets one read may expand into detail pages. The coordinator runs at
#: most one writer, so the real figure is one or two; the cap keeps a surprise safe.
DETAIL_LIMIT = 25


def _merge_detail(row: dict[str, Any], detail: dict[str, Any] | None) -> dict[str, Any]:
    """The list row, overlaid with the detail page where the detail is richer."""
    if not isinstance(detail, dict) or not detail:
        return row
    if isinstance(detail.get("ticket"), dict):
        # The fixture wraps: `{ticket, assignments}`. The panel answers flat.
        wrapper = detail
        detail = {**wrapper["ticket"], "assignments": wrapper.get("assignments") or
                  wrapper["ticket"].get("assignments")}
    merged = dict(row)
    for name in ("title", "ended", "channels", "mandate", "state", "outcome", "execution"):
        if detail.get(name) not in (None, ""):
            merged[name] = detail[name]
    if isinstance(detail.get("assignments"), list):
        merged["assignments"] = detail["assignments"]
    for name in ("sessionId", "pull", "follows", "worker", "approvalId"):
        if detail.get(name) not in (None, ""):
            merged[name] = detail[name]
    return merged


def _rows(page: Any) -> list[dict[str, Any]]:
    """Both the panel (``items``) and the fixture (``tickets``) expose a list."""
    if isinstance(page, list):
        return [row for row in page if isinstance(row, dict)]
    if not isinstance(page, dict):
        return []
    for name in ("tickets", "items"):
        value = page.get(name)
        if isinstance(value, list):
            return [row for row in value if isinstance(row, dict)]
    return []


# --- derived state --------------------------------------------------------------------------------------


def _running_assignment(assignments: list[dict[str, Any]]) -> bool:
    return any(str(a.get("state") or "") in {"running", "pending"} for a in assignments)


def _failed(row: dict[str, Any]) -> bool:
    state = str(row.get("state") or "").lower()
    outcome = str(row.get("outcome") or "").lower()
    ended = row.get("ended") or {}
    if state in {"failed", "blocked", "dropped"} or outcome in {"failed", "blocked", "dropped"}:
        return True
    if isinstance(ended, dict) and str(ended.get("outcome") or "").lower() in {"failed", "blocked", "dropped"}:
        return True
    # A Worker turn that failed (the third pilot's failing `prepare`) is a report about an
    # assignment, not a verdict on the Ticket: the Ticket stays open and can be retried.
    return False


def _ended(row: dict[str, Any]) -> bool:
    if row.get("ended") or row.get("endedAt"):
        return True
    if str(row.get("state") or "").lower() == "ended":
        return True
    if str(row.get("outcome") or "").lower() in {"completed", "merged", "closed", "stopped", "dropped"}:
        return True
    return any(a.get("endedAt") or str(a.get("state") or "").lower() == "ended"
               for a in row.get("assignments") or [] if isinstance(a, dict))


def is_ended(row: dict[str, Any]) -> bool:
    """Whether a Host ticket row (either shape) has ended."""
    return _ended(normalise_ticket(row) if isinstance(row, dict) else {})


def execution_state(*, requested: bool, facts: Facts | None, candidates: list[dict[str, Any]]) -> str:
    """Derive one of the M2 execution states. Pure: no I/O, so layer-1 tests can drive it."""
    if facts is not None and not facts.tickets_readable:
        return UNKNOWN
    # The Host's own record outranks our memory of what we asked for: a Ticket that
    # exists is observed, even if the ledger never got as far as recording a request
    # (a crash between the arm and the ledger write, or a late Ticket).
    if not candidates:
        return REQUESTED if requested else NOT_REQUESTED
    if len(candidates) > 1:
        return AMBIGUOUS
    row = normalise_ticket(candidates[0])
    if _failed(row):
        return FAILED
    if _ended(row):
        return ENDED
    if (row.get("pull") or _running_assignment(row["assignments"]) or row.get("worker")
            or row.get("session_id") or row.get("assignment_count")):
        return WORKER_OBSERVED
    return OBSERVED


def candidates_for(facts: Facts, issue: int | None, *, ticket_id: str | None = None) -> list[dict[str, Any]]:
    """Every Host Ticket that claims this Issue (or this exact Ticket id)."""
    if facts is None or not facts.tickets_readable:
        return []
    out: list[dict[str, Any]] = []
    for row in facts.tickets:
        if ticket_id and row.get("id") == ticket_id:
            out.append(row)
            continue
        if issue is not None and _issue_of(row) == issue:
            out.append(row)
    return out


def ticket_facts(document: dict[str, Any], facts: Facts, key: str) -> TicketFacts:
    """The Host's answer for one ledger ticket, with the reason when it has none."""
    record = (document.get("tickets") or {}).get(key) or {}
    try:
        issue = int(record.get("issue")) if record.get("issue") is not None else None
    except (TypeError, ValueError):
        issue = None
    requested = bool(record.get("dispatch"))
    rows = candidates_for(facts, issue, ticket_id=record.get("ticket_id"))
    state = execution_state(requested=requested, facts=facts, candidates=rows)
    if facts is not None and not facts.tickets_readable:
        return TicketFacts(key=key, issue=issue, state=UNKNOWN, candidates=0,
                           detail=f"the host tickets could not be read: {facts.ticket_error}")
    if state == AMBIGUOUS:
        return TicketFacts(key=key, issue=issue, state=AMBIGUOUS, candidates=len(rows),
                           detail=f"{len(rows)} host tickets claim Issue #{issue}; "
                                  "refusing to pick one")
    if not rows:
        return TicketFacts(key=key, issue=issue, state=state, candidates=0,
                           detail="no host ticket claims this Issue yet" if requested
                           else "no dispatch was requested for this ticket")
    row = normalise_ticket(rows[0])
    return TicketFacts(
        key=key, issue=issue, state=state, ticket_id=row["id"], short_name=row["short_name"],
        branch=row["branch"], title=row["title"], assignments=row["assignments"],
        worker=row["worker"], pull=row["pull"], follows=row["follows"], ended=row["ended"],
        candidates=len(rows), detail=f"host ticket {row['id']}",
    )


# --- the readers ----------------------------------------------------------------------------------------


def _trust(governance: Any) -> Any:
    return getattr(governance, "trust", None)


def approval_consumption(governance: Any, document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """What the Vendor's own KV says about each approval this goal knows about.

    This is the *only* authority on "was this approval consumed": the coordinator no
    longer writes ``used`` anywhere. ``None`` means the store could not be read, which
    callers must treat as unproven rather than as "not consumed".
    """
    trust = _trust(governance)
    # A-14: a trust object that cannot answer ``store_status`` is NOT evidence of absence.
    # Only the two shapes that can say "I read the Store and it was fine" may do that.
    snapshot: dict[str, Any] | None = None
    if trust is not None:
        reader = getattr(trust, "store_status", None)
        if reader is None:
            snapshot = {"ok": False, "error": STORE_UNREADABLE,
                        "detail": "the trust store cannot report its own status"}
        else:
            try:
                snapshot = reader()
            except Exception as error:  # noqa: BLE001 - unreadable is not "clean"
                snapshot = {"ok": False, "error": STORE_UNREADABLE, "detail": str(error)}
            if snapshot is None:
                # S22: a status of None is a non-answer, not a clean Store.
                snapshot = {"ok": False, "error": STORE_UNREADABLE,
                            "detail": "the trust store returned no status"}
    out: dict[str, dict[str, Any]] = {}
    for approval in document.get("approvals") or []:
        approval_id = (approval or {}).get("id")
        if not approval_id:
            continue
        if trust is None or not hasattr(trust, "approval_state"):
            out[str(approval_id)] = {"known": False, "consumed": None,
                                     "detail": "the trust store is not wired"}
            continue
        try:
            state = trust.approval_state(str(approval_id))
        except Exception as error:  # noqa: BLE001 - unreadable is not "unused"
            out[str(approval_id)] = {"known": False, "consumed": None, "detail": str(error)}
            continue
        if state is not None:
            # A record that is there counts wherever it was read from.
            out[str(approval_id)] = {"known": True, "consumed": True, "record": state}
        elif snapshot is not None and not snapshot.get("ok"):
            # M4 A-1: absence in a copy (or in an unreadable Store) is not absence.
            out[str(approval_id)] = {"known": False, "consumed": None,
                                     "detail": f"the Store cannot prove absence: {snapshot.get('error')}"}
        else:
            out[str(approval_id)] = {"known": True, "consumed": False, "record": None}
    return out


def issue_authorisations(governance: Any, document: dict[str, Any]) -> dict[str, Any]:
    """The Vendor's one-shot ``local-operator-issue:<repo>#<n>`` markers."""
    trust = _trust(governance)
    repository = ((document.get("goal") or {}).get("repository")) or ""
    out: dict[str, Any] = {}
    for record in (document.get("tickets") or {}).values():
        issue = (record or {}).get("issue")
        if not issue or trust is None or not hasattr(trust, "issue_authorised"):
            continue
        key = f"{repository}#{issue}"
        try:
            out[key] = trust.issue_authorised(key)
        except Exception as error:  # noqa: BLE001
            out[key] = {"error": str(error)}
    return out


def spool_names(governance: Any) -> list[str]:
    trust = _trust(governance)
    directory = getattr(trust, "spool_dir", None)
    if directory is None:
        return []
    try:
        return sorted(p.name for p in directory.iterdir() if p.is_file())
    except Exception:  # noqa: BLE001 - an unreadable spool is reported by the callers
        return []


def read(governance: Any, document: dict[str, Any]) -> Facts:
    """One read of every authority. Never raises: a failure becomes an UNKNOWN fact."""
    facts = Facts(at=now_iso())
    host = getattr(governance, "host", None)
    if host is not None:
        try:
            # `GET tickets` without a filter means "open" on the real panel and "everything"
            # on the fixture; a Ticket the ledger already tracks is read by id below, so an
            # ended one stays visible either way.
            page = host.list_tickets(state=None)
            facts.tickets = [normalise_ticket(row) for row in _rows(page)]
            facts.ticket_source = "host.list_tickets"
            # The list view is a *summary*: it reports assignment counts and omits the
            # mandate, so "is a worker running" cannot be answered from it. Read the
            # detail page for every ticket that has not ended — bounded by open work,
            # not by project size, and skip the whole step if the panel refuses it.
            # Two reasons to expand a row: it is still open (so "is a worker running"
            # must come from its assignments), or the summary carries no Issue at all
            # (the list view has no `channels`, so nothing can be correlated without it).
            need_detail = [row for row in facts.tickets
                           if not _ended(row) or _issue_of(row) is None]
            if len(need_detail) > DETAIL_LIMIT:
                facts.detail_error = (f"{len(need_detail)} tickets need a detail page, only "
                                      f"{DETAIL_LIMIT} were read")
            for row in need_detail[:DETAIL_LIMIT]:
                ticket_id = row.get("id")
                if not ticket_id:
                    continue
                try:
                    facts.details[str(ticket_id)] = host.get_ticket(str(ticket_id))
                except Exception as error:  # noqa: BLE001 - keep the list row, note the gap
                    facts.detail_error = str(error)
            facts.tickets = [normalise_ticket(_merge_detail(row, facts.details.get(str(row.get("id")))))
                             for row in facts.tickets]
            # A ticket we were told about but that is no longer open has ended: read it by
            # id rather than trusting our own record of it.
            known = {str(row.get("id")) for row in facts.tickets if row.get("id")}
            for key in (document.get("tickets") or {}):
                ticket_id = ((document.get("tickets") or {}).get(key) or {}).get("ticket_id")
                if not ticket_id or str(ticket_id) in known:
                    continue
                try:
                    facts.details[str(ticket_id)] = host.get_ticket(str(ticket_id))
                    facts.tickets.append(normalise_ticket(facts.details[str(ticket_id)]))
                    known.add(str(ticket_id))
                except Exception as error:  # noqa: BLE001 - a missing ticket is not a fact
                    facts.detail_error = str(error)
        except Exception as error:  # noqa: BLE001 - unreadable is UNKNOWN, never empty
            facts.ticket_error = str(error)
        try:
            # The pause flag lives in GET /state, not in the settings view: reading it
            # from settings silently produced None in an earlier revision (the same
            # mistake the M1 dead-man detector had to fix).
            facts.paused = read_paused(host)
        except Exception:  # noqa: BLE001 - unknown, never "not paused"
            facts.paused = None
        try:
            settings = host.get_settings()
            facts.policy_version = settings.get("policyVersion")
            for source in settings.get("sources") or []:
                if isinstance(source, dict) and source.get("id"):
                    facts.sources[str(source["id"])] = source
        except Exception as error:  # noqa: BLE001
            facts.settings_error = str(error)
    facts.tickets_readable = facts.ticket_error is None or bool(facts.tickets)
    trust = _trust(governance)
    state_dir = getattr(trust, "gate_state_dir", None) if trust is not None else None
    # M4-C1 §B1: exactly one normalisation entry for Gate facts. `facts()` never raises and
    # always carries configured/verified/state, so no consumer has to interpret the raw probe.
    facts.gate = gate_status_probe.facts(state_dir)
    facts.approvals = approval_consumption(governance, document)
    facts.issues = issue_authorisations(governance, document)
    facts.spool = spool_names(governance)
    return facts


def open_tickets(facts: Facts) -> list[dict[str, Any]]:
    """Host tickets that have not ended: what a second writer would collide with."""
    return [row for row in (facts.tickets if facts else []) if not _ended(row)]


def refused(reason: str, detail: str) -> dict[str, Any]:
    """The shape the callers pass around when a fact could not be established."""
    return {"ok": False, "reason": reason, "detail": detail}


__all__ = [
    "AMBIGUOUS", "ENDED", "Facts", "FAILED", "NOT_REQUESTED", "OBSERVED", "REQUESTED",
    "TERMINAL", "TicketFacts", "UNKNOWN", "WORKER_OBSERVED",
    "approval_consumption", "candidates_for", "execution_state", "issue_authorisations",
    "is_ended", "normalise_ticket", "open_tickets", "read", "spool_names", "ticket_facts",
]