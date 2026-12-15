"""Bounds, budget accounting, and the "stop conditions" that are pure predicates.

Kept separate from the state machine so the numbers can be tested without a host and
reviewed without reading the runner.
"""

from __future__ import annotations

import json
from typing import Any

from . import states
from .util import parse_iso, seconds_between


#: The ONE bounds schema (M3-T2). Every field here is bound by the signed goal
#: authorization; the ledger's copy is a projection the runner cross-checks, never an
#: independent source. The pre-M3 envelope carried a second copy of this schema
#: (``max_failures``/``max_retries``/``max_concurrent_writers``/``actions``), and
#: ``counters.failures``/``counters.retries`` had no writer at all — a budget nobody
#: could exceed and nobody incremented. Both copies are gone.
DEFAULT_BOUNDS: dict[str, Any] = {
    "max_tickets": 2,
    "max_writers": 1,
    "max_prs": 2,
    "per_ticket_deadline_min": 45,
    "max_wall_clock_min": 120,
    "approval_ttl_seconds": 900,
    "dependency_semantics": "structural",
    "merge_method": "merge-commit",
}

#: Hard limits, so a signed authorization cannot name an absurd budget.
BOUNDS_LIMITS: dict[str, Any] = {
    "max_tickets": (1, 2),
    "max_writers": (1, 1),
    "max_prs": (0, 2),
    "per_ticket_deadline_min": (1, 240),
    "max_wall_clock_min": (1, 1440),
    "approval_ttl_seconds": (30, 86400),
    "dependency_semantics": ("logical", "structural"),
    "merge_method": ("none", "merge-commit"),
}


def build_bounds(**overrides: Any) -> dict[str, Any]:
    """The default bounds with the given overrides applied."""
    return {**DEFAULT_BOUNDS, **overrides}


def validate_bounds(bounds: Any) -> list[str]:
    """Every reason a bounds object is not acceptable, in a stable order.

    The one validator: ``goal_authorization`` calls it while verifying a signed
    payload, and ``authorize`` calls it on the projection it is about to record.
    """
    errors: list[str] = []
    if not isinstance(bounds, dict):
        return ["BOUNDS_NOT_OBJECT"]
    for key, limit in BOUNDS_LIMITS.items():
        if key not in bounds:
            # Two keys have a documented default, so "absent" is legal and means the
            # default: a plan that declares no semantics is structural, and a
            # structural plan merges. Every other key is a limit the operator must set.
            if key in ("dependency_semantics", "merge_method"):
                continue
            errors.append(f"BOUNDS_{key.upper()}_MISSING")
            continue
        value = bounds[key]
        if isinstance(limit, tuple) and isinstance(limit[0], str):
            if str(value) not in limit:
                errors.append(f"BOUNDS_{key.upper()}_INVALID")
            continue
        low, high = limit
        if isinstance(value, bool) or not isinstance(value, int):
            errors.append(f"BOUNDS_{key.upper()}_INVALID")
        elif value < low or value > high:
            errors.append(f"BOUNDS_{key.upper()}_EXCEEDS")
    # The cross-field invariant the retired envelope used to state: logical
    # dependencies are satisfied by a human acceptance, so nothing may merge;
    # structural dependencies require the merge commit to exist. A schema check per
    # field cannot see this, which is why it is stated here once, for every caller.
    semantics = bounds.get("dependency_semantics", DEFAULT_BOUNDS["dependency_semantics"])
    merge_method = bounds.get("merge_method", DEFAULT_BOUNDS["merge_method"])
    if semantics == "logical" and merge_method != "none":
        errors.append("BOUNDS_MERGE_METHOD_LOGICAL_NONE_REQUIRED")
    elif semantics == "structural" and merge_method != "merge-commit":
        errors.append("BOUNDS_MERGE_METHOD_NOT_MERGE_COMMIT")
    unknown = sorted(set(bounds) - set(BOUNDS_LIMITS))
    for key in unknown:
        errors.append(f"BOUNDS_{key.upper()}_UNKNOWN")
    return errors


def within_bounds(document: dict[str, Any], *, now: str) -> dict[str, Any]:
    """Return every bound that is currently exceeded. Empty == inside the envelope."""
    bounds = document.get("bounds") or {}
    counters = document.get("counters") or {}
    elapsed_min = seconds_between(document["created_at"], now) / 60
    exceeded: list[str] = []
    if elapsed_min > float(bounds.get("max_wall_clock_min", 0)):
        exceeded.append(f"WALL_CLOCK_{elapsed_min:.1f}min>{bounds.get('max_wall_clock_min')}min")
    # M2: `tickets_started` counted our own intent. The budget is about real work, so
    # it counts Tickets the Host actually created (`tickets_observed`).
    tickets = int(counters.get("tickets_observed", 0))
    if tickets > int(bounds.get("max_tickets", 0)):
        exceeded.append(f"TICKETS_{tickets}>{bounds.get('max_tickets')}")
    # M3-T2: no FAILURES/RETRIES budgets. Those two counters had no writer anywhere in
    # the repository (M2's field audit), so the limits could never fire; keeping the
    # check would have meant keeping a bound no authority could ever exceed.
    if int(counters.get("prs_observed", 0)) > int(bounds.get("max_prs", 0)):
        exceeded.append(f"PRS_{counters['prs_observed']}>{bounds.get('max_prs')}")
    return {"ok": not exceeded, "exceeded": exceeded, "elapsed_min": round(elapsed_min, 2),
            "bounds": bounds, "counters": counters}


def ticket_deadline_exceeded(ticket: dict[str, Any], *, now: str, deadline_min: int) -> bool:
    started = ticket.get("materialised_at")
    if not started:
        return False
    return seconds_between(started, now) / 60 > deadline_min


def ticket_count(document: dict[str, Any]) -> int:
    return len(document.get("tickets") or {})


def third_ticket_refused(document: dict[str, Any], key: str) -> bool:
    """A plan key that is not in the ledger is a third ticket, not a new plan."""
    return key not in (document.get("tickets") or {})


def decided(document: dict[str, Any]) -> set[str]:
    """Keys whose predicate held for their exact head (the coordinator's own decision)."""
    return set(_decided(document))


def _decided(document: dict[str, Any]) -> dict[str, Any]:
    """Tickets this goal has finished advancing: the predicate held for its exact head.

    M2: this replaces the stored ``status == "ACCEPTED"``. It is the coordinator's own
    *decision* record (written when the predicate held, re-readable in the audit log),
    not a mirror of a foreign authority — the Ticket's execution state comes from the
    Store, and the human acceptance lives in ``accepts``.
    """
    return {key: value for key, value in (document.get("predicates") or {}).items()
            if (value or {}).get("ok")}


def live_ticket(document: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """The ticket the goal is advancing: the first one no human has accepted yet.

    M2: this used to read ``tickets[key]["status"]``. There is no stored execution
    status any more — "in flight" is exactly "requested and not yet accepted by a
    human", which the order plus the acceptance record already answer.
    """
    done = _decided(document)
    for key in document.get("order") or []:
        if key not in done:
            return key, (document.get("tickets") or {}).get(key) or {}
    return None


def next_ticket(document: dict[str, Any]) -> str | None:
    """The first ticket in execution order that no human has accepted."""
    done = _decided(document)
    for key in document.get("order") or []:
        if key not in done:
            return key
    return None


def all_accepted(document: dict[str, Any]) -> bool:
    order = document.get("order") or []
    if not order:
        return False
    done = _decided(document)
    return all(key in done for key in order)


def dependency_semantics(document: dict[str, Any]) -> str:
    """SPEC-GAP-1: read the semantics from the frozen bounds, never from execution.

    Absent or invalid means "structural" — the historical behaviour, and the fail-closed
    direction: there is no runtime override, no CLI flag, no env knob for this.

    Review F-4: the ledger copy is unsigned, so callers must first refuse a ledger whose
    bounds differ from the SIGNED goal authorization (``goal_authorization.signed_bounds_drift``,
    reached through ``require_live_authorization``). This reader stays side-effect free and
    keeps the fail-closed default for old ledgers.
    """
    value = (document.get("bounds") or {}).get("dependency_semantics")
    return value if value in ("logical", "structural") else "structural"
