"""The Gate fact: one vocabulary for what the Gate said. (M4-C1 pilot 4, §B1)

Pilot 4 recorded two lies about one gate. The stop proof asked ``verified``/``configured`` of a
dict that only carried ``ok``/``held``/``lease`` (so a held gate was "no gate configured"), and a
``held: False, stale: True`` lease was read as a free gate although the Gate refuses a new hold
with ``WRITE_GATE_STALE_LEASE`` until it is recovered.

Everything that interprets a Gate answer goes through ``normalise()`` (the Gate's own JSON) or
``state_of()`` (a fact that already exists). This module imports nothing but typing: it is the
pure half, so ``decisions`` can use it without gaining the ability to run a process.
"""

from __future__ import annotations

from typing import Any

NOT_CONFIGURED = "not-configured"
UNREADABLE = "unreadable"
IDLE = "idle"
HELD = "held"
STALE = "stale"

STATES = (NOT_CONFIGURED, UNREADABLE, IDLE, HELD, STALE)


def not_configured() -> dict[str, Any]:
    return {"configured": False, "verified": False, "held": False, "stale": False, "expired": False,
            "ticket": None, "assignment": None, "repository": None, "lease": None,
            "state": NOT_CONFIGURED, "state_dir": None, "detail": "no gate configured for this rig"}


def unreadable(error: str, detail: str, *, state_dir: str | None = None) -> dict[str, Any]:
    # `held: True` keeps the older, blunter fail-closed reading for any consumer that only
    # asks "held": a gate that exists and did not answer is never free.
    return {"configured": True, "verified": False, "held": True, "stale": None, "expired": None,
            "ticket": None, "assignment": None, "repository": None, "lease": None,
            "state": UNREADABLE, "error": error, "detail": f"{error}: {detail}",
            "state_dir": state_dir}


def normalise(answer: dict[str, Any]) -> dict[str, Any]:
    """Turn the Gate's own ``status --json`` answer into the canonical Gate fact."""
    lease = answer.get("lease") or {}
    held = bool(answer.get("held"))
    stale = bool(answer.get("stale"))
    expired = bool(answer.get("expired"))
    if held and not stale:
        state = HELD
    elif stale or expired:
        state = STALE
    else:
        state = IDLE
    ticket = answer.get("ticket")
    details = {
        HELD: f"the gate reports a live lease for {ticket}",
        STALE: (f"the gate reports a stale lease for {ticket}; a new hold is refused until it is "
                f"recovered (`host_gate.py recover ... --confirm-no-writer`)"),
        IDLE: "the gate reports no lease",
    }
    return {"configured": True, "verified": True, "held": held, "stale": stale, "expired": expired,
            "ticket": ticket, "assignment": lease.get("assignment_id"),
            "repository": answer.get("repository"), "lease": lease,
            "holder_alive": answer.get("holder_alive"), "owner_alive": answer.get("owner_alive"),
            "child_alive": answer.get("child_alive"),
            "state": state, "source": "host_gate.py status",
            "state_dir": answer.get("state_dir"), "detail": details[state]}


def _lease_evidence(gate: dict[str, Any]) -> bool:
    """Anything in the fact that says "a lease was, or might have been, recorded here"."""
    return any(gate.get(key) for key in ("held", "lease", "holder_alive", "owner_alive",
                                         "child_alive", "ticket", "assignment"))


def state_of(gate: dict[str, Any] | None) -> str:
    """The canonical state of any Gate fact, including a legacy dict without ``state``.

    The rules are ordered by what may NOT be concluded, because the two pilot-4 lies were
    both over-conclusions from a thin dict:

    1. an explicit ``state`` (any fact this module produced) is authoritative;
    2. ``configured: False`` said on purpose is the only way to reach ``not-configured``;
    3. ``ok: False`` is a probe that answered "I did not work": never idle, never absent;
    4. lease evidence with no trustworthy answer is ``held`` — a recorded lease we cannot
       classify is somebody's write, and stale/expired evidence is ``stale``;
    5. idle requires the probe to have said yes *and* named no lease;
    6. a shape that proves neither configuration nor health is ``unreadable``, not idle.
    """
    gate = gate or {}
    state = gate.get("state")
    if state in STATES:
        return state
    if gate.get("configured") is False and not _lease_evidence(gate):
        return NOT_CONFIGURED
    if gate.get("verified") is False:
        return UNREADABLE
    if gate.get("stale") or gate.get("expired"):
        return STALE
    if gate.get("held"):
        return HELD
    if _lease_evidence(gate):
        # A ticket, an assignment, a lease body or a live pid without any answer that
        # dismisses them: the evidence outvotes the missing booleans (GS-7).
        return HELD
    if gate.get("ok") is True or gate.get("verified") is True:
        return IDLE
    return UNREADABLE


def refusal(gate: dict[str, Any] | None, *, own_ticket: str | None = None) -> str | None:
    """Why this Gate fact forbids the next write, or ``None`` when it does not.

    One question, one answer, for every caller that is about to write through the gate:

    * ``unreadable`` — the gate exists and did not answer: never "free";
    * ``stale`` — a retained lease. The Gate refuses a new hold until it is recovered;
    * ``held`` by another ticket — another writer owns the domain;
    * ``held`` by *our* ticket — the caller is asking about work it already owns (allowed);
    * ``idle``/``not-configured`` — nothing to refuse.
    """
    state = state_of(gate)
    fact = gate or {}
    if state == UNREADABLE:
        return (f"the gate is configured at {fact.get('state_dir')} but its status could not be read "
                f"({fact.get('error')}: {fact.get('detail')}); refusing to treat that as idle")
    if state == STALE:
        return (f"a stale lease for {fact.get('ticket')} remains at {fact.get('state_dir')} "
                f"({fact.get('detail')}); recover it before any write")
    if state == HELD and (fact.get("ticket") is None or fact.get("ticket") != own_ticket):
        # A held fact that does not name its ticket cannot be attributed to us, so it is
        # somebody else's write until proven otherwise.
        return f"the gate is held by {fact.get('ticket') or 'an unnamed ticket'} ({fact.get('detail')})"
    return None


def is_idle(gate: dict[str, Any] | None) -> bool:
    """True only for a gate that answered and reports no lease at all."""
    return state_of(gate) == IDLE
