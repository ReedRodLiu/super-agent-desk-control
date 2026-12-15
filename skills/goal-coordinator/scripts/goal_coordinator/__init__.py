"""M4-C1 Goal Coordinator: a goal ledger and a single-goal state machine.

It consumes the already-frozen primitives — Matt plan validation, the DSH Ticket, the
Project Control admission, Local Operator signatures, the write gate — and adds only
goal-level state, dependency ordering and advancement decisions.

It is deliberately not a scheduler, a queue, a second task database or an agent
framework. ``signing`` is imported by the human CLI alone; the runner verifies
signatures against the public key and never holds key material.
"""

__all__ = [
    "approval_contract", "bounds", "evidence", "fixture", "gitrepo", "governance", "host_api",
    "ledger", "plan", "report", "runner", "signing", "states", "stop", "trust", "util",
]
