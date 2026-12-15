"""The goal state machine: states, the transition table, and reason codes.

The machine has exactly one live ticket at a time and no queue. Transitions are
declared here (data, not prose) so `docs/m4-c1-state-machine.md`, the validator and
the tests read the same source.

Design notes that the table encodes:
  * ``COMPLETED`` has exactly one incoming edge, from ``REVIEW`` via ``goal_accept``;
    nothing else can reach it, and nothing can leave it.
  * ``STOPPED`` is only reachable through ``STOPPING`` and only via ``stop_verified``,
    i.e. after the host was read back and confirmed disarmed. ``stop_unverified``
    leads to ``STOP_FAILED`` instead.
  * Pause is legal from every non-terminal state except ``STOPPING``; resume is legal
    only from ``PAUSED`` / ``STOP_FAILED`` / ``STOPPED`` and always requires a human
    reason plus full revalidation by the caller.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


# States ---------------------------------------------------------------------------------------------------------

PLANNED = "PLANNED"
AUTHORIZED = "AUTHORIZED"
RUNNING = "RUNNING"
TICKET_ACCEPTED = "TICKET_ACCEPTED"
AWAITING_APPROVAL = "AWAITING_APPROVAL"
REVIEW = "REVIEW"
COMPLETED = "COMPLETED"
PAUSED = "PAUSED"
STOPPING = "STOPPING"
STOPPED = "STOPPED"
STOP_FAILED = "STOP_FAILED"

STATES: tuple[str, ...] = (
    PLANNED, AUTHORIZED, RUNNING, TICKET_ACCEPTED, AWAITING_APPROVAL,
    REVIEW, COMPLETED, PAUSED, STOPPING, STOPPED, STOP_FAILED,
)

TERMINAL_STATES = (COMPLETED, STOPPED, STOP_FAILED)
LIVE_STATES = (RUNNING, TICKET_ACCEPTED, AWAITING_APPROVAL, REVIEW)
# States in which the host may legitimately be armed (source enabled and/or the
# executor unpaused) because a ticket is being worked on or its evidence is read.
ARMED_STATES = (RUNNING, TICKET_ACCEPTED, STOPPING)
RESUMABLE_STATES = (PAUSED, STOPPED, STOP_FAILED)


# Reason codes ---------------------------------------------------------------------------------------------------

R_PLAN_INVALID = "PLAN_INVALID"
R_SCOPE_VIOLATION = "SCOPE_VIOLATION"
R_BOUNDS_EXCEEDED = "BOUNDS_EXCEEDED"
R_ADMISSION_DENIED = "ADMISSION_DENIED"
R_ENVELOPE_INVALID = "ENVELOPE_INVALID"
R_ENVELOPE_BOUNDS_DRIFT = "ENVELOPE_BOUNDS_DRIFT"
R_ENVELOPE_EXPIRED = "ENVELOPE_EXPIRED"
R_APPROVAL_MISSING = "APPROVAL_MISSING"
R_APPROVAL_INVALID = "APPROVAL_INVALID"
R_APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
R_PREDICATE_FAILED = "PREDICATE_FAILED"
R_PREDECESSOR_NOT_MERGED = "PREDECESSOR_NOT_MERGED"
# SPEC-GAP-1: the logical dependency semantics (plan `dependency_semantics: "logical"`).
# These never replace the structural code above; they are only produced under "logical".
R_PREDECESSOR_NOT_ACCEPTED = "PREDECESSOR_NOT_ACCEPTED"
R_PREDECESSOR_HEAD_CHANGED = "PREDECESSOR_HEAD_CHANGED"
R_PREDECESSOR_PR_NOT_OPEN = "PREDECESSOR_PR_NOT_OPEN"
R_BASE_NOT_CURRENT = "BASE_NOT_CURRENT"
R_TICKET_FAILED = "TICKET_FAILED"
R_DISPATCH_NOT_OBSERVED = "DISPATCH_NOT_OBSERVED"
R_GATE_CONFLICT = "GATE_CONFLICT"
# GS-11 (M4-C1 environment round): the machine the Host runs on could not be identified
# against the accepted pins. Its own code, because an operator reading a stop record has to
# be able to tell "the Gate refused" from "the build refused" — they are different fixes.
R_ENVIRONMENT_DRIFT = "ENVIRONMENT_DRIFT"
R_DUPLICATE_RISK = "DUPLICATE_RISK"
R_SETTINGS_DRIFT = "SETTINGS_DRIFT"
R_RUNNER_DIED = "RUNNER_DIED"
R_HUMAN_STOP = "HUMAN_STOP"
R_STOP_FAILED = "STOP_FAILED"
R_RUNNER_BUSY = "RUNNER_BUSY"
R_HOST_UNVERIFIED = "HOST_UNVERIFIED"
R_TICKET_DEADLINE = "TICKET_DEADLINE"
R_KEY_REACHABLE = "SIGNING_KEY_REACHABLE"
R_HUMAN_ONLY = "HUMAN_ONLY_COMMAND_REQUIRED"
R_ILLEGAL_TRANSITION = "ILLEGAL_TRANSITION"
R_REPLAY_APPROVAL = "REPLAY_APPROVAL"
R_THIRD_TICKET = "THIRD_TICKET_REFUSED"
R_SECOND_REPOSITORY = "SECOND_REPOSITORY_REFUSED"
R_CROSS_GOAL = "CROSS_GOAL_LEDGER_REFUSED"
R_CODE_DEPENDENCY = "STRUCTURAL_CODE_DEPENDENCY_UNVERIFIED"
R_GOAL_NOT_ACCEPTED = "GOAL_ACCEPT_REQUIRED"
R_ALREADY_ACCEPTED = "ALREADY_ACCEPTED"
R_ORPHAN_TICKET = "ORPHAN_TICKET"
R_ORPHAN_APPROVAL = "ORPHAN_APPROVAL"
R_DRIFT_ACK_REQUIRED = "DRIFT_ACK_REQUIRED"
R_EVIDENCE_FORGED = "EVIDENCE_FORGED"

REASONS: tuple[str, ...] = tuple(
    value for name, value in sorted(globals().items())
    if name.startswith("R_") and isinstance(value, str)
)


# Transitions ---------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Transition:
    sources: tuple[str, ...]
    dst: str
    trigger: str
    guard: str  # the guard the caller must satisfy; named in the docs, enforced by the caller


TRANSITIONS: tuple[Transition, ...] = (
    Transition((PLANNED,), AUTHORIZED, "authorize", "authorization_verified_and_issues_created"),
    Transition((AUTHORIZED, AWAITING_APPROVAL), RUNNING, "materialise",
               "approval_valid_for_issue_and_predecessors_satisfied_merged_structural_accepted_logical"),
    Transition((RUNNING,), TICKET_ACCEPTED, "accept_ticket", "predicate_holds_for_exact_head"),
    Transition((TICKET_ACCEPTED,), AWAITING_APPROVAL, "await_next", "more_tickets_remain"),
    Transition((TICKET_ACCEPTED,), REVIEW, "await_next", "no_tickets_remain"),
    Transition((REVIEW,), COMPLETED, "goal_accept", "human_goal_accept_recorded"),
    # Failure and control paths.
    Transition((PLANNED, AUTHORIZED, RUNNING, TICKET_ACCEPTED, AWAITING_APPROVAL, REVIEW, PAUSED),
               PAUSED, "pause", "reason_recorded"),
    Transition((PLANNED, AUTHORIZED, RUNNING, TICKET_ACCEPTED, AWAITING_APPROVAL, REVIEW, PAUSED, STOP_FAILED),
               STOPPING, "stop_requested", "human_or_failure_reason"),
    Transition((STOPPING,), STOPPED, "stop_verified", "host_disarmed_and_read_back"),
    Transition((STOPPING,), STOP_FAILED, "stop_unverified", "verification_failed"),
    Transition(RESUMABLE_STATES, RUNNING, "resume", "human_reason_and_full_revalidation"),
    # Review F-1c: a resume that would *dispatch* must land where the sequencer can
    # materialise (AWAITING_APPROVAL), not in RUNNING with nothing live to advance.
    Transition(RESUMABLE_STATES, AWAITING_APPROVAL, "resume",
               "human_reason_for_a_goal_with_no_live_ticket"),
    # Same class of one-way door as F-1c: a goal paused after its LAST accept (state
    # TICKET_ACCEPTED) must be able to reach the human-accept state again.
    Transition(RESUMABLE_STATES, REVIEW, "resume", "all_tickets_accepted_human_accept_pending"),
)


def assert_transition(src: str, dst: str, trigger: str) -> None:
    """Raise ``IllegalTransition`` unless (src, dst, trigger) is in the table."""
    if src == dst:
        raise IllegalTransition(src, dst, trigger, "a transition must change the state")
    for transition in TRANSITIONS:
        if transition.dst == dst and transition.trigger == trigger and src in transition.sources:
            return
    raise IllegalTransition(src, dst, trigger, "not in the transition table")


class IllegalTransition(Exception):
    def __init__(self, src: str, dst: str, trigger: str, detail: str) -> None:
        super().__init__(f"{R_ILLEGAL_TRANSITION}: {src} --{trigger}--> {dst}: {detail}")
        self.reason = R_ILLEGAL_TRANSITION
        self.detail = detail


def transition_table() -> list[dict[str, Any]]:
    """The table as data, for documentation and evidence bundles."""
    return [
        {"from": list(t.sources), "to": t.dst, "trigger": t.trigger, "guard": t.guard}
        for t in TRANSITIONS
    ]


def is_terminal(state: str) -> bool:
    return state in TERMINAL_STATES


def may_arm_host(state: str) -> bool:
    return state in ARMED_STATES
