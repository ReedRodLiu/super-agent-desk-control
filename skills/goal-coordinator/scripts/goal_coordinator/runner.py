"""The sequencer: at most one transition per tick, always evidence-first.

This module is the only thing that decides "advance to the next ticket". It never
signs (``tests/test_key_separation.py`` proves it cannot import ``signing``), never
merges, and never dispatches a Worker the host did not authorise.

Order of checks in ``tick`` — each one can only *stop* the run:

1. runner lock (a second runner is refused; no state is touched). ``run`` holds the
   lock across its whole tick loop; a manual ``tick`` holds it for that one tick, so a
   healthy runner is never mistaken for a dead one in the gap between its ticks;
2. event-chain verification and log replay agreement (a tampered ledger is refused);
3. dead-man detection — fail-closed: if the host cannot be read, the runner refuses
   (``HOST_UNVERIFIED``) rather than guessing. ``RUNNER_DIED`` is recorded only when
   the host is armed, the ledger says a runner was active, that runner's **pid is not
   alive**, and it is not this process: a live runner without the lock is refused as
   ``RUNNER_BUSY`` instead of being declared dead;
4. bounds (wall clock, tickets, failures, retries, PRs) and per-ticket deadline;
5. terminal/paused states (a human must act);
6. the state-specific step: materialise, evaluate, accept, or await.

**Waiting is not stopping.** A dispatched ticket that has not produced a PR yet, a CI
run that is still pending, and a PR that is waiting for the operator's review are all
*progress* — the tick records a wait predicate (``pr_wait``) and returns without acting,
leaving the goal ``RUNNING``. The per-ticket deadline is the bound on how long a wait
may last. Only substantive predicate failures (forged evidence, a PR that is not the
authorised one, a failed CI run, a stale acceptance SHA) or a host ticket that ended or
failed stop the goal. The runner exits when the goal reaches ``REVIEW``/``COMPLETED``
or any stop state; ``run`` loops one transition at a time and ``--once`` performs at
most one tick, which is what the tests use to make each step inspectable.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import bounds, decisions, evidence, gate_status as gate_status_probe, goal_authorization, host_facts, states
from . import goal as goal_coordinator
from .governance import Governance, GovernanceError
from .ledger import RepositoryIdentityError, repository_identity
from .stop import DeadMan, TICKET_STOP_WAIT_SECONDS, detect_dead_man, reconcile, stop as stop_goal
from .util import file_lock, now_iso, pid_alive, read_lock_holder, write_lock_holder


@dataclass
class TickResult:
    acted: bool
    state: str
    reason: str | None
    detail: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {"acted": self.acted, "state": self.state, "reason": self.reason, "detail": self.detail}



def identity_conflict(record: dict[str, Any], ticket: host_facts.TicketFacts) -> str | None:
    """The refusal message when the Host's name for a ticket disagrees with ours.

    ``None`` means "nothing to refuse": either we have not recorded an identity yet, or
    the Host did not publish one, or both agree. Kept pure so the rule can be tested
    without a Runner, a ledger or a Host (architecture A-13).
    """
    recorded = (record or {}).get("ticket_short_name")
    published = getattr(ticket, "short_name", None)
    if recorded and published and str(recorded) != str(published):
        return (f"{recorded!r} was recorded for this ticket but the Host now calls it "
                f"{published!r}; refusing to rebind it")
    return None

class RunnerError(Exception):
    def __init__(self, reason: str, detail: str, **extra: Any) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail
        self.extra = extra


class Runner:
    """One goal, one runner, one live ticket."""

    def __init__(self, ledger, governance: Governance, github, base, *,
                 dispatch_timeout_seconds: int = 180,
                 tick_seconds: float = 30.0,
                 sleep=time.sleep,
                 clock=now_iso) -> None:
        self.ledger = ledger
        self.governance = governance
        self.github = github
        self.base = base
        self.dispatch_timeout_seconds = dispatch_timeout_seconds
        self.tick_seconds = tick_seconds
        self._sleep = sleep
        self._clock = clock
        self._begun = False
        self._previous_runner: dict[str, Any] = {}
        self._lock_was_free = True
        #: The one facts read of the current tick (M2 §四). None outside a tick.
        self._facts: host_facts.Facts | None = None

    # -- the run marker ----------------------------------------------------------------------------------------

    def begin(self) -> dict[str, Any]:
        """Mark this process as the live runner, remembering what the ledger said before.

        The marker is written **inside the runner lock** (``run`` and ``tick`` both hold
        it across the marked period), so an ``active`` marker with a free lock can only
        mean a runner that died between ticks. The *previous* record is captured here —
        before it is overwritten — and the dead-man check reads the recorded pid from
        that capture and asks the OS whether it is still alive; it never trusts the
        absence of an ``ended`` marker alone.
        """
        if self._begun:
            return {"begun": True, "previous": dict(self._previous_runner)}
        document = self.ledger.read()
        self._previous_runner = dict(document.get("runner") or {})

        def mutate(target: dict[str, Any]) -> None:
            target["runner"]["active"] = True
            target["runner"]["pid"] = _pid()
            target["runner"]["started_at"] = now_iso()

        self.ledger.update(mutate, kind="runner_started", data={"pid": _pid()})
        self._begun = True
        return {"begun": True, "previous": dict(self._previous_runner)}

    def end(self, *, reason: str | None = None) -> None:
        """Close this process's run marker.

        If ``begin`` displaced a *foreign active* marker — a live or dead runner this
        process only borrowed the slot from — the marker is restored rather than
        cleared: the ledger must keep describing the runner it displaced, because a
        refused tick must not destroy the only evidence that a runner existed. A
        restored marker whose pid is later found dead is exactly the orphan a dead-man
        check must catch; a restored marker whose pid is alive yields the ordinary
        RUNNER_BUSY refusal on the next start.
        """
        if not self._begun:
            return
        previous = dict(self._previous_runner or {})

        def mutate(target: dict[str, Any]) -> None:
            runner = target["runner"]
            if previous.get("active") and previous.get("pid") != _pid() and pid_alive(previous.get("pid")):
                # This process only borrowed the marker for the duration of its own
                # tick/run, and the pid it displaced is still alive: the ledger must
                # keep describing that runner, because a refused tick must not
                # destroy the only evidence that a live runner exists. A dead
                # displaced pid is NOT restored — the dead-man check has just
                # declared that runner orphaned, and resurrecting its marker would
                # make the ledger lie about a live process.
                runner["active"] = True
                runner["pid"] = previous.get("pid")
                runner["started_at"] = previous.get("started_at")
                runner["restored"] = True
            else:
                runner["active"] = False
                runner["ended_at"] = now_iso()

        try:
            self.ledger.update(mutate, kind="runner_ended", data={"reason": reason})
        except Exception:  # noqa: BLE001 - a ledger that cannot record the end still must not lie
            pass
        self._begun = False

    # -- entry points ------------------------------------------------------------------------------------------

    def run(self, *, once: bool = False, max_ticks: int = 200) -> dict[str, Any]:
        """Tick until a stop/terminal state, holding the runner lock across the loop.

        Holding the lock for the whole run is what keeps a *live* runner from being
        mistaken for a dead one: another runner's ``tick`` cannot even take the lock
        while this loop is between ticks, so ``RUNNER_DIED`` is only reachable when the
        recorded pid really is gone. Returns the final summary; a lock refusal returns
        ``{"refused": RUNNER_BUSY}`` without touching state.
        """
        results: list[dict[str, Any]] = []
        paths = self.ledger.paths
        with file_lock(paths.run_lock, blocking=False) as acquired:
            if not acquired:
                holder = read_lock_holder(paths.run_lock)
                return {"ticks": [], "refused": states.R_RUNNER_BUSY, "holder": holder,
                        **self.ledger.summary()}
            write_lock_holder(paths.run_lock, _pid(), now_iso())
            self.begin()
            try:
                for _ in range(max_ticks):
                    result = self._tick_locked()
                    results.append(result.as_dict())
                    continuous_wait = self._continuous_structural_wait(result)
                    if (not result.acted and not continuous_wait
                            or result.state in states.TERMINAL_STATES + (states.REVIEW, states.PAUSED)
                            or (result.state == states.AWAITING_APPROVAL and not continuous_wait)):
                        break
                    if once:
                        break
                    self._sleep(self.tick_seconds)
            finally:
                _clear(paths.run_lock)
                self.end(reason=results[-1]["reason"] if results else None)
        return {"ticks": results, **self.ledger.summary()}

    def _continuous_structural_wait(self, result: TickResult) -> bool:
        """Whether a structural two-Ticket goal may keep this ``run`` polling."""
        if result.detail.get("waiting") is not True:
            return False
        if result.state not in (states.RUNNING, states.AWAITING_APPROVAL):
            return False
        document = self.ledger.read()
        edges = [list((row or {}).get("blocked_by") or [])
                 for row in (document.get("tickets") or {}).values()]
        return (bounds.dependency_semantics(document) == "structural"
                and len(document.get("order") or []) == 2
                and any(edges))

    def tick(self, *, once: bool = True, stay_active: bool = False) -> TickResult:
        """Perform at most one transition under the runner lock.

        ``once=True`` (the default) treats this call as a complete run: it marks the
        runner started inside the lock and ends the marker when the tick returns, so a
        caller that ticks manually never leaves a live-runner marker behind. ``run``
        does not go through here (it holds the lock itself). ``stay_active=True`` keeps
        the marker set after the tick returns, which is what a long-running process —
        or the SIGKILL drill that imitates one — needs; a *killed* marker is then
        detected by pid liveness on the next start, not by this process.
        """
        paths = self.ledger.paths
        with file_lock(paths.run_lock, blocking=False) as acquired:
            self._lock_was_free = acquired
            if not acquired:
                holder = read_lock_holder(paths.run_lock)
                return TickResult(False, self._state(), states.R_RUNNER_BUSY,
                                  {"holder": holder, "touched": False})
            write_lock_holder(paths.run_lock, _pid(), now_iso())
            if not self._begun:
                self.begin()
            try:
                return self._tick_locked()
            finally:
                _clear(paths.run_lock)
                if once and not stay_active:
                    self.end(reason="one_shot")

    def _tick_locked(self) -> TickResult:
        # 1. The ledger must be internally consistent.
        try:
            self.ledger.verify_chain()
        except Exception as error:  # noqa: BLE001 - a broken chain is a hard stop
            return self._refuse(states.R_DUPLICATE_RISK, f"the event chain is broken: {error}")

        document = self.ledger.read()
        if self.ledger.replay_state_from_events() != document["state"]:
            return self._refuse(states.R_DUPLICATE_RISK,
                                "the ledger state disagrees with its own event log")

        # 2. Dead-man, fail-closed: an unreadable host is a refusal (HOST_UNVERIFIED),
        #    never a guess that everything is fine. The dead-man decision reads the
        #    *previous* runner record captured at begin() — the current marker is this
        #    process's own, so it can never accuse itself.
        dead = detect_dead_man(self.governance, document, lock_free=self._lock_was_free)
        if not dead.checked:
            return self._refuse(states.R_HOST_UNVERIFIED,
                                f"cannot verify the host state: {dead.details.get('error')}")
        previous = self._previous_runner or {}
        active_pid = previous.get("pid")
        marked_active = bool(previous.get("active"))
        if dead.host_armed and marked_active and isinstance(active_pid, int) \
                and active_pid != _pid() and not pid_alive(active_pid):
            # The host is armed, the ledger said a runner was active, and that pid is
            # gone: an orphaned run. Disarm, record RUNNER_DIED, refuse to continue.
            return self._record_runner_died(document, dead)
        if marked_active and isinstance(active_pid, int) and active_pid != _pid() \
                and pid_alive(active_pid):
            # A live pid holds the marker but held no lock when this runner started:
            # it may be between ticks without the lock only if it predates lock-across-
            # run. Refuse without declaring anything dead.
            return self._refuse(states.R_RUNNER_BUSY,
                                f"the ledger marks runner pid {active_pid} active but it holds no run lock")

        # 3. Bounds.
        inside = bounds.within_bounds(document, now=self._clock())
        if not inside["ok"]:
            return self._pause_and_stop(document, states.R_BOUNDS_EXCEEDED, inside)

        # 4. Terminal and human-only states.
        state = document["state"]
        if state == states.COMPLETED:
            return TickResult(False, state, None, {"detail": "the goal is complete"})
        if state in (states.STOPPED, states.STOP_FAILED, states.STOPPING):
            return TickResult(False, state, document.get("state_reason"),
                              {"detail": "stopped; a human must run `goal resume`"})
        if state == states.PAUSED:
            return TickResult(False, state, document.get("state_reason"),
                              {"detail": "paused; a human must run `goal resume`"})
        # Review F-4/F-4b: the semantics and bounds the Runner ACTS on must be the ones
        # an operator signed. M3-T1 makes that one check instead of two: the goal
        # authorization is re-verified here on every tick (signature, manifest, expected
        # hashes, signed-bounds identity), so a ledger edit — of one copy or of both —
        # is refused at the same place the authority lives.
        authorization_problems = self._authorization_errors(document)
        if authorization_problems:
            codes = [str(item.get("code")) for item in authorization_problems]
            self._record_once("authorization_refused", {"reasons": authorization_problems})
            return self._refuse(states.R_ENVELOPE_INVALID,
                                {"detail": "the signed goal authorization does not cover this tick",
                                 "reasons": codes})

        if state == states.PLANNED:
            return self._refuse(states.R_ENVELOPE_INVALID, "the goal is not authorized yet")
        if state == states.REVIEW:
            return TickResult(False, state, None, {"detail": "awaiting the human `goal accept`"})

        # M2 §四: one read of the authorities per tick, then a decision computed from it.
        # Reading again inside each step is how a tick ends up reasoning over two
        # different pictures of the world.
        facts = host_facts.read(self.governance, document)
        self._facts = facts

        if state == states.AUTHORIZED:
            return self._materialise(document, key=bounds.next_ticket(document), facts=facts)
        if state == states.AWAITING_APPROVAL:
            return self._materialise(document, key=bounds.next_ticket(document), facts=facts)
        if state == states.RUNNING:
            return self._advance(document, facts)
        if state == states.TICKET_ACCEPTED:
            return self._after_accept(document)
        return self._refuse(states.R_ILLEGAL_TRANSITION, f"the runner has no step for {state}")

    def _authorization_errors(self, document: dict[str, Any]) -> list[dict[str, Any]]:
        """Reasons the single signed goal authorization does not cover this tick.

        M3 deletes the Tier-1 envelope: one object now carries identity, plan,
        manifest, bounds and issue mapping, and it is verified here against the live
        ledger rather than against a second signed copy. A goal with no signed
        authorization (the labelled fixture rig) returns ``[]`` — its admission is
        synthetic and it cannot carry authority anywhere.

        Expiry IS enforced here, on every tick, and by wall-clock now (``now=None`` is
        substituted inside ``verify_goal_authorization``): a Runner that keeps ticking
        after ``expires_at`` or ``execution_deadline_at`` would be the one place where a
        signed deadline could be outlived. The signed ``bounds.max_wall_clock_min`` is a
        second, independent budget check (``bounds.within_bounds``).
        """
        stored = goal_authorization.stored_authorization(document)
        if stored is None:
            if goal_coordinator.admission_mode(document) == "real-act":
                return [{"code": "GOAL_AUTH_MISSING",
                         "detail": "this goal claims a real admission but carries no signed "
                                   "goal authorization"}]
            return []
        problems = goal_coordinator.authorization_errors(
            document, public_key_text=self._public_key_text(), now=None,
            revocations_path=self._revocations_path())
        drift = goal_coordinator.signed_bounds_drift(document)
        if drift:
            problems = list(problems) + [{"code": states.R_ENVELOPE_BOUNDS_DRIFT, "detail": drift}]
        return problems

    def _public_key_text(self) -> str:
        trust = getattr(self.governance, "trust", None)
        return trust.public_key_text() if trust is not None else ""

    def _revocations_path(self) -> Any:
        runtime = Path(self.ledger.paths.root).parents[1]
        return str(Path(runtime) / "revocations.jsonl")

    # -- steps -------------------------------------------------------------------------------------------------

    def _materialise(self, document: dict[str, Any], *, key: str | None,
                     facts: host_facts.Facts) -> TickResult:
        if key is None:
            return self._refuse(states.R_SCOPE_VIOLATION, "no ticket left to materialise")
        record = document["tickets"][key]

        # M2: a Ticket may already exist. Either an earlier tick recorded the dispatch
        # request and died before observing the result, or the Vendor consumed the
        # approval between two ticks. Adopt what the Host says instead of asking again —
        # asking again is how the coordinator came to believe in a dispatch of its own.
        ticket = host_facts.ticket_facts(document, facts, key)
        adopted = self._adopt_if_observed(document, key=key, ticket=ticket)
        if adopted is not None:
            return adopted

        # Predecessor gate: T2 cannot start before T1 is merged and on the base
        # (structural), or accepted with a live open PR pinning the accepted head
        # (logical, SPEC-GAP-1). The semantics come only from the frozen ledger bounds.
        predecessors = [document["tickets"][blocker] for blocker in record.get("blocked_by") or []
                        if blocker in document["tickets"]]
        semantics = bounds.dependency_semantics(document)
        if predecessors:
            self._fetch()
            if semantics == "logical":
                # No merge observation: under logical semantics nothing is merged.
                check = evidence.evaluate_materialisation(
                    predecessors=predecessors, is_ancestor=self.base.is_ancestor,
                    semantics="logical", live=self._live_predecessor_state,
                    accepts=document.get("accepts"))
            else:
                predecessors = [self._refresh_merge(entry) for entry in predecessors]
                check = evidence.evaluate_materialisation(
                    predecessors=predecessors, is_ancestor=self.base.is_ancestor)
            event = {"ticket": key, **check}
            if semantics == "logical":
                event["semantics"] = "logical"
            if not check["ok"]:
                if semantics == "structural" and check.get("reason") == states.R_PREDECESSOR_NOT_MERGED:
                    self._record_once("predecessor_check", event)
                    return self._await_predecessor_merge(document, key=key, check=check)
                self.ledger.record("predecessor_check", event)
                return self._refuse(check["reason"], check.get("detail") or "predecessor not merged")
            self.ledger.record("predecessor_check", event)

        # M1-T3 (5): the Portfolio is not a one-time admission fact. Read it again here,
        # immediately before this Ticket would become a dispatch, and refuse to materialise
        # for a project the operator has since moved out of ACTIVE.
        portfolio = self._portfolio_fact(document)
        project = document["goal"].get("project_id")
        # Record the read itself first, whatever it says: the event is the evidence that
        # the check happened, including the case where it disagrees with the admission.
        self.ledger.record("portfolio_read", {"ticket": key, **portfolio})
        if portfolio.get("state") != "ACTIVE":
            if portfolio.get("configured"):
                detail = (f"the Portfolio does not admit {project} now: state "
                          f"{portfolio.get('state')} (from {portfolio.get('source')})")
                self._pause_and_stop(document, states.R_ADMISSION_DENIED, detail)
                return self._refuse(states.R_ADMISSION_DENIED, detail)
            # No Portfolio on this rig (fixtures): say so in the ledger rather than
            # pretending the check happened.
            self.ledger.record("portfolio_unverified", {"ticket": key, **portfolio})

        snapshot = document["settings"].get("snapshot")
        if not snapshot:
            return self._refuse(states.R_SETTINGS_DRIFT, "no settings snapshot was recorded at authorization")
        try:
            facts_gov = self.governance.preflight(document, key=key, snapshot=snapshot)
            armed = self.governance.arm(document, key=key, snapshot=snapshot, facts=facts_gov)
        except GovernanceError as error:
            # No signature YET is a wait, not a pause (review F-1): a pause here used to
            # be a one-way door, because `goal approve` refuses outside AUTHORIZED /
            # AWAITING_APPROVAL and `goal resume` needs the approval nobody could sign.
            # The goal stays in AWAITING_APPROVAL and re-checks on every tick; the
            # bounds wall clock still ends a goal that nobody signs.
            if error.reason == states.R_APPROVAL_MISSING:
                return self._wait_for_approval(
                    document, error, key,
                    continue_running=self._is_structural_successor(document, key))
            # An expired/invalid approval is not a failure of the goal: the human re-signs.
            if error.reason in (states.R_APPROVAL_EXPIRED, states.R_APPROVAL_INVALID):
                return self._pause(document, error.reason, error.detail, {"governance": error.extra})
            return self._pause_and_stop(document, error.reason, {"detail": error.detail, **error.extra})

        issue = int(record["issue"])
        # Everything the arm did, as audit (never as authority): which approval it moved,
        # the bytes it moved, the host's post-checks and the revision it wrote.
        request = {"ticket": key, "issue": issue, "approval_id": armed.get("approval_id"),
                   "revision": armed.get("revision"), "at": armed.get("at"),
                   "spooled": armed.get("spooled"), "verified": armed.get("verified"),
                   "policy_version": armed.get("policy_version"),
                   "spool_bytes_at_arm": armed.get("spool_bytes_at_arm"),
                   "signed_bytes": armed.get("signed_bytes")}
        # GS-11: the admission the preflight just refused or passed on is the environment
        # this write is recorded under. Without it in the dispatch record the ledger can
        # only say a write happened, not which build ran it — the pilot-4 gap.
        if facts_gov.get("runtime_admission") is not None:
            request["runtime_admission"] = facts_gov["runtime_admission"]

        def requested(doc: dict[str, Any]) -> None:
            # The REQUEST is ours, so it is recorded as a request — not as a start, and
            # not as a Ticket. `tickets_observed` moves only when the Host shows a Ticket.
            doc["tickets"][key]["dispatch"] = armed
            doc["tickets"][key]["materialised_at"] = armed["at"]
            doc["counters"]["dispatch_requests"] = int(doc["counters"].get("dispatch_requests") or 0) + 1

        self.ledger.update(requested, kind="dispatch_requested", data=request)

        # The request is not an execution fact. Read the Host, bounded, until the Ticket
        # it did or did not create becomes visible.
        observed = self._wait_for_ticket(document, facts, key)
        adopted = self._adopt_if_observed(document, key=key, ticket=observed)
        if adopted is not None:
            return adopted
        outcome = stop_goal(self.governance, self.ledger.read(), reason=states.R_DISPATCH_NOT_OBSERVED,
                            by="runner", wait_seconds=0)
        # Report the stop's OWN verdict: a stop that could not verify the
        # orphan's ended/quiet state is STOP_FAILED, never a clean STOPPED.
        return self._finish_stop(outcome, states.R_DISPATCH_NOT_OBSERVED)

    def _wait_for_ticket(self, document: dict[str, Any], facts: host_facts.Facts,
                         key: str) -> host_facts.TicketFacts:
        """Re-read the Host until the Ticket is visible, bounded by the dispatch timeout.

        Only the Host can answer "was a Ticket created"; this loop keeps asking it and
        never substitutes the request it just recorded for an answer.
        """
        deadline = time.monotonic() + max(1, self.dispatch_timeout_seconds)
        # Re-read the ledger too: the request was just recorded, and `ticket_facts`
        # needs it to know a dispatch was asked for. The Host stays the authority.
        fresh = self.ledger.read()
        current = host_facts.ticket_facts(fresh, facts, key)
        while current.state in (host_facts.REQUESTED, host_facts.NOT_REQUESTED, host_facts.UNKNOWN):
            if time.monotonic() >= deadline:
                return current
            self._sleep(0.25)
            fresh = self.ledger.read()
            facts = host_facts.read(self.governance, fresh)
            self._facts = facts
            current = host_facts.ticket_facts(fresh, facts, key)
        return current

    def _adopt_if_observed(self, document: dict[str, Any], *, key: str,
                           ticket: host_facts.TicketFacts) -> TickResult | None:
        """Bind the Ticket the Host actually has, and only then call the dispatch observed.

        This is the M2 replacement for "materialise then observe": the goal enters
        RUNNING because a Ticket exists, not because we asked for one.
        """
        if ticket is None:
            return None
        if ticket.state == host_facts.UNKNOWN:
            return self._refuse(states.R_HOST_UNVERIFIED,
                                f"the host facts for {key} could not be read: {ticket.detail}")
        if ticket.state == host_facts.AMBIGUOUS:
            return self._pause_and_stop(document, states.R_DUPLICATE_RISK, ticket.detail)
        if ticket.state == host_facts.FAILED:
            return self._pause_and_stop(document, states.R_TICKET_FAILED,
                                        {"ticket": key, "host": ticket.as_dict()})
        if ticket.state not in (host_facts.OBSERVED, host_facts.WORKER_OBSERVED, host_facts.ENDED):
            return None

        document = self._record_identity(document, key, ticket)
        record = document["tickets"][key]
        if document["state"] == states.RUNNING:
            return None

        first = not record.get("ticket_id")
        worker_first = ticket.state == host_facts.WORKER_OBSERVED and not record.get("worker_observed_at")

        # S15: a recorded identity is a fact about *this* ticket; the Host does not get to
        # replace it. Only fill-in is allowed, and a disagreeing name is a refusal rather
        # than a silent rebind (a ticket that changed its worktree is not the same Worker).
        conflict = identity_conflict(record, ticket)
        if conflict:
            return self._pause_and_stop(document, states.R_PREDICATE_FAILED, conflict)

        def bind(doc: dict[str, Any]) -> None:
            entry = doc["tickets"][key]
            entry["ticket_id"] = ticket.ticket_id
            if not entry.get("ticket_short_name"):
                entry["ticket_short_name"] = ticket.short_name
            entry["branch"] = ticket.branch or entry.get("branch")
            if first:
                doc["counters"]["tickets_observed"] = int(doc["counters"].get("tickets_observed") or 0) + 1
            if ticket.state == host_facts.WORKER_OBSERVED and not entry.get("worker_observed_at"):
                entry["worker_observed_at"] = now_iso()
                doc["counters"]["workers_observed"] = int(doc["counters"].get("workers_observed") or 0) + 1

        data = {"ticket": key, "ticket_id": ticket.ticket_id, "state": ticket.state,
                "issue": ticket.issue, "first_observation": first}
        # The state transition keeps its audited trigger (`materialise`, the table in
        # states.py). What M2 adds is the separate fact that the dispatch was OBSERVED:
        # the request alone never moved this goal into RUNNING.
        self.ledger.transition(states.RUNNING, "materialise",
                               data={**data, "dispatch_observed": True}, mutate=bind)
        self.ledger.record("ticket_observed", {**data, "worker": ticket.worker,
                                               "assignments": ticket.assignments})
        return TickResult(True, states.RUNNING, None,
                          {"detail": "dispatch observed", "ticket": key,
                           "ticket_id": ticket.ticket_id, "host_state": ticket.state,
                           "worker_observed": ticket.state == host_facts.WORKER_OBSERVED})

    def _record_identity(self, document: dict[str, Any], key: str,
                         ticket: host_facts.TicketFacts) -> dict[str, Any]:
        """Record the identity the Host published for this ticket, whenever it appears.

        The M4 real-Host chain found that a Vendor Ticket carries its identity in
        ``execution.name`` (and only once the execution exists), while the dispatch tick can
        observe the Ticket before that. The record is the coordinator's own memory of the
        Host's statement — it is never a status, and it is only ever filled, never widened.
        """
        record = (document.get("tickets") or {}).get(key) or {}
        if not ((ticket.short_name and not record.get("ticket_short_name"))
                or (ticket.branch and not record.get("branch"))):
            return document

        def bind_identity(doc: dict[str, Any]) -> None:
            entry = doc["tickets"][key]
            if ticket.short_name and not entry.get("ticket_short_name"):
                entry["ticket_short_name"] = ticket.short_name
            if ticket.branch and not entry.get("branch"):
                entry["branch"] = ticket.branch

        self.ledger.update(bind_identity, kind="ticket_identity",
                           data={"ticket": key, "short_name": ticket.short_name,
                                 "branch": ticket.branch})
        return self.ledger.read()

    def _advance(self, document: dict[str, Any], facts: host_facts.Facts) -> TickResult:
        live = bounds.live_ticket(document)
        if live is None:
            return self._refuse(states.R_DUPLICATE_RISK, "RUNNING with no live ticket")
        key, record = live

        # M2: what this ticket *is* comes from the Host, not from a stored status. The
        # pure decision layer names the next step; the runner only performs it.
        ticket = host_facts.ticket_facts(document, facts, key)
        # The real Host publishes a Ticket's identity (``execution.name``, hence the worker's
        # branch) with the execution record, which can appear after the first observation.
        # `agent/<short_name>` is what the PR is looked up by, so the identity is recorded
        # whenever the Host states it — not only on the dispatch tick, which left
        # `ticket_short_name` null for a real Host and made every later evaluation refuse
        # with R_PREDICATE_FAILED ("no host ticket short name was recorded").
        document = self._record_identity(document, key, ticket)
        record = document["tickets"][key]
        step = decisions.next_step(document=document, facts=facts, ticket=ticket)
        if step.kind == decisions.STOP:
            return self._pause_and_stop(document, step.reason, step.detail)
        if step.kind == decisions.REFUSE:
            return self._refuse(step.reason, step.detail)
        if ticket.state != host_facts.ENDED and ticket.state == host_facts.WORKER_OBSERVED \
                and not record.get("worker_observed_at"):
            self._record_worker(document, key, ticket)
        host_ended = ticket.state == host_facts.ENDED

        deadline = (document.get("bounds") or {}).get("per_ticket_deadline_min", 45)
        if bounds.ticket_deadline_exceeded(record, now=self._clock(), deadline_min=deadline):
            return self._pause(document, states.R_TICKET_DEADLINE,
                               f"{key} exceeded {deadline} minutes without an acceptable PR",
                               {"ticket": key})

        # A human acceptance of this ticket's head short-circuits the review read.
        accept = (document.get("accepts") or {}).get(key)
        result = self._evaluate(document, key=key, record=record, accept=accept, facts=facts)
        if not result.ok:
            wait = _wait_classification(result)
            if wait and result.reason != states.R_EVIDENCE_FORGED:
                # A missing PR, pending/absent CI, and a missing review are *progress*,
                # not failures: wait (bounded by the ticket deadline). But a Ticket that
                # *ended* while its PR is still missing means the worker stopped without
                # ever delivering work — waiting for that PR is pointless, so the goal
                # stops. A Ticket that ended while CI or the review is pending is normal
                # completion: the PR exists and the remaining signals arrive on GitHub.
                if host_ended and wait == "PR":
                    return self._pause_and_stop(document, states.R_TICKET_FAILED,
                                                {"ticket": key, "host": ticket.as_dict(),
                                                 "while_waiting_for": wait})
                self._record_wait(document, key, record, result, wait)
                return TickResult(False, states.RUNNING, None,
                                  {"waiting": True, "for": wait, "ticket": key,
                                   "detail": _wait_detail(result, record, wait)})
            if result.reason == states.R_PREDECESSOR_NOT_MERGED:
                self._record_predicate(key, result)
                return self._pause(document, result.reason, "the predecessor is not on the base yet", result.as_dict())
            if result.reason in (states.R_PREDECESSOR_NOT_ACCEPTED,
                                 states.R_PREDECESSOR_HEAD_CHANGED,
                                 states.R_PREDECESSOR_PR_NOT_OPEN,
                                 "ACCEPT_SHA_STALE",
                                 "CI_FAILED", "CI_MISSING", "CI_PENDING"):
                # SPEC-GAP-1 §4: a logical predecessor that stopped satisfying the gate
                # pauses the goal — it never crash-loops, never accepts, and is re-checked
                # live at every gate. These reasons can only come from the predecessor
                # check: the ticket's own CI failure is PREDICATE_FAILED-wrapped above.
                self._record_predicate(key, result)
                return self._pause(document, result.reason,
                                   "the predecessor no longer satisfies the dependency gate",
                                   result.as_dict())
            if result.reason == states.R_EVIDENCE_FORGED:
                self._record_predicate(key, result)
                return self._pause_and_stop(document, result.reason,
                                            {"predicate": result.as_dict()})
            self._record_predicate(key, result)
            return self._pause_and_stop(document, states.R_PREDICATE_FAILED,
                                        {"predicate": result.as_dict()})
        handoff = None
        if bounds.dependency_semantics(document) == "structural":
            handoff = self._stop_structural_ticket(
                document, key=key, ticket=ticket, facts=facts, result=result)
            if isinstance(handoff, TickResult):
                return handoff
            disarm = handoff["disarm"]
        else:
            disarm = self.governance.disarm(document)
        head = result.checks["head_sha"]
        pr_number = result.checks["link"]["pr"]
        # The merge is a human act. Record what is observed now (usually "not merged yet");
        # the predecessor check re-reads it before the next ticket is materialised.
        # SPEC-GAP-1: under logical semantics nothing is ever merged, so the merge
        # observation is not used at all — _observe_merge stays untouched.
        if bounds.dependency_semantics(document) == "logical":
            merged = None
        else:
            merged = self._observe_merge({"pr": pr_number})

        def accept_ticket(doc: dict[str, Any]) -> None:
            # M2: no `status`. The acceptance is the human decision in `accepts`; the
            # rest are observations of GitHub, recorded for the audit trail.
            #
            # The predicate decision and the transition land in ONE ledger update on
            # purpose: a decision the state machine cannot see is exactly the mirror M2
            # removes, and writing it first would let a crash in between leave a ticket
            # that `bounds.decided` skips while the goal still says RUNNING.
            doc["predicates"][key] = result.as_dict()
            entry = doc["tickets"][key]
            entry["pr"] = result.checks["link"]["pr"]
            entry["head_sha"] = head
            entry["ci"] = result.checks["ci"]["conclusion"]
            entry["review"] = result.checks["review"]
            entry["predicate"] = result.as_dict()
            entry["merge_commit"] = (merged or {}).get("merge_commit")
            entry["accepted_at"] = result.checks.get("evaluated_at") or now_iso()

        self.ledger.transition(states.TICKET_ACCEPTED, "accept_ticket",
                               data={"ticket": key, "head_sha": head, "pr": result.checks["link"]["pr"],
                                     "disarm": {"verified": disarm["verified"]},
                                     **({"structural_handoff": {
                                         "ticket_id": handoff.get("ticket_id"),
                                         "ended": (handoff.get("ended") or {}).get("ended"),
                                         "gate": gate_status_probe.state_of(
                                             (handoff.get("disarm") or {}).get("gate")),
                                     }} if handoff else {}),
                                     "predicate": {"ok": result.ok, "reason": result.reason}},
                               mutate=accept_ticket)
        # The audited decision trail stays its own event; the state that matters was
        # already written with the transition above, so a crash here loses only the echo.
        self.ledger.record("predicate", {"ticket": key, "ok": result.ok,
                                         "reason": result.reason})
        return TickResult(True, states.TICKET_ACCEPTED, None,
                          {"ticket": key, "pr": result.checks["link"]["pr"], "head_sha": head,
                           "disarm": disarm["verified"],
                           **({"structural_handoff": "verified"} if handoff else {})})

    def _stop_structural_ticket(self, document: dict[str, Any], *, key: str,
                                ticket: host_facts.TicketFacts, facts: host_facts.Facts,
                                result: evidence.PredicateResult) -> dict[str, Any] | TickResult:
        """End the accepted structural ticket and prove its lease was released.

        The Vendor releases a write lease in ``stopWork`` rather than when a worker merely
        reports ``ready``. Stopping the ticket first, then using the existing verified
        disarm path, prevents the next Issue from being armed while the predecessor's
        worker or lease is still live.
        """
        record = document["tickets"][key]
        own_ticket = record.get("ticket_id") or ticket.ticket_id
        gate = facts.gate or {}
        gate_state = gate_status_probe.state_of(gate)
        if gate_state == gate_status_probe.HELD:
            if not own_ticket or str(gate.get("ticket")) != str(own_ticket):
                detail = (f"the predecessor gate lease belongs to {gate.get('ticket')!r}, "
                          f"not accepted Ticket {own_ticket!r}")
                return self._pause_and_stop(document, states.R_GATE_CONFLICT, detail)
        elif gate_state not in (gate_status_probe.IDLE, gate_status_probe.NOT_CONFIGURED):
            return self._pause_and_stop(
                document, states.R_GATE_CONFLICT,
                f"the predecessor lease cannot be verified: {gate_state}: {gate.get('detail')}")

        outcome = stop_goal(
            self.governance, document, reason="structural_ticket_handoff", by="runner",
            wait_seconds=self.dispatch_timeout_seconds, poll_seconds=0.25,
            wait_for_ticket_lease_seconds=TICKET_STOP_WAIT_SECONDS,
            lease_ticket_id=str(own_ticket) if own_ticket else None)
        if not outcome.ok:
            return self._finish_stop(outcome, states.R_STOP_FAILED)
        self.ledger.record("structural_ticket_stopped", {
            "ticket": key,
            "ticket_id": own_ticket,
            "predicate": result.as_dict(),
            "stop": outcome.facts,
        })
        return outcome.facts

    def _record_worker(self, document: dict[str, Any], key: str,
                       ticket: host_facts.TicketFacts) -> None:
        """Count a Worker the Host shows, once per ticket."""
        record = document["tickets"][key]
        if record.get("worker_observed_at"):
            return

        def mutate(doc: dict[str, Any]) -> None:
            entry = doc["tickets"][key]
            entry["worker_observed_at"] = now_iso()
            doc["counters"]["workers_observed"] = int(doc["counters"].get("workers_observed") or 0) + 1

        self.ledger.update(mutate, kind="worker_observed",
                           data={"ticket": key, "ticket_id": ticket.ticket_id,
                                 "assignments": ticket.assignments, "worker": ticket.worker})

    def _after_accept(self, document: dict[str, Any]) -> TickResult:
        if not bounds.all_accepted(document):
            key = bounds.next_ticket(document)
            self.ledger.transition(states.AWAITING_APPROVAL, "await_next",
                                   data={"next": key})
            payload = {"detail": "a human must sign the next ticket", "next": key,
                       "command": f"goal approve --ticket {key}"}
            if self._is_structural_successor(document, key):
                payload.update({"waiting": True, "waiting_for": "tier2_approval"})
                self._record_once("approval_pending", {
                    "ticket": key, "detail": "waiting for the human Tier-2 signature"})
            return TickResult(True, states.AWAITING_APPROVAL, None, payload)
        self.ledger.transition(states.REVIEW, "await_next", data={"detail": "all tickets accepted"})
        return TickResult(True, states.REVIEW, None,
                          {"detail": "all tickets accepted; awaiting the human `goal accept`"})

    # -- stop paths ------------------------------------------------------------------------------------------

    def _record_predicate(self, key: str, result: evidence.PredicateResult) -> None:
        """Record a *failed* predicate before stopping, so the refusal is auditable.

        The failed evaluation is written with its exact checks (the reason alone is not
        enough to reconstruct what the coordinator saw). Tests read this dict to assert
        that a refusal carries the full evidence, not just the reason code.
        """
        self.ledger.update(lambda doc: doc["predicates"].__setitem__(key, result.as_dict()),
                           kind="predicate", data={"ticket": key, "ok": False,
                                                   "reason": result.reason})

    def _record_wait(self, document: dict[str, Any], key: str, record: dict[str, Any],
                     result: evidence.PredicateResult, wait: str) -> None:
        """Record a waiting predicate once per (kind, head): waiting must not flood the log."""
        checks = result.checks or {}
        head = checks.get("head_sha")
        payload = {"ok": None, "waiting": True, "for": wait, "head_sha": head,
                   "detail": _wait_detail(result, record, wait)}
        previous = (document.get("predicates") or {}).get(key)
        if previous and previous.get("waiting") and previous.get("for") == wait \
                and previous.get("head_sha") == head:
            return
        self.ledger.update(lambda doc: doc["predicates"].__setitem__(key, payload),
                           kind="pr_wait", data={"ticket": key, **payload})

    def _pause(self, document: dict[str, Any], reason: str, detail: str,
               extra: dict[str, Any] | None = None) -> TickResult:
        """Pause the goal: disarm the host FIRST, then record ``PAUSED``.

        A disarm that cannot be verified is never a quiet pause — it runs the verified
        stop sequence instead, which re-checks everything and records ``STOP_FAILED``
        honestly rather than leaving an armed host next to a paused ledger.
        """
        payload: dict[str, Any] = {"detail": detail, **(extra or {})}
        try:
            disarm = self.governance.disarm(document, verify_only=False)
        except GovernanceError as error:
            payload = {"detail": detail, "disarm_unverified": error.extra.get("facts"),
                       **(extra or {})}
            return self._pause_and_stop(document, reason, payload)
        self.ledger.transition(states.PAUSED, "pause", reason=reason,
                               data={**payload, "disarm": {"verified": disarm["verified"]}})
        return TickResult(True, states.PAUSED, reason, {**payload, "disarm": disarm["verified"]})

    def _wait_for_approval(self, document: dict[str, Any], error: GovernanceError,
                           key: str, *, continue_running: bool = False) -> TickResult:
        """The hand-off has no signature yet: stay put and re-check on the next tick."""
        payload = {"detail": error.detail, "governance": error.extra,
                   "waiting_for": "tier2_approval", "ticket": key}
        if continue_running:
            payload["waiting"] = True
        self._record_once("approval_pending", {"ticket": key,
                                               "detail": "waiting for the human Tier-2 signature"})
        return TickResult(continue_running, self._state(), states.R_APPROVAL_MISSING, payload)

    def _is_structural_successor(self, document: dict[str, Any], key: str) -> bool:
        """Whether ``key`` is the dependent Ticket of a structural two-Ticket goal."""
        record = (document.get("tickets") or {}).get(key) or {}
        return (bounds.dependency_semantics(document) == "structural"
                and len(document.get("order") or []) == 2
                and bool(record.get("blocked_by")))

    def _await_predecessor_merge(self, document: dict[str, Any], *, key: str,
                                 check: dict[str, Any]) -> TickResult:
        """Hold a pre-signed successor until its structural predecessor is merged.

        The held signature is validated but never moved: no approval enters the spool and
        no Host setting changes on this path. A missing signature is still a wait: the
        structural ``goal run`` keeps polling for it within the existing bounds. An
        invalid or expired signature follows the normal pause path.
        """
        try:
            approval = self.governance.held_approval(document, key=key)
        except GovernanceError as error:
            if error.reason == states.R_APPROVAL_MISSING:
                return self._wait_for_approval(
                    document, error, key,
                    continue_running=self._is_structural_successor(document, key))
            if error.reason in (states.R_APPROVAL_EXPIRED, states.R_APPROVAL_INVALID):
                return self._pause(document, error.reason, error.detail,
                                   {"governance": error.extra})
            return self._pause_and_stop(document, error.reason,
                                        {"detail": error.detail, **error.extra})

        payload = {
            "ticket": key,
            "reason": states.R_PREDECESSOR_NOT_MERGED,
            "detail": check.get("detail") or "the predecessor is not merged yet",
            "checked": check.get("checked") or [],
            "approval_id": approval.get("id"),
        }
        self._record_once("predecessor_wait", payload)
        return TickResult(True, self._state(), states.R_PREDECESSOR_NOT_MERGED,
                          {**payload, "waiting": True, "for": "PREDECESSOR_MERGE"})

    def _pause_and_stop(self, document: dict[str, Any], reason: str, detail: Any) -> TickResult:
        """A failure that ends the goal: stop the ticket, verify, then declare."""
        payload = detail if isinstance(detail, dict) else {"detail": detail}
        self.ledger.transition(states.STOPPING, "stop_requested", reason=reason,
                               data={"detail": payload, "by": "runner"})
        outcome = stop_goal(self.governance, self.ledger.read(), reason=reason, by="runner",
                            wait_seconds=self.dispatch_timeout_seconds, poll_seconds=0.25)
        return self._finish_stop(outcome, reason)

    def _finish_stop(self, outcome, reason: str) -> TickResult:
        # STOPPED is only reachable through STOPPING; make that explicit rather than
        # relying on whichever step noticed the failure.
        if self.ledger.read()["state"] != states.STOPPING:
            self.ledger.transition(states.STOPPING, "stop_requested", reason=reason,
                                   data={"detail": _jsonable(outcome.facts), "by": "runner"})
        if outcome.ok:
            self.ledger.transition(states.STOPPED, "stop_verified", reason=reason,
                                   data={"facts": _jsonable(outcome.facts)})
            self.ledger.update(lambda target: target.update({
                "stop": {"reason": reason, "at": now_iso(), "by": "runner", "verified": True,
                         "facts": _jsonable(outcome.facts)},
            }), kind="stop_recorded")
            return TickResult(True, states.STOPPED, reason, {"facts": _jsonable(outcome.facts)})
        self.ledger.transition(states.STOP_FAILED, "stop_unverified", reason=reason,
                               data={"facts": _jsonable(outcome.facts)})
        self.ledger.update(lambda target: target.update({
            "stop": {"reason": reason or states.R_STOP_FAILED, "at": now_iso(), "by": "runner",
                     "verified": False, "facts": _jsonable(outcome.facts)},
        }), kind="stop_recorded")
        return TickResult(True, states.STOP_FAILED, states.R_STOP_FAILED,
                          {"facts": _jsonable(outcome.facts),
                           "detail": "the host could not be confirmed disarmed; a human must intervene"})

    def _record_runner_died(self, document: dict[str, Any], dead: DeadMan) -> TickResult:
        """Disarm an orphaned host, record RUNNER_DIED, and refuse to continue."""
        try:
            self.governance.disarm(document)
            disarmed = True
        except GovernanceError as error:
            disarmed = False
            facts = error.extra.get("facts")
        else:
            facts = None
        def mutate(doc: dict[str, Any]) -> None:
            doc["runner"]["armed_without_live_run"] = True
            doc["runner"]["active"] = False
            doc["stop"] = {"reason": states.R_RUNNER_DIED, "at": now_iso(), "by": "reconcile",
                           "dead_man": dead.details, "disarmed": disarmed}
        self.ledger.transition(states.STOPPING, "stop_requested", reason=states.R_RUNNER_DIED,
                               data={"dead_man": dead.details, "disarmed": disarmed}, mutate=mutate)
        self.ledger.record("runner_died", data={"dead_man": dead.details, "disarmed": disarmed,
                                                "dead_pid": dead.details.get("pid"),
                                                "detail": "an armed host outlived its runner; refused to continue"})
        self.ledger.transition(states.STOP_FAILED, "stop_unverified", reason=states.R_RUNNER_DIED,
                               data={"dead_man": dead.details, "disarmed": disarmed,
                                     "detail": "a previous runner died with the host armed; a human must resume"})
        return TickResult(True, states.STOP_FAILED, states.R_RUNNER_DIED,
                          {"dead_man": dead.details, "disarmed": disarmed,
                           "detail": "RUNNER_DIED: the goal will not continue without a human `goal resume`"})

    def _record_once(self, kind: str, data: dict[str, Any]) -> None:
        """Record an informational event at most once per (kind, data) run.

        A 30s poll that waits for a human must not append an event every tick.
        """
        try:
            events = self.ledger.events()
        except Exception:  # noqa: BLE001 - an unreadable ledger must not break the tick
            events = []
        if any(event.get("kind") == kind and (event.get("data") or {}) == data
               for event in reversed(events)):
            return
        try:
            self.ledger.record(kind, data)
        except Exception:  # noqa: BLE001 - best-effort: the refusal/return still happens
            return

    def _portfolio_fact(self, document: dict[str, Any]) -> dict[str, Any]:
        """Ask the configured Portfolio probe, or record honestly that nothing was asked."""
        probe = getattr(self.governance, "portfolio_probe", None)
        if probe is None:
            return {"state": "UNKNOWN", "verified": False, "configured": False,
                    "source": "not configured", "detail": "this rig has no Portfolio to ask"}
        try:
            fact = dict(probe(project_id=document["goal"].get("project_id"),
                              environment=(document.get("admission") or {})
                              .get("bindings", {}).get("environment")))
        except Exception as error:  # noqa: BLE001 - an unreadable Portfolio is not ACTIVE
            return {"state": "UNKNOWN", "verified": False, "configured": True,
                    "source": "unreadable", "detail": str(error)[:300]}
        fact["configured"] = fact.get("source") not in {None, "not configured"}
        # The comparison the admission evidence exists for: what `goal init` recorded
        # versus what the Portfolio says now. A difference is not itself a refusal (the
        # live state already decides), but it is recorded rather than silently dropped.
        recorded = ((document.get("admission") or {}).get("evidence") or {}).get("portfolio") or {}
        if recorded:
            fact["recorded"] = {"state": recorded.get("state"), "source": recorded.get("source")}
            fact["agrees_with_evidence"] = str(recorded.get("state") or "") == str(fact.get("state"))
        return fact

    def _refuse(self, reason: str, detail: str) -> TickResult:
        return TickResult(False, self._state(), reason, {"detail": detail})

    # -- helpers -----------------------------------------------------------------------------------------------

    def _state(self) -> str:
        try:
            return self.ledger.read()["state"]
        except Exception:  # noqa: BLE001 - an unreadable ledger has no state
            return "UNKNOWN"

    def _fetch(self) -> None:
        try:
            self.base.fetch()
        except Exception as error:  # noqa: BLE001
            raise RunnerError(states.R_BASE_NOT_CURRENT, f"cannot fetch the base: {error}") from error

    def _evaluate(self, document: dict[str, Any], *, key: str, record: dict[str, Any],
                  accept: dict[str, Any] | None,
                  facts: "host_facts.Facts | None" = None) -> evidence.PredicateResult:
        """Evaluate the ticket at its current head. A missing PR is *not* a failure here:
        it is handed to ``evaluate`` as ``pr=None`` (``PR_NOT_FOUND``) so ``_advance``
        can classify it as a wait. Only a present-but-unacceptable PR is a failure."""
        short_name = record.get("ticket_short_name")
        if not short_name:
            return evidence.PredicateResult(key, False, states.R_PREDICATE_FAILED,
                                            {"detail": "no host ticket short name was recorded"})
        pulls = [pr for pr in self.github.pulls_for_branch(f"agent/{short_name}") if pr]
        pr = pulls[0] if pulls else None
        if pr is None and facts is not None:
            # M2: the binding the Host itself recorded. It is a HINT, not a fact: GitHub
            # has to confirm the PR exists and is on this ticket's branch before it counts.
            bound = host_facts.ticket_facts(document, facts, key).pull or {}
            number = bound.get("number")
            if number:
                hinted = self.github.pull(int(number))
                if hinted and str(hinted.get("headRefName") or "") == f"agent/{short_name}":
                    pr = hinted
                    self.ledger.record("pull_binding", {"ticket": key, "pr": int(number),
                                                        "head_sha": hinted.get("headRefOid"),
                                                        "source": "host ticket.pull",
                                                        "confirmed_by": "github"})
        head = pr.get("headRefOid") if pr else None
        previous_pr = record.get("pr")
        if pr and head:
            def observe(doc: dict[str, Any]) -> None:
                doc["tickets"][key].update({"pr": pr["number"], "head_sha": head})
                if previous_pr != pr["number"]:
                    # Count distinct PRs observed per ticket: this is what the max_prs
                    # bound reads, so the counter must be live.
                    doc["counters"]["prs_observed"] = int(doc["counters"].get("prs_observed") or 0) + 1
            self.ledger.update(
                observe,
                kind="pr_observed", data={"ticket": key, "pr": pr["number"], "head_sha": head,
                                          "new": previous_pr != pr["number"]})
        check_runs = self.github.check_runs(head) if head else []
        reviews = self.github.reviews(pr["number"]) if pr else []
        predecessors = [document["tickets"][blocker] for blocker in record.get("blocked_by") or []
                        if blocker in document["tickets"]]
        self._fetch()
        with_accept = accept if accept and head and accept.get("sha") == head else None
        semantics = bounds.dependency_semantics(document)
        return evidence.evaluate(
            ticket=key, repository=document["goal"]["repository"], issue=int(record["issue"]),
            ticket_short_name=short_name, head=head, pr=pr, check_runs=check_runs, reviews=reviews,
            operator=document["settings"].get("operator")
            or ((document.get("goal_authorization") or {}).get("document") or {}).get("operator")
            or "operator",
            accept=with_accept, predecessors=predecessors,
            is_ancestor=self.base.is_ancestor, ticket_pr=record.get("pr"),
            semantics=semantics,
            live=self._live_predecessor_state if semantics == "logical" else None,
            accepts=document.get("accepts"),
        )

    def _live_predecessor_state(self, record: dict[str, Any]) -> dict[str, Any] | None:
        """SPEC-GAP-1 §4: a fresh live read of a predecessor PR under logical semantics.

        Read-only (the GitHub adapter forbids writes). None means "could not be read",
        which fails the logical gate closed — it never means "assume fine".
        """
        try:
            pr_number = record.get("pr")
            if not pr_number:
                short = record.get("ticket_short_name")
                if not short:
                    return None
                pulls = [pr for pr in self.github.pulls_for_branch(f"agent/{short}") if pr]
                if not pulls:
                    return None
                pr_number = pulls[0]["number"]
            pr = self.github.pull(int(pr_number))
            if pr is None:
                return None
            head = pr.get("headRefOid")
            ci = evidence.ci_summary(self.github.check_runs(head) if head else [])
            return {"state": pr.get("state"), "head": head,
                    "ci_ok": bool(ci["ok"]), "ci_reason": ci.get("reason")}
        except Exception:  # noqa: BLE001 - any live-read failure fails the gate closed
            return None

    def _refresh_merge(self, record: dict[str, Any]) -> dict[str, Any]:
        """Use only a current GitHub proof of the reviewed predecessor PR.

        A stored merge commit is audit history, never a fallback when GitHub is
        unreadable or the PR head/base has moved since the review.
        """
        key = record.get("key")
        pr_number = record.get("pr")
        reviewed_head = record.get("head_sha")
        expected_base = str(getattr(self.base, "branch", "main"))
        try:
            observed = self.github.pull(int(pr_number)) if pr_number else None
        except Exception as error:  # noqa: BLE001 - an unreadable GitHub read is not proof
            observed = None
            read_error = str(error)[:300]
        else:
            read_error = None

        if observed is None:
            problem = "GITHUB_UNREADABLE_OR_UNCONFIRMED"
        elif observed.get("number") != pr_number:
            problem = "PR_CHANGED"
        elif expected_base != "main":
            # This release supports LocalBase's default ``main`` target only.
            problem = "LOCAL_BASE_BRANCH_UNSUPPORTED"
        elif not reviewed_head:
            problem = "REVIEWED_HEAD_MISSING"
        elif observed.get("headRefOid") != reviewed_head:
            problem = "HEAD_CHANGED"
        elif observed.get("baseRefName") != expected_base:
            problem = "BASE_CHANGED"
        elif not observed.get("merged") or not observed.get("merge_commit"):
            problem = "MERGE_UNCONFIRMED"
        else:
            problem = None

        if problem is not None:
            observed_fact = None if observed is None else {
                "number": observed.get("number"),
                "headRefOid": observed.get("headRefOid"),
                "baseRefName": observed.get("baseRefName"),
                "merged": observed.get("merged"),
                "merge_commit": observed.get("merge_commit"),
            }
            self._record_once("merge_unconfirmed", {
                "ticket": key,
                "pr": pr_number,
                "reviewed_head_sha": reviewed_head,
                "expected_base": expected_base,
                "reason": problem,
                "observed": observed_fact,
                "read_error": read_error,
            })
            return {**record, "merge_commit": None, "merged": False}

        merge_commit = observed["merge_commit"]
        def mutate(document: dict[str, Any]) -> None:
            document["tickets"][key]["merge_commit"] = merge_commit
        self.ledger.update(mutate, kind="merge_observed",
                           data={"ticket": key, "pr": pr_number,
                                 "head_sha": reviewed_head, "base": expected_base,
                                 "merge_commit": merge_commit})
        return {**record, "merge_commit": merge_commit, "merged": True}

    def _observe_merge(self, record: dict[str, Any]) -> dict[str, Any] | None:
        pr_number = record.get("pr")
        short = record.get("ticket_short_name")
        if not pr_number and short:
            pulls = self.github.pulls_for_branch(f"agent/{short}")
            pr_number = pulls[0]["number"] if pulls else None
        if not pr_number:
            return None
        pr = self.github.pull(int(pr_number))
        return pr

def _wait_classification(result: evidence.PredicateResult) -> str | None:
    """Which predicate failures are *waiting* rather than failures.

    ``PR_NOT_FOUND`` (the worker has not opened its PR yet), ``CI_PENDING`` /
    ``CI_MISSING`` (CI has not reported yet) and ``REVIEW_MISSING`` (the operator has
    not reviewed or accepted yet) are all progress. Everything else — forged evidence,
    a PR that is not the authorised one, a failed CI run, a stale acceptance SHA, a
    missing host ticket short name, a missing head SHA — is a failure that ends or
    pauses the goal.
    """
    checks = result.checks or {}
    if checks.get("detail") == "PR_NOT_FOUND":
        return "PR"
    ci = checks.get("ci")
    if isinstance(ci, dict) and ci.get("reason") in ("CI_PENDING", "CI_MISSING"):
        return "CI"
    review = checks.get("review")
    if isinstance(review, dict) and review.get("reason") == "REVIEW_MISSING":
        return "REVIEW"
    return None


def _wait_detail(result: evidence.PredicateResult, record: dict[str, Any], wait: str) -> str:
    checks = result.checks or {}
    if wait == "PR":
        return f"waiting for the worker to open a PR on agent/{record.get('ticket_short_name')}"
    if wait == "CI":
        ci = checks.get("ci") or {}
        if ci.get("reason") == "CI_MISSING":
            return "waiting for CI to report on the PR head"
        pending = ", ".join(str(name) for name in ci.get("pending") or [])
        return f"waiting for CI to complete: {pending}" if pending else "waiting for CI to complete"
    return "waiting for the operator's review or accept-ticket on the PR head"


def _pid() -> int:
    import os
    return os.getpid()


def _clear(path: Path) -> None:
    try:
        Path(path).unlink()
    except FileNotFoundError:
        pass


def _jsonable(value: Any) -> Any:
    """Reduce any structure to JSON-safe data (no Paths, no exceptions)."""
    import json
    try:
        json.dumps(value)
        return value
    except (TypeError, ValueError):
        return json.loads(json.dumps(value, default=str))
