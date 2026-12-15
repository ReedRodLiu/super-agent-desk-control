"""Layer 1 of the M2 acceptance: the decision layer against input facts only.

M2 §六 asks for tests "以输入事实驱动纯函数决策". Every test here builds a `Facts`
object by hand and asserts what `decisions` computes — no Host, no Store, no gate, no
spool, no clock. If a decision ever needs to consult a second copy of the execution
state to answer, these tests are where that requirement would show up as a missing
argument.
"""

from __future__ import annotations

import unittest

import harness  # noqa: F401 - puts scripts/ on sys.path

from goal_coordinator import decisions as D
from goal_coordinator import host_facts as HF
from goal_coordinator import states


def facts(**overrides):
    """A readable world where nothing is armed and nothing is running."""
    base = dict(
        at="2026-01-01T00:00:00Z",
        tickets=[],
        tickets_readable=True,
        ticket_error=None,
        ticket_source="host.list_tickets",
        gate={"configured": True, "verified": True, "held": False, "ticket": None},
        approvals={},
        issues={},
        spool=[],
        paused=True,
        sources={"local-operator": {"id": "local-operator", "value": {"enabled": False}}},
        policy_version="pv",
    )
    base.update(overrides)
    return HF.Facts(**base)


def document(**overrides):
    base = {
        "goal": {"repository": "example-org/example-pilot-b"},
        "order": ["c1-t1", "c1-t2"],
        "tickets": {"c1-t1": {"issue": 3}, "c1-t2": {"issue": 4}},
        "accepts": {},
        "predicates": {},
        "approvals": [],
    }
    base.update(overrides)
    return base


def ticket(state, *, candidates=1, detail=""):
    return HF.TicketFacts(key="c1-t1", issue=3, state=state, candidates=candidates, detail=detail)


class NextStepTests(unittest.TestCase):
    """`next_step` reads the Host's fact, not our memory of what we asked for."""

    def test_an_unreadable_host_is_a_refusal_not_a_guess(self):
        decision = D.next_step(document=document(), facts=facts(tickets_readable=False,
                                                               ticket_error="connection refused"),
                               ticket=ticket(HF.UNKNOWN, candidates=0,
                                             detail="the host tickets could not be read: connection refused"))
        self.assertEqual(decision.kind, D.REFUSE)
        self.assertEqual(decision.reason, states.R_HOST_UNVERIFIED)
        self.assertIn("connection refused", str(decision.detail))

    def test_two_candidates_fail_closed(self):
        decision = D.next_step(document=document(), facts=facts(),
                               ticket=ticket(HF.AMBIGUOUS, candidates=2, detail="2 host tickets claim Issue #3"))
        self.assertEqual(decision.kind, D.STOP)
        self.assertEqual(decision.reason, states.R_DUPLICATE_RISK)

    def test_a_failed_ticket_stops_the_goal(self):
        decision = D.next_step(document=document(), facts=facts(), ticket=ticket(HF.FAILED))
        self.assertEqual(decision.kind, D.STOP)
        self.assertEqual(decision.reason, states.R_TICKET_FAILED)

    def test_requested_without_a_ticket_is_dispatch_not_observed(self):
        decision = D.next_step(document=document(), facts=facts(), ticket=ticket(HF.REQUESTED, candidates=0))
        self.assertEqual(decision.kind, D.REFUSE)
        self.assertEqual(decision.reason, states.R_DISPATCH_NOT_OBSERVED)
        self.assertIn("no host ticket claims Issue #3", decision.detail)

    def test_a_ticket_nobody_dispatched_is_a_duplicate_risk(self):
        decision = D.next_step(document=document(), facts=facts(), ticket=ticket(HF.NOT_REQUESTED))
        self.assertEqual(decision.kind, D.REFUSE)
        self.assertEqual(decision.reason, states.R_DUPLICATE_RISK)

    def test_an_observed_ticket_is_evaluated(self):
        for state in (HF.OBSERVED, HF.WORKER_OBSERVED, HF.ENDED):
            decision = D.next_step(document=document(), facts=facts(), ticket=ticket(state))
            self.assertEqual(decision.kind, D.EVALUATE, state)
            self.assertIsNone(decision.reason)

    def test_a_dead_runner_stops_advancing(self):
        decision = D.next_step(document=document(), facts=facts(), ticket=ticket(HF.OBSERVED),
                               host_alive=False)
        self.assertEqual(decision.kind, D.REFUSE)
        self.assertEqual(decision.reason, states.R_RUNNER_DIED)


class ExecutionStateTests(unittest.TestCase):
    """The derivation replaced the deleted `status` field; it must never invent a fact."""

    def test_nothing_requested_and_nothing_created(self):
        self.assertEqual(HF.execution_state(requested=False, facts=facts(), candidates=[]),
                         HF.NOT_REQUESTED)

    def test_requested_but_the_host_has_no_ticket(self):
        self.assertEqual(HF.execution_state(requested=True, facts=facts(), candidates=[]),
                         HF.REQUESTED)

    def test_a_ticket_the_ledger_never_asked_for_is_still_observed(self):
        # Crash recovery: the request write was lost, the Host created the Ticket anyway.
        self.assertEqual(HF.execution_state(requested=False, facts=facts(), candidates=[{"id": "t1"}]),
                         HF.OBSERVED)

    def test_an_unreadable_host_is_unknown(self):
        self.assertEqual(HF.execution_state(requested=True, facts=facts(tickets_readable=False),
                                           candidates=[]), HF.UNKNOWN)

    def test_two_candidates_are_ambiguous(self):
        self.assertEqual(HF.execution_state(requested=True, facts=facts(),
                                           candidates=[{"id": "a"}, {"id": "b"}]), HF.AMBIGUOUS)

    def test_pull_or_worker_means_a_worker_was_observed(self):
        self.assertEqual(HF.execution_state(requested=True, facts=facts(),
                                           candidates=[{"id": "a", "pull": {"number": 1}}]),
                         HF.WORKER_OBSERVED)
        self.assertEqual(HF.execution_state(requested=True, facts=facts(),
                                           candidates=[{"id": "a", "worker": {"pid": 1}}]),
                         HF.WORKER_OBSERVED)
        self.assertEqual(HF.execution_state(requested=True, facts=facts(),
                                           candidates=[{"id": "a", "assignments": [{"state": "running"}]}]),
                         HF.WORKER_OBSERVED)

    def test_an_ended_ticket_is_ended_even_if_the_fixture_shape_is_used(self):
        # The Vendor nests `ended`; the fixture sets `state`/`endedAt`/`outcome`.
        self.assertEqual(HF.execution_state(requested=True, facts=facts(),
                                           candidates=[{"id": "a", "ended": {"by": "human"}}]),
                         HF.ENDED)
        self.assertEqual(HF.execution_state(requested=True, facts=facts(),
                                           candidates=[{"id": "a", "state": "ended",
                                                        "endedAt": "2026-01-01T00:00:00Z",
                                                        "outcome": "stopped"}]),
                         HF.ENDED)

    def test_both_ticket_shapes_name_the_same_issue(self):
        real = {"id": "t", "mandate": {"basis": {"scope": {"issue": 3}}}}
        fixture = {"id": "t", "issue": 3}
        channel = {"id": "t", "channels": [{"address": {"issueUrl": "https://github.com/o/r/issues/3"}}]}
        self.assertEqual(HF._issue_of(real), 3)
        self.assertEqual(HF._issue_of(fixture), 3)
        self.assertEqual(HF._issue_of(channel), 3)


class StopCheckTests(unittest.TestCase):
    """The seven facts a stop must prove; `None` is unproven, never a pass."""

    def test_a_quiet_world_is_clean(self):
        verdict = D.stop_checks(document=document(), facts=facts())
        self.assertTrue(verdict["clean"], verdict)
        self.assertEqual(verdict["unknown"], [])
        self.assertEqual(verdict["failed"], [])
        self.assertEqual(len(verdict["checks"]), 7)

    def test_an_unreadable_detail_page_is_not_an_empty_host(self):
        # The realistic single point of failure: the list answers, the detail page does
        # not. The summary view carries no Issue, so a failed detail page removes the only
        # way to attribute a ticket — "no ticket" would be a guess, and a lie.
        tracked = document(tickets={"c1-t1": {"issue": 3, "ticket_id": "t-1",
                                              "dispatch": {"approval_id": "a-1"}}})
        verdict = D.stop_checks(document=tracked, facts=facts(
            tickets=[], detail_error="GET tickets/t-1: 503", approvals={"a-1": {"known": True, "consumed": True}}))
        # With no row that can be attributed, the tracked ticket itself is the evidence:
        # the answer is "there is a ticket", never "there is none".
        self.assertIn("no_live_ticket", verdict["failed"], verdict)
        self.assertFalse(verdict["clean"], verdict)

    def test_an_unreadable_detail_page_with_nothing_tracked_is_unproven(self):
        # A request was recorded but no id: nothing can be attributed, and nothing proves
        # the Host has no ticket. "Unproven" is the only honest answer.
        requested = document(tickets={"c1-t1": {"issue": 3, "dispatch": {"approval_id": "a-1"},
                                                "approval_id": "a-1"}})
        verdict = D.stop_checks(document=requested, facts=facts(
            tickets=[], detail_error="GET tickets: 503", approvals={"a-1": {"known": True, "consumed": True}}))
        # Requested-but-invisible and detail-unreadable are both dirty; either answer is
        # honest, a clean verdict is not.
        self.assertIn(verdict["checks"]["no_live_ticket"]["ok"], (False, None), verdict)
        self.assertFalse(verdict["clean"], verdict)

    def test_a_lost_request_record_with_a_consumed_approval_is_unproven(self):
        # Arm spooled the approval and wrote it to the vendor; the process died before the
        # dispatch record landed. Nothing proves which side of the seam we are on.
        lost = document(tickets={"c1-t1": {"issue": 3, "approval_id": "a-1"}})
        verdict = D.stop_checks(document=lost, facts=facts(
            approvals={"a-1": {"known": True, "consumed": True}}))
        self.assertIn("approval_not_consumed", verdict["unknown"], verdict)
        self.assertFalse(verdict["clean"], verdict)

    def test_a_re_sign_cannot_hide_consumption_behind_the_old_row(self):
        # A re-sign leaves the older approval row in approvals[] while the arm only ever
        # arms the newest file. Asking only the first row would call a consumed approval
        # "not consumed" — the dangerous order after every re-sign.
        re_signed = document(approvals=[{"id": "old-approval", "ticket": "c1-t1", "issue": 3},
                                        {"id": "armed-approval", "ticket": "c1-t1", "issue": 3}],
                             tickets={"c1-t1": {"issue": 3}})
        verdict = D.stop_checks(document=re_signed, facts=facts(
            approvals={"old-approval": {"known": True, "consumed": False},
                       "armed-approval": {"known": True, "consumed": True}}))
        self.assertIn("approval_not_consumed", verdict["unknown"], verdict)
        self.assertIn("armed-approval",
                      verdict["checks"]["approval_not_consumed"]["detail"], verdict)
        self.assertFalse(verdict["clean"], verdict)

    def test_every_approval_unknown_is_unproven_and_all_clear_is_clean(self):
        two = document(approvals=[{"id": "a-1", "ticket": "c1-t1"}, {"id": "a-2", "ticket": "c1-t1"}],
                       tickets={"c1-t1": {"issue": 3}})
        unknown = D.stop_checks(document=two, facts=facts(
            approvals={"a-1": {"known": True, "consumed": False},
                       "a-2": {"known": False, "detail": "store unreadable"}}))
        self.assertIn("approval_not_consumed", unknown["unknown"], unknown)
        clear = D.stop_checks(document=two, facts=facts(
            approvals={"a-1": {"known": True, "consumed": False},
                       "a-2": {"known": True, "consumed": False}}))
        self.assertTrue(clear["checks"]["approval_not_consumed"]["ok"], clear)

    def test_no_request_and_no_approval_is_a_clean_stop(self):
        verdict = D.stop_checks(document=document(), facts=facts())
        self.assertTrue(verdict["checks"]["approval_not_consumed"]["ok"], verdict)

    def test_an_enabled_source_blocks_the_stop(self):
        verdict = D.stop_checks(document=document(), facts=facts(
            sources={"local-operator": {"id": "local-operator", "value": {"enabled": True}}}))
        self.assertIn("source_disabled", verdict["failed"])

    def test_an_armed_but_unreadable_source_is_unproven(self):
        verdict = D.stop_checks(document=document(), facts=facts(sources={}))
        self.assertIn("source_disabled", verdict["unknown"])

    def test_an_unpaused_executor_blocks_the_stop(self):
        verdict = D.stop_checks(document=document(), facts=facts(paused=False))
        self.assertIn("executor_paused", verdict["failed"])

    def test_an_unreadable_pause_flag_is_unproven(self):
        verdict = D.stop_checks(document=document(), facts=facts(paused=None))
        self.assertIn("executor_paused", verdict["unknown"])

    def test_a_spooled_approval_blocks_the_stop(self):
        verdict = D.stop_checks(document=document(), facts=facts(spool=["approval-1.json"]))
        self.assertIn("spool_clear", verdict["failed"])

    def test_an_unreadable_gate_is_never_idle(self):
        verdict = D.stop_checks(document=document(), facts=facts(
            gate={"configured": True, "verified": False, "held": True, "ticket": None,
                  "error": "GATE_UNREADABLE", "detail": "timed out"}))
        self.assertIn("gate_released", verdict["unknown"])

    def test_a_held_gate_blocks_the_stop(self):
        verdict = D.stop_checks(document=document(), facts=facts(
            gate={"configured": True, "verified": True, "held": True, "ticket": "other"}))
        self.assertIn("gate_released", verdict["failed"])

    def test_no_gate_configured_is_not_a_failure(self):
        verdict = D.stop_checks(document=document(), facts=facts(
            gate={"configured": False, "verified": False, "held": False, "ticket": None}))
        self.assertTrue(verdict["checks"]["gate_released"]["ok"])

    def test_an_unreadable_ticket_list_leaves_two_facts_unproven(self):
        verdict = D.stop_checks(document=document(), facts=facts(
            tickets_readable=False, ticket_error="connection refused"))
        self.assertIn("no_live_ticket", verdict["unknown"])
        self.assertIn("no_live_worker", verdict["unknown"])
        self.assertFalse(verdict["clean"])

    def test_an_open_ticket_blocks_the_stop(self):
        doc = document(tickets={"c1-t1": {"issue": 3, "dispatch": {"approval_id": "a1"}}})
        verdict = D.stop_checks(document=doc, facts=facts(
            tickets=[{"id": "t1", "mandate": {"basis": {"scope": {"issue": 3}}}}],
            approvals={"a1": {"known": True, "consumed": True}}))
        self.assertIn("no_live_ticket", verdict["failed"])

    def test_a_running_assignment_blocks_the_stop(self):
        verdict = D.stop_checks(document=document(), facts=facts(
            tickets=[{"id": "t1", "issue": 3, "state": "ended",
                      "assignments": [{"state": "running"}]}]))
        self.assertIn("no_live_worker", verdict["failed"])

    def test_a_ticket_that_still_names_a_worker_blocks_the_stop(self):
        verdict = D.stop_checks(document=document(), facts=facts(
            tickets=[{"id": "t1", "issue": 3, "state": "ended", "worker": {"pid": 42}}]))
        self.assertIn("no_live_worker", verdict["failed"])

    def test_the_third_pilot_shape_is_not_a_clean_stop(self):
        """Requested, approval consumed, no Ticket — the third pilot, exactly."""
        doc = document(tickets={"c1-t1": {"issue": 3, "dispatch": {"approval_id": "a1"}}})
        verdict = D.stop_checks(document=doc, facts=facts(
            approvals={"a1": {"known": True, "consumed": True}}))
        self.assertIn("approval_not_consumed", verdict["failed"])
        self.assertIn("consumed approval(s) a1",
                      verdict["checks"]["approval_not_consumed"]["detail"])
        self.assertFalse(verdict["clean"])

    def test_an_unreadable_consumption_record_is_unproven(self):
        doc = document(tickets={"c1-t1": {"issue": 3, "dispatch": {"approval_id": "a1"}}})
        verdict = D.stop_checks(document=doc, facts=facts(
            approvals={"a1": {"known": False, "consumed": None, "detail": "store is locked"}}))
        self.assertIn("approval_not_consumed", verdict["unknown"])

    def test_a_consumed_approval_is_expected_once_a_ticket_exists(self):
        """A legitimate post-acceptance stop must not be turned into STOP_FAILED."""
        doc = document(tickets={"c1-t1": {"issue": 3, "dispatch": {"approval_id": "a1"}}},
                       accepts={"c1-t1": {"sha": "a" * 40}})
        verdict = D.stop_checks(document=doc, facts=facts(
            approvals={"a1": {"known": True, "consumed": True}},
            tickets=[{"id": "t1", "issue": 3, "state": "ended"}]))
        self.assertTrue(verdict["checks"]["approval_not_consumed"]["ok"])
        self.assertTrue(verdict["clean"], verdict)

    def test_the_reason_for_a_dirty_stop_is_stop_failed(self):
        verdict = D.stop_checks(document=document(), facts=facts(paused=False))
        self.assertEqual(D.stop_reason(verdict), states.R_STOP_FAILED)
        clean = D.stop_checks(document=document(), facts=facts())
        self.assertEqual(D.stop_reason(clean), states.R_HUMAN_STOP)


class LiveTicketTests(unittest.TestCase):
    """`accepts` is the governance fact that replaced the status mirror."""

    def test_the_live_ticket_is_the_first_not_accepted(self):
        self.assertEqual(D.live_key(document()), "c1-t1")
        self.assertEqual(D.live_key(document(accepts={"c1-t1": {"sha": "a"}})), "c1-t2")
        self.assertIsNone(D.live_key(document(accepts={"c1-t1": {"sha": "a"},
                                                       "c1-t2": {"sha": "b"}})))

    def test_all_accepted_needs_every_ticket_of_the_order(self):
        self.assertFalse(D.all_accepted(document()))
        self.assertTrue(D.all_accepted(document(accepts={"c1-t1": {}, "c1-t2": {}})))
        self.assertFalse(D.all_accepted(document(order=[], accepts={})))

    def test_a_predicate_decision_is_not_an_acceptance(self):
        """A decision of ours is not a human acceptance: only `accepts` ends a ticket."""
        doc = document(predicates={"c1-t1": {"ok": True, "head_sha": "a"}})
        self.assertEqual(D.live_key(doc), "c1-t1")


if __name__ == "__main__":
    unittest.main()
