"""M4 §四 condition 2: the manual exit for a stop wedged by unreadable ticket detail.

M3 left one honest refusal with no way out: when the Host serves the ticket *list* but the
detail pages fail, nothing attributes a ticket to the Issue, so ``no_live_ticket`` and
``no_live_worker`` are unproven and a stop over an already-ended Ticket can never be
declared. The exit has to be narrower than "let the human say it is fine":

* it opens only the two facts marked ``ackable="unreadable-detail"``;
* only from ``None`` to ``True`` — a fact that is proven ``False`` stays ``False``;
* the other five facts are untouched;
* the acknowledgement (who, when, why, and which facts it opened) is in the verdict and in
  the stop facts, so it is auditable rather than invisible;
* nothing here touches the acceptance predicates — those are decided in ``runner`` from
  evidence and a stop verdict cannot stand in for them.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import harness  # noqa: F401 - puts scripts/ on sys.path

from goal_coordinator import decisions as D
from goal_coordinator import host_facts as HF
from goal_coordinator import stop as S

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def facts(**overrides):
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


def document(**ticket_overrides):
    """A tracked, already-ended ticket whose approval question is settled.

    ``ticket_id`` without a dispatch record is exactly the wedge's shape: the ledger knows
    a Ticket existed, the Host list cannot attribute it, and the detail page that would
    name its Issue and assignments answers 503.
    """
    record = {"issue": 3, "ticket_id": "t-1"}
    record.update(ticket_overrides)
    return {"state": "STOPPING", "tickets": {"c1-t1": record}, "order": ["c1-t1"], "counters": {}}


ACK = {"by": "ReedRodLiu", "at": "2026-01-01T00:05:00Z",
       "reason": "the ticket list shows every ticket ended; only the detail pages 503"}


class ManualExitTests(unittest.TestCase):
    """Only the two unproven-detail facts, only from None, only with a reason."""

    def wedged(self):
        return facts(tickets=[], detail_error="GET tickets/t-1: 503")

    def test_without_the_exit_the_wedge_is_still_unproven(self):
        verdict = D.stop_checks(document=document(), facts=self.wedged())
        self.assertEqual(verdict["checks"]["no_live_ticket"]["ok"], None)
        self.assertFalse(verdict["clean"], verdict)
        self.assertNotIn("acknowledgement", verdict)

    def test_the_exit_opens_exactly_the_two_unproven_detail_facts(self):
        verdict = D.stop_checks(document=document(), facts=self.wedged(),
                                acknowledge_unreadable_detail=ACK)
        self.assertEqual(verdict["unknown"], [])
        self.assertEqual(verdict["failed"], [])
        self.assertTrue(verdict["clean"], verdict)
        self.assertEqual(verdict["acknowledgement"]["applied"],
                         ["no_live_ticket", "no_live_worker"])
        self.assertEqual(verdict["acknowledgement"]["reason"], ACK["reason"])
        for name in ("no_live_ticket", "no_live_worker"):
            check = verdict["checks"][name]
            self.assertTrue(check["ok"])
            self.assertEqual(check["acknowledged"]["by"], "ReedRodLiu")
            self.assertIn("opened by a human acknowledgement", check["detail"])

    def test_the_exit_cannot_open_a_fact_that_is_proven_false(self):
        # A ticket record with a dispatch is open as far as the ledger knows: proof, not
        # missing evidence, so the exit must not open it.
        tracked = document(dispatch={"approval_id": "a-1"})
        verdict = D.stop_checks(document=tracked, facts=self.wedged(),
                                acknowledge_unreadable_detail=ACK)
        self.assertEqual(verdict["checks"]["no_live_ticket"]["ok"], False)
        self.assertFalse(verdict["clean"], verdict)
        self.assertNotIn("no_live_ticket", verdict["acknowledgement"]["applied"])

    def test_the_exit_cannot_open_the_other_five_facts(self):
        # A live gate lease and a spooled approval are the two most tempting neighbours.
        verdict = D.stop_checks(
            document=document(), facts=facts(
                tickets=[], detail_error="GET tickets/t-1: 503",
                spool=["approval-a-2.json"],
                gate={"configured": True, "verified": True, "held": True, "ticket": "t-9"}),
            acknowledge_unreadable_detail=ACK)
        self.assertEqual(verdict["checks"]["gate_released"]["ok"], False)
        self.assertEqual(verdict["checks"]["spool_clear"]["ok"], False)
        self.assertIn("gate_released", verdict["failed"])
        self.assertIn("spool_clear", verdict["failed"])
        self.assertFalse(verdict["clean"], verdict)
        self.assertNotIn("gate_released", verdict["acknowledgement"]["applied"])
        self.assertNotIn("spool_clear", verdict["acknowledgement"]["applied"])

    def test_an_unneeded_exit_is_recorded_as_having_opened_nothing(self):
        verdict = D.stop_checks(document=document(), facts=facts(),
                                acknowledge_unreadable_detail=ACK)
        self.assertTrue(verdict["clean"], verdict)
        self.assertEqual(verdict["acknowledgement"]["applied"], [])



class UnattributableTicketTests(unittest.TestCase):
    """S14: the exit covers unreadable detail, never a row we can read and cannot account for."""

    def orphan(self, *, assignments=None, worker=None):
        row = {"id": "orphan-2", "issue": None, "ended": None,
               "assignments": assignments or [], "worker": worker}
        return row

    def test_an_open_orphan_ticket_blocks_and_is_not_ackable(self):
        wedge = facts(tickets=[self.orphan()], detail_error="GET tickets/t-1: 503")
        verdict = D.stop_checks(document=document(), facts=wedge)
        self.assertEqual(verdict["checks"]["no_live_ticket"]["ok"], False)
        self.assertNotIn("ackable", verdict["checks"]["no_live_ticket"])
        verdict = D.stop_checks(document=document(), facts=wedge,
                                acknowledge_unreadable_detail=ACK)
        self.assertFalse(verdict["clean"], verdict)
        self.assertIn("no_live_ticket", verdict["failed"])
        self.assertNotIn("no_live_ticket", verdict["acknowledgement"]["applied"])

    def test_an_orphan_with_a_running_assignment_blocks_the_worker_fact(self):
        wedge = facts(tickets=[self.orphan(assignments=[{"id": "a-1", "state": "running"}])],
                      detail_error="GET tickets/t-1: 503")
        verdict = D.stop_checks(document=document(), facts=wedge,
                                acknowledge_unreadable_detail=ACK)
        self.assertEqual(verdict["checks"]["no_live_worker"]["ok"], False)
        self.assertNotIn("no_live_worker", verdict["acknowledgement"]["applied"])
        self.assertFalse(verdict["clean"], verdict)

    def test_an_ended_orphan_is_not_live_work(self):
        row = self.orphan()
        row["ended"] = {"at": "2026-01-01T00:00:00Z", "outcome": "failed"}
        verdict = D.stop_checks(document=document(),
                                facts=facts(tickets=[row], detail_error="GET tickets/t-1: 503"),
                                acknowledge_unreadable_detail=ACK)
        self.assertTrue(verdict["clean"], verdict)

    def test_an_ended_ticket_that_still_carries_a_running_assignment_blocks(self):
        # S19(a): the Host is the authority on "ended", but a row that says ended and still
        # carries a running assignment contradicts itself. That is not a blind spot the
        # operator may acknowledge away.
        row = self.orphan(assignments=[{"id": "a-1", "state": "running"}])
        row["ended"] = {"at": "2026-01-01T00:00:00Z", "outcome": "failed"}
        verdict = D.stop_checks(document=document(),
                                facts=facts(tickets=[row], detail_error="GET tickets/t-1: 503"),
                                acknowledge_unreadable_detail=ACK)
        self.assertEqual(verdict["checks"]["no_live_worker"]["ok"], False)
        self.assertIn("ended but still carry", verdict["checks"]["no_live_worker"]["detail"])
        self.assertNotIn("no_live_worker", verdict["acknowledgement"]["applied"])
        self.assertFalse(verdict["clean"], verdict)

    def test_a_ticket_naming_this_goals_issue_is_attributable_by_issue(self):
        # The orphan rule is for rows we cannot place at all. A row that names our Issue is
        # placed by Issue (and is then judged by open_rows / the ledger's own record).
        row = {"id": "t-other", "issue": 3}
        verdict = D.stop_checks(document=document(), facts=facts(tickets=[row]))
        # Placed by Issue, so the orphan rule does not fire; the open-row rule does.
        self.assertNotIn("cannot be attributed", verdict["checks"]["no_live_ticket"]["detail"])
        # Either open-row message is a refusal; what matters is that it is *found*, not orphaned.
        self.assertEqual(verdict["checks"]["no_live_ticket"]["ok"], False)
        self.assertFalse(verdict["clean"], verdict)

    def test_the_tracked_tickets_are_never_treated_as_orphans(self):
        # The goal's own open ticket is accounted for by the ledger, not by the orphan rule.
        row = {"id": "t-1", "issue": 3, "assignments": [{"id": "a-1", "state": "running"}]}
        verdict = D.stop_checks(document=document(),
                                facts=facts(tickets=[row], detail_error="GET tickets/t-1: 503"))
        self.assertEqual(verdict["checks"]["no_live_worker"]["ok"], False)
        self.assertNotIn("cannot be attributed", verdict["checks"]["no_live_ticket"]["detail"])

class StopSequenceTests(unittest.TestCase):
    """The acknowledgement reaches the stop facts, and the predicates are untouched."""

    def test_the_stop_sequence_records_the_acknowledgement_it_was_given(self):
        source = (SCRIPTS / "goal_coordinator" / "stop.py").read_text(encoding="utf-8")
        self.assertIn("acknowledge_unreadable_detail: str | None = None", source)
        self.assertIn("acknowledgement = {\"by\": by, \"at\": now_iso(), \"reason\": "
                      "acknowledge_unreadable_detail}", source)
        self.assertIn("unreadable_detail_acknowledged", source)
        self.assertIn("acknowledge_unreadable_detail=acknowledgement", source)

    def test_the_runner_acceptance_path_never_consults_a_stop_acknowledgement(self):
        runner = (SCRIPTS / "goal_coordinator" / "runner.py").read_text(encoding="utf-8")
        self.assertNotIn("acknowledge_unreadable_detail", runner)
        self.assertNotIn("acknowledgement", runner)

    def test_the_cli_flag_demands_a_reason_and_is_optional(self):
        cli = (SCRIPTS / "goal.py").read_text(encoding="utf-8")
        self.assertIn('"--acknowledge-unreadable-detail", metavar="WHY"', cli)
        self.assertIn("acknowledge_unreadable_detail=args.acknowledge_unreadable_detail", cli)
        # The flag carries its own help text; the stop reason stays a separate requirement.
        stop_block = cli.split('sub.add_parser("stop"', 1)[1].split("set_defaults", 1)[0]
        self.assertIn('add_argument("--reason", required=True)', stop_block)
        self.assertNotIn('"--acknowledge-unreadable-detail", metavar="WHY", required=True',
                         stop_block)


if __name__ == "__main__":
    unittest.main()