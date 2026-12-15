"""The M4 §五 regression for what only a real Host revealed: ticket identity arrives late.

The dual-ticket chain found two production contract defects that no fixture had shown:

1. The real panel does not publish the Vendor's ``execution`` record on the ticket
   detail it serves; it publishes the worktree path as ``directory``, and
   ``<worktrees>/<execution.name>`` is the identity the worker branch is named from.
   ``normalise_ticket`` derived the identity only from ``execution.name``, so every real
   Ticket projected ``short_name = None`` (visible in the M2 projection evidence, which
   nobody read that far) and ``_evaluate`` then refused with ``R_PREDICATE_FAILED``:
   "no host ticket short name was recorded".
2. The dispatch tick can observe the Ticket before the execution record exists, and the
   old code recorded the identity exactly once, on that tick. ``_advance``'s early return
   for a RUNNING goal meant the identity was never recorded again, so the identity stayed
   null forever even after the Host published it.

Both are pinned here at the seam they failed at: the projection (``normalise_ticket`` /
``ticket_facts``) and the runner's late binding (``Runner._record_identity``).
"""

from __future__ import annotations

import unittest
from pathlib import Path
from types import SimpleNamespace

import harness  # noqa: F401 - puts scripts/ on sys.path

from goal_coordinator import host_facts as HF
from goal_coordinator import runner as R

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts" / "goal_coordinator"


class StubLedger:
    """Just enough ledger for the identity path: one update, then a read."""

    def __init__(self, document):
        self.document = document
        self.kinds: list[str] = []

    def update(self, mutate, *, kind=None, data=None):
        mutate(self.document)
        self.kinds.append(str(kind))
        return self.document

    def read(self):
        return self.document


def ledger_document(**ticket_overrides):
    record = {"issue": 3, "dispatch": {"approval_id": "a1"}, "ticket_id": "t-1"}
    record.update(ticket_overrides)
    return {"state": "RUNNING", "tickets": {"c1-t1": record}, "counters": {}}


class NormaliseTicketTests(unittest.TestCase):
    """The identity the real panel actually serves."""

    def test_directory_names_the_worktree_and_the_branch(self):
        row = HF.normalise_ticket({"id": "t-1", "state": "ended",
                                   "directory": "/tmp/worktrees/add-celsius-1a2b3c"})
        self.assertEqual(row["short_name"], "add-celsius-1a2b3c")
        self.assertEqual(row["branch"], "agent/add-celsius-1a2b3c")

    def test_the_execution_record_still_wins_when_it_is_there(self):
        row = HF.normalise_ticket({"id": "t-1",
                                   "directory": "/tmp/worktrees/from-directory",
                                   "execution": {"name": "from-execution"}})
        self.assertEqual(row["short_name"], "from-execution")
        self.assertEqual(row["branch"], "agent/from-execution")

    def test_an_already_normalised_row_is_idempotent(self):
        once = HF.normalise_ticket({"id": "t-1", "directory": "/w/add-1"})
        twice = HF.normalise_ticket(once)
        self.assertEqual(once["short_name"], twice["short_name"])
        self.assertEqual(once["branch"], twice["branch"])

    def test_a_ticket_with_no_identity_at_all_stays_empty(self):
        row = HF.normalise_ticket({"id": "t-1", "state": "observed"})
        self.assertIsNone(row["short_name"])
        self.assertIsNone(row["branch"])

    def test_the_projection_answers_with_the_late_identity(self):
        facts = HF.Facts(at="now", tickets=[HF.normalise_ticket(
            {"id": "t-1", "directory": "/w/add-celsius-aa"})], tickets_readable=True,
            ticket_error=None, gate={"configured": False, "held": False}, approvals={},
            issues={}, spool=[], paused=False, sources={}, policy_version="pv")
        ticket = HF.ticket_facts(ledger_document(), facts, "c1-t1")
        self.assertEqual(ticket.short_name, "add-celsius-aa")
        self.assertEqual(ticket.branch, "agent/add-celsius-aa")


class LateIdentityBindingTests(unittest.TestCase):
    """The runner records the identity whenever the Host states it, never on one tick only."""

    def test_a_late_short_name_is_recorded(self):
        document = ledger_document(ticket_short_name=None)
        ledger = StubLedger(document)
        fake = SimpleNamespace(ledger=ledger)
        ticket = HF.TicketFacts(key="c1-t1", issue=3, state=HF.OBSERVED, ticket_id="t-1",
                                short_name="add-celsius-1a2b", branch=None)
        returned = R.Runner._record_identity(fake, document, "c1-t1", ticket)
        self.assertEqual(returned["tickets"]["c1-t1"]["ticket_short_name"], "add-celsius-1a2b")
        self.assertEqual(ledger.kinds, ["ticket_identity"])

    def test_a_late_branch_is_recorded_and_never_overwritten(self):
        document = ledger_document(ticket_short_name="known", branch="agent/known")
        ledger = StubLedger(document)
        fake = SimpleNamespace(ledger=ledger)
        ticket = HF.TicketFacts(key="c1-t1", issue=3, state=HF.OBSERVED, ticket_id="t-1",
                                short_name="other", branch="agent/other")
        returned = R.Runner._record_identity(fake, document, "c1-t1", ticket)
        self.assertEqual(returned["tickets"]["c1-t1"]["ticket_short_name"], "known")
        self.assertEqual(returned["tickets"]["c1-t1"]["branch"], "agent/known")
        self.assertEqual(ledger.kinds, [], "nothing to bind must not write a record")

    def test_an_absent_identity_writes_nothing(self):
        document = ledger_document(ticket_short_name=None)
        ledger = StubLedger(document)
        fake = SimpleNamespace(ledger=ledger)
        ticket = HF.TicketFacts(key="c1-t1", issue=3, state=HF.OBSERVED, ticket_id="t-1")
        R.Runner._record_identity(fake, document, "c1-t1", ticket)
        self.assertEqual(ledger.kinds, [])

    def test_the_evaluating_path_consults_the_identity_before_it_decides(self):
        """`_advance` must bind before it evaluates — the dispatch tick is not the only one."""
        source = (SCRIPTS / "runner.py").read_text(encoding="utf-8")
        advance = source.split("def _advance", 1)[1].split("def _record_identity", 1)[0]
        self.assertIn("self._record_identity(document, key, ticket)", advance)
        self.assertLess(advance.index("self._record_identity"),
                        advance.index("self._evaluate("),
                        "the identity must be recorded before the predicate is evaluated")



class NoRebindTests(unittest.TestCase):
    """S15: a recorded identity is a fact about this Ticket; the Host may not replace it."""

    def ticket(self, short_name):
        return HF.TicketFacts(key="c1-t1", issue=3, state=HF.WORKER_OBSERVED, ticket_id="t-1",
                              short_name=short_name, branch=f"agent/{short_name}")

    def test_a_disagreeing_name_is_refused_with_both_names_in_the_message(self):
        refusal = R.identity_conflict({"ticket_short_name": "old-name"}, self.ticket("new-name"))
        self.assertIsNotNone(refusal)
        self.assertIn("old-name", refusal)
        self.assertIn("new-name", refusal)
        self.assertIn("refusing to rebind", refusal)

    def test_filling_a_missing_name_and_agreeing_names_are_not_conflicts(self):
        self.assertIsNone(R.identity_conflict({}, self.ticket("new-name")))
        self.assertIsNone(R.identity_conflict({"ticket_short_name": "same"}, self.ticket("same")))
        # A Host that publishes nothing cannot disagree with what we recorded.
        quiet = HF.TicketFacts(key="c1-t1", issue=3, state=HF.OBSERVED, ticket_id="t-1",
                               short_name=None, branch=None)
        self.assertIsNone(R.identity_conflict({"ticket_short_name": "keep"}, quiet))

    def test_the_observation_path_only_fills_identity_and_refuses_a_rebind(self):
        source = (SCRIPTS / "runner.py").read_text(encoding="utf-8")
        self.assertIn("refusing to ", source)
        self.assertIn("rebind it", source)
        self.assertIn('if not entry.get("ticket_short_name"):', source)
        # The binder may write the name only inside a fill-only guard: one write, guarded.
        bind_block = source.split("def bind(doc: dict[str, Any]) -> None:", 1)[1].split("data = {", 1)[0]
        self.assertEqual(bind_block.count('entry["ticket_short_name"] = ticket.short_name'), 1)
        self.assertIn('if not entry.get("ticket_short_name"):', bind_block)
        self.assertIn("conflict = identity_conflict(record, ticket)", source)
        self.assertIn("if conflict:", source)

    def test_a_mismatch_is_a_stop_not_a_silent_rebind(self):
        source = (SCRIPTS / "runner.py").read_text(encoding="utf-8")
        block = source.split("identity_conflict(record, ticket)", 1)[1].split("def bind", 1)[0]
        self.assertIn("_pause_and_stop", block)
        self.assertIn("R_PREDICATE_FAILED", block)

if __name__ == "__main__":
    unittest.main()