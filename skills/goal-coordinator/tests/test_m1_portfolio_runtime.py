"""M1-T3 (5): the Portfolio is read before every materialise, and the read is evidence.

The independent review's D11/D12/D13: the deny path called ``_pause_and_stop`` with two
arguments (a TypeError, not a refusal), and the ``portfolio_read`` record sat after the
early return, so the interesting "the Portfolio disagrees with the admission" case was
never written down. These tests drive the real ``_materialise`` with an injected probe.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import harness

from goal_coordinator import host_facts  # noqa: E402
from goal_coordinator import states  # noqa: E402


def _waiting(**_: object) -> dict:
    return {"state": "WAITING", "verified": True, "source": "portfolio project",
            "at": "2026-11-17T00:00:00Z", "project_id": "example-pilot-b"}


class PortfolioAtMaterialiseTests(unittest.TestCase):
    def _authorized(self, root: Path):
        scenario = harness.Scenario(root)
        scenario.init()
        scenario.create_issues()
        scenario.authorize()
        return scenario

    def test_a_waiting_portfolio_pauses_the_goal_instead_of_raising(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            scenario = self._authorized(Path(raw))
            runner = scenario.runner(dispatch_timeout=1)
            runner.governance.portfolio_probe = _waiting
            document = scenario.ledger.read()
            first = document["order"][0]
            result = runner._materialise(document, facts=host_facts.read(runner.governance, document), key=first)
            self.assertFalse(result.acted)
            self.assertEqual(result.reason, states.R_ADMISSION_DENIED)
            self.assertIn("does not admit", str(result.detail))
            after = scenario.ledger.read()
            self.assertEqual(after["state"], states.STOPPED)
            # Nothing was armed on the host: the refusal happened before the arm.
            self.assertFalse(scenario.world.host.sources["local-operator"]["value"]["enabled"])
            self.assertTrue(scenario.world.host.paused)

    def test_the_portfolio_read_is_recorded_before_the_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            scenario = self._authorized(Path(raw))
            runner = scenario.runner(dispatch_timeout=1)
            runner.governance.portfolio_probe = _waiting
            document = scenario.ledger.read()
            runner._materialise(document, facts=host_facts.read(runner.governance, document), key=document["order"][0])
            reads = [event for event in scenario.ledger.events() if event["kind"] == "portfolio_read"]
            self.assertEqual(len(reads), 1, reads)
            fact = reads[0]["data"]
            self.assertEqual(fact["state"], "WAITING")
            self.assertEqual(fact["ticket"], document["order"][0])
            # The admission (ledger `admission` for fixtures) carries no evidence block, so
            # there is nothing to compare with; the fact is still recorded.
            self.assertIn("configured", fact)

    def test_a_disagreeing_read_is_flagged_against_the_admission_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            scenario = self._authorized(Path(raw))
            document = scenario.ledger.read()
            self.assertIn("admission", document)
            # Pretend init recorded ACTIVE (the fixture admission does not carry a
            # portfolio block, so this is the shape a real admission has).
            document.setdefault("admission", {}).setdefault("evidence", {})["portfolio"] = {
                "state": "ACTIVE", "source": "portfolio project"}
            runner = scenario.runner(dispatch_timeout=1)
            runner.governance.portfolio_probe = _waiting
            runner._materialise(document, facts=host_facts.read(runner.governance, document), key=document["order"][0])
            reads = [event for event in scenario.ledger.events() if event["kind"] == "portfolio_read"]
            self.assertEqual(len(reads), 1)
            fact = reads[0]["data"]
            self.assertEqual(fact["recorded"], {"state": "ACTIVE", "source": "portfolio project"})
            self.assertFalse(fact["agrees_with_evidence"])

    def test_no_portfolio_on_the_rig_is_recorded_as_unverified(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            scenario = self._authorized(Path(raw))
            runner = scenario.runner(dispatch_timeout=1)
            # Fixtures have no live probe: `_governance_from_args` passes None for them.
            document = scenario.ledger.read()
            result = runner._materialise(document, facts=host_facts.read(runner.governance, document), key=document["order"][0])
            self.assertTrue(result.acted, result)
            kinds = [event["kind"] for event in scenario.ledger.events()]
            self.assertIn("portfolio_read", kinds)
            self.assertIn("portfolio_unverified", kinds)



class AdmissionEvidenceTests(unittest.TestCase):
    """The other half of D2: `goal init` records the Portfolio fact it admitted under."""

    def test_init_records_the_portfolio_fact_in_the_admission_evidence(self) -> None:
        import r6_harness

        with tempfile.TemporaryDirectory() as raw:
            chain = r6_harness.IsolatedChain(Path(raw) / "chain")
            chain.bootstrap()
            document = chain.ledger().read()
            evidence = document["admission"]["evidence"]
            self.assertIn("portfolio", evidence, sorted(evidence))
            portfolio = evidence["portfolio"]
            # The isolated control copy's PROJECTS.md says ACTIVE for this project.
            self.assertEqual(portfolio["state"], "ACTIVE", portfolio)
            self.assertEqual(portfolio["valid"], True)
            # Recorded from the admission record rather than re-asked: init's job is to
            # remember what it admitted under; materialise asks live.
            self.assertEqual(portfolio["source"], "admission record")
            self.assertTrue(portfolio["verified"])


if __name__ == "__main__":
    unittest.main()
