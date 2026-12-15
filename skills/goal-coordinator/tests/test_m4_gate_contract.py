"""M4-C1 pilot 4 (§B1): one Gate fact, and the two lies it used to tell.

Pilot 4's stop proof said ``gate_released: {"ok": true, "detail": "no gate is configured for
this rig"}`` in the same record in which ``disarm.gate`` said ``{"configured": true,
"verified": true, "held": true, "ticket": "b3a6a796…"}``. Two consumers read the same Gate
answer differently:

* ``host_facts`` stored the Gate CLI's raw ``status`` shape (``ok``/``held``/``lease``), which
  carries neither ``configured`` nor ``verified``, and
* ``decisions.stop_checks`` dispatched on ``verified``/``configured`` — so a configured, held,
  verifiably-live lease fell into the "no gate configured" branch and was a clean stop.

The same speaks for ``held: false, stale: true``: the Gate refuses a new hold with
``WRITE_GATE_STALE_LEASE`` until that lease is recovered, so it is not idle either.

These tests pin the corrected fact contract against the **real** ``host_gate.py`` (no hand
made status dicts where a real probe is cheap), and pin the pilot-4 raw shape as a regression:
it must now be read as held/stale, never as unconfigured.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / "scripts"))
sys.path.insert(0, str(HERE.parents[2] / "host-execution-gate" / "scripts"))

from goal_coordinator import decisions as D  # noqa: E402
from goal_coordinator import gate_facts as GF  # noqa: E402
from goal_coordinator import host_facts as HF  # noqa: E402
from goal_coordinator import gate_status as GS  # noqa: E402
from goal_coordinator import governance as G  # noqa: E402
from goal_coordinator import host_facts as HF  # noqa: E402
from goal_coordinator import states  # noqa: E402
from goal_coordinator import stop as STOP  # noqa: E402
from goal_coordinator import trust as T  # noqa: E402

REPO = "example-org/example-pilot-b"
PYTHON = sys.executable


def gate(*argv: str) -> dict:
    script = HERE.parents[2] / "host-execution-gate" / "scripts" / "host_gate.py"
    completed = subprocess.run([PYTHON, str(script), *argv, "--json"],
                               capture_output=True, text=True, timeout=120, check=False)
    if completed.returncode != 0:
        raise AssertionError(f"host_gate.py {argv[0]} failed: {completed.stdout}{completed.stderr}")
    return json.loads(completed.stdout)


class RealGateFactsTests(unittest.TestCase):
    """The canonical fact comes from the Gate's own status call."""

    def setUp(self) -> None:
        self.domain = Path(tempfile.mkdtemp()) / "gate"
        self.domain.mkdir(parents=True)

    def test_a_domain_with_no_lease_is_idle(self) -> None:
        fact = GS.facts(self.domain)
        self.assertTrue(fact["configured"])
        self.assertTrue(fact["verified"])
        self.assertEqual(fact["state"], GS.IDLE)
        self.assertFalse(fact["held"])

    def test_a_lease_whose_holder_died_is_stale_and_carries_its_identity(self) -> None:
        # `acquire` in a child process that exits: the lease file stays, its pids die.
        script = (
            "import sys; sys.path.insert(0, {scripts!r}); import host_gate;"
            "host_gate.acquire(state_dir={domain!r}, ticket_id='t-1', repository={repo!r},"
            "  project_id='p', github_repository_id=1, ttl_seconds=60)"
        ).format(scripts=str(HERE.parents[2] / "host-execution-gate" / "scripts"),
                 domain=str(self.domain), repo=REPO)
        subprocess.run([PYTHON, "-c", script], check=True, timeout=120,
                       capture_output=True, text=True)
        fact = GS.facts(self.domain)
        self.assertEqual(fact["state"], GS.STALE)
        self.assertFalse(fact["held"])
        self.assertTrue(fact["stale"] or fact["expired"])
        self.assertEqual(fact["ticket"], "t-1")
        self.assertEqual(fact["repository"].lower(), REPO.lower())
        self.assertIn("recover", fact["detail"])

    def test_an_unreadable_gate_is_a_fact_not_an_exception(self) -> None:
        original = GS.status

        def explode(_state_dir):
            raise GS.GateStatusError("GATE_UNREADABLE", "host_gate.py status exited 2")

        GS.status = explode
        try:
            fact = GS.facts(self.domain)
        finally:
            GS.status = original
        self.assertTrue(fact["configured"])
        self.assertFalse(fact["verified"])
        self.assertEqual(fact["state"], GS.UNREADABLE)
        self.assertEqual(fact["error"], "GATE_UNREADABLE")

    def test_a_rig_without_a_gate_says_so(self) -> None:
        fact = GS.facts(None)
        self.assertFalse(fact["configured"])
        self.assertEqual(fact["state"], GS.NOT_CONFIGURED)


class StopProofRegressionTests(unittest.TestCase):
    """The pilot-4 stop record, replayed through today's stop checks."""

    def facts(self, **gate_fact) -> HF.Facts:
        return HF.Facts(at="2026-11-19T00:00:00Z", gate=gate_fact, spool=[], paused=True,
                        tickets=[], approvals={},
                        sources={"local-operator": {"value": {"enabled": False}}})

    def test_the_raw_probe_shape_is_never_unconfigured(self) -> None:
        # Exactly what host_facts used to store (the CLI's own status output, no
        # `configured`/`verified`): a held gate must not read as "no gate configured".
        raw = {"ok": True, "held": True, "ticket": "b3a6a796712d998c36c9327dcdc30a63",
               "lease": {"ticket_id": "b3a6a796712d998c36c9327dcdc30a63"}, "stale": False}
        self.assertEqual(GF.state_of(raw), GF.HELD)
        verdict = D.stop_checks(document={"tickets": {}, "approvals": []}, facts=self.facts(**raw))
        self.assertFalse(verdict["checks"]["gate_released"]["ok"])
        self.assertIn("holds a lease", verdict["checks"]["gate_released"]["detail"])
        self.assertIn("gate_released", verdict["failed"])

    def test_a_stale_lease_is_not_idle(self) -> None:
        raw = {"ok": True, "held": False, "stale": True, "expired": True,
               "ticket": "b3a6a796712d998c36c9327dcdc30a63"}
        self.assertEqual(GF.state_of(raw), GF.STALE)
        verdict = D.stop_checks(document={"tickets": {}, "approvals": []}, facts=self.facts(**raw))
        self.assertFalse(verdict["checks"]["gate_released"]["ok"])
        self.assertIn("stale", verdict["checks"]["gate_released"]["detail"])
        self.assertIn("gate_released", verdict["failed"])

    def test_an_idle_gate_is_a_pass(self) -> None:
        verdict = D.stop_checks(document={"tickets": {}, "approvals": []},
                                facts=self.facts(state=GF.IDLE, configured=True, verified=True, held=False))
        self.assertTrue(verdict["checks"]["gate_released"]["ok"])
        self.assertNotIn("gate_released", verdict["failed"])

    def test_an_unreadable_gate_is_unproven_not_clean(self) -> None:
        verdict = D.stop_checks(document={"tickets": {}, "approvals": []},
                                facts=self.facts(state=GF.UNREADABLE, configured=True, verified=False,
                                                 error="GATE_UNREADABLE", detail="GATE_UNREADABLE: x"))
        self.assertIsNone(verdict["checks"]["gate_released"]["ok"])
        self.assertIn("gate_released", verdict["unknown"])


class GateRefusalTests(unittest.TestCase):
    """The one question every writer asks before it writes (§B1)."""

    def test_a_stale_lease_refuses_the_next_ticket(self) -> None:
        fact = GF.normalise({"held": False, "stale": True, "ticket": "t-old",
                             "lease": {"ticket_id": "t-old"}})
        problem = GF.refusal(fact, own_ticket="t-own")
        self.assertIsNotNone(problem)
        self.assertIn("stale lease", problem)
        self.assertIn("recover", problem)

    def test_an_unreadable_gate_refuses_the_next_ticket(self) -> None:
        problem = GF.refusal(GF.unreadable("GATE_UNREADABLE", "no answer"))
        self.assertIsNotNone(problem)
        self.assertIn("could not be read", problem)

    def test_another_tickets_live_lease_refuses_the_next_ticket(self) -> None:
        fact = GF.normalise({"held": True, "ticket": "t-other", "lease": {"ticket_id": "t-other"}})
        problem = GF.refusal(fact, own_ticket="t-own")
        self.assertIsNotNone(problem)
        self.assertIn("held by", problem)

    def test_our_own_ticket_and_an_idle_gate_do_not_refuse(self) -> None:
        self.assertIsNone(GF.refusal(GF.normalise({"held": True, "ticket": "t-own"}), own_ticket="t-own"))
        self.assertIsNone(GF.refusal(GF.normalise({"held": False})))
        self.assertIsNone(GF.refusal(GF.not_configured()))

    def test_the_raw_probe_shape_cannot_sneak_past_the_refusal(self) -> None:
        # The pilot-4 shape again: no `configured`/`verified`, a dead holder and a stale lease.
        raw = {"ok": True, "held": False, "stale": True, "ticket": "b3a6a796…"}
        self.assertIsNotNone(GF.refusal(raw, own_ticket="t-own"))


class OneNormalisationEntryTests(unittest.TestCase):
    """No consumer may interpret the Gate's raw answer again (§B1)."""

    SOURCES = {
        "trust": HERE.parents[1] / "scripts" / "goal_coordinator" / "trust.py",
        "host_facts": HERE.parents[1] / "scripts" / "goal_coordinator" / "host_facts.py",
        "decisions": HERE.parents[1] / "scripts" / "goal_coordinator" / "decisions.py",
        "governance": HERE.parents[1] / "scripts" / "goal_coordinator" / "governance.py",
        "gate_status": HERE.parents[1] / "scripts" / "goal_coordinator" / "gate_status.py",
    }

    def read(self, name: str) -> str:
        return self.SOURCES[name].read_text(encoding="utf-8")

    def test_only_gate_status_runs_the_probe(self) -> None:
        for name, path in self.SOURCES.items():
            text = path.read_text(encoding="utf-8")
            if name == "gate_status":
                continue
            self.assertNotIn('"--state-dir"', text, f"{name} builds a Gate probe of its own")
            self.assertNotIn("host_gate.py status", text, f"{name} runs the Gate CLI itself")

    def test_the_consumers_go_through_the_fact(self) -> None:
        self.assertIn("gate_status_probe.facts(", self.read("trust"))
        self.assertIn("gate_status_probe.facts(", self.read("host_facts"))
        self.assertNotIn("gate_status_probe.status(", self.read("host_facts"))
        for name in ("decisions", "governance"):
            text = self.read(name)
            # Either the pure module or the `gate_status` facade over it; what matters is
            # that the module builds no probe and interprets no raw answer of its own.
            self.assertTrue("gate_facts" in text or "gate_status as gate_status_probe" in text,
                            f"{name} must take its vocabulary from the gate fact module")
            self.assertIn("state_of(", text, f"{name} must ask for the state, not the shape")
            self.assertIn("state_of(", text, f"{name} must use the canonical state")
        self.assertIn("gate_status_probe.refusal(", self.read("governance"))

    def test_disarm_cannot_call_a_held_lane_a_completed_handoff(self) -> None:
        text = self.read("governance")
        self.assertIn('checks["gate_idle"]', text)
        self.assertIn("the gate is not idle", text)


class TheTickWaitsForTheLease(unittest.TestCase):
    """§B3: a held lease stops the next write, and a released one lets it through.

    The proof is the real CLI (``goal run`` as a subprocess) against a real Gate domain with a
    real lease taken from ``host_gate.acquire``. Nothing on the coordinator side is stubbed:
    the refusal comes from ``governance.preflight`` reading the Gate's own status.
    """

    def _gate(self):
        import importlib.util  # noqa: PLC0415
        path = HERE.parents[2] / "host-execution-gate" / "scripts" / "host_gate.py"
        spec = importlib.util.spec_from_file_location("host_gate_for_test", path)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        return module

    def _chain(self, root: Path):
        import r6_harness as H  # noqa: PLC0415
        return H, H.IsolatedChain(root).bootstrap()

    def test_a_held_lease_stops_the_tick_before_any_ticket(self) -> None:
        import tempfile  # noqa: PLC0415
        H, chain = self._chain(Path(tempfile.mkdtemp(prefix="m4-gate-held-")))
        domain = chain.root / "write-gate"
        lease = self._gate().acquire(
            state_dir=domain, ticket_id="t-foreign", repository=H.REPOSITORY,
            project_id=H.PROJECT, github_repository_id=H.REPOSITORY_ID, ttl_seconds=120)
        try:
            refused = chain.run_once(expect=None)
        finally:
            lease.release(reason="test released the foreign lease")
        payload = refused["payload"]
        self.assertEqual(payload.get("state"), "STOP_FAILED", payload)
        self.assertEqual(payload.get("reason"), "GATE_CONFLICT", payload)
        self.assertIn("t-foreign", json.dumps(payload))
        # The stop's own proof says the gate was not idle — the pilot-4 lie cannot come back.
        facts = payload["ticks"][0]["detail"]["facts"]
        self.assertFalse(facts["disarm"]["verified"]["gate_idle"], facts["disarm"])
        self.assertEqual(facts["disarm"]["gate"]["state"], "held", facts["disarm"]["gate"])
        self.assertIsNone(chain.document()["tickets"]["c1-t1"].get("ticket_id"))

    def test_a_released_lease_lets_the_first_tick_dispatch(self) -> None:
        import tempfile  # noqa: PLC0415
        H, chain = self._chain(Path(tempfile.mkdtemp(prefix="m4-gate-released-")))
        domain = chain.root / "write-gate"
        lease = self._gate().acquire(
            state_dir=domain, ticket_id="t-foreign", repository=H.REPOSITORY,
            project_id=H.PROJECT, github_repository_id=H.REPOSITORY_ID, ttl_seconds=120)
        lease.release(reason="the writer left; the lane is free")
        evidence = chain.first_tick()
        # run_once reached a legal decision: the goal is RUNNING and the ticket is dispatched.
        self.assertEqual(evidence["state"], "RUNNING", evidence)
        self.assertEqual(evidence["ticket"]["execution"], "DISPATCHED", evidence)
        self.assertTrue(evidence["ticket"]["ticket_id"], evidence)
        self.assertEqual(evidence["counters"]["dispatch_requests"], 1, evidence)


    def test_a_held_lease_without_a_ticket_cannot_advance(self) -> None:
        """G-1: a lease whose identity is missing is somebody else's write, never ours.

        A legacy or malformed lease file can carry a live holder and no ``ticket_id``. The
        fact contract must refuse it, not attribute it to the caller because the caller also
        has no ticket to compare. The lease file is edited in a throwaway domain on purpose:
        that is the shape being defended against.
        """
        import tempfile  # noqa: PLC0415
        H, chain = self._chain(Path(tempfile.mkdtemp(prefix="m4-gate-unnamed-")))
        domain = chain.root / "write-gate"
        lease = self._gate().acquire(
            state_dir=domain, ticket_id="t-foreign", repository=H.REPOSITORY,
            project_id=H.PROJECT, github_repository_id=H.REPOSITORY_ID, ttl_seconds=120)
        try:
            lease_file = domain / "write-gate.json"
            data = json.loads(lease_file.read_text())
            data["ticket_id"] = None
            data["assignment_id"] = None
            lease_file.write_text(json.dumps(data))
            refused = chain.run_once(expect=None)
        finally:
            lease.release(reason="test released the unnamed lease")
        payload = refused["payload"]
        self.assertEqual(payload.get("state"), "STOP_FAILED", payload)
        self.assertEqual(payload.get("reason"), "GATE_CONFLICT", payload)
        self.assertIsNone(chain.document()["tickets"]["c1-t1"].get("ticket_id"))
        facts = payload["ticks"][0]["detail"]["facts"]
        self.assertEqual(facts["disarm"]["gate"]["ticket"], None, facts["disarm"]["gate"])
        self.assertFalse(facts["disarm"]["verified"]["gate_idle"], facts["disarm"])


class StructuralHandoffLeaseWait(unittest.TestCase):
    """The asynchronous Vendor stop releases only after the Ticket has already ended."""

    @staticmethod
    def governance(*facts: dict, repository: str | None = None) -> object:
        responses = list(facts)

        class Trust:
            def gate_status(self):
                return responses.pop(0)

        attrs = {"trust": Trust()}
        if repository:
            attrs["repository"] = repository
        return type("Governance", (), attrs)()

    def test_same_ticket_held_then_idle_is_released(self) -> None:
        governance = self.governance(
            {"state": GF.HELD, "held": True, "ticket": "t-own", "detail": "worker still quieting"},
            {"state": GF.IDLE, "held": False, "ticket": None, "detail": "no lease"},
        )
        result = STOP._wait_ticket_lease_released(
            governance, ticket_id="t-own", wait_seconds=1, poll_seconds=0.01)
        self.assertTrue(result["released"], result)
        self.assertEqual(result["readings"], [GF.HELD, GF.IDLE])

    def test_foreign_or_unverifiable_lease_fails_immediately(self) -> None:
        cases = {
            "foreign": {"state": GF.HELD, "held": True, "ticket": "t-other", "detail": "other"},
            "unreadable": {"state": GF.UNREADABLE, "verified": False, "detail": "cannot read"},
            "expired": {"state": GF.STALE, "stale": True, "expired": True,
                        "ticket": "t-own", "detail": "expired"},
        }
        for name, fact in cases.items():
            with self.subTest(name=name):
                result = STOP._wait_ticket_lease_released(
                    self.governance(fact), ticket_id="t-own",
                    wait_seconds=60, poll_seconds=0.01)
                self.assertFalse(result["released"], result)
                self.assertEqual(result["readings"], [fact["state"]])

    def test_same_ticket_lease_timeout_is_not_idle(self) -> None:
        governance = self.governance(
            {"state": GF.HELD, "held": True, "ticket": "t-own", "detail": "still held"})
        result = STOP._wait_ticket_lease_released(
            governance, ticket_id="t-own", wait_seconds=0, poll_seconds=0.01)
        self.assertFalse(result["released"], result)
        self.assertIn("still holds the lease", result["detail"])

    def test_same_ticket_for_another_repository_is_foreign(self) -> None:
        governance = self.governance(
            {"state": GF.HELD, "held": True, "ticket": "t-own",
             "repository": "other/repo", "detail": "wrong repository"},
            repository=REPO)
        result = STOP._wait_ticket_lease_released(
            governance, ticket_id="t-own", wait_seconds=60, poll_seconds=0.01)
        self.assertFalse(result["released"], result)
        self.assertIn("another repository", result["detail"])


class OneGateReadingPerStopRecord(unittest.TestCase):
    """G-3: the stop record may not claim two Gate readings (architecture review, pass 2).

    Pilot 4's failure was a clean verdict contradicted by the same record. The first fix only
    appended a disagreement line, so a lease that appeared *after* disarm still left
    ``gate_idle: true`` next to a failed ``gate_released``. This class drives the pure rule
    that replaced it: the strictest reading wins, both readings are kept, and the disarm
    block is recomputed so the record cannot contradict itself in either direction.
    """

    def setUp(self) -> None:
        from goal_coordinator import stop as stop_module  # noqa: PLC0415

        self.stop = stop_module
        self.idle = {"state": GS.IDLE, "configured": True, "verified": True, "held": False}
        self.held = {"state": GS.HELD, "configured": True, "verified": True, "held": True,
                     "ticket": "t-other"}

    def _record(self, gate: dict) -> tuple[dict, object]:
        facts = {"steps": [], "disarm": {"gate": gate, "verified": {"gate_idle": GS.is_idle(gate)}}}
        after = type("After", (), {"gate": dict(gate)})()
        return facts, after

    def test_a_lease_that_appears_after_disarm_wins(self) -> None:
        facts, after = self._record(self.idle)
        self.assertTrue(facts["disarm"]["verified"]["gate_idle"])
        after.gate = self.held
        self.stop._reconcile_gate(facts, after)
        self.assertEqual(GS.state_of(facts["disarm"]["gate"]), GS.HELD)
        self.assertFalse(facts["disarm"]["verified"]["gate_idle"])
        self.assertEqual(facts["disarm"]["gate_readings"], {"disarm": GS.IDLE, "stop": GS.HELD})
        self.assertEqual(GS.state_of(after.gate), GS.HELD)
        self.assertTrue(any(s.startswith("gate_readings_disagree") for s in facts["steps"]))
        facts_obj = HF.Facts(at="2026-01-01T00:00:00Z", gate=after.gate, paused=True)
        checks = D.stop_checks(document={"state": "RUNNING", "tickets": {}}, facts=facts_obj)
        self.assertIn("gate_released", checks["failed"])
        self.assertFalse(checks["checks"]["gate_released"]["ok"])
        self.assertFalse(checks["clean"])

    def test_an_idle_reading_after_a_held_disarm_wins(self) -> None:
        facts, after = self._record(self.held)
        after.gate = self.idle
        self.stop._reconcile_gate(facts, after)
        self.assertEqual(GS.state_of(facts["disarm"]["gate"]), GS.HELD)
        self.assertFalse(facts["disarm"]["verified"]["gate_idle"])
        self.assertEqual(facts["disarm"]["gate_readings"], {"disarm": GS.HELD, "stop": GS.IDLE})

    def test_agreeing_readings_change_nothing(self) -> None:
        facts, after = self._record(self.idle)
        before = dict(facts["disarm"])
        self.stop._reconcile_gate(facts, after)
        self.assertEqual(facts["disarm"], before)
        self.assertEqual(facts["steps"], [])


class LeaseEvidenceWithoutAProbeAnswer(unittest.TestCase):
    """GS-7: the evidence rules of ``state_of``, in the order that forbids over-conclusion.

    The shipped producer always answers with ``state`` (or ``unreadable``), so these shapes are
    defence in depth against a hand-built or stored fact — the pilot-4 class of mistake is
    exactly a fact read by a consumer that does not share the producer's shape. The two rules
    this class exists for: a probe that answered ``ok: false`` is never idle, and a fact that
    proves neither configuration nor health is never idle either.
    """

    def test_a_probe_that_denied_working_is_never_idle(self) -> None:
        for shape in ({"ok": False, "held": False}, {"ok": False}, {"verified": False},
                      {"configured": True, "verified": False}):
            with self.subTest(shape=shape):
                self.assertEqual(GF.state_of(shape), GF.UNREADABLE)

    def test_lease_evidence_without_an_answer_is_a_write_in_progress(self) -> None:
        for shape in ({"lease": {"ticket_id": "t-1"}}, {"holder_alive": True},
                      {"owner_alive": True}, {"child_alive": True}, {"ticket": "t-1"},
                      {"assignment": "a-1"}, {"ok": False, "lease": {"ticket_id": "t-1"}}):
            with self.subTest(shape=shape):
                self.assertEqual(GF.state_of(shape), GF.HELD)
                # None of this evidence may be read as "free" while another ticket writes.
                self.assertIsNotNone(GF.refusal(shape, own_ticket="t-2"))

    def test_only_an_explicit_absence_is_not_configured(self) -> None:
        self.assertEqual(GF.state_of({"configured": False}), GF.NOT_CONFIGURED)
        self.assertEqual(GF.state_of(GF.not_configured()), GF.NOT_CONFIGURED)
        # An empty or absent fact does not claim the rig has no gate; it claims nothing.
        for shape in ({}, None, {"state": "recognised-elsewhere"}):
            with self.subTest(shape=shape):
                self.assertEqual(GF.state_of(shape), GF.UNREADABLE)

    def test_idle_needs_an_answer_and_no_lease(self) -> None:
        for shape in ({"ok": True, "held": False, "lease": None},
                      {"configured": True, "verified": True, "held": False},
                      GF.normalise({"ok": True, "held": False})):
            with self.subTest(shape=shape):
                self.assertEqual(GF.state_of(shape), GF.IDLE)
                self.assertIsNone(GF.refusal(shape, own_ticket="t-1"))

    def test_the_producer_and_the_classifier_agree_on_every_real_answer(self) -> None:
        """Whatever ``normalise`` says, ``state_of`` must say the same thing back."""
        answers = [
            {"ok": True, "held": False},
            {"ok": True, "held": True, "ticket": "t-1", "lease": {"assignment_id": "a-1"}},
            {"ok": True, "held": False, "stale": True, "expired": True, "ticket": "t-1"},
        ]
        for answer in answers:
            with self.subTest(answer=answer):
                fact = GF.normalise(answer)
                self.assertEqual(GF.state_of(fact), fact["state"])


if __name__ == "__main__":
    unittest.main()
