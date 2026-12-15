#!/usr/bin/env python3
"""Regressions for the independent-review findings on the R4 line.

Review F-1 (the hand-off must wait, not pause), F-2 (an accepted predecessor that
moves must be re-pinnable), F-4 (execution must use the SIGNED bounds, not the
ledger copy) and F-6 (a fixture-admitted goal may not drive a real host).

Everything stays on the isolated fixture world: no real GitHub, no store, no
Worker, no merge, no push.
"""

from __future__ import annotations

import json
import sys
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))

import harness  # noqa: E402
from harness import Scenario, T1_FILES, T2_FILES  # noqa: E402
from goal_coordinator import goal as G, signing, states  # noqa: E402
from goal_coordinator.goal import GoalError  # noqa: E402
from goal_coordinator.ledger import LedgerError  # noqa: E402

FIXTURES = HERE.parent / "fixtures"
BASE_PLAN = FIXTURES / "plan-two-tickets.json"
LOGICAL_PLAN = FIXTURES / "plan-two-tickets-logical.json"

T1 = "c1-temp-convert"
T2 = "c1-cli"
LOGICAL_BOUNDS = {"dependency_semantics": "logical", "merge_method": "none"}
STRUCTURAL_BOUNDS = {"dependency_semantics": "structural", "merge_method": "merge-commit"}


class Base(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile

        self.tmp = Path(tempfile.mkdtemp(prefix="r4-review-fixes-"))
        self.scenarios: list[Scenario] = []

    def tearDown(self) -> None:
        import shutil

        for scenario in self.scenarios:
            scenario.teardown()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scenario(self, name: str, *, logical: bool = True) -> Scenario:
        root = self.tmp / name
        scenario = Scenario(root=root)
        self.scenarios.append(scenario)
        plan = root / "plan.json"
        plan.write_text((LOGICAL_PLAN if logical else BASE_PLAN).read_text(encoding="utf-8"),
                        encoding="utf-8")
        scenario.init(plan_path=plan)
        return scenario

    def accept_t1(self, scenario: Scenario) -> dict:
        scenario.start_loop()
        started = scenario.tick()
        assert started["state"] == states.RUNNING, started
        work = scenario.work_ticket(T1, files=T1_FILES, message="review fixes: temperature helper")
        G.accept_ticket(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                        key=T1, sha=work["sha"], operator=scenario.world.operator)
        scenario.approve_review(T1)
        accepted = scenario.tick()
        assert accepted["state"] == states.TICKET_ACCEPTED, accepted
        awaited = scenario.tick()
        assert awaited["state"] == states.AWAITING_APPROVAL, awaited
        return work


class HandoffWaits(Base):
    """F-1: no signature yet is a WAIT; the goal stays signable and never deadlocks."""

    def test_tick_at_handoff_waits_instead_of_pausing(self) -> None:
        scenario = self.scenario("handoff-waits")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        self.accept_t1(scenario)
        for _ in range(3):
            result = scenario.tick()
            self.assertEqual(result["reason"], states.R_APPROVAL_MISSING, result)
            self.assertEqual(result["state"], states.AWAITING_APPROVAL, result)
        document = scenario.ledger.read()
        self.assertEqual(document["state"], states.AWAITING_APPROVAL)
        self.assertEqual(harness.execution_state(document, T2), "PLANNED")

    def test_waiting_goal_can_still_be_signed_and_materialised(self) -> None:
        scenario = self.scenario("handoff-recovers")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        self.accept_t1(scenario)
        scenario.tick()  # the tick that used to brick the goal
        scenario.sign_next()
        result = scenario.tick()
        self.assertEqual(result["state"], states.RUNNING, result)
        document = scenario.ledger.read()
        self.assertEqual(harness.execution_state(document, T2), "DISPATCHED", document["tickets"][T2])


    def test_a_goal_paused_by_a_pre_fix_build_can_still_be_signed(self) -> None:
        """Recovery: every signature pause (missing/expired/invalid) stays signable.

        Review F-1b: an expired Tier-2 TTL pauses the same way in normal operation,
        and refusing to sign there was the same one-way door.
        """
        for index, reason in enumerate((states.R_APPROVAL_MISSING, states.R_APPROVAL_EXPIRED,
                                        states.R_APPROVAL_INVALID)):
            with self.subTest(reason=reason):
                scenario = self.scenario(f"legacy-pause-{index}")
                scenario.authorize(bounds=LOGICAL_BOUNDS)
                self.accept_t1(scenario)
                scenario.ledger.update(lambda doc: doc.__setitem__("state", states.PAUSED),
                                       kind="test-brick", data={})
                scenario.ledger.update(lambda doc: doc.__setitem__("state_reason", reason),
                                       kind="test-brick", data={})

                def signer(**kwargs):
                    return signing.sign_approval(
                        private_key_path=scenario.world.private_key, **kwargs)

                result = G.approve(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                                   key=T2, governance=scenario.governance(),
                                   operator=scenario.world.operator, signer=signer)
                self.assertEqual(result["ticket"], T2)

    def test_a_signature_pause_resumes_into_the_handoff_and_dispatches(self) -> None:
        """F-1c: approve + resume must end with T2 DISPATCHED, not RUNNING and stuck.

        This is the path the operator actually walks after an expired Tier-2 TTL:
        the goal is PAUSED/APPROVAL_EXPIRED, they sign, they resume, work continues.
        """
        scenario = self.scenario("expired-resume")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        self.accept_t1(scenario)
        scenario.ledger.update(lambda doc: doc.__setitem__("state", states.PAUSED),
                               kind="test-brick", data={})
        scenario.ledger.update(lambda doc: doc.__setitem__("state_reason",
                                                           states.R_APPROVAL_EXPIRED),
                               kind="test-brick", data={})

        class Signer:
            """What the CLI's ``Signer`` does: sign, and write next to the ledger."""

            def __call__(self, **kwargs):
                return signing.sign_approval(private_key_path=scenario.world.private_key, **kwargs)

            def write(self, approval):
                return signing.write_approval(
                    Path(scenario.ledger.paths.approvals_dir) / f"approval-{approval['id']}.json",
                    approval)

        G.approve(runtime=scenario.world.runtime, goal_id=scenario.goal_id, key=T2,
                  governance=scenario.governance(), operator=scenario.world.operator,
                  signer=Signer())
        resumed = G.resume(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                           reason="the operator re-signed after the TTL expired",
                           governance=scenario.governance())
        self.assertEqual(resumed["state"], states.AWAITING_APPROVAL, resumed)

        result = scenario.tick()
        self.assertEqual(result["state"], states.RUNNING, result)
        document = scenario.ledger.read()
        self.assertEqual(harness.execution_state(document, T2), "DISPATCHED", document["tickets"][T2])

    def test_an_unrelated_pause_still_refuses_a_signature(self) -> None:
        """The recovery is scoped to signature pauses, not to PAUSED in general."""
        scenario = self.scenario("paused-other")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        self.accept_t1(scenario)
        scenario.ledger.update(lambda doc: doc.__setitem__("state", states.PAUSED),
                               kind="test-brick", data={})
        scenario.ledger.update(lambda doc: doc.__setitem__("state_reason",
                                                           states.R_BOUNDS_EXCEEDED),
                               kind="test-brick", data={})

        def signer(**_kwargs):
            raise AssertionError("the signer must never be reached")

        with self.assertRaises(GoalError) as caught:
            G.approve(runtime=scenario.world.runtime, goal_id=scenario.goal_id, key=T2,
                      governance=scenario.governance(), operator=scenario.world.operator,
                      signer=signer)
        self.assertEqual(caught.exception.reason, states.R_ILLEGAL_TRANSITION)


class ExpiredSignatureRecoveryThroughTheCli(Base):
    """F-1c through the real CLI: approve + resume, then the sequencer dispatches.

    The unit-level recovery above calls the library; this one drives the operator's
    actual commands, so a green CLI exit cannot hide a goal that never moves again.
    """

    def test_cli_approve_then_resume_reaches_a_dispatched_ticket(self) -> None:
        import json
        import os
        import subprocess

        from goal_coordinator import fixture

        scenario = self.scenario("cli-expired-recovery")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        # The state an expired Tier-2 TTL leaves behind at the first hand-off.
        scenario.ledger.update(lambda doc: doc.__setitem__("state", states.PAUSED),
                               kind="test-brick", data={})
        scenario.ledger.update(lambda doc: doc.__setitem__("state_reason",
                                                           states.R_APPROVAL_EXPIRED),
                               kind="test-brick", data={})
        scripts = HERE.parents[1] / "scripts"
        common = ["--runtime", str(scenario.world.runtime), "--goal", scenario.goal_id,
                  "--host", "fixture", "--fixture-root", str(scenario.world.root),
                  "--operator", scenario.world.operator,
                  "--public-key", str(scenario.world.public_key),
                  "--private-key", str(scenario.world.private_key)]
        env = {**os.environ, "PYTHONPATH": str(scripts)}
        approved = subprocess.run([sys.executable, str(scripts / "goal.py"), "approve",
                                   *common, "--ticket", T1],
                                  capture_output=True, text=True, timeout=180, env=env)
        self.assertEqual(approved.returncode, 0, approved.stdout + approved.stderr)

        resumed = subprocess.run([sys.executable, str(scripts / "goal.py"), "resume",
                                  *common, "--reason", "the operator re-signed after the TTL"],
                                 capture_output=True, text=True, timeout=180, env=env)
        self.assertEqual(resumed.returncode, 0, resumed.stdout + resumed.stderr)
        self.assertEqual(json.loads(resumed.stdout)["state"], states.AWAITING_APPROVAL)

        # The CLI wrote to disk: re-attach the world and give it a live host loop.
        scenario.world = fixture.World.attach(scenario.world.root)
        scenario.start_loop()
        result = scenario.tick()
        self.assertEqual(result["state"], states.RUNNING, result)
        self.assertEqual(harness.execution_state(scenario.ledger.read(), T1), "DISPATCHED")


class StaleApprovalNeverShadowsFresh(Base):
    """F-19: approval files are uuid4-named, so selection must verify, not sort."""

    def _stale(self, scenario: Scenario, *, name: str, ticket: str = T2) -> Path:
        """An expired approval for a ticket, written under a name that sorts first."""
        document = scenario.ledger.read()
        record = document["tickets"][ticket]
        stale = signing.sign_approval(
            private_key_path=scenario.world.private_key,
            repository=scenario.world.repository, issue=int(record["issue"]),
            issue_title=record["title"], issue_body=record["body"],
            operator=scenario.world.operator, ttl_seconds=900,
            issued_at="2026-01-01T00:00:00Z")
        approvals = Path(scenario.governance().trust.approvals_dir)
        approvals.mkdir(parents=True, exist_ok=True, mode=0o700)
        return Path(signing.write_approval(approvals / name, stale))

    def test_arming_picks_the_fresh_signature_not_the_first_file(self) -> None:
        scenario = self.scenario("stale-shadow-arm")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        self.accept_t1(scenario)
        scenario.sign_next()                       # the fresh, valid approval
        self._stale(scenario, name="approval-00000000-0000-4000-8000-000000000000.json")

        result = scenario.tick()
        self.assertEqual(result["state"], states.RUNNING, result)
        self.assertEqual(harness.execution_state(scenario.ledger.read(), T2), "DISPATCHED")

    def test_approve_retires_the_older_files_for_the_same_issue(self) -> None:
        scenario = self.scenario("stale-shadow-approve")

        class Signer:
            def __call__(self, **kwargs):
                return signing.sign_approval(private_key_path=scenario.world.private_key, **kwargs)

            def write(self, approval):
                return signing.write_approval(
                    Path(scenario.ledger.paths.approvals_dir) / f"approval-{approval['id']}.json",
                    approval)

        scenario.authorize(bounds=LOGICAL_BOUNDS)
        self._stale(scenario, name="approval-00000000-0000-4000-8000-000000000001.json", ticket=T1)
        approved = G.approve(runtime=scenario.world.runtime, goal_id=scenario.goal_id, key=T1,
                            governance=scenario.governance(), operator=scenario.world.operator,
                            signer=Signer())
        self.assertIn("superseded/approval-00000000-0000-4000-8000-000000000001.json",
                      approved["superseded"], approved)
        approvals_dir = Path(scenario.governance().trust.approvals_dir)
        scannable = [p.name for p in approvals_dir.glob("approval-*.json")]
        self.assertEqual(len(scannable), 1, scannable)   # only the fresh one is still in the spool
        retired = sorted(p.name for p in (approvals_dir / "superseded").glob("approval-*.json"))
        self.assertIn("approval-00000000-0000-4000-8000-000000000001.json", retired, retired)


class StraySpoolNoiseDoesNotBreakOrUnretire(Base):
    """F-24/F-25: noise in the approval spool must not break approve, nor resurrect a retired file."""

    def _signer(self, scenario):
        class Signer:
            def __call__(self, **kwargs):
                return signing.sign_approval(private_key_path=scenario.world.private_key, **kwargs)

            def write(self, approval):
                return signing.write_approval(
                    Path(scenario.ledger.paths.approvals_dir) / f"approval-{approval['id']}.json",
                    approval)

        return Signer()

    def test_a_stray_record_with_a_null_issue_does_not_break_approve(self) -> None:
        scenario = self.scenario("stray-null-issue")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        approvals_dir = Path(scenario.ledger.paths.approvals_dir)
        approvals_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        (approvals_dir / "approval-00000000-0000-4000-8000-00000000000f.json").write_text(
            json.dumps({"id": "stray", "issue": None}), encoding="utf-8")

        approved = G.approve(runtime=scenario.world.runtime, goal_id=scenario.goal_id, key=T1,
                            governance=scenario.governance(), operator=scenario.world.operator,
                            signer=self._signer(scenario))
        self.assertEqual(approved["ticket"], T1)
        document = scenario.ledger.read()
        self.assertEqual(harness.execution_state(document, T1), "PLANNED",
                         "approve does not change the ticket; the ledger event is what proves it ran")
        kinds = [event["kind"] for event in scenario.ledger.events()]
        self.assertIn("tier2_signed", kinds, kinds)

    def test_a_retired_approval_is_not_armed_again(self) -> None:
        scenario = self.scenario("retired-not-armed")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        self.accept_t1(scenario)
        approvals_dir = Path(scenario.ledger.paths.approvals_dir)
        approvals_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        (approvals_dir / "approval-00000000-0000-4000-8000-000000000002.json").write_text(
            json.dumps(signing.sign_approval(
                private_key_path=scenario.world.private_key, repository=scenario.world.repository,
                issue=int(scenario.ledger.read()["tickets"][T2]["issue"]),
                issue_title=scenario.ledger.read()["tickets"][T2]["title"],
                issue_body=scenario.ledger.read()["tickets"][T2]["body"],
                operator=scenario.world.operator, ttl_seconds=900)), encoding="utf-8")

        approved = G.approve(runtime=scenario.world.runtime, goal_id=scenario.goal_id, key=T2,
                            governance=scenario.governance(), operator=scenario.world.operator,
                            signer=self._signer(scenario))
        self.assertTrue(approved["superseded"], approved)
        fresh = [p for p in approvals_dir.glob("approval-*.json") if p.name != "approval-00000000-0000-4000-8000-000000000002.json"]
        self.assertEqual(len(fresh), 1, [p.name for p in approvals_dir.glob("approval-*.json")])
        fresh[0].unlink()   # the newest signature disappears after the fact

        result = scenario.tick()
        self.assertEqual(result["state"], states.AWAITING_APPROVAL, result)
        self.assertEqual(result.get("reason"), states.R_APPROVAL_MISSING, result)
        self.assertEqual(harness.execution_state(scenario.ledger.read(), T2), "PLANNED",
                         "a retired signature must never arm the ticket")


class StopAtAnUnsignedHandoff(Base):
    """F-23: `goal stop` at the hand-off must not strand the goal without a signature path."""

    def test_approve_is_possible_after_a_stop_and_resume_dispatches(self) -> None:
        scenario = self.scenario("stop-handoff")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        self.accept_t1(scenario)
        G.stop(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
               reason="the operator stopped before signing T2", governance=scenario.governance())
        self.assertEqual(scenario.ledger.read()["state"], states.STOPPED)

        class Signer:
            def __call__(self, **kwargs):
                return signing.sign_approval(private_key_path=scenario.world.private_key, **kwargs)

            def write(self, approval):
                return signing.write_approval(
                    Path(scenario.ledger.paths.approvals_dir) / f"approval-{approval['id']}.json",
                    approval)

        G.approve(runtime=scenario.world.runtime, goal_id=scenario.goal_id, key=T2,
                  governance=scenario.governance(), operator=scenario.world.operator,
                  signer=Signer())
        resumed = G.resume(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                           reason="the operator resumes after stopping at the hand-off",
                           governance=scenario.governance())
        self.assertEqual(resumed["state"], states.AWAITING_APPROVAL, resumed)
        result = scenario.tick()
        self.assertEqual(result["state"], states.RUNNING, result)
        self.assertEqual(harness.execution_state(scenario.ledger.read(), T2), "DISPATCHED")

    def test_resume_without_a_signature_waits_instead_of_refusing(self) -> None:
        scenario = self.scenario("stop-handoff-unsigned")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        self.accept_t1(scenario)
        G.stop(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
               reason="stopped with T2 unsigned", governance=scenario.governance())
        resumed = G.resume(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                           reason="resume to collect the signature", governance=scenario.governance())
        self.assertEqual(resumed["state"], states.AWAITING_APPROVAL, resumed)
        result = scenario.tick()                   # waits, does not brick
        self.assertEqual(result["reason"], states.R_APPROVAL_MISSING, result)
        self.assertEqual(scenario.ledger.read()["state"], states.AWAITING_APPROVAL)


class PausedAfterTheLastAccept(Base):
    """F-1c, adjacent case: a pause after the LAST accept must still reach human accept."""

    def test_resume_from_a_post_accept_pause_lands_in_review(self) -> None:
        scenario = self.scenario("post-accept-pause")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        self.accept_t1(scenario)
        scenario.sign_next()
        self.assertEqual(scenario.tick()["state"], states.RUNNING)
        work = scenario.work_ticket(T2, files=T2_FILES, message="review fixes: cli")
        G.accept_ticket(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                        key=T2, sha=work["sha"], operator=scenario.world.operator)
        scenario.approve_review(T2)
        accepted = scenario.tick()
        self.assertEqual(accepted["state"], states.TICKET_ACCEPTED, accepted)

        # A dead-man/failure pause lands here, before the accept is folded into REVIEW.
        scenario.ledger.update(lambda doc: doc.__setitem__("state", states.PAUSED),
                               kind="test-brick", data={})
        resumed = G.resume(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                           reason="the operator resumed after a dead-man pause",
                           governance=scenario.governance())
        self.assertEqual(resumed["state"], states.REVIEW, resumed)
        result = scenario.tick()
        self.assertEqual(result["state"], states.REVIEW, result)
        self.assertEqual(harness.execution_state(scenario.ledger.read(), T2), "ACCEPTED")


class RepinAfterPredecessorMoves(Base):
    """F-2: a force-push or reopened PR must be recoverable by re-accepting the head."""

    def _force_push(self, scenario: Scenario, work: dict) -> str:
        short = scenario.short_name(T1)
        pushed = scenario.world.repo.advance_branch(
            f"agent/{short}",
            files={"src/temperature.js": "// rewritten by the worker\n"},
            message="worker force-push")
        scenario.world.github.set_pr_head(work["pr"], pushed["sha"])
        scenario.world.github.set_checks(pushed["sha"], [
            {"name": "unit", "status": "completed", "conclusion": "success"}])
        scenario.world.snapshot()
        return pushed["sha"]

    def test_repin_at_the_handoff_materialises_the_second_ticket(self) -> None:
        scenario = self.scenario("repin")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        work = self.accept_t1(scenario)
        new_sha = self._force_push(scenario, work)
        scenario.sign_next()

        refused = scenario.tick()
        self.assertEqual(refused["reason"], states.R_PREDECESSOR_HEAD_CHANGED, refused)

        repin = G.accept_ticket(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                                key=T1, sha=new_sha, operator=scenario.world.operator,
                                note="re-pinned after the worker force-pushed")
        self.assertEqual(repin["sha"], new_sha)
        self.assertEqual(repin["re_pinned_from"], work["sha"])
        document = scenario.ledger.read()
        self.assertEqual(document["accepts"][T1]["sha"], new_sha)
        self.assertEqual(document["tickets"][T1]["head_sha"], new_sha)

        result = scenario.tick()
        self.assertEqual(result["state"], states.RUNNING, result)
        self.assertEqual(harness.execution_state(scenario.ledger.read(), T2), "DISPATCHED")

    def test_repin_is_refused_for_an_unaccepted_ticket(self) -> None:
        scenario = self.scenario("repin-unaccepted")
        scenario.authorize(bounds=LOGICAL_BOUNDS)
        self.accept_t1(scenario)
        with self.assertRaises(GoalError) as caught:
            G.accept_ticket(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                            key=T2, sha="f" * 40, operator=scenario.world.operator)
        self.assertEqual(caught.exception.reason, states.R_ILLEGAL_TRANSITION)


class SignedBoundsAreAuthoritative(Base):
    """F-4/F-4b/F-16: the signed bounds are the only authority (migrated to M3).

    Before M3 the ledger carried a second, separately signed Tier-1 envelope and the
    comparison was `bounds` vs `envelope.bounds`. M3 deletes the envelope, so these
    regressions now attack the one signed goal authorization: a ledger-side
    downgrade, a coordinated edit of both copies, a deletion of the signed object,
    and the same drift seen through `approve`. The security semantics are unchanged
    — only the object they are asserted against.

    The fixture rig deliberately carries no authority, so the authoritative object is
    built here explicitly and signed with the fixture world's throwaway key. That is
    the honest shape of a real-act ledger, and it is what makes the deep guard
    reachable instead of leaving it untested.
    """

    ENVIRONMENT = "example-environment"

    def _bind(self, scenario, *, bounds: dict[str, str]) -> dict[str, object]:
        from datetime import datetime, timedelta, timezone

        from goal_coordinator import bounds as bounds_mod
        from goal_coordinator import goal_authorization as GA

        document = scenario.ledger.read()
        manifest = GA.manifest_from_document(document)
        expected = GA.expected_from_document(document)
        signed_bounds = bounds_mod.build_bounds(**bounds)
        now = datetime.now(timezone.utc)
        stamp = lambda delta: (now + delta).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        payload = GA.build_authorization(
            authorization_id="11111111-2222-3333-4444-555555555555",
            nonce="n" * 24,
            operator=scenario.world.operator,
            goal_text_sha256=expected["goal_text_sha256"],
            plan_sha256=expected["plan_sha256"],
            boundary_sha256=expected["boundary_sha256"],
            manifest_sha256=GA.manifest_sha256(manifest),
            repository=expected["repository"],
            repository_id=1447764943,
            project_id=expected["project_id"],
            environment=self.ENVIRONMENT,
            execution_order=manifest["execution_order"],
            issue_numbers={key: int((document["tickets"][key] or {})["issue"])
                           for key in document["order"]},
            bounds=signed_bounds,
            issued_at=stamp(timedelta(minutes=-1)),
            expires_at=stamp(timedelta(minutes=59)),
            execution_deadline_at=stamp(timedelta(minutes=119)),
            actions={"issue_create": True},
        )
        signed = signing.sign_goal_authorization(payload, scenario.world.private_key)
        block = {"document": signed,
                 "authorization_sha256": GA.authorization_sha256(signed),
                 "goal_id": document["goal_id"],
                 "verified": {"signature": True, "identity": True, "manifest": True,
                              "issue_numbers": True, "revoked": False, "bounds": True}}

        def mutate(doc):
            doc["goal_authorization"] = block
            # Deletion has to be refused because authority is REQUIRED here, and that
            # is exactly what a real-act admission says.
            doc.setdefault("admission", {})["mode"] = "real-act"
            doc.setdefault("evidence", {})
            doc["admission"].setdefault("evidence", {}).setdefault(
                "bindings", {})["environment"] = self.ENVIRONMENT

        scenario.ledger.update(mutate, kind="test_real_act_shape", data={"what": "signed authorization"})
        return block

    def test_ledger_bounds_edit_is_refused_at_execution(self) -> None:
        scenario = self.scenario("bounds-drift", logical=False)
        scenario.authorize(bounds=STRUCTURAL_BOUNDS)
        self._bind(scenario, bounds=STRUCTURAL_BOUNDS)
        self.assertEqual(scenario.ledger.read()["goal_authorization"]["document"]["bounds"]
                         ["dependency_semantics"], "structural")

        scenario.ledger.update(
            lambda doc: doc["bounds"].update({"dependency_semantics": "logical",
                                              "merge_method": "none"}),
            kind="test-tamper", data={"bounds": "local downgrade"})

        result = scenario.tick()
        self.assertEqual(result["reason"], states.R_ENVELOPE_INVALID, result)
        self.assertIn(states.R_ENVELOPE_BOUNDS_DRIFT, json.dumps(result["detail"]), result)
        self.assertEqual(scenario.ledger.read()["state"], states.AUTHORIZED,
                         "a refusal must not move the goal")

    def test_editing_both_copies_is_caught_by_the_signature(self) -> None:
        """Review F-4b: drift comparison alone cannot see a coordinated edit."""
        scenario = self.scenario("bounds-both-copies", logical=False)
        scenario.authorize(bounds=STRUCTURAL_BOUNDS)
        self._bind(scenario, bounds=STRUCTURAL_BOUNDS)

        def downgrade(doc):
            doc["bounds"].update({"dependency_semantics": "logical", "merge_method": "none"})
            doc["goal_authorization"]["document"]["bounds"].update(
                {"dependency_semantics": "logical", "merge_method": "none"})

        scenario.ledger.update(downgrade, kind="test-tamper", data={"bounds": "both copies"})
        result = scenario.tick()
        self.assertEqual(result["reason"], states.R_ENVELOPE_INVALID, result)
        self.assertIn("GOAL_AUTH_SIGNATURE_INVALID", json.dumps(result["detail"]), result)
        self.assertEqual(scenario.ledger.read()["state"], states.AUTHORIZED)

    def test_deleting_the_signed_authorization_is_refused_at_execution(self) -> None:
        """F-16: removing the signed object skipped both the signature and the drift check."""
        scenario = self.scenario("no-envelope", logical=False)
        scenario.authorize(bounds=STRUCTURAL_BOUNDS)
        self._bind(scenario, bounds=STRUCTURAL_BOUNDS)

        def strip(document):
            document.pop("goal_authorization", None)
            document["bounds"].update({"dependency_semantics": "logical", "merge_method": "none"})

        scenario.ledger.update(strip, kind="test-tamper", data={"authorization": "deleted"})
        result = scenario.tick()
        self.assertEqual(result["reason"], states.R_ENVELOPE_INVALID, result)
        self.assertIn("GOAL_AUTH_MISSING", json.dumps(result["detail"]), result)
        self.assertEqual(scenario.ledger.read()["state"], states.AUTHORIZED,
                         "a refusal must not move the goal")

    def test_approve_refuses_a_drifted_ledger(self) -> None:
        scenario = self.scenario("bounds-drift-approve", logical=False)
        scenario.authorize(bounds=STRUCTURAL_BOUNDS)
        self._bind(scenario, bounds=STRUCTURAL_BOUNDS)
        scenario.ledger.update(
            lambda doc: doc["bounds"].update({"dependency_semantics": "logical",
                                              "merge_method": "none"}),
            kind="test-tamper", data={"bounds": "local downgrade"})

        def signer(**_kwargs):
            raise AssertionError("the signer must never be reached")

        # The shared guard raises a LedgerError-family refusal (it must not import
        # `goal`, which is what keeps `runner` away from the signing key); the CLI
        # catches both families, so the refusal reaches the operator either way.
        with self.assertRaises((GoalError, LedgerError)) as caught:
            G.approve(runtime=scenario.world.runtime, goal_id=scenario.goal_id, key=T1,
                      governance=scenario.governance(), signer=signer,
                      operator=scenario.world.operator)
        self.assertEqual(caught.exception.reason, states.R_ENVELOPE_BOUNDS_DRIFT)


class RealActInitNeedsItsBindings(Base):
    """F-12: a real-act goal without the project record would bind nothing."""

    def test_real_act_init_without_a_project_record_is_refused(self) -> None:
        from unittest import mock

        scenario = self.scenario("real-act-no-project")
        view = types.SimpleNamespace(
            validation={"ok": True, "errors": []}, goal="a goal", sha256="a" * 64,
            boundary={"sha256": "b" * 64}, repository=scenario.world.repository,
            project_id="alpha", path=Path("plan.json"), tickets=[], order=[])
        with mock.patch.object(G.plan_mod, "validate", return_value=view):
            with self.assertRaises(GoalError) as caught:
                G.init(runtime=scenario.world.runtime, plan_path="unused.json",
                       project_json=None, repo_path=None, existing_issues=None,
                       admission_mode="real-act",
                       admission={"kind": "m4-c1-round-authorization"},
                       public_key_text="a public key")
        self.assertEqual(caught.exception.reason, states.R_ADMISSION_DENIED)
        self.assertIn("--project-json", caught.exception.detail)


class RunRefusesAnotherRepository(Base):
    """F-14: ``goal run --repository`` must be the ledger's repository, not a free label."""

    def test_run_with_a_foreign_repository_is_refused(self) -> None:
        import os
        import subprocess

        scenario = self.scenario("cli-repo")
        scripts = HERE.parents[1] / "scripts"
        proc = subprocess.run(
            [sys.executable, str(scripts / "goal.py"), "run",
             "--runtime", str(scenario.world.runtime), "--goal", scenario.goal_id,
             "--base", "main", "--repository", "someone/else"],
            capture_output=True, text=True, timeout=180,
            env={**os.environ, "PYTHONPATH": str(scripts)})
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(states.R_SCOPE_VIOLATION, proc.stdout + proc.stderr)


class FixtureAdmissionCannotDriveARealHost(Base):
    """F-6: the synthetic label must not become a permission."""

    def test_fixture_admitted_document_with_a_real_governance_is_refused(self) -> None:
        scenario = self.scenario("fixture-vs-real")
        document = scenario.ledger.read()
        self.assertEqual(document["admission"]["mode"], "fixture-admitted")

        real_looking = types.SimpleNamespace(host=types.SimpleNamespace(kind="panel"))
        with self.assertRaises(GoalError) as caught:
            G.assert_admission_matches_host(document, real_looking)
        self.assertEqual(caught.exception.reason, states.R_ADMISSION_DENIED)

    def test_fixture_admitted_document_with_the_fixture_host_is_allowed(self) -> None:
        scenario = self.scenario("fixture-vs-fixture")
        G.assert_admission_matches_host(scenario.ledger.read(), scenario.governance())

    def test_stopping_a_mismatched_goal_is_recorded_not_blocked(self) -> None:
        """F-6b: refusing to stop would be the unsafe direction; the mismatch is logged."""
        scenario = self.scenario("fixture-vs-real-stop")
        document = scenario.ledger.read()
        real_looking = types.SimpleNamespace(host=types.SimpleNamespace(kind="panel"))
        G.record_stop_admission_mismatch(scenario.ledger, document, real_looking)
        kinds = [event["kind"] for event in scenario.ledger.events()]
        self.assertIn("admission_host_mismatch_while_stopping", kinds)

    def test_real_act_document_is_not_blocked_by_the_guard(self) -> None:
        document = {"admission": {"mode": "real-act"}}
        G.assert_admission_matches_host(document, types.SimpleNamespace(host=object()))


if __name__ == "__main__":
    unittest.main()
