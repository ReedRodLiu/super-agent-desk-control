#!/usr/bin/env python3
"""SPEC-GAP-1: dependency semantics (structural vs logical), spec §5 items 1–10.

Everything runs against the isolated fixture world (tests/harness.py): no real GitHub,
no real store, no Worker, no Merge, no Push. The structural path is exercised by the
pre-existing suite untouched; this file adds the logical path and the refusal matrix.
"""

from __future__ import annotations

import json
import shutil
import copy
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))

import harness  # noqa: E402
from harness import Scenario, T1_FILES, T2_FILES  # noqa: E402
from goal_coordinator import bounds, evidence, plan as plan_mod, goal as G, signing, states, util  # noqa: E402
from goal_coordinator.bounds import build_bounds, validate_bounds  # noqa: E402
from goal_coordinator.approval_contract import public_key_pem  # noqa: E402
from goal_coordinator.goal import GoalError  # noqa: E402
from goal_coordinator.plan import PlanError  # noqa: E402
from goal_coordinator.runner import RunnerError  # noqa: E402

FIXTURES = HERE.parent / "fixtures"
BASE_PLAN = FIXTURES / "plan-two-tickets.json"
LOGICAL_PLAN = FIXTURES / "plan-two-tickets-logical.json"

T1 = "c1-temp-convert"   # the predecessor (first in execution order)
T2 = "c1-cli"           # blocked_by [c1-temp-convert]
LOGICAL_BOUNDS = {"dependency_semantics": "logical", "merge_method": "none"}


def _rec(key: str, **extra):
    record = {"key": key, "issue": 2, "status": "ACCEPTED", "head_sha": "a" * 40,
              "merge_commit": None, "blocked_by": []}
    record.update(extra)
    return record


def _live_ok(record):
    return {"state": "OPEN", "head": record.get("head_sha"), "ci_ok": True, "ci_reason": None}


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="r4-dependency-semantics-"))
        self.scenarios: list[Scenario] = []

    def tearDown(self) -> None:
        for scenario in self.scenarios:
            scenario.teardown()
        shutil.rmtree(self.tmp, ignore_errors=True)

    # -- scenario plumbing -------------------------------------------------------------------------------

    def scenario(self, name: str, *, logical: bool = True) -> Scenario:
        """A scenario whose plan file lives inside its own root, so tests may tamper with it."""
        root = self.tmp / name
        scenario = Scenario(root=root)          # __post_init__ re-creates an empty root
        self.scenarios.append(scenario)
        plan = root / "plan.json"
        plan.write_text((LOGICAL_PLAN if logical else BASE_PLAN).read_text(encoding="utf-8"),
                        encoding="utf-8")
        scenario.init(plan_path=plan)
        return scenario

    def authorise(self, scenario: Scenario, *, bounds_overrides=None) -> dict:
        if bounds_overrides is None:
            bounds_overrides = LOGICAL_BOUNDS
        return scenario.authorize(bounds=bounds_overrides)

    def raw_authorise(self, scenario: Scenario, *, bounds_overrides=None):
        """G.authorize without harness's post-asserts, so a refusal can be observed."""
        created = scenario.create_issues()
        return G.authorize(
            runtime=scenario.world.runtime, goal_id=scenario.goal_id,
            governance=scenario.governance(), github=scenario.world.github,
            issues_creator=lambda _document: [
                {"number": row["number"], "title": row["title"], "body": row["body"],
                 "author": row["author"]} for row in created],
            operator=scenario.world.operator, ttl_minutes=120,
            bounds_overrides=bounds_overrides)

    def accept_t1(self, scenario: Scenario, *, pin: bool = True) -> dict:
        """Drive T1 to AWAITING_APPROVAL without any merge; optionally pin the human accept."""
        scenario.start_loop()
        started = scenario.tick()
        assert started["state"] == states.RUNNING, started
        work = scenario.work_ticket(T1, files=T1_FILES, message="logical: temperature helper")
        if pin:
            G.accept_ticket(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                            key=T1, sha=work["sha"], operator=scenario.world.operator)
        scenario.approve_review(T1)
        accepted = scenario.tick()
        assert accepted["state"] == states.TICKET_ACCEPTED, accepted
        awaited = scenario.tick()
        assert awaited["state"] == states.AWAITING_APPROVAL, awaited
        return work

    def wait_for(self, predicate, *, timeout: float = 5.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(0.05)
        return False

    def document(self, scenario: Scenario) -> dict:
        return scenario.ledger.read()

    # =========================================================================
    # §5 item 1 — logical happy path: T2 materialises on the accepted, unmerged,
    # open-PR predecessor and consumes the second Tier-2 approval.
    # =========================================================================
    def test_logical_happy_path_materialises_second_ticket(self) -> None:
        scenario = self.scenario("happy")
        self.authorise(scenario)
        document = self.document(scenario)
        self.assertEqual(document["bounds"]["dependency_semantics"], "logical")
        # M3: the fixture rig carries no signed authorization (its admission is
        # synthetic), so the authoritative statement of the semantics is the bounds
        # block init recorded from the plan — no second copy exists to disagree.
        self.assertEqual(document["bounds"]["merge_method"], "none")

        work = self.accept_t1(scenario)
        document = self.document(scenario)
        t1 = document["tickets"][T1]
        self.assertEqual(harness.execution_state(self.document(scenario), T1), "ACCEPTED")
        self.assertIsNone(t1["merge_commit"])          # nothing was ever merged
        self.assertEqual(document["accepts"][T1]["sha"], work["sha"])
        self.assertEqual(scenario.world.github.pull(work["pr"])["state"], "OPEN")

        # quiet/gate-released invariant (spec §4.5): T1 reached ACCEPTED only in the
        # same transition that verified the governance disarm.
        accept_log = [row for row in scenario.transition_log()
                      if row.get("to") == states.TICKET_ACCEPTED]
        self.assertEqual(len(accept_log), 1)
        self.assertTrue(accept_log[0]["detail"]["disarm"]["verified"], accept_log[0])

        signed = scenario.sign_next()                   # Tier-2 signature for c1-cli
        self.assertEqual(signed["ticket"], T2)
        result = scenario.tick()
        self.assertEqual(result["state"], states.RUNNING, result)
        document = self.document(scenario)
        self.assertEqual(harness.execution_state(document, T2), "DISPATCHED")
        self.assertTrue(self.wait_for(lambda: len(scenario.world.host.tickets) == 2),
                        "the second Tier-2 approval was never dispatched")

        checks = [event for event in scenario.events() if event["kind"] == "predecessor_check"]
        self.assertEqual(len(checks), 1, checks)
        self.assertTrue(checks[0]["data"]["ok"])
        self.assertEqual(checks[0]["data"]["semantics"], "logical")
        self.assertNotIn("merge_observed", scenario.event_kinds())

    # =========================================================================
    # §5 item 2 — removing any one predicate refuses materialisation with the §4
    # reason; T2 is never materialised.
    # =========================================================================
    def test_logical_refuses_without_human_accept_pin(self) -> None:
        scenario = self.scenario("no-pin")
        self.authorise(scenario)
        self.accept_t1(scenario, pin=False)
        scenario.sign_next()
        result = scenario.tick()
        # M2: "accepted" IS the human acceptance record, so an unpinned T1 is simply not
        # accepted — the stale-pin case is the next test, which keeps its own reason.
        self.assertEqual(result["reason"], states.R_PREDECESSOR_NOT_ACCEPTED, result)
        document = self.document(scenario)
        self.assertEqual(document["state"], states.AWAITING_APPROVAL)
        self.assertEqual(harness.execution_state(document, T2), "PLANNED")
        self.assertEqual(len(scenario.world.host.tickets), 1)

    def test_logical_refuses_when_acceptance_sha_is_stale(self) -> None:
        scenario = self.scenario("stale-pin")
        self.authorise(scenario)
        self.accept_t1(scenario)
        scenario.ledger.update(
            lambda doc: doc["accepts"][T1].__setitem__("sha", "0" * 40),
            kind="test-tamper", data={"ticket": T1})
        scenario.sign_next()
        result = scenario.tick()
        self.assertEqual(result["reason"], "ACCEPT_SHA_STALE", result)
        self.assertEqual(harness.execution_state(self.document(scenario), T2), "PLANNED")

    def test_logical_refuses_when_predecessor_ci_fails(self) -> None:
        scenario = self.scenario("ci-red")
        self.authorise(scenario)
        work = self.accept_t1(scenario)
        scenario.world.github.set_checks(work["sha"], [
            {"name": "unit", "status": "completed", "conclusion": "failure"}])
        scenario.world.snapshot()
        scenario.sign_next()
        result = scenario.tick()
        self.assertEqual(result["reason"], "CI_FAILED", result)
        self.assertEqual(harness.execution_state(self.document(scenario), T2), "PLANNED")

    def test_logical_refuses_when_predecessor_pr_is_closed(self) -> None:
        scenario = self.scenario("closed-pr")
        self.authorise(scenario)
        work = self.accept_t1(scenario)
        scenario.world.github.close_pr(work["pr"])
        scenario.sign_next()
        result = scenario.tick()
        self.assertEqual(result["reason"], states.R_PREDECESSOR_PR_NOT_OPEN, result)
        self.assertEqual(harness.execution_state(self.document(scenario), T2), "PLANNED")

    def test_predecessor_not_accepted_is_the_first_logical_refusal(self) -> None:
        # e2e-unreachable (bounds.next_ticket only materialises past an ACCEPTED
        # predecessor), so the predicate layer is asserted directly: the §4 order is
        # status -> accept pin -> live PR -> head -> CI, each with its own reason.
        check = evidence.predecessor_check(
            predecessors=[_rec(T1)], is_ancestor=lambda _sha: False,
            semantics="logical", live=_live_ok, accepts={})
        self.assertEqual(check["reason"], states.R_PREDECESSOR_NOT_ACCEPTED)
        self.assertIn(T1, check["detail"])

    # =========================================================================
    # §5 item 3 — a force-push invalidates the previous acceptance.
    # =========================================================================
    def test_force_push_invalidates_the_prior_acceptance(self) -> None:
        scenario = self.scenario("force-push")
        self.authorise(scenario)
        work = self.accept_t1(scenario)
        short = scenario.short_name(T1)
        pushed = scenario.world.repo.advance_branch(
            f"agent/{short}", files={"src/temperature.js": "// rewritten\n"},
            message="worker force-push")
        scenario.world.github.set_pr_head(work["pr"], pushed["sha"])
        scenario.world.github.set_checks(pushed["sha"], [            {"name": "unit", "status": "completed", "conclusion": "success"}])
        scenario.world.snapshot()
        scenario.sign_next()
        result = scenario.tick()
        self.assertEqual(result["reason"], states.R_PREDECESSOR_HEAD_CHANGED, result)
        again = scenario.tick()
        self.assertEqual(again["reason"], states.R_PREDECESSOR_HEAD_CHANGED, again)
        document = self.document(scenario)
        self.assertEqual(harness.execution_state(document, T2), "PLANNED")
        self.assertEqual(document["accepts"][T1]["sha"], work["sha"])  # old pin unchanged

    # =========================================================================
    # §5 items 4 and 5 — the structural path is byte-identical; logical reasons never
    # replace structural ones.
    # =========================================================================
    def test_structural_unmerged_refusal_is_byte_identical(self) -> None:
        check = evidence.predecessor_check(predecessors=[_rec(T1, merge_commit=None)],
                                           is_ancestor=lambda _sha: True)
        self.assertEqual(check, {
            "ok": False, "reason": states.R_PREDECESSOR_NOT_MERGED,
            "detail": f"{T1} (issue #2) is not merged",
            "checked": [{"ticket": T1, "issue": 2, "merge_commit": None,
                         "merged": False, "ancestor_of_base": False}]})

    def test_structural_merged_but_not_ancestor_is_refused(self) -> None:
        merge = "b" * 40
        check = evidence.predecessor_check(predecessors=[_rec(T1, merge_commit=merge)],
                                           is_ancestor=lambda _sha: False)
        self.assertEqual(check["reason"], states.R_PREDECESSOR_NOT_MERGED)
        self.assertEqual(check["detail"], f"{T1}'s merge commit {merge} is not an ancestor of the base")
        self.assertTrue(evidence.predecessor_check(
            predecessors=[_rec(T1, merge_commit=merge)], is_ancestor=lambda _sha: True)["ok"])

    def test_logical_satisfaction_does_not_satisfy_structural(self) -> None:
        # no error-code laundering in either direction
        fully_logical_ok = _rec(T1)
        structural = evidence.predecessor_check(predecessors=[fully_logical_ok],
                                                is_ancestor=lambda _sha: False,
                                                semantics="structural",
                                                accepts={T1: {"sha": "a" * 40}},
                                                live=_live_ok)
        self.assertEqual(structural["reason"], states.R_PREDECESSOR_NOT_MERGED)
        self.assertNotIn("semantics", structural)          # legacy return shape preserved
        # and a *merged* predecessor does not break the logical check either
        merged_live = evidence.predecessor_check(
            predecessors=[_rec(T1, merge_commit="b" * 40)], is_ancestor=lambda _sha: True,
            semantics="logical",
            live=lambda record: {"state": "MERGED", "head": record.get("head_sha"),
                                 "ci_ok": True, "ci_reason": None},
            accepts={T1: {"sha": "a" * 40}})
        self.assertTrue(merged_live["ok"], merged_live)

    def test_base_drift_still_raises_base_not_current(self) -> None:
        scenario = self.scenario("base-drift")
        self.authorise(scenario)
        self.accept_t1(scenario)
        scenario.stop_loop()
        scenario.sign_next()
        shutil.rmtree(scenario.world.repo.clone)
        with self.assertRaises(RunnerError) as caught:
            scenario.tick()
        self.assertEqual(caught.exception.reason, states.R_BASE_NOT_CURRENT)

    # =========================================================================
    # §5 item 6 — merge_method "none" drives zero merges and zero pushes to main.
    # =========================================================================
    def test_logical_goal_performs_zero_merges_and_no_main_push(self) -> None:
        scenario = self.scenario("zero-merge")
        initial_main = scenario.world.repo.main_sha()
        self.authorise(scenario)
        self.accept_t1(scenario)
        scenario.sign_next()
        scenario.tick()
        self.assertTrue(self.wait_for(lambda: len(scenario.world.host.tickets) == 2))
        work = scenario.work_ticket(T2, files=T2_FILES, message="logical: cli over the helper")
        scenario.approve_review(T2)
        scenario.ticks(2)                                   # TICKET_ACCEPTED -> REVIEW
        methods = [name for name, _arg in scenario.world.github.call_log]
        self.assertNotIn("merge_pr", methods)
        self.assertNotIn("merge_observed", scenario.event_kinds())
        self.assertEqual(scenario.world.repo.main_sha(), initial_main)
        self.assertNotIn("src/cli.js", scenario.world.repo.files_on_main())
        self.assertEqual(scenario.world.repo.main_log().count(work["sha"]), 0)
        for pr in scenario.world.github.pulls.values():
            self.assertEqual(pr["state"], "OPEN")

    # =========================================================================
    # §5 item 7 — ordering holds under logical semantics; deleting blocked_by is
    # refused by the plan contract layer.
    # =========================================================================
    def test_approving_t2_before_t1_is_accepted_is_refused(self) -> None:
        scenario = self.scenario("ordering")
        self.authorise(scenario)

        def signer(**_kwargs):
            raise AssertionError("the signer must never be reached")

        with self.assertRaises(GoalError) as caught:
            G.approve(runtime=scenario.world.runtime, goal_id=scenario.goal_id, key=T2,
                      governance=scenario.governance(), signer=signer,
                      operator=scenario.world.operator)
        # Integration update (DRI, R4 merge): under the frozen logical plan the
        # ordering refusal says NOT_ACCEPTED, not NOT_MERGED — the refusal
        # itself, and the never-reaching-the-signer guarantee, are unchanged.
        # Structural goals keep R_PREDECESSOR_NOT_MERGED (see test_e2e cases).
        self.assertEqual(caught.exception.reason, states.R_PREDECESSOR_NOT_ACCEPTED)
        self.assertIn("the next ticket is", caught.exception.detail)

    def test_deleting_blocked_by_changes_the_plan_sha_and_is_refused(self) -> None:
        scenario = self.scenario("blocked-by-tamper")
        plan_path = Path(self.document(scenario)["plan"]["path"])
        raw = json.loads(plan_path.read_text(encoding="utf-8"))
        for issue in raw["issues"]:
            if issue["id"] == T2:
                issue["blocked_by"] = []
        plan_path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
        with self.assertRaises(GoalError) as caught:
            self.raw_authorise(scenario, bounds_overrides=LOGICAL_BOUNDS)
        self.assertEqual(caught.exception.reason, "ENVELOPE_PLAN_SHA_MISMATCH")
        # and the goal can no longer authorise execution against the new plan bytes
        new_sha = util.sha256_bytes(plan_path.read_bytes())
        self.assertNotEqual(new_sha, self.document(scenario)["plan"]["sha256"])
        # The refusal above IS the sha gate: init recorded the plan hash and authorize
        # re-hashes the bytes it is about to execute. The signed-authorization side of
        # the same binding (a forged plan hash inside a signed payload) is covered by
        # test_r4_review_fixes and test_r6_repository_contract."

    # =========================================================================
    # §5 item 8 — flipping dependency_semantics / merge_method is refused at every layer.
    # =========================================================================
    def test_plan_flip_to_logical_with_structural_bounds_is_refused(self) -> None:
        scenario = self.scenario("plan-flip", logical=False)
        plan_path = Path(self.document(scenario)["plan"]["path"])
        raw = json.loads(plan_path.read_text(encoding="utf-8"))
        raw["dependency_semantics"] = "logical"
        plan_path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
        with self.assertRaises(GoalError) as caught:
            self.raw_authorise(scenario)                    # default structural bounds
        # the byte-flip changes the plan sha, so the re-hash gate in authorize refuses
        # first (spec §5-8 names exactly this ENVELOPE_PLAN_SHA_MISMATCH outcome); the
        # mismatch cross-check itself, with plan bytes unchanged, is the bounds-flip test
        self.assertEqual(caught.exception.reason, "ENVELOPE_PLAN_SHA_MISMATCH")

    def test_logical_plan_with_default_structural_bounds_is_refused(self) -> None:
        # SPEC-GAP-1 §3 + SPEC-R5: a logical plan may not be authorized with a merge method.
        # R5 moved the invariant one step earlier — init records the plan's own semantics, so
        # the structural default can no longer be reached through "no override"; an explicit
        # structural override is still refused, by the same bounds invariant.
        scenario = self.scenario("bounds-flip")             # plan says logical
        recorded = scenario.ledger.read()["bounds"]
        self.assertEqual(recorded["dependency_semantics"], "logical")
        self.assertEqual(recorded["merge_method"], "none")
        with self.assertRaises(GoalError) as caught:
            self.raw_authorise(scenario, bounds_overrides={"merge_method": "merge-commit"})
        self.assertEqual(caught.exception.reason, "BOUNDS_EXCEEDED")
        self.assertIn("BOUNDS_MERGE_METHOD_LOGICAL_NONE_REQUIRED", caught.exception.detail)

    def test_invalid_semantics_in_the_plan_is_rejected_at_init(self) -> None:
        root = self.tmp / "invalid-plan"
        scenario = Scenario(root=root)
        self.scenarios.append(scenario)
        plan = root / "plan.json"
        raw = json.loads(BASE_PLAN.read_text(encoding="utf-8"))
        raw["dependency_semantics"] = "both"
        plan.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
        with self.assertRaises(PlanError) as caught:
            scenario.init(plan_path=plan)
        self.assertEqual(caught.exception.reason, "PLAN_DEPENDENCY_SEMANTICS_INVALID")

    def test_tampered_authorization_combos_are_refused(self) -> None:
        """§5-8: flipping the semantics or the merge method is refused at every layer.

        Before M3 this fed nine mutated Tier-1 envelopes to ``validate_envelope``. The
        envelope is retired: the same invariants now live on the signed bounds (the
        single cross-field statement) and on the authorization's structural check, so
        the test asserts them on the objects that actually enforce them.
        """
        from goal_coordinator import bounds as bounds_mod
        from goal_coordinator import goal_authorization as GA

        self.assertEqual(bounds_mod.validate_bounds(
            bounds_mod.build_bounds(dependency_semantics="logical")),
            ["BOUNDS_MERGE_METHOD_LOGICAL_NONE_REQUIRED"])          # logical may not merge
        self.assertEqual(bounds_mod.validate_bounds(bounds_mod.build_bounds(merge_method="none")),
                         ["BOUNDS_MERGE_METHOD_NOT_MERGE_COMMIT"])   # structural must merge
        self.assertEqual(bounds_mod.validate_bounds(
            bounds_mod.build_bounds(dependency_semantics="both")),
            ["BOUNDS_DEPENDENCY_SEMANTICS_INVALID"])
        self.assertEqual(bounds_mod.validate_bounds(
            bounds_mod.build_bounds(merge_method="rebase")),
            ["BOUNDS_MERGE_METHOD_INVALID", "BOUNDS_MERGE_METHOD_NOT_MERGE_COMMIT"])
        legacy = bounds_mod.build_bounds()
        legacy.pop("dependency_semantics")
        legacy.pop("merge_method")
        self.assertEqual(bounds_mod.validate_bounds(legacy), [],
                         "an absent pair means the documented default, not a broken bound")

        # the authorization's own structural layer refuses the same shapes when they
        # arrive inside a signed payload (a caller cannot smuggle them past the loader)
        payload = GA.build_authorization(
            authorization_id="2" * 36, nonce="n" * 24, operator="operator",
            goal_text_sha256="a" * 64, plan_sha256="b" * 64, boundary_sha256="c" * 64,
            manifest_sha256="d" * 64, repository="example-org/example-pilot-b",
            repository_id=1447764943, project_id="example-pilot-b",
            environment="example-environment", execution_order=[T1, T2],
            issue_numbers={T1: 3, T2: 4}, bounds=bounds_mod.build_bounds(
                dependency_semantics="logical", merge_method="none"),
            issued_at="2026-11-18T00:00:00.000Z", expires_at="2026-11-18T01:00:00.000Z")
        payload["signature"] = "A" * 86
        self.assertEqual(GA._structural_reasons(payload), [])
        # The signed payload is validated by the same one schema, which is what makes
        # "the effective bound is the signed bound" true on both the load and the act path.
        for field, value, code in (
            ("dependency_semantics", "both", "BOUNDS_DEPENDENCY_SEMANTICS_INVALID"),
            ("merge_method", "rebase", "BOUNDS_MERGE_METHOD_INVALID"),
            ("merge_method", "merge-commit", "BOUNDS_MERGE_METHOD_LOGICAL_NONE_REQUIRED"),
        ):
            tampered = copy.deepcopy(payload)
            tampered["bounds"][field] = value
            self.assertIn(code, GA.bounds_errors(tampered["bounds"]),
                          f"{field}={value!r} must be refused inside the signed payload too")

    def test_goal_accept_completes_a_logical_two_open_pr_goal(self) -> None:
        scenario = self.scenario("goal-accept")
        self.authorise(scenario)
        self.accept_t1(scenario)
        scenario.sign_next()
        scenario.tick()
        self.assertTrue(self.wait_for(lambda: len(scenario.world.host.tickets) == 2))
        scenario.work_ticket(T2, files=T2_FILES, message="logical: cli over the helper")
        scenario.approve_review(T2)
        states_seen = [scenario.tick()["state"] for _ in range(3)]
        self.assertEqual(states_seen[-1], states.REVIEW, states_seen)
        accepted = G.goal_accept(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                                 operator=scenario.world.operator, note="both heads accepted")
        self.assertEqual(accepted["state"], states.COMPLETED)
        report = Path(accepted["report"])
        self.assertTrue(report.exists())
        self.assertIn("fixture-admitted", report.read_text(encoding="utf-8"))
        document = self.document(scenario)
        self.assertEqual(harness.execution_state(document, T1), "ACCEPTED")
        self.assertEqual(harness.execution_state(document, T2), "ACCEPTED")
        self.assertIsNone(document["tickets"][T2]["merge_commit"])

    # =========================================================================
    # §5 item 10 + negative combos — bounds/plan/states/schema layers.
    # =========================================================================
    def test_bounds_semantics_matrix(self) -> None:
        self.assertEqual(validate_bounds(build_bounds()), [])
        self.assertEqual(build_bounds()["dependency_semantics"], "structural")
        self.assertEqual(validate_bounds(build_bounds(dependency_semantics="logical",
                                                      merge_method="none")), [])
        self.assertEqual(validate_bounds(build_bounds(dependency_semantics="logical")),
                         ["BOUNDS_MERGE_METHOD_LOGICAL_NONE_REQUIRED"])
        self.assertEqual(validate_bounds(build_bounds(merge_method="none")),
                         ["BOUNDS_MERGE_METHOD_NOT_MERGE_COMMIT"])
        self.assertEqual(validate_bounds(build_bounds(dependency_semantics="both")),
                         ["BOUNDS_DEPENDENCY_SEMANTICS_INVALID"])
        legacy = build_bounds()
        legacy.pop("dependency_semantics")
        self.assertEqual(validate_bounds(legacy), [])       # absent => structural

    def test_plan_dependency_semantics_layer(self) -> None:
        self.assertEqual(plan_mod.dependency_semantics_of({}), "structural")
        self.assertEqual(plan_mod.dependency_semantics_of({"dependency_semantics": "logical"}), "logical")
        self.assertEqual(plan_mod.dependency_semantics_of({"dependency_semantics": "structural"}), "structural")
        with self.assertRaises(PlanError) as caught:
            plan_mod.dependency_semantics_of({"dependency_semantics": "Logical"})
        self.assertEqual(caught.exception.reason, "PLAN_DEPENDENCY_SEMANTICS_INVALID")
        # through the full init path, PlanView carries the declared value
        plain = self.scenario("layer-structural", logical=False)
        self.assertEqual(plain.plan.dependency_semantics, "structural")   # default preserved
        declared = self.scenario("layer-logical")
        self.assertEqual(declared.plan.dependency_semantics, "logical")

    def test_states_and_schema_advertise_the_new_reasons(self) -> None:
        for code in (states.R_PREDECESSOR_NOT_ACCEPTED, states.R_PREDECESSOR_HEAD_CHANGED,
                     states.R_PREDECESSOR_PR_NOT_OPEN, states.R_PREDECESSOR_NOT_MERGED):
            self.assertIn(code, states.REASONS)
        guard = next(row.guard for row in states.TRANSITIONS
                     if row.dst == states.RUNNING)
        self.assertIn("merged_structural", guard)
        self.assertIn("accepted_logical", guard)

        schema = json.loads((HERE.parent.parent / "schemas" / "m4-c-goal.schema.json")
                            .read_text(encoding="utf-8"))
        reason_codes = schema["$defs"]["reason_codes"]["enum"]
        for code in ("PREDECESSOR_HEAD_CHANGED", "PREDECESSOR_NOT_ACCEPTED",
                     "PREDECESSOR_NOT_MERGED", "PREDECESSOR_PR_NOT_OPEN"):
            self.assertIn(code, reason_codes)
        self.assertEqual(schema["$defs"]["bounds"]["properties"]["merge_method"],
                         {"enum": ["merge-commit", "none"]})
        self.assertEqual(schema["$defs"]["bounds"]["properties"]["dependency_semantics"],
                         {"enum": ["logical", "structural"]})
        self.assertNotIn("dependency_semantics", schema["$defs"]["bounds"].get("required", []))
        self.assertEqual(schema["$defs"]["envelope"]["properties"]["merge_method"],
                         {"enum": ["merge-commit", "none"]})
        self.assertEqual(schema["$defs"]["envelope"]["properties"]["dependency_semantics"],
                         {"enum": ["logical", "structural"]})
        # R4-T2's admission territory, integrated: the envelope admission may be
        # the legacy literal enum OR the real-act object naming the consumed round
        # authorization — but NOTHING weaker; the ledger-side schema still pins
        # real_level0_verified to const false.
        self.assertEqual(schema["$defs"]["envelope"]["properties"]["admission"],
                         {"oneOf": [
                             {"enum": ["fixture-admitted", "real-act"]},
                             {"type": "object",
                              "required": ["mode", "admission_sha256"],
                              "properties": {
                                  "mode": {"enum": ["fixture-admitted", "real-act"]},
                                  "admission_sha256": {"type": "string",
                                                       "pattern": "^[0-9a-f]{64}$"}},
                              "additionalProperties": False}]})
        self.assertEqual(schema["properties"]["admission"]["properties"]["real_level0_verified"],
                         {"const": False})

    def test_evaluate_passes_semantics_through(self) -> None:
        # the accept path (evaluate) applies §4 exactly like the materialise gate
        result = evidence.evaluate(
            ticket=T2, repository="fixture/repo", issue=3, ticket_short_name="c1-cli",
            head="c" * 40,
            pr={"number": 9, "url": "https://github.com/fixture/repo/pull/9",
                "state": "OPEN", "headRefName": "agent/c1-cli", "headRefOid": "c" * 40,
                "baseRefName": "main", "closingIssuesReferences": [{"number": 3}]},
            check_runs=[{"name": "unit", "status": "completed", "conclusion": "success",
                         "head_sha": "c" * 40}],
            reviews=[{"state": "APPROVED", "author": "operator", "commit_id": "c" * 40}],
            operator="operator", accept=None, predecessors=[_rec(T1)],
            is_ancestor=lambda _sha: False,
            semantics="logical", live=_live_ok, accepts={T1: {"sha": "a" * 40}})
        self.assertTrue(result.ok, result.as_dict())
        self.assertEqual(result.checks["predecessor"]["semantics"], "logical")
        refused = evidence.evaluate(
            ticket=T2, repository="fixture/repo", issue=3, ticket_short_name="c1-cli",
            head="c" * 40,
            pr={"number": 9, "url": "https://github.com/fixture/repo/pull/9",
                "state": "OPEN", "headRefName": "agent/c1-cli", "headRefOid": "c" * 40,
                "baseRefName": "main", "closingIssuesReferences": [{"number": 3}]},
            check_runs=[{"name": "unit", "status": "completed", "conclusion": "success",
                         "head_sha": "c" * 40}],
            reviews=[{"state": "APPROVED", "author": "operator", "commit_id": "c" * 40}],
            operator="operator", accept=None, predecessors=[_rec(T1)],
            is_ancestor=lambda _sha: False,
            semantics="logical", live=lambda _record: None,
            accepts={T1: {"sha": "a" * 40}})
        self.assertEqual(refused.reason, states.R_PREDECESSOR_PR_NOT_OPEN)
        # structural default is untouched for legacy callers
        legacy_call = evidence.evaluate(
            ticket=T2, repository="fixture/repo", issue=3, ticket_short_name="c1-cli",
            head="c" * 40,
            pr={"number": 9, "url": "https://github.com/fixture/repo/pull/9",
                "state": "OPEN", "headRefName": "agent/c1-cli", "headRefOid": "c" * 40,
                "baseRefName": "main", "closingIssuesReferences": [{"number": 3}]},
            check_runs=[{"name": "unit", "status": "completed", "conclusion": "success",
                         "head_sha": "c" * 40}],
            reviews=[{"state": "APPROVED", "author": "operator", "commit_id": "c" * 40}],
            operator="operator", accept=None, predecessors=[_rec(T1)],
            is_ancestor=lambda _sha: False)
        self.assertEqual(legacy_call.reason, states.R_PREDECESSOR_NOT_MERGED)


if __name__ == "__main__":
    unittest.main()
