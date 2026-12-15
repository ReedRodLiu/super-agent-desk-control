#!/usr/bin/env python3
"""SPEC-R5 §2: the real init chain consumes a verified round authorization.

The first real M4-C1 pilot stopped here: ``coordination admit`` proved the round
authorization, and ``goal init --admission real-act`` then asked the formal Level-0
policy about the same repository and was refused with ``REPOSITORY_NOT_ALLOWED``.
The fixture-admitted lane never noticed, because a labelled fixture project record
carries its own ``planning_admission`` and never reaches the policy.

These tests drive the real entry point (``goal.init`` -> ``plan.validate`` ->
``plan.intake_for`` -> frozen Matt Bridge -> ``run_admission`` -> Portfolio policy)
with a project record that has *no* planning admission, so the policy answer is
the real one. The fix is the narrow overlay: a verified round authorization may
replace the Level-0 repository allowlist for exactly the repository it names, and
nothing else. Every project fact the intake checks must still refuse.
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

import harness
from test_r4_round_admission import Base, ENVIRONMENT, REPOSITORY_ID

from goal_coordinator import goal as G
from goal_coordinator import plan as plan_mod
from goal_coordinator import round_admission as round_mod
from goal_coordinator import states
from goal_coordinator.util import sha256_text


class _View:
    """The three facts a round authorization binds, computed without running intake."""

    def __init__(self, data):
        self.goal = data["goal"]
        self.sha256 = data["sha256"]
        self.boundary = data["boundary"]
        self.repository = data["repository"]
        self.project_id = data["project_id"]


class NoPlanningAdmission(Base):
    """A project record whose only defect is the formal policy's repository allowlist."""

    def accept_init(self, scenario, *, project=None, **over):
        # The base helper validates the plan to compute the bindings; this project is
        # refused by the policy before the overlay exists, so use the pure preview.
        auth = self.signed(scenario, self.payload(self.policy_view(), **over))
        return auth, self.real_init(scenario, auth, project=project)

    def policy_view(self) -> _View:
        return _View(plan_mod.preview(str(harness.PLAN)))

    def project_without_planning_admission(self, **over):
        record = json.loads(harness.PROJECT_ADMITTED.read_text(encoding="utf-8"))
        record.setdefault("environment", {"id": ENVIRONMENT})
        record.setdefault("repository_id", REPOSITORY_ID)
        record.pop("planning_admission", None)
        record.pop("planning_fixture", None)
        record.update(over)
        path = self.tmp / "project-policy-only.json"
        path.write_text(json.dumps(record, indent=2), encoding="utf-8")
        return path

    def test_the_only_intake_refusal_is_the_policy_allowlist(self) -> None:
        project = self.project_without_planning_admission()
        with self.assertRaises(plan_mod.PlanError) as caught:
            plan_mod.validate(str(harness.PLAN), project_json=str(project),
                              repo_path=str(harness.FIXTURE_REPO),
                              existing_issues=str(harness.EXISTING_ISSUES))
        self.assertEqual(caught.exception.reason, states.R_PLAN_INVALID)
        self.assertEqual(sorted(caught.exception.errors), ["REPOSITORY_NOT_ALLOWED"])

    def test_a_verified_round_authorization_opens_the_ledger(self) -> None:
        project = self.project_without_planning_admission()
        scenario = self.scenario("r5-open")
        _, result = self.accept_init(scenario, project=project)
        document = result.document
        self.assertEqual(document["state"], states.PLANNED)
        self.assertEqual(document["admission"]["mode"], "real-act")
        self.assertFalse(document["admission"]["real_level0_verified"])
        self.assertTrue(document["admission"]["evidence"]["provenance"]["admission_sha256"])
        self.assertEqual(sorted(document["admission"]["evidence"]["bindings"]),
                         ["boundary_sha256", "environment", "goal_text_sha256", "plan_sha256",
                          "project_id", "repository", "repository_id"])
        self.assertTrue(document["plan"]["validation"]["ok"])
        self.assertEqual(document["plan"]["validation"]["errors"], [])
        self.assertTrue((scenario.world.runtime / "goals" / result.document["goal_id"] / "goal.json").is_file())

    def test_a_logical_plan_keeps_its_semantics_through_init_and_authorize(self) -> None:
        """The plan's dependency semantics must survive into the envelope.

        Found by the R5 isolated chain: init recorded bounds built from defaults, so a
        plan that declares ``logical`` was authorized with ``structural`` bounds and the
        envelope's own consistency check refused the mismatch. A logical plan also needs
        ``merge_method: none`` (no merge happens), which authorize must take from its
        explicit bounds input and then record in the ledger.
        """
        raw = json.loads(harness.PLAN.read_text(encoding="utf-8"))
        raw["dependency_semantics"] = "logical"
        plan_path = self.tmp / "plan-logical.json"
        plan_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        view = _View(plan_mod.preview(str(plan_path)))
        project = self.project_without_planning_admission()
        scenario = self.scenario("r5-logical")
        auth = self.signed(scenario, self.payload(view))
        result = G.init(runtime=scenario.world.runtime, plan_path=str(plan_path),
                        project_json=str(project), repo_path=str(harness.FIXTURE_REPO),
                        existing_issues=str(harness.EXISTING_ISSUES), admission_mode="real-act",
                        admission=auth, public_key_text=G.public_key_pem(scenario.world.public_key))
        scenario.ledger = result.ledger
        scenario.goal_id = result.document["goal_id"]
        scenario.plan = result.plan
        self.assertEqual(result.document["bounds"]["dependency_semantics"], "logical")

        created = scenario.create_issues()
        # M3: a round-shaped artifact is allowed through init (historical artifacts stay
        # readable) but it can never authorize execution — the merged goal
        # authorization is the only thing that can. This is the boundary the operator
        # asked for: the compatibility layer is not a second production entry point.
        with self.assertRaises(G.GoalError) as refused:
            G.authorize(
                runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                governance=scenario.governance(), github=scenario.world.github,
                                issues_creator=lambda _document: [
                    {"number": row["number"], "title": row["title"], "body": row["body"],
                     "author": row["author"]} for row in created],
                operator=scenario.world.operator, ttl_minutes=120)
        self.assertEqual(refused.exception.reason, states.R_ADMISSION_DENIED)
        self.assertIn("no signed goal authorization", str(refused.exception))
        document = scenario.ledger.read()
        self.assertEqual(document["state"], states.PLANNED)
        document = scenario.ledger.read()
        self.assertEqual(document["bounds"]["dependency_semantics"], "logical")
        self.assertEqual(document["bounds"]["merge_method"], "none")

    def test_the_overlay_is_recorded_as_what_it_is(self) -> None:
        project = self.project_without_planning_admission()
        scenario = self.scenario("r5-recorded")
        auth, result = self.accept_init(scenario, project=project)
        evidence = result.document["admission"]["evidence"]
        self.assertEqual(evidence["authorization"]["kind"], round_mod.ROUND_AUTHORIZATION_KIND)
        self.assertEqual(evidence["authorization"]["authorization_id"], auth["authorization_id"])
        self.assertIn("round-scoped signed authorization", result.document["admission"]["statement"])
        self.assertIn("real_level0_verified stays false", result.document["admission"]["statement"])

    def test_the_overlay_does_not_widen_the_goals_repository(self) -> None:
        project = self.project_without_planning_admission()
        scenario = self.scenario("r5-wrong-repo")
        view = self.policy_view()
        other = self.payload(view, repository="ReedRodLiu/super-agent-desk-control",
                             repository_id=999)
        auth = self.signed(scenario, other)
        error = self.expect_refused(lambda: self.real_init(scenario, auth, project=project))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("ROUND_REPO_MISMATCH", self.codes(error))
        self.assert_no_ledger(scenario)

    # -- the project facts the overlay must never paper over ------------------------------------------------

    def test_waiting_project_still_refuses(self) -> None:
        project = self.project_without_planning_admission(
            states={"portfolio": "WAITING", "portfolio_valid": True})
        scenario = self.scenario("r5-waiting")
        view = self.policy_view()
        auth = self.signed(scenario, self.payload(view))
        with self.assertRaises(plan_mod.PlanError) as caught:
            self.real_init(scenario, auth, project=project)
        self.assertEqual(caught.exception.reason, states.R_PLAN_INVALID)
        self.assertIn("PROJECT_STATE_WAITING", caught.exception.errors)
        self.assert_no_ledger(scenario)

    def test_inaccessible_workspace_still_refuses(self) -> None:
        project = self.project_without_planning_admission(
            workspace={"access": "NOT_ACCESSIBLE"})
        scenario = self.scenario("r5-workspace")
        view = self.policy_view()
        auth = self.signed(scenario, self.payload(view))
        with self.assertRaises(plan_mod.PlanError) as caught:
            self.real_init(scenario, auth, project=project)
        self.assertIn("PROJECT_WORKSPACE_NOT_ACCESSIBLE", caught.exception.errors)
        self.assert_no_ledger(scenario)

    def test_another_projects_record_still_refuses(self) -> None:
        project = self.project_without_planning_admission(
            canonical_repository="ReedRodLiu/super-agent-desk-control")
        scenario = self.scenario("r5-other-repo")
        view = self.policy_view()
        auth = self.signed(scenario, self.payload(view))
        with self.assertRaises(plan_mod.PlanError) as caught:
            self.real_init(scenario, auth, project=project)
        self.assertIn("PROJECT_REPOSITORY_MISMATCH", caught.exception.errors)
        self.assert_no_ledger(scenario)

    # -- the two-pass guard --------------------------------------------------------------------------------

    def test_a_plan_swapped_between_the_two_passes_is_refused(self) -> None:
        project = self.project_without_planning_admission()
        scenario = self.scenario("r5-swap")
        view = self.policy_view()
        auth = self.signed(scenario, self.payload(view))
        real = plan_mod.validate

        def validate_then_change_sha(*args, **kwargs):
            result = real(*args, **kwargs)
            result.sha256 = "f" * 64
            return result

        with mock.patch.object(G.plan_mod, "validate", side_effect=validate_then_change_sha):
            error = self.expect_refused(lambda: self.real_init(scenario, auth, project=project))
        self.assertEqual(error.reason, states.R_PLAN_INVALID)
        self.assertIn("changed between", error.detail)
        self.assert_no_ledger(scenario)

    def test_an_overlay_without_provenance_is_refused(self) -> None:
        project = self.project_without_planning_admission()
        overlay = {"kind": "round-authorization", "allowed": True,
                   "repository": "example-org/example-pilot-b"}
        with self.assertRaises(plan_mod.PlanError) as caught:
            plan_mod.validate(str(harness.PLAN), project_json=str(project),
                              repo_path=str(harness.FIXTURE_REPO),
                              existing_issues=str(harness.EXISTING_ISSUES),
                              admission_overlay=overlay)
        self.assertEqual(caught.exception.reason, states.R_ADMISSION_DENIED)
        self.assertIn("not a verified admission", caught.exception.detail)

    def test_an_overlay_for_another_repository_is_refused(self) -> None:
        project = self.project_without_planning_admission()
        overlay = {"kind": "round-authorization", "allowed": True,
                   "repository": "ReedRodLiu/super-agent-desk-control",
                   "authorization_id": "x", "admission_sha256": "a" * 64}
        with self.assertRaises(plan_mod.PlanError) as caught:
            plan_mod.validate(str(harness.PLAN), project_json=str(project),
                              repo_path=str(harness.FIXTURE_REPO),
                              existing_issues=str(harness.EXISTING_ISSUES),
                              admission_overlay=overlay)
        self.assertEqual(caught.exception.reason, states.R_ADMISSION_DENIED)
        self.assertIn("another repository", caught.exception.detail)

    def test_a_revoked_authorization_leaves_the_policy_refusal(self) -> None:
        project = self.project_without_planning_admission()
        scenario = self.scenario("r5-revoked")
        view = self.policy_view()
        auth = self.signed(scenario, self.payload(view))
        revocations = self.tmp / "revocations.jsonl"
        revocations.write_text(json.dumps({
            "authorization_id": auth["authorization_id"], "revoked_at": "2026-11-13T00:00:00Z",
            "reason": "test"}) + "\n", encoding="utf-8")
        error = self.expect_refused(lambda: self.real_init(
            scenario, auth, project=project, revocations=str(revocations)))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("ROUND_AUTH_REVOKED", self.codes(error))
        self.assert_no_ledger(scenario)


class FixtureLaneUnchanged(Base):
    def test_fixture_admitted_still_refuses_the_policy_only_project(self) -> None:
        project = NoPlanningAdmission.project_without_planning_admission(self)
        with self.assertRaises(plan_mod.PlanError) as caught:
            G.init(runtime=self.tmp / "fixture-runtime", plan_path=str(harness.PLAN),
                   project_json=str(project), repo_path=str(harness.FIXTURE_REPO),
                   existing_issues=str(harness.EXISTING_ISSUES),
                   admission_mode="fixture-admitted")
        self.assertEqual(caught.exception.reason, states.R_PLAN_INVALID)
        self.assertIn("REPOSITORY_NOT_ALLOWED", caught.exception.errors)

    def test_real_act_without_an_authorization_is_refused_before_the_plan(self) -> None:
        project = NoPlanningAdmission.project_without_planning_admission(self)
        error = self.expect_refused(lambda: G.init(
            runtime=self.tmp / "no-auth-runtime", plan_path=str(harness.PLAN),
            project_json=str(project), repo_path=str(harness.FIXTURE_REPO),
            existing_issues=str(harness.EXISTING_ISSUES), admission_mode="real-act",
            admission={"allowed": True, "human": True, "real_level0_verified": True},
            public_key_text="-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----"))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("signed goal authorization", error.detail)


if __name__ == "__main__":
    unittest.main()
