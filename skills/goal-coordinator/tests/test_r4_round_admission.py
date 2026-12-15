#!/usr/bin/env python3
"""SPEC-GAP-2 §3 from the goal-coordinator side: round-admission consumption.

Every refusal here goes through a real entry point — ``goal.init``,
``goal.authorize``, ``goal.resume``, the run-lane re-verification
(``goal.reverify_real_admission``, the exact call ``goal run`` makes at
scripts/goal.py:321), ``runner.tick`` — plus two subprocess CLI cases in the
``test_cli.py`` convention. Nothing here opens a real store, GitHub, or key:
throwaway ed25519 keypairs live in the test tmp dir only.

Coverage map (spec §3 item -> test):
  unsigned/forged JSON refused at init real-act ......... InitRefusals.test_unsigned_*
                                                        + test_self_reported_allowed_dict_*
  wrong signature ...................................... test_signature_from_another_key_*
  expired ............................................... test_expired_*
  revoked (revocation JSONL) ............................ test_revoked_* and the
                                                        authorize/resume revocation tests
  plan-hash mismatch .................................... test_plan_hash_mismatch_*
  boundary-hash mismatch ................................ test_boundary_hash_mismatch_*
  wrong repo / repository_id / environment .............. test_wrong_repository*, test_wrong_environment_*
  max_tickets 3 refused ................................. test_max_tickets_three_*
  dispatch without per-Issue Tier-2 fails even with a
  valid round auth ...................................... LaterBoundaries.test_dispatch_without_tier2_*
  replay of a consumed authorization .................... ConsumedOnce.test_consumed_authorization_*
                                                        + the CLI replay case
  fixture-admitted init unchanged (wording regression) ... FixtureRegression.*
  positive control: signed round auth through the real
  chain records provenance + real_level0_verified=false .. RoundAdmissionPositives.*
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))

import harness  # noqa: E402
from harness import Scenario  # noqa: E402
from goal_coordinator import goal as G, plan as plan_mod, round_admission, signing, states  # noqa: E402
from goal_coordinator.bounds import build_bounds  # noqa: E402
from goal_coordinator.approval_contract import public_key_pem  # noqa: E402
from goal_coordinator import goal_authorization as GA  # noqa: E402
from goal_coordinator.util import sha256_text  # noqa: E402

BIN = HERE.parents[1] / "bin" / "goal"

ACTIONS = {"issue_create": True, "pr_create": True, "branch_push": True,
           "merge": False, "memory_write": False, "third_repo": False,
           "third_issue": False, "unattended": False}
ENVIRONMENT = "example-environment"
REPOSITORY_ID = 990001


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_cli(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(BIN), *args], capture_output=True, text=True, timeout=180,
                          env={**__import__("os").environ, **(env or {})})


class Base(unittest.TestCase):
    """One isolated fixture world per test; the operator keypair is the world's."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="m4c1-r4admit-"))
        self.now = datetime.now(timezone.utc)
        self.scenarios: list[Scenario] = []

    def tearDown(self) -> None:
        for scenario in self.scenarios:
            try:
                scenario.teardown()
            except Exception:  # noqa: BLE001 - teardown never masks a failure
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    # -- worlds and plans ---------------------------------------------------------------------------------------

    def scenario(self, name: str) -> Scenario:
        scenario = Scenario(root=self.tmp / name)
        self.scenarios.append(scenario)
        return scenario

    def plan_view(self, project: Path | None = None) -> plan_mod.PlanView:
        return plan_mod.validate(str(harness.PLAN),
                                 project_json=str(project or harness.PROJECT_ADMITTED),
                                 repo_path=str(harness.FIXTURE_REPO),
                                 existing_issues=str(harness.EXISTING_ISSUES))

    def extended_project(self, **fields: Any) -> Path:
        """A labelled copy of the fixture project record that carries the live
        Portfolio facts §2.1 binds against (environment, repository id)."""
        record = json.loads(harness.PROJECT_ADMITTED.read_text(encoding="utf-8"))
        record.update(fields)
        path = self.tmp / "project-with-facts.json"
        path.write_text(json.dumps(record, indent=2), encoding="utf-8")
        return path

    # -- authorizations ------------------------------------------------------------------------------------------

    def payload(self, view: plan_mod.PlanView, **over: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "version": 1, "kind": round_admission.ROUND_AUTHORIZATION_KIND,
            "authorization_id": str(uuid.uuid4()),
            "nonce": "r4goal" + uuid.uuid4().hex[:20],
            "operator": "operator", "scope": round_admission.ROUND_AUTHORIZATION_SCOPE,
            "goal_text_sha256": sha256_text(view.goal), "plan_sha256": view.sha256,
            "boundary_sha256": view.boundary["sha256"],
            "repository": view.repository, "repository_id": REPOSITORY_ID,
            "project_id": view.project_id, "environment": ENVIRONMENT,
            "max_tickets": 2, "actions": dict(ACTIONS),
            "issued_at": _iso(self.now - timedelta(seconds=60)),
            "expires_at": _iso(self.now + timedelta(seconds=3600)),
        }
        for key, value in over.items():
            if value is None:
                payload.pop(key, None)
            else:
                payload[key] = value
        return payload

    def signed(self, scenario: Scenario, payload: dict[str, Any], *,
               private_key: Path | None = None) -> dict[str, Any]:
        return signing.sign_round_authorization(payload, private_key or scenario.world.private_key)

    # -- the real entry points ------------------------------------------------------------------------------------

    def real_init(self, scenario: Scenario, admission: Any, *, project: Path | None = None,
                  public_key_text: str | None = None, revocations: str | None = None,
                  goal_id: str | None = None) -> G.InitResult:
        result = G.init(runtime=scenario.world.runtime, plan_path=str(harness.PLAN),
                        project_json=str(project or harness.PROJECT_ADMITTED),
                        repo_path=str(harness.FIXTURE_REPO),
                        existing_issues=str(harness.EXISTING_ISSUES),
                        admission_mode="real-act", admission=admission,
                        public_key_text=public_key_text if public_key_text is not None
                        else public_key_pem(scenario.world.public_key),
                        revocations_path=revocations, goal_id=goal_id)
        scenario.ledger = result.ledger
        scenario.goal_id = result.document["goal_id"]
        scenario.plan = result.plan
        return result

    def accept_init(self, scenario: Scenario, *, project: Path | None = None,
                    **over: Any) -> tuple[dict[str, Any], G.InitResult]:
        # `project` is an INIT-side fact only: it must never leak into the signed
        # payload (a Path there is not JSON-serializable and would fake a binding).
        view = self.plan_view(project)
        auth = self.signed(scenario, self.payload(view, **over))
        result = self.real_init(scenario, auth, project=project)
        return auth, result

    # -- the M3 lane: one signed goal authorization ---------------------------------------------------------------

    def goal_payload(self, scenario: Scenario, view: plan_mod.PlanView, **over: Any) -> dict[str, Any]:
        """The merged authorization, built from the PLAN alone.

        It must be signable before init (the operator signs first, the goal id follows
        from the signed bytes), so the manifest is derived from the plan's own issues —
        title, rendered body and dependency edges — exactly as init will record them.
        """
        rows = []
        for key in view.execution_order:
            issue = view.issue_by_id(key)
            rows.append({"key": key,
                         "title_sha256": sha256_text(str(issue.get("title") or "")),
                         "body_sha256": sha256_text(G._issue_body(issue)),
                         "blocked_by": [str(item) for item in (issue.get("blocked_by") or [])],
                         "files": [str(item) for item in (issue.get("files") or [])]})
        manifest = GA.manifest_of(
            execution_order=list(view.execution_order), issues=rows,
            dependency_semantics=view.dependency_semantics,
            merge_method="none" if view.dependency_semantics == "logical" else "merge-commit")
        payload: dict[str, Any] = {
            "version": GA.GOAL_AUTHORIZATION_VERSION, "kind": GA.GOAL_AUTHORIZATION_KIND,
            "scope": GA.GOAL_AUTHORIZATION_SCOPE,
            "authorization_id": str(uuid.uuid4()),
            "nonce": "r4m3" + uuid.uuid4().hex[:20],
            "operator": "operator",
            "goal_text_sha256": sha256_text(view.goal), "plan_sha256": view.sha256,
            "boundary_sha256": view.boundary["sha256"],
            "manifest_sha256": GA.manifest_sha256(manifest),
            "repository": view.repository, "repository_id": REPOSITORY_ID,
            "project_id": view.project_id, "environment": ENVIRONMENT,
            "execution_order": list(view.execution_order), "issue_numbers": {},
            "max_tickets": 2, "actions": dict(ACTIONS),
            "bounds": build_bounds(dependency_semantics=view.dependency_semantics,
                                   merge_method="none" if view.dependency_semantics == "logical"
                                   else "merge-commit"),
            "issued_at": _iso(self.now - timedelta(seconds=60)),
            "expires_at": _iso(self.now + timedelta(seconds=3600)),
            "execution_deadline_at": _iso(self.now + timedelta(seconds=7200)),
        }
        for key, value in over.items():
            if value is None:
                payload.pop(key, None)
            else:
                payload[key] = value
        return payload

    def goal_init(self, scenario: Scenario, **over: Any) -> tuple[dict[str, Any], G.InitResult]:
        view = self.plan_view()
        auth = signing.sign_goal_authorization(self.goal_payload(scenario, view, **over),
                                              scenario.world.private_key)
        result = self.real_init(scenario, auth)
        return auth, result

    def authorize_without_tier2_goal(self, scenario: Scenario) -> None:
        """The real authorize chain, stopped before the Tier-2 signature.

        M3 signs nothing at authorize: the authorization was signed by the operator
        before init, and authorize only re-verifies it against the ledger.
        """
        created = scenario.create_issues()
        G.authorize(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                    governance=scenario.governance(), github=scenario.world.github,
                    issues_creator=lambda _document: [
                        {"number": row["number"], "title": row["title"],
                         "body": row["body"], "author": row["author"]} for row in created],
                    operator=scenario.world.operator, ttl_minutes=120)

    # -- assertions -----------------------------------------------------------------------------------------------

    def assert_refused(self, code: str | None = None, *, detail: str | None = None) -> G.GoalError:
        """Exit helper: raises inside assertRaises context; call via expect_refused."""
        raise NotImplementedError

    def expect_refused(self, thunk) -> G.GoalError:
        with self.assertRaises(G.GoalError) as caught:
            thunk()
        return caught.exception

    def codes(self, error: G.GoalError) -> list[str]:
        return [str(item.get("code")) for item in (error.extra or {}).get("reasons") or []]

    def assert_no_ledger(self, scenario: Scenario) -> None:
        root = Path(scenario.world.runtime) / "goals"
        self.assertFalse(root.is_dir() and list(root.glob("*/goal.json")),
                         "a refused init must not leave a goal ledger behind")


class InitRefusals(Base):
    """§2.3.2 / §3: init real-act trusts nothing the caller asserts."""

    def test_self_reported_allowed_dict_is_not_admission(self) -> None:
        scenario = self.scenario("self-report")
        fake = {"allowed": True, "human": True, "authorized": True,
                "writes_authorized": True, "real_level0_verified": True,
                "source": "operator says so"}
        error = self.expect_refused(
            lambda: self.real_init(scenario, fake))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("proves nothing", error.detail)
        self.assert_no_ledger(scenario)

    def test_unsigned_and_forged_signatures_refused(self) -> None:
        scenario = self.scenario("unsigned")
        view = self.plan_view()
        unsigned = self.payload(view)
        unsigned.pop("signature", None)
        error = self.expect_refused(lambda: self.real_init(scenario, unsigned))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("ROUND_AUTH_MALFORMED", self.codes(error))
        forged = self.signed(scenario, self.payload(view))
        forged["signature"] = "AAAA" + forged["signature"][4:]
        error = self.expect_refused(lambda: self.real_init(scenario, forged))
        self.assertIn("ROUND_AUTH_SIGNATURE_INVALID", self.codes(error))
        self.assert_no_ledger(scenario)

    def test_signature_from_another_key_refused(self) -> None:
        scenario = self.scenario("wrong-key")
        other_priv = self.tmp / "other-private.pem"
        other_pub = self.tmp / "other-public.pem"
        signing.generate_keypair(other_priv, other_pub)
        auth = self.signed(scenario, self.payload(self.plan_view()), private_key=other_priv)
        error = self.expect_refused(lambda: self.real_init(scenario, auth))
        self.assertIn("ROUND_AUTH_SIGNATURE_INVALID", self.codes(error))
        self.assert_no_ledger(scenario)

    def test_expired_authorization_refused(self) -> None:
        scenario = self.scenario("expired")
        view = self.plan_view()
        auth = self.signed(scenario, self.payload(
            view, issued_at=_iso(self.now - timedelta(hours=3)),
            expires_at=_iso(self.now - timedelta(seconds=30))))
        error = self.expect_refused(lambda: self.real_init(scenario, auth))
        self.assertIn("ROUND_AUTH_EXPIRED", self.codes(error))
        self.assert_no_ledger(scenario)

    def test_revoked_authorization_refused(self) -> None:
        scenario = self.scenario("revoked")
        view = self.plan_view()
        auth = self.signed(scenario, self.payload(view))
        revocations = self.tmp / "revocations.jsonl"
        revocations.write_text(json.dumps({"authorization_id": auth["authorization_id"],
                                           "by": "operator"}) + "\n", encoding="utf-8")
        error = self.expect_refused(
            lambda: self.real_init(scenario, auth, revocations=str(revocations)))
        self.assertIn("ROUND_AUTH_REVOKED", self.codes(error))
        self.assert_no_ledger(scenario)

    def test_plan_hash_mismatch_refused(self) -> None:
        scenario = self.scenario("plan-hash")
        auth = self.signed(scenario, self.payload(self.plan_view(), plan_sha256="f" * 64))
        error = self.expect_refused(lambda: self.real_init(scenario, auth))
        self.assertIn(round_admission.ROUND_HASH_MISMATCH, self.codes(error))
        self.assert_no_ledger(scenario)

    def test_boundary_hash_mismatch_refused(self) -> None:
        scenario = self.scenario("boundary-hash")
        auth = self.signed(scenario, self.payload(self.plan_view(), boundary_sha256="e" * 64))
        error = self.expect_refused(lambda: self.real_init(scenario, auth))
        self.assertIn(round_admission.ROUND_HASH_MISMATCH, self.codes(error))
        self.assert_no_ledger(scenario)

    def test_goal_text_hash_mismatch_refused(self) -> None:
        scenario = self.scenario("goal-hash")
        auth = self.signed(scenario, self.payload(self.plan_view(), goal_text_sha256="d" * 64))
        error = self.expect_refused(lambda: self.real_init(scenario, auth))
        self.assertIn(round_admission.ROUND_HASH_MISMATCH, self.codes(error))
        self.assert_no_ledger(scenario)

    def test_wrong_repository_refused(self) -> None:
        scenario = self.scenario("wrong-repo")
        auth = self.signed(scenario, self.payload(self.plan_view(),
                                                  repository="ReedRodLiu/some-other-repo"))
        error = self.expect_refused(lambda: self.real_init(scenario, auth))
        self.assertIn("ROUND_REPO_MISMATCH", self.codes(error))
        self.assert_no_ledger(scenario)

    def test_wrong_project_refused(self) -> None:
        scenario = self.scenario("wrong-project")
        auth = self.signed(scenario, self.payload(self.plan_view(), project_id="someone-elses-project"))
        error = self.expect_refused(lambda: self.real_init(scenario, auth))
        self.assertIn("ROUND_PROJECT_MISMATCH", self.codes(error))
        self.assert_no_ledger(scenario)

    def test_wrong_repository_id_refused(self) -> None:
        scenario = self.scenario("wrong-repo-id")
        project = self.extended_project(environment={"id": ENVIRONMENT}, repository_id=REPOSITORY_ID)
        view = self.plan_view(project)
        auth = self.signed(scenario, self.payload(view, repository_id=REPOSITORY_ID + 1))
        error = self.expect_refused(lambda: self.real_init(scenario, auth, project=project))
        self.assertIn("ROUND_REPO_ID_MISMATCH", self.codes(error))
        self.assert_no_ledger(scenario)

    def test_wrong_environment_refused(self) -> None:
        scenario = self.scenario("wrong-env")
        project = self.extended_project(environment={"id": ENVIRONMENT}, repository_id=REPOSITORY_ID)
        view = self.plan_view(project)
        auth = self.signed(scenario, self.payload(view, environment="Strangers-Mac"))
        error = self.expect_refused(lambda: self.real_init(scenario, auth, project=project))
        self.assertIn("ROUND_ENVIRONMENT_MISMATCH", self.codes(error))
        self.assert_no_ledger(scenario)

    def test_max_tickets_three_refused(self) -> None:
        scenario = self.scenario("three-tickets")
        auth = self.signed(scenario, self.payload(self.plan_view(), max_tickets=3))
        error = self.expect_refused(lambda: self.real_init(scenario, auth))
        self.assertIn("ROUND_AUTH_TICKET_LIMIT", self.codes(error))
        self.assert_no_ledger(scenario)

    def test_real_act_without_public_key_refused(self) -> None:
        scenario = self.scenario("no-key")
        auth = self.signed(scenario, self.payload(self.plan_view()))
        error = self.expect_refused(
            lambda: self.real_init(scenario, auth, public_key_text=None)
            if False else G.init(runtime=scenario.world.runtime, plan_path=str(harness.PLAN),
                                 project_json=str(harness.PROJECT_ADMITTED),
                                 repo_path=str(harness.FIXTURE_REPO),
                                 existing_issues=str(harness.EXISTING_ISSUES),
                                 admission_mode="real-act", admission=auth,
                                 public_key_text=None))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("public key required for real-act", error.detail)
        self.assert_no_ledger(scenario)

    def test_fixture_admission_cannot_launder_into_real_act(self) -> None:
        """§3: the same plan refuses a fixture-laundered attempt — the labelled
        synthetic fixture dict fed to real-act is still a self-report."""
        scenario = self.scenario("launder")
        error = self.expect_refused(
            lambda: self.real_init(scenario, dict(harness.ADMISSION)))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("proves nothing", error.detail)
        self.assert_no_ledger(scenario)


class RoundAdmissionPositives(Base):
    """§3 positive control: the real chain records verification provenance."""

    def test_valid_signed_authorization_opens_the_goal_with_provenance(self) -> None:
        scenario = self.scenario("positive")
        auth, result = self.accept_init(scenario)
        admission = result.document["admission"]
        self.assertEqual(admission["mode"], "real-act")
        self.assertTrue(admission["ok"])
        self.assertEqual(admission["reasons"], [])
        self.assertFalse(admission["real_level0_verified"],
                         "real-act never claims a verified Level-0")
        sha = round_admission.admission_sha256(auth)
        statement = admission["statement"]
        self.assertIn("Level-0 READ_ONLY denies writes", statement)
        self.assertIn(f"admission_sha256 {sha}", statement)
        self.assertIn("same-UID advisory, not OS isolation", statement)
        provenance = admission["evidence"]["provenance"]
        self.assertEqual(provenance["verification"], "ed25519 operator-supplied-public-key")
        self.assertEqual(provenance["admission_sha256"], sha)
        self.assertEqual(provenance["authorization_id"], auth["authorization_id"])
        self.assertEqual(admission["evidence"]["authorization"], auth)

    def test_environment_and_repository_id_bindings_hold_on_the_real_chain(self) -> None:
        scenario = self.scenario("positive-facts")
        project = self.extended_project(environment={"id": ENVIRONMENT}, repository_id=REPOSITORY_ID)
        _, result = self.accept_init(scenario, project=project)
        provenance = result.document["admission"]["evidence"]["provenance"]
        self.assertEqual(provenance["environment"], ENVIRONMENT)
        self.assertEqual(provenance["repository_id"], REPOSITORY_ID)

    def test_consumed_authorization_cannot_open_a_second_goal(self) -> None:
        scenario = self.scenario("replay")
        auth, _ = self.accept_init(scenario)
        error = self.expect_refused(lambda: self.real_init(scenario, auth, goal_id="g-second"))
        self.assertEqual(error.reason, states.R_CROSS_GOAL)
        self.assertIn("already consumed", error.detail)


class LaterBoundaries(Base):
    """§2.3.3: authorize / run / resume re-verify expiry, revocation, binding."""

    def test_authorize_refused_after_revocation_before_any_issue_work(self) -> None:
        scenario = self.scenario("authz-revoked")
        self.accept_init(scenario)
        # The runtime-local log is what the CLI defaults to; §2.3.3 requires the
        # library lane to consult it too (fix d03d0ec).
        (Path(scenario.world.runtime) / "revocations.jsonl").write_text(
            json.dumps({"nonce": (scenario.ledger.read()["admission"]["evidence"]["provenance"])["nonce"]}) + "\n",
            encoding="utf-8")
        called: list[Any] = []

        def issues_creator(document):
            called.append(document)
            return []

        error = self.expect_refused(lambda: G.authorize(
            runtime=scenario.world.runtime, goal_id=scenario.goal_id,
            governance=scenario.governance(), github=scenario.world.github,
                issues_creator=issues_creator, operator=scenario.world.operator))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("ROUND_AUTH_REVOKED", self.codes(error))
        self.assertEqual(called, [], "revoked means NOTHING is created, not even Issues")
        self.assertEqual(scenario.ledger.read()["state"], states.PLANNED)

    def test_reverify_requires_a_revocation_source(self) -> None:
        """Review F-5b: a library call that names no revocation source must refuse.

        A revocation-blind re-verification would report "verified" for an authorization
        that was withdrawn; the CLI always passes one, and the library must not default
        to "no revocations exist".
        """
        scenario = self.scenario("reverify-no-source")
        _, result = self.accept_init(scenario)
        error = self.expect_refused(lambda: G.reverify_real_admission(
            result.document, public_key_text=public_key_pem(scenario.world.public_key)))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("revocation source", error.detail)

    def test_run_lane_reverifies_expiry(self) -> None:
        scenario = self.scenario("run-expired")
        _, result = self.accept_init(scenario)
        later = _iso(self.now + timedelta(hours=2))  # auth expires at now+1h
        with self.assertRaises(G.GoalError) as caught:
            G.reverify_real_admission(result.document,
                                      public_key_text=public_key_pem(scenario.world.public_key),
                                      now=later, runtime=scenario.world.runtime)
        self.assertEqual(caught.exception.reason, states.R_ADMISSION_DENIED)
        self.assertIn("ROUND_AUTH_EXPIRED", self.codes(caught.exception))

    def test_reverify_refused_after_revocation(self) -> None:
        """Review F-1/F-5: a missing signature WAITS, so there is no pause to resume
        from; revocation is still refused on the re-verify every execution boundary
        performs. M3 moved the object: the same signed bytes now serve the whole goal
        (goal authorization), so the revocation names it and the refusal says so."""
        scenario = self.scenario("resume-revoked")
        auth, _result = self.goal_init(scenario)
        self.authorize_without_tier2_goal(scenario)
        ticked = scenario.runner().tick()
        self.assertEqual(ticked.reason, states.R_APPROVAL_MISSING)
        self.assertEqual(scenario.ledger.read()["state"], states.AUTHORIZED,
                         "the hand-off waits instead of pausing the goal")
        (Path(scenario.world.runtime) / "revocations.jsonl").write_text(
            json.dumps({"authorization_id": auth["authorization_id"],
                        "nonce": auth["nonce"]}) + "\n", encoding="utf-8")
        error = self.expect_refused(lambda: G.reverify_real_admission(
            scenario.ledger.read(),
            public_key_text=public_key_pem(scenario.world.public_key),
            runtime=scenario.world.runtime))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("GOAL_AUTH_REVOKED", self.codes(error))

    def test_dispatch_without_tier2_signature_fails_despite_valid_authorization(self) -> None:
        """§3: the goal authorization opens the GOAL; only a per-Issue Tier-2
        signature dispatches work. Without it the runner waits and nothing arms."""
        scenario = self.scenario("no-tier2")
        auth, result = self.goal_init(scenario)
        self.authorize_without_tier2_goal(scenario)
        recorded = scenario.ledger.read()["goal_authorization"]
        self.assertEqual(recorded["document"]["authorization_id"], auth["authorization_id"])
        self.assertEqual(recorded["document"]["repository"], scenario.world.repository)
        self.assertEqual(recorded["goal_id"], scenario.goal_id)
        ticked = scenario.runner().tick()
        self.assertEqual(ticked.reason, states.R_APPROVAL_MISSING, ticked)
        document = scenario.ledger.read()
        # Review F-1: no signature yet is a WAIT (the goal stays signable), never a
        # pause that no CLI can leave. Nothing is dispatched either way.
        self.assertEqual(document["state"], states.AUTHORIZED)
        for key in document["order"]:
            self.assertEqual(harness.execution_state(document, key), "PLANNED",
                             "no ticket may dispatch without its own Tier-2 signature")

    def test_approve_refuses_after_revocation(self) -> None:
        """Review F-9: `approve` is an execution boundary too, so it re-verifies."""
        scenario = self.scenario("approve-revoked")
        auth, _result = self.goal_init(scenario)
        self.authorize_without_tier2_goal(scenario)
        (Path(scenario.world.runtime) / "revocations.jsonl").write_text(
            json.dumps({"authorization_id": auth["authorization_id"],
                        "nonce": auth["nonce"]}) + "\n", encoding="utf-8")

        def signer(**_kwargs):
            raise AssertionError("no signature may be minted from a revoked authorization")

        error = self.expect_refused(lambda: G.approve(
            runtime=scenario.world.runtime, goal_id=scenario.goal_id, key="c1-temp-convert",
            governance=scenario.governance(), signer=signer, operator=scenario.world.operator))
        # approve goes through the shared guard, which is in the LedgerError family
        # (importing `goal` there would put `runner` next to the signing key); the CLI
        # catches both families, and the reason carries the vendor-independent code.
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("GOAL_AUTH_REVOKED", self.codes(error))

    def test_reverify_binds_environment_from_init_time_facts(self) -> None:
        """Review F-5: environment/repository_id must not be read from the very
        authorization being verified (that comparison could never fail)."""
        scenario = self.scenario("bindings")
        project = self.extended_project(environment={"id": ENVIRONMENT},
                                        repository_id=REPOSITORY_ID)
        self.accept_init(scenario, project=project)
        document = scenario.ledger.read()
        bindings = document["admission"]["evidence"]["bindings"]
        self.assertEqual(bindings["environment"], ENVIRONMENT)
        self.assertEqual(bindings["repository_id"], REPOSITORY_ID)

        # a tampered PROVENANCE copy is cosmetic: the bindings still decide
        scenario.ledger.update(
            lambda doc: doc["admission"]["evidence"]["provenance"].update(
                {"environment": "Somewhere-Else"}),
            kind="test-tamper", data={"provenance": "environment"})
        G.reverify_real_admission(scenario.ledger.read(),
                                  public_key_text=public_key_pem(scenario.world.public_key),
                                  runtime=scenario.world.runtime)

        # a tampered BINDING is the real thing: refuse
        scenario.ledger.update(
            lambda doc: doc["admission"]["evidence"]["bindings"].update(
                {"environment": "Somewhere-Else"}),
            kind="test-tamper", data={"bindings": "environment"})
        error = self.expect_refused(lambda: G.reverify_real_admission(
            scenario.ledger.read(), public_key_text=public_key_pem(scenario.world.public_key),
            runtime=scenario.world.runtime))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("ROUND_ENVIRONMENT_MISMATCH", self.codes(error))


class FixtureRegression(Base):
    """§2.3.2: the fixture-admitted path is byte-for-byte the old synthetic block."""

    def test_fixture_admitted_init_statement_wording_unchanged(self) -> None:
        scenario = self.scenario("fixture-regression")
        result = scenario.init()  # the harness default: fixture-admitted
        admission = scenario.ledger.read()["admission"]
        self.assertEqual(admission["mode"], "fixture-admitted")
        self.assertTrue(admission["ok"])
        self.assertFalse(admission["real_level0_verified"])
        self.assertEqual(
            admission["statement"],
            "Fixture admission only. Real Level-0 admission: NOT YET VERIFIED FOR M4-C1. "
            "The real project remains WAITING/paused/READ_ONLY and the coordinator never "
            "relaxes the global Level-0 rule to obtain admission.")
        self.assertIn("isolated synthetic record", admission["evidence"]["source"],
                      "the fixture evidence must keep saying it is synthetic, not a real admission")


class CommandLine(Base):
    """The human CLI lane: subprocess through bin/goal, per test_cli.py convention."""

    def _init_args(self, scenario: Scenario) -> list[str]:
        # scripts/goal.py adds --runtime in _common() on the SUBCOMMAND parser:
        # the subcommand must come first (test_cli.py: run("init", "--runtime", ...)).
        return ["init", "--runtime", str(scenario.world.runtime),
                "--plan", str(harness.PLAN),
                "--project-json", str(harness.PROJECT_ADMITTED),
                "--repo-path", str(harness.FIXTURE_REPO),
                "--existing-issues", str(harness.EXISTING_ISSUES)]

    def test_cli_real_act_requires_public_key_and_refuses_self_report(self) -> None:
        scenario = self.scenario("cli-refusals")
        auth = self.signed(scenario, self.payload(self.plan_view()))
        auth_file = self.tmp / "authorization.json"
        auth_file.write_text(json.dumps(auth), encoding="utf-8")
        missing_key = run_cli(*self._init_args(scenario),
                              "--admission", "real-act", "--admission-json", str(auth_file))
        self.assertNotEqual(missing_key.returncode, 0)
        self.assertIn("public key required for real-act", missing_key.stdout + missing_key.stderr)
        self.assert_no_ledger(scenario)
        self_report = run_cli(*self._init_args(scenario), "--admission", "real-act",
                              "--public-key", str(scenario.world.public_key),
                              "--admission-json",
                              json.dumps({"allowed": True, "human": True, "real_level0_verified": True}))
        self.assertNotEqual(self_report.returncode, 0)
        self.assertIn("ADMISSION_DENIED", self_report.stdout + self_report.stderr)
        self.assert_no_ledger(scenario)

    def test_cli_consumes_signed_file_then_refuses_the_replay(self) -> None:
        scenario = self.scenario("cli-replay")
        auth = self.signed(scenario, self.payload(self.plan_view()))
        auth_file = self.tmp / "authorization.json"
        auth_file.write_text(json.dumps(auth), encoding="utf-8")
        first = run_cli(*self._init_args(scenario), "--admission", "real-act",
                        "--public-key", str(scenario.world.public_key),
                        "--admission-json", str(auth_file))
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        body = json.loads(first.stdout)
        self.assertEqual(body["admission"], "real-act")
        document = json.loads(
            (Path(scenario.world.runtime) / "goals" / body["goal_id"] / "goal.json")
            .read_text(encoding="utf-8"))
        self.assertEqual(document["admission"]["mode"], "real-act")
        self.assertEqual(document["admission"]["reasons"], [])
        self.assertFalse(document["admission"]["real_level0_verified"])
        self.assertIn("admission_sha256", document["admission"]["evidence"]["provenance"])
        second = run_cli(*self._init_args(scenario), "--admission", "real-act",
                         "--public-key", str(scenario.world.public_key),
                         "--admission-json", str(auth_file))
        self.assertNotEqual(second.returncode, 0)
        self.assertIn(states.R_CROSS_GOAL, second.stdout + second.stderr)


if __name__ == "__main__":
    unittest.main()
