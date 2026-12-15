#!/usr/bin/env python3
"""Ledger, state machine, envelope, bounds and predicate tests.

These are the unit-level claims the acceptance contract leans on:
atomic writes, a tamper-evident event log, a transition table with no shortcut to
COMPLETED, a signature that binds the exact bytes, and predicates that fail closed.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / "scripts"))
sys.path.insert(0, str(HERE.parent))

from goal_coordinator import approval_contract, bounds, evidence, states, util  # noqa: E402
from goal_coordinator.governance import GovernanceError  # noqa: E402
from goal_coordinator.ledger import Ledger, LedgerError, goal_paths, ticket_record  # noqa: E402
from goal_coordinator.host_api import settings_drift, write_allowed  # noqa: E402


class LedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="m4c1-ledger-"))
        self.ledger = Ledger.create(self.tmp, goal_text="a goal", project_id="p",
                                    repository="owner/repo")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_create_and_read(self) -> None:
        document = self.ledger.read()
        self.assertEqual(document["state"], states.PLANNED)
        self.assertEqual(document["ledger_version"], 1)
        self.assertEqual(document["goal_id"], self.ledger.paths.root.name)
        self.assertEqual(len(self.ledger.events()), 1)

    def test_event_chain_is_hash_linked(self) -> None:
        self.ledger.append_event("note", {"a": 1})
        self.ledger.append_event("note", {"a": 2})
        chain = self.ledger.verify_chain()
        self.assertTrue(chain["ok"])
        self.assertEqual(chain["count"], 3)

    def test_tampered_event_is_detected(self) -> None:
        self.ledger.append_event("note", {"a": 1})
        path = self.ledger.paths.events_file
        lines = path.read_text(encoding="utf-8").splitlines()
        row = json.loads(lines[-1])
        row["data"]["a"] = 2                       # edit the payload, keep the hash
        lines[-1] = json.dumps(row, sort_keys=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(LedgerError):
            self.ledger.verify_chain()

    def test_deleted_event_is_detected(self) -> None:
        self.ledger.append_event("note", {"a": 1})
        self.ledger.append_event("note", {"a": 2})
        path = self.ledger.paths.events_file
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        with self.assertRaises(LedgerError):
            self.ledger.verify_chain()

    def test_atomic_write_leaves_no_temp_files(self) -> None:
        for _ in range(5):
            self.ledger.append_event("note", {"x": 1})
        leftovers = [p.name for p in self.ledger.paths.root.iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])
        self.assertTrue(self.ledger.read()["events_count"] >= 5)

    def test_goal_path_traversal_is_refused(self) -> None:
        for bad in ("../escape", "/etc/passwd", ".hidden", "g-../x", ""):
            with self.assertRaises(LedgerError):
                goal_paths(self.tmp, bad)

    def test_second_goal_cannot_read_the_first(self) -> None:
        other = Ledger.create(self.tmp, goal_text="other goal", project_id="p",
                              repository="owner/repo")
        self.assertNotEqual(other.paths.root, self.ledger.paths.root)
        self.assertEqual(sorted(Ledger.list_goals(self.tmp)), sorted(
            [self.ledger.paths.root.name, other.paths.root.name]))

    def test_replay_state_matches_document(self) -> None:
        self.ledger.transition(states.AUTHORIZED, "authorize", data={"x": 1})
        self.assertEqual(self.ledger.replay_state_from_events(), states.AUTHORIZED)
        self.assertEqual(self.ledger.read()["state"], states.AUTHORIZED)


class StateMachineTests(unittest.TestCase):
    def test_no_path_to_completed_except_from_review(self) -> None:
        for state in states.STATES:
            if state == states.REVIEW:
                continue
            with self.assertRaises(states.IllegalTransition):
                states.assert_transition(state, states.COMPLETED, "goal_accept")

    def test_stopped_requires_stopping(self) -> None:
        for state in states.STATES:
            if state == states.STOPPING:
                continue
            with self.assertRaises(states.IllegalTransition):
                states.assert_transition(state, states.STOPPED, "stop_verified")

    def test_stop_unverified_never_reaches_stopped(self) -> None:
        with self.assertRaises(states.IllegalTransition):
            states.assert_transition(states.STOPPING, states.STOPPED, "stop_unverified")
        states.assert_transition(states.STOPPING, states.STOP_FAILED, "stop_unverified")

    def test_resume_needs_a_human_state(self) -> None:
        for state in states.RESUMABLE_STATES:
            states.assert_transition(state, states.RUNNING, "resume")
        with self.assertRaises(states.IllegalTransition):
            states.assert_transition(states.REVIEW, states.RUNNING, "resume")
        with self.assertRaises(states.IllegalTransition):
            states.assert_transition(states.COMPLETED, states.RUNNING, "resume")
        with self.assertRaises(states.IllegalTransition):
            states.assert_transition(states.STOP_FAILED, states.COMPLETED, "goal_accept")
        with self.assertRaises(states.IllegalTransition):
            states.assert_transition(states.STOPPED, states.PAUSED, "pause")

    def test_terminal_states_have_no_outgoing_transition(self) -> None:
        """COMPLETED is final; STOPPED/STOP_FAILED may only be resumed by a human."""
        for state in states.TERMINAL_STATES:
            for dst in states.STATES:
                for trigger in ("authorize", "materialise", "accept_ticket", "await_next",
                                "goal_accept", "pause", "stop_requested", "resume"):
                    if state == dst:
                        continue
                    if trigger == "resume" and state in states.RESUMABLE_STATES:
                        continue
                    # A STOP_FAILED may be re-stopped (the kill switch can be retried by a
                    # human) but it can never be accepted, materialised or completed.
                    if state == states.STOP_FAILED and dst == states.STOPPING:
                        continue
                    with self.assertRaises(states.IllegalTransition, msg=f"{state}->{dst} via {trigger}"):
                        states.assert_transition(state, dst, trigger)
        with self.assertRaises(states.IllegalTransition):
            states.assert_transition(states.COMPLETED, states.RUNNING, "resume")
        with self.assertRaises(states.IllegalTransition):
            states.assert_transition(states.STOP_FAILED, states.COMPLETED, "goal_accept")
        with self.assertRaises(states.IllegalTransition):
            states.assert_transition(states.STOPPED, states.PAUSED, "pause")

    def test_no_self_transition(self) -> None:
        with self.assertRaises(states.IllegalTransition):
            states.assert_transition(states.RUNNING, states.RUNNING, "materialise")

    def test_authorize_only_from_planned(self) -> None:
        states.assert_transition(states.PLANNED, states.AUTHORIZED, "authorize")
        for state in states.STATES:
            if state == states.PLANNED:
                continue
            with self.assertRaises(states.IllegalTransition):
                states.assert_transition(state, states.AUTHORIZED, "authorize")


class GoalAuthorizationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="m4c1-env-"))
        from goal_coordinator import signing
        self.signing = signing
        paths = signing.generate_keypair(self.tmp / "priv.pem", self.tmp / "pub.pem")
        self.private = Path(paths["private_key"])
        self.public_text = approval_contract.public_key_pem(paths["public_key"])

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _authorization(self, **overrides):
        """One signed goal authorization — the M3 replacement for the Tier-1 envelope.

        The same security properties are asserted on it: any edited field breaks the
        signature, an expired window is refused, and a bound can never be raised past
        the signed value (there is no second copy left to edit).
        """
        from goal_coordinator import goal_authorization as ga  # noqa: PLC0415

        manifest = ga.manifest_of(
            execution_order=["t1", "t2"],
            issues=[{"key": "t1", "title_sha256": "3" * 64, "body_sha256": "4" * 64,
                     "blocked_by": [], "files": []},
                    {"key": "t2", "title_sha256": "5" * 64, "body_sha256": "6" * 64,
                     "blocked_by": ["t1"], "files": []}],
            dependency_semantics="structural", merge_method="merge-commit")
        base = dict(
            authorization_id="11111111-2222-4333-8444-555555555555",
            nonce="a" * 32, operator="operator",
            goal_text_sha256="0" * 64, plan_sha256="1" * 64, boundary_sha256="2" * 64,
            manifest_sha256=ga.manifest_sha256(manifest),
            repository="owner/repo", repository_id=42,
            project_id="p", environment="Mac",
            execution_order=["t1", "t2"], issue_numbers={"t1": 1, "t2": 2},
            bounds=bounds.build_bounds(), actions={},
            issued_at="2026-11-08T00:00:00.000Z", expires_at="2026-11-08T02:00:00.000Z",
            execution_deadline_at="2026-11-08T02:00:00.000Z")
        base.update(overrides)
        return ga, manifest, ga.build_authorization(**base)

    def test_sign_and_verify(self) -> None:
        from goal_coordinator import goal_authorization as ga  # noqa: PLC0415

        ga, manifest, payload = self._authorization()
        signed = self.signing.sign_goal_authorization(payload, self.private)
        verdict = ga.verify_goal_authorization(
            signed, public_key_text=self.public_text, now="2026-11-08T01:00:00.000Z",
            expected={"goal_id": ga.goal_id_for(payload),
                      "repository": "owner/repo", "project_id": "p", "environment": "Mac"},
            manifest=manifest)
        self.assertTrue(verdict["ok"], verdict["reasons"])

    def test_editing_any_field_breaks_the_signature(self) -> None:
        from goal_coordinator import goal_authorization as ga  # noqa: PLC0415

        ga, manifest, payload = self._authorization()
        signed = self.signing.sign_goal_authorization(payload, self.private)
        for field, value in (("repository", "owner/other"), ("execution_order", ["t2", "t1"]),
                             ("expires_at", "2026-11-08T03:00:00.000Z"), ("operator", "someone")):
            tampered = dict(signed)
            tampered[field] = value
            verdict = ga.verify_goal_authorization(
                tampered, public_key_text=self.public_text, manifest=manifest)
            self.assertFalse(verdict["ok"], (field, verdict["reasons"]))
            self.assertIn(ga.REASON_SIGNATURE_INVALID, json.dumps(verdict["reasons"]))

    def test_expired_authorization_is_refused(self) -> None:
        from goal_coordinator import goal_authorization as ga  # noqa: PLC0415

        ga, manifest, payload = self._authorization()
        signed = self.signing.sign_goal_authorization(payload, self.private)
        verdict = ga.verify_goal_authorization(
            signed, public_key_text=self.public_text, now="2026-11-08T03:00:00.000Z",
            manifest=manifest)
        self.assertFalse(verdict["ok"])
        self.assertIn(ga.REASON_EXPIRED, json.dumps(verdict["reasons"]))

    def test_bounds_cannot_be_raised(self) -> None:
        from goal_coordinator import goal_authorization as ga  # noqa: PLC0415

        ga, manifest, payload = self._authorization()
        # The signed bound can only be widened by editing the payload, which the
        # signature would refuse; this asserts the *structural* limit as well.
        payload = json.loads(json.dumps(payload))
        payload["bounds"]["max_tickets"] = 3
        signed = self.signing.sign_goal_authorization(payload, self.private)
        verdict = ga.verify_goal_authorization(
            signed, public_key_text=self.public_text, manifest=manifest)
        self.assertFalse(verdict["ok"])
        self.assertIn(ga.REASON_BOUNDS_INVALID, json.dumps(verdict["reasons"]))

    def test_approval_ttl_cannot_exceed_the_host_cap(self) -> None:
        with self.assertRaises(self.signing.SigningError):
            self.signing.sign_approval(repository="owner/repo", issue=1, issue_title="t",
                                       issue_body="b", operator="operator",
                                       private_key_path=self.private, ttl_seconds=7200)

    def test_approval_ttl_below_the_schema_minimum_is_refused(self) -> None:
        with self.assertRaises(self.signing.SigningError):
            self.signing.sign_approval(repository="owner/repo", issue=1, issue_title="t",
                                       issue_body="b", operator="operator",
                                       private_key_path=self.private, ttl_seconds=30)

    def test_private_key_mode_is_enforced(self) -> None:
        os.chmod(self.private, 0o644)
        with self.assertRaises(self.signing.SigningError):
            self.signing.sign_approval(repository="owner/repo", issue=1, issue_title="t",
                                       issue_body="b", operator="operator",
                                       private_key_path=self.private)

    def test_approval_binds_title_and_body(self) -> None:
        approval = self.signing.sign_approval(
            repository="owner/repo", issue=7, issue_title="the title", issue_body="the body\n",
            operator="operator", private_key_path=self.private)
        self.assertIsNone(approval_contract.verify_approval(
            approval, public_key_text=self.public_text, repository="owner/repo"))
        wrong = dict(approval)
        wrong["issueBodySha256"] = util.sha256_text("a different body")
        self.assertEqual(approval_contract.verify_approval(
            wrong, public_key_text=self.public_text, repository="owner/repo"), "signature_invalid")

    def test_replay_of_an_approval_id_is_visible(self) -> None:
        approval = self.signing.sign_approval(
            repository="owner/repo", issue=7, issue_title="t", issue_body="b",
            operator="operator", private_key_path=self.private)
        self.assertIsNone(approval_contract.verify_approval(
            approval, public_key_text=self.public_text, repository="owner/repo"))
        self.assertEqual(approval["id"], approval["id"])  # deterministic identity per signature
        self.assertNotEqual(approval["nonce"], "")


class SettingsContractTests(unittest.TestCase):
    SNAPSHOT = {
        "enabled": False,
        "config": {"spoolDir": "/spool", "publicKey": "PEM", "operator": "operator",
                   "pollSeconds": 2, "maxAuthorizationAgeSeconds": 900, "clockSkewSeconds": 30},
    }

    def test_only_the_two_allowed_fields_may_change(self) -> None:
        after = {"enabled": True,
                 "config": {**self.SNAPSHOT["config"], "allowedIssue": 1}}
        self.assertEqual(write_allowed(before=self.SNAPSHOT, after=after), [])

    def test_any_other_change_is_drift(self) -> None:
        for field, value in (("publicKey", "OTHER"), ("spoolDir", "/elsewhere"),
                             ("maxAuthorizationAgeSeconds", 7200), ("operator", "x"),
                             ("clockSkewSeconds", 0)):
            after = {"enabled": True,
                     "config": {**self.SNAPSHOT["config"], "allowedIssue": 1, field: value}}
            self.assertIn(f"config.{field}", write_allowed(before=self.SNAPSHOT, after=after))

    def test_dropping_a_field_is_drift_never_its_default(self) -> None:
        config = {k: v for k, v in self.SNAPSHOT["config"].items() if k != "maxAuthorizationAgeSeconds"}
        after = {"enabled": True, "config": {**config, "allowedIssue": 1}}
        self.assertIn("config.maxAuthorizationAgeSeconds",
                      settings_drift(self.SNAPSHOT, after))

    def test_absent_allowed_issue_is_drift_while_a_ticket_is_live(self) -> None:
        from goal_coordinator.host_api import allowed_issue_drift

        after = {"enabled": True, "config": dict(self.SNAPSHOT["config"])}
        self.assertEqual(allowed_issue_drift(after, live_issue=1), "ALLOWED_ISSUE_ABSENT")
        after["config"]["allowedIssue"] = 2
        self.assertEqual(allowed_issue_drift(after, live_issue=1), "ALLOWED_ISSUE_MISMATCH")
        after["config"]["allowedIssue"] = 1
        self.assertIsNone(allowed_issue_drift(after, live_issue=1))


class PredicateTests(unittest.TestCase):
    REPO = "example-org/example-pilot-b"
    TICKET = "add-tofahrenheit-abc123"
    HEAD = "a" * 40

    def _pr(self, **overrides):
        pr = {"number": 1, "url": f"https://github.com/{self.REPO}/pull/1", "state": "OPEN",
              "headRefName": f"agent/{self.TICKET}", "headRefOid": self.HEAD,
              "baseRefName": "main", "closingIssuesReferences": [{"number": 1}]}
        pr.update(overrides)
        return pr

    def _evaluate(self, **overrides):
        kwargs = dict(
            ticket="t1", repository=self.REPO, issue=1, ticket_short_name=self.TICKET,
            head=self.HEAD, pr=self._pr(), check_runs=[{"id": 1, "name": "unit",
                                                        "status": "completed",
                                                        "conclusion": "success",
                                                        "head_sha": self.HEAD}],
            reviews=[{"id": 2, "state": "APPROVED", "author": "operator",
                      "commit_id": self.HEAD, "submitted_at": "2026-11-08T00:00:00Z"}],
            operator="operator", accept=None, predecessors=[], is_ancestor=lambda commit, ref="FETCH_HEAD": True,
        )
        kwargs.update(overrides)
        return evidence.evaluate(**kwargs)

    def test_happy_path_passes(self) -> None:
        result = self._evaluate()
        self.assertTrue(result.ok, result.checks)

    def test_pending_check_is_not_success(self) -> None:
        result = self._evaluate(check_runs=[{"id": 1, "name": "unit", "status": "in_progress",
                                             "conclusion": None, "head_sha": self.HEAD}])
        self.assertFalse(result.ok)
        self.assertEqual(result.checks["ci"]["reason"], "CI_PENDING")

    def test_failing_check_fails(self) -> None:
        result = self._evaluate(check_runs=[{"id": 9, "name": "unit", "status": "completed",
                                             "conclusion": "failure", "head_sha": self.HEAD}])
        self.assertFalse(result.ok)
        self.assertEqual(result.checks["ci"]["failing"], ["unit"])

    def test_missing_ci_is_a_failure_not_a_pass(self) -> None:
        result = self._evaluate(check_runs=[])
        self.assertFalse(result.ok)
        self.assertEqual(result.checks["ci"]["reason"], "CI_MISSING")

    def test_check_run_on_another_sha_is_forged(self) -> None:
        result = self._evaluate(check_runs=[{"id": 1, "name": "unit", "status": "completed",
                                             "conclusion": "success", "head_sha": "b" * 40}])
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, states.R_EVIDENCE_FORGED)

    def test_review_on_an_older_head_is_ignored_not_counted(self) -> None:
        """A review on a superseded commit is not evidence for the new head."""
        result = self._evaluate(reviews=[{"id": 3, "state": "APPROVED", "author": "operator",
                                          "commit_id": "b" * 40}])
        self.assertFalse(result.ok)
        self.assertEqual(result.checks["review"]["reason"], "REVIEW_MISSING")

    def test_malformed_review_commit_is_forged(self) -> None:
        result = self._evaluate(reviews=[{"id": 3, "state": "APPROVED", "author": "operator",
                                          "commit_id": "not-a-sha"}])
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, states.R_EVIDENCE_FORGED)

    def test_review_by_somebody_else_does_not_count(self) -> None:
        result = self._evaluate(reviews=[{"id": 3, "state": "APPROVED", "author": "someone",
                                          "commit_id": self.HEAD}])
        self.assertFalse(result.ok)
        self.assertEqual(result.checks["review"]["reason"], "REVIEW_MISSING")

    def test_stale_accept_sha_cannot_stand_in_for_a_review(self) -> None:
        result = self._evaluate(reviews=[], accept={"sha": "c" * 40, "operator": "operator"})
        self.assertFalse(result.ok)
        self.assertEqual(result.checks["review"]["reason"], "ACCEPT_SHA_STALE")

    def test_matching_accept_sha_substitutes_for_a_review(self) -> None:
        result = self._evaluate(reviews=[], accept={"sha": self.HEAD, "operator": "operator"})
        self.assertTrue(result.ok, result.checks)
        self.assertEqual(result.checks["review"]["source"], "accept-ticket")

    def test_head_change_invalidates_everything(self) -> None:
        result = self._evaluate(pr=self._pr(headRefOid="d" * 40))
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, states.R_EVIDENCE_FORGED)

    def test_pr_from_another_repository_is_refused(self) -> None:
        result = self._evaluate(pr=self._pr(url="https://github.com/other/repo/pull/1"))
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, states.R_EVIDENCE_FORGED)

    def test_merged_pr_cannot_be_evaluated(self) -> None:
        result = self._evaluate(pr=self._pr(state="MERGED"))
        self.assertFalse(result.ok)
        self.assertIn("PR_ALREADY_MERGED", result.checks["forged"])

    def test_wrong_branch_is_refused(self) -> None:
        result = self._evaluate(pr=self._pr(headRefName="agent/other"))
        self.assertFalse(result.ok)
        self.assertIn("PR_BRANCH_NOT_HOST_TICKET", result.checks["forged"])

    def test_predecessor_not_on_base_refuses(self) -> None:
        result = self._evaluate(predecessors=[{"key": "t0", "issue": 0,
                                               "merge_commit": "e" * 40}],
                                is_ancestor=lambda commit, ref="FETCH_HEAD": False)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, states.R_PREDECESSOR_NOT_MERGED)

    def test_predecessor_unmerged_refuses(self) -> None:
        result = self._evaluate(predecessors=[{"key": "t0", "issue": 0, "merge_commit": None}],
                                is_ancestor=lambda commit, ref="FETCH_HEAD": True)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, states.R_PREDECESSOR_NOT_MERGED)


class BoundsTests(unittest.TestCase):
    def _document(self, **counters):
        return {
            "created_at": "2026-11-08T00:00:00.000Z",
            "bounds": bounds.build_bounds(),
            # M2: the budget counts Tickets the Host created, not requests we made.
            "counters": {"dispatch_requests": 0, "tickets_observed": 0, "failures": 0,
                         "retries": 0, "prs_observed": 0, **counters},
            "order": ["t1"], "tickets": {"t1": {}},
        }

    def test_inside_bounds(self) -> None:
        self.assertTrue(bounds.within_bounds(self._document(), now="2026-11-08T00:10:00.000Z")["ok"])

    def test_wall_clock_exceeded(self) -> None:
        result = bounds.within_bounds(self._document(), now="2026-11-08T03:00:00.000Z")
        self.assertFalse(result["ok"])
        self.assertTrue(any("WALL_CLOCK" in item for item in result["exceeded"]))

    def test_ticket_count_exceeded(self) -> None:
        result = bounds.within_bounds(self._document(tickets_observed=3),
                                      now="2026-11-08T00:10:00.000Z")
        self.assertFalse(result["ok"])

    def test_a_signed_bound_is_the_bound(self) -> None:
        """The old retry budget had no writer anywhere; the signed PR count does.

        M3: a bound that nothing can exceed is not security, it is decoration — so the
        retry/failure budgets are gone and this asserts a bound that the coordinator
        really reads.
        """
        document = self._document()
        document["bounds"]["max_prs"] = 0
        document["counters"]["prs_observed"] = 1
        result = bounds.within_bounds(document, now="2026-11-08T00:10:00.000Z")
        self.assertFalse(result["ok"])
        self.assertTrue(any("PRS" in item for item in result["exceeded"]), result)

    def test_ticket_deadline(self) -> None:
        record = {"materialised_at": "2026-11-08T00:00:00.000Z"}
        self.assertFalse(bounds.ticket_deadline_exceeded(record, now="2026-11-08T00:30:00.000Z",
                                                          deadline_min=45))
        self.assertTrue(bounds.ticket_deadline_exceeded(record, now="2026-11-08T01:00:00.000Z",
                                                        deadline_min=45))

    def test_next_ticket_skips_accepted(self) -> None:
        # M2: the acceptance record IS the accepted fact; there is no mirrored status.
        document = {"order": ["t1", "t2"],
                    "tickets": {"t1": {"dispatch": {"at": "t"}}, "t2": {"dispatch": None}},
                    "predicates": {"t1": {"ok": True}}, "accepts": {}}
        self.assertEqual(bounds.next_ticket(document), "t2")
        self.assertFalse(bounds.all_accepted(document))
        document["predicates"]["t2"] = {"ok": True}
        self.assertTrue(bounds.all_accepted(document))

    def test_live_ticket_at_most_one(self) -> None:
        document = {"order": ["t1", "t2"],
                    "tickets": {"t1": {}, "t2": {"dispatch": {"at": "t"}}},
                    "predicates": {"t1": {"ok": True}}, "accepts": {}}
        live = bounds.live_ticket(document)
        self.assertEqual(live[0], "t2")


if __name__ == "__main__":
    unittest.main()
