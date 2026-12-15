from __future__ import annotations

import copy
import unittest

import m4b_test_support as support
from m4b_contract import RECOVERY_NOTE, WriterContract, execution_name, simulated_authorization


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = support.temporary_root()
        self.addCleanup(self.tmp.cleanup)
        root = support.Path(self.tmp.name)
        self.runtime = (root / "runtime").resolve()
        self.runtime.mkdir()
        issues_alpha = [{"number": 101, "title": "Add the alpha feature", "state": "OPEN",
                         "url": "https://github.com/acme/alpha/issues/101",
                         "repository": "acme/alpha"}]
        issues_beta = [{"number": 201, "title": "Add the beta feature", "state": "OPEN",
                        "url": "https://github.com/acme/beta/issues/201",
                        "repository": "acme/beta"}]
        self.alpha = support.snapshot_for(
            root, project_id="alpha", slug="acme/alpha", issues=issues_alpha)
        self.beta = support.snapshot_for(
            root, project_id="beta", slug="acme/beta", issues=issues_beta)
        self.alpha_plan = support.plan_for(
            project_id="alpha", slug="acme/alpha", head=self.alpha["_head"],
            issue_number=101, issue_id="alpha-feature", title="Add the alpha feature")
        self.beta_plan = support.plan_for(
            project_id="beta", slug="acme/beta", head=self.beta["_head"],
            issue_number=201, issue_id="beta-feature", title="Add the beta feature")
        self.contract = WriterContract(
            snapshots=[self.alpha, self.beta],
            plans=[self.alpha_plan, self.beta_plan],
            runtime_root=self.runtime,
        )

    def _auth(self, *, project="alpha", repo="acme/alpha", issue=101, nonce="nonce-alpha-1",
              expires="2099-01-01T00:00:00Z"):
        return simulated_authorization(
            project_id=project, repository=repo, issue=issue,
            nonce=nonce, expires_at=expires)

    def _dispatch(self, *, project="alpha", issue_id="alpha-feature", issue=101,
                  head=None, auth=None, worktree=None, branch=None):
        head = head if head is not None else (
            self.alpha if project == "alpha" else self.beta)["_head"]
        auth = auth if auth is not None else self._auth(project=project, issue=issue)
        return self.contract.request_dispatch(
            project_id=project, issue_id=issue_id, issue_number=issue,
            authorization=auth, head_sha=head, worktree=worktree, branch=branch)

    def _pr(self, ticket, **overrides):
        pr = {
            "number": 9,
            "url": f"https://github.com/{ticket['repository']}/pull/9",
            "state": "OPEN",
            "title": "Bounded feature",
            "headRefName": ticket["branch"],
            "headRefOid": "b" * 40,
            "baseRefName": "main",
            "author": {"login": "ReedRodLiu"},
            "repository": ticket["repository"],
            "head_repository": ticket["repository"],
            "closingIssuesReferences": [{"number": ticket["issue_number"]}],
        }
        pr.update(overrides)
        return pr

    def test_one_ticket_binds_one_repository_and_one_issue(self):
        result = self._dispatch()
        self.assertTrue(result["ok"], result["reasons"])
        self.assertTrue(result["simulated"])
        self.assertFalse(result["writes_performed"])
        ticket = result["ticket"]
        self.assertEqual(ticket["repository"], "acme/alpha")
        self.assertEqual(ticket["issue_number"], 101)
        self.assertTrue(ticket["branch"].startswith("agent/"))
        self.assertTrue(ticket["worktree"].startswith(str(self.runtime / "acme--alpha")))
        self.assertEqual(self.contract.status()["active_writer"], ticket["execution_name"])

    def test_duplicate_plan_for_one_repository_is_refused(self):
        duplicate = copy.deepcopy(self.alpha_plan)
        duplicate["issues"][0]["id"] = "injected-replacement"
        contract = WriterContract(
            snapshots=[self.alpha, self.beta],
            plans=[self.alpha_plan, duplicate, self.beta_plan],
            runtime_root=self.runtime,
        )
        result = contract.request_dispatch(
            project_id="alpha", issue_id="alpha-feature", issue_number=101,
            authorization=self._auth(), head_sha=self.alpha["_head"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["reasons"][0]["code"], "DUPLICATE_REPOSITORY_PLAN")

    def test_two_projects_for_one_repository_are_refused(self):
        alias = copy.deepcopy(self.alpha)
        alias["project"]["id"] = "alpha-alias"
        alias_plan = copy.deepcopy(self.alpha_plan)
        alias_plan["project_id"] = "alpha-alias"
        contract = WriterContract(
            snapshots=[self.alpha, self.beta, alias],
            plans=[self.alpha_plan, alias_plan, self.beta_plan],
            runtime_root=self.runtime,
        )
        self.assertEqual(contract.duplicate_plan_projects, ["alpha", "alpha-alias"])
        result = contract.request_dispatch(
            project_id="alpha", issue_id="alpha-feature", issue_number=101,
            authorization=self._auth(), head_sha=self.alpha["_head"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["reasons"][0]["code"], "DUPLICATE_REPOSITORY_PLAN")

    def test_second_write_worker_is_refused_while_one_is_active(self):
        self.assertTrue(self._dispatch()["ok"])
        result = self._dispatch(project="beta", issue_id="beta-feature", issue=201,
                                auth=self._auth(project="beta", repo="acme/beta",
                                                issue=201, nonce="nonce-beta-1"))
        self.assertFalse(result["ok"])
        self.assertEqual(result["reasons"][0]["code"], "WRITER_ALREADY_ACTIVE")

    def test_pr_url_with_canonical_owner_case_binds(self):
        ticket = self._dispatch()["ticket"]
        pr = self._pr(ticket)
        pr["url"] = "https://github.com/Acme/Alpha/pull/9"
        result = self.contract.report_pull(execution=ticket["execution_name"], pr=pr,
                                           expected_head_sha="b" * 40)
        self.assertTrue(result["ok"], result["reasons"])

    def test_caller_supplied_sha_cannot_override_the_pr_payload(self):
        ticket = self._dispatch()["ticket"]
        result = self.contract.report_pull(
            execution=ticket["execution_name"], pr=self._pr(ticket),
            expected_head_sha="f" * 40)
        self.assertFalse(result["ok"])
        codes = {item["code"] for item in result["reasons"]}
        self.assertIn("WRONG_PR_HEAD_SHA", codes)
        self.assertIsNone(self.contract.tickets[ticket["execution_name"]].get("pr"))

    def test_pr_head_may_advance_beyond_the_dispatch_baseline(self):
        ticket = self._dispatch()["ticket"]
        pr = self._pr(ticket)
        pr["headRefOid"] = "e" * 40
        result = self.contract.report_pull(
            execution=ticket["execution_name"], pr=pr,
            expected_head_sha="e" * 40)
        self.assertTrue(result["ok"], result["reasons"])
        self.assertEqual(result["head_sha_source"], "pr_payload")

    def test_caller_cannot_override_the_plan_base(self):
        ticket = self._dispatch()["ticket"]
        result = self.contract.report_pull(
            execution=ticket["execution_name"], pr=self._pr(ticket),
            expected_head_sha="b" * 40, base="release")
        self.assertFalse(result["ok"])
        self.assertIn("WRONG_PR_BASE", {item["code"] for item in result["reasons"]})

    def test_duplicate_ticket_for_same_repository_issue_is_refused_after_pr(self):
        first = self._dispatch()["ticket"]
        self.assertTrue(self.contract.report_pull(
            execution=first["execution_name"], pr=self._pr(first),
            expected_head_sha="b" * 40)["ok"])
        again = self._dispatch(auth=self._auth(nonce="nonce-alpha-2"))
        self.assertFalse(again["ok"])
        self.assertEqual(again["reasons"][0]["code"], "DUPLICATE_TICKET")

    def test_issue_from_repo_a_cannot_be_dispatched_into_repo_b(self):
        result = self.contract.request_dispatch(
            project_id="beta", issue_id="alpha-feature", issue_number=101,
            authorization=self._auth(project="beta", repo="acme/beta", issue=101),
            head_sha=self.beta["_head"])
        self.assertFalse(result["ok"])
        self.assertIn(result["reasons"][0]["code"], {"ISSUE_NOT_IN_PLAN", "ISSUE_REPOSITORY_MISMATCH"})

    def test_non_whitelisted_project_is_refused(self):
        result = self.contract.request_dispatch(
            project_id="gamma", issue_id="gamma-feature", issue_number=301,
            authorization=self._auth(project="gamma", repo="acme/gamma", issue=301),
            head_sha=self.beta["_head"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["reasons"][0]["code"], "REPOSITORY_NOT_WHITELISTED")

    def test_old_authorization_for_repo_a_is_refused_for_repo_b(self):
        result = self._dispatch(
            project="beta", issue_id="beta-feature", issue=201,
            auth=self._auth(project="alpha", repo="acme/alpha", issue=101),
            head=self.beta["_head"])
        self.assertFalse(result["ok"])
        codes = {item["code"] for item in result["reasons"]}
        self.assertIn("WRITE_AUTHORIZATION_REPOSITORY_MISMATCH", codes)
        self.assertIn("WRITE_AUTHORIZATION_ISSUE_MISMATCH", codes)

    def test_swapped_issue_number_without_reauthorization_is_refused(self):
        result = self._dispatch(auth=self._auth(issue=999))
        self.assertFalse(result["ok"])
        self.assertEqual(result["reasons"][0]["code"], "WRITE_AUTHORIZATION_ISSUE_MISMATCH")

    def test_non_human_or_unsigned_authorization_is_refused(self):
        auth = self._auth()
        auth["human"] = False
        result = self._dispatch(auth=auth)
        self.assertFalse(result["ok"])
        self.assertIn("WRITE_AUTHORIZATION_NOT_HUMAN", {r["code"] for r in result["reasons"]})

    def test_missing_simulated_marker_is_refused(self):
        auth = self._auth()
        auth["simulated"] = False
        result = self._dispatch(auth=auth)
        self.assertFalse(result["ok"])
        self.assertIn("WRITE_AUTHORIZATION_NOT_SIMULATED", {r["code"] for r in result["reasons"]})

    def test_expired_authorization_is_refused(self):
        result = self._dispatch(auth=self._auth(expires="2000-01-01T00:00:00Z"))
        self.assertFalse(result["ok"])
        self.assertEqual(result["reasons"][0]["code"], "WRITE_AUTHORIZATION_EXPIRED")

    def test_replay_returns_the_same_ticket(self):
        first = self._dispatch()
        replay = self.contract.replay(nonce="nonce-alpha-1")
        self.assertTrue(replay["ok"])
        self.assertEqual(replay["ticket"]["ticket_id"], first["ticket"]["ticket_id"])
        self.assertEqual(replay["recovery_note"], RECOVERY_NOTE)
        duplicate = self._dispatch(auth=self._auth())
        self.assertTrue(duplicate["ok"])
        self.assertTrue(duplicate["replayed"])
        self.assertEqual(duplicate["ticket"]["ticket_id"], first["ticket"]["ticket_id"])

    def test_nonce_reused_for_another_binding_is_refused(self):
        self.assertTrue(self._dispatch()["ok"])
        result = self._dispatch(project="beta", issue_id="beta-feature", issue=201,
                                auth=self._auth(project="beta", repo="acme/beta",
                                                issue=201, nonce="nonce-alpha-1"),
                                head=self.beta["_head"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["reasons"][0]["code"], "REPLAY_BINDING_MISMATCH")

    def test_wrong_branch_name_is_refused(self):
        result = self._dispatch(branch="agent/not-the-ticket")
        self.assertFalse(result["ok"])
        self.assertEqual(result["reasons"][0]["code"], "INVALID_BRANCH")

    def test_worktree_outside_runtime_or_for_another_repo_is_refused(self):
        outside = self._dispatch(worktree=str(self.tmp.name) + "/outside")
        self.assertEqual(outside["reasons"][0]["code"], "WORKTREE_OUTSIDE_RUNTIME")
        wrong_repo = self._dispatch(worktree=str(self.runtime / "acme--beta" / "task"))
        self.assertEqual(wrong_repo["reasons"][0]["code"], "WORKTREE_REPOSITORY_MISMATCH")

    def test_head_sha_must_equal_the_observed_baseline(self):
        result = self._dispatch(head="0" * 40)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reasons"][0]["code"], "HEAD_MISMATCH")

    def test_stale_verification_is_refused_even_with_clean_current_and_relay(self):
        root = support.Path(self.tmp.name) / "stale-root"
        root.mkdir()
        stale = support.snapshot_for(
            root, project_id="alpha", slug="acme/alpha", verification="STALE",
            issues=[{"number": 101, "title": "Add the alpha feature", "state": "OPEN",
                     "url": "https://github.com/acme/alpha/issues/101",
                     "repository": "acme/alpha"}])
        self.assertEqual(stale["blocked"], [])
        self.assertFalse(stale["admission"]["dispatch"]["allowed"])
        contract = WriterContract(
            snapshots=[stale, self.beta], plans=[self.alpha_plan, self.beta_plan],
            runtime_root=self.runtime)
        result = contract.request_dispatch(
            project_id="alpha", issue_id="alpha-feature", issue_number=101,
            authorization=self._auth(), head_sha=stale["_head"])
        self.assertFalse(result["ok"], result)
        self.assertIn("PROJECT_VERIFICATION_STALE", {r["code"] for r in result["reasons"]})

    def test_relay_repository_mismatch_blocks_dispatch(self):
        relay = copy.deepcopy(self.alpha)
        relay["blocked"].append({"code": "RELAY_REPOSITORY_MISMATCH",
                                 "detail": "RELAY names another repository"})
        contract = WriterContract(
            snapshots=[relay, self.beta], plans=[self.alpha_plan, self.beta_plan],
            runtime_root=self.runtime)
        result = contract.request_dispatch(
            project_id="alpha", issue_id="alpha-feature", issue_number=101,
            authorization=self._auth(), head_sha=relay["_head"])
        self.assertFalse(result["ok"], result)
        self.assertIn("RELAY_REPOSITORY_MISMATCH", {r["code"] for r in result["reasons"]})

    def test_naive_authorization_expiry_is_interpreted_as_utc(self):
        result = self._dispatch(auth=self._auth(expires="2099-01-01T00:00:00"))
        self.assertTrue(result["ok"], result["reasons"])

    def test_stale_or_injected_snapshot_blocks_dispatch(self):
        stale = copy.deepcopy(self.alpha)
        stale["blocked"].append({"code": "CURRENT_MISSING", "detail": "CURRENT.md missing"})
        contract = WriterContract(
            snapshots=[stale, self.beta],
            plans=[self.alpha_plan, self.beta_plan],
            runtime_root=self.runtime,
        )
        result = contract.request_dispatch(
            project_id="alpha", issue_id="alpha-feature", issue_number=101,
            authorization=self._auth(), head_sha=stale["_head"])
        self.assertFalse(result["ok"])
        self.assertIn("CURRENT_MISSING", {r["code"] for r in result["reasons"]})

    def test_pr_must_match_ticket_repository_branch_head_and_issue(self):
        ticket = self._dispatch()["ticket"]
        cases = [
            ("wrong repo", {"repository": "acme/beta", "url": "https://github.com/acme/beta/pull/9"},
             "WRONG_PR_REPOSITORY"),
            ("fork head", {"head_repository": "mallory/alpha"}, "WRONG_PR_HEAD_REPO"),
            ("missing head repo", {"head_repository": None}, "WRONG_PR_HEAD_REPO"),
            ("wrong author", {"author": {"login": "mallory"}}, "WRONG_PR_AUTHOR"),
            ("missing author", {"author": None}, "WRONG_PR_AUTHOR"),
            ("missing repository", {"repository": None}, "WRONG_PR_REPOSITORY"),
            ("wrong branch", {"headRefName": "agent/other"}, "INVALID_BRANCH"),
            ("wrong head", {"headRefOid": "0" * 40}, "WRONG_PR_HEAD_SHA"),
            ("wrong issue", {"closingIssuesReferences": [{"number": 201}]}, "PR_ISSUE_MISMATCH"),
            ("wrong base", {"baseRefName": "release"}, "WRONG_PR_BASE"),
            ("bad base sha", {"base_sha": "xyz"}, "WRONG_PR_BASE_SHA"),
        ]
        for label, overrides, code in cases:
            with self.subTest(label):
                pr = self._pr(ticket, **overrides)
                result = self.contract.report_pull(
                    execution=ticket["execution_name"], pr=pr,
                    expected_head_sha="b" * 40)
                self.assertFalse(result["ok"], label)
                self.assertIn(code, {r["code"] for r in result["reasons"]}, label)

    def test_valid_pr_binds_to_ticket_and_releases_the_writer(self):
        ticket = self._dispatch()["ticket"]
        result = self.contract.report_pull(
            execution=ticket["execution_name"], pr=self._pr(ticket),
            expected_head_sha="b" * 40)
        self.assertTrue(result["ok"], result["reasons"])
        self.assertEqual(result["ticket"]["state"], "PR_OPEN")
        self.assertEqual(result["ticket"]["pr"], 9)
        self.assertIsNone(self.contract.status()["active_writer"])

    def test_stop_releases_the_single_writer_slot(self):
        ticket = self._dispatch()["ticket"]
        stopped = self.contract.stop(ticket["execution_name"])
        self.assertTrue(stopped["ok"])
        self.assertIsNone(self.contract.status()["active_writer"])
        report = self.contract.report_pull(
            execution=ticket["execution_name"], pr=self._pr(ticket),
            expected_head_sha="b" * 40)
        self.assertFalse(report["ok"])
        self.assertEqual(report["reasons"][0]["code"], "TICKET_STOPPED")

    def test_recovery_requires_inspection_and_never_repeats_external_work(self):
        ticket = self._dispatch()["ticket"]
        recovered = self.contract.recover(ticket["execution_name"])
        self.assertTrue(recovered["ok"])
        self.assertTrue(recovered["requires_inspection"])
        self.assertEqual(recovered["recovery_note"], RECOVERY_NOTE)

    def test_execution_names_are_deterministic_and_ticket_scoped(self):
        first = execution_name("alpha-feature", "n1")
        second = execution_name("alpha-feature", "n2")
        self.assertEqual(first, execution_name("alpha-feature", "n1"))
        self.assertNotEqual(first, second)
        self.assertRegex(first, r"^[a-z0-9][a-z0-9-]*$")


if __name__ == "__main__":
    unittest.main()
