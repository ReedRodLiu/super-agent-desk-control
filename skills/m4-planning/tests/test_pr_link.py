#!/usr/bin/env python3
"""Regression tests for read-only PR/Issue/Ticket linkage validation."""

from __future__ import annotations

import copy
import importlib.util
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
SCRIPT = HERE.parents[1] / "scripts/pr_link.py"
SPEC = importlib.util.spec_from_file_location("pr_link", SCRIPT)
assert SPEC and SPEC.loader
pr_link = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = pr_link
SPEC.loader.exec_module(pr_link)

REPO = "example-org/example-pilot"
TICKET = "multiply-export-a100053612c8"
SHA = "f08f948de207a506ecd6a1af06ea7203abb1618a"
PR = {
    "number": 4,
    "url": f"https://github.com/{REPO}/pull/4",
    "state": "OPEN",
    "headRefName": f"agent/{TICKET}",
    "headRefOid": SHA,
    "baseRefName": "main",
    "closingIssuesReferences": [{"number": 3}],
}


class PrLinkTests(unittest.TestCase):
    def check(self, pr=None, **overrides):
        data = copy.deepcopy(pr or PR)
        kwargs = {
            "repository": REPO,
            "issue": 3,
            "ticket": TICKET,
            "sha": SHA,
            "base": "main",
        }
        kwargs.update(overrides)
        return pr_link.validate_pr_link(data, **kwargs)

    def test_valid_link(self):
        result = self.check()
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["already_bound"])
        self.assertEqual(result["expected_branch"], f"agent/{TICKET}")

    def test_wrong_issue_is_rejected(self):
        result = self.check(issue=1)
        self.assertFalse(result["ok"])
        self.assertIn("PR_ISSUE_NOT_CLOSED", result["errors"])

    def test_arbitrary_agent_branch_is_rejected(self):
        pr = copy.deepcopy(PR)
        pr["headRefName"] = "agent/m4a-pilot-multiply"
        result = self.check(pr)
        self.assertFalse(result["ok"])
        self.assertIn("PR_BRANCH_NOT_TICKET_SHORTNAME", result["errors"])

    def test_wrong_repository_is_rejected(self):
        result = self.check(repository="ReedRodLiu/super-agent-desk-control")
        self.assertFalse(result["ok"])
        self.assertIn("PR_REPOSITORY_MISMATCH", result["errors"])

    def test_repository_case_is_insensitive_for_github_urls(self):
        pr = copy.deepcopy(PR)
        pr["url"] = f"https://github.com/{REPO}/pull/4"
        result = self.check(pr, repository=REPO.lower())
        self.assertTrue(result["ok"], result)

    def test_wrong_sha_is_rejected(self):
        result = self.check(sha="0" * 40)
        self.assertFalse(result["ok"])
        self.assertIn("PR_HEAD_SHA_MISMATCH", result["errors"])

    def test_closed_pr_and_wrong_base_are_rejected(self):
        pr = copy.deepcopy(PR)
        pr["state"] = "CLOSED"
        pr["baseRefName"] = "release"
        result = self.check(pr)
        self.assertFalse(result["ok"])
        self.assertIn("PR_NOT_OPEN", result["errors"])
        self.assertIn("PR_BASE_MISMATCH", result["errors"])

    def test_repeated_same_pr_is_idempotent(self):
        result = self.check(ticket_pr=4)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["already_bound"])

    def test_different_ticket_pr_is_rejected(self):
        result = self.check(ticket_pr=3)
        self.assertFalse(result["ok"])
        self.assertIn("TICKET_ALREADY_BOUND_TO_OTHER_PR", result["errors"])


if __name__ == "__main__":
    unittest.main()
