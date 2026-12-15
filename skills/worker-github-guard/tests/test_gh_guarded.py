"""The Worker's GitHub guard, tested as the Worker would use it.

M1-T3 named two of the five unowned responsibilities as "human decides merge" and "the
planning side owns Issue creation, the Worker may not create one". A policy field is not an
enforcement; ``skills/worker-github-guard/bin/gh-guarded`` is the enforcement, and these
tests are what make it a consumer rather than prose.

The guard is a shell script, so it is exercised the way a Worker exercises it: as a
subprocess, with the real argument shapes, against a stub GitHub binary that records what it
was asked to do. A refusal must be a refusal *before* the stub is reached — a guard that
lets the call through and then errors is not a guard.
"""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

GUARD = Path(__file__).resolve().parents[2] / "worker-github-guard" / "bin" / "gh-guarded"
REPOSITORY = "example-org/example-pilot-b"
REPOSITORY_ID = "1447764943"


class GuardCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.calls = self.root / "calls.log"
        self.stub = self.root / "gh"
        self.stub.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$*" >> "{self.calls}"\n'
            'printf \'{"number": 2}\\n\'\n'
            "exit 0\n"
        )
        self.stub.chmod(0o755)
        self.assertTrue(GUARD.is_file(), f"missing guard at {GUARD}")

    def guard(self, *args: str, repository: str = REPOSITORY) -> subprocess.CompletedProcess:
        environment = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/"),
            "GUARD_REPOSITORY": repository,
            "GUARD_REPOSITORY_ID": REPOSITORY_ID,
            "REAL_GH": str(self.stub),
        }
        return subprocess.run(["/bin/sh", str(GUARD), *args], capture_output=True,
                              text=True, env=environment, timeout=30)

    def assert_blocked(self, *args: str, contains: str = "", repository: str = REPOSITORY) -> None:
        completed = self.guard(*args, repository=repository)
        self.assertNotEqual(completed.returncode, 0, f"{args} was not refused")
        message = (completed.stderr or completed.stdout).strip()
        self.assertIn("gh-guarded:", message, f"{args} failed for an unexpected reason: {message}")
        if contains:
            self.assertIn(contains, message)
        self.assertFalse(self.calls.exists(),
                         f"{args} reached the real gh before being refused: "
                         f"{self.calls.read_text() if self.calls.exists() else ''}")


class MergeIsHumanOnly(GuardCase):
    def test_pr_merge_is_refused(self) -> None:
        self.assert_blocked("pr", "merge", "2", contains="merge is human-only")

    def test_pr_merge_flags_are_refused(self) -> None:
        self.assert_blocked("pr", "merge", "2", "--squash", "--delete-branch")

    def test_self_approval_is_refused(self) -> None:
        self.assert_blocked("pr", "review", "2", "--approve", contains="self-approval is blocked")

    def test_pr_close_is_allowed_but_recorded(self) -> None:
        """Closing a pull request is not merging: a Worker may abandon its own work.

        It is a deliberate, documented exception (SECURITY-OWNERSHIP.md, residual risk
        R-2), not an oversight: the frozen M4-B guard allowed it too.
        """
        completed = self.guard("pr", "close", "2")
        self.assertEqual(completed.returncode, 0, completed.stderr)


class IssueWritesAreOperatorOnly(GuardCase):
    def test_issue_create_is_refused(self) -> None:
        self.assert_blocked("issue", "create", "--title", "x", contains="operator-only")

    def test_issue_comment_close_and_edit_are_refused(self) -> None:
        for verb in ("comment", "close", "reopen", "edit", "delete"):
            with self.subTest(verb=verb):
                self.assert_blocked("issue", verb, "3", "--body", "hi")

    def test_api_issue_write_is_refused(self) -> None:
        self.assert_blocked("api", "-X", "POST", f"repos/{REPOSITORY}/issues")
        self.assert_blocked("api", f"repos/{REPOSITORY}/issues/3", "--field", "state=closed")


class OneRepositoryOnly(GuardCase):
    def test_another_repository_is_refused(self) -> None:
        self.assert_blocked("api", "repos/example-org/example-pilot/issues/1",
                            contains="not the pilot repository")
        self.assert_blocked("pr", "view", "2", "-R", "ReedRodLiu/other")
        self.assert_blocked("pr", "view", "2", "--repo=ReedRodLiu/other")

    def test_repository_settings_and_account_changes_are_refused(self) -> None:
        self.assert_blocked("repo", "edit", "--visibility", "public")
        self.assert_blocked("auth", "login")


class ReadsStillWork(GuardCase):
    """A guard that blocks reads is a guard the Worker would route around."""

    def test_pr_view_passes_through(self) -> None:
        completed = self.guard("pr", "view", "2")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(self.calls.read_text().strip(), "pr view 2")

    def test_api_read_of_the_repository_passes_through(self) -> None:
        completed = self.guard("api", f"repos/{REPOSITORY}/issues/3")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(self.calls.read_text().strip(), f"api repos/{REPOSITORY}/issues/3")

    def test_user_read_passes_through(self) -> None:
        completed = self.guard("api", "user", "--jq", ".login")
        self.assertEqual(completed.returncode, 0, completed.stderr)


class ConfigurationIsRequired(GuardCase):
    def test_a_missing_repository_fails_closed(self) -> None:
        completed = subprocess.run(["/bin/sh", str(GUARD), "pr", "view", "2"],
                                   capture_output=True, text=True, timeout=30,
                                   env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                        "REAL_GH": str(self.stub)})
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("GUARD_REPOSITORY", completed.stderr or completed.stdout)

    def test_the_guard_is_executable(self) -> None:
        self.assertTrue(GUARD.stat().st_mode & stat.S_IXUSR)

    def test_the_pilot_copy_and_the_repo_copy_agree_on_rules(self) -> None:
        """The frozen M4-B guard stays frozen; this one must not drift from its rules."""
        pilot = Path("/home/developer/super-agent/pilot-runtime-b/bin/gh-pilot-b")
        if not pilot.is_file():  # the pilot rig is not on every checkout
            self.skipTest("the frozen pilot guard is not present on this machine")
        frozen = pilot.read_text()
        # The rules the pilot proved, each still present verbatim in the repo copy.
        for rule in ("merge is human-only", "self-approval is blocked",
                     "operator-only", "repository settings changes are blocked",
                     "changing the authenticated account is blocked"):
            self.assertIn(rule, frozen)
            self.assertIn(rule, GUARD.read_text())


if __name__ == "__main__":
    unittest.main()