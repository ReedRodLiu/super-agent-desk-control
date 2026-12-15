#!/usr/bin/env python3
"""The human CLI itself, driven as a subprocess.

The rest of the suite calls the library; this file checks that an operator can actually
run the documented commands, that every refusal exits non-zero with a reason code, and
that no command leaks a private key into stdout.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
FIXTURES = HERE.parent / "fixtures"
BIN = HERE.parents[1] / "bin" / "goal"


def run(*args: str, env: dict[str, str] | None = None, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(BIN), *args], capture_output=True, text=True, timeout=180,
                          env={**os.environ, **(env or {})}, cwd=cwd)


def payload(result: subprocess.CompletedProcess[str]) -> dict:
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"_raw_stdout": result.stdout[-800:], "_raw_stderr": result.stderr[-800:]}


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="m4c1-cli-"))
        self.runtime = self.root / "runtime"
        self.keys = self.root / "keys"

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def _init(self) -> str:
        result = run("init", "--runtime", str(self.runtime),
                     "--plan", str(FIXTURES / "plan-two-tickets.json"),
                     "--project-json", str(FIXTURES / "project-fixture-admitted.json"),
                     "--repo-path", str(FIXTURES / "fixture-repo"),
                     "--existing-issues", str(FIXTURES / "existing-issues.json"),
                     "--admission", "fixture-admitted")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return payload(result)["goal_id"]

    def test_keygen_then_init_then_status(self) -> None:
        gen = run("keygen", "--private-key", str(self.keys / "priv.pem"),
                  "--public-key", str(self.keys / "pub.pem"))
        self.assertEqual(gen.returncode, 0, gen.stdout + gen.stderr)
        self.assertTrue((self.keys / "priv.pem").exists())
        self.assertEqual(oct((self.keys / "priv.pem").stat().st_mode & 0o777), "0o600")
        self.assertNotIn("BEGIN PRIVATE KEY", gen.stdout, "the CLI must not print key material")

        goal = self._init()
        status = run("status", "--runtime", str(self.runtime), "--goal", goal)
        self.assertEqual(status.returncode, 0, status.stdout + status.stderr)
        body = payload(status)
        self.assertEqual(body["state"], "PLANNED")
        self.assertEqual(body["order"], ["c1-temp-convert", "c1-cli"])
        self.assertTrue(body["chain"]["ok"])
        self.assertNotIn("BEGIN PRIVATE KEY", status.stdout)

        report = run("report", "--runtime", str(self.runtime), "--goal", goal)
        self.assertEqual(report.returncode, 0)
        self.assertIn("NOT YET VERIFIED FOR M4-C1", payload(report)["markdown"])

    def test_init_refuses_a_plan_with_a_third_ticket(self) -> None:
        raw = json.loads((FIXTURES / "plan-two-tickets.json").read_text(encoding="utf-8"))
        raw["issues"].append(dict(raw["issues"][1], id="c1-third", title="A third ticket"))
        third = self.root / "plan-three.json"
        third.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        result = run("init", "--runtime", str(self.runtime), "--plan", str(third),
                     "--project-json", str(FIXTURES / "project-fixture-admitted.json"),
                     "--repo-path", str(FIXTURES / "fixture-repo"),
                     "--existing-issues", str(FIXTURES / "existing-issues.json"),
                     "--admission", "fixture-admitted")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("THIRD_TICKET_REFUSED", result.stdout)

    def test_init_refuses_the_real_waiting_project(self) -> None:
        """The real Pilot record stays WAITING, and the gate refuses it as designed."""
        result = run("init", "--runtime", str(self.runtime),
                     "--plan", str(FIXTURES / "plan-two-tickets.json"),
                     "--project-json", str(FIXTURES / "project-real-waiting.json"),
                     "--repo-path", str(FIXTURES / "fixture-repo"),
                     "--existing-issues", str(FIXTURES / "existing-issues.json"),
                     "--admission", "fixture-admitted")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("PLAN_INVALID", result.stdout)
        self.assertIn("PROJECT_STATE_WAITING", result.stdout)

    def test_run_refuses_with_a_reachable_key(self) -> None:
        goal = self._init()
        result = run("run", "--runtime", str(self.runtime), "--goal", goal,
                     "--base", str(self.root), env={"GOAL_OPERATOR_KEY": str(self.keys / "priv.pem")})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SIGNING_KEY_REACHABLE", result.stdout)

    def test_accept_before_review_is_refused(self) -> None:
        goal = self._init()
        result = run("accept", "--runtime", str(self.runtime), "--goal", goal)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GOAL_ACCEPT_REQUIRED", result.stdout)

    def test_resume_requires_a_reason(self) -> None:
        goal = self._init()
        result = run("resume", "--runtime", str(self.runtime), "--goal", goal, "--reason", "")
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_unknown_goal_is_refused(self) -> None:
        result = run("status", "--runtime", str(self.root / "nowhere"),
                     "--goal", "g-doesnotexist")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CROSS_GOAL_LEDGER_REFUSED", result.stdout)

    def test_path_traversal_goal_id_is_refused(self) -> None:
        for bad in ("../etc", "/tmp", "g-../../x"):
            result = run("status", "--runtime", str(self.root), "--goal", bad)
            self.assertNotEqual(result.returncode, 0, f"{bad} was accepted")
            self.assertIn("CROSS_GOAL_LEDGER_REFUSED", result.stdout)
            self.assertNotIn("Traceback", result.stdout + result.stderr)

    def test_authorize_without_an_issues_file_is_refused(self) -> None:
        goal = self._init()
        result = run("authorize", "--runtime", str(self.runtime), "--goal", goal,
                     "--issues-json", str(self.root / "missing.json"),
                     "--repository", "owner/repo", "--public-key", str(self.keys / "pub.pem"),
                     "--private-key", str(self.keys / "priv.pem"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SCOPE_VIOLATION", result.stdout)
        self.assertIn("missing.json", result.stdout)

    def test_approve_before_authorization_is_refused(self) -> None:
        goal = self._init()
        gen = run("keygen", "--private-key", str(self.keys / "priv.pem"),
                  "--public-key", str(self.keys / "pub.pem"))
        self.assertEqual(gen.returncode, 0)
        result = run("approve", "--runtime", str(self.runtime), "--goal", goal,
                     "--ticket", "c1-cli", "--repository", "owner/repo",
                     "--public-key", str(self.keys / "pub.pem"),
                     "--private-key", str(self.keys / "priv.pem"),
                     "--spool-dir", str(self.root / "spool"),
                     "--held-dir", str(self.root / "held"),
                     "--quarantine-dir", str(self.root / "q"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ILLEGAL_TRANSITION", result.stdout)


if __name__ == "__main__":
    unittest.main()
