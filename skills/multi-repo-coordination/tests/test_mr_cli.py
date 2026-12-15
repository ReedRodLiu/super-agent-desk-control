from __future__ import annotations

import json
import subprocess
import sys
import unittest

import m4b_test_support as support
from m4b_common import write_json
from m4b_contract import execution_name

try:
    import jsonschema  # noqa: F401
    HAVE_JSONSCHEMA = True
except ImportError:
    HAVE_JSONSCHEMA = False

COORDINATE = support.Path(__file__).resolve().parents[1] / "scripts" / "coordination.py"


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = support.temporary_root()
        self.addCleanup(self.tmp.cleanup)
        self.root = support.Path(self.tmp.name)
        self.repos = self.root / "repos"
        self.repos.mkdir()
        self.document = support.two_repo_document(self.repos)
        self.snapshots_path = self.root / "snapshots.json"
        write_json(self.snapshots_path, self.document)
        self.plans_dir = self.root / "plans"
        self.plans_dir.mkdir()
        self.plans = support.plan_pair(self.document)
        for plan in self.plans:
            write_json(self.plans_dir / f"{plan['project_id']}.plan.json", plan)

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, str(COORDINATE), *args],
            capture_output=True, text=True,
        )

    @unittest.skipUnless(HAVE_JSONSCHEMA, "the jsonschema module is not installed")
    def test_coordinate_cli_validates_and_writes_a_read_only_plan(self):
        out = self.root / "coordination.json"
        result = self._run(
            "coordinate", "--snapshots", str(self.snapshots_path),
            "--plans-dir", str(self.plans_dir), "--goal", "Coordinate fixtures",
            "--out", str(out))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(out.read_text())
        self.assertTrue(data["ok"], data["refusals"])
        self.assertEqual(data["tickets_created"], 0)
        self.assertEqual(data["workers_started"], 0)
        self.assertFalse(data["writes_performed"])
        check = self._run("check", "--file", str(out), "--schema", "auto")
        self.assertEqual(check.returncode, 0, check.stdout)

    @unittest.skipUnless(HAVE_JSONSCHEMA, "the jsonschema module is not installed")
    def test_snapshot_document_passes_its_schema(self):
        check = self._run("check", "--file", str(self.snapshots_path), "--schema", "auto")
        self.assertEqual(check.returncode, 0, check.stdout)

    def test_coordinate_cli_refuses_a_plan_for_the_wrong_repository(self):
        bad = dict(self.plans[0])
        bad["repository"] = "acme/beta"
        write_json(self.plans_dir / "alpha.plan.json", bad)
        out = self.root / "coordination.json"
        result = self._run(
            "coordinate", "--snapshots", str(self.snapshots_path),
            "--plans-dir", str(self.plans_dir), "--out", str(out))
        self.assertEqual(result.returncode, 1)
        data = json.loads(out.read_text())
        self.assertFalse(data["ok"])
        self.assertIn("PLAN_REFUSED", {item["code"] for item in data["refusals"]})

    def test_coordinate_cli_refuses_duplicate_plan_for_one_repository(self):
        write_json(self.plans_dir / "zz-duplicate.plan.json", self.plans[0])
        out = self.root / "coordination.json"
        result = self._run(
            "coordinate", "--snapshots", str(self.snapshots_path),
            "--plans-dir", str(self.plans_dir), "--out", str(out))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        data = json.loads(out.read_text())
        self.assertFalse(data["ok"])
        self.assertIn("DUPLICATE_REPOSITORY_PLAN", {item["code"] for item in data["refusals"]})
        alpha = next(item for item in data["repositories"] if item["project_id"] == "alpha")
        self.assertEqual(alpha["plan_status"], "REFUSED")

    def test_simulate_cli_never_creates_a_worker_and_records_every_refusal(self):
        alpha = next(item for item in self.document["repositories"]
                     if item["project"]["id"] == "alpha")
        beta = next(item for item in self.document["repositories"]
                    if item["project"]["id"] == "beta")
        branch = f"agent/{execution_name('alpha-feature', 'sim-1')}"
        scenario = {
            "runtime_root": str(self.root / "runtime"),
            "agent_login": "ReedRodLiu",
            "dispatch": {
                "project_id": "alpha", "issue_id": "alpha-feature", "issue_number": 101,
                "nonce": "sim-1", "expires_at": "2099-01-01T00:00:00Z",
            },
            "second_dispatch": {
                "project_id": "beta", "issue_id": "beta-feature", "issue_number": 201,
                "nonce": "sim-2", "expires_at": "2099-01-01T00:00:00Z",
            },
            "bad_pulls": {
                "wrong_author": {
                    "number": 90, "url": "https://github.com/acme/alpha/pull/90",
                    "state": "OPEN", "headRefName": branch,
                    "headRefOid": alpha["identity"]["remote_head"],
                    "baseRefName": "main", "author": {"login": "mallory"},
                    "repository": "acme/alpha",
                    "head_repository": "acme/alpha",
                    "closingIssuesReferences": [{"number": 101}],
                },
            },
            "pull": {
                "number": 91, "url": "https://github.com/acme/alpha/pull/91",
                "state": "OPEN", "headRefName": branch,
                "headRefOid": alpha["identity"]["remote_head"],
                "baseRefName": "main", "author": {"login": "ReedRodLiu"},
                "repository": "acme/alpha",
                "head_repository": "acme/alpha",
                "closingIssuesReferences": [{"number": 101}],
            },
        }
        scenario_path = self.root / "scenario.json"
        write_json(scenario_path, scenario)
        out = self.root / "simulation.json"
        result = self._run(
            "simulate", "--snapshots", str(self.snapshots_path),
            "--plans-dir", str(self.plans_dir), "--scenario", str(scenario_path),
            "--out", str(out))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(out.read_text())
        self.assertTrue(data["simulated"])
        self.assertFalse(data["writes_performed"])
        self.assertEqual(data["workers_started"], 0)
        steps = {item["step"]: item["result"] for item in data["steps"]}
        self.assertTrue(steps["first_dispatch"]["ok"])
        self.assertTrue(steps["replay"]["replayed"])
        self.assertEqual(steps["duplicate_ticket"]["reasons"][0]["code"], "DUPLICATE_TICKET")
        self.assertEqual(steps["second_write_worker"]["reasons"][0]["code"], "WRITER_ALREADY_ACTIVE")
        self.assertEqual(steps["reject_wrong_author"]["reasons"][0]["code"], "WRONG_PR_AUTHOR")
        self.assertTrue(steps["report_pull"]["ok"])
        self.assertTrue(steps["second_worker_after_pr"]["ok"])
        self.assertEqual(data["tickets_created"], 2)
        self.assertFalse(beta["admission"]["dispatch"]["allowed"])


if __name__ == "__main__":
    unittest.main()
