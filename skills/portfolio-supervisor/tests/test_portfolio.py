#!/usr/bin/env python3
"""Tests for the read-only Portfolio Supervisor snapshot tool."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import jsonschema  # noqa: F401
    HAVE_JSONSCHEMA = True
except ImportError:
    HAVE_JSONSCHEMA = False


HERE = Path(__file__).resolve()
SKILL_ROOT = HERE.parents[1]
SCRIPT_PATH = SKILL_ROOT / "scripts/portfolio.py"
SPEC = importlib.util.spec_from_file_location("portfolio_supervisor", SCRIPT_PATH)
assert SPEC and SPEC.loader
portfolio = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = portfolio
SPEC.loader.exec_module(portfolio)


def git(path: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=str(path),
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


class Fixture:
    """A temporary control repository plus one business repository."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.control = root / "control"
        self.business = root / "business"
        self.control.mkdir()
        self.business.mkdir()
        for path in (self.control, self.business):
            git(path, "init", "-q")
            git(path, "config", "user.email", "portfolio-tests@example.invalid")
            git(path, "config", "user.name", "Portfolio Tests")
            git(path, "symbolic-ref", "HEAD", "refs/heads/main")
        git(self.control, "remote", "add", "origin", "https://github.com/ReedRodLiu/super-agent-desk-control.git")
        git(self.business, "remote", "add", "origin", "https://github.com/ReedRodLiu/demo.git")
        (self.business / "demo.txt").write_text("demo\n", encoding="utf-8")
        git(self.business, "add", "demo.txt")
        git(self.business, "commit", "-q", "-m", "initial")
        self.business_head = git(self.business, "rev-parse", "HEAD")
        self.write_current(self.business_head)
        self.write_control("ACTIVE")

    def write_current(self, base: str, state: str = "ACTIVE", sync: str = "CLEAN") -> None:
        path = self.business / ".agent/CURRENT.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "\n".join(
                [
                    "# Current",
                    "",
                    "Protocol: Repo Relay v0.2",
                    f"State: {state}",
                    f"Base commit: {base}",
                    "Branch: main",
                    "Working tree: CLEAN",
                    "Environment: MacBook-Air",
                    f"Sync: {sync}",
                    "Last updated: 2026-11-03",
                    "",
                    "## Current",
                    "Demo project.",
                    "",
                    "## Resume",
                    "`.scratch/demo/spec.md`",
                    "",
                ]
            ),
            encoding="utf-8",
        )

    def write_control(
        self,
        state: str,
        *,
        windows_only: bool = False,
        current_missing: bool = False,
        recorded_head: str | None = None,
    ) -> None:
        if current_missing:
            (self.business / ".agent/CURRENT.md").unlink(missing_ok=True)
        headline = recorded_head or self.business_head
        if windows_only:
            local = "### 其他环境与历史记录\nD:\\work\\demo (Windows-Intranet-01)\n"
        else:
            local = (
                "### MacBook-Air（2026-11-03）\n"
                f"{self.business}\n\n"
                f"- branch: main；working tree: dirty；local HEAD: `{headline}`。\n"
            )
        (self.control / "PROJECTS.md").write_text(
            "\n".join(
                [
                    "# Projects",
                    "",
                    "| Project | State | Environment | Current | Resume | Notes |",
                    "|---|---|---|---|---|---|",
                    f"| demo | {state} | MacBook-Air | Demo state | `.scratch/demo/spec.md` | demo |",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        (self.control / "INVENTORY.md").write_text(
            "\n".join(
                [
                    "# Inventory",
                    "",
                    "| Project | Discovery | GitHub | Gitee | Default branch | Gitee latest update | Local discovery | Summary |",
                    "|---|---|---|---|---|---|---|---|",
                    "| demo | UNTRIAGED | [GitHub](https://github.com/ReedRodLiu/demo) | — | main | — | clean | [summary](projects/demo.md) |",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        (self.control / "projects").mkdir(exist_ok=True)
        (self.control / "projects/demo.md").write_text(
            "\n".join(
                [
                    "# demo",
                    "",
                    "Project: demo",
                    "Repository: https://github.com/ReedRodLiu/demo",
                    "",
                    "## Local discovery",
                    "",
                    local,
                    "",
                    "## Links",
                    "",
                    "- GitHub: https://github.com/ReedRodLiu/demo",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        git(self.control, "add", "PROJECTS.md", "INVENTORY.md", "projects/demo.md")
        git(self.control, "commit", "-q", "--allow-empty", "-m", "fixture")

    def snapshot(self, environment: str = "MacBook-Air"):
        return portfolio.build_snapshot(
            config_path=self.root / "missing-config.json",
            control_repo=self.control,
            environment=environment,
        )


class PortfolioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.fixture = Fixture(Path(self.tmp.name))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_project_lookup_only_builds_the_requested_snapshot(self) -> None:
        projects = self.fixture.control / "PROJECTS.md"
        with projects.open("a", encoding="utf-8") as stream:
            stream.write("| another | ACTIVE | MacBook-Air | — | — | — |\n")
        selected = portfolio.build_snapshot(
            config_path=self.fixture.root / "missing-config.json",
            control_repo=self.fixture.control,
            project_id="DEMO",
        )
        self.assertEqual([project["project_id"] for project in selected["projects"]], ["demo"])

    def test_verified_snapshot(self) -> None:
        snapshot = self.fixture.snapshot()
        project = snapshot["projects"][0]
        self.assertEqual(project["project_id"], "demo")
        self.assertEqual(project["verification"]["status"], "VERIFIED")
        self.assertTrue(project["states"]["portfolio_valid"])
        self.assertEqual(project["states"]["repo_relay_sync"], "CLEAN")
        self.assertFalse(project["dispatch"]["allowed"])
        self.assertEqual(snapshot["summary"]["dispatch_allowed"], 0)
        self.assertEqual(project["workspace"]["head"], self.fixture.business_head)
        self.assertEqual(project["current"]["base_commit"], self.fixture.business_head)
        self.assertEqual(project["current"]["resume"], "`.scratch/demo/spec.md`")

    def test_missing_current_is_stale(self) -> None:
        self.fixture.write_control("ACTIVE", current_missing=True)
        project = self.fixture.snapshot()["projects"][0]
        self.assertEqual(project["verification"]["status"], "STALE")
        self.assertIn("current_missing", [finding["code"] for finding in project["verification"]["findings"]])

    def test_windows_only_is_not_accessible_and_does_not_guess_head(self) -> None:
        self.fixture.write_control("ACTIVE", windows_only=True)
        project = self.fixture.snapshot()["projects"][0]
        self.assertEqual(project["verification"]["status"], "NOT_ACCESSIBLE")
        self.assertEqual(project["environment"]["access"], "NOT_ACCESSIBLE")
        self.assertIsNone(project["workspace"]["head"])
        self.assertIn("environment_not_accessible", [finding["code"] for finding in project["verification"]["findings"]])

    def test_invalid_portfolio_state_is_a_conflict(self) -> None:
        self.fixture.write_control("SOMEDAY")
        snapshot = self.fixture.snapshot()
        project = snapshot["projects"][0]
        self.assertFalse(project["states"]["portfolio_valid"])
        self.assertEqual(project["verification"]["status"], "CONFLICT")
        self.assertIn("portfolio_state_invalid", [finding["code"] for finding in project["verification"]["findings"]])
        result = portfolio.validate_snapshot(snapshot)
        self.assertFalse(result["ok"])
        self.assertTrue(any("Portfolio state" in error or "portfolio_valid" in error for error in result["errors"]))

    def test_recorded_head_mismatch_is_stale(self) -> None:
        self.fixture.write_control("ACTIVE", recorded_head="deadbee")
        project = self.fixture.snapshot()["projects"][0]
        self.assertEqual(project["verification"]["status"], "STALE")
        self.assertIn("recorded_head_mismatch", [finding["code"] for finding in project["verification"]["findings"]])

    def test_unmapped_sync_is_unknown_not_translated(self) -> None:
        self.fixture.write_current(self.fixture.business_head, sync="local ahead of origin")
        project = self.fixture.snapshot()["projects"][0]
        self.assertEqual(project["states"]["repo_relay_sync"], "UNKNOWN")
        self.assertFalse(project["current"]["sync_valid"])
        self.assertIn("current_sync_unmapped", [finding["code"] for finding in project["verification"]["findings"]])

    @unittest.skipUnless(HAVE_JSONSCHEMA, "the jsonschema module is not installed")
    def test_validate_accepts_good_snapshot(self) -> None:
        result = portfolio.validate_snapshot(self.fixture.snapshot())
        self.assertTrue(result["ok"], result["errors"])
        self.assertTrue(result["schema_checked"])

    def test_project_command_filters_one_project(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = portfolio.main(
                [
                    "project",
                    "demo",
                    "--control-repo",
                    str(self.fixture.control),
                    "--config",
                    str(self.fixture.root / "missing-config.json"),
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["project_id"], "demo")

    def test_admit_read_allows_allowed_repository(self) -> None:
        result = portfolio.decide_admission(
            action="read",
            repository="https://github.com/ReedRodLiu/super-agent-desk-control",
            project_id="demo",
            config_path=self.fixture.root / "missing-config.json",
            control_repo=self.fixture.control,
            environment="MacBook-Air",
        )
        self.assertTrue(result["allowed"], result["reasons"])
        self.assertIn("workspace_access", [check["check"] for check in result["checks"]])

    def test_admit_write_is_denied_at_level_zero(self) -> None:
        result = portfolio.decide_admission(
            action="write",
            repository="https://github.com/ReedRodLiu/super-agent-desk-control",
        )
        self.assertFalse(result["allowed"])
        self.assertIn("LEVEL_0_READ_ONLY", result["reasons"])

    def test_admit_unknown_repository_is_denied(self) -> None:
        result = portfolio.decide_admission(action="read", repository="https://github.com/other/repo")
        self.assertFalse(result["allowed"])
        self.assertIn("REPOSITORY_NOT_ALLOWED", result["reasons"])

    def test_admit_not_accessible_project_is_denied(self) -> None:
        self.fixture.write_control("ACTIVE", windows_only=True)
        result = portfolio.decide_admission(
            action="read",
            repository="https://github.com/ReedRodLiu/super-agent-desk-control",
            project_id="demo",
            config_path=self.fixture.root / "missing-config.json",
            control_repo=self.fixture.control,
            environment="MacBook-Air",
        )
        self.assertFalse(result["allowed"])
        self.assertIn("WORKSPACE_NOT_ACCESSIBLE", result["reasons"])

    def test_scan_markdown_report_has_evidence(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = portfolio.main(
                [
                    "scan",
                    "--control-repo",
                    str(self.fixture.control),
                    "--config",
                    str(self.fixture.root / "missing-config.json"),
                    "--format",
                    "md",
                ]
            )
        self.assertEqual(code, 0)
        text = output.getvalue()
        self.assertIn("Portfolio Supervisor", text)
        self.assertIn("dispatch", text.lower())
        self.assertIn("demo", text)


if __name__ == "__main__":
    unittest.main()
