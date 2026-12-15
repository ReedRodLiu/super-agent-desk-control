#!/usr/bin/env python3
"""Explicit Project Control code-root resolution for copied project skills."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
SKILL_ROOT = HERE.parents[1]
REPO_ROOT = HERE.parents[3]
PORTFOLIO = SKILL_ROOT / "scripts/portfolio.py"
BRIDGE = REPO_ROOT / "skills/matt-superagent-bridge/scripts/matt_bridge.py"


def run(script: Path, *args: str, env: dict[str, str] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(cwd or script.parent),
        env=env,
        capture_output=True,
        text=True,
    )


class ProjectControlRootTests(unittest.TestCase):
    def test_source_layout_resolves_to_the_project_control_checkout(self) -> None:
        result = run(PORTFOLIO, "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("scan", result.stdout)

    def test_explicit_root_is_used_and_must_contain_the_assets(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "control"
            for relative in (
                "skills/repo-relay/scripts/discover.py",
                "schemas/portfolio-snapshot.schema.json",
                "policies/superagent.json",
            ):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("", encoding="utf-8")
            env = {**os.environ, "PROJECT_CONTROL_CODE_ROOT": str(root)}
            # A copied skill cannot resolve its assets from its install path, but the explicit root works.
            with tempfile.TemporaryDirectory() as copy_dir:
                copied = Path(copy_dir) / "skills/portfolio-supervisor/scripts/portfolio.py"
                copied.parent.mkdir(parents=True)
                shutil.copy2(PORTFOLIO, copied)
                # The fake assets are enough to pass root validation; --help then exits before reading them.
                result = run(copied, "--help", env=env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("scan", result.stdout)

    def test_invalid_explicit_root_does_not_fall_back(self) -> None:
        env = {**os.environ, "PROJECT_CONTROL_CODE_ROOT": "/nonexistent/project-control-root"}
        result = run(PORTFOLIO, "--help", env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid", result.stderr.lower())
        self.assertIn("PROJECT_CONTROL_CODE_ROOT", result.stderr)

    def test_copied_portfolio_without_root_fails_instead_of_using_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            copied = Path(temporary) / "skills/portfolio-supervisor/scripts/portfolio.py"
            copied.parent.mkdir(parents=True)
            shutil.copy2(PORTFOLIO, copied)
            env = {key: value for key, value in os.environ.items() if key != "PROJECT_CONTROL_CODE_ROOT"}
            result = run(copied, "--help", env=env, cwd=REPO_ROOT)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Project Control code root", result.stderr)
            self.assertIn("PROJECT_CONTROL_CODE_ROOT", result.stderr)

    def test_matt_bridge_uses_the_same_explicit_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            copied = Path(temporary) / "skills/matt-superagent-bridge/scripts/matt_bridge.py"
            copied.parent.mkdir(parents=True)
            shutil.copy2(BRIDGE, copied)
            env = {key: value for key, value in os.environ.items() if key != "PROJECT_CONTROL_CODE_ROOT"}
            missing = run(copied, "--help", env=env)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("Project Control code root", missing.stderr)
            explicit = {**env, "PROJECT_CONTROL_CODE_ROOT": str(REPO_ROOT)}
            result = run(copied, "--help", env=explicit)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("catalog", result.stdout)


if __name__ == "__main__":
    unittest.main()
