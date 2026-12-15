#!/usr/bin/env python3
"""Behavioral tests for the read-only Repo Relay discovery helper."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SKILL_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = SKILL_ROOT / "scripts" / "discover.py"
SPEC = importlib.util.spec_from_file_location("repo_relay_discover", SCRIPT_PATH)
assert SPEC and SPEC.loader
discover = importlib.util.module_from_spec(SPEC)
import sys

sys.modules[SPEC.name] = discover
SPEC.loader.exec_module(discover)


def git(path: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=str(path),
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


class GitFixture:
    """Create a temporary Git worktree without invoking ``git commit``."""

    def __init__(self, root: Path, name: str, remote: str) -> None:
        self.path = root / name
        self.path.mkdir(parents=True)
        git(self.path, "init", "-q")
        git(self.path, "config", "user.email", "repo-relay-tests@example.invalid")
        git(self.path, "config", "user.name", "Repo Relay Tests")
        git(self.path, "symbolic-ref", "HEAD", "refs/heads/main")
        git(self.path, "remote", "add", "origin", remote)

    def snapshot(self, files: dict[str, str], message: str) -> str:
        for relative, content in files.items():
            path = self.path / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        git(self.path, "add", "-A")
        tree = git(self.path, "write-tree")
        parent_result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(self.path),
            capture_output=True,
            text=True,
            check=False,
        )
        args = ["commit-tree", tree, "-m", message]
        if parent_result.returncode == 0:
            args[1:1] = ["-p", parent_result.stdout.strip()]
        commit = git(self.path, *args)
        git(self.path, "update-ref", "refs/heads/main", commit)
        return commit


def control_documents(
    project_rows: list[tuple[str, str, str]],
    portfolio_rows: list[tuple[str, str]],
) -> tuple[str, str]:
    inventory = [
        "# Inventory",
        "",
        "| Project | Discovery | Gitee | Summary |",
        "|---|---|---|---|",
    ]
    for name, remote, summary in project_rows:
        inventory.append(
            f"| {name} | UNTRIAGED | [{name}](https://{remote}) | "
            f"[summary]({summary}) |"
        )
    portfolio = [
        "# Projects",
        "",
        "| Project | State | Environment | Current | Resume | Notes |",
        "|---|---|---|---|---|---|",
    ]
    for name, state in portfolio_rows:
        portfolio.append(f"| {name} | {state} | Mac | Current | Issue | |")
    return "\n".join(inventory) + "\n", "\n".join(portfolio) + "\n"


class DiscoverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory(prefix="repo-relay-tests-")
        self.root = Path(self.tempdir.name)

    def tearDown(self) -> None:
        self.tempdir.cleanup()

    def make_control(
        self,
        name: str = "control-copy",
        projects: list[tuple[str, str, str]] | None = None,
        portfolio: list[tuple[str, str]] | None = None,
        remote: str = "git@github.com:ReedRodLiu/super-agent-desk-control.git",
    ) -> GitFixture:
        projects = projects or []
        portfolio = portfolio or []
        control = GitFixture(self.root, name, remote)
        inventory, projects_doc = control_documents(projects, portfolio)
        control.snapshot(
            {
                "INVENTORY.md": inventory,
                "PROJECTS.md": projects_doc,
                "templates/CURRENT.md": "# Current\n",
                "templates/RELAY.md": "# Repo Relay\n",
                "templates/PROJECT.md": "# Portfolio entry\n",
            },
            "control fixture",
        )
        for project_name, _, summary in projects:
            summary_path = control.path / summary
            summary_path.parent.mkdir(parents=True, exist_ok=True)
            summary_path.write_text(f"# {project_name}\n", encoding="utf-8")
        if projects:
            control.snapshot(
                {summary: f"# {project_name}\n" for project_name, _, summary in projects},
                "project summaries",
            )
        return control

    def make_business(
        self,
        name: str,
        remote: str,
        files: dict[str, str] | None = None,
    ) -> GitFixture:
        repo = GitFixture(self.root, name, remote)
        repo.snapshot(files or {"README.md": f"# {name}\n"}, "business fixture")
        return repo

    def write_config(
        self,
        data: dict[str, object],
        name: str = "config.json",
    ) -> Path:
        path = self.root / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_remote_normalization_accepts_supported_forms(self) -> None:
        variants = [
            "git@github.com:ReedRodLiu/super-agent-desk-control.git",
            "ssh://git@github.com/ReedRodLiu/super-agent-desk-control.git",
            "https://github.com/ReedRodLiu/super-agent-desk-control.git",
            "https://github.com/ReedRodLiu/super-agent-desk-control/",
            "github.com/ReedRodLiu/super-agent-desk-control",
        ]
        for variant in variants:
            with self.subTest(variant=variant):
                self.assertEqual(
                    discover.normalize_remote(variant),
                    discover.CANONICAL_REMOTE,
                )
        self.assertEqual(
            discover.normalize_remote("git@gitee.com:example-mirror-org/project-control.git"),
            "gitee.com/example-mirror-org/project-control",
        )
        self.assertIsNone(discover.normalize_remote("/tmp/project-control"))
        self.assertIsNone(discover.normalize_remote("C:\\Repos\\project-control"))

    def test_valid_config_uses_configured_control_and_default_depth(self) -> None:
        control = self.make_control()
        config_path = self.write_config(
            {
                "version": 1,
                "control_repo": str(control.path),
                "control_remote": discover.CANONICAL_REMOTE,
                "environment_id": "Test-Mac",
                "scan_roots": [str(self.root)],
            }
        )
        config = discover.load_config(config_path)
        self.assertTrue(config.valid)
        self.assertEqual(config.max_scan_depth, 4)
        result = discover.discover_control(config_result=config)
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["source"], "config")
        self.assertEqual(result["path"], str(control.path.resolve()))

    def test_invalid_config_is_reported_without_being_used(self) -> None:
        config_path = self.write_config(
            {
                "version": 1,
                "control_repo": "relative/path",
                "control_remote": "gitee.com/other/control",
                "environment_id": "Test",
                "scan_roots": ["relative/root"],
                "max_scan_depth": -1,
            }
        )
        config = discover.load_config(config_path)
        self.assertFalse(config.valid)
        self.assertIsNone(config.config)
        self.assertIn("control_repo_must_be_absolute", config.errors)
        self.assertIn("control_remote_must_match_canonical", config.errors)
        self.assertEqual(config.max_scan_depth, 4)
        result = discover.discover_control(config_result=config)
        self.assertEqual(result["status"], "missing")

    def test_invalid_configured_copy_falls_back_to_one_bounded_candidate(self) -> None:
        control = self.make_control()
        missing = self.root / "old-control-copy"
        config_path = self.write_config(
            {
                "version": 1,
                "control_repo": str(missing),
                "control_remote": discover.CANONICAL_REMOTE,
                "environment_id": "Test",
                "scan_roots": [str(self.root / "scan")],
                "max_scan_depth": 2,
            }
        )
        scan_root = self.root / "scan"
        scan_root.mkdir()
        target = GitFixture(
            scan_root,
            "nested",
            "https://github.com/ReedRodLiu/super-agent-desk-control",
        )
        target.snapshot(
            {
                "INVENTORY.md": (control.path / "INVENTORY.md").read_text(encoding="utf-8"),
                "PROJECTS.md": (control.path / "PROJECTS.md").read_text(encoding="utf-8"),
            },
            "scanned control fixture",
        )
        result = discover.discover_control(config_result=discover.load_config(config_path))
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["source"], "scan")
        self.assertEqual(result["rejected"][0]["reason"], "path_missing")

    def test_directory_name_alone_does_not_prove_control_identity(self) -> None:
        lookalike = GitFixture(
            self.root,
            "project-control",
            "https://gitee.com/example-mirror-org/not-project-control.git",
        )
        result = discover.discover_control(explicit_path=lookalike.path, scan_roots=[])
        self.assertEqual(result["status"], "missing")
        self.assertEqual(result["rejected"][0]["reason"], "remote_mismatch")

    def test_gitee_control_remote_is_not_accepted_as_canonical(self) -> None:
        legacy = GitFixture(
            self.root,
            "legacy-project-control",
            "https://gitee.com/example-mirror-org/project-control.git",
        )
        result = discover.discover_control(explicit_path=legacy.path, scan_roots=[])
        self.assertEqual(result["status"], "missing")
        self.assertEqual(result["rejected"][0]["reason"], "remote_mismatch")

    def test_scan_depth_is_bounded(self) -> None:
        scan_root = self.root / "scan"
        deep_parent = scan_root / "one" / "two"
        deep_parent.mkdir(parents=True)
        control = GitFixture(
            deep_parent,
            "control",
            "https://github.com/ReedRodLiu/super-agent-desk-control",
        )
        control.snapshot({"PROJECTS.md": "# Projects\n"}, "deep control fixture")
        isolated = discover.load_config(self.root / "missing-config.json")
        shallow = discover.discover_control(config_result=isolated, scan_roots=[scan_root], max_scan_depth=1)
        self.assertEqual(shallow["status"], "missing")
        deep = discover.discover_control(config_result=isolated, scan_roots=[scan_root], max_scan_depth=3)
        self.assertEqual(deep["status"], "found")

    def test_multiple_valid_control_copies_stop_as_ambiguous(self) -> None:
        self.make_control("control-a")
        self.make_control("control-b")
        result = discover.discover_control(config_result=discover.load_config(self.root / "missing-config.json"), scan_roots=[self.root], max_scan_depth=1)
        self.assertEqual(result["status"], "ambiguous")
        self.assertIsNone(result["path"])
        self.assertEqual(len(result["candidates"]), 2)

    def test_missing_control_copy_is_blocking(self) -> None:
        missing = self.root / "missing-control"
        config_path = self.write_config(
            {
                "version": 1,
                "control_repo": str(missing),
                "control_remote": discover.CANONICAL_REMOTE,
                "environment_id": "Test",
                "scan_roots": [],
                "max_scan_depth": 4,
            }
        )
        result = discover.discover_control(config_result=discover.load_config(config_path))
        self.assertEqual(result["status"], "missing")
        self.assertEqual(result["rejected"][0]["reason"], "path_missing")

    def test_status_keeps_current_evidence_when_control_is_missing(self) -> None:
        repo = self.make_business(
            "business-without-control",
            "https://gitee.com/example-mirror-org/business-without-control.git",
        )
        payload = discover.build_status(repo_path=repo.path, config_path=self.root / "missing-config.json", scan_roots=[])
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["control_repository"]["status"], "missing")
        self.assertEqual(payload["current_repository"]["path"], str(repo.path.resolve()))
        self.assertIn("current", payload["documents"])
        self.assertIn("control_repository_not_found", {f["code"] for f in payload["findings"]})

    def test_status_matches_inventory_by_remote_and_reports_active_paused_inventory_only(self) -> None:
        projects = [
            ("active-project", "gitee.com/example-mirror-org/active-project.git", "projects/active.md"),
            ("paused-project", "gitee.com/example-mirror-org/paused-project.git", "projects/paused.md"),
            ("inventory-only", "gitee.com/example-mirror-org/inventory-only.git", "projects/inventory.md"),
        ]
        control = self.make_control(
            projects=projects,
            portfolio=[("active-project", "ACTIVE"), ("paused-project", "PAUSED")],
        )
        common_docs = {
            ".agent/CURRENT.md": (
                "# Current\nState: ACTIVE\nBase commit: _commit_\n"
                "Branch: main\nWorking tree: CLEAN\nEnvironment: Test\n"
                "## Current\nWorking\n## Resume\nIssue: test\n"
            ),
            ".agent/RELAY.md": "# Repo Relay\n",
            "AGENTS.md": "## Repo Relay\nRead `.agent/RELAY.md`.\n",
        }
        for project_name, remote, _ in projects:
            repo = self.make_business(project_name, f"https://{remote}", common_docs)
            payload = discover.build_status(repo_path=repo.path, control_repo=control.path)
            with self.subTest(project=project_name):
                expected = {
                    "active-project": "ACTIVE",
                    "paused-project": "PAUSED",
                    "inventory-only": "INVENTORY_ONLY",
                }[project_name]
                self.assertEqual(payload["project"]["management_state"], expected)
                self.assertEqual(payload["project"]["name"], project_name)
                self.assertTrue(payload["control_repository"]["documents"]["inventory"]["status"] == "present")

    def test_status_reports_current_missing_base_stale_and_dirty(self) -> None:
        control = self.make_control()
        repo = self.make_business(
            "stale-business",
            "https://gitee.com/example-mirror-org/stale-business.git",
            {
                ".agent/CURRENT.md": "# Current\n## Resume\nIssue: test\n",
                ".agent/RELAY.md": "# Repo Relay\n",
                "AGENTS.md": "## Repo Relay\nRead `.agent/RELAY.md`.\n",
                "README.md": "old\n",
            },
        )
        old_head = git(repo.path, "rev-parse", "HEAD")
        repo.snapshot(
            {
                ".agent/CURRENT.md": (
                    "# Current\nState: ACTIVE\n"
                    f"Base commit: {old_head}\nBranch: main\nWorking tree: CLEAN\n"
                    "## Resume\nIssue: test\n"
                ),
                "README.md": "new\n",
            },
            "advance business fixture",
        )
        (repo.path / "untracked.txt").write_text("dirty\n", encoding="utf-8")
        payload = discover.build_status(repo_path=repo.path, control_repo=control.path)
        codes = {finding["code"] for finding in payload["findings"]}
        self.assertEqual(payload["current_repository"]["worktree"], "DIRTY")
        self.assertEqual(payload["current_repository"]["consistency"]["relation"], "ahead")
        self.assertIn("current_base_stale", codes)
        self.assertIn("dirty_worktree", codes)

        resume = discover.build_resume(repo_path=repo.path, control_repo=control.path)
        self.assertTrue(resume["resume"]["inspection_required"])
        self.assertTrue(resume["resume"]["inspection_completed"])
        self.assertTrue(resume["resume"]["intermediate_commits"])
        self.assertTrue(resume["resume"]["diff_stat"])

    def test_status_reports_missing_current_and_unmanaged_remote(self) -> None:
        control = self.make_control()
        repo = self.make_business(
            "unmanaged-business",
            "https://gitee.com/example-mirror-org/not-in-inventory.git",
        )
        payload = discover.build_status(repo_path=repo.path, control_repo=control.path)
        self.assertEqual(payload["project"]["management_state"], "UNMANAGED")
        self.assertEqual(payload["documents"]["current"]["status"], "missing")
        codes = {finding["code"] for finding in payload["findings"]}
        self.assertIn("project_unmanaged", codes)
        self.assertIn("current_missing", codes)

    def test_active_repository_with_incomplete_relay_documents_offers_onboard_first(self) -> None:
        control = self.make_control(
            projects=[
                (
                    "active-project",
                    "gitee.com/example-mirror-org/active-project.git",
                    "projects/active.md",
                )
            ],
            portfolio=[("active-project", "ACTIVE")],
        )
        repo = self.make_business(
            "active-project",
            "https://gitee.com/example-mirror-org/active-project.git",
        )

        payload = discover.build_status(repo_path=repo.path, control_repo=control.path)

        self.assertEqual(payload["project"]["management_state"], "ACTIVE")
        self.assertEqual(payload["available_next_modes"][0], "onboard")

    def test_resume_blocks_when_checkout_is_behind_recorded_base(self) -> None:
        control = self.make_control()
        repo = self.make_business(
            "behind-business",
            "https://gitee.com/example-mirror-org/behind-business.git",
            {
                ".agent/CURRENT.md": (
                    "# Current\nBase commit: _commit_\nBranch: main\n"
                    "Working tree: CLEAN\n## Resume\nIssue: test\n"
                ),
                ".agent/RELAY.md": "# Repo Relay\n",
                "AGENTS.md": "Read `.agent/RELAY.md`.\n",
            },
        )
        old_head = git(repo.path, "rev-parse", "HEAD")
        future_head = repo.snapshot({"README.md": "future\n"}, "future fixture")
        git(repo.path, "update-ref", "refs/heads/main", old_head)
        (repo.path / ".agent" / "CURRENT.md").write_text(
            "# Current\n"
            f"Base commit: {future_head}\n"
            "Branch: main\nWorking tree: DIRTY\n"
            "## Resume\nIssue: test\n",
            encoding="utf-8",
        )

        payload = discover.build_resume(repo_path=repo.path, control_repo=control.path)

        self.assertEqual(payload["current_repository"]["consistency"]["relation"], "behind")
        self.assertFalse(payload["resume"]["can_follow_resume"])
        self.assertFalse(payload["ok"])
        self.assertIn(
            "resume_checkout_behind_base",
            {finding["code"] for finding in payload["findings"]},
        )

    def test_resume_does_not_claim_failed_git_inspection_completed(self) -> None:
        status_payload = {
            "mode": "status",
            "ok": True,
            "current_repository": {
                "path": str(self.root),
                "worktree": "CLEAN",
                "consistency": {
                    "relation": "ahead",
                    "base": "base",
                    "resolved_base": "resolved-base",
                    "head": "head",
                },
            },
            "documents": {
                "current": {
                    "status": "present",
                    "path": str(self.root / ".agent" / "CURRENT.md"),
                    "resume": {"Issue": "test"},
                }
            },
            "findings": [],
        }
        with mock.patch.object(discover, "build_status", return_value=status_payload), mock.patch.object(
            discover,
            "run_git",
            side_effect=[discover.GitResult(1), discover.GitResult(1)],
        ):
            payload = discover.build_resume()

        self.assertFalse(payload["resume"]["inspection_completed"])
        self.assertFalse(payload["resume"]["can_follow_resume"])
        self.assertFalse(payload["ok"])
        self.assertIn(
            "resume_inspection_failed",
            {finding["code"] for finding in payload["findings"]},
        )

    def test_portfolio_only_reads_projects_and_marks_business_scan_not_performed(self) -> None:
        control = self.make_control(
            projects=[
                ("active-project", "gitee.com/example-mirror-org/active-project", "projects/active.md"),
                ("paused-project", "gitee.com/example-mirror-org/paused-project", "projects/paused.md"),
            ],
            portfolio=[("active-project", "ACTIVE"), ("paused-project", "PAUSED")],
        )
        (self.root / "unrelated-business").mkdir()
        payload = discover.build_portfolio(control_repo=control.path)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["portfolio"]["counts"], {"ACTIVE": 1, "PAUSED": 1})
        self.assertEqual(payload["portfolio"]["business_repository_scan"], "not_performed")

    def test_cli_default_status_json_has_key_contract_and_human_output(self) -> None:
        control = self.make_control()
        repo = self.make_business(
            "cli-business",
            "https://gitee.com/example-mirror-org/cli-business.git",
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = discover.main(
                [
                    "status",
                    "--repo",
                    str(repo.path),
                    "--control-repo",
                    str(control.path),
                    "--json",
                ]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(output.getvalue())
        for key in (
            "environment",
            "current_repository",
            "control_repository",
            "documents",
            "project",
            "findings",
            "available_next_modes",
        ):
            self.assertIn(key, payload)
        human = discover.format_human(payload)
        self.assertIn("Current repository:", human)
        self.assertIn("Next modes:", human)

    def test_discovery_source_contains_no_mutating_git_operations(self) -> None:
        source = SCRIPT_PATH.read_text(encoding="utf-8")
        for phrase in ("git commit", "git push", "git pull", "git reset", "git clean"):
            self.assertNotIn(phrase, source)

    def test_default_home_config_is_read_only_and_uses_temp_home(self) -> None:
        home = self.root / "home"
        home.mkdir()
        config_dir = home / ".repo-relay"
        config_dir.mkdir()
        config_path = config_dir / "config.json"
        config_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "control_repo": str(self.root),
                    "control_remote": discover.CANONICAL_REMOTE,
                    "environment_id": "Temp-Home",
                    "scan_roots": [],
                }
            ),
            encoding="utf-8",
        )
        before = config_path.read_bytes()
        with mock.patch.object(Path, "home", return_value=home):
            result = discover.load_config()
        self.assertTrue(result.valid)
        self.assertEqual(config_path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
