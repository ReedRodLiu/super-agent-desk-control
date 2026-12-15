#!/usr/bin/env python3
"""Tests for the M4-A Goal -> Spec -> Issues -> Ticket planning adapter."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


HERE = Path(__file__).resolve()
SKILL_ROOT = HERE.parents[1]
SCRIPT = SKILL_ROOT / "scripts/matt_bridge.py"
SPEC = importlib.util.spec_from_file_location("matt_bridge_m4a", SCRIPT)
assert SPEC and SPEC.loader
bridge = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = bridge
SPEC.loader.exec_module(bridge)


REQUIRED = (
    "ask-matt",
    "grill-with-docs",
    "to-spec",
    "to-tickets",
    "implement",
    "implement-spec",
    "tdd",
    "code-review",
    "pr",
)
USER_ONLY = {"ask-matt", "grill-with-docs", "to-spec", "to-tickets", "implement", "implement-spec"}


def write_skill(root: Path, name: str, *, user_only: bool) -> None:
    directory = root / name
    directory.mkdir(parents=True)
    lines = ["---", f"name: {name}", f"description: {name} fixture"]
    if user_only:
        lines.append("disable-model-invocation: true")
    lines += ["---", "", f"# {name}", ""]
    if name == "to-spec":
        lines += [
            "## Problem",
            "## Solution",
            "## User stories",
            "## Implementation decisions",
            "## Testing decisions",
            "## Out of scope",
            "## Further notes",
        ]
    (directory / "SKILL.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


class EngineeringPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.skills = self.base / "skills"
        self.skills.mkdir()
        for name in REQUIRED:
            write_skill(self.skills, name, user_only=name in USER_ONLY)
        self.repo_root = self.base / "repo"
        self.repo_root.mkdir()
        (self.repo_root / ".agent").mkdir()
        (self.repo_root / "src").mkdir()
        (self.repo_root / "src" / "summary.js").write_text(
            "export function summarizeStatus(status) { return status; }\n",
            encoding="utf-8",
        )
        (self.repo_root / ".agent" / "CURRENT.md").write_text("# Current\n\nResume here.\n", encoding="utf-8")
        (self.repo_root / ".agent" / "RELAY.md").write_text("# Relay\n\nHandoff.\n", encoding="utf-8")
        (self.repo_root / "AGENTS.md").write_text("# Agents\n\nRead-only fixture.\n", encoding="utf-8")
        (self.repo_root / "README.md").write_text("# Fixture\n\nNon-sensitive project.\n", encoding="utf-8")
        self.repo = "ReedRodLiu/super-agent-desk-control"
        self.project = {
            "project_id": "pilot-m4a",
            "states": {"portfolio": "ACTIVE", "portfolio_valid": True},
            "verification": {"status": "CURRENT"},
            "workspace": {"access": "ACCESSIBLE", "path": str(self.repo_root)},
            "canonical_repository": self.repo,
            "current": "Implement the fixture summary",
        }
        self.project_path = self.base / "project.json"
        self.project_path.write_text(json.dumps(self.project), encoding="utf-8")
        self.existing_path = self.base / "existing.json"
        self.existing_path.write_text("[]", encoding="utf-8")
        self.plan = {
            "goal": "Add a bounded read-only fixture summary",
            "project_id": "pilot-m4a",
            "repository": self.repo,
            "spec": {
                "problem": "Operators lack a small fixture summary.",
                "solution": "Add one read-only summary field.",
                "user_stories": [
                    "As a maintainer I want a bounded fixture summary so that I can verify the plan."
                ],
                "implementation_decisions": ["Keep the seam read-only."],
                "testing_decisions": ["Test the public summary seam."],
                "out_of_scope": ["No GitHub publication."],
                "further_notes": ["Local draft only."],
            },
            "issues": [
                {
                    "id": "issue-1",
                    "title": "Add the read-only fixture summary seam",
                    "what_to_build": "Add the smallest public summary seam.",
                    "acceptance_criteria": ["The summary is read-only."],
                    "blocked_by": [],
                    "spec_refs": ["problem", "solution"],
                    "testing": ["Public seam test."],
                    "source_refs": ["current", "source:src/summary.js"],
                    "dsh_ticket": {
                        "title": "Implement the fixture summary seam",
                        "branch_template": "agent/{ticket_short_name}",
                        "branch_intent": "implement the fixture summary seam",
                        "worker": "one",
                    },
                },
                {
                    "id": "issue-2",
                    "title": "Verify the fixture summary",
                    "what_to_build": "Verify the public seam with a test.",
                    "acceptance_criteria": ["The public seam test passes."],
                    "blocked_by": ["issue-1"],
                    "spec_refs": ["testing_decisions"],
                    "testing": ["Run node --test."],
                    "source_refs": ["source:src/summary.js"],
                    "dsh_ticket": {
                        "title": "Verify the fixture summary",
                        "branch_template": "agent/{ticket_short_name}",
                        "branch_intent": "verify the fixture summary seam",
                        "worker": "one",
                    },
                },
            ],
            "published": False,
            "writes_performed": False,
        }
        self.plan_path = self.base / "plan.json"
        self.plan_path.write_text(json.dumps(self.plan), encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def intake(self, **overrides):
        return bridge.build_engineering_intake(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            skills_root=str(self.skills),
            **overrides,
        )

    def test_intake_accepts_active_synthetic_project(self) -> None:
        result = self.intake()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["mode"], "INTAKE")
        self.assertFalse(result["writes_performed"])
        self.assertEqual(result["project"]["id"], "pilot-m4a")
        self.assertEqual(
            {source["kind"] for source in result["sources"]},
            {"current", "relay", "agents", "readme"},
        )
        self.assertTrue(result["admission"]["allowed"], result["admission"])
        self.assertEqual(result["matt"]["mode"], "A")
        self.assertTrue(result["matt"]["catalog_count"] >= len(REQUIRED))
        self.assertEqual(result["authority"]["second_task_database"], False)

    def test_planning_sources_deduplicate_repeated_paths(self) -> None:
        sources = bridge._planning_sources(self.repo_root, [".agent/CURRENT.md", "src/summary.js"])
        self.assertEqual(len(sources), 5)
        self.assertEqual(len({source["path"] for source in sources}), 5)
        self.assertEqual(sources[4]["kind"], "source:src/summary.js")

    def test_intake_rejects_paused_project(self) -> None:
        self.project["states"]["portfolio"] = "PAUSED"
        self.project_path.write_text(json.dumps(self.project), encoding="utf-8")
        result = self.intake()
        self.assertFalse(result["ok"])
        self.assertIn("PROJECT_STATE_PAUSED", result["reasons"])
        self.assertIsNone(result["admission"])
        self.assertEqual(result["sources"], [])

    def test_intake_rejects_blocked_and_sync_required(self) -> None:
        for state in ("BLOCKED", "SYNC_REQUIRED"):
            with self.subTest(state=state):
                project = copy.deepcopy(self.project)
                project["states"]["portfolio"] = state
                self.project_path.write_text(json.dumps(project), encoding="utf-8")
                result = self.intake()
                self.assertFalse(result["ok"])
                self.assertIn(f"PROJECT_STATE_{state}", result["reasons"])

    def test_intake_accepts_github_url_canonical_repository(self) -> None:
        self.project["canonical_repository"] = "https://github.com/ReedRodLiu/super-agent-desk-control"
        self.project_path.write_text(json.dumps(self.project), encoding="utf-8")
        result = self.intake()
        self.assertTrue(result["ok"], result)

    def test_intake_rejects_repository_mismatch(self) -> None:
        self.project["canonical_repository"] = "other/repository"
        self.project_path.write_text(json.dumps(self.project), encoding="utf-8")
        result = self.intake()
        self.assertFalse(result["ok"])
        self.assertIn("PROJECT_REPOSITORY_MISMATCH", result["reasons"])

    def test_plan_validation_accepts_valid_draft(self) -> None:
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            existing_issues_path=str(self.existing_path),
            skills_root=str(self.skills),
        )
        self.assertTrue(result["ok"], result["validation"])
        self.assertFalse(result["published"])
        self.assertFalse(result["writes_performed"])
        self.assertEqual(result["execution_order"], ["issue-1", "issue-2"])
        self.assertEqual(len(result["ticket_mapping"]), 2)
        self.assertEqual(result["duplicate_check"]["count"], 0)
        self.assertTrue(result["validation"]["ok"])

    def test_plan_validation_accepts_single_issue_draft(self) -> None:
        plan = copy.deepcopy(self.plan)
        plan["issues"] = [plan["issues"][0]]
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            existing_issues_path=str(self.existing_path),
            skills_root=str(self.skills),
        )
        self.assertTrue(result["ok"], result["validation"])
        self.assertEqual(result["execution_order"], ["issue-1"])
        self.assertEqual(len(result["ticket_mapping"]), 1)

    def test_plan_rejects_dependency_cycle(self) -> None:
        plan = copy.deepcopy(self.plan)
        plan["issues"][1]["blocked_by"] = ["issue-2"]
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            existing_issues_path=str(self.existing_path),
            skills_root=str(self.skills),
        )
        self.assertFalse(result["ok"])
        self.assertIn("DEPENDENCY_CYCLE", result["validation"]["errors"])

    def test_plan_rejects_existing_pull_request_duplicate(self) -> None:
        pulls = self.base / "pulls.json"
        pulls.write_text(
            json.dumps([{"title": self.plan["issues"][0]["title"]}]), encoding="utf-8"
        )
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            existing_issues_path=str(self.existing_path),
            existing_pulls_path=str(pulls),
            skills_root=str(self.skills),
        )
        self.assertFalse(result["ok"])
        self.assertIn("DUPLICATE_EXISTING_PULL_REQUEST", result["validation"]["errors"])
        self.assertEqual(result["duplicate_check"]["pull_request_count"], 1)

    def test_fixture_admission_override_requires_read_only_exact_repo(self) -> None:
        project = copy.deepcopy(self.project)
        project["planning_admission"] = {
            "allowed": True,
            "action": "read",
            "repository": self.repo,
            "source": "pilot-test-policy",
        }
        self.project_path.write_text(json.dumps(project), encoding="utf-8")
        result = self.intake()
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["admission"]["local_fixture"])
        self.assertEqual(result["admission"]["action"], "read")

        project["planning_admission"]["action"] = "write"
        self.project_path.write_text(json.dumps(project), encoding="utf-8")
        result = self.intake()
        self.assertFalse(result["ok"])
        self.assertIn("ADMISSION_ACTION_NOT_READ", result["reasons"])

        project["planning_admission"]["action"] = "read"
        project["planning_admission"]["repository"] = "other/repository"
        self.project_path.write_text(json.dumps(project), encoding="utf-8")
        result = self.intake()
        self.assertFalse(result["ok"])
        self.assertIn("ADMISSION_REPOSITORY_MISMATCH", result["reasons"])

    def test_plan_rejects_existing_duplicate(self) -> None:
        self.existing_path.write_text(
            json.dumps([{"title": self.plan["issues"][0]["title"]}]),
            encoding="utf-8",
        )
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            existing_issues_path=str(self.existing_path),
            skills_root=str(self.skills),
        )
        self.assertFalse(result["ok"])
        self.assertIn("DUPLICATE_EXISTING_ISSUE", result["validation"]["errors"])

    def test_plan_rejects_user_only_skill(self) -> None:
        plan = copy.deepcopy(self.plan)
        plan["issues"][0]["skills"] = ["to-spec"]
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            existing_issues_path=str(self.existing_path),
            skills_root=str(self.skills),
        )
        self.assertFalse(result["ok"])
        self.assertIn("USER_ONLY_SKILL_IN_PLAN", result["validation"]["errors"])

    def test_plan_rejects_claimed_side_effects(self) -> None:
        plan = copy.deepcopy(self.plan)
        plan["published"] = True
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            existing_issues_path=str(self.existing_path),
            skills_root=str(self.skills),
        )
        self.assertFalse(result["ok"])
        self.assertIn("PLAN_CLAIMS_SIDE_EFFECTS", result["validation"]["errors"])

    def test_intake_rejects_source_outside_repo(self) -> None:
        result = bridge.build_engineering_intake(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["../outside.js"],
            skills_root=str(self.skills),
        )
        self.assertFalse(result["ok"])
        self.assertTrue(any(reason.startswith("SOURCE_PATH_OUTSIDE_REPO") for reason in result["reasons"]))

    def test_plan_rejects_unknown_source_ref(self) -> None:
        plan = copy.deepcopy(self.plan)
        plan["issues"][0]["source_refs"] = ["source:not-read.md"]
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            existing_issues_path=str(self.existing_path),
            skills_root=str(self.skills),
        )
        self.assertFalse(result["ok"])
        self.assertIn("ISSUE_issue-1_SOURCE_REFS_UNKNOWN", result["validation"]["errors"])

    def test_plan_requires_duplicate_check_source(self) -> None:
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            skills_root=str(self.skills),
        )
        self.assertFalse(result["ok"])
        self.assertIn("DUPLICATE_CHECK_UNAVAILABLE", result["validation"]["errors"])

    def test_plan_uses_host_branch_template_not_fixed_branch(self) -> None:
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            existing_issues_path=str(self.existing_path),
            skills_root=str(self.skills),
        )
        self.assertTrue(result["ok"], result["validation"])
        mapping = result["ticket_mapping"][0]
        self.assertEqual(mapping["branch_template"], "agent/{ticket_short_name}")
        self.assertEqual(mapping["branch_resolution"], "DSH_SUPERAGENT_NAME/ticket-shortName")
        self.assertNotIn("branch", mapping["dsh_ticket"])

    def test_resolve_ticket_branch_uses_host_short_name(self) -> None:
        self.assertEqual(
            bridge.resolve_ticket_branch("agent/{ticket_short_name}", "multiply-export-a100053612c8"),
            "agent/multiply-export-a100053612c8",
        )
        with self.assertRaises(bridge.PlanningError):
            bridge.resolve_ticket_branch("agent/*", "multiply-export-a100053612c8")
        with self.assertRaises(bridge.PlanningError):
            bridge.resolve_ticket_branch("agent/{ticket_short_name}", "../../main")

    def test_plan_rejects_fixed_agent_branch(self) -> None:
        plan = copy.deepcopy(self.plan)
        plan["issues"][0]["dsh_ticket"]["branch"] = "agent/m4a-summary"
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            existing_issues_path=str(self.existing_path),
            skills_root=str(self.skills),
        )
        self.assertFalse(result["ok"])
        self.assertIn("ISSUE_issue-1_TICKET_BRANCH_FIXED", result["validation"]["errors"])

    def test_plan_rejects_arbitrary_agent_template(self) -> None:
        plan = copy.deepcopy(self.plan)
        plan["issues"][0]["dsh_ticket"]["branch_template"] = "agent/*"
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            existing_issues_path=str(self.existing_path),
            skills_root=str(self.skills),
        )
        self.assertFalse(result["ok"])
        self.assertIn("ISSUE_issue-1_TICKET_BRANCH_TEMPLATE_INVALID", result["validation"]["errors"])

    def test_plan_requires_branch_intent(self) -> None:
        plan = copy.deepcopy(self.plan)
        del plan["issues"][0]["dsh_ticket"]["branch_intent"]
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        result = bridge.build_engineering_plan(
            goal="Add a bounded read-only fixture summary",
            project_id="pilot-m4a",
            repository=self.repo,
            plan_path=str(self.plan_path),
            project_json=str(self.project_path),
            repo_path=str(self.repo_root),
            source_paths=["src/summary.js"],
            existing_issues_path=str(self.existing_path),
            skills_root=str(self.skills),
        )
        self.assertFalse(result["ok"])
        self.assertIn("ISSUE_issue-1_TICKET_BRANCH_INTENT_MISSING", result["validation"]["errors"])


if __name__ == "__main__":
    unittest.main()
