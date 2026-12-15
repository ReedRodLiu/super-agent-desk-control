#!/usr/bin/env python3
"""Tests for the minimal Matt bridge."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path


HERE = Path(__file__).resolve()
SKILL_ROOT = HERE.parents[1]
SCRIPT = SKILL_ROOT / "scripts/matt_bridge.py"
SPEC = importlib.util.spec_from_file_location("matt_bridge", SCRIPT)
assert SPEC and SPEC.loader
bridge = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = bridge
SPEC.loader.exec_module(bridge)


def write_skill(root: Path, name: str, *, disable: bool | None = None, user: bool | None = None) -> None:
    directory = root / name
    directory.mkdir(parents=True)
    lines = ["---", f"name: {name}", f"description: {name} fixture"]
    if disable is not None:
        lines.append(f"disable-model-invocation: {'true' if disable else 'false'}")
    if user is not None:
        lines.append(f"user-invocable: {'true' if user else 'false'}")
    lines += ["---", "", f"# {name}", "", "Fixture skill."]
    (directory / "SKILL.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


class MattBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "skills"
        self.root.mkdir()
        write_skill(self.root, "ask-matt", disable=True)
        write_skill(self.root, "grill-with-docs", disable=True)
        write_skill(self.root, "wayfinder", disable=True)
        write_skill(self.root, "to-spec", disable=True)
        write_skill(self.root, "to-tickets", disable=True)
        write_skill(self.root, "implement", disable=True)
        write_skill(self.root, "implement-spec", disable=True)
        write_skill(self.root, "code-review")
        write_skill(self.root, "tdd")
        self.repo = "ReedRodLiu/super-agent-desk-control"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_catalog_flags_and_manifest(self) -> None:
        catalog = bridge.load_catalog(self.root)
        self.assertEqual(catalog["count"], 9)
        by_name = {skill["name"]: skill for skill in catalog["skills"]}
        self.assertFalse(by_name["to-spec"]["model_invocable"])
        self.assertTrue(by_name["to-spec"]["user_invocable"])
        self.assertTrue(by_name["code-review"]["model_invocable"])
        self.assertTrue(by_name["tdd"]["model_invocable"])
        self.assertEqual(len(catalog["manifest_sha256"]), 64)
        self.assertEqual(catalog["duplicates"], [])

    def test_feature_plan_allows_read_and_marks_human_checkpoints(self) -> None:
        plan = bridge.build_plan(
            kind="feature",
            task="Add a read-only report",
            repository=self.repo,
            action="read",
            skills_root=str(self.root),
        )
        self.assertTrue(plan["allowed"], plan["reasons"])
        self.assertEqual(plan["mode"], "A")
        self.assertTrue(plan["checks"]["no_implement_spec"])
        self.assertTrue(plan["checks"]["all_user_only_steps_are_human"])
        ids = [step["id"] for step in plan["steps"]]
        self.assertIn("human.to-spec", ids)
        self.assertIn("human.to-tickets", ids)
        self.assertIn("human.implement", ids)
        self.assertNotIn("implement-spec", [step["skill"] for step in plan["steps"]])
        self.assertIn("human.to-spec", plan["human_checkpoints"])
        provenance = {item["name"]: item for item in plan["provenance"]}
        self.assertFalse(provenance["to-spec"]["model_invocable"])
        self.assertEqual(len(provenance["to-spec"]["sha256"]), 64)

    def test_write_plan_is_blocked_by_level_zero_gate(self) -> None:
        plan = bridge.build_plan(
            kind="implementation",
            task="Implement the change",
            repository=self.repo,
            action="write",
            skills_root=str(self.root),
        )
        self.assertFalse(plan["allowed"])
        self.assertIn("LEVEL_0_READ_ONLY", plan["reasons"])
        self.assertFalse(plan["gate"]["allowed"])

    def test_mode_b_is_rejected(self) -> None:
        plan = bridge.build_plan(
            kind="feature",
            task="Use implement-spec",
            repository=self.repo,
            action="read",
            mode="B",
            skills_root=str(self.root),
        )
        self.assertFalse(plan["allowed"])
        self.assertIn("MODE_B_NOT_APPROVED", plan["reasons"])

    def test_gate_read_allowed_write_denied(self) -> None:
        read = bridge.run_admission(self.repo, "read")
        write = bridge.run_admission(self.repo, "write")
        unknown = bridge.run_admission("https://github.com/other/repo", "read")
        self.assertTrue(read["allowed"], read)
        self.assertFalse(write["allowed"])
        self.assertIn("LEVEL_0_READ_ONLY", write["reasons"])
        self.assertFalse(unknown["allowed"])
        self.assertIn("REPOSITORY_NOT_ALLOWED", unknown["reasons"])

    def test_simulated_flow_has_no_side_effects(self) -> None:
        result = bridge.build_simulation(
            kind="feature",
            requirement="Add a read-only portfolio report",
            repository=self.repo,
            skills_root=str(self.root),
        )
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["mode"], "SIMULATION")
        self.assertFalse(result["side_effects"])
        self.assertFalse(result["published"])
        self.assertEqual(result["simulated_spec"]["status"], "draft_local_only")
        self.assertTrue(all(ticket["publish"] is False for ticket in result["simulated_tickets"]))
        self.assertIn("to-spec", result["required_skills"])
        self.assertIn("human.to-spec", result["human_checkpoints"])
        self.assertNotIn("implement-spec", result["required_skills"])
        self.assertTrue(result["gate"]["allowed"])

    def test_audit_output_has_policy_and_catalog(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = bridge.main(["audit", "--skills-root", str(self.root)])
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["catalog"]["count"], 9)
        self.assertEqual(payload["policy"]["mode"], "A")


if __name__ == "__main__":
    unittest.main()
