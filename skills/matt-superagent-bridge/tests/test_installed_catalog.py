#!/usr/bin/env python3
"""Integration checks against the actual local DSH skill catalog."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path


HERE = Path(__file__).resolve()
SKILL_ROOT = HERE.parents[1]
SCRIPT = SKILL_ROOT / "scripts/matt_bridge.py"
SPEC = importlib.util.spec_from_file_location("matt_bridge_actual", SCRIPT)
assert SPEC and SPEC.loader
bridge = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = bridge
SPEC.loader.exec_module(bridge)


@unittest.skipUnless(Path.home().joinpath(".dsh/skills").exists(), "no installed DSH skill catalog")
class InstalledCatalogTests(unittest.TestCase):
    def test_actual_catalog_has_expected_invocation_flags(self) -> None:
        catalog = bridge.load_catalog()
        self.assertGreaterEqual(catalog["count"], 30)
        by_name = {skill["name"]: skill for skill in catalog["skills"]}
        for name in ("to-spec", "to-tickets", "implement", "implement-spec", "ask-matt", "wayfinder", "handoff"):
            self.assertIn(name, by_name)
            self.assertFalse(by_name[name]["model_invocable"], name)
        self.assertTrue(by_name["tdd"]["model_invocable"])
        self.assertTrue(by_name["code-review"]["model_invocable"])

    def test_actual_feature_plan_is_mode_a_and_read_only(self) -> None:
        plan = bridge.build_plan(
            kind="feature",
            task="M2 compatibility check",
            repository="ReedRodLiu/super-agent-desk-control",
            action="read",
            skills_root=None,
        )
        self.assertTrue(plan["allowed"], plan["reasons"])
        self.assertNotIn("implement-spec", [step["skill"] for step in plan["steps"]])
        self.assertIn("human.to-spec", plan["human_checkpoints"])
        self.assertTrue(plan["checks"]["all_user_only_steps_are_human"])


if __name__ == "__main__":
    unittest.main()
