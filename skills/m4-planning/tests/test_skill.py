#!/usr/bin/env python3
"""Contract tests for the M4 planning orchestration Skill."""

from __future__ import annotations

import unittest
from pathlib import Path


SKILL = Path(__file__).parents[1] / "SKILL.md"


class M4PlanningSkillTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = SKILL.read_text(encoding="utf-8")

    def test_model_invocable_and_has_no_second_database(self) -> None:
        self.assertIn("name: m4-planning", self.text)
        self.assertNotIn("disable-model-invocation: true", self.text)
        self.assertIn("No second task database", self.text)
        self.assertIn("Never publish", self.text)

    def test_orchestration_contract_is_explicit(self) -> None:
        for token in (
            "engineering-plan",
            "--existing-issues",
            "--existing-prs",
            "published=false",
            "writes_performed=false",
            "do not invoke user-only Matt skills",
            "stop and ask",
        ):
            self.assertIn(token.lower(), self.text.lower())
        self.assertIn("spec.md", self.text)
        self.assertIn("issues.md", self.text)
        self.assertIn("plan.json", self.text)

    def test_hard_stops_cover_side_effects(self) -> None:
        for token in ("No GitHub Issue/PR creation", "No branch push", "No merge", "No Worker"):
            self.assertIn(token.lower(), self.text.lower())


if __name__ == "__main__":
    unittest.main()
