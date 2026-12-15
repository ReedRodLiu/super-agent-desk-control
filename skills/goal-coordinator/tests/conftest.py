"""Give the goal-coordinator suite a skills catalog on machines that have none.

The coordinator's plan validation calls the frozen matt-superagent-bridge validator,
which reads the installed DSH skill catalog at ``~/.dsh/skills``. On the operator's
machine that catalog exists, and the suite proves the coordinator against it. On a
fresh checkout or a CI runner it does not, and the whole suite would fail with
MATT_SKILL_MISSING — an environment dependence, not a regression.

The same deal as the bridge's own ``test_installed_catalog.py``: when the installed
catalog is present it wins (the suite stays an integration check against real skills);
when it is absent, this conftest builds a minimal fixture catalog with the exact shape
the validator checks — the eight required skills, the human-only flags the policy
demands, and the to-spec sections the engineering-plan intake reads — and points the
bridge at it with ``MATT_SKILLS_ROOT``. Production code never reads that variable.
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from pathlib import Path

INSTALLED_CATALOG = Path.home() / ".dsh/skills"

# policies/matt-workflow.json human_only_skills: these must NOT be model-invocable.
HUMAN_ONLY = (
    "ask-matt", "grill-with-docs", "wayfinder", "to-spec", "to-tickets",
    "implement", "implement-spec", "handoff", "retro",
)
# Model-invocable members of M4A_REQUIRED_MATT_SKILLS.
MODEL_INVOKABLE = ("tdd", "code-review", "pr")

# The sections build_engineering_intake reads from the to-spec skill document.
TO_SPEC_SECTIONS = (
    "Problem", "Solution", "User stories", "Implementation decisions",
    "Testing decisions", "Out of scope", "Further notes",
)


def _write_skill(root: Path, name: str, *, user_only: bool) -> None:
    directory = root / name
    directory.mkdir(parents=True)
    lines = ["---", f"name: {name}", f"description: {name} fixture"]
    if user_only:
        lines.append("disable-model-invocation: true")
    lines += ["---", "", f"# {name}", ""]
    if name == "to-spec":
        lines += [f"## {section}" for section in TO_SPEC_SECTIONS]
    (directory / "SKILL.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if not INSTALLED_CATALOG.exists():
    _fixture_root = Path(tempfile.mkdtemp(prefix="dsh-matt-skills-fixture-"))
    for name in HUMAN_ONLY:
        _write_skill(_fixture_root, name, user_only=True)
    for name in MODEL_INVOKABLE:
        _write_skill(_fixture_root, name, user_only=False)
    os.environ["MATT_SKILLS_ROOT"] = str(_fixture_root)


    def _remove_fixture_catalog() -> None:
        shutil.rmtree(_fixture_root, ignore_errors=True)


    atexit.register(_remove_fixture_catalog)
