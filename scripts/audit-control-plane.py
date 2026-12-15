#!/usr/bin/env python3
"""Deterministic control-plane audit for Project Control docs, skills, links, and state vocabularies."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

PORTFOLIO_STATES = {"ACTIVE", "WAITING", "BLOCKED", "PAUSED", "SYNC_REQUIRED", "DONE"}
ALWAYS_LOADED_BUDGET = 40

_FENCED_BLOCK_RE = re.compile(r"```.*?```", re.DOTALL)
_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)\)")
_FRONTMATTER_RE = re.compile(r"^---\n(.*?)\n---\n", re.DOTALL)
_INVENTORY_SUMMARY_RE = re.compile(r"\((projects/[a-zA-Z0-9_.-]+\.md)\)")


def _iter_audited_markdown(root: Path) -> list[Path]:
    candidates: list[Path] = [
        root / "AGENTS.md",
        root / "README.md",
        root / "QUICKSTART.md",
        root / ".agent" / "RELAY.md",
        root / "PROJECTS.md",
        root / "INVENTORY.md",
        root / "scripts" / "launcher" / "README.md",
        root / "examples" / "pilot-project.example.json",
    ]
    candidates.extend(sorted((root / "skills").glob("*/SKILL.md")))
    candidates.extend(sorted((root / "skills").glob("*/README.md")))
    candidates.extend(sorted((root / "skills" / "repo-relay" / "references").glob("*.md")))
    return [path for path in candidates if path.is_file()]


def _is_external_or_placeholder(target: str) -> bool:
    if target.startswith("#"):
        return True
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target):
        return True
    return "<" in target or ">" in target


def _check_links(root: Path, files: list[Path], violations: list[str]) -> None:
    for md_path in files:
        rel_src = md_path.relative_to(root).as_posix()
        text = _FENCED_BLOCK_RE.sub("", md_path.read_text(encoding="utf-8"))
        for match in _MD_LINK_RE.finditer(text):
            raw_target = match.group(1)
            if _is_external_or_placeholder(raw_target):
                continue
            target_path = raw_target.split("#", 1)[0]
            if not target_path:
                continue
            resolved = (md_path.parent / target_path).resolve()
            if not resolved.exists():
                violations.append(f"{rel_src}: broken local link ({raw_target})")


def _check_skill_frontmatter(root: Path, violations: list[str]) -> None:
    skills_dir = root / "skills"
    if not skills_dir.is_dir():
        return
    for skill_md in sorted(skills_dir.glob("*/SKILL.md")):
        rel_path = skill_md.relative_to(root).as_posix()
        text = skill_md.read_text(encoding="utf-8")
        fm_match = _FRONTMATTER_RE.match(text)
        if not fm_match:
            violations.append(f"{rel_path}: missing YAML frontmatter")
            continue
        fields: dict[str, str] = {}
        for line in fm_match.group(1).splitlines():
            if ":" in line and not line.startswith((" ", "\t")):
                key, value = line.split(":", 1)
                fields[key.strip()] = value.strip().strip('"').strip("'")
        expected_name = skill_md.parent.name
        if fields.get("name") != expected_name:
            violations.append(
                f"{rel_path}: frontmatter name {fields.get('name')!r} != directory {expected_name!r}"
            )
        if not fields.get("description"):
            violations.append(f"{rel_path}: missing non-empty frontmatter description")


def _check_portfolio_states(root: Path, violations: list[str]) -> None:
    projects_md = root / "PROJECTS.md"
    if not projects_md.is_file():
        return
    in_dashboard = False
    header_seen = False
    for lineno, line in enumerate(projects_md.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("## "):
            in_dashboard = stripped == "## Dashboard"
            header_seen = False
            continue
        if not in_dashboard or not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if not header_seen:
            header_seen = True
            continue
        if all(set(cell) <= {"-", ":"} and cell for cell in cells):
            continue
        if len(cells) < 2:
            continue
        project_name, state = cells[0], cells[1]
        if state not in PORTFOLIO_STATES:
            violations.append(
                f"PROJECTS.md:{lineno}: invalid Portfolio state {state!r} for {project_name!r}"
            )


def _check_inventory_summaries(root: Path, violations: list[str]) -> None:
    inventory_md = root / "INVENTORY.md"
    if not inventory_md.is_file():
        return
    text = _FENCED_BLOCK_RE.sub("", inventory_md.read_text(encoding="utf-8"))
    for match in _INVENTORY_SUMMARY_RE.finditer(text):
        rel_summary = match.group(1)
        if not (root / rel_summary).is_file():
            violations.append(f"INVENTORY.md: missing summary file ({rel_summary})")


def _check_always_loaded_budget(root: Path, violations: list[str]) -> None:
    for rel_path in ("AGENTS.md", ".agent/RELAY.md"):
        target = root / rel_path
        if not target.is_file():
            continue
        line_count = len(target.read_text(encoding="utf-8").splitlines())
        if line_count > ALWAYS_LOADED_BUDGET:
            violations.append(
                f"{rel_path}: {line_count} lines exceeds always-loaded budget ({ALWAYS_LOADED_BUDGET})"
            )


def audit_control_plane(root: Path) -> list[str]:
    """Return sorted invariant violation messages for a Project Control root."""
    root = root.resolve()
    violations: list[str] = []
    audited_files = _iter_audited_markdown(root)
    _check_links(root, audited_files, violations)
    _check_skill_frontmatter(root, violations)
    _check_portfolio_states(root, violations)
    _check_inventory_summaries(root, violations)
    _check_always_loaded_budget(root, violations)
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit Project Control prose, links, skills, and states.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Path to the Project Control checkout root.",
    )
    args = parser.parse_args(argv)
    violations = audit_control_plane(args.root)
    if violations:
        for item in violations:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    print(f"OK: control-plane audit passed ({args.root})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
