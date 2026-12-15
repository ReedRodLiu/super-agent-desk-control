#!/usr/bin/env python3
"""Install the M2.5 project-control skills into the isolated superagent profile.

It never writes to ~/.dsh/skills, ~/.agents/skills, desktop or web profiles, and
never starts the SuperAgent service. It only creates profile-local Matt copies
and a new skill-filesystem entry in the superagent profile patch.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATT_SKILLS = (
    "ask-matt",
    "grill-with-docs",
    "wayfinder",
    "to-spec",
    "to-tickets",
    "implement",
    "code-review",
    "tdd",
    "research",
    "pr",
    "handoff",
)
EXCLUDED = ("software-factory", "implement-spec")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default="superagent")
    parser.add_argument("--dsh-home", default=os.environ.get("DSH_HOME", str(Path.home() / ".dsh")))
    parser.add_argument("--source-skills", default=str(Path.home() / ".dsh/skills"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.profile in {"desktop", "web"}:
        print("refusing to modify desktop/web profile", file=sys.stderr)
        return 2
    profile = Path(args.dsh_home).expanduser() / "profiles" / args.profile
    if not profile.is_dir():
        print(f"profile not found: {profile}", file=sys.stderr)
        return 2
    source = Path(args.source_skills).expanduser()
    missing = [name for name in MATT_SKILLS if not (source / name / "SKILL.md").is_file()]
    if missing:
        print(f"missing Matt skills in {source}: {missing}", file=sys.stderr)
        return 2
    target = profile / "m25-skills" / "matt"
    project_skills = ROOT / "skills"
    patch = profile / "cordis.patch.yml"
    plan = {
        "profile": str(profile),
        "project_skill_root": str(project_skills),
        "matt_skill_root": str(target),
        "matt_skills": list(MATT_SKILLS),
        "excluded": list(EXCLUDED),
        "patch": str(patch),
        "started": False,
        "writes_shared_skills": False,
    }
    if args.dry_run:
        plan["dry_run"] = True
        print(json.dumps(plan, ensure_ascii=False, indent=2))
        return 0

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    if patch.exists():
        backup = patch.with_name(f"cordis.patch.yml.bak-m25-{stamp}")
        shutil.copy2(patch, backup)
        plan["patch_backup"] = str(backup)
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    for name in MATT_SKILLS:
        shutil.copytree(source / name, target / name)
    plan["copied"] = len(MATT_SKILLS)

    text = patch.read_text(encoding="utf-8") if patch.exists() else ""
    if "superagent-custom-skills" not in text:
        block = f"""
# M2.5 profile-local skill roots. Do not install these into ~/.dsh/skills.
- insert:
    - id: superagent-custom-skills
      name: '@deepseek-ai/dsh-skill-filesystem'
      config:
        providerName: superagent-custom
        includeDefaultRoots: false
        customSkillDirs:
          - {project_skills}
          - {target}
"""
        patch.write_text(text.rstrip() + "\n" + block, encoding="utf-8")
        plan["patch_updated"] = True
    else:
        plan["patch_updated"] = False
    print(json.dumps(plan, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
