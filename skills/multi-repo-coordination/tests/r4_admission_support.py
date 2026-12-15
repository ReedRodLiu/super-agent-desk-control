"""Shared support for the R4 admission-lane tests (SPEC-GAP-2).

Builds a fully offline world for the REAL ``coordination.py admit`` CLI:

- two throwaway git workspaces (acme/alpha, acme/beta) via m4b_test_support;
- a temporary Portfolio control repo (PROJECTS.md / INVENTORY.md /
  projects/<id>.md) that the real portfolio scanner reads — no live store;
- a stub ``gh`` executable answering only the exact read-only argv shapes
  GitHubCLI issues, with mutable state in gh-state.json (wrong repo id /
  HEAD mismatch negatives flip values here);
- throwaway ed25519 keys + signed round authorizations produced through the
  human CLI signer (goal_coordinator.signing), never inside the coordinator.

Nothing here touches the network, a real GitHub endpoint, or a real store.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import m4b_test_support as support

COORDINATION = Path(__file__).resolve().parents[1] / "scripts" / "coordination.py"
PORTFOLIO = (Path(__file__).resolve().parents[2] / "portfolio-supervisor"
             / "scripts" / "portfolio.py")
GOAL_COORDINATOR_SCRIPTS = Path(__file__).resolve().parents[2] / "goal-coordinator" / "scripts"

if str(GOAL_COORDINATOR_SCRIPTS) not in sys.path:  # signing/round_admission are the human/verify halves
    sys.path.insert(0, str(GOAL_COORDINATOR_SCRIPTS))
from goal_coordinator import round_admission, signing  # noqa: E402

CONTROL_REMOTE = "https://github.com/ReedRodLiu/super-agent-desk-control.git"
ENVIRONMENT = "example-environment"
REPO_ID = {"acme/alpha": 701, "acme/beta": 702}

_GH_STUB = """#!/usr/bin/env python3
import json, os, sys
state = json.load(open(os.environ["R4_GH_STATE"]))
args = sys.argv[1:]
if len(args) >= 2 and args[0] == "api":
    path = args[1]
    if "/commits/" in path:
        slug = path.split("/")[1] + "/" + path.split("/")[2]
        print(json.dumps({"sha": state["heads"][slug]}))
        sys.exit(0)
    slug = "/".join(path.split("/")[1:3])
    print(json.dumps(state["repos"][slug]))
    sys.exit(0)
if len(args) >= 2 and args[1] == "list":
    print("[]")
    sys.exit(0)
sys.stderr.write("stub gh: unsupported argv %r\\n" % (args,))
sys.exit(127)
"""


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(seconds_from_now: float) -> str:
    return (_now() + dt.timedelta(seconds=seconds_from_now)).strftime("%Y-%m-%dT%H:%M:%SZ")


def build(root: Path) -> dict:
    """Create the scene; returns the dict _run() consumes."""
    workspaces = {}
    heads = {}
    for slug in ("acme/alpha", "acme/beta"):
        name = slug.split("/")[1]
        path = root / "workspaces" / name
        heads[slug] = support.init_repo(path, slug)
        workspaces[name] = path

    bin_dir = root / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    gh = bin_dir / "gh"
    gh.write_text(_GH_STUB)
    gh.chmod(0o755)
    state_path = root / "gh-state.json"
    gh_state = {
        "repos": {slug: {"id": REPO_ID[slug], "full_name": slug,
                         "private": False, "default_branch": "main"} for slug in REPO_ID},
        "heads": heads,
    }
    state_path.write_text(json.dumps(gh_state))

    control = root / "control"
    (control / "projects").mkdir(parents=True, exist_ok=True)
    support.git(control, "init", "-q", "-b", "main")
    support.git(control, "config", "user.email", "r4-test@example.invalid")
    support.git(control, "config", "user.name", "R4 Test")
    support.git(control, "remote", "add", "origin", CONTROL_REMOTE)
    (control / "projects").mkdir(exist_ok=True)
    for slug, name in (("acme/alpha", "alpha"), ("acme/beta", "beta")):
        (control / "projects" / f"{name}.md").write_text(
            f"# {slug}\n\n### {ENVIRONMENT}\n\n{workspaces[name]}\n\n"
            f"branch: main\nlocal HEAD: `{heads[slug]}`\n",
            encoding="utf-8")
    (control / "PROJECTS.md").write_text(
        "# Projects\n\n"
        "| Project | State | Environment | Current | Resume | Notes |\n"
        "| ------- | ----- | ----------- | ------- | ------ | ----- |\n"
        f"| alpha | ACTIVE | {ENVIRONMENT} | projects/alpha.md | - | - |\n"
        f"| beta | ACTIVE | {ENVIRONMENT} | projects/beta.md | - | - |\n",
        encoding="utf-8")
    (control / "INVENTORY.md").write_text(
        "# Inventory\n\n"
        "| Project | Discovery | GitHub | Gitee | Default branch | Gitee latest update | Local discovery | Summary |\n"  # noqa: E501
        "| ------- | --------- | ------ | ----- | -------------- | ------------------- | --------------- | ------- |\n"
        "| alpha | FULL | [alpha](https://github.com/acme/alpha) | - | main | - | - | [alpha](projects/alpha.md) |\n"
        "| beta | FULL | [beta](https://github.com/acme/beta) | - | main | - | - | [beta](projects/beta.md) |\n",
        encoding="utf-8")
    (control / "README.md").write_text("# throwaway control repo\n", encoding="utf-8")
    # PortfolioCLI resolves the scanner as <code-root>/skills/portfolio-supervisor/
    # scripts/portfolio.py. Symlink the (read-only) code tree so the REAL scanner
    # runs against this fixture control repo; portfolio.py resolves through the
    # link to this checkout for its static schemas/policies, never for state.
    (control / "skills").symlink_to(PORTFOLIO.parents[2])
    support.git(control, "add", "-A")
    support.git(control, "commit", "-q", "-m", "fixture control state")

    private_key = root / "keys" / "operator-private.pem"
    public_key = root / "keys" / "operator-public.pem"
    root.joinpath("keys").mkdir(exist_ok=True)
    signing.generate_keypair(private_key, public_key)

    scope = root / "scope.json"
    scope.write_text(json.dumps({
        "version": 1,
        "mode": "READ_ONLY",
        "actions": {"read": "allow", "write": "deny", "pr": "deny",
                    "merge": "deny", "memory_write": "deny"},
        "entries": [
            {"project_id": "alpha", "repository": "acme/alpha",
             "portfolio_source": "portfolio", "source_read": "FULL",
             "sensitivity": "normal", "purpose": "fixture companion repo"},
            {"project_id": "beta", "repository": "acme/beta",
             "portfolio_source": "portfolio", "source_read": "FULL",
             "sensitivity": "normal", "purpose": "fixture pilot target"},
        ],
    }, indent=2, sort_keys=True))

    return {
        "root": root, "control": control, "scope": scope, "gh": gh,
        "gh_state": state_path, "private_key": private_key,
        "public_key": public_key, "heads": heads,
    }


def set_head(scene: dict, slug: str, sha: str) -> None:
    state = json.loads(scene["gh_state"].read_text())
    state["heads"][slug] = sha
    scene["gh_state"].write_text(json.dumps(state))


def set_repo_id(scene: dict, slug: str, repo_id: int) -> None:
    state = json.loads(scene["gh_state"].read_text())
    state["repos"][slug]["id"] = repo_id
    scene["gh_state"].write_text(json.dumps(state))


def set_portfolio_state(scene: dict, name: str, state: str) -> None:
    text = (scene["control"] / "PROJECTS.md").read_text(encoding="utf-8")
    # The row may hold ANY current state (a previous test may have set WAITING);
    # replace the state cell whatever it is, not only an ACTIVE row.
    pattern = re.compile(r"^(\| " + re.escape(name) + r" \| )[A-Z_]+( \|)", re.MULTILINE)
    replaced = pattern.sub(lambda m: m.group(1) + state + m.group(2), text)
    if replaced == text and f"| {name} | {state} |" not in text:
        raise AssertionError(f"PROJECTS.md has no parsable row for {name!r}")
    (scene["control"] / "PROJECTS.md").write_text(replaced, encoding="utf-8")


def digest(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def make_authorization(scene: dict, *, private_key: Path | None = None,
                       repository: str = "acme/beta", project_id: str = "beta",
                       environment: str = ENVIRONMENT,
                       repository_id: int | None = None,
                       max_tickets: int = 2,
                       actions: dict | None = None,
                       issued_offset: float = -60.0,
                       expires_offset: float = 3600.0,
                       goal_text_sha256: str | None = None,
                       plan_sha256: str | None = None,
                       boundary_sha256: str | None = None,
                       signed: bool = True,
                       scope: str = round_admission.ROUND_AUTHORIZATION_SCOPE,
                       nonce: str | None = None,
                       authorization_id: str | None = None) -> dict:
    """Sign a round authorization with the scene keypair (human CLI signer)."""
    document = {
        "version": round_admission.ROUND_AUTHORIZATION_VERSION,
        "kind": round_admission.ROUND_AUTHORIZATION_KIND,
        "authorization_id": authorization_id or "11111111-2222-4333-8444-555555555555",
        "nonce": nonce or "r4nonce0000000000000000feedface",
        "operator": "operator@local",
        "scope": scope,
        "goal_text_sha256": goal_text_sha256 or digest("r4-fixture-goal-text"),
        "plan_sha256": plan_sha256 or digest("r4-fixture-plan"),
        "boundary_sha256": boundary_sha256 or digest("r4-fixture-boundary"),
        "repository": repository,
        "repository_id": REPO_ID.get(repository, 799) if repository_id is None else repository_id,
        "project_id": project_id,
        "environment": environment,
        "max_tickets": max_tickets,
        # SPEC-GAP-2 §2.1: the five forbidden actions must be EXPLICITLY false
        # in the signed document; a grant that merely omits them is not a pin.
        "actions": dict(actions or {
            "issue_create": True, "pr_create": True, "branch_push": True,
            "merge": False, "memory_write": False, "third_repo": False,
            "third_issue": False, "unattended": False,
        }),
        "issued_at": _iso(issued_offset),
        "expires_at": _iso(expires_offset),
    }
    if not signed:
        return document
    return signing.sign_round_authorization(document, private_key or scene["private_key"])


def revoke(scene: dict, *, authorization_id: str | None = None,
           nonce: str | None = None) -> Path:
    path = scene["root"] / "revocations.jsonl"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"authorization_id": authorization_id,
                                 "nonce": nonce}) + "\n")
    return path


def run_admit(scene: dict, *extra: str, scope: Path | None = None,
              repository: str = "acme/beta", action: str = "write",
              legacy: bool = True) -> dict:
    args = [sys.executable, str(COORDINATION), "admit",
            "--repository", repository, "--action", action,
            "--scope", str(scope or scene["scope"]),
            "--code-root", str(scene["control"]),
            "--environment", ENVIRONMENT,
            "--gh", str(scene["gh"]),
            # M3-T1: the R4 evidence lane re-checks the retired round artifact; the lane is
            # explicit and non-executable (goal init refuses a round artifact either way).
            *(["--legacy-round-lane"] if legacy else []), *extra]
    proc = subprocess.run(args, capture_output=True, text=True,
                          env={**subprocess.os.environ, "R4_GH_STATE": str(scene["gh_state"])})
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        payload = {"ok": False, "raw_stdout": proc.stdout, "stderr": proc.stderr}
    payload["_exit"] = proc.returncode
    return payload


def reason_codes(result: dict) -> list[str]:
    return [item["code"] if isinstance(item, dict) else item
            for item in result.get("reasons", [])]
