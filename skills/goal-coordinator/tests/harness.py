"""The E2E harness: one goal, two dependent tickets, a fixture host, a fixture GitHub and a
real throwaway Git remote.

This module is test support, not product code. It exists so the scenarios in
``test_e2e.py`` read as *what happened*, not as plumbing, and so every scenario leaves
the same five cross-checkable evidence sources the acceptance contract asks for:

1. the ledger (``goal.json`` + ``events.jsonl``);
2. the host's ``GET tickets`` view;
3. the Local Operator spool's ``audit.jsonl``;
4. the Store KV (``local-operator-issue:<repo>#<n>``, ``local-operator-approval:<id>``);
5. the fixture GitHub (Issues, PRs, check-runs, reviews, merges) and the Git remote
   (``main`` history, ancestry).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve()
SCRIPTS = HERE.parents[1] / "scripts"
ROOT = HERE.parents[3]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from goal_coordinator import goal as G, plan as plan_mod, report as report_mod, signing, states  # noqa: E402
from goal_coordinator.approval_contract import (  # noqa: E402
    MAX_AUTH_AGE_DEFAULT, public_key_pem,
)
from goal_coordinator.governance import Governance, GovernanceError  # noqa: E402
from goal_coordinator.ledger import Ledger  # noqa: E402
from goal_coordinator.runner import Runner  # noqa: E402
from goal_coordinator.fixture import FixtureError, HostLoop, World  # noqa: E402
from goal_coordinator.util import now_iso  # noqa: E402


FIXTURES = HERE.parents[0] / "fixtures"
PLAN = FIXTURES / "plan-two-tickets.json"
PROJECT_ADMITTED = FIXTURES / "project-fixture-admitted.json"
PROJECT_REAL = FIXTURES / "project-real-waiting.json"
FIXTURE_REPO = FIXTURES / "fixture-repo"
EXISTING_ISSUES = FIXTURES / "existing-issues.json"

ADMISSION = {
    "allowed": True,
    "level": 0,
    "reasons": [],
    "source": "fixture-admitted: M4-C1 FIXTURE ADMISSION ONLY (isolated synthetic record)",
    "real_level0_verified": False,
}

# What a Worker "does" in the fixture: it writes the ticket's files on its own branch and
# opens a PR. That is the DSH host's job in a real run; the coordinator never does it.
T1_FILES = {
    "src/temperature.js": (
        "export const toCelsius = (f) => (f - 32) * 5 / 9;\n"
        "export const toFahrenheit = (c) => c * 9 / 5 + 32;\n"
    ),
    "test/temperature.test.js": (
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\n"
        "import { toFahrenheit, toCelsius } from '../src/temperature.js';\n"
        "test('toFahrenheit converts freezing and boiling', () => {\n"
        "  assert.equal(toFahrenheit(0), 32);\n  assert.equal(toFahrenheit(100), 212);\n});\n"
        "test('toCelsius still works', () => { assert.equal(toCelsius(212), 100); });\n"
    ),
}
T2_FILES = {
    "src/cli.js": (
        "import { toFahrenheit } from './temperature.js';\n"
        "const value = Number(process.argv[2] ?? 0);\nconsole.log(toFahrenheit(value));\n"
    ),
    "test/cli.test.js": (
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\n"
        "import { toFahrenheit } from '../src/temperature.js';\n"
        "test('cli prints one conversion line', () => {\n"
        "  assert.equal(toFahrenheit(100), 212);\n});\n"
    ),
}
T2_FILES_WITHOUT_T1 = {
    "src/cli.js": (
        "import { toFahrenheit } from './temperature.js'; // this helper does not exist on this base\n"
        "const value = Number(process.argv[2] ?? 0);\nconsole.log(toFahrenheit(value));\n"
    ),
    "test/cli.test.js": "import test from 'node:test';\nimport assert from 'node:assert/strict';\n",
}


def execution_state(document: dict[str, Any], key: str) -> str:
    """Derive a ticket's execution state from ledger facts, for assertions.

    M2 deleted the stored ``tickets[key]["status"]`` mirror: the execution state lives
    in the DSH Store and is read there at run time. A test still needs a name for
    "what should the coordinator think this ticket is", so it derives it the same way
    production does — from the human acceptance, the dispatch request and the observed
    Ticket id. Nothing writes this back.
    """
    record = (document.get("tickets") or {}).get(key) or {}
    decided = (document.get("predicates") or {}).get(key) or {}
    if decided.get("ok") or key in (document.get("accepts") or {}):
        return "ACCEPTED"
    if record.get("ticket_id"):
        return "DISPATCHED"
    if record.get("dispatch"):
        return "DISPATCH_REQUESTED"
    return "PLANNED"


@dataclass
class Scenario:
    """One isolated goal, from ``init`` to whatever the scenario is proving."""

    root: Path
    goal_id: str = ""
    world: World = field(init=False)
    ledger: Ledger = field(init=False)
    plan: plan_mod.PlanView = field(init=False)
    loop: HostLoop | None = None
    history: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.root = Path(self.root)
        shutil.rmtree(self.root, ignore_errors=True)
        self.root.mkdir(parents=True, exist_ok=True)
        self.world = World(root=self.root)
        self.world.host.sources["local-operator"]["value"]["config"]["publicKey"] = public_key_pem(
            self.world.public_key)

    # -- wiring -----------------------------------------------------------------------------------------------

    def governance(self) -> Governance:
        return self.world.governance(ledger=self.ledger)

    def runner(self, *, dispatch_timeout: int = 30) -> Runner:
        return Runner(self.ledger, self.governance(), self.world.github, self.world.base(),
                      dispatch_timeout_seconds=dispatch_timeout, tick_seconds=0.05)

    def start_loop(self, worker=None) -> HostLoop:
        self.loop = HostLoop(self.world, worker=worker, interval=0.05).start()
        return self.loop

    def stop_loop(self) -> None:
        if self.loop is not None:
            self.loop.stop()
            self.loop = None

    def teardown(self) -> None:
        self.stop_loop()
        shutil.rmtree(self.root, ignore_errors=True)

    # -- the human-run setup -----------------------------------------------------------------------------------

    def init(self, *, plan_path: Path = PLAN, project: Path = PROJECT_ADMITTED,
             admission: dict[str, Any] | None = None, admission_mode: str = "fixture-admitted",
             admission_json: bool = True) -> dict[str, Any]:
        result = G.init(
            runtime=self.world.runtime, plan_path=plan_path,
            project_json=project if project.exists() else None,
            repo_path=FIXTURE_REPO, existing_issues=EXISTING_ISSUES,
            admission_mode=admission_mode, admission=admission or ADMISSION,
        )
        self.ledger = result.ledger
        self.goal_id = result.document["goal_id"]
        self.plan = result.plan
        return result.as_dict()

    def create_issues(self) -> list[dict[str, Any]]:
        """The human session's GitHub write: one Issue per plan ticket, as the agent."""
        document = self.ledger.read()
        created: list[dict[str, Any]] = []
        for key in document["order"]:
            record = document["tickets"][key]
            body = G._issue_body(self.plan.issue_by_id(key))
            G.record_body(runtime=self.world.runtime, goal_id=self.goal_id, key=key, body=body)
            created.append(self.world.github.create_issue(
                title=record["title"], body=body, author=self.world.agent_login))
        self.world.snapshot()
        return created

    def authorize(self, *, operator: str | None = None, ttl_minutes: int = 120,
                  bounds: dict[str, Any] | None = None, issue_override: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """Authorize the goal, then sign T1.

        M3: there is nothing to sign here. The goal-level authorization was signed by
        the operator before init, and ``authorize`` only verifies those bytes; on the
        fixture rig (no signed authorization at all) it derives the bounds from the
        plan and records them without claiming any authority. What remains a human act
        at this point is the single-Issue (T1) signature, which is unchanged.
        """
        created = issue_override or self.create_issues()
        result = G.authorize(
            runtime=self.world.runtime, goal_id=self.goal_id, governance=self.governance(),
            github=self.world.github,
                        issues_creator=lambda _document: [
                {"number": row["number"], "title": row["title"], "body": row["body"],
                 "author": row["author"]} for row in created],
            operator=operator or self.world.operator, ttl_minutes=ttl_minutes,
            bounds_overrides=bounds,
        )
        assert result.authorization == {} or result.authorization, result.authorization
        self.sign_next()
        self.world.snapshot()
        return result.as_dict()

    def sign_next(self, *, ttl_seconds: int = MAX_AUTH_AGE_DEFAULT, key: str | None = None) -> dict[str, Any]:
        """Tier 2 at the hand-off: one signature for exactly one Issue."""
        document = self.ledger.read()
        target = key
        if target is None:
            accepts = document.get("accepts") or {}
            pending = [k for k in document["order"]
                       if k not in accepts and not document["tickets"][k].get("dispatch")]
            if not pending:
                raise AssertionError("no ticket is waiting for a signature")
            target = pending[0]
        record = document["tickets"][target]
        approval = signing.sign_approval(
            repository=self.world.repository, issue=int(record["issue"]),
            issue_title=record["title"], issue_body=record.get("body") or "",
            operator=self.world.operator, private_key_path=self.world.private_key,
            ttl_seconds=ttl_seconds,
        )
        path = signing.write_approval(
            Path(self.ledger.paths.approvals_dir) / f"approval-{approval['id']}.json", approval)
        self.ledger.update(
            lambda document: document["approvals"].append({
                "id": approval["id"], "issue": int(record["issue"]), "ticket": target,
                "issued_at": approval["issuedAt"], "expires_at": approval["expiresAt"],
                "nonce": approval["nonce"], "operator": self.world.operator,
            }),
            kind="tier2_signed", data={"ticket": target, "issue": int(record["issue"]),
                                       "approval_id": approval["id"], "file": path})
        self.world.snapshot()
        return {"ticket": target, "issue": int(record["issue"]), "id": approval["id"],
                "expires_at": approval["expiresAt"], "path": path}

    # -- the host side ----------------------------------------------------------------------------------------

    def dispatch_next(self, *, timeout: float = 10.0) -> dict[str, Any]:
        return self.world.dispatch(timeout=timeout)

    def ticket_for_issue(self, issue: int) -> dict[str, Any] | None:
        for ticket in self.world.host.tickets:
            if int(ticket["issue"]) == issue:
                return ticket
        return None

    def short_name(self, key: str) -> str:
        return self.ledger.read()["tickets"][key]["ticket_short_name"]

    def work_ticket(self, key: str, *, files: dict[str, str], message: str,
                    checks: str = "success") -> dict[str, Any]:
        """What the Worker does: branch, commit, push, open a PR, green CI.""" 
        short = self.short_name(key)
        record = self.ledger.read()["tickets"][key]
        branch_work = self.world.repo.create_ticket_branch(
            f"agent/{short}", files=files, message=message)
        pr = self.world.github.open_pr(head=f"agent/{short}", sha=branch_work["sha"],
                                      closes=int(record["issue"]))
        self.world.github.set_checks(branch_work["sha"], [
            {"name": "unit", "status": "completed", "conclusion": checks},
        ])
        self.world.snapshot()
        return {"ticket": key, "branch": f"agent/{short}", "sha": branch_work["sha"],
                "pr": pr["number"], "files": sorted(files)}

    def approve_review(self, key: str, *, sha: str | None = None) -> dict[str, Any]:
        """The operator's GitHub review, pinned to the PR's *current* head by default."""
        pulls = self.world.github.pulls_for_branch(f"agent/{self.short_name(key)}")
        pr = int(pulls[0]["number"])
        pinned = sha or pulls[0]["headRefOid"]
        review = self.world.github.add_review(pr, sha=pinned, author=self.world.operator)
        self.world.snapshot()
        return review

    def merge_ticket(self, key: str, *, message: str | None = None) -> str:
        """The human merge: a real merge commit on the fixture origin's ``main``."""
        record = self.ledger.read()["tickets"][key]
        short = self.short_name(key)
        merge_sha = self.world.repo.merge_to_main(f"agent/{short}", message=message or f"Merge {short}")
        pr = self.world.github.pulls_for_branch(f"agent/{short}")[0]["number"]
        self.world.github.merge_pr(pr, merge_commit=merge_sha)
        self.world.snapshot()
        return merge_sha

    # -- ticks -----------------------------------------------------------------------------------------------

    def tick(self) -> dict[str, Any]:
        result = self.runner().tick().as_dict()
        self.history.append(result)
        self.world.snapshot()
        return result

    def ticks(self, n: int = 1) -> list[dict[str, Any]]:
        return [self.tick() for _ in range(n)]

    def run_until_stable(self, *, max_ticks: int = 25) -> dict[str, Any]:
        runner = self.runner()
        result = runner.run(max_ticks=max_ticks)
        self.history.extend(result["ticks"])
        return result

    # -- evidence ---------------------------------------------------------------------------------------------

    def evidence(self) -> dict[str, Any]:
        """The five independent sources, plus the Git remote, for cross-checking."""
        document = self.ledger.read()
        spool = Path(self.world.host.sources["local-operator"]["value"]["config"]["spoolDir"])
        return {
            "ledger": {
                "state": document["state"],
                "reason": document.get("state_reason"),
                "events": document.get("events_count"),
                "events_head": document.get("events_head"),
                "order": document.get("order"),
                "tickets": {key: {
                    "issue": record.get("issue"), "execution": execution_state(document, key),
                    "ticket_id": record.get("ticket_id"), "pr": record.get("pr"),
                    "head_sha": record.get("head_sha"), "merge_commit": record.get("merge_commit"),
                    "code_dependency_verified": (record.get("code_dependency") or {}).get("verified"),
                } for key, record in document["tickets"].items()},
                "counters": document.get("counters"),
                "approvals": document.get("approvals"),
            },
            "host": {
                "paused": self.world.host.paused,
                "source": self.world.host.sources["local-operator"]["value"],
                "tickets": [{k: t.get(k) for k in ("id", "issue", "state", "outcome")}
                            for t in self.world.host.tickets],
            },
            "spool": {
                "files": sorted(p.name for p in spool.iterdir()) if spool.exists() else [],
                "approvals": sorted(p.name for p in spool.glob("approval-*")) if spool.exists() else [],
                "audit_lines": (spool / "audit.jsonl").read_text(encoding="utf-8").splitlines()
                               if (spool / "audit.jsonl").exists() else [],
            },
            "store_kv": dict(self.world.operator_store.kv),
            "github": {
                "issues": {n: {"title": i["title"], "state": i["state"]} for n, i in self.world.github.issues.items()},
                "pulls": {n: {k: p.get(k) for k in ("state", "headRefName", "headRefOid", "merge_commit")}
                          for n, p in self.world.github.pulls.items()},
                "reviews": {pr: len(rows) for pr, rows in self.world.github.review_rows.items()},
            },
            "git": {
                "main": self.world.repo.main_sha(),
                "log": self.world.repo.main_log(),
                "files_on_main": sorted(self.world.repo.files_on_main()),
            },
        }

    def state_snapshot(self) -> dict[str, Any]:
        """The parts of the ledger a *refusal* must not touch.

        The event log is deliberately excluded: recording "I refused, and here is why" is
        the point. What must not move is the state, the ticket records, the settings
        snapshot, the bounds, the counters and the approvals.
        """
        document = self.ledger.read()
        return {
            "state": document["state"],
            "state_reason": document.get("state_reason"),
            "tickets": json.loads(json.dumps(document["tickets"])),
            "order": document["order"],
            "bounds": document["bounds"],
            "counters": document["counters"],
            "settings_snapshot": document["settings"]["snapshot"],
            "approvals": document["approvals"],
            "accepts": document.get("accepts"),
            "goal_accept": document.get("goal_accept"),
        }

    def events(self) -> list[dict[str, Any]]:
        return self.ledger.events()

    def event_kinds(self) -> list[str]:
        return [row["kind"] for row in self.events()]

    def transition_log(self) -> list[dict[str, Any]]:
        return [row["data"] for row in self.events() if row["kind"] == "transition"]


def node_test(worktree: Path, pattern: str = "test/*.test.js") -> dict[str, Any]:
    """Actually run ``node --test`` in the fixture worktree, so 'tests pass' is measured."""
    try:
        result = subprocess.run(
            ["node", "--test", pattern], cwd=str(worktree), capture_output=True, text=True, timeout=120,
            env={"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"},
        )
    except FileNotFoundError:
        return {"available": False, "ok": False, "reason": "node is not installed"}
    except subprocess.TimeoutExpired:
        return {"available": True, "ok": False, "reason": "timeout"}
    return {"available": True, "ok": result.returncode == 0,
            "stdout": result.stdout[-2000:], "stderr": result.stderr[-2000:]}
