#!/usr/bin/env python3
"""SPEC-R5 §3: adopting Issues that already exist.

The first real pilot was refused with ``DUPLICATE_EXISTING_ISSUE`` because §C created
Issue #3/#4 from the plan titles and the frozen validator then treated those very
Issues as duplicates of the plan. The fix is not "ignore the existing-issues file":
it is an explicit, frozen adoption — the plan names the Issue number, title, body hash
and author, and every one of those is checked against the caller's live rows, in the
plan's own repository, with the Issue still open.

What must keep working: the duplicate refusal for Issues *nobody adopted*, adoption
claims one number (never a title), two tickets cannot adopt the same Issue, and a
bare ``{"issues": [...]}`` file (no repository) cannot authorize adoption at all.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

import harness
from test_r4_round_admission import Base

from goal_coordinator import bounds as bounds_mod
from goal_coordinator import goal as G
from goal_coordinator import plan as plan_mod
from goal_coordinator import signing
from goal_coordinator import states
from goal_coordinator.util import sha256_text

REPOSITORY = "example-org/example-pilot-b"
NEXT_NUMBERS = (3, 4)
AUTHOR = "ReedRodLiu"


class Bindings(Base):
    def build(self, *, author: str = AUTHOR, repository: str = REPOSITORY,
              numbers=NEXT_NUMBERS, row_body: dict[int, str] | None = None,
              row_author: dict[int, str] | None = None, row_state: dict[int, str] | None = None,
              extra_rows=(), binding_body: dict[int, str] | None = None,
              binding_repository: str | None = None, file_repository: str | None = REPOSITORY,
              bare_list: bool = False, plan_title: dict[str, str] | None = None,
              binding_title: dict[str, str] | None = None, missing_row=()):
        plan = json.loads(harness.PLAN.read_text(encoding="utf-8"))
        rows = []
        for issue, number in zip(plan["issues"], numbers):
            body = G._issue_body(issue)
            title = (plan_title or {}).get(str(issue["id"]), issue["title"])
            issue["title"] = title
            issue["existing_issue"] = {
                "number": number, "title": (binding_title or {}).get(number, title),
                "body_sha256": sha256_text((binding_body or {}).get(number, body)),
                "author": author,
            }
            if number in missing_row:
                continue
            rows.append({
                "number": number, "title": title,
                "body": (row_body or {}).get(number, body),
                "author": (row_author or {}).get(number, author),
                "state": (row_state or {}).get(number, "OPEN"),
                "url": f"https://github.com/{repository}/issues/{number}",
            })
        rows.extend(extra_rows)
        plan_path = self.tmp / "plan-bound.json"
        plan_path.write_text(json.dumps(plan, indent=2), encoding="utf-8")
        issues_path = self.tmp / "issues-bound.json"
        payload = rows if bare_list else {"repository": file_repository, "issues": rows}
        issues_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return plan_path, issues_path, plan, rows

    @staticmethod
    def keys() -> list[str]:
        return [str(issue["id"])
                for issue in json.loads(harness.PLAN.read_text(encoding="utf-8"))["issues"]]

    def validate(self, plan_path, issues_path):
        return plan_mod.validate(str(plan_path), project_json=str(harness.PROJECT_ADMITTED),
                                 repo_path=str(harness.FIXTURE_REPO),
                                 existing_issues=str(issues_path))

    def refused(self, plan_path, issues_path) -> plan_mod.PlanError:
        with self.assertRaises(plan_mod.PlanError) as caught:
            self.validate(plan_path, issues_path)
        return caught.exception

    # -- the happy path -----------------------------------------------------------------------------------

    def test_a_frozen_binding_validates_and_reaches_the_view(self) -> None:
        plan_path, issues_path, plan, rows = self.build()
        view = self.validate(plan_path, issues_path)
        self.assertTrue(view.validation["ok"])
        self.assertEqual(sorted(view.bindings), sorted(self.keys()))
        first, second = self.keys()
        self.assertEqual(view.bindings[first]["number"], 3)
        self.assertEqual(view.bindings[second]["number"], 4)
        self.assertEqual(view.bindings[first]["body_sha256"], sha256_text(rows[0]["body"]))

    # -- every frozen field is checked ---------------------------------------------------------------------

    def test_a_changed_body_is_refused(self) -> None:
        plan_path, issues_path, _, _ = self.build(row_body={3: "rewritten after the freeze\n"})
        error = self.refused(plan_path, issues_path)
        self.assertIn(f"EXISTING_ISSUE_BODY_MISMATCH_{self.keys()[0]}", error.errors)

    def test_a_changed_author_is_refused(self) -> None:
        plan_path, issues_path, _, _ = self.build(row_author={3: "someone-else"})
        error = self.refused(plan_path, issues_path)
        self.assertIn(f"EXISTING_ISSUE_AUTHOR_MISMATCH_{self.keys()[0]}", error.errors)

    def test_a_closed_issue_is_refused(self) -> None:
        plan_path, issues_path, _, _ = self.build(row_state={4: "CLOSED"})
        error = self.refused(plan_path, issues_path)
        self.assertIn(f"EXISTING_ISSUE_NOT_OPEN_{self.keys()[1]}", error.errors)

    def test_a_missing_number_is_refused(self) -> None:
        plan_path, issues_path, _, _ = self.build(numbers=(3, 99), missing_row=(99,))
        error = self.refused(plan_path, issues_path)
        self.assertIn(f"EXISTING_ISSUE_MISSING_{self.keys()[1]}", error.errors)

    def test_two_tickets_cannot_adopt_one_issue(self) -> None:
        plan_path, issues_path, _, _ = self.build(numbers=(3, 3))
        error = self.refused(plan_path, issues_path)
        self.assertIn("EXISTING_ISSUE_ALREADY_BOUND_3", error.errors)

    def test_a_plan_title_that_does_not_match_the_binding_is_refused(self) -> None:
        first = self.keys()[0]
        plan_path, issues_path, _, _ = self.build(
            plan_title={first: "Other title"}, binding_title={3: "Frozen title"})
        error = self.refused(plan_path, issues_path)
        self.assertIn(f"EXISTING_ISSUE_TITLE_MISMATCH_{self.keys()[0]}", error.errors)

    # -- the file itself is part of the contract -----------------------------------------------------------

    def test_a_file_without_a_repository_cannot_authorize_adoption(self) -> None:
        plan_path, issues_path, _, _ = self.build(bare_list=True)
        error = self.refused(plan_path, issues_path)
        self.assertIn("EXISTING_ISSUES_REPOSITORY_MISSING", error.errors)

    def test_a_file_for_another_repository_is_refused(self) -> None:
        plan_path, issues_path, _, _ = self.build(file_repository="ReedRodLiu/super-agent-desk-control")
        error = self.refused(plan_path, issues_path)
        self.assertIn("EXISTING_ISSUE_REPOSITORY_MISMATCH", error.errors)

    # -- duplicates are not turned off ---------------------------------------------------------------------

    def test_an_unadopted_issue_with_a_bound_title_is_still_a_duplicate(self) -> None:
        _, _, _, rows = self.build()
        plan_path, issues_path, _, _ = self.build(extra_rows=[{
            "number": 77, "title": rows[0]["title"], "body": rows[0]["body"],
            "author": AUTHOR, "state": "OPEN",
            "url": f"https://github.com/{REPOSITORY}/issues/77"}])
        error = self.refused(plan_path, issues_path)
        self.assertIn(f"DUPLICATE_EXISTING_ISSUE_{self.keys()[0]}", error.errors)

    def test_an_unbound_plan_title_still_hits_the_frozen_validator(self) -> None:
        # No binding at all: the original refusal must be untouched.
        rows = [{"number": 10, "title": issue["title"], "body": G._issue_body(issue),
                 "author": AUTHOR, "state": "OPEN",
                 "url": f"https://github.com/{REPOSITORY}/issues/10"}
                for issue in json.loads(harness.PLAN.read_text(encoding="utf-8"))["issues"]]
        path = self.tmp / "unbound-issues.json"
        path.write_text(json.dumps({"repository": REPOSITORY, "issues": rows}), encoding="utf-8")
        error = self.refused(harness.PLAN, path)
        self.assertIn("DUPLICATE_EXISTING_ISSUE", " ".join(error.errors))


    def test_a_row_claiming_another_repository_is_refused(self) -> None:
        # Review F4: a mixed file must not smuggle in a foreign Issue.
        plan_path, issues_path, plan, rows = self.build()
        payload = json.loads(issues_path.read_text(encoding="utf-8"))
        payload["issues"][0]["repository"] = "https://github.com/ReedRodLiu/super-agent-desk-control"
        issues_path.write_text(json.dumps(payload), encoding="utf-8")
        error = self.refused(plan_path, issues_path)
        self.assertTrue(any("EXISTING_ISSUE_ROW_REPOSITORY_MISMATCH" in e for e in error.errors),
                        error.errors)

    def test_author_matching_is_case_insensitive_on_both_sides(self) -> None:
        # Review N4: GitHub logins are case-insensitive; init and authorize agree.
        plan_path, issues_path, _, _ = self.build(author="reedrodliu")
        view = self.validate(plan_path, issues_path)
        self.assertTrue(view.validation["ok"], view.validation)
        self.assertEqual(list(view.bindings), self.keys())

    def test_a_malformed_row_number_is_refused_not_raised(self) -> None:
        # Review F5: a non-numeric number must be a refusal, never a ValueError.
        plan_path, issues_path, plan, rows = self.build()
        three = rows[0]["number"]
        payload = json.loads(issues_path.read_text(encoding="utf-8"))
        payload["issues"][0]["number"] = "three"
        issues_path.write_text(json.dumps(payload), encoding="utf-8")
        error = self.refused(plan_path, issues_path)
        self.assertIn(f"EXISTING_ISSUE_MISSING_{self.keys()[0]}", error.errors)


def rows_title(rows) -> str:
    return str(rows[0]["title"])



class AdoptionThroughTheLedger(Bindings):
    @staticmethod
    def seed(scenario, rows) -> None:
        """GitHub's own record of the adopted Issues, as the coordinator will re-read it."""
        for row in rows:
            scenario.world.github.issues[int(row["number"])] = {
                "number": int(row["number"]), "title": row["title"], "body": row["body"],
                "state": str(row.get("state") or "OPEN").upper(), "author": row["author"],
                "url": f"https://github.com/{REPOSITORY}/issues/{row['number']}"}
        scenario.world.snapshot()

    def test_init_records_the_binding_and_authorize_dispatches_by_number(self) -> None:
        scenario = self.scenario("r5-adopt")
        plan_path, issues_path, _, rows = self.build(author=scenario.world.agent_login)
        result = G.init(runtime=scenario.world.runtime, plan_path=str(plan_path),
                        project_json=str(harness.PROJECT_ADMITTED),
                        repo_path=str(harness.FIXTURE_REPO),
                        existing_issues=str(issues_path), admission_mode="fixture-admitted",
                        admission=dict(harness.ADMISSION))
        scenario.ledger = result.ledger
        scenario.goal_id = result.document["goal_id"]
        scenario.plan = result.plan
        document = result.document
        first, second = self.keys()
        self.assertEqual(document["tickets"][first]["existing_issue"]["number"], 3)
        self.assertEqual(document["tickets"][second]["existing_issue"]["number"], 4)

        live = [{"number": row["number"], "title": row["title"], "body": row["body"],
                 "author": row["author"], "state": row["state"]} for row in rows]
        self.seed(scenario, rows)
        result_auth = G.authorize(
            runtime=scenario.world.runtime, goal_id=scenario.goal_id,
            governance=scenario.governance(), github=scenario.world.github,
                        issues_creator=lambda _document: live,
            operator=scenario.world.operator, ttl_minutes=120)
        # M3: the authorization carries the execution manifest (task keys in execution
        # order); the task -> Issue numbers it binds are the ledger's own record.
        # The task -> Issue numbers are the adopted bindings recorded at init (already
        # asserted above); authorize can only report the rows it verified.
        numbers = [int(item.get("number", item.get("issue"))) for item in result_auth.issues]
        self.assertEqual(numbers, [3 if key == first else 4 for key in document["order"]])

    def test_authorize_refuses_an_issue_that_drifted_after_the_freeze(self) -> None:
        scenario = self.scenario("r5-drift")
        plan_path, issues_path, _, rows = self.build(author=scenario.world.agent_login)
        result = G.init(runtime=scenario.world.runtime, plan_path=str(plan_path),
                        project_json=str(harness.PROJECT_ADMITTED),
                        repo_path=str(harness.FIXTURE_REPO),
                        existing_issues=str(issues_path), admission_mode="fixture-admitted",
                        admission=dict(harness.ADMISSION))
        scenario.ledger = result.ledger
        scenario.goal_id = result.document["goal_id"]
        scenario.plan = result.plan
        live = [{"number": row["number"], "title": row["title"], "body": row["body"],
                 "author": row["author"], "state": row["state"]} for row in rows]
        live[0]["body"] = "edited between init and authorize\n"
        self.seed(scenario, rows)
        error = self.expect_refused(lambda: G.authorize(
            runtime=scenario.world.runtime, goal_id=scenario.goal_id,
            governance=scenario.governance(), github=scenario.world.github,
            issues_creator=lambda _document: live,
            operator=scenario.world.operator, ttl_minutes=120))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("body changed after the plan froze", error.detail)

    def test_init_adopts_the_frozen_body_even_when_the_render_differs(self) -> None:
        # Review round 2, H1: #3/#4 were written before the plan froze them, so their text is
        # not the plan's render. Adoption freezes the *Issue's* text: the binding hash is the
        # authority, the ledger stores that body, and the signature binds it.
        adopted = "## What to build\n\nwritten before the freeze, adopted as-is\n"
        plan_path, issues_path, _, _ = self.build(
            row_body={3: adopted}, binding_body={3: adopted})
        scenario = self.scenario("r5-adopt-text")
        result = G.init(
            runtime=scenario.world.runtime, plan_path=str(plan_path),
            project_json=str(harness.PROJECT_ADMITTED), repo_path=str(harness.FIXTURE_REPO),
            existing_issues=str(issues_path), admission_mode="fixture-admitted",
            admission=dict(harness.ADMISSION))
        key = next(key for key, record in result.document["tickets"].items()
                   if (record.get("existing_issue") or {}).get("number") == 3)
        self.assertEqual(result.document["tickets"][key]["body"], adopted)
        self.assertEqual(result.document["tickets"][key]["body_sha256"], sha256_text(adopted))

    def test_init_refuses_a_binding_whose_hash_is_not_the_live_issue_body(self) -> None:
        # The other half: the binding hash must be the body the caller actually handed over.
        plan_path, issues_path, _, _ = self.build(
            row_body={3: "some other text\n"},
            binding_body={3: "a hash that matches nothing\n"})
        with self.assertRaises(plan_mod.PlanError) as caught:
            self.validate(plan_path, issues_path)
        self.assertIn("EXISTING_ISSUE_BODY_MISMATCH_c1-cli", caught.exception.errors)

    def test_init_persists_the_plan_body_that_the_signature_binds(self) -> None:
        # Review F1: the CLI signed Tier-2 over "" because the ledger kept only the hash.
        scenario = self.scenario("r5-body")
        plan_path, issues_path, _, rows = self.build(author=scenario.world.agent_login)
        result = G.init(runtime=scenario.world.runtime, plan_path=str(plan_path),
                        project_json=str(harness.PROJECT_ADMITTED),
                        repo_path=str(harness.FIXTURE_REPO),
                        existing_issues=str(issues_path), admission_mode="fixture-admitted",
                        admission=dict(harness.ADMISSION))
        first, _ = self.keys()
        record = result.document["tickets"][first]
        rendered = G._issue_body(result.plan.issue_by_id(first))
        self.assertEqual(record["body"], rendered)
        self.assertEqual(record["body_sha256"], sha256_text(rendered))
        approval = signing.sign_approval(
            repository=scenario.world.repository, issue=int(record["existing_issue"]["number"]),
            issue_title=record["title"], issue_body=record.get("body") or "",
            operator=scenario.world.operator, private_key_path=scenario.world.private_key)
        self.assertEqual(approval["issueBodySha256"], record["body_sha256"])

    def test_the_approval_the_cli_now_signs_arms_and_dispatches(self) -> None:
        # Review N2: the missing step was an arm-level test with the approval the CLI
        # produces (body from the ledger record), not just "a file exists".
        scenario = self.scenario("r5-arm")
        plan_path, issues_path, _, rows = self.build(author=scenario.world.agent_login)
        result = G.init(runtime=scenario.world.runtime, plan_path=str(plan_path),
                        project_json=str(harness.PROJECT_ADMITTED),
                        repo_path=str(harness.FIXTURE_REPO),
                        existing_issues=str(issues_path), admission_mode="fixture-admitted",
                        admission=dict(harness.ADMISSION))
        scenario.ledger, scenario.goal_id, scenario.plan = result.ledger, result.document["goal_id"], result.plan
        self.seed(scenario, rows)
        live = [{"number": row["number"], "title": row["title"], "body": row["body"],
                 "author": row["author"], "state": row["state"]} for row in rows]
        authorized = G.authorize(
            runtime=scenario.world.runtime, goal_id=scenario.goal_id,
            governance=scenario.governance(), github=scenario.world.github,
            issues_creator=lambda _document: live, operator=scenario.world.operator,
            ttl_minutes=120)
        # M3: there is nothing left to sign at authorize time; the goal-level
        # authorization is the operator's, and the fixture rig records none. What this
        # test needs is the human T1 signature, which sign_next() supplies.
        assert authorized.document["state"] == states.AUTHORIZED
        signed = scenario.sign_next()
        record = scenario.ledger.read()["tickets"][scenario.ledger.read()["order"][0]]
        self.assertEqual(signed["issue"], record["issue"])
        scenario.start_loop()
        result_tick = scenario.tick()
        self.assertTrue(result_tick.get("acted"), result_tick)
        document = scenario.ledger.read()
        self.assertEqual(document["state"], states.RUNNING)
        self.assertEqual(harness.execution_state(document, document["order"][0]), "DISPATCHED")
        self.assertEqual(document["tickets"][document["order"][0]]["issue"], signed["issue"])

    def test_authorize_refuses_when_github_says_the_issue_closed(self) -> None:
        # Review F3: the file said OPEN, GitHub says CLOSED — the live record wins.
        scenario = self.scenario("r5-live-closed")
        plan_path, issues_path, _, rows = self.build(author=scenario.world.agent_login)
        result = G.init(runtime=scenario.world.runtime, plan_path=str(plan_path),
                        project_json=str(harness.PROJECT_ADMITTED),
                        repo_path=str(harness.FIXTURE_REPO),
                        existing_issues=str(issues_path), admission_mode="fixture-admitted",
                        admission=dict(harness.ADMISSION))
        scenario.ledger, scenario.goal_id, scenario.plan = result.ledger, result.document["goal_id"], result.plan
        self.seed(scenario, rows)
        scenario.world.github.issues[int(rows[0]["number"])]["state"] = "CLOSED"
        scenario.world.snapshot()
        live = [{"number": row["number"], "title": row["title"], "body": row["body"],
                 "author": row["author"], "state": "OPEN"} for row in rows]
        error = self.expect_refused(lambda: G.authorize(
            runtime=scenario.world.runtime, goal_id=scenario.goal_id,
            governance=scenario.governance(), github=scenario.world.github,
            issues_creator=lambda _document: live, operator=scenario.world.operator,
            ttl_minutes=120))
        self.assertEqual(error.reason, states.R_ADMISSION_DENIED)
        self.assertIn("CLOSED on GitHub", error.detail)

    def test_init_records_bounds_consistent_with_the_plan_semantics(self) -> None:
        # Review F6: init used to record logical semantics with merge-commit bounds.
        scenario = self.scenario("r5-bounds")
        plan_path, issues_path, _, _ = self.build(author=scenario.world.agent_login)
        result = G.init(runtime=scenario.world.runtime, plan_path=str(plan_path),
                        project_json=str(harness.PROJECT_ADMITTED),
                        repo_path=str(harness.FIXTURE_REPO),
                        existing_issues=str(issues_path), admission_mode="fixture-admitted",
                        admission=dict(harness.ADMISSION))
        bounds = result.document["bounds"]
        self.assertEqual(bounds_mod.validate_bounds(bounds), [])
        self.assertEqual(bounds["merge_method"],
                         "none" if bounds["dependency_semantics"] == "logical" else "merge-commit")


class DuplicateBoundary(unittest.TestCase):
    """Review round 2, H1: what the duplicate guard does and does not cover.

    An Issue is claimed by number, never by title, so an unbound same-title Issue stays a
    duplicate refusal (the frozen validator's guard, not this module's). The supported way
    past it is adoption: the plan names the Issue and freezes its text.
    """
    def setUp(self) -> None:
        import tempfile
        self.tmp = Path(tempfile.mkdtemp(prefix="r5-dup-"))

    def test_an_unbound_open_issue_with_the_plan_title_still_refuses(self) -> None:
        plan = json.loads(harness.PLAN.read_text(encoding="utf-8"))
        plan_path = self.tmp / "plan-dup.json"
        plan_path.write_text(json.dumps(plan, indent=2), encoding="utf-8")
        rows = [{"number": 7, "title": plan["issues"][0]["title"], "body": "old",
                 "author": "someone", "state": "OPEN"}]
        issues_path = self.tmp / "issues-dup.json"
        issues_path.write_text(json.dumps({"repository": plan["repository"],
                                           "issues": rows}), encoding="utf-8")
        with self.assertRaises(plan_mod.PlanError) as caught:
            plan_mod.validate(str(plan_path), project_json=str(harness.PROJECT_ADMITTED),
                              repo_path=str(harness.FIXTURE_REPO),
                              existing_issues=str(issues_path))
        self.assertIn("DUPLICATE_EXISTING_ISSUE", caught.exception.errors)


class RenderedBody(unittest.TestCase):
    """Review round 2, M1: the operator must be able to get the exact bytes the plan implies."""
    def setUp(self) -> None:
        import tempfile
        self.tmp = Path(tempfile.mkdtemp(prefix="r5-render-"))

    def test_render_prints_and_writes_the_same_bytes_the_ledger_will_bind(self) -> None:
        import subprocess
        import sys
        scripts = Path(__file__).resolve().parents[1] / "scripts/goal.py"
        plan_path, issues_path = harness.PLAN, self.tmp / "issues.json"
        repo = json.loads(Path(plan_path).read_text())["repository"]
        issues_path.write_text(json.dumps({"repository": repo, "issues": []}),
                               encoding="utf-8")
        out = self.tmp / "body.md"
        proc = subprocess.run([sys.executable, str(scripts), "render", "--plan", str(plan_path),
                               "--ticket", "c1-cli", "--out", str(out)],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        issue = next(i for i in json.loads(Path(plan_path).read_text())["issues"]
                     if i["id"] == "c1-cli")
        expected = G._issue_body(issue)
        self.assertEqual(out.read_text(encoding="utf-8"), expected)
        self.assertEqual(payload["issues"][0]["body_sha256"], sha256_text(expected))

    def test_render_accepts_a_string_issue_number_in_the_binding(self) -> None:
        # Review round 4, L1: plan.validate normalises "3" to 3; render must not refuse it.
        import subprocess
        import sys
        scripts = Path(__file__).resolve().parents[1] / "scripts/goal.py"
        plan = json.loads(harness.PLAN.read_text(encoding="utf-8"))
        adopted = "## What to build\n\nstring-number body\n"
        plan["issues"][0]["existing_issue"] = {
            "number": "3", "title": plan["issues"][0]["title"],
            "body_sha256": sha256_text(adopted), "author": "ReedRodLiu"}
        plan_path = self.tmp / "plan-string-number.json"
        plan_path.write_text(json.dumps(plan, indent=2), encoding="utf-8")
        rows = self.tmp / "rows-string-number.json"
        rows.write_text(json.dumps({"repository": plan["repository"], "issues": [
            {"number": 3, "title": plan["issues"][0]["title"], "body": adopted,
             "author": "ReedRodLiu", "state": "OPEN"}]}), encoding="utf-8")
        rendered = subprocess.run([sys.executable, str(scripts), "render", "--plan", str(plan_path),
                                   "--ticket", plan["issues"][0]["id"],
                                   "--existing-issues", str(rows)],
                                  capture_output=True, text=True, timeout=60)
        self.assertEqual(rendered.returncode, 0, rendered.stdout + rendered.stderr)
        self.assertEqual(json.loads(rendered.stdout)["issues"][0]["body"], adopted)

    def test_render_of_an_adopted_ticket_refuses_without_the_rows_and_prints_them_with(self) -> None:
        # Review round 3, L1: for an adopted Issue the bound body is the Issue's text, not
        # the plan's render, so render must not print a body init would never use.
        import subprocess
        import sys
        scripts = Path(__file__).resolve().parents[1] / "scripts/goal.py"
        plan = json.loads(harness.PLAN.read_text(encoding="utf-8"))
        adopted = "## What to build\n\nwritten before the freeze\n"
        plan["issues"][0]["existing_issue"] = {
            "number": 3, "title": plan["issues"][0]["title"],
            "body_sha256": sha256_text(adopted), "author": "ReedRodLiu"}
        plan_path = self.tmp / "plan-adopted.json"
        plan_path.write_text(json.dumps(plan, indent=2), encoding="utf-8")
        rows = self.tmp / "rows.json"
        rows.write_text(json.dumps({"repository": plan["repository"], "issues": [
            {"number": 3, "title": plan["issues"][0]["title"], "body": adopted,
             "author": "ReedRodLiu", "state": "OPEN"}]}), encoding="utf-8")

        refused = subprocess.run([sys.executable, str(scripts), "render", "--plan", str(plan_path),
                                  "--ticket", plan["issues"][0]["id"]],
                                 capture_output=True, text=True, timeout=60)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("pass --existing-issues", refused.stdout + refused.stderr)

        rendered = subprocess.run([sys.executable, str(scripts), "render", "--plan", str(plan_path),
                                   "--ticket", plan["issues"][0]["id"],
                                   "--existing-issues", str(rows)],
                                  capture_output=True, text=True, timeout=60)
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        payload = json.loads(rendered.stdout)
        self.assertEqual(payload["issues"][0]["body"], adopted)
        self.assertEqual(payload["issues"][0]["source"], "adopted Issue #3")


if __name__ == "__main__":
    unittest.main()
