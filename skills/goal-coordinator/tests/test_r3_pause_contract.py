#!/usr/bin/env python3
"""R3 regression tests for the pause-state contract between the Coordinator and the Host.

R2 proved this contract broken: the Coordinator read ``paused`` from ``GET settings``,
which the real panel view does not carry. The panel returns
``{policyVersion, blocks:{policy,eval,executor}, sources:[...], environment:{root,
variables}}`` — no ``paused`` field, no ``pause`` block. The authoritative read is
``GET state`` (``{setup, load, masterId, paused, health}``).

Every case here runs against an isolated fixture world only: no real Host, Store,
repository, GitHub, Worker, or memory is touched.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))

from harness import Scenario  # noqa: E402
from goal_coordinator import goal as G, states  # noqa: E402
from goal_coordinator.governance import GovernanceError  # noqa: E402
from goal_coordinator.host_state import (  # noqa: E402
    STATE_READ,
    HostStateError,
    read_host_state,
    read_paused,
)
from goal_coordinator.stop import detect_dead_man  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="m4c1-r3-"))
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


class PanelViewShapeTests(Base):
    """The fixture returns the real panel view shape, and nothing else."""

    def test_get_settings_has_no_pause_field_and_no_pause_block(self) -> None:
        scenario = self.scenario("r3-view")
        scenario.init()
        settings = scenario.world.host.get_settings()
        self.assertNotIn("paused", settings, "the panel settings view has no paused field")
        self.assertNotIn("pause", settings["blocks"], "the panel settings view has no pause block")
        self.assertEqual(sorted(settings), ["blocks", "environment", "policyVersion", "sources"])

    def test_get_state_is_the_pause_read(self) -> None:
        scenario = self.scenario("r3-state")
        scenario.init()
        state = scenario.world.host.get_state()
        self.assertIsInstance(state["paused"], bool)
        self.assertEqual(sorted(state), ["health", "load", "masterId", "paused", "setup"])

    def test_host_state_is_a_consistent_pair(self) -> None:
        scenario = self.scenario("r3-pair")
        scenario.init()
        host_state = read_host_state(scenario.world.host)
        self.assertIs(host_state.paused, True)
        self.assertIs(host_state.armed(), False)
        self.assertEqual(host_state.source("source:local-operator").id, "local-operator")
        self.assertEqual(host_state.policy_version, scenario.world.host.policy_version)
        self.assertEqual(host_state.state_read, STATE_READ)

    def test_paused_true_and_false_are_read_back(self) -> None:
        scenario = self.scenario("r3-toggle")
        scenario.init()
        host = scenario.world.host
        host.pause(False)
        self.assertIs(read_host_state(host).paused, False)
        host.pause(True)
        self.assertIs(read_host_state(host).paused, True)

    def test_armed_requires_an_enabled_source_and_an_unpaused_host(self) -> None:
        scenario = self.scenario("r3-armed")
        scenario.init()
        host = scenario.world.host
        host.pause(False)
        self.assertIs(read_host_state(host).armed(), False, "a disabled source is never armed")
        host.put_block("source:local-operator",
                       {"enabled": True, "config": host.get_block("source:local-operator")["value"]["config"]},
                       host.get_block("source:local-operator")["revision"])
        self.assertIs(read_host_state(host).armed(), True)
        host.pause(True)
        self.assertIs(read_host_state(host).armed(), False, "a paused host is not armed even if enabled")

    def test_the_host_state_contract_names_every_panel_block(self) -> None:
        scenario = self.scenario("r3-contract")
        scenario.init()
        host_state = read_host_state(scenario.world.host)
        self.assertEqual(set(host_state.block_values), {"policy", "eval", "executor"})
        self.assertEqual(set(host_state.block_revisions), set(host_state.block_values))
        self.assertNotIn("pause", host_state.block_values)


class FailClosedTests(Base):
    """A missing, wrong-typed or unreadable pause read must stop the goal, never continue."""

    def test_a_state_view_without_paused_is_refused(self) -> None:
        scenario = self.scenario("r3-no-paused")
        scenario.init()
        host = scenario.world.host
        host.get_state = lambda: {"setup": {}, "load": {}, "masterId": "m", "health": {}}  # type: ignore[method-assign]
        with self.assertRaises(HostStateError):
            read_paused(host)
        with self.assertRaises(HostStateError):
            read_host_state(host)

    def test_a_non_boolean_paused_is_refused(self) -> None:
        scenario = self.scenario("r3-bad-paused")
        scenario.init()
        host = scenario.world.host
        host.get_state = lambda: {"paused": "yes", "setup": {}, "load": {}, "masterId": "m", "health": {}}  # type: ignore[method-assign]
        with self.assertRaises(HostStateError):
            read_paused(host)

    def test_an_unreadable_host_is_fail_closed_not_disarmed(self) -> None:
        scenario = self.scenario("r3-outage")
        scenario.init()
        host = scenario.world.host
        host.outage = True
        with self.assertRaises(HostStateError):
            read_host_state(host)

    def test_governance_snapshot_is_refused_when_the_pause_read_fails(self) -> None:
        scenario = self.scenario("r3-snapshot-outage")
        scenario.init()
        scenario.world.host.outage = True
        with self.assertRaises(HostStateError):
            scenario.governance().settings_snapshot()

    def test_probe_reports_the_pause_read_and_not_a_pause_revision(self) -> None:
        scenario = self.scenario("r3-probe")
        scenario.init()
        probe = scenario.world.host.probe()
        self.assertTrue(probe["ok"])
        self.assertIs(probe["paused"], True)
        self.assertEqual(probe["pause_read"], STATE_READ)
        self.assertNotIn("pause_revision", probe, "the panel view has no pause revision to report")

    def test_the_dead_man_detector_is_unchecked_on_an_unreadable_host(self) -> None:
        scenario = self.scenario("r3-deadman-outage")
        scenario.init()
        document = scenario.ledger.read()
        scenario.world.host.outage = True
        dead = detect_dead_man(scenario.governance(), document, lock_free=True)
        self.assertFalse(dead.checked)
        self.assertIsNone(dead.host_armed, "an unreadable host must not be treated as disarmed")
        self.assertFalse(dead.orphaned)

    def test_the_dead_man_detector_is_unchecked_when_the_source_is_absent(self) -> None:
        scenario = self.scenario("r3-deadman-no-source")
        scenario.init()
        document = scenario.ledger.read()
        host = scenario.world.host
        # The panel's settings view may omit a source entirely (an uninstalled Source).
        # That must be a graceful refusal, not an exception from the detector.
        real_get_settings = host.get_settings

        def without_the_source():
            payload = real_get_settings()
            payload["sources"] = [s for s in payload["sources"] if s["id"] != "local-operator"]
            return payload

        host.get_settings = without_the_source  # type: ignore[method-assign]
        dead = detect_dead_man(scenario.governance(), document, lock_free=True)
        self.assertFalse(dead.checked)
        self.assertIsNone(dead.host_armed)
        self.assertFalse(dead.orphaned)


class CasTests(Base):
    """The panel PUT is a whole-block replace guarded by the addressed block's revision."""

    def test_a_stale_revision_write_is_refused_and_the_target_is_unchanged(self) -> None:
        scenario = self.scenario("r3-stale")
        scenario.init()
        host = scenario.world.host
        before = host.get_block("source:local-operator")
        revision = before["revision"]
        host.put_block("source:local-operator",
                       {"enabled": True, "config": before["value"]["config"]}, revision)
        with self.assertRaises(Exception):
            host.put_block("source:local-operator", before["value"], revision)
        self.assertTrue(host.get_block("source:local-operator")["value"]["enabled"])

    def test_the_source_block_write_replaces_rather_than_merges(self) -> None:
        scenario = self.scenario("r3-replace")
        scenario.init()
        host = scenario.world.host
        before = host.get_block("source:local-operator")
        revision = before["revision"]
        config = dict(before["value"]["config"])
        config.pop("allowedIssue", None)
        host.put_block("source:local-operator", {"enabled": True, "config": config}, revision)
        self.assertNotIn("allowedIssue", host.get_block("source:local-operator")["value"]["config"])


class EndToEndPauseTests(Base):
    """The pause state drives the flow, read from GET state, not from GET settings."""

    def test_arm_verifies_the_unpaused_state_read_from_state(self) -> None:
        scenario = self.scenario("r3-arm")
        scenario.init()
        scenario.authorize()
        document = scenario.ledger.read()
        key = document["order"][0]
        result = scenario.governance().arm(document, key=key,
                                           snapshot=document["settings"]["snapshot"])
        self.assertTrue(result["verified"]["executor_unpaused"], result)
        self.assertIs(read_paused(scenario.world.host), False)

    def test_arm_succeeds_if_host_consumes_before_settings_readback(self) -> None:
        scenario = self.scenario("r3-arm-consumed")
        scenario.init()
        scenario.authorize()
        host = scenario.world.host
        original_pause = host.pause

        def pause_and_consume(paused):
            result = original_pause(paused)
            if not paused:
                consumed = host.poll_local_operator(
                    github=scenario.world.github, store_kv=scenario.world.operator_store.kv)
                self.assertEqual(consumed["accepted"], 1, consumed)
            return result

        host.pause = pause_and_consume
        document = scenario.ledger.read()
        result = scenario.governance().arm(document, key=document["order"][0],
                                           snapshot=document["settings"]["snapshot"])

        self.assertFalse(list(Path(scenario.governance().trust.spool_dir).glob("approval-*.json")))
        self.assertTrue(result["verified"]["one_approval_spooled"])
        self.assertEqual(result["signed_bytes"]["sha256"], result["spool_bytes_at_arm"][0]["sha256"])
        self.assertEqual(
            scenario.world.operator_store.kv[f"local-operator-approval:{result['approval_id']}"]["status"],
            "accepted",
        )

    def test_arm_refuses_when_the_state_read_still_says_paused(self) -> None:
        scenario = self.scenario("r3-arm-paused")
        scenario.init()
        scenario.authorize()
        host = scenario.world.host
        host.get_state = lambda: {"paused": True, "setup": {}, "load": {}, "masterId": "m", "health": {}}  # type: ignore[method-assign]
        document = scenario.ledger.read()
        key = document["order"][0]
        with self.assertRaises(GovernanceError):
            scenario.governance().arm(document, key=key,
                                      snapshot=document["settings"]["snapshot"])

    def test_disarm_verifies_the_paused_state_read_from_state(self) -> None:
        scenario = self.scenario("r3-disarm")
        scenario.init()
        scenario.authorize()
        document = scenario.ledger.read()
        key = document["order"][0]
        scenario.governance().arm(document, key=key, snapshot=document["settings"]["snapshot"])
        result = scenario.governance().disarm(document)
        self.assertTrue(result["verified"]["paused_true"], result)
        self.assertIs(read_paused(scenario.world.host), True)

    def test_disarm_refuses_when_the_state_read_still_says_unpaused(self) -> None:
        scenario = self.scenario("r3-disarm-unpaused")
        scenario.init()
        scenario.authorize()
        document = scenario.ledger.read()
        key = document["order"][0]
        scenario.governance().arm(document, key=key, snapshot=document["settings"]["snapshot"])
        host = scenario.world.host
        host.get_state = lambda: {"paused": False, "setup": {}, "load": {}, "masterId": "m", "health": {}}  # type: ignore[method-assign]
        with self.assertRaises(GovernanceError):
            scenario.governance().disarm(document)

    def test_a_waiting_host_state_is_never_a_clean_stop(self) -> None:
        scenario = self.scenario("r3-waiting")
        scenario.init()
        scenario.authorize()
        document = scenario.ledger.read()
        scenario.world.host.pause(False)
        with self.assertRaises(GovernanceError):
            scenario.governance().disarm(document, verify_only=True)

    def test_disarm_is_idempotent(self) -> None:
        scenario = self.scenario("r3-disarm-idempotent")
        scenario.init()
        scenario.authorize()
        document = scenario.ledger.read()
        key = document["order"][0]
        scenario.governance().arm(document, key=key, snapshot=document["settings"]["snapshot"])
        first = scenario.governance().disarm(document)
        self.assertTrue(first["verified"]["paused_true"], first)
        # A second disarm must still prove the same paused state rather than failing
        # because the host was already disarmed.
        second = scenario.governance().disarm(document)
        self.assertTrue(second["verified"]["paused_true"], second)
        self.assertTrue(second["verified"]["source_disabled"], second)
        self.assertIs(read_paused(scenario.world.host), True)

    def test_stop_reports_stop_failed_when_the_pause_cannot_be_verified(self) -> None:
        scenario = self.scenario("r3-stop-failed")
        scenario.init()
        scenario.authorize()
        scenario.start_loop()
        scenario.tick()
        scenario.world.host.fail_disable = True
        result = G.stop(runtime=scenario.world.runtime, goal_id=scenario.goal_id,
                        reason="human stop", governance=scenario.governance(), wait_seconds=10)
        self.assertEqual(result["state"], states.STOP_FAILED, result)
        self.assertNotEqual(result["state"], states.STOPPED, "a failed stop is never a clean stop")

    def test_the_dead_man_detector_fires_only_for_an_enabled_unpaused_host(self) -> None:
        scenario = self.scenario("r3-deadman-fires")
        scenario.init()
        host = scenario.world.host
        host.pause(False)
        host.put_block("source:local-operator",
                       {"enabled": True, "config": host.get_block("source:local-operator")["value"]["config"]},
                       host.get_block("source:local-operator")["revision"])
        document = scenario.ledger.read()
        dead = detect_dead_man(scenario.governance(), document, lock_free=True)
        self.assertTrue(dead.checked)
        self.assertIs(dead.host_armed, True)
        self.assertTrue(dead.orphaned)

    def test_the_dead_man_detector_does_not_fire_when_the_host_is_paused(self) -> None:
        scenario = self.scenario("r3-deadman-paused")
        scenario.init()
        host = scenario.world.host
        host.pause(False)
        host.put_block("source:local-operator",
                       {"enabled": True, "config": host.get_block("source:local-operator")["value"]["config"]},
                       host.get_block("source:local-operator")["revision"])
        host.pause(True)
        document = scenario.ledger.read()
        dead = detect_dead_man(scenario.governance(), document, lock_free=True)
        self.assertTrue(dead.checked)
        self.assertIs(dead.host_armed, False)
        self.assertFalse(dead.orphaned)

    def test_the_dead_man_detector_does_not_fire_when_the_source_is_disabled(self) -> None:
        scenario = self.scenario("r3-deadman-disabled")
        scenario.init()
        scenario.world.host.pause(False)
        document = scenario.ledger.read()
        dead = detect_dead_man(scenario.governance(), document, lock_free=True)
        self.assertTrue(dead.checked)
        self.assertIs(dead.host_armed, False)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(unittest.main())
