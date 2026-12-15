#!/usr/bin/env python3
"""M1-T2 contract tests: the Gate's state comes from the Gate, not from its file names.

The coordinator's old ``gate_status()`` globbed ``<gate-state-dir>/*.held``. The real gate
never writes such a file — it writes ``write-gate.json`` next to ``write-gate.lock`` — so
the guard was dead and "the gate is free" was never evidence. These tests exercise the
real ``host_gate.py`` in four states: free, live lease, stale lease, unreadable gate, plus
the no-gate rig that fixtures use.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / "scripts"))
sys.path.insert(0, str(HERE.parent))
ROOT = HERE.parents[3]

from goal_coordinator import gate_status as gate_status_probe  # noqa: E402
from goal_coordinator import states  # noqa: E402
from goal_coordinator.governance import GovernanceError  # noqa: E402
from goal_coordinator.trust import ReadOnlyTrust  # noqa: E402

REPO = "example-org/example-pilot-b"
POLICY = {
    "version": 1, "level": 0, "mode": "WRITE",
    "actions": {"read": "allow", "write": "allow", "pr": "allow", "merge": "deny", "memory_write": "deny"},
    "authorization": {"required": True, "sources": ["local-operator"]},
    "entries": [{"repository": REPO, "project_id": "example-pilot-b", "state": "ACTIVE",
                 "write": "allow", "github_repository_id": 1447764943}],
}


def gate_cli() -> Path:
    return ROOT / "skills" / "host-execution-gate" / "scripts" / "host_gate.py"


def run_gate(*args: str, timeout: float = 30.0) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(gate_cli()), *args],
                          capture_output=True, text=True, timeout=timeout, check=False)


class GateStatusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="m1-gate-"))
        self.state_dir = self.tmp / "gate"
        self.state_dir.mkdir(mode=0o700)
        self.policy = self.tmp / "policy.json"
        self.policy.write_text(json.dumps(POLICY))
        self.public_key = self.tmp / "public.pem"
        self.public_key.write_text("not-a-key")   # always explicit in tests; the trust object only stores the path

    def tearDown(self) -> None:
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def trust(self, *, gate_state_dir: str | None = None) -> ReadOnlyTrust:
        return ReadOnlyTrust(
            spool_dir=self.tmp / "spool", approvals_dir=self.tmp / "held",
            quarantine_dir=self.tmp / "quarantine", public_key_path=self.public_key,
            gate_state_dir=str(self.state_dir) if gate_state_dir is None else gate_state_dir,
        )

    # -- the four states ------------------------------------------------------------------------------------

    def test_a_free_gate_says_free_and_is_verified(self) -> None:
        answer = self.trust().gate_status()
        self.assertTrue(answer["configured"])
        self.assertTrue(answer["verified"], answer)
        self.assertFalse(answer["held"])
        self.assertEqual(answer["source"], "host_gate.py status")

    def test_the_status_call_is_the_gate_cli(self) -> None:
        """The module asks ``host_gate.py status``; it never enumerates the gate's files."""
        import inspect
        source = inspect.getsource(gate_status_probe)
        code = source.split('"""', 2)[-1]          # the docstring explains the old bug; the code must not repeat it
        self.assertIn('"status"', code)
        self.assertIn("subprocess.run", code)
        self.assertNotIn("glob(", code)
        self.assertNotIn("*.held", code)

    def test_a_stale_lease_is_reported_stale_not_held(self) -> None:
        acquired = run_gate("acquire", "--state-dir", str(self.state_dir), "--ticket", "t-old",
                            "--repository", REPO, "--ttl", "30", "--json")
        self.assertEqual(acquired.returncode, 0, acquired.stderr)
        answer = self.trust().gate_status()
        self.assertTrue(answer["verified"], answer)
        self.assertFalse(answer["held"])
        self.assertTrue(answer["stale"] or answer["expired"], answer)

    def test_a_live_lease_is_reported_held_with_its_ticket(self) -> None:
        holder = subprocess.Popen(
            [sys.executable, str(gate_cli()), "hold", "--state-dir", str(self.state_dir),
             "--ticket", "t-live", "--assignment", "a-1", "--repository", REPO,
             "--policy", str(self.policy), "--owner-pid", str(os.getpid()),
             "--authorization-source", "local-operator", "--approval-id", "approval-x", "--issue", "3"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.time() + 15
            answer = {}
            while time.time() < deadline:
                answer = self.trust().gate_status()
                if answer.get("held"):
                    break
                time.sleep(0.1)
            self.assertTrue(answer.get("held"), answer)
            self.assertTrue(answer["verified"], answer)
            self.assertEqual(answer["ticket"], "t-live")
            # the gate canonicalises the repository to lower case in its lease
            self.assertEqual(answer["repository"].lower(), REPO.lower())
        finally:
            holder.terminate()
            try:
                holder.wait(timeout=10)
            except subprocess.TimeoutExpired:  # pragma: no cover
                holder.kill()

    def test_an_unreadable_gate_is_never_reported_idle(self) -> None:
        saved = os.environ.get(gate_status_probe.GATE_ENV)
        os.environ[gate_status_probe.GATE_ENV] = str(self.tmp / "no-such-gate.py")
        try:
            answer = self.trust().gate_status()
        finally:
            if saved is None:
                os.environ.pop(gate_status_probe.GATE_ENV, None)
            else:
                os.environ[gate_status_probe.GATE_ENV] = saved
        self.assertTrue(answer["configured"])
        self.assertFalse(answer["verified"], answer)
        self.assertTrue(answer["held"])            # fail closed: unreadable is not free
        self.assertEqual(answer["error"], "GATE_SCRIPT_MISSING")

    def test_no_gate_configuration_is_explicit_rather_than_free(self) -> None:
        answer = self.trust(gate_state_dir="").gate_status()
        self.assertFalse(answer["configured"])
        self.assertFalse(answer["verified"])
        self.assertIsNone(answer["ticket"])

    # -- how Governance uses it -----------------------------------------------------------------------------

    def test_preflight_refuses_when_another_ticket_holds_the_gate(self) -> None:
        from harness import Scenario

        scenario = Scenario(self.tmp / "world")
        try:
            scenario.init()
            scenario.authorize()
            document = scenario.ledger.read()
            key = document["order"][0]
            governance = scenario.governance()
            # The fixture rig points its trust at <world>/write-gate; hold a lease there
            # with the real gate under a foreign ticket id.
            gate_dir = Path(governance.trust.gate_state_dir)
            gate_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            holder = subprocess.Popen(
                [sys.executable, str(gate_cli()), "hold", "--state-dir", str(gate_dir),
                 "--ticket", "some-other-ticket", "--assignment", "a-9", "--repository", REPO,
                 "--policy", str(self.policy), "--owner-pid", str(os.getpid()),
                 "--authorization-source", "local-operator", "--approval-id", "approval-y", "--issue", "4"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.time() + 15
                while time.time() < deadline:
                    status = governance.trust.gate_status()
                    if status.get("held"):
                        break
                    time.sleep(0.1)
                with self.assertRaises(GovernanceError) as caught:
                    governance.preflight(document, key=key, snapshot=document["settings"]["snapshot"])
                self.assertEqual(caught.exception.reason, states.R_GATE_CONFLICT)
                self.assertIn("some-other-ticket", str(caught.exception))
            finally:
                holder.terminate()
                try:
                    holder.wait(timeout=10)
                except subprocess.TimeoutExpired:  # pragma: no cover
                    holder.kill()
        finally:
            scenario.world.teardown()


if __name__ == "__main__":
    unittest.main()