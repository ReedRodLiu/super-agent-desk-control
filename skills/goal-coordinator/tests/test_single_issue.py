"""The daily entry publishes one approval and leaves execution to the real Vendor consumer."""

from __future__ import annotations

import contextlib
import io
import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
ENTRY = runpy.run_path(str(ROOT / "scripts/run-issue"))
submit = ENTRY["submit"]
repository = "acme/widgets"


class DailyIssueTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.spool = self.root / "spool"
        self.spool.mkdir(mode=0o700)
        self.key = self.root / "operator.pem"
        public = self.root / "operator-public.pem"
        from goal_coordinator.signing import generate_keypair

        generate_keypair(self.key, public)
        self.config = {"spoolDir": str(self.spool), "publicKey": public.read_text(), "operator": "operator"}
        self.profile = "daily-test"
        self.domain = self.root / "gate"
        self.domain.mkdir(mode=0o700)
        self.identity = {"engaged": True, "claimedProfile": self.profile, "pid": 123,
                         "startedAt": "Sat Nov 28 20:00:00 2026"}
        self.record = {**self.identity, "repository": repository, "localOperatorOnly": True,
                       "gateScript": str(ENTRY["gate_status"].gate_script().resolve())}
        self.receipt = self.domain / f"managed-host-{self.profile}.json"
        self.receipt.write_text(json.dumps(self.record))
        self.issue = {"number": 4, "title": "Implement café", "body": "第一行\nSecond line.",
                      "state": "OPEN", "author": "agent", "url": "https://github.com/acme/widgets/issues/4"}
        self.remote_issue = self.root / "issue.json"
        self.remote_issue.write_text(json.dumps({
            **self.issue, "state": "open", "html_url": self.issue["url"],
            "user": {"login": self.issue["author"]},
        }))
        gh = self.root / "gh"
        gh.write_text(f"#!{sys.executable}\nfrom pathlib import Path\n"
                      f"print(Path({str(self.remote_issue)!r}).read_text())\n")
        gh.chmod(0o700)
        self.project = {"canonical_repository": f"https://github.com/{repository}",
                        "states": {"portfolio": "ACTIVE", "portfolio_valid": True, "repo_relay_sync": "CLEAN"}}
        self.panel = Mock(spec=ENTRY["PanelHost"])
        self.panel.base_url = "http://127.0.0.1:40573/orchestrator/api"
        self.panel.get_state.return_value = {
            "paused": False, "setup": {"accounts": {"repository": repository, "agent": "agent"},
                                       "machine": {"stateDir": str(self.root / "runtime")}}}
        self.panel.get_settings.return_value = {
            "blocks": {name: {"revision": 1, "value": {"maxWorkers": 1} if name == "executor" else {}}
                       for name in ("policy", "eval", "executor")},
            "sources": [{"id": "local-operator", "revision": 1,
                         "value": {"enabled": True, "config": self.config}}]}
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict(os.environ, {"DSH_WRITE_GATE_DOMAIN": str(self.domain),
                                              "PATH": f"{self.root}:{os.environ['PATH']}"}))
        self.stack.enter_context(patch.object(ENTRY["portfolio_gate"], "read_project", return_value=self.project))
        self.stack.enter_context(patch.object(ENTRY["CliGitHub"], "issue", return_value=self.issue))
        self.stack.enter_context(patch.object(ENTRY["runtime_admission"], "require",
                                              return_value={"host": self.identity}))
        self.stack.enter_context(patch.object(ENTRY["host_identity"], "port_owner", return_value={"pids": [123]}))
        self.gate = self.stack.enter_context(patch.object(ENTRY["gate_status"], "facts",
                                                         return_value={"state": "idle"}))

    def submit(self, reply: str = "#4\n") -> dict | None:
        with patch.object(sys, "stdin", io.StringIO(reply)), contextlib.redirect_stderr(io.StringIO()):
            return submit("widgets", 4, self.panel, self.key)

    def poll_vendor(self, *, body: str) -> dict:
        vendor = ENTRY["vendor_approval"]
        # Use the shipped TypeScript consumer. Only its GitHub read and trigger
        # sink are fixtures. Its signature, scope and archive behavior are real.
        probe = """
            import { pathToFileURL } from 'node:url'
            const { pollLocalOperator } = await import(pathToFileURL(process.argv[1]))
            const { config, repo, issue } = JSON.parse(process.argv[2])
            const store = new Map()
            const result = await pollLocalOperator({
              deployment: { repository: repo, github: { login: 'agent' } },
              commands: { api: async () => issue },
              atomic: fn => fn(), state: store, receive: async () => 'stored',
            }, config)
            console.log(JSON.stringify(result))
        """
        issue = {**self.issue, "state": "open", "html_url": self.issue["url"],
                 "user": {"login": self.issue["author"]}, "body": body}
        result = subprocess.run([vendor.node_bin(), "--input-type=module", "-e", probe,
                                 str(vendor.vendor_paths()["lib"]),
                                 json.dumps({"config": {**self.config, "maxAuthorizationAgeSeconds": 900,
                                                        "clockSkewSeconds": 30},
                                             "repo": repository, "issue": issue})],
                                capture_output=True, text=True, check=True, timeout=20)
        return json.loads(result.stdout)

    def test_confirmation_is_the_only_approval_and_vendor_consumes_it(self) -> None:
        result = self.submit()
        self.assertEqual(result["status"], "submitted")
        self.assertEqual(result["profile"], self.profile)
        file = self.spool / f"approval-{result['approval_id']}.json"
        self.assertEqual(list(self.spool.glob("*.json")), [file])
        self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.poll_vendor(body=self.issue["body"])["accepted"], 1)
        self.assertTrue((self.spool / "accepted" / file.name).is_file())
        self.panel.put_block.assert_not_called()
        self.panel.pause.assert_not_called()

    def test_vendor_refuses_changed_issue_after_confirmation(self) -> None:
        self.submit()
        self.assertEqual(self.poll_vendor(body="changed after review")["rejected"], 1)
        audit = json.loads((self.spool / "audit.jsonl").read_text())
        self.assertEqual(audit["reason"], "issue_body_hash_mismatch")

    def test_issue_edit_between_confirmation_and_signing_is_not_published(self) -> None:
        revision = json.loads(self.remote_issue.read_text())
        self.remote_issue.write_text(json.dumps({**revision, "body": "changed before signing"}))
        with self.assertRaisesRegex(ValueError, "changed during approval"):
            self.submit()
        self.assertFalse(list(self.spool.iterdir()))

    def test_decline_leaves_no_approval(self) -> None:
        self.assertIsNone(self.submit("no\n"))
        self.assertFalse(list(self.spool.iterdir()))
        self.panel.get_state.assert_not_called()

    def test_wrong_repository_unmanaged_host_and_busy_gate_are_refused(self) -> None:
        cases = (
            (self.panel.get_state.return_value["setup"]["accounts"], "repository", "other/widgets", "configured"),
            (self.record, "pid", 321, "checked"),
            (self.gate.return_value, "state", "held", "held"),
            (self.project["states"], "portfolio", "WAITING", "ACTIVE"),
            (self.config, "allowedIssue", 4, "dedicated"),
        )
        for mapping, key, value, message in cases:
            with self.subTest(key=key), patch.dict(mapping, {key: value}):
                self.receipt.write_text(json.dumps(self.record))
                with self.assertRaisesRegex(ValueError, message):
                    self.submit()
                self.assertFalse(list(self.spool.iterdir()))
            self.receipt.write_text(json.dumps(self.record))

    def test_managed_launcher_records_the_exec_process_identity(self) -> None:
        policy = self.root / "policy.json"
        policy.write_text(json.dumps({
            "mode": "WRITE", "actions": {"write": "allow"},
            "authorization": {"required": True, "sources": ["local-operator"]},
            "entries": [{"repository": repository, "write": "allow"}],
        }))
        gate_script = self.record["gateScript"]
        environment = {**os.environ, "DSH_HOST_PROFILE": self.profile, "DSH_WRITE_GATE_REQUIRED": "1",
                       "DSH_WRITE_GATE_SCRIPT": gate_script, "DSH_WRITE_GATE_REPOSITORY": repository,
                       "DSH_WRITE_GATE_POLICY": str(policy), "DSH_WRITE_GATE_PYTHON": sys.executable}
        command = [
            str(ROOT / "scripts/launcher/launch-managed-host.sh"), sys.executable, "-c",
            "import os, subprocess; print(os.getpid()); "
            "print(subprocess.check_output(['ps','-p',str(os.getpid()),'-o','lstart='],text=True).strip())",
        ]
        result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        pid, started_at = result.stdout.splitlines()
        record = json.loads(self.receipt.read_text())
        self.assertEqual(record["pid"], int(pid))
        self.assertEqual(record["startedAt"], " ".join(started_at.split()))
        self.assertEqual(record["repository"], repository)
        self.assertTrue(record["localOperatorOnly"])


if __name__ == "__main__":
    unittest.main()
