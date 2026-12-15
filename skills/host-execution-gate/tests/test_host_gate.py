from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
SCRIPTS = SKILL / "scripts"
CLI = SKILL / "bin" / "host-gate"
sys.path.insert(0, str(SCRIPTS))

import host_gate  # noqa: E402


class HostGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.state = self.root / "state"
        self.processes: list[subprocess.Popen] = []
        self.addCleanup(self._cleanup)

    def _cleanup(self) -> None:
        for process in self.processes:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            for stream in (process.stdout, process.stderr):
                if stream:
                    stream.close()
        for lease in list(host_gate.HELD.values()):
            try:
                lease.release("test-cleanup")
            except Exception:
                pass

    def _env(self) -> dict:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    def _cli(self, *args: str, timeout: float = 20) -> subprocess.CompletedProcess:
        return subprocess.run([str(CLI), *args], text=True,
                              capture_output=True, timeout=timeout, env=self._env())

    def _acquire(self, ticket: str = "ticket-1", repository: str = "Acme/Alpha",
                 **extra: str) -> subprocess.CompletedProcess:
        args = ["acquire", "--state-dir", str(self.state), "--ticket", ticket,
                "--repository", repository, "--json", *sum(([f"--{k.replace('_', '-')}", v] for k, v in extra.items()), [])]
        return self._cli(*args)

    def _status(self) -> dict:
        result = self._cli("status", "--state-dir", str(self.state), "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def _write_policy(self, *, authorization: bool = False) -> Path:
        policy = {"mode": "WRITE", "actions": {"write": "allow"},
                  "entries": [{"repository": "acme/alpha", "project_id": "p1", "write": "allow"}]}
        if authorization:
            policy["authorization"] = {"required": True, "sources": ["local-operator"]}
        path = self.root / "policy.json"
        path.write_text(json.dumps(policy), encoding="utf-8")
        return path

    def _spawn_hold(self, *, ticket: str = "ticket-1", assignment: str = "assignment-1",
                    repository: str = "acme/alpha", extra: list[str] | None = None,
                    owner_pid: int | None = None) -> tuple[subprocess.Popen, dict]:
        policy = self._write_policy()
        process = subprocess.Popen(
            [str(CLI), "hold", "--state-dir", str(self.state), "--policy", str(policy),
             "--ticket", ticket, "--assignment", assignment, "--repository", repository,
             "--owner-pid", str(owner_pid or os.getpid()), *(extra or [])],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self._env())
        self.processes.append(process)
        line = process.stdout.readline()
        ready = json.loads(line) if line.strip() else {}
        return process, ready

    def _send_control(self, path: str, payload: dict) -> dict:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(5)
        connection.connect(path)
        connection.sendall((json.dumps(payload) + "\n").encode())
        data = b""
        while b"\n" not in data:
            chunk = connection.recv(4096)
            if not chunk:
                break
            data += chunk
        connection.close()
        return json.loads(data.split(b"\n", 1)[0])

    def _spawn_run(self, ticket: str, seconds: float, repository: str = "acme/alpha") -> subprocess.Popen:
        process = subprocess.Popen(
            [str(CLI), "run", "--state-dir", str(self.state),
             "--ticket", ticket, "--repository", repository, "--",
             sys.executable, "-c", f"import time; time.sleep({seconds})"],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self._env())
        self.processes.append(process)
        return process

    def _wait_for_lease(self, timeout: float = 5) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            status = self._status()
            if status.get("lease"):
                return status
            time.sleep(0.02)
        self.fail("lease did not appear")

    def test_second_process_is_refused_and_audited(self) -> None:
        holder = self._spawn_run("ticket-1", 1.5)
        self._wait_for_lease()
        second = self._acquire("ticket-2")
        self.assertEqual(second.returncode, 3, second.stdout + second.stderr)
        # --json writes the refusal object to stderr.
        refusal = json.loads(second.stderr[second.stderr.index("{"):])
        self.assertEqual(refusal["code"], "WRITE_GATE_BUSY")
        self.assertEqual(holder.wait(timeout=10), 0)
        audit = (self.state / "write-gate-audit.jsonl").read_text(encoding="utf-8")
        self.assertIn('"event": "acquire"', audit)
        self.assertIn('"code": "WRITE_GATE_BUSY"', audit)

    def test_same_ticket_is_idempotent_in_one_process_and_different_ticket_is_refused(self) -> None:
        lease = host_gate.acquire(state_dir=self.state, ticket_id="t1", repository="acme/alpha")
        again = host_gate.acquire(state_dir=self.state, ticket_id="t1", repository="Acme/Alpha")
        self.assertIs(again, lease)
        self.assertTrue(again.metadata["reused"])
        with self.assertRaises(host_gate.GateRefused) as caught:
            host_gate.acquire(state_dir=self.state, ticket_id="t2", repository="acme/alpha")
        self.assertEqual(caught.exception.code, "WRITE_GATE_BUSY")
        lease.release()

    def test_repository_mismatch_for_same_ticket_is_refused(self) -> None:
        lease = host_gate.acquire(state_dir=self.state, ticket_id="t1", repository="acme/alpha")
        with self.assertRaises(host_gate.GateRefused) as caught:
            host_gate.acquire(state_dir=self.state, ticket_id="t1", repository="acme/beta")
        self.assertEqual(caught.exception.code, "REPOSITORY_MISMATCH")
        lease.release()

    def test_max_workers_must_be_one(self) -> None:
        with self.assertRaises(host_gate.GateRefused) as caught:
            host_gate.acquire(state_dir=self.state, ticket_id="t1", repository="acme/alpha", max_workers=2)
        self.assertEqual(caught.exception.code, "MAX_WORKERS_NOT_ONE")

    def test_stale_dead_owner_is_taken_over_with_audit(self) -> None:
        lease_path = self.state / "write-gate.json"
        self.state.mkdir(parents=True, exist_ok=True)
        lease_path.write_text(json.dumps({
            "schema_version": 1, "token": "dead-token", "ticket_id": "old",
            "repository": "acme/alpha", "pid": 999999, "child_pid": 999999,
            "acquired_at": "2020-01-01T00:00:00Z", "expires_at": "2020-01-01T00:02:00Z",
            "renewed_at": "2020-01-01T00:00:00Z", "ttl_seconds": 120,
        }), encoding="utf-8")
        result = self._acquire("new-ticket")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["acquired"])
        self.assertIn('"event": "takeover"', (self.state / "write-gate-audit.jsonl").read_text(encoding="utf-8"))
        host_gate.release(state_dir=self.state, ticket_id="new-ticket",
                          token=payload["token"])
        self.assertFalse(lease_path.exists())

    def test_live_child_blocks_takeover_even_when_wrapper_pid_is_dead(self) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "write-gate.json").write_text(json.dumps({
            "schema_version": 1, "token": "dead-token", "ticket_id": "old",
            "repository": "acme/alpha", "pid": 999999, "child_pid": os.getpid(),
            "acquired_at": "2020-01-01T00:00:00Z", "expires_at": "2020-01-01T00:02:00Z",
            "renewed_at": "2020-01-01T00:00:00Z", "ttl_seconds": 120,
        }), encoding="utf-8")
        result = self._acquire("new-ticket")
        self.assertEqual(result.returncode, 3)
        refusal = json.loads(result.stderr[result.stderr.index("{"):])
        self.assertEqual(refusal["code"], "WRITE_GATE_CHILD_ALIVE")

    def test_run_holds_lease_and_releases_after_child_exit(self) -> None:
        process = self._spawn_run("t1", 1.0)
        self._wait_for_lease()
        refused = self._acquire("t2")
        self.assertEqual(refused.returncode, 3)
        self.assertEqual(process.wait(timeout=10), 0)
        status = self._status()
        self.assertFalse(status["held"])
        self.assertEqual(self._acquire("t3").returncode, 0)
        self._cli("release", "--state-dir", str(self.state), "--ticket", "t3")

    def test_run_refuses_a_managed_host_before_acquiring_the_lease(self) -> None:
        env = self._env()
        env["DSH_WRITE_GATE_REQUIRED"] = "1"
        result = subprocess.run(
            [str(CLI), "run", "--state-dir", str(self.state), "--ticket", "t1",
             "--repository", "acme/alpha", "--json", "--", sys.executable, "-c", "raise SystemExit(0)"],
            text=True, capture_output=True, timeout=20, env=env)
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        refusal = json.loads(result.stderr[result.stderr.index("{"):])
        self.assertEqual(refusal["code"], "HOST_GATE_RUN_MANAGED")
        self.assertFalse(self._status()["held"])
        self.assertFalse((self.state / "write-gate.json").exists())

    def test_child_exit_code_is_propagated_and_lease_released(self) -> None:
        result = self._cli("run", "--state-dir", str(self.state), "--ticket", "t1",
                           "--repository", "acme/alpha", "--", sys.executable, "-c", "raise SystemExit(7)")
        self.assertEqual(result.returncode, 7)
        self.assertFalse(self._status()["held"])

    def test_wrapper_sigkill_leaves_a_child_that_blocks_a_second_writer(self) -> None:
        process = self._spawn_run("t1", 30)
        status = self._wait_for_lease()
        deadline = time.time() + 5
        while time.time() < deadline and int(status["lease"].get("child_pid") or -1) <= 1:
            time.sleep(0.02)
            status = self._status()
        child_pid = int(status["lease"]["child_pid"])
        self.assertGreater(child_pid, 1)
        process.kill()
        process.wait(timeout=5)
        time.sleep(0.1)
        after = self._status()
        self.assertFalse(after["holder_alive"])
        self.assertTrue(after["child_alive"])
        refused = self._acquire("t2")
        self.assertEqual(refused.returncode, 3)
        refusal = json.loads(refused.stderr[refused.stderr.index("{"):])
        self.assertEqual(refusal["code"], "WRITE_GATE_CHILD_ALIVE")
        os.kill(child_pid, signal.SIGKILL)
        deadline = time.time() + 5
        while time.time() < deadline and host_gate.alive(child_pid):
            time.sleep(0.02)
        recovered = self._acquire("t2")
        self.assertEqual(recovered.returncode, 0, recovered.stderr)
        self._cli("release", "--state-dir", str(self.state), "--ticket", "t2")

    def test_missing_child_executable_releases_the_lease(self) -> None:
        result = self._cli("run", "--state-dir", str(self.state), "--ticket", "t1",
                           "--repository", "acme/alpha", "--json", "--", "/nonexistent/m4b2-host")
        self.assertEqual(result.returncode, 3)
        refusal = json.loads(result.stderr[result.stderr.index("{"):])
        self.assertEqual(refusal["code"], "HOST_LAUNCH_FAILED")
        self.assertFalse(self._status()["held"])

    def test_sigterm_stops_the_child_and_releases_the_lease(self) -> None:
        process = self._spawn_run("t1", 30)
        self._wait_for_lease()
        process.terminate()
        process.wait(timeout=10)
        deadline = time.time() + 5
        while time.time() < deadline and self._status()["held"]:
            time.sleep(0.02)
        self.assertFalse(self._status()["held"])

    def test_same_ticket_recovers_after_a_dead_owner(self) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "write-gate.json").write_text(json.dumps({
            "schema_version": 1, "token": "dead-token", "ticket_id": "t1",
            "repository": "acme/alpha", "pid": 999999, "child_pid": 999999,
            "acquired_at": "2020-01-01T00:00:00Z", "expires_at": "2020-01-01T00:02:00Z",
            "renewed_at": "2020-01-01T00:00:00Z", "ttl_seconds": 120,
        }), encoding="utf-8")
        result = self._acquire("t1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["acquired"])
        self._cli("release", "--state-dir", str(self.state), "--ticket", "t1",
                  "--token", "dead-token")

    def test_starting_window_crash_requires_force_release(self) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "write-gate.json").write_text(json.dumps({
            "schema_version": 1, "token": "a" * 32, "ticket_id": "old",
            "repository": "acme/alpha", "pid": 999999, "child_pid": -1,
            "phase": "starting", "max_workers": 1,
            "acquired_at": "2026-11-05T00:00:00Z", "renewed_at": "2026-11-05T00:00:00Z",
            "expires_at": "2099-01-01T00:00:00Z", "ttl_seconds": 120,
        }), encoding="utf-8")
        result = self._acquire("new")
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIn("WRITE_GATE_STARTING", result.stderr)
        refused = self._cli("release", "--state-dir", str(self.state), "--ticket", "old",
                            "--token", "a" * 32, "--force", "--json",
                            "--confirm-no-writer", "--operator", "test", "--reason", "checked")
        self.assertEqual(refused.returncode, 3, refused.stderr)
        self.assertEqual(json.loads(refused.stderr)["code"], "WRITE_GATE_STARTING")
        released = self._cli("release", "--state-dir", str(self.state), "--ticket", "old",
                             "--token", "a" * 32, "--force", "--allow-unrecorded-child",
                             "--confirm-no-writer", "--operator", "test", "--reason", "checked")
        self.assertEqual(released.returncode, 0, released.stderr)

    def test_two_concurrent_runs_have_exactly_one_winner(self) -> None:
        first = self._spawn_run("t1", 1.0)
        second = self._spawn_run("t2", 1.0)
        codes = sorted([first.wait(timeout=10), second.wait(timeout=10)])
        self.assertEqual(codes, [0, 3], f"expected one winner and one refusal, got {codes}")

    def test_release_requires_the_owner_token(self) -> None:
        lease = host_gate.acquire(state_dir=self.state, ticket_id="t1", repository="acme/alpha")
        with self.assertRaises(host_gate.GateRefused) as caught:
            host_gate.release(state_dir=self.state, ticket_id="t1", token="wrong")
        self.assertEqual(caught.exception.code, "LEASE_TOKEN_MISMATCH")
        host_gate.release(state_dir=self.state, ticket_id="t1", token=lease.token)
        self.assertFalse((self.state / "write-gate.json").exists())

    def test_verify_refuses_without_a_live_lease(self) -> None:
        env = self._env()
        for key in ("DSH_WRITE_GATE_STATE_DIR", "DSH_WRITE_GATE_TICKET",
                    "DSH_WRITE_GATE_REPOSITORY", "DSH_WRITE_GATE_TOKEN"):
            env.pop(key, None)
        result = subprocess.run([str(CLI), "verify", "--state-dir", str(self.state), "--json"],
                                text=True, capture_output=True, env=env, timeout=10)
        self.assertEqual(result.returncode, 3)
        refusal = json.loads(result.stderr[result.stderr.index("{"):])
        self.assertEqual(refusal["code"], "WRITE_GATE_TOKEN_MISSING")

    def test_verify_invalid_repository_is_a_clean_refusal(self) -> None:
        process = self._spawn_run("ticket-1", 3)
        status = self._wait_for_lease()
        token = status["lease"]["token"]
        env = self._env()
        env.update({
            "DSH_WRITE_GATE_STATE_DIR": str(self.state),
            "DSH_WRITE_GATE_TICKET": "ticket-1",
            "DSH_WRITE_GATE_REPOSITORY": "not-a-repo",
            "DSH_WRITE_GATE_TOKEN": token,
        })
        result = subprocess.run([str(CLI), "verify", "--json"], text=True,
                                capture_output=True, env=env, timeout=10)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(json.loads(result.stderr)["code"], "INVALID_REPOSITORY")
        self.assertNotIn("Traceback", result.stderr)

    def test_verify_allows_the_pre_child_starting_window_only(self) -> None:
        # Popen returns before the parent stores the child pid; the prepare
        # command can run inside that window. The wrapper must still be alive.
        self.state.mkdir(parents=True, exist_ok=True)
        token = "a" * 32
        (self.state / "write-gate.json").write_text(json.dumps({
            "schema_version": 1, "token": token, "ticket_id": "t1",
            "repository": "acme/alpha", "pid": os.getpid(), "child_pid": -1,
            "phase": "starting", "max_workers": 1,
            "acquired_at": "2026-11-05T00:00:00Z", "renewed_at": "2026-11-05T00:00:00Z",
            "expires_at": "2099-01-01T00:00:00Z", "ttl_seconds": 120,
        }), encoding="utf-8")
        env = dict(os.environ)
        env.update({
            "DSH_WRITE_GATE_STATE_DIR": str(self.state),
            "DSH_WRITE_GATE_TICKET": "t1",
            "DSH_WRITE_GATE_REPOSITORY": "acme/alpha",
            "DSH_WRITE_GATE_TOKEN": token,
        })
        result = subprocess.run(
            [str(CLI), "verify", "--json"], text=True, capture_output=True, env=env, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["phase"], "starting")
        env["DSH_WRITE_GATE_TOKEN"] = "b" * 32
        result = subprocess.run(
            [str(CLI), "verify", "--json"], text=True, capture_output=True, env=env, timeout=10)
        self.assertEqual(result.returncode, 3)
        self.assertIn("LEASE_TOKEN_MISMATCH", result.stderr)

    def test_verify_accepts_only_the_live_child_environment(self) -> None:
        code = (
            "import sys;"
            f"sys.path.insert(0, {str(SCRIPTS)!r});"
            "import host_gate;"
            "print(host_gate.verify_child()['ok'])"
        )
        result = self._cli("run", "--state-dir", str(self.state), "--ticket", "t1",
                           "--repository", "acme/alpha", "--", sys.executable, "-c", code)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("True", result.stdout)
        wrong = (
            "import sys;"
            f"sys.path.insert(0, {str(SCRIPTS)!r});"
            "import host_gate;"
            "\ntry:\n host_gate.verify_child(token='wrong')\nexcept host_gate.GateRefused as e:\n print(e.code)\n"
        )
        result = self._cli("run", "--state-dir", str(self.state), "--ticket", "t2",
                           "--repository", "acme/alpha", "--", sys.executable, "-c", wrong)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("LEASE_TOKEN_MISMATCH", result.stdout)

    def test_policy_is_fail_closed(self) -> None:
        policy = {"mode": "READ_ONLY", "actions": {"write": "deny"}, "entries": []}
        with self.assertRaises(host_gate.GateRefused) as caught:
            host_gate.evaluate_policy(policy, repository="acme/alpha")
        self.assertEqual(caught.exception.code, "POLICY_READ_ONLY")
        write_policy = {"mode": "WRITE", "actions": {"write": "allow"}, "entries": [
            {"project_id": "alpha", "repository": "Acme/Alpha", "write": "allow",
             "state": "ACTIVE", "github_repository_id": 123},
        ]}
        allowed = host_gate.evaluate_policy(write_policy, repository="acme/alpha",
                                            project_id="alpha", github_repository_id=123)
        self.assertEqual(allowed["repository"], "acme/alpha")
        with self.assertRaises(host_gate.GateRefused) as caught:
            host_gate.evaluate_policy(write_policy, repository="acme/alpha",
                                      github_repository_id=999)
        self.assertEqual(caught.exception.code, "REPOSITORY_ID_MISMATCH")
        with self.assertRaises(host_gate.GateRefused) as caught:
            host_gate.evaluate_policy({**write_policy, "entries": [
                {**write_policy["entries"][0], "state": "PAUSED"}]},
                repository="acme/alpha", project_id="alpha")
        self.assertEqual(caught.exception.code, "PROJECT_NOT_WRITABLE")

    def test_shipped_m4b_policy_denies_write(self) -> None:
        policy = json.loads((SKILL.parents[1] / "policies" / "m4-b-repositories.json").read_text(encoding="utf-8"))
        with self.assertRaises(host_gate.GateRefused) as caught:
            host_gate.evaluate_policy(policy, repository="example-org/example-pilot")
        self.assertIn(caught.exception.code, {"POLICY_READ_ONLY", "POLICY_WRITE_DENY"})

    def test_run_with_write_policy_starts_child(self) -> None:
        policy = self.root / "write.json"
        policy.write_text(json.dumps({"mode": "WRITE", "actions": {"write": "allow"}, "entries": [
            {"project_id": "alpha", "repository": "acme/alpha", "write": "allow",
             "state": "ACTIVE", "github_repository_id": 123}]}), encoding="utf-8")
        marker = self.root / "spawned"
        result = self._cli("run", "--state-dir", str(self.state), "--ticket", "t1",
                           "--repository", "acme/alpha", "--project", "alpha",
                           "--github-repository-id", "123", "--policy", str(policy), "--",
                           sys.executable, "-c", f"open({str(marker)!r}, 'w').write('x')")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(marker.exists())
        self.assertFalse(self._status()["held"])

    def test_force_release_still_refuses_a_live_child(self) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "write-gate.json").write_text(json.dumps({
            "schema_version": 1, "token": "t", "ticket_id": "old", "repository": "acme/alpha",
            "pid": 999999, "child_pid": os.getpid(), "ttl_seconds": 120,
            "acquired_at": "2020-01-01T00:00:00Z", "expires_at": "2020-01-01T00:02:00Z",
            "renewed_at": "2020-01-01T00:00:00Z",
        }), encoding="utf-8")
        with self.assertRaises(host_gate.GateRefused) as caught:
            host_gate.release(state_dir=self.state, ticket_id="old", token="t", force=True,
                              confirm="checked-no-writer", operator="test", reason="checked")
        self.assertEqual(caught.exception.code, "WRITE_GATE_CHILD_ALIVE")

    def test_force_release_requires_confirmation(self) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "write-gate.json").write_text(json.dumps({
            "schema_version": 1, "token": "t", "ticket_id": "old", "repository": "acme/alpha",
            "pid": 999999, "child_pid": None, "ttl_seconds": 120,
            "acquired_at": "2020-01-01T00:00:00Z", "expires_at": "2020-01-01T00:02:00Z",
            "renewed_at": "2020-01-01T00:00:00Z",
        }), encoding="utf-8")
        with self.assertRaises(host_gate.GateRefused) as caught:
            host_gate.release(state_dir=self.state, ticket_id="old", token="t", force=True)
        self.assertEqual(caught.exception.code, "RECOVERY_CONFIRMATION_REQUIRED")
        self.assertTrue((self.state / "write-gate.json").exists())

    def test_force_release_refuses_a_live_holder(self) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "write-gate.json").write_text(json.dumps({
            "schema_version": 1, "token": "t", "ticket_id": "old", "repository": "acme/alpha",
            "pid": os.getpid(), "child_pid": None, "ttl_seconds": 120,
            "acquired_at": "2020-01-01T00:00:00Z", "expires_at": "2020-01-01T00:02:00Z",
            "renewed_at": "2020-01-01T00:00:00Z",
        }), encoding="utf-8")
        with self.assertRaises(host_gate.GateRefused) as caught:
            host_gate.release(state_dir=self.state, ticket_id="old", token="t", force=True,
                              confirm="checked-no-writer", operator="test", reason="checked")
        self.assertEqual(caught.exception.code, "LEASE_OWNER_ALIVE")
        self.assertTrue((self.state / "write-gate.json").exists())

    def test_run_preflight_refuses_before_spawning(self) -> None:
        policy = self.root / "readonly.json"
        policy.write_text(json.dumps({"mode": "READ_ONLY", "actions": {"write": "deny"}}), encoding="utf-8")
        marker = self.root / "spawned"
        result = self._cli("run", "--state-dir", str(self.state), "--ticket", "t1",
                           "--repository", "acme/alpha", "--policy", str(policy), "--",
                           sys.executable, "-c", f"open({str(marker)!r}, 'w').write('x')")
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertFalse(marker.exists())
        self.assertFalse(self._status()["held"])

    def test_hold_releases_through_control_socket(self) -> None:
        holder, ready = self._spawn_hold()
        self.assertTrue(ready.get("ok"), ready)
        status = self._wait_for_lease()
        self.assertTrue(status["held"])
        second, _ = self._spawn_hold(ticket="ticket-2", assignment="assignment-2")
        self.assertEqual(second.wait(timeout=10), 3)
        answer = self._send_control(ready["socket"], {
            "op": "release", "token": ready["token"], "ticket_id": "ticket-1",
            "assignment_id": "assignment-1", "confirmed_quiet": True, "reason": "test"})
        self.assertTrue(answer.get("ok"), answer)
        self.assertEqual(holder.wait(timeout=10), 0)
        self.assertFalse(self._status()["held"])
        audit = (self.state / "write-gate-audit.jsonl").read_text(encoding="utf-8")
        self.assertIn('"event": "release"', audit)

    def test_hold_refuses_a_stale_lease_until_manual_recovery(self) -> None:
        holder, _ = self._spawn_hold()
        self._wait_for_lease()
        holder.kill()
        holder.wait(timeout=10)
        stale, _ = self._spawn_hold()
        self.assertEqual(stale.wait(timeout=10), 3)
        self.assertIn("WRITE_GATE_STALE_LEASE", (self.state / "write-gate-audit.jsonl").read_text(encoding="utf-8"))
        refused = self._cli("recover", "--state-dir", str(self.state), "--operator", "operator",
                            "--reason", "recover", "--force-live-owner")
        self.assertEqual(refused.returncode, 3, refused.stdout + refused.stderr)
        recovered = self._cli("recover", "--state-dir", str(self.state), "--operator", "operator",
                              "--reason", "recover", "--confirm-no-writer",
                              "--force-live-owner")
        self.assertEqual(recovered.returncode, 0, recovered.stdout + recovered.stderr)
        fresh, ready = self._spawn_hold()
        self.assertTrue(ready.get("ok"), ready)
        self._send_control(ready["socket"], {"op": "release", "token": ready["token"],
            "ticket_id": "ticket-1", "assignment_id": "assignment-1", "confirmed_quiet": True, "reason": "test"})
        self.assertEqual(fresh.wait(timeout=10), 0)

    def test_hold_requires_a_signed_authorization_when_the_policy_does(self) -> None:
        policy = self._write_policy(authorization=True)
        refused = subprocess.run([str(CLI), "hold", "--state-dir", str(self.state), "--policy", str(policy),
            "--ticket", "ticket-1", "--assignment", "a1", "--repository", "acme/alpha",
            "--owner-pid", str(os.getpid()), "--authorization-source", "github"],
            text=True, capture_output=True, env=self._env(), timeout=20)
        self.assertEqual(refused.returncode, 3)
        self.assertIn("AUTHORIZATION_REQUIRED", refused.stderr)
        holder = subprocess.Popen([str(CLI), "hold", "--state-dir", str(self.state), "--policy", str(policy),
            "--ticket", "ticket-1", "--assignment", "a1", "--repository", "acme/alpha",
            "--owner-pid", str(os.getpid()), "--authorization-source", "local-operator",
            "--approval-id", "approval-1", "--issue", "3"],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self._env())
        self.processes.append(holder)
        ready = json.loads(holder.stdout.readline())
        self.assertTrue(ready.get("ok"), ready)
        lease = self._status()["lease"]
        self.assertEqual(lease["authorization_source"], "local-operator")
        self.assertEqual(lease["approval_id"], "approval-1")
        self.assertEqual(lease["issue"], 3)
        self._send_control(ready["socket"], {"op": "release", "token": ready["token"],
            "ticket_id": "ticket-1", "assignment_id": "a1", "confirmed_quiet": True, "reason": "test"})
        self.assertEqual(holder.wait(timeout=10), 0)

    def test_verify_accepts_a_held_lease_with_a_live_owner(self) -> None:
        holder, ready = self._spawn_hold()
        env = self._env()
        env.update({"DSH_WRITE_GATE_STATE_DIR": str(self.state), "DSH_WRITE_GATE_TICKET": "ticket-1",
                    "DSH_WRITE_GATE_REPOSITORY": "acme/alpha", "DSH_WRITE_GATE_TOKEN": ready["token"]})
        verified = subprocess.run([str(CLI), "verify", "--state-dir", str(self.state)], text=True,
                                  capture_output=True, env=env, timeout=20)
        self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
        self._send_control(ready["socket"], {"op": "release", "token": ready["token"],
            "ticket_id": "ticket-1", "assignment_id": "assignment-1", "confirmed_quiet": True, "reason": "test"})
        holder.wait(timeout=10)


    def test_owner_death_keeps_the_lease_until_manual_recovery(self) -> None:
        owner = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        self.processes.append(owner)
        holder, ready = self._spawn_hold(owner_pid=owner.pid)
        self.assertTrue(ready.get("ok"), ready)
        owner.kill()
        owner.wait(timeout=5)
        time.sleep(0.2)
        status = self._status()
        self.assertTrue(status["lease"])
        self.assertFalse(status["owner_alive"])
        self.assertTrue(status["holder_alive"])
        second, refused = self._spawn_hold(ticket="ticket-2", assignment="assignment-2")
        self.assertFalse(refused.get("ok"), refused)
        second.wait(timeout=5)
        stderr = second.stderr.read()
        self.assertTrue("WRITE_GATE_BUSY" in stderr or "WRITE_GATE_STALE_LEASE" in stderr, stderr)
        recovered = self._cli("recover", "--state-dir", str(self.state),
                              "--ticket", "ticket-1", "--assignment", "assignment-1",
                              "--operator", "test", "--reason", "owner died",
                              "--confirm-no-writer", "--force-live-owner")
        self.assertEqual(recovered.returncode, 0, recovered.stderr)
        self.assertIsNone(self._status().get("lease"))
        holder.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
