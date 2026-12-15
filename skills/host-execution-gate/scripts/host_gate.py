#!/usr/bin/env python3
"""Host-level single-writer gate for a controlled DSH launch.

This is an operational boundary, not OS isolation.  A same-UID process that does
not launch through this gate can still start a DSH host.  Within the controlled
launch path the gate provides:

* one live writer host per state directory, acquired atomically with ``flock``;
* an explicit ticket/repository binding, so a lease cannot be reused for another
  repository;
* crash recovery: the kernel releases ``flock`` when the holder dies, and the
  persisted lease is reclaimed only after its owner and child are gone;
* a durable audit record of acquire/refuse/takeover/release decisions;
* a fail-closed policy check before a child host is started.

It deliberately does not create Tickets or workers, write GitHub, or maintain a
second task database.  The child process is the real DSH host; this gate only
decides whether it may start and holds the lease for the child's lifetime.
"""
from __future__ import annotations

import argparse
import errno
import fcntl
import json
import os
import hashlib
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_REFUSED = 3
EXIT_POLICY = 4

LEASE_NAME = "write-gate.json"
LOCK_NAME = "write-gate.lock"
AUDIT_NAME = "write-gate-audit.jsonl"
SCHEMA_VERSION = 1
DEFAULT_TTL_SECONDS = 120
HELD: dict[str, "Lease"] = {}


class GateRefused(Exception):
    def __init__(self, code: str, detail: str, **evidence):
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.evidence = evidence

    def as_dict(self) -> dict:
        return {
            "ok": False,
            "refused": True,
            "code": self.code,
            "detail": self.detail,
            "evidence": self.evidence,
        }


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def state_paths(state_dir: str | Path) -> tuple[Path, Path, Path]:
    root = Path(state_dir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    return root / LEASE_NAME, root / LOCK_NAME, root / AUDIT_NAME


def read_lease(path: Path) -> dict | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def write_lease(path: Path, value: dict) -> None:
    """Replace the lease atomically while the lock file is held."""
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def alive(pid: object) -> bool:
    try:
        number = int(pid)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False
    if number <= 1:
        return False
    try:
        os.kill(number, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def append_audit(path: Path, event: str, **fields) -> None:
    record = {"at": iso(utc_now()), "event": event, **fields}
    line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def normalized_repository(value: str) -> str:
    text = str(value or "").strip().strip("/")
    if text.count("/") != 1:
        raise GateRefused("INVALID_REPOSITORY", f"repository must be owner/repo, got {value!r}")
    owner, name = text.split("/", 1)
    if not owner or not name or any(part in {".", ".."} for part in (owner, name)):
        raise GateRefused("INVALID_REPOSITORY", f"repository must be owner/repo, got {value!r}")
    return f"{owner.lower()}/{name.lower()}"


def evaluate_policy(policy: dict, *, repository: str, project_id: str | None = None,
                    github_repository_id: int | None = None) -> dict:
    """Fail closed unless the policy explicitly permits writing this repository."""
    repository = normalized_repository(repository)
    if policy.get("mode") == "READ_ONLY":
        raise GateRefused("POLICY_READ_ONLY", "policy mode is READ_ONLY")
    actions = policy.get("actions") or {}
    if actions.get("write") != "allow":
        raise GateRefused("POLICY_WRITE_DENY", "policy does not allow write")
    entries = policy.get("entries") or []
    matches = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        try:
            candidate = normalized_repository(str(entry.get("repository") or ""))
        except GateRefused:
            continue
        if candidate == repository:
            matches.append(entry)
    if not matches:
        raise GateRefused("REPOSITORY_NOT_ALLOWED", f"{repository} is not in the write policy")
    if len(matches) > 1:
        raise GateRefused("DUPLICATE_POLICY_ENTRY", f"{repository} appears more than once in the policy")
    entry = matches[0]
    if project_id and str(entry.get("project_id")) != project_id:
        raise GateRefused("PROJECT_REPOSITORY_MISMATCH",
                          f"policy project {entry.get('project_id')!r} != requested {project_id!r}")
    if entry.get("write") != "allow":
        raise GateRefused("REPOSITORY_WRITE_DENY", f"policy entry for {repository} does not allow write")
    state = str(entry.get("state") or "ACTIVE").upper()
    if state in {"PAUSED", "BLOCKED", "SYNC_REQUIRED", "STALE", "NOT_ACCESSIBLE"}:
        raise GateRefused("PROJECT_NOT_WRITABLE", f"project state is {state}")
    expected_id = entry.get("github_repository_id")
    if expected_id is not None and github_repository_id is not None and int(expected_id) != int(github_repository_id):
        raise GateRefused("REPOSITORY_ID_MISMATCH",
                          f"GitHub repository id {github_repository_id} != policy id {expected_id}")
    if entry.get("github_repository_id") is None and github_repository_id is not None:
        # A policy may omit the id only for offline fixtures; the caller records that it did.
        pass
    return {
        "project_id": entry.get("project_id"),
        "repository": repository,
        "github_repository_id": entry.get("github_repository_id"),
        "state": state,
    }


class Lease:
    """A held lock, its persisted metadata, and its heartbeat."""

    def __init__(self, *, state_dir: Path, lock_path: Path, audit_path: Path,
                 metadata: dict, lock_fd: int):
        self.state_dir = state_dir
        self.lock_path = lock_path
        self.audit_path = audit_path
        self.metadata = metadata
        self.lock_fd = lock_fd
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._closed = False
        self._start_heartbeat()

    @property
    def token(self) -> str:
        return str(self.metadata["token"])

    def _start_heartbeat(self) -> None:
        interval = max(1.0, float(self.metadata.get("ttl_seconds", DEFAULT_TTL_SECONDS)) / 3)
        def beat() -> None:
            while not self._stop.wait(interval):
                try:
                    self.renew()
                except Exception:
                    return
        self._thread = threading.Thread(target=beat, name="write-gate-heartbeat", daemon=True)
        self._thread.start()

    def renew(self) -> None:
        if self._closed:
            return
        lease_path, _, _ = state_paths(self.state_dir)
        current = read_lease(lease_path)
        if not current or current.get("token") != self.token:
            return
        now = utc_now()
        current["renewed_at"] = iso(now)
        current["expires_at"] = iso(now + _seconds(current.get("ttl_seconds", DEFAULT_TTL_SECONDS)))
        write_lease(lease_path, current)
        self.metadata = current

    def set_child(self, child_pid: int | None, phase: str) -> None:
        if self._closed:
            return
        lease_path, _, _ = state_paths(self.state_dir)
        current = read_lease(lease_path)
        if not current or current.get("token") != self.token:
            raise GateRefused("LEASE_LOST", "the lease is no longer held by this process")
        current["child_pid"] = child_pid
        current["phase"] = phase
        current["renewed_at"] = iso(utc_now())
        write_lease(lease_path, current)
        self.metadata = current

    def release(self, reason: str = "released") -> None:
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        lease_path, _, _ = state_paths(self.state_dir)
        current = read_lease(lease_path)
        if current and current.get("token") == self.token:
            try:
                lease_path.unlink()
            except FileNotFoundError:
                pass
            append_audit(self.audit_path, "release", ticket_id=self.metadata.get("ticket_id"),
                         repository=self.metadata.get("repository"), token=self.token, reason=reason)
        HELD.pop(str(self.state_dir), None)
        try:
            fcntl.flock(self.lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(self.lock_fd)


def _seconds(value: object) -> "timedelta":  # noqa: F821 - imported lazily below
    from datetime import timedelta
    try:
        return timedelta(seconds=max(1, int(value)))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return timedelta(seconds=DEFAULT_TTL_SECONDS)


def acquire(*, state_dir: str | Path, ticket_id: str, repository: str,
            project_id: str | None = None, github_repository_id: int | None = None,
            ttl_seconds: int = DEFAULT_TTL_SECONDS, policy: dict | None = None,
            max_workers: int = 1, assignment_id: str | None = None,
            owner_pid: int | None = None, refuse_stale: bool = False) -> Lease:
    """Acquire the one writer lease, or raise :class:`GateRefused`.

    ``assignment_id`` binds the lease to one writer execution (a Ticket may have
    several Assignments).  ``owner_pid`` is the DSH host process that created the
    holder; the holder's own pid stays in ``pid``.  ``refuse_stale`` is the safe
    mode used by ``hold``: a dead holder with a persisted lease is never
    auto-reclaimed, because its worker or background jobs may still be alive.
    """
    if not str(ticket_id).strip():
        raise GateRefused("INVALID_TICKET", "ticket id is empty")
    repository = normalized_repository(repository)
    if max_workers != 1:
        raise GateRefused("MAX_WORKERS_NOT_ONE", "the host must run with maxWorkers=1")
    state_dir = Path(state_dir).expanduser().resolve()
    held = HELD.get(str(state_dir))
    if held and not held._closed:
        if held.metadata.get("ticket_id") == ticket_id and held.metadata.get("repository") == repository:
            held_assignment = held.metadata.get("assignment_id")
            if assignment_id and held_assignment and held_assignment != assignment_id:
                raise GateRefused("WRITER_ALREADY_ACTIVE",
                                  "this ticket already has a different active writer execution",
                                  holder={"assignment_id": held_assignment, "phase": held.metadata.get("phase")})
            append_audit(held.audit_path, "reuse", ticket_id=ticket_id, repository=repository,
                         assignment_id=assignment_id, token=held.token)
            held.metadata["reused"] = True
            return held
        if held.metadata.get("ticket_id") == ticket_id:
            raise GateRefused("REPOSITORY_MISMATCH",
                              "the ticket's lease is bound to another repository",
                              holder=held.metadata.get("repository"), requested=repository)
        raise GateRefused("WRITE_GATE_BUSY", "this process already holds the write lease for another ticket",
                          holder={"ticket_id": held.metadata.get("ticket_id"), "repository": held.metadata.get("repository")})
    if policy is not None:
        evaluate_policy(policy, repository=repository, project_id=project_id,
                        github_repository_id=github_repository_id)
    lease_path, lock_path, audit_path = state_paths(state_dir)
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            if error.errno not in {errno.EACCES, errno.EAGAIN}:
                raise
            current = read_lease(lease_path) or {}
            audit(lease_path.parent / AUDIT_NAME, "refuse", code="WRITE_GATE_BUSY", ticket_id=ticket_id,
                  repository=repository, holder=current)
            raise GateRefused("WRITE_GATE_BUSY", "another live writer host holds the lease",
                              holder={key: current.get(key) for key in ("ticket_id", "repository", "pid", "child_pid", "acquired_at")})
        previous = read_lease(lease_path)
        takeover = False
        if previous:
            same_ticket = previous.get("ticket_id") == ticket_id
            same_repo = previous.get("repository") == repository
            if same_ticket and not same_repo:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)
                audit(audit_path, "refuse", code="REPOSITORY_MISMATCH", ticket_id=ticket_id,
                      repository=repository, holder=previous)
                raise GateRefused("REPOSITORY_MISMATCH",
                                  "the ticket's lease is bound to another repository",
                                  holder=previous.get("repository"), requested=repository)
            holder_alive = alive(previous.get("pid"))
            owner_alive = alive(previous.get("owner_pid")) if previous.get("owner_pid") else holder_alive
            child_alive = alive(previous.get("child_pid"))
            if child_alive:
                # Never steal from a host child that may still write, even when its wrapper died.
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)
                audit(audit_path, "refuse", code="WRITE_GATE_CHILD_ALIVE", ticket_id=ticket_id,
                      repository=repository, holder=previous)
                raise GateRefused("WRITE_GATE_CHILD_ALIVE",
                                  "the recorded host child is still alive; stop it before reclaiming",
                                  child_pid=previous.get("child_pid"), holder_ticket=previous.get("ticket_id"))
            if previous.get("ticket_id") != ticket_id and holder_alive:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)
                audit(audit_path, "refuse", code="WRITE_GATE_BUSY", ticket_id=ticket_id,
                      repository=repository, holder=previous)
                raise GateRefused("WRITE_GATE_BUSY", "a previous writer host is still alive",
                                  holder={key: previous.get(key) for key in ("ticket_id", "repository", "pid", "child_pid")})
            if previous.get("phase") == "starting" and not holder_alive:
                # The wrapper died after spawning but before recording the child
                # pid. A live child may exist, so require an explicit force release.
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)
                audit(audit_path, "refuse", code="WRITE_GATE_STARTING", ticket_id=ticket_id,
                      repository=repository, holder=previous)
                raise GateRefused("WRITE_GATE_STARTING",
                                  "the previous wrapper died in its startup window; verify the host child and force-release",
                                  holder={key: previous.get(key) for key in ("ticket_id", "repository", "pid", "child_pid", "phase")})
            if refuse_stale and not holder_alive:
                # The lock is free but the durable lease says a writer session may
                # still exist.  A dead holder proves nothing about the DSH host,
                # its shell jobs or subagents, so only an explicit recover command
                # may clear it (even when the recorded owner pid is still alive).
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)
                audit(audit_path, "refuse", code="WRITE_GATE_STALE_LEASE", ticket_id=ticket_id,
                      repository=repository, holder=previous)
                raise GateRefused("WRITE_GATE_STALE_LEASE",
                                  "a previous writer lease has no live holder; verify its worker and background jobs, then run recover",
                                  holder={key: previous.get(key) for key in
                                          ("ticket_id", "assignment_id", "repository", "pid", "owner_pid", "child_pid", "phase", "acquired_at")})
            takeover = True
        now = utc_now()
        token = uuid.uuid4().hex
        metadata = {
            "schema_version": SCHEMA_VERSION,
            "token": token,
            "ticket_id": str(ticket_id),
            "repository": repository,
            "project_id": project_id,
            "github_repository_id": github_repository_id,
            "pid": os.getpid(),
            "owner_pid": owner_pid,
            "assignment_id": assignment_id,
            "child_pid": None,
            "phase": "held",
            "max_workers": max_workers,
            "acquired_at": iso(now),
            "renewed_at": iso(now),
            "expires_at": iso(now + _seconds(ttl_seconds)),
            "ttl_seconds": int(ttl_seconds),
        }
        write_lease(lease_path, metadata)
        append_audit(audit_path, "acquire", ticket_id=str(ticket_id), repository=repository,
                     assignment_id=assignment_id, owner_pid=owner_pid,
                     pid=os.getpid(), token=token, takeover=takeover,
                     previous_ticket=(previous or {}).get("ticket_id"))
        if takeover:
            append_audit(audit_path, "takeover", ticket_id=str(ticket_id), repository=repository,
                         previous=previous)
        lease = Lease(state_dir=state_dir, lock_path=lock_path, audit_path=audit_path,
                      metadata=metadata, lock_fd=lock_fd)
        HELD[str(state_dir)] = lease
        return lease
    except GateRefused:
        raise
    except Exception:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)
        raise


def audit(path: Path, event: str, **fields) -> None:
    append_audit(path, event, **fields)


def release(*, state_dir: str | Path, ticket_id: str | None = None,
            token: str | None = None, assignment_id: str | None = None,
            force: bool = False, allow_live_child: bool = False,
            allow_unrecorded_child: bool = False, confirm: str | None = None,
            operator: str | None = None, reason: str | None = None) -> dict:
    state_dir = Path(state_dir).expanduser().resolve()
    lease_path, lock_path, audit_path = state_paths(state_dir)
    held = HELD.get(str(state_dir))
    if held and not held._closed:
        if token and token != held.token:
            raise GateRefused("LEASE_TOKEN_MISMATCH", "the token does not own this lease")
        if ticket_id and ticket_id != held.metadata.get("ticket_id"):
            raise GateRefused("LEASE_TICKET_MISMATCH", "the ticket does not own this lease")
        if assignment_id and held.metadata.get("assignment_id") not in {None, assignment_id}:
            raise GateRefused("LEASE_ASSIGNMENT_MISMATCH", "the assignment does not own this lease")
        held.release("released")
        return {"ok": True, "released": True, "ticket_id": held.metadata.get("ticket_id")}
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise GateRefused("WRITE_GATE_BUSY", "a live writer host holds the lease")
        current = read_lease(lease_path)
        if not current:
            return {"ok": True, "released": False, "detail": "no lease"}
        if not token:
            raise GateRefused("LEASE_TOKEN_MISSING",
                              "releasing a recorded lease requires the token from the lease owner")
        if token != current.get("token"):
            raise GateRefused("LEASE_TOKEN_MISMATCH", "the token does not own this lease")
        if ticket_id and ticket_id != current.get("ticket_id"):
            raise GateRefused("LEASE_TICKET_MISMATCH", "the ticket does not own this lease")
        if assignment_id and current.get("assignment_id") not in {None, assignment_id}:
            raise GateRefused("LEASE_ASSIGNMENT_MISMATCH", "the assignment does not own this lease")
        if force or allow_unrecorded_child:
            if (confirm != "checked-no-writer" or not (operator or "").strip()
                    or not (reason or "").strip()):
                raise GateRefused(
                    "RECOVERY_CONFIRMATION_REQUIRED",
                    "force release needs --confirm-no-writer plus --operator and --reason, "
                    "after checking that no writer, shell job or subagent survives",
                )
        if force and alive(current.get("pid")):
            raise GateRefused(
                "LEASE_OWNER_ALIVE",
                "the lease holder is still alive; use its confirmed release instead of --force",
            )
        if force and current.get("owner_pid") and alive(current.get("owner_pid")):
            raise GateRefused(
                "LEASE_OWNER_ALIVE",
                "the DSH host that owns the lease is still alive; stop the host, then recover",
            )
        if not force and current.get("owner_pid") and alive(current.get("owner_pid")):
            raise GateRefused("LEASE_OWNER_ALIVE", "the DSH host that owns the lease is still alive")
        if alive(current.get("child_pid")) and not allow_live_child:
            raise GateRefused("WRITE_GATE_CHILD_ALIVE", "the host child is still alive; stop it before releasing")
        if not force and alive(current.get("pid")):
            raise GateRefused("LEASE_OWNER_ALIVE", "the lease owner is still alive")
        if current.get("phase") == "starting" and not allow_unrecorded_child:
            raise GateRefused("WRITE_GATE_STARTING",
                              "the lease died in its startup window; pass --allow-unrecorded-child only after checking for an unrecorded host child")
        lease_path.unlink()
        append_audit(audit_path, "release", ticket_id=current.get("ticket_id"),
                     assignment_id=current.get("assignment_id"),
                     repository=current.get("repository"), token=current.get("token"),
                     reason="forced" if force else "stale",
                     operator=(operator or None) if force else None,
                     operator_reason=(reason or None) if force else None,
                     confirm=(confirm or None) if force else None)
        return {"ok": True, "released": True, "forced": force, "stale": True}
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def status(*, state_dir: str | Path) -> dict:
    state_dir = Path(state_dir).expanduser().resolve()
    lease_path, _, _ = state_paths(state_dir)
    current = read_lease(lease_path)
    if not current:
        return {"ok": True, "held": False}
    holder_alive = alive(current.get("pid"))
    owner_alive = alive(current.get("owner_pid")) if current.get("owner_pid") else holder_alive
    child_alive = alive(current.get("child_pid"))
    expired = False
    try:
        expired = datetime.fromisoformat(str(current.get("expires_at")).replace("Z", "+00:00")) < utc_now()
    except ValueError:
        expired = True
    return {
        "ok": True,
        "held": holder_alive or child_alive,
        "stale": not holder_alive and not child_alive,
        "expired": expired,
        "holder_alive": holder_alive,
        "owner_alive": owner_alive,
        "child_alive": child_alive,
        "lease": current,
    }


def run_child(*, state_dir: str | Path, ticket_id: str, repository: str,
              project_id: str | None, github_repository_id: int | None,
              ttl_seconds: int, policy: dict | None, max_workers: int,
              argv: list[str]) -> int:
    # `run` is the unmanaged wrapper: the wrapper itself owns the lease and the
    # child host is not configured for DSH's own gate.  A managed host sets
    # REQUIRED=1 and must own its lease through launch-managed-host.sh; letting
    # it start here would either nest a second lease or silently run ungated.
    if os.environ.get("DSH_WRITE_GATE_REQUIRED") == "1":
        raise GateRefused(
            "HOST_GATE_RUN_MANAGED",
            "host-gate run cannot launch a managed host; start it through launch-managed-host.sh "
            "so the DSH host owns the gate lease",
        )
    # Mark the starting window before spawning so a wrapper crash cannot let a
    # second host slip in between spawn and the child pid write.
    lease = acquire(state_dir=state_dir, ticket_id=ticket_id, repository=repository,
                    project_id=project_id, github_repository_id=github_repository_id,
                    ttl_seconds=ttl_seconds, policy=policy, max_workers=max_workers)
    child: subprocess.Popen | None = None
    stopping = {"requested": False}
    def stop(signum, _frame):
        stopping["requested"] = True
        if child and child.poll() is None:
            try:
                child.send_signal(signal.SIGTERM)
            except ProcessLookupError:
                pass
    previous = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        lease.set_child(-1, "starting")
        env = dict(os.environ)
        env.update({
            "DSH_WRITE_GATE_STATE_DIR": str(Path(state_dir).expanduser().resolve()),
            "DSH_WRITE_GATE_TICKET": str(ticket_id),
            "DSH_WRITE_GATE_REPOSITORY": repository,
            "DSH_WRITE_GATE_TOKEN": lease.token,
            "DSH_WRITE_GATE_MAX_WORKERS": "1",
        })
        try:
            child = subprocess.Popen(argv, env=env)
        except OSError as error:
            append_audit(lease.audit_path, "launch_failed", ticket_id=ticket_id,
                         repository=repository, error=str(error))
            raise GateRefused("HOST_LAUNCH_FAILED", f"cannot start host child: {error}")
        lease.set_child(child.pid, "running")
        append_audit(lease.audit_path, "child_started", ticket_id=ticket_id,
                     repository=repository, child_pid=child.pid, argv=argv)
        code = child.wait()
        append_audit(lease.audit_path, "child_exited", ticket_id=ticket_id,
                     repository=repository, child_pid=child.pid, exit_code=code)
        return code
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if child and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        lease.release("child_exited" if not stopping["requested"] else "signal")


def _control_socket_path(state_dir: Path, token: str) -> Path:
    directory = state_dir / ".control"
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    candidate = directory / f"{token}.sock"
    if len(os.fsencode(str(candidate))) < 100:
        return candidate
    # macOS caps AF_UNIX paths at 104 bytes; keep the socket short and unique
    # while the durable lease remains in the state directory.
    name = hashlib.sha256(f"{state_dir}\0{token}".encode()).hexdigest()[:20]
    return Path(tempfile.gettempdir()) / f"dsh-wg-{name}.sock"


def _send(connection: "socket.socket", payload: dict) -> None:
    connection.sendall((json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"))


def _read_request(connection: "socket.socket") -> dict:
    connection.settimeout(5)
    chunks = []
    size = 0
    while True:
        chunk = connection.recv(4096)
        if not chunk:
            break
        size += len(chunk)
        if size > 65536:
            raise ValueError("control request is too large")
        chunks.append(chunk)
        if b"\n" in chunk:
            break
    text = b"".join(chunks).split(b"\n", 1)[0]
    value = json.loads(text.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("control request must be a JSON object")
    return value


def hold(*, state_dir: str | Path, ticket_id: str, assignment_id: str,
         repository: str, project_id: str | None = None,
         github_repository_id: int | None = None,
         ttl_seconds: int = DEFAULT_TTL_SECONDS, policy: dict,
         owner_pid: int, max_workers: int = 1,
         authorization_source: str | None = None,
         approval_id: str | None = None, issue: int | None = None) -> int:
    """Hold a lease for a live DSH host and serve release/status on a Unix socket.

    The holder is spawned detached by the host.  If the host crashes, the
    holder survives with the lease; it never treats the host's death as proof
    that the worker's shell jobs or subagents stopped.  A human must run
    ``recover`` after checking them.
    """
    if not alive(owner_pid):
        raise GateRefused("INVALID_OWNER", f"owner pid {owner_pid} is not a live process")
    authorization = policy.get("authorization") if isinstance(policy.get("authorization"), dict) else {}
    if authorization.get("required"):
        allowed_sources = authorization.get("sources") or ["local-operator"]
        if not authorization_source or authorization_source not in allowed_sources:
            raise GateRefused("AUTHORIZATION_REQUIRED",
                              f"this write policy requires a signed authorization from {allowed_sources}")
        if authorization_source != "desktop-direct" and (not approval_id or not issue):
            raise GateRefused("AUTHORIZATION_REQUIRED",
                              "this authorization source requires an approval id and Issue binding")
    lease = acquire(state_dir=state_dir, ticket_id=ticket_id, repository=repository,
                    project_id=project_id, github_repository_id=github_repository_id,
                    ttl_seconds=ttl_seconds, policy=policy, max_workers=max_workers,
                    assignment_id=assignment_id, owner_pid=owner_pid,
                    refuse_stale=True)
    socket_path = _control_socket_path(Path(state_dir).expanduser().resolve(), lease.token)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    released = False
    try:
        try:
            socket_path.unlink()
        except FileNotFoundError:
            pass
        server.bind(str(socket_path))
        os.chmod(socket_path, 0o600)
        server.listen(4)
        server.settimeout(0.5)
        lease.metadata["control_socket"] = str(socket_path)
        lease.metadata["owner_pid"] = int(owner_pid)
        lease.metadata["assignment_id"] = assignment_id
        lease.metadata["authorization_source"] = authorization_source
        lease.metadata["approval_id"] = approval_id
        lease.metadata["issue"] = issue
        lease_path, _, _ = state_paths(state_dir)
        write_lease(lease_path, lease.metadata)
        ready = {"ok": True, "held": True, "token": lease.token,
                 "socket": str(socket_path), "ticket_id": ticket_id,
                 "assignment_id": assignment_id, "repository": repository,
                 "owner_pid": int(owner_pid), "holder_pid": os.getpid()}
        try:
            print(json.dumps(ready, sort_keys=True), flush=True)
        except BrokenPipeError:
            pass
        owner_was_alive = True
        interrupted = False

        def _interrupt(_signum, _frame):
            nonlocal interrupted
            interrupted = True

        signal.signal(signal.SIGTERM, _interrupt)
        signal.signal(signal.SIGINT, _interrupt)
        while not released and not interrupted:
            try:
                connection, _ = server.accept()
            except (socket.timeout, InterruptedError):
                owner_alive = alive(owner_pid)
                if owner_was_alive and not owner_alive:
                    append_audit(lease.audit_path, "owner_gone", ticket_id=ticket_id,
                                 assignment_id=assignment_id, repository=repository,
                                 owner_pid=int(owner_pid), token=lease.token)
                owner_was_alive = owner_alive
                continue
            with connection:
                try:
                    request = _read_request(connection)
                except (OSError, ValueError, json.JSONDecodeError) as error:
                    _send(connection, {"ok": False, "code": "INVALID_REQUEST", "detail": str(error)})
                    continue
                op = request.get("op")
                if op in {"release", "force_release"}:
                    if request.get("token") != lease.token:
                        _send(connection, {"ok": False, "code": "LEASE_TOKEN_MISMATCH",
                                           "detail": "the token does not own this lease"})
                        continue
                    if request.get("ticket_id") not in {None, ticket_id}:
                        _send(connection, {"ok": False, "code": "LEASE_TICKET_MISMATCH",
                                           "detail": "the ticket does not own this lease"})
                        continue
                    if request.get("assignment_id") not in {None, assignment_id}:
                        _send(connection, {"ok": False, "code": "LEASE_ASSIGNMENT_MISMATCH",
                                           "detail": "the assignment does not own this lease"})
                        continue
                    if op == "release" and request.get("confirmed_quiet") is not True:
                        _send(connection, {"ok": False, "code": "RELEASE_UNCONFIRMED",
                                           "detail": "release requires confirmed_quiet=true after background work stopped"})
                        continue
                    if op == "force_release":
                        if request.get("confirm") != "checked-no-writer" or not request.get("operator") or not request.get("reason"):
                            _send(connection, {"ok": False, "code": "RECOVERY_CONFIRMATION_REQUIRED",
                                               "detail": "force release requires confirm=checked-no-writer, operator and reason"})
                            continue
                        append_audit(lease.audit_path, "manual_recover", ticket_id=ticket_id,
                                     assignment_id=assignment_id, repository=repository,
                                     owner_pid=int(owner_pid), operator=request.get("operator"),
                                     reason=request.get("reason"), token=lease.token)
                    # Release before acknowledging, so a client that sees "released" cannot race the flock.
                    lease.release("client-confirmed-quiet" if op == "release" else "manual-recover")
                    released = True
                    _send(connection, {"ok": True, "released": True, "ticket_id": ticket_id,
                                       "assignment_id": assignment_id})
                    break
                if op == "status":
                    _send(connection, {"ok": True, "lease": lease.metadata,
                                       "owner_alive": alive(owner_pid),
                                       "holder_alive": True})
                    continue
                if op == "ping":
                    _send(connection, {"ok": True, "holder_alive": True,
                                       "owner_alive": alive(owner_pid)})
                    continue
                _send(connection, {"ok": False, "code": "UNKNOWN_OPERATION",
                                   "detail": f"unknown operation {op!r}"})
    finally:
        try:
            server.close()
        finally:
            try:
                socket_path.unlink()
            except FileNotFoundError:
                pass
        if not released:
            append_audit(lease.audit_path, "holder_exit", ticket_id=ticket_id,
                         assignment_id=assignment_id, repository=repository,
                         owner_pid=int(owner_pid), token=lease.token,
                         detail="lease retained for manual recovery")
    return EXIT_OK


def recover(*, state_dir: str | Path, operator: str, reason: str, confirm: str,
            ticket_id: str | None = None, assignment_id: str | None = None,
            token: str | None = None, force_live_owner: bool = False) -> dict:
    """Clear a stale lease only after a human confirms no writer remains.

    ``confirm`` must be the literal ``checked-no-writer``; the operator and
    reason are written to the audit log.  This cannot prove that background
    work is gone, which is why it is a manual, auditable override.
    """
    if confirm != "checked-no-writer" or not operator.strip() or not reason.strip():
        raise GateRefused("RECOVERY_CONFIRMATION_REQUIRED",
                          "recover requires --confirm-no-writer, --operator and --reason")
    state_dir = Path(state_dir).expanduser().resolve()
    lease_path, lock_path, audit_path = state_paths(state_dir)
    current = read_lease(lease_path)
    if not current:
        return {"ok": True, "released": False, "detail": "no lease"}
    if ticket_id and current.get("ticket_id") != ticket_id:
        raise GateRefused("LEASE_TICKET_MISMATCH", "the ticket does not own this lease")
    if assignment_id and current.get("assignment_id") not in {None, assignment_id}:
        raise GateRefused("LEASE_ASSIGNMENT_MISMATCH", "the assignment does not own this lease")
    if token and current.get("token") != token:
        raise GateRefused("LEASE_TOKEN_MISMATCH", "the token does not own this lease")
    owner_alive = bool(current.get("owner_pid")) and alive(current.get("owner_pid"))
    child_alive = alive(current.get("child_pid"))
    if child_alive:
        raise GateRefused("WRITE_GATE_CHILD_ALIVE",
                          "the recorded host child is still alive; stop it before recovery")
    if (owner_alive or alive(current.get("pid"))) and not force_live_owner:
        raise GateRefused("LEASE_OWNER_ALIVE",
                          "the holder or DSH host is alive; stop it before recovery, or pass --force-live-owner")
    control = current.get("control_socket")
    if control and alive(current.get("pid")):
        try:
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.settimeout(5)
            client.connect(str(control))
            _send(client, {"op": "force_release", "token": current.get("token"),
                           "ticket_id": current.get("ticket_id"),
                           "assignment_id": current.get("assignment_id"),
                           "operator": operator, "reason": reason,
                           "confirm": "checked-no-writer"})
            response = json.loads(client.makefile("rb").readline().decode("utf-8"))
            client.close()
            if not response.get("ok"):
                raise GateRefused(str(response.get("code") or "RECOVERY_REFUSED"),
                                  str(response.get("detail") or "the holder refused recovery"))
            return {"ok": True, "released": True, "via": "holder", **response}
        except (OSError, ValueError) as error:
            raise GateRefused("RECOVERY_SOCKET_FAILED", f"cannot reach the lease holder: {error}")
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise GateRefused("WRITE_GATE_BUSY", "a live writer host holds the lease")
        current = read_lease(lease_path)
        if not current:
            return {"ok": True, "released": False, "detail": "no lease"}
        lease_path.unlink()
        append_audit(audit_path, "manual_recover", ticket_id=current.get("ticket_id"),
                     assignment_id=current.get("assignment_id"),
                     repository=current.get("repository"), token=current.get("token"),
                     operator=operator, reason=reason, previous=current)
        return {"ok": True, "released": True, "via": "lease-file", "ticket_id": current.get("ticket_id")}
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def load_policy(path: str | Path | None) -> dict | None:
    if not path:
        return None
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise GateRefused("INVALID_POLICY", "policy must be a JSON object")
    return value


def verify_child(*, state_dir: str | Path | None = None, ticket_id: str | None = None,
                 repository: str | None = None, token: str | None = None) -> dict:
    """Verify the caller is inside a live, matching write lease.

    Intended for the host's ``executor.prepare`` command: the host process
    inherits the gate environment and this check runs before any worktree or
    Git write. It is a deployment boundary, not a kernel enforcement point.
    """
    env = os.environ
    state_dir = state_dir or env.get("DSH_WRITE_GATE_STATE_DIR")
    ticket_id = ticket_id or env.get("DSH_WRITE_GATE_TICKET")
    repository = repository or env.get("DSH_WRITE_GATE_REPOSITORY")
    token = token or env.get("DSH_WRITE_GATE_TOKEN")
    if not state_dir or not ticket_id or not repository or not token:
        raise GateRefused("WRITE_GATE_TOKEN_MISSING",
                          "no live write-gate lease is present in this process environment")
    state_dir = Path(state_dir).expanduser().resolve()
    lease_path, lock_path, audit_path = state_paths(state_dir)
    current = read_lease(lease_path)
    if not current:
        raise GateRefused("WRITE_GATE_NOT_HELD", "no write-gate lease file is present")
    if current.get("token") != token:
        raise GateRefused("LEASE_TOKEN_MISMATCH", "the inherited gate token does not own the live lease")
    if current.get("ticket_id") != ticket_id:
        raise GateRefused("LEASE_TICKET_MISMATCH", "the inherited ticket does not own the live lease")
    try:
        actual_repository = normalized_repository(str(repository))
    except GateRefused:
        raise GateRefused("INVALID_REPOSITORY", "repository is not a GitHub owner/repo")
    if current.get("repository") != actual_repository:
        raise GateRefused("REPOSITORY_MISMATCH", "the inherited repository does not own the live lease")
    owner_pid = current.get("owner_pid")
    if owner_pid:
        if not alive(owner_pid):
            raise GateRefused("LEASE_OWNER_GONE", "the DSH host that owns the lease is not alive")
    elif not alive(current.get("pid")):
        raise GateRefused("LEASE_OWNER_GONE", "the wrapper that owns the lease is not alive")
    starting_window = current.get("phase") == "starting" and current.get("child_pid") == -1
    holder_lease = current.get("phase") == "held" and current.get("child_pid") is None
    if not starting_window and not holder_lease and not alive(current.get("child_pid")):
        raise GateRefused("WRITE_GATE_CHILD_GONE", "the recorded host child is not alive")
    try:
        expired = datetime.fromisoformat(str(current.get("expires_at")).replace("Z", "+00:00")) < utc_now()
    except ValueError:
        expired = True
    if expired:
        raise GateRefused("WRITE_GATE_EXPIRED", "the live lease has expired; re-acquire before writing")
    append_audit(audit_path, "verify", ticket_id=ticket_id, repository=actual_repository,
                 child_pid=current.get("child_pid"), token=token)
    return {"ok": True, "verified": True, "ticket_id": ticket_id,
            "repository": actual_repository, "child_pid": current.get("child_pid"),
            "phase": current.get("phase")}


def parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--state-dir", required=True, help="directory holding the lease and audit log")
    common.add_argument("--json", action="store_true", help="print JSON")
    root = argparse.ArgumentParser(description="Single-writer host gate (operational boundary, not OS isolation)")
    sub = root.add_subparsers(dest="command", required=True)

    acquire_parser = sub.add_parser("acquire", parents=[common])
    acquire_parser.add_argument("--ticket", required=True)
    acquire_parser.add_argument("--repository", required=True)
    acquire_parser.add_argument("--project")
    acquire_parser.add_argument("--github-repository-id", type=int)
    acquire_parser.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS)
    acquire_parser.add_argument("--policy")
    acquire_parser.add_argument("--max-workers", type=int, default=1)

    verify_parser = sub.add_parser("verify")
    verify_parser.add_argument("--state-dir")
    verify_parser.add_argument("--ticket")
    verify_parser.add_argument("--repository")
    verify_parser.add_argument("--token")
    verify_parser.add_argument("--json", action="store_true")

    release_parser = sub.add_parser("release", parents=[common])
    release_parser.add_argument("--ticket")
    release_parser.add_argument("--assignment")
    release_parser.add_argument("--token")
    release_parser.add_argument("--force", action="store_true")
    release_parser.add_argument("--allow-unrecorded-child", action="store_true")
    release_parser.add_argument("--confirm-no-writer", action="store_true")
    release_parser.add_argument("--operator")
    release_parser.add_argument("--reason")

    hold_parser = sub.add_parser("hold", parents=[common])
    hold_parser.add_argument("--ticket", required=True)
    hold_parser.add_argument("--assignment", required=True)
    hold_parser.add_argument("--repository", required=True)
    hold_parser.add_argument("--project")
    hold_parser.add_argument("--github-repository-id", type=int)
    hold_parser.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS)
    hold_parser.add_argument("--policy", required=True)
    hold_parser.add_argument("--owner-pid", type=int, required=True)
    hold_parser.add_argument("--max-workers", type=int, default=1)
    hold_parser.add_argument("--authorization-source")
    hold_parser.add_argument("--approval-id")
    hold_parser.add_argument("--issue", type=int)

    recover_parser = sub.add_parser("recover", parents=[common])
    recover_parser.add_argument("--ticket")
    recover_parser.add_argument("--assignment")
    recover_parser.add_argument("--token")
    recover_parser.add_argument("--operator", required=True)
    recover_parser.add_argument("--reason", required=True)
    recover_parser.add_argument("--confirm-no-writer", action="store_true")
    recover_parser.add_argument("--force-live-owner", action="store_true")

    status_parser = sub.add_parser("status", parents=[common])

    preflight = sub.add_parser("preflight")
    preflight.add_argument("--json", action="store_true", help="print JSON")
    preflight.add_argument("--repository", required=True)
    preflight.add_argument("--project")
    preflight.add_argument("--github-repository-id", type=int)
    preflight.add_argument("--policy", required=True)

    run_parser = sub.add_parser("run", parents=[common])
    run_parser.add_argument("--ticket", required=True)
    run_parser.add_argument("--repository", required=True)
    run_parser.add_argument("--project")
    run_parser.add_argument("--github-repository-id", type=int)
    run_parser.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS)
    run_parser.add_argument("--policy")
    run_parser.add_argument("--max-workers", type=int, default=1)
    run_parser.add_argument("argv", nargs=argparse.REMAINDER)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "preflight":
            policy = load_policy(args.policy)
            result = evaluate_policy(policy or {}, repository=args.repository, project_id=args.project,
                                     github_repository_id=args.github_repository_id)
            output = {"ok": True, "write_allowed": True, **result}
            print(json.dumps(output, indent=2) if args.json else f"allowed {result['repository']}")
            return EXIT_OK
        if args.command == "acquire":
            lease = acquire(state_dir=args.state_dir, ticket_id=args.ticket,
                            repository=args.repository, project_id=args.project,
                            github_repository_id=args.github_repository_id,
                            ttl_seconds=args.ttl, policy=load_policy(args.policy),
                            max_workers=args.max_workers)
            output = {"ok": True, "acquired": True, "ticket_id": lease.metadata["ticket_id"],
                      "repository": lease.metadata["repository"], "token": lease.token,
                      "pid": lease.metadata["pid"],
                      "reused": bool(lease.metadata.get("reused")),
                      "expires_at": lease.metadata["expires_at"]}
            print(json.dumps(output, indent=2) if args.json else output["token"])
            return EXIT_OK
        if args.command == "verify":
            result = verify_child(state_dir=args.state_dir, ticket_id=args.ticket,
                                  repository=args.repository, token=args.token)
            print(json.dumps(result, indent=2) if args.json else f"verified {result['ticket_id']}")
            return EXIT_OK
        if args.command == "release":
            result = release(state_dir=args.state_dir, ticket_id=args.ticket,
                             assignment_id=args.assignment, token=args.token,
                             force=args.force,
                             allow_unrecorded_child=args.allow_unrecorded_child,
                             confirm="checked-no-writer" if args.confirm_no_writer else None,
                             operator=args.operator, reason=args.reason)
            print(json.dumps(result, indent=2) if args.json else "released")
            return EXIT_OK
        if args.command == "hold":
            return hold(state_dir=args.state_dir, ticket_id=args.ticket,
                        assignment_id=args.assignment, repository=args.repository,
                        project_id=args.project, github_repository_id=args.github_repository_id,
                        ttl_seconds=args.ttl, policy=load_policy(args.policy),
                        owner_pid=args.owner_pid, max_workers=args.max_workers,
                        authorization_source=args.authorization_source,
                        approval_id=args.approval_id, issue=args.issue)
        if args.command == "recover":
            result = recover(state_dir=args.state_dir, operator=args.operator,
                             reason=args.reason,
                             confirm="checked-no-writer" if args.confirm_no_writer else "",
                             ticket_id=args.ticket, assignment_id=args.assignment,
                             token=args.token, force_live_owner=args.force_live_owner)
            print(json.dumps(result, indent=2) if args.json else "recovered")
            return EXIT_OK
        if args.command == "status":
            result = status(state_dir=args.state_dir)
            print(json.dumps(result, indent=2) if args.json else ("held" if result["held"] else "free"))
            return EXIT_OK
        if args.command == "run":
            if not args.argv:
                raise GateRefused("HOST_ARGV_MISSING", "run needs the host command after --")
            child_argv = args.argv[1:] if args.argv[0] == "--" else args.argv
            return run_child(state_dir=args.state_dir, ticket_id=args.ticket,
                             repository=args.repository, project_id=args.project,
                             github_repository_id=args.github_repository_id,
                             ttl_seconds=args.ttl, policy=load_policy(args.policy),
                             max_workers=args.max_workers, argv=child_argv)
        raise GateRefused("UNKNOWN_COMMAND", f"unknown command {args.command}")
    except GateRefused as error:
        # A spawned holder reports its refusal on stdout too, so the host-side client can fail closed with the exact code.
        if getattr(args, "command", "") == "hold":
            print(json.dumps(error.as_dict(), sort_keys=True), flush=True)
        print(json.dumps(error.as_dict(), indent=2) if getattr(args, "json", False) else f"refused: {error.code}: {error.detail}",
              file=sys.stderr)
        return EXIT_POLICY if error.code.startswith("POLICY_") or error.code in {
            "REPOSITORY_NOT_ALLOWED", "REPOSITORY_WRITE_DENY", "PROJECT_NOT_WRITABLE", "MAX_WORKERS_NOT_ONE",
            "REPOSITORY_ID_MISMATCH", "PROJECT_REPOSITORY_MISMATCH", "POLICY_READ_ONLY"} else EXIT_REFUSED
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"invalid: {error}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
