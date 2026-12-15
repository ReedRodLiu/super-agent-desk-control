"""The Goal Ledger: one goal, one JSON document, one hash-chained event log.

The ledger is *not* a ticket database. It stores goal-level state, evidence references,
dependencies and execution decisions. Ticket truth stays in the DSH Store; the ledger
records only the host ticket id and short name it observed through the host API, and it
refuses to act on a Ticket it did not observe there.

Durability contract (proved in ``tests/test_ledger.py``):
  * ``goal.json`` is replaced atomically (temp file + fsync + rename + directory fsync);
  * every accepted transition appends one event hash-chained to the previous one, and the
    ledger's ``events_head`` records the new head;
  * a torn, reordered or edited event log is detected by ``verify_chain`` and refuses to load;
  * a reader never sees a half-written document because the temp file is in the same
    directory and ``os.replace`` is atomic.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable

from . import states
from .util import (
    append_line, atomic_write_json, ensure_dir, event_hash, file_lock, new_goal_id,
    now_iso, read_json, sha256_json, sha256_text,
)


LEDGER_VERSION = 1
GOAL_ID_PATTERN = "g-"


class LedgerError(Exception):
    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


class LedgerPaths:
    """All paths belonging to exactly one goal. Nothing outside this tree is written."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    @property
    def goal_file(self) -> Path:
        return self.root / "goal.json"

    @property
    def events_file(self) -> Path:
        return self.root / "events.jsonl"

    @property
    def run_lock(self) -> Path:
        return self.root / "run.lock"

    @property
    def write_lock(self) -> Path:
        return self.root / "ledger.lock"

    @property
    def approvals_dir(self) -> Path:
        return self.root / "approvals"

    @property
    def evidence_dir(self) -> Path:
        return self.root / "evidence"

    @property
    def quarantine_dir(self) -> Path:
        return self.root / "quarantine"


def goals_root(runtime: str | Path) -> Path:
    return Path(runtime).expanduser().resolve() / "goals"


def goal_paths(runtime: str | Path, goal_id: str) -> LedgerPaths:
    if not goal_id or "/" in goal_id or goal_id.startswith(".") or not goal_id.startswith(GOAL_ID_PATTERN):
        raise LedgerError(states.R_CROSS_GOAL,
                          f"refusing {goal_id!r}: a goal id is a single directory name beginning with 'g-'")
    root = goals_root(runtime) / goal_id
    # Defence in depth: even a well-formed id must not resolve outside the goals root.
    if goals_root(runtime) not in root.parents:
        raise LedgerError(states.R_CROSS_GOAL, f"{root} escapes the goals root")
    return LedgerPaths(root)


def empty_ledger(goal_id: str, *, goal_text: str, project_id: str, repository: str) -> dict[str, Any]:
    created = now_iso()
    return {
        "ledger_version": LEDGER_VERSION,
        "goal_id": goal_id,
        "state": states.PLANNED,
        "state_reason": None,
        "state_since": created,
        "created_at": created,
        "updated_at": created,
        "goal": {
            "text": goal_text,
            "text_sha256": sha256_text(goal_text),
            "project_id": project_id,
            "repository": repository,
            "matt_skills_invoked": [],
        },
        "admission": {
            "mode": None,
            "level": None,
            "ok": False,
            "reasons": [],
            "evidence": None,
            "real_level0_verified": False,
            "statement": "",
        },
        "plan": {
            "path": None,
            "sha256": None,
            "spec_sha256": None,
            "execution_order": [],
            "declaration_order": [],
            "validation": None,
            "control": None,
            "boundary": None,
            "contract_conflict": None,
        },
        "tickets": {},
        "order": [],
        "approvals": [],
        "bounds": {},
        "counters": {
            # M2: no counter may run ahead of a fact the Host can prove. A request is
            # counted when it is made; an observation only when the Host's own record
            # shows a Ticket, an assignment or a Worker. There is deliberately no
            # "started" counter: it used to be incremented at dispatch time, which is
            # exactly how the third pilot reported one started ticket while the Vendor
            # had created none.
            "dispatch_requests": 0,
            "tickets_observed": 0,
            "workers_observed": 0,
            "prs_observed": 0,
            "stop_requests": 0,
            "duplicate_events_ignored": 0,
        },
        "settings": {
            "snapshot": None,
            "prepare_command": None,
            "allowed_fields": ["enabled", "config.allowedIssue"],
            "last_read": None,
            "writes": [],
        },
        "host": {"base_url": None, "repository": None, "agent_login": None},
        "predicates": {},
        "accepts": {},
        "goal_accept": None,
        "stop": None,
        "resume": None,
        "runner": {"active": False, "pid": None, "started_at": None, "ended_at": None,
                   "armed_without_live_run": False},
        "environment": {},
        "report": None,
        "events_head": None,
        "events_count": 0,
    }


# --- repository identity -----------------------------------------------------------------------------------------
#
# The ledger schema has exactly one authoritative home for the goal's repository:
# ``document["goal"]["repository"]``, written by :func:`empty_ledger`. There is
# deliberately no top-level ``repository`` key. Reading ``document.get("repository")``
# therefore always returns ``None``, and a guard written as
# ``if claimed and claimed != document.get("repository")`` then either refuses every
# legitimate call (the CLI scope guard) or skips the comparison entirely (the signed
# authorization check). Both R5 defects were that one wrong path. Every production path that
# needs the goal's repository must call :func:`repository_identity`, which refuses
# instead of returning a falsy value: a falsy return is exactly what lets a guard fall
# open.

REPOSITORY_MISSING = "REPOSITORY_MISSING"
REPOSITORY_INVALID = "REPOSITORY_INVALID"
REPOSITORY_HOST_MISMATCH = "REPOSITORY_HOST_MISMATCH"

#: ``owner/name``: one slash, no whitespace, nothing empty on either side.
_REPOSITORY_SLUG = re.compile(r"^[^/\s]+/[^/\s]+$")


class RepositoryIdentityError(LedgerError):
    """The ledger cannot name the repository this goal is bounded to.

    ``reason`` is the refusal reason a command reports (``SCOPE_VIOLATION``); ``code``
    is the specific defect, so evidence can say *which* field was wrong without
    inventing a new state.
    """

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(states.R_SCOPE_VIOLATION, f"{code}: {detail}")
        self.code = code
        self.detail = detail


def repository_identity(document: dict[str, Any]) -> str:
    """The one repository this ledger authorises, or a refusal — never ``None``.

    Accepts the ledger document (the ``goal.json`` view). Refuses when the field is
    absent, is not a non-empty string, is not ``owner/name``, or when the host mirror
    ``document["host"]["repository"]`` names a different repository. The mirror is
    written by ``authorize``; it is checked whenever it is present, because two copies
    that disagree mean the ledger no longer has one answer.
    """
    goal = document.get("goal")
    if not isinstance(goal, dict):
        raise RepositoryIdentityError(
            REPOSITORY_MISSING, "the ledger has no goal object to read a repository from")
    value = goal.get("repository")
    if value is None or (isinstance(value, str) and not value.strip()):
        raise RepositoryIdentityError(
            REPOSITORY_MISSING,
            "the ledger has no goal.repository: nothing can be compared against the "
            "repository a command names, so the goal is not safely bounded")
    if not isinstance(value, str):
        raise RepositoryIdentityError(
            REPOSITORY_INVALID,
            f"goal.repository is {type(value).__name__}, not a string")
    repository = value.strip()
    if not _REPOSITORY_SLUG.match(repository):
        raise RepositoryIdentityError(
            REPOSITORY_INVALID, f"goal.repository {repository!r} is not owner/name")
    host = document.get("host")
    if isinstance(host, dict) and host.get("repository") is not None:
        mirrored = host.get("repository")
        if not isinstance(mirrored, str) or not _REPOSITORY_SLUG.match(mirrored.strip()):
            raise RepositoryIdentityError(
                REPOSITORY_HOST_MISMATCH,
                f"host.repository {mirrored!r} is not a repository identity")
        if mirrored.strip() != repository:
            raise RepositoryIdentityError(
                REPOSITORY_HOST_MISMATCH,
                f"goal.repository {repository!r} and host.repository {mirrored!r} disagree: "
                "the ledger has two answers, so neither is trusted")
    return repository


class Ledger:
    """Read/write access to exactly one goal."""

    def __init__(self, paths: LedgerPaths) -> None:
        self.paths = paths
        self._cached: dict[str, Any] | None = None

    # -- construction ---------------------------------------------------------------------------------------------

    @classmethod
    def create(cls, runtime: str | Path, *, goal_text: str, project_id: str, repository: str,
               goal_id: str | None = None) -> "Ledger":
        goal_id = goal_id or new_goal_id()
        paths = goal_paths(runtime, goal_id)
        if paths.root.exists():
            raise LedgerError(states.R_ILLEGAL_TRANSITION, f"goal {goal_id} already exists")
        ensure_dir(paths.root)
        for directory in (paths.approvals_dir, paths.evidence_dir, paths.quarantine_dir):
            ensure_dir(directory)
        ledger = cls(paths)
        ledger._write(empty_ledger(goal_id, goal_text=goal_text, project_id=project_id,
                                   repository=repository))
        ledger.append_event("goal_init", {
            "goal_text_sha256": sha256_text(goal_text),
            "project_id": project_id,
            "repository": repository,
        })
        return ledger

    @classmethod
    def load(cls, runtime: str | Path, goal_id: str) -> "Ledger":
        paths = goal_paths(runtime, goal_id)
        if not paths.goal_file.exists():
            raise LedgerError(states.R_CROSS_GOAL, f"no such goal ledger: {goal_id}")
        return cls(paths)

    @classmethod
    def list_goals(cls, runtime: str | Path) -> list[str]:
        root = goals_root(runtime)
        if not root.exists():
            return []
        return sorted(child.name for child in root.iterdir()
                      if child.is_dir() and child.name.startswith(GOAL_ID_PATTERN)
                      and (child / "goal.json").exists())

    # -- document -------------------------------------------------------------------------------------------------

    def read(self) -> dict[str, Any]:
        document = read_json(self.paths.goal_file)
        if document.get("ledger_version") != LEDGER_VERSION:
            raise LedgerError(states.R_ILLEGAL_TRANSITION,
                              f"unsupported ledger version {document.get('ledger_version')!r}")
        if document.get("goal_id") != self.paths.root.name:
            raise LedgerError(states.R_CROSS_GOAL,
                              f"ledger {document.get('goal_id')} sits in {self.paths.root.name}")
        return document

    def _write(self, document: dict[str, Any]) -> None:
        document["updated_at"] = now_iso()
        atomic_write_json(self.paths.goal_file, document)
        self._cached = document

    def events(self) -> list[dict[str, Any]]:
        if not self.paths.events_file.exists():
            return []
        rows: list[dict[str, Any]] = []
        for line in self.paths.events_file.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
        return rows

    def verify_chain(self) -> dict[str, Any]:
        """Recompute the chain; a gap, a reordering or an edit is a hard failure."""
        prev = ""
        rows = self.events()
        for index, row in enumerate(rows):
            payload = {key: value for key, value in row.items() if key != "hash"}
            expected = event_hash(prev, payload)
            if row.get("hash") != expected:
                raise LedgerError(states.R_ILLEGAL_TRANSITION,
                                  f"event chain broken at index {index} (seq {row.get('seq')})")
            if row.get("seq") != index:
                raise LedgerError(states.R_ILLEGAL_TRANSITION, f"event seq gap at index {index}")
            if row.get("prev") != prev:
                raise LedgerError(states.R_ILLEGAL_TRANSITION, f"event prev mismatch at index {index}")
            prev = expected
        document = self.read()
        if document.get("events_head") != (prev or None):
            raise LedgerError(states.R_ILLEGAL_TRANSITION, "ledger events_head does not match the event log")
        if document.get("events_count") != len(rows):
            raise LedgerError(states.R_ILLEGAL_TRANSITION, "ledger events_count does not match the event log")
        return {"ok": True, "count": len(rows), "head": prev or None}

    def append_event(self, kind: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        rows = self.events()
        prev = rows[-1]["hash"] if rows else ""
        payload = {"seq": len(rows), "at": now_iso(), "kind": kind, "data": data or {}, "prev": prev}
        digest = event_hash(prev, payload)
        record = {**payload, "hash": digest}
        append_line(self.paths.events_file, json.dumps(record, sort_keys=True, ensure_ascii=False))
        document = self.read()
        document["events_head"] = digest
        document["events_count"] = len(rows) + 1
        self._write(document)
        return record

    # -- transitions ----------------------------------------------------------------------------------------------

    def transition(self, dst: str, trigger: str, *, reason: str | None = None,
                   data: dict[str, Any] | None = None,
                   mutate: Callable[[dict[str, Any]], None] | None = None) -> dict[str, Any]:
        """Apply exactly one legal transition, atomically with its event.

        The event is appended before the state is written: a crash between the two
        leaves the document behind the log, and ``reconcile`` replays the log forward
        rather than inventing state.
        """
        with file_lock(self.paths.write_lock, blocking=False) as acquired:
            if not acquired:
                raise LedgerError(states.R_RUNNER_BUSY, "another writer holds the ledger lock")
            document = self.read()
            src = document["state"]
            states.assert_transition(src, dst, trigger)
            if mutate is not None:
                mutate(document)
            record = self.append_event("transition", {
                "from": src, "to": dst, "trigger": trigger, "reason": reason, "detail": data or {},
            })
            document = self.read()
            if src != dst:
                document["state"] = dst
                document["state_reason"] = reason
                document["state_since"] = record["at"]
            if mutate is not None:
                mutate(document)
            self._write(document)
            return record

    def record(self, kind: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        """Append a non-transition event (a predicate check, a settings read, …)."""
        with file_lock(self.paths.write_lock, blocking=False) as acquired:
            if not acquired:
                raise LedgerError(states.R_RUNNER_BUSY, "another writer holds the ledger lock")
            return self.append_event(kind, data)

    def update(self, mutator: Callable[[dict[str, Any]], None], *, kind: str = "update",
               data: dict[str, Any] | None = None) -> dict[str, Any]:
        """Apply a change that is not a state transition, under the ledger lock."""
        with file_lock(self.paths.write_lock, blocking=False) as acquired:
            if not acquired:
                raise LedgerError(states.R_RUNNER_BUSY, "another writer holds the ledger lock")
            document = self.read()
            mutator(document)
            self._write(document)
            self.append_event(kind, data or {})
            return self.read()

    # -- crash recovery -------------------------------------------------------------------------------------------

    def replay_state_from_events(self) -> str:
        """Derive the state from the event log alone.

        ``reconcile`` compares this with ``goal.json.state``: a document that claims a
        state the log never reached is refused rather than trusted.
        """
        state = states.PLANNED
        for row in self.events():
            if row.get("kind") != "transition":
                continue
            detail = row.get("data") or {}
            if detail.get("to"):
                state = detail["to"]
        return state

    def summary(self) -> dict[str, Any]:
        document = self.read()
        tickets = []
        for key in document.get("order") or list(document.get("tickets") or {}):
            record = (document.get("tickets") or {}).get(key)
            if not record:
                continue
            tickets.append({
                "key": key,
                "issue": record.get("issue"),
                # Display only: the execution state is derived from the authorities on
                # demand, never stored. `accepted` is the human decision, which the
                # coordinator does own; the rest are observations of the Host.
                "accepted": key in (document.get("accepts") or {}),
                "dispatch_requested": bool(record.get("dispatch")),
                "ticket_id": record.get("ticket_id"),
                "pr": record.get("pr"),
                "head_sha": record.get("head_sha"),
                "code_dependency_verified": (record.get("code_dependency") or {}).get("verified"),
            })
        return {
            "goal_id": document["goal_id"],
            "state": document["state"],
            "reason": document.get("state_reason"),
            "repository": (document.get("goal") or {}).get("repository"),
            "order": list(document.get("order") or []),
            "tickets": tickets,
            "events": document.get("events_count"),
            "events_head": document.get("events_head"),
        }


# --- ticket records ---------------------------------------------------------------------------------------------

def ticket_record(*, key: str, title: str, body: str, issue: int | None, blocked_by: list[str],
                  files: list[str], acceptance_criteria: list[str], code_dependency: dict[str, Any],
                  existing_issue: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "key": key,
        "title": title,
        "title_sha256": sha256_text(title),
        "body_sha256": sha256_text(body),
        "issue": issue,
        "blocked_by": list(blocked_by),
        "files": list(files),
        "acceptance_criteria": list(acceptance_criteria),
        # M2: no `status` field. The ticket's execution state is derived from the DSH
        # Store on demand (host_facts + decisions); what stays here is the task
        # definition, the human acceptance and facts *observed* from the authorities.
        "ticket_id": None,
        "ticket_short_name": None,
        "branch": None,
        "pr": None,
        "head_sha": None,
        "merge_commit": None,
        "ci": None,
        "review": None,
        "predicate": None,
        "dispatch": None,
        "materialised_at": None,
        "accepted_at": None,
        "stopped_at": None,
        "failure": None,
        "code_dependency": dict(code_dependency),
        # SPEC-R5: the Issue this ticket adopts (frozen in the plan), or None.
        "existing_issue": dict(existing_issue) if existing_issue else None,
    }


def fingerprint(document: dict[str, Any]) -> str:
    """A stable digest of the parts that must not drift silently."""
    return sha256_json({
        "goal": document.get("goal"),
        "order": document.get("order"),
        "tickets": {
            key: {field: record.get(field) for field in
                  ("issue", "title_sha256", "body_sha256", "blocked_by", "files", "existing_issue")}
            for key, record in (document.get("tickets") or {}).items()
        },
        "bounds": document.get("bounds"),
    })
