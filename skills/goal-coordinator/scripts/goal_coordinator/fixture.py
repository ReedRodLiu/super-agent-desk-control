"""The isolated fixture world: a host, a GitHub, a Git remote, and a Local Operator.

Everything the coordinator talks to in the tests is here, and nothing of it is a Pilot:

* ``FixtureHost`` — the panel API's semantics, not its HTTP: per-block revisions, whole
  block replacement, CAS conflicts, pause state, ticket listing, ticket pages, and stop.
* ``FixtureLocalOperator`` — the Vendor's ``pollLocalOperator`` rules, re-expressed:
  signature verification, time window, ``allowedIssue``, one-Issue-ever replay guard,
  Issue author and title/body hash binding, spool file safety.
* ``FixtureGitHub`` — Issues, PRs, check-runs, reviews, and merge commits.
* ``FixtureRepo`` — a throwaway bare origin plus a base clone, so ``git fetch`` and
  ``merge-base --is-ancestor`` run for real.

All state lives under one temporary directory that the test owns. No path outside it is
read or written.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import states
from .approval_contract import MAX_AUTH_AGE_DEFAULT, approval_payload, public_key_pem, verify_signature
from .host_state import read_host_state
from .util import now_iso, parse_iso, read_json, sha256_text, atomic_write_json, ensure_dir


class FixtureError(Exception):
    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


# --- host ------------------------------------------------------------------------------------------------------

DEFAULT_SOURCE_CONFIG = {
    "spoolDir": "",
    "publicKey": "",
    "operator": "operator",
    "pollSeconds": 2,
    "maxAuthorizationAgeSeconds": MAX_AUTH_AGE_DEFAULT,
    "clockSkewSeconds": 30,
}


@dataclass
class FixtureHost:
    """In-process model of the DSH panel API, with the same write contract."""

    root: Path
    repository: str = "example-org/example-pilot-b"
    agent_login: str = "pilot-agent"
    paused: bool = True
    policy_version: str = "fixture-policy-v0"
    tickets: list[dict[str, Any]] = field(default_factory=list)
    next_ticket: int = 1
    writes: list[dict[str, Any]] = field(default_factory=list)
    stop_calls: list[str] = field(default_factory=list)
    fail_pause: bool = False
    fail_disable: bool = False
    fail_stop: bool = False
    fail_quiet: bool = False
    outage: bool = False

    def __post_init__(self) -> None:
        self.root = Path(self.root)
        self.blocks: dict[str, dict[str, Any]] = {
            "policy": {"revision": 1, "value": {"rules": [], "sources": {"local-operator": {"allowed": []}, "github": {"allowed": []}}}},
            "eval": {"revision": 0, "value": {"mode": "observe", "timeoutSeconds": 120}},
            "executor": {"revision": 1, "value": {
                "maxWorkers": 1,
                "directory": str(self.root / "worktrees"),
                "prepare": "",
                "blockedCommands": ["codex"],
            }},
            "pause": {"revision": 0, "value": {"paused": True}},
        }
        self.sources: dict[str, dict[str, Any]] = {
            "github": {"revision": 1, "value": {"enabled": False, "config": {
                "repository": self.repository, "cli": "/usr/bin/gh-fixture",
                "pollSeconds": 60,
            }}},
            "local-operator": {"revision": 1, "value": {
                "enabled": False,
                "config": {**DEFAULT_SOURCE_CONFIG,
                           "spoolDir": str(self.root / "local-operator/spool")},
            }},
        }

    # -- durability: the host behaves like a Store, not like process memory ---------

    @property
    def state_file(self) -> Path:
        return self.root / "host-state.json"

    def save(self) -> Path:
        """Persist the host's observable state, so a second process sees the same host.

        The real DSH host keeps this in an SQLite Store; the fixture keeps it in JSON.
        Without this, a SIGKILL drill could not distinguish "the host is armed" from
        "this process never armed it".
        """
        ensure_dir(self.root)
        atomic_write_json(self.state_file, {
            "repository": self.repository, "agent_login": self.agent_login,
            "paused": self.paused, "policy_version": self.policy_version,
            "tickets": self.tickets, "next_ticket": self.next_ticket,
            "blocks": self.blocks, "sources": self.sources,
            "stop_calls": self.stop_calls, "writes": self.writes,
        })
        return self.state_file

    @classmethod
    def load(cls, root: Path) -> "FixtureHost":
        root = Path(root)
        state = read_json(root / "host-state.json")
        host = cls(root=root, repository=state["repository"],
                   agent_login=state["agent_login"], paused=state["paused"],
                   policy_version=state["policy_version"], tickets=state["tickets"],
                   next_ticket=state["next_ticket"])
        host.blocks = state["blocks"]
        host.sources = state["sources"]
        host.stop_calls = state.get("stop_calls") or []
        host.writes = state.get("writes") or []
        return host

    # -- panel API shape --------------------------------------------------------------------------------------

    def get_settings(self) -> dict[str, Any]:
        """The real panel ``GET settings`` view.

        Deliberately carries **no** ``paused`` field and **no** ``pause`` block: the
        panel's settings view is narrower than the wide ``Settings.view()`` the
        orchestrator resource layer serves. An earlier revision of this fixture returned
        both, which is exactly why the coordinator's pause misread went unnoticed: the
        tests agreed with the fixture, not with the host.
        """
        if self.outage:
            raise FixtureError(states.R_SETTINGS_DRIFT, "fixture host outage")
        return {
            "policyVersion": self.policy_version,
            "blocks": {
                name: {"revision": block["revision"], "value": json.loads(json.dumps(block["value"]))}
                for name, block in self.blocks.items() if name != "pause"
            },
            "sources": [
                {"id": source, "kind": source, "title": {"en": source, "zh": source},
                 "description": {"en": "", "zh": ""}, "installed": True,
                 "revision": block["revision"],
                 "value": json.loads(json.dumps(block["value"])),
                 "restarts": [], "fields": [], "facts": {}, "labels": {}}
                for source, block in self.sources.items()
            ],
            "environment": {"root": str(self.root), "variables": {}},
        }

    def get_state(self) -> dict[str, Any]:
        """``GET state``: the panel's authoritative read of the pause flag."""
        if self.outage:
            raise FixtureError(states.R_SETTINGS_DRIFT, "fixture host outage")
        return {
            "setup": {"problem": None},
            "load": {"running": 0, "queued": 0, "maxWorkers": 1},
            "masterId": "fixture-master",
            "paused": self.paused,
            "health": {},
        }

    def get_block(self, block: str) -> dict[str, Any]:
        if self.outage:
            raise FixtureError(states.R_SETTINGS_DRIFT, "fixture host outage")
        if block.startswith("source:"):
            source = block.split(":", 1)[1]
            if source not in self.sources:
                raise FixtureError(states.R_SETTINGS_DRIFT, f"unknown source {source}")
            return {"block": block, "revision": self.sources[source]["revision"],
                    "value": json.loads(json.dumps(self.sources[source]["value"]))}
        if block not in self.blocks:
            raise FixtureError(states.R_SETTINGS_DRIFT, f"unknown block {block}")
        value = self.blocks[block]["value"]
        if block == "pause":
            value = {"paused": self.paused}
        return {"block": block, "revision": self.blocks[block]["revision"], "value": json.loads(json.dumps(value))}

    def put_block(self, block: str, value: dict[str, Any], revision: int) -> dict[str, Any]:
        """Whole-block replacement with a revision CAS, as ``Settings.save`` does."""
        current = self.get_block(block)
        if revision != current["revision"]:
            raise FixtureError(states.R_SETTINGS_DRIFT, "Settings changed. Reload before saving.")
        self.writes.append({"block": block, "value": json.loads(json.dumps(value)), "revision": revision})

        def mutate(target: dict[str, Any]) -> None:
            target["value"] = json.loads(json.dumps(value))
            target["revision"] = int(target["revision"]) + 1

        if block.startswith("source:"):
            source = block.split(":", 1)[1]
            if self.fail_disable and not value.get("enabled"):
                raise FixtureError(states.R_SETTINGS_DRIFT, "fixture refused the disarm write")
            mutate(self.sources[source])
            if "publicKey" in value.get("config", {}):
                self.policy_version = "fixture-policy-" + secrets.token_hex(4)
        else:
            if block == "policy":
                self.policy_version = "fixture-policy-" + secrets.token_hex(4)
            mutate(self.blocks[block])
        self.save()
        return {"saved": True, "revision": self.get_block(block)["revision"],
                "policy_changed": block == "policy"}

    def pause(self, paused: bool) -> dict[str, Any]:
        if self.fail_pause and paused:
            raise FixtureError(states.R_SETTINGS_DRIFT, "fixture refused the pause")
        self.paused = bool(paused)
        self.blocks["pause"]["revision"] = int(self.blocks["pause"]["revision"]) + 1
        self.save()
        return {"paused": self.paused}

    # -- tickets ---------------------------------------------------------------------------------------------

    def list_tickets(self, state: str | None = None) -> dict[str, Any]:
        rows = [json.loads(json.dumps(ticket)) for ticket in self.tickets]
        if state == "open":
            rows = [row for row in rows if row.get("state") != "ended"]
        return {"tickets": rows, "total": len(rows)}

    def get_ticket(self, ticket_id: str) -> dict[str, Any]:
        for ticket in self.tickets:
            if ticket["id"] == ticket_id:
                return {"ticket": json.loads(json.dumps(ticket)),
                        "assignments": json.loads(json.dumps(ticket.get("assignments") or []))}
        raise FixtureError(states.R_DUPLICATE_RISK, f"no such ticket {ticket_id}")

    def stop_ticket(self, ticket_id: str) -> dict[str, Any]:
        if self.fail_stop:
            raise FixtureError(states.R_STOP_FAILED, "fixture refused the stop")
        self.stop_calls.append(ticket_id)
        for ticket in self.tickets:
            if ticket["id"] == ticket_id:
                ticket["state"] = "ended"
                ticket["outcome"] = "stopped"
                ticket["endedAt"] = now_iso()
                for assignment in ticket.get("assignments") or []:
                    if assignment.get("state") in {"running", "pending"}:
                        assignment["state"] = "ended"
                if not self.fail_quiet:
                    ticket["worker"] = None
                self.save()
                return {"stopped": True}
        raise FixtureError(states.R_DUPLICATE_RISK, f"no such ticket {ticket_id}")

    def retry_ticket(self, ticket_id: str) -> dict[str, Any]:
        for ticket in self.tickets:
            if ticket["id"] == ticket_id:
                ticket["state"] = "working"
                ticket["outcome"] = None
                ticket["assignments"] = [{"id": "a-" + secrets.token_hex(4), "state": "running"}]
                self.save()
                return {"retried": True}
        raise FixtureError(states.R_DUPLICATE_RISK, f"no such ticket {ticket_id}")

    def probe(self) -> dict[str, Any]:
        state = read_host_state(self)
        source = state.sources.get("local-operator")
        return {"ok": source is not None,
                "policy_version": state.policy_version,
                "source_revision": source.revision if source else None,
                "executor_revision": state.block_revisions.get("executor"),
                "paused": state.paused,
                "pause_read": state.state_read,
                "block_value": ({"enabled": source.enabled, "config": dict(source.config)}
                                if source else None)}

    # -- the Local Operator's poll -------------------------------------------------------------------------cy

    def poll_local_operator(self, *, github: "FixtureGitHub", store_kv: dict[str, Any],
                            now: str | None = None) -> dict[str, Any]:
        """One scan of the spool, with the Vendor's accept/reject decisions."""
        now_dt = parse_iso(now) if now else parse_iso(now_iso())
        block = self.sources["local-operator"]["value"]
        config = block["config"]
        spool = Path(config["spoolDir"])
        result = {"checked": 0, "accepted": 0, "rejected": 0, "reasons": []}
        if not block.get("enabled") or self.paused:
            return {**result, "skipped": "source disabled or executor paused"}
        if not spool.exists():
            raise FixtureError(states.R_APPROVAL_INVALID, f"the spool does not exist: {spool}")
        for path in sorted(spool.glob("*.json")):
            result["checked"] += 1
            stat = path.lstat()
            # The Vendor's rule: a record readable or writable by group/other is rejected.
            if (stat.st_mode & 0o077) != 0:
                result["rejected"] += 1
                result["reasons"].append("unsafe_permissions")
                continue
            try:
                approval = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                result["rejected"] += 1
                result["reasons"].append("invalid_record")
                continue
            reason = self._approval_reason(approval, config, now_dt)
            if reason:
                result["rejected"] += 1
                result["reasons"].append(reason)
                self._audit(spool, {"event": "rejected", "reason": reason,
                                    "approvalId": approval.get("id"), "issue": approval.get("issue")})
                continue
            if config.get("allowedIssue") is not None and approval["issue"] != config["allowedIssue"]:
                result["rejected"] += 1
                result["reasons"].append("issue_not_allowed")
                continue
            issue_key = f"{approval['repository']}#{approval['issue']}"
            if issue_key in store_kv:
                result["rejected"] += 1
                result["reasons"].append("issue_already_authorized")
                continue
            issue = github.issue(approval["issue"])
            if issue is None:
                result["rejected"] += 1
                result["reasons"].append("issue_not_found")
                continue
            if issue["author"] != self.agent_login:
                result["rejected"] += 1
                result["reasons"].append("issue_author_mismatch")
                continue
            if issue["state"] != "OPEN":
                result["rejected"] += 1
                result["reasons"].append("issue_not_open")
                continue
            if sha256_text(issue["title"]) != approval["issueTitleSha256"]:
                result["rejected"] += 1
                result["reasons"].append("issue_title_hash_mismatch")
                continue
            if sha256_text(issue["body"]) != approval["issueBodySha256"]:
                result["rejected"] += 1
                result["reasons"].append("issue_body_hash_mismatch")
                continue

            self._audit(spool, {"event": "accepted", "approvalId": approval["id"],
                                "issue": approval["issue"],
                                "issueUrl": approval["issueUrl"]})
            store_kv[f"local-operator-approval:{approval['id']}"] = {
                "status": "accepted", "issue": approval["issue"], "at": now_iso()}
            store_kv[issue_key] = {"approvalId": approval["id"]}
            ticket = self._create_ticket(issue=issue, approval=approval)
            result["accepted"] += 1
            result["ticket"] = ticket["id"]
            os.replace(path, spool / "accepted" / path.name) if (spool / "accepted").exists() else path.unlink()
        return result

    def _audit(self, spool: Path, event: dict[str, Any]) -> None:
        """The Vendor appends one line per decision; this is the independent record."""
        with open(spool / "audit.jsonl", "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"at": now_iso(), **event}) + "\n")
        os.chmod(spool / "audit.jsonl", 0o600)

    def _approval_reason(self, approval: dict[str, Any], config: dict[str, Any], now) -> str | None:
        if approval.get("repository") != self.repository:
            return "repository_mismatch"
        if approval.get("issueUrl") != f"https://github.com/{self.repository}/issues/{approval.get('issue')}":
            return "issue_url_mismatch"
        if approval.get("operator") != config.get("operator"):
            return "operator_mismatch"
        public = config.get("publicKey") or ""
        if not public:
            return "public_key_absent"
        signature_ok = False
        try:
            key_text = public
            raw = approval["signature"] + "=" * (-len(approval["signature"]) % 4)
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ed25519
            key = serialization.load_pem_public_key(key_text.encode())
            key.verify(base64.urlsafe_b64decode(raw.encode()),
                       approval_payload(approval).encode("utf-8"))
            signature_ok = True
        except Exception:
            signature_ok = False
        if not signature_ok:
            return "signature_invalid"
        issued, expires = parse_iso(approval["issuedAt"]), parse_iso(approval["expiresAt"])
        if expires <= issued:
            return "time_window_invalid"
        max_age = int(config.get("maxAuthorizationAgeSeconds", MAX_AUTH_AGE_DEFAULT))
        if (expires - issued).total_seconds() > max_age:
            return "time_window_too_long"
        skew = int(config.get("clockSkewSeconds", 30))
        if issued.timestamp() > now.timestamp() + skew:
            return "issued_in_future"
        if expires <= now:
            return "expired"
        return None

    def _create_ticket(self, *, issue: dict[str, Any], approval: dict[str, Any]) -> dict[str, Any]:
        slug = re.sub(r"[^a-z0-9]+", "-", issue["title"].lower()).strip("-")[:40] or "ticket"
        ticket_id = secrets.token_hex(6)
        short = f"{slug}-{ticket_id[:12]}"
        ticket = {
            "id": ticket_id,
            "issue": issue["number"],
            "title": issue["title"],
            "state": "working",
            "outcome": None,
            "origin": {"triggerId": f"local-operator-{approval['id']}", "issue": issue["number"]},
            "execution": {"name": short, "directory": str(self.root / "worktrees" / short)},
            "assignments": [{"id": "a-" + secrets.token_hex(4), "state": "running"}],
            "worker": "worker-" + secrets.token_hex(4),
            "approvalId": approval["id"],
            "createdAt": now_iso(),
        }
        self.tickets.append(ticket)
        self.save()
        return ticket


# --- Local Operator store --------------------------------------------------------------------------------------

@dataclass
class FixtureLocalOperator:
    """Owns the spool directories and the Store KV the host consults."""

    root: Path
    spool: Path = field(init=False)
    held: Path = field(init=False)
    quarantine: Path = field(init=False)
    kv: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.root = Path(self.root)
        self.spool = self.root / "spool"
        self.held = self.root / "held"
        self.quarantine = self.root / "quarantine"
        for path in (self.spool, self.held, self.quarantine):
            ensure_dir(path)

    def spool_names(self) -> list[str]:
        return sorted(p.name for p in self.spool.iterdir() if p.is_file())

    def approval_files(self) -> list[str]:
        return sorted(p.name for p in self.spool.iterdir() if p.is_file() and p.name.startswith("approval-"))

    def audit(self, event: dict[str, Any]) -> None:
        with open(self.spool / "audit.jsonl", "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"at": now_iso(), **event}) + "\n")

    def reply_line(self, text: str) -> None:
        """``replies.jsonl`` lives in the same directory and must never be touched."""
        with open(self.spool / "replies.jsonl", "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"at": now_iso(), "text": text}) + "\n")


# --- GitHub ----------------------------------------------------------------------------------------------------

@dataclass
class FixtureGitHub:
    repository: str
    agent_login: str = "pilot-agent"
    operator: str = "operator"
    issues: dict[int, dict[str, Any]] = field(default_factory=dict)
    pulls: dict[int, dict[str, Any]] = field(default_factory=dict)
    checks: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    review_rows: dict[int, list[dict[str, Any]]] = field(default_factory=dict)
    next_issue: int = 1
    next_pr: int = 1
    # SPEC-GAP-1 tests: an append-only record of every call (method, primary argument),
    # so a test can prove that a logical goal performed zero merges and zero pushes.
    call_log: list = field(default_factory=list)

    def _log(self, method: str, arg: Any = None) -> None:
        self.call_log.append((method, arg))

    def create_issue(self, *, title: str, body: str, author: str | None = None) -> dict[str, Any]:
        self._log("create_issue", title)
        number = self.next_issue
        self.next_issue += 1
        issue = {"number": number, "title": title, "body": body, "state": "OPEN",
                 "author": author or self.agent_login,
                 "url": f"https://github.com/{self.repository}/issues/{number}"}
        self.issues[number] = issue
        return issue

    def issue(self, number: int) -> dict[str, Any] | None:
        self._log("issue", number)
        return self.issues.get(number)

    def open_pr(self, *, number: int | None = None, head: str, sha: str, base: str = "main",
                closes: int) -> dict[str, Any]:
        self._log("open_pr", head)
        number = number or self.next_pr
        self.next_pr = max(self.next_pr, number) + 1
        pr = {"number": number, "url": f"https://github.com/{self.repository}/pull/{number}",
              "state": "OPEN", "headRefName": head, "headRefOid": sha, "baseRefName": base,
              "closingIssuesReferences": [{"number": closes}],
              "merge_commit": None, "merged": False}
        self.pulls[number] = pr
        return pr

    def pull(self, number: int) -> dict[str, Any] | None:
        self._log("pull", number)
        return self.pulls.get(number)

    def pulls_for_branch(self, branch: str) -> list[dict[str, Any]]:
        self._log("pulls_for_branch", branch)
        return [pr for pr in self.pulls.values() if pr["headRefName"] == branch]

    def set_checks(self, sha: str, rows: list[dict[str, Any]]) -> None:
        self._log("set_checks", sha)
        self.checks[sha] = [{"head_sha": sha, **row} for row in rows]

    def check_runs(self, sha: str) -> list[dict[str, Any]]:
        self._log("check_runs", sha)
        return list(self.checks.get(sha) or [])

    def add_review(self, pr: int, *, sha: str, state: str = "APPROVED",
                   author: str | None = None) -> dict[str, Any]:
        self._log("add_review", pr)
        review = {"id": len(self.review_rows.get(pr) or []) + 1000, "state": state,
                  "author": author or self.operator, "commit_id": sha, "submitted_at": now_iso()}
        self.review_rows.setdefault(pr, []).append(review)
        return review

    def reviews(self, pr: int) -> list[dict[str, Any]]:
        self._log("reviews", pr)
        return list(self.review_rows.get(pr) or [])

    def merge_pr(self, pr: int, *, merge_commit: str) -> None:
        self._log("merge_pr", pr)
        entry = self.pulls[pr]
        entry["state"] = "MERGED"
        entry["merged"] = True
        entry["merge_commit"] = merge_commit
        issue_number = entry["closingIssuesReferences"][0]["number"]
        if issue_number in self.issues:
            self.issues[issue_number]["state"] = "CLOSED"

    def close_pr(self, pr: int) -> None:
        """SPEC-GAP-1 tests: close a PR *without* merging it (the human walked away)."""
        self._log("close_pr", pr)
        entry = self.pulls[pr]
        entry["state"] = "CLOSED"
        entry["merged"] = False

    def set_pr_head(self, pr: int, sha: str) -> None:
        """SPEC-GAP-1 tests: move a PR head, mirroring a force-push to the branch."""
        self._log("set_pr_head", pr)
        self.pulls[pr]["headRefOid"] = sha


# --- Git -------------------------------------------------------------------------------------------------------

@dataclass
class FixtureRepo:
    """A throwaway bare origin and a clone, with ``main`` and per-ticket branches."""

    root: Path
    repository: str = "example-org/example-pilot-b"
    origin: Path = field(init=False)
    clone: Path = field(init=False)
    identity: dict[str, str] = field(default_factory=lambda: {
        "name": "fixture", "email": "fixture@example.invalid"})

    def __post_init__(self) -> None:
        self.root = Path(self.root)
        self.origin = self.root / "origin.git"
        self.clone = self.root / "base"
        ensure_dir(self.root)
        self._git(["init", "--bare", "--initial-branch=main", str(self.origin)], cwd=self.root)
        self._git(["init", "--initial-branch=main", str(self.clone)], cwd=self.root)
        self._configure(self.clone)
        (self.clone / "src").mkdir(parents=True, exist_ok=True)
        (self.clone / "test").mkdir(parents=True, exist_ok=True)
        (self.clone / "src/temperature.js").write_text(
            "// fixture repository: synthetic only\nexport const toCelsius = (f) => (f - 32) * 5 / 9;\n",
            encoding="utf-8")
        (self.clone / "README.md").write_text("# fixture repository\n", encoding="utf-8")
        (self.clone / "package.json").write_text(
            '{"name":"example-pilot-b-fixture","private":true,"type":"module"}\n', encoding="utf-8")
        self._git(["add", "."], cwd=self.clone)
        self._commit(self.clone, "fixture: initial commit")
        self._git(["remote", "add", "origin", str(self.origin)], cwd=self.clone)
        self._git(["push", "-u", "origin", "main"], cwd=self.clone)

    @classmethod
    def attach(cls, root: Path, *, repository: str) -> "FixtureRepo":
        """Reuse an existing bare origin + clone instead of initialising new ones."""
        repo = object.__new__(cls)
        repo.root = Path(root)
        repo.repository = repository
        repo.origin = repo.root / "origin.git"
        repo.clone = repo.root / "base"
        repo.identity = {"name": "fixture", "email": "fixture@example.invalid"}
        return repo

    def _configure(self, cwd: Path) -> None:
        for key, value in (("user.name", self.identity["name"]), ("user.email", self.identity["email"])):
            self._git(["config", key, value], cwd=cwd)

    def _git(self, args: list[str], *, cwd: Path, check: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True,
                                env={"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/usr/local/bin"})
        if check and result.returncode != 0:
            raise FixtureError(states.R_BASE_NOT_CURRENT,
                               f"git {' '.join(args)}: {(result.stderr or result.stdout).strip()[:300]}")
        return result

    def _commit(self, cwd: Path, message: str) -> str:
        self._git(["commit", "-m", message], cwd=cwd)
        return self._git(["rev-parse", "HEAD"], cwd=cwd).stdout.strip()

    def main_sha(self) -> str:
        return self._git(["rev-parse", "main"], cwd=self.origin).stdout.strip()

    def create_ticket_branch(self, branch: str, *, files: dict[str, str], message: str) -> dict[str, Any]:
        """The Vendor's prepare command semantics: clone main, branch, write files, push."""
        work = self.root / "work" / branch.replace("/", "-")
        if work.exists():
            shutil.rmtree(work)
        self._git(["clone", "--quiet", str(self.origin), str(work)], cwd=self.root)
        self._configure(work)
        self._git(["checkout", "-b", branch], cwd=work)
        for name, content in files.items():
            target = work / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        self._git(["add", "."], cwd=work)
        sha = self._commit(work, message)
        self._git(["push", "--quiet", "origin", branch], cwd=work)
        return {"branch": branch, "sha": sha, "worktree": str(work)}

    def advance_branch(self, branch: str, *, files: dict[str, str], message: str) -> dict[str, Any]:
        work = self.root / "work" / branch.replace("/", "-")
        self._git(["fetch", "--quiet", "origin", branch], cwd=work)
        self._git(["checkout", branch], cwd=work)
        for name, content in files.items():
            target = work / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        self._git(["add", "."], cwd=work)
        sha = self._commit(work, message)
        self._git(["push", "--quiet", "origin", branch], cwd=work)
        return {"branch": branch, "sha": sha}

    def merge_to_main(self, branch: str, *, message: str) -> str:
        """A human merge commit: ``git merge --no-ff`` then push. Never a squash."""
        # Work in a throwaway clone so the base clone is only ever fetched from.
        work = self.root / "work" / "merge-staging"
        if work.exists():
            shutil.rmtree(work)
        self._git(["clone", "--quiet", str(self.origin), str(work)], cwd=self.root)
        self._configure(work)
        self._git(["fetch", "--quiet", "origin", branch], cwd=work)
        self._git(["merge", "--no-ff", "-m", message, "FETCH_HEAD"], cwd=work)
        merge_sha = self._git(["rev-parse", "HEAD"], cwd=work).stdout.strip()
        self._git(["push", "--quiet", "origin", "main"], cwd=work)
        return merge_sha

    def is_ancestor_in_clone(self, commit: str, ref: str = "FETCH_HEAD") -> bool:
        result = self._git(["merge-base", "--is-ancestor", commit, ref], cwd=self.clone, check=False)
        return result.returncode == 0

    def fetch(self) -> str:
        self._git(["fetch", "--quiet", "origin", "main"], cwd=self.clone)
        return self._git(["rev-parse", "FETCH_HEAD"], cwd=self.clone).stdout.strip()

    def worktree_head(self, branch: str) -> str:
        work = self.root / "work" / branch.replace("/", "-")
        return self._git(["rev-parse", "HEAD"], cwd=work).stdout.strip()

    def files_on_main(self) -> dict[str, str]:
        listing = self._git(["ls-tree", "-r", "--name-only", "main"], cwd=self.origin).stdout
        names = sorted(name for name in listing.splitlines() if name)
        contents = {}
        for name in names:
            contents[name] = self._git(["show", f"main:{name}"], cwd=self.origin).stdout
        return contents

    def main_log(self) -> list[str]:
        return self._git(["log", "--format=%H %s", "main"], cwd=self.origin).stdout.splitlines()


# --- the whole world -------------------------------------------------------------------------------------------

@dataclass
class World:
    """One throwaway fixture world. ``teardown`` removes it completely."""

    root: Path
    repository: str = "example-org/example-pilot-b"
    agent_login: str = "pilot-agent"
    operator: str = "operator"

    def __post_init__(self) -> None:
        self.root = Path(self.root)
        for name in ("runtime", "host", "keys", "local-operator", "git", "github"):
            ensure_dir(self.root / name)
        self.runtime = self.root / "runtime"
        self.host = FixtureHost(root=self.root / "host", repository=self.repository,
                                agent_login=self.agent_login)
        self.operator_store = FixtureLocalOperator(root=self.root / "local-operator")
        self.github = FixtureGitHub(repository=self.repository, agent_login=self.agent_login,
                                    operator=self.operator)
        self.repo = FixtureRepo(root=self.root / "git", repository=self.repository)
        self.private_key = self.root / "keys/operator-private.pem"
        self.public_key = self.root / "keys/operator-public.pem"
        # Imported here, not at module scope: ``signing`` must stay unreachable from the
        # package's import graph except through the human CLI. The fixture is test
        # scaffolding that creates the operator's key pair once, exactly as `goal keygen` does.
        from .signing import generate_keypair
        generate_keypair(self.private_key, self.public_key)
        self.host.sources["local-operator"]["value"]["config"]["publicKey"] = public_key_pem(self.public_key)
        self.host.sources["local-operator"]["value"]["config"]["operator"] = self.operator
        # Persist immediately: every later mutation snapshots the world, so a second
        # process (the SIGKILL drill) can attach to the same host.
        self.snapshot()

    @classmethod
    def attach(cls, root: Path) -> "World":
        """Re-attach to an existing fixture world from a second process.

        Keys, the Git remote, the GitHub model and the Local Operator spool already exist;
        only the in-process host state is reloaded from disk. This is what lets the SIGKILL
        drill observe the same armed host the killed process left behind.
        """
        root = Path(root)
        world = object.__new__(cls)
        world.root = root
        world.repository = "example-org/example-pilot-b"
        world.runtime = root / "runtime"
        world.host = FixtureHost.load(root / "host")
        # The host state is the durable record, including the deployment login the
        # coordinator checks Issue authors against. A second process must see the same
        # login the first one configured, not a hard-coded default.
        world.agent_login = world.host.agent_login
        world.operator = "operator"
        world.operator_store = FixtureLocalOperator(root=root / "local-operator")
        store = root / "store-kv.json"
        if store.exists():
            world.operator_store.kv = read_json(store)
        world.github = FixtureGitHub(repository=world.repository, agent_login=world.agent_login,
                                     operator=world.operator)
        github_file = root / "github-state.json"
        if github_file.exists():
            state = read_json(github_file)
            world.github.issues = {int(k): v for k, v in (state.get("issues") or {}).items()}
            world.github.pulls = {int(k): v for k, v in (state.get("pulls") or {}).items()}
            world.github.checks = state.get("checks") or {}
            world.github.review_rows = {int(k): v for k, v in (state.get("reviews") or {}).items()}
            world.github.next_issue = state.get("next_issue", 1)
            world.github.next_pr = state.get("next_pr", 1)
        world.repo = FixtureRepo.attach(root / "git", repository=world.repository)
        world.private_key = root / "keys/operator-private.pem"
        world.public_key = root / "keys/operator-public.pem"
        return world

    def snapshot(self) -> None:
        """Persist every cross-process part of the world (host, GitHub, Store KV)."""
        self.host.save()
        atomic_write_json(self.root / "github-state.json", {
            "issues": self.github.issues, "pulls": self.github.pulls,
            "checks": self.github.checks, "reviews": self.github.review_rows,
            "next_issue": self.github.next_issue, "next_pr": self.github.next_pr,
        })
        atomic_write_json(self.root / "store-kv.json", self.operator_store.kv)

    # -- wiring -----------------------------------------------------------------------------------------------

    def trust(self, ledger=None):
        """The held approvals and the quarantine live inside the goal ledger's directory.

        That is deliberate: ``held/`` and ``quarantine/`` belong to one goal, so a second
        goal cannot stage or quarantine a first goal's signature.
        """
        from .trust import ReadOnlyTrust
        config = self.host.sources["local-operator"]["value"]["config"]
        goal_dir = Path(ledger.paths.root) if ledger is not None else (self.runtime / "goals" / "_unbound")
        return ReadOnlyTrust(
            spool_dir=Path(config["spoolDir"]),
            approvals_dir=goal_dir / "approvals",
            quarantine_dir=goal_dir / "quarantine",
            public_key_path=str(self.public_key),
            store_export=None,
            store_copy_is_store=True,
            gate_state_dir=str(self.root / "write-gate"),
            _extra_kv=self.operator_store.kv,
        )

    def governance(self, *, operator: str | None = None, ledger=None):
        from .governance import Governance
        return Governance(host=self.host, trust=self.trust(ledger), repository=self.repository,
                          operator=operator or self.operator, agent_login=self.agent_login,
                          ledger=ledger)

    def base(self):
        from .gitrepo import LocalBase
        return LocalBase(path=self.repo.clone)

    # -- host-side simulation of a Worker run ----------------------------------------------------------------

    def dispatch(self, *, timeout: float = 5.0) -> dict[str, Any]:
        """Run the Local Operator poll and return its result (or raise on timeout)."""
        deadline = time.monotonic() + timeout
        while True:
            result = self.host.poll_local_operator(github=self.github, store_kv=self.operator_store.kv)
            if result.get("accepted"):
                self.operator_store.audit({"event": "accepted", "ticket": result.get("ticket")})
                return result
            if time.monotonic() >= deadline:
                raise FixtureError(states.R_DISPATCH_NOT_OBSERVED, f"no dispatch: {result}")
            time.sleep(0.1)

    def teardown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)


# --- the "host loop": polymerisation without a second agent framework -------------------------------

class HostLoop:
    """Models what DSH itself does, off-process: poll the spool, and let a Worker run.

    The coordinator never starts this. In the tests it stands in for
    (a) the Local Operator Source polling its spool every ``pollSeconds``, and
    (b) the Worker acting on the Ticket it was given. Both are *outside* the goal
    coordinator's authority, which is exactly the point: the coordinator can only decide
    which pre-authorized Issue becomes visible, never what a Worker does.
    """

    def __init__(self, world: "World", worker=None, interval: float = 0.05) -> None:
        self.world = world
        self.worker = worker
        self.interval = interval
        self._thread = None
        self._stop = False
        self.scans = 0
        self.dispatch_results: list[dict[str, Any]] = []
        self.worker_actions: list[dict[str, Any]] = []

    def start(self) -> "HostLoop":
        import threading
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        while not self._stop:
            try:
                result = self.world.host.poll_local_operator(
                    github=self.world.github, store_kv=self.world.operator_store.kv)
                self.scans += 1
                if result.get("checked") or result.get("accepted"):
                    self.dispatch_results.append(result)
                    self.world.operator_store.audit({"event": "accepted", "ticket": result.get("ticket")})
                for ticket in list(self.world.host.tickets):
                    if ticket.get("state") == "ended":
                        continue
                    if self.worker is not None:
                        self.worker(self.world, ticket)
                        self.worker_actions.append({"ticket": ticket["id"], "at": now_iso()})
            except Exception as error:  # noqa: BLE001 - the loop records, never hides
                self.dispatch_results.append({"error": f"{type(error).__name__}: {error}"})
            time.sleep(self.interval)

    def stop(self) -> None:
        self._stop = True
        if self._thread is not None:
            self._thread.join(timeout=2)

    def __enter__(self) -> "HostLoop":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()
