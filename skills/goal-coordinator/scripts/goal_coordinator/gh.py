"""Read-only GitHub facts: the Issue, the PR, the check-runs, the reviews, the merge.

Two implementations share one small interface:

* ``CliGitHub`` shells out to ``gh`` with **read-only** subcommands only. It cannot
  create an Issue, open a PR, or merge: those verbs are not in its command table at all.
* ``HttpGitHub`` talks to a fixture server that models the same shapes.

Nothing in this module writes to GitHub, and the coordinator never merges. The merge is
a human act; the coordinator only reads it afterwards.
"""

from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from . import states


class GitHubError(Exception):
    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


class GitHub(Protocol):
    def issue(self, number: int) -> dict[str, Any] | None: ...
    def pull(self, number: int) -> dict[str, Any] | None: ...
    def pulls_for_branch(self, branch: str) -> list[dict[str, Any]]: ...
    def check_runs(self, sha: str) -> list[dict[str, Any]]: ...
    def reviews(self, pr: int) -> list[dict[str, Any]]: ...
    def issue_state(self, number: int) -> dict[str, Any] | None: ...


# --- gh CLI ---------------------------------------------------------------------------------------------------

READ_ONLY_COMMANDS = (
    ("issue", "view"),
    ("pr", "view"),
    ("pr", "list"),
    ("issue", "list"),
    ("api",),
    ("repo", "view"),
)

# Verbs that would make GitHub change state, plus the `gh api` method/data flags that
# carry a write even when the subcommand word itself looks harmless (`gh api -X POST
# repos/.../issues` is a write). This list is a backstop on *this* client only; the
# guarantee is call-site discipline — the coordinator contains no write path at all.
FORBIDDEN = ("create", "merge", "close", "edit", "comment", "push", "delete", "ready",
             "-X", "--method", "-d", "--data", "-f", "--field", "-F", "--raw-field",
             "--json-field", "--input", "--input-file")
_FORBIDDEN_SHORT_PREFIXES = ("-X", "-d", "-f", "-F")
_FORBIDDEN_LONG_EQUALS = ("--method=", "--data=", "--field=", "--raw-field=",
                          "--json-field=", "--input=", "--input-file=")


def assert_read_only(args: list[str]) -> None:
    """The CLI client refuses anything outside its read-only table.

    This is a code-level guard on *this* client. It is not an authorization boundary:
    the operator's own ``gh`` can do more, and the coordinator does not depend on this
    guard for safety — it simply never contains a write path.
    """
    for arg in args:
        if (
            arg in FORBIDDEN
            or arg.startswith(_FORBIDDEN_SHORT_PREFIXES)
            or arg.startswith(_FORBIDDEN_LONG_EQUALS)
        ):
            raise GitHubError(states.R_HUMAN_ONLY,
                              f"this client has no write verb; refusing `gh {' '.join(args)}`")
    if not any(args[:len(prefix)] == list(prefix) for prefix in READ_ONLY_COMMANDS):
        raise GitHubError(states.R_HUMAN_ONLY, f"`gh {' '.join(args)}` is not a read-only command")


@dataclass
class CliGitHub:
    repository: str
    gh: str = "gh"

    def _run(self, args: list[str]) -> Any:
        assert_read_only(args)
        # Inherit the operator's environment (review round 2, M3): `gh` needs HOME for its
        # config/token store, and a caller may legitimately set GH_TOKEN/GH_HOST. PATH keeps
        # the usual locations first so a plain `gh` resolves even from a bare shell.
        env = dict(os.environ)
        env.setdefault("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
        env["GH_PROMPT_DISABLED"] = "1"
        env["NO_COLOR"] = "1"
        result = subprocess.run([self.gh, *args], capture_output=True, text=True, timeout=60,
                                env=env)
        if result.returncode != 0:
            raise GitHubError(states.R_PREDICATE_FAILED,
                              f"gh {' '.join(args)}: {(result.stderr or result.stdout).strip()[:300]}")
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise GitHubError(states.R_PREDICATE_FAILED, f"gh returned non-JSON: {error}") from error

    def issue(self, number: int) -> dict[str, Any] | None:
        payload = self._run(["api", f"repos/{self.repository}/issues/{number}"])
        if not payload or payload.get("pull_request"):
            return None
        return {"number": payload["number"], "title": payload["title"], "body": payload.get("body") or "",
                "state": str(payload.get("state", "")).upper(), "author": payload["user"]["login"],
                "url": payload["html_url"]}

    issue_state = issue

    def pull(self, number: int) -> dict[str, Any] | None:
        payload = self._run(["pr", "view", str(number), "--repo", self.repository,
                             "--json", "number,url,state,headRefName,headRefOid,baseRefName,"
                                       "closingIssuesReferences,mergeCommit,mergedAt"])
        return _normalise_pr(payload)

    def pulls_for_branch(self, branch: str) -> list[dict[str, Any]]:
        payload = self._run(["pr", "list", "--repo", self.repository, "--state", "all",
                             "--head", branch, "--json",
                             "number,url,state,headRefName,headRefOid,baseRefName,"
                             "closingIssuesReferences,mergeCommit,mergedAt"])
        return [_normalise_pr(row) for row in payload or []]

    def check_runs(self, sha: str) -> list[dict[str, Any]]:
        payload = self._run(["api", f"repos/{self.repository}/commits/{sha}/check-runs"])
        rows = (payload or {}).get("check_runs") or []
        return [{"id": row.get("id"), "name": row.get("name"),
                 "status": str(row.get("status", "")).lower(),
                 "conclusion": str(row.get("conclusion") or "").lower(),
                 "head_sha": row.get("head_sha")} for row in rows]

    def reviews(self, pr: int) -> list[dict[str, Any]]:
        payload = self._run(["api", f"repos/{self.repository}/pulls/{pr}/reviews"])
        return [{"id": row.get("id"), "state": row.get("state"), "author": (row.get("user") or {}).get("login"),
                 "commit_id": row.get("commit_id"), "submitted_at": row.get("submitted_at")}
                for row in payload or []]


def _normalise_pr(payload: dict[str, Any]) -> dict[str, Any]:
    merged_at = payload.get("mergedAt")
    merge_commit = payload.get("mergeCommit") or {}
    return {
        "number": payload.get("number"),
        "url": payload.get("url"),
        "state": "MERGED" if merged_at else str(payload.get("state", "")).upper(),
        "headRefName": payload.get("headRefName"),
        "headRefOid": payload.get("headRefOid"),
        "baseRefName": payload.get("baseRefName"),
        "closingIssuesReferences": [{"number": item.get("number") if isinstance(item, dict) else item}
                                    for item in (payload.get("closingIssuesReferences") or [])],
        "merge_commit": merge_commit.get("oid") if isinstance(merge_commit, dict) else None,
        "merged": bool(merged_at),
    }


# --- fixture HTTP ---------------------------------------------------------------------------------------------

@dataclass
class HttpGitHub:
    """The same read surface against the isolated fixture server."""

    base_url: str
    repository: str
    timeout: float = 10.0

    def _get(self, path: str) -> Any:
        url = self.base_url.rstrip("/") + path
        try:
            with urllib.request.urlopen(url, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            raise GitHubError(states.R_PREDICATE_FAILED, f"GET {path}: {error}") from error
        except (urllib.error.URLError, TimeoutError) as error:
            raise GitHubError(states.R_PREDICATE_FAILED, f"GET {path}: {error}") from error

    def issue(self, number: int) -> dict[str, Any] | None:
        return self._get(f"/github/repos/{self.repository}/issues/{number}")

    issue_state = issue

    def pull(self, number: int) -> dict[str, Any] | None:
        payload = self._get(f"/github/repos/{self.repository}/pulls/{number}")
        return _normalise_pr(payload) if payload else None

    def pulls_for_branch(self, branch: str) -> list[dict[str, Any]]:
        payload = self._get(f"/github/repos/{self.repository}/pulls?head={branch}") or []
        return [_normalise_pr(row) for row in payload]

    def check_runs(self, sha: str) -> list[dict[str, Any]]:
        payload = self._get(f"/github/repos/{self.repository}/commits/{sha}/check-runs") or {}
        return list(payload.get("check_runs") or [])

    def reviews(self, pr: int) -> list[dict[str, Any]]:
        return list(self._get(f"/github/repos/{self.repository}/pulls/{pr}/reviews") or [])


def issue_author_ok(issue: dict[str, Any], agent_login: str) -> bool:
    """``local-operator.ts`` rejects an Issue not authored by the deployment's login."""
    return str(issue.get("author") or "") == agent_login
