"""Base currency: fetch, ancestry, and the fast-forward the host's prepare command performs.

M4-C1 must prove that T2 starts from a base that contains T1's merge commit, without
ever mutating a real repository. The coordinator therefore:

* only ever runs ``git fetch --quiet origin main`` in the base checkout (which updates
  ``FETCH_HEAD`` and nothing else — no refs, no working tree, no ``reset --hard``);
* asserts ``merge-base --is-ancestor <merge> FETCH_HEAD`` before any ticket that depends
  on it is materialised;
* records both SHAs.

``LocalBase`` runs those commands through ``git``. The isolated tests point it at a
throwaway bare repository, so the same code path is exercised without touching a Pilot.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import states


class GitError(Exception):
    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


def _run(args: list[str], cwd: str | Path, *, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True, text=True,
        env={"GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false", "PATH": "/usr/bin:/bin:/usr/local/bin"},
    )
    if check and result.returncode != 0:
        raise GitError(states.R_BASE_NOT_CURRENT,
                       f"git {' '.join(args)} failed in {cwd}: {(result.stderr or result.stdout).strip()[:400]}")
    return result


@dataclass
class LocalBase:
    """A local base checkout that the Vendor's ``executor.prepare`` would branch from."""

    path: Path
    remote: str = "origin"
    branch: str = "main"

    def head(self) -> str:
        return _run(["rev-parse", "HEAD"], self.path).stdout.strip()

    def fetch(self) -> str:
        """``fetch --quiet origin main``: updates FETCH_HEAD only. No refs, no worktree."""
        _run(["fetch", "--quiet", self.remote, self.branch], self.path)
        return self.fetch_head()

    def fetch_head(self) -> str:
        return _run(["rev-parse", "FETCH_HEAD"], self.path).stdout.strip()

    def is_ancestor(self, commit: str, ref: str = "FETCH_HEAD") -> bool:
        result = _run(["merge-base", "--is-ancestor", commit, ref], self.path, check=False)
        return result.returncode == 0

    def resolve(self, ref: str) -> str:
        return _run(["rev-parse", ref], self.path).stdout.strip()

    def contains(self, commit: str, ref: str = "FETCH_HEAD") -> bool:
        return self.is_ancestor(commit, ref)

    def status(self, *, of_commit: str | None = None) -> dict[str, Any]:
        head = self.head()
        fetch = self.fetch_head() if self._has_fetch_head() else None
        return {"head": head, "fetch_head": fetch,
                "commit_present": self.is_ancestor(of_commit) if of_commit else None}

    def _has_fetch_head(self) -> bool:
        return (Path(self.path) / ".git" / "FETCH_HEAD").exists()


@dataclass
class FixtureBase:
    """Wraps a throwaway bare origin + clone pair used by the isolated E2E tests."""

    origin: Path
    clone: Path

    def __post_init__(self) -> None:
        self.origin = Path(self.origin)
        self.clone = Path(self.clone)

    def fetch(self) -> str:
        subprocess.run(["git", "fetch", "--quiet", str(self.origin), "main"], cwd=str(self.clone),
                       check=True, capture_output=True, text=True)
        return self.fetch_head()

    def fetch_head(self) -> str:
        return subprocess.run(["git", "rev-parse", "FETCH_HEAD"], cwd=str(self.clone),
                              check=True, capture_output=True, text=True).stdout.strip()

    def is_ancestor(self, commit: str, ref: str = "FETCH_HEAD") -> bool:
        result = subprocess.run(["git", "merge-base", "--is-ancestor", commit, ref], cwd=str(self.clone),
                                capture_output=True, text=True)
        return result.returncode == 0

    def head(self) -> str:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(self.clone),
                              check=True, capture_output=True, text=True).stdout.strip()
