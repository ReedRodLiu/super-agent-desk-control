"""Project admission is read from the Portfolio, at ``init`` and before every materialise.

The Level-0 gate in ``coordination admit`` answers "may this round write at all". It runs
once, at admission time. Nothing re-read an admission fact afterwards: a Goal could keep
materialising Tickets for a project the operator had since put back to ``WAITING``, and
``goal.py`` recorded ``real_level0_verified: False`` while ``plan.py`` never looked at the
Portfolio at all. That is one of M1-T3's five unowned responsibilities.

Two readers live here, and the difference between them matters:

* :func:`recorded` — the fact the Goal was admitted with, taken from the project record the
  operator handed to ``goal init``. It is evidence of the moment, not of now.
* :func:`live` — the Portfolio's answer *now*, asked from the Portfolio supervisor's own
  CLI (``portfolio project <id> --format json``). This is the reader a materialise uses.

Neither invents a state: an unreadable Portfolio is ``verified: False``, never ``ACTIVE``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from .util import now_iso

CONTROL_ROOT_ENV = "PROJECT_CONTROL_CODE_ROOT"
SUPERVISOR_RELATIVE = Path("skills") / "portfolio-supervisor" / "bin" / "portfolio"
DEFAULT_TIMEOUT = 60.0


class PortfolioError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def control_root() -> Path | None:
    """The checkout whose ``PROJECTS.md`` is authoritative for this rig, if resolvable."""
    override = os.environ.get(CONTROL_ROOT_ENV)
    if override:
        candidate = Path(override).expanduser()
        return candidate if (candidate / SUPERVISOR_RELATIVE).is_file() else None
    for parent in Path(__file__).resolve().parents:
        if (parent / SUPERVISOR_RELATIVE).is_file() and (parent / "PROJECTS.md").is_file():
            return parent
    return None


def recorded(record: dict[str, Any] | None) -> dict[str, Any]:
    """The Portfolio fact captured in the admission record handed to ``goal init``."""
    states = ((record or {}).get("states") or {})
    state = str(states.get("portfolio") or "").strip().upper()
    return {
        "state": state or "UNKNOWN",
        "valid": bool(states.get("portfolio_valid")),
        "source": "admission record",
        "verified": bool(state),
        "at": now_iso(),
    }


def read_project(*, project_id: str, environment: str | None = None,
                 root: str | Path | None = None) -> dict[str, Any]:
    """Read the project directly from the Portfolio supervisor."""
    base = Path(root) if root is not None else control_root()
    if base is None:
        raise PortfolioError("PORTFOLIO_NOT_CONFIGURED",
                             f"no control root: set {CONTROL_ROOT_ENV} or run from the checkout")
    binary = base / SUPERVISOR_RELATIVE
    if not binary.is_file():
        raise PortfolioError("PORTFOLIO_NOT_CONFIGURED", f"no Portfolio supervisor at {binary}")
    command = [sys.executable if binary.suffix == ".py" else str(binary), "project", project_id,
               "--format", "json", "--control-repo", str(base)]
    if environment:
        command += ["--environment", environment]
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   timeout=DEFAULT_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise PortfolioError("PORTFOLIO_UNREADABLE", f"{binary}: {error}") from error
    if completed.returncode != 0:
        raise PortfolioError("PORTFOLIO_UNREADABLE",
                             f"{binary} exited {completed.returncode}: "
                             f"{(completed.stderr or completed.stdout or '').strip()[:400]}")
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise PortfolioError("PORTFOLIO_UNREADABLE",
                             f"{binary} returned no JSON: {completed.stdout[:300]}") from error
    if not isinstance(payload, dict):
        raise PortfolioError("PORTFOLIO_UNREADABLE", f"{binary} returned a non-object project")
    return payload


def live(*, project_id: str, environment: str | None = None,
         root: str | Path | None = None) -> dict[str, Any]:
    """Ask the Portfolio supervisor what this project's state is *now*."""
    try:
        payload = read_project(project_id=project_id, environment=environment, root=root)
    except PortfolioError as error:
        if error.code != "PORTFOLIO_NOT_CONFIGURED":
            raise
        return {"state": "UNKNOWN", "valid": False, "verified": False, "source": "not configured",
                "detail": error.detail, "at": now_iso()}
    states = payload.get("states") or {}
    state = str(states.get("portfolio") or "").strip().upper()
    return {
        "state": state or "UNKNOWN",
        "valid": bool(states.get("portfolio_valid")),
        "verified": bool(state),
        "source": "portfolio project",
        "at": now_iso(),
        "project_id": project_id,
    }


def refusal(fact: dict[str, Any], *, project_id: str, where: str) -> str | None:
    """A reason string when the fact does not admit execution, else ``None``."""
    state = str(fact.get("state") or "UNKNOWN")
    if state == "ACTIVE":
        return None
    source = fact.get("source") or "unknown source"
    return (f"the Portfolio does not admit {project_id} {where}: state {state} "
            f"(from {source}); only ACTIVE may materialise Tickets")