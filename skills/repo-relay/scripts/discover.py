#!/usr/bin/env python3
"""Read-only repository and Repo Relay control-plane discovery.

The module deliberately performs no Git mutation and no network access.  It
can be imported by tests or invoked as ``discover.py [status|resume|portfolio]``.
"""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence
from urllib.parse import unquote, urlsplit

# Read-only skill CLIs must not leave bytecode caches in the repository, and
# any Python child process started from here inherits the same setting.
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True


CANONICAL_REMOTE = "github.com/ReedRodLiu/super-agent-desk-control"
DEFAULT_MAX_SCAN_DEPTH = 4
PORTFOLIO_STATES = {
    "ACTIVE",
    "WAITING",
    "BLOCKED",
    "PAUSED",
    "SYNC_REQUIRED",
    "DONE",
}


@dataclass(frozen=True)
class RelayConfig:
    """The validated, non-secret v1 per-machine configuration."""

    version: int
    control_repo: Path
    control_remote: str
    environment_id: str
    scan_roots: tuple[Path, ...]
    max_scan_depth: int


@dataclass(frozen=True)
class ConfigResult:
    path: Path
    present: bool
    valid: Optional[bool]
    config: Optional[RelayConfig]
    errors: tuple[str, ...]
    scan_roots: tuple[Path, ...]
    max_scan_depth: int


@dataclass(frozen=True)
class GitResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""
    error: Optional[str] = None


def normalize_remote(remote: str) -> Optional[str]:
    """Return a host/path identity for HTTPS, SSH, or scp-like Git URLs.

    Credentials, transport, ports, a trailing slash, and a final ``.git``
    suffix are intentionally excluded from the identity.  Local paths and
    malformed URLs return ``None``.
    """

    if not isinstance(remote, str):
        return None
    value = remote.strip()
    if not value:
        return None

    # Avoid treating a Windows drive path as the scp-like form ``host:path``.
    if re.match(r"^[A-Za-z]:[\\/]", value) or value.startswith(("/", "./", "../", "~")):
        return None

    host: Optional[str]
    path: Optional[str]
    if "://" in value:
        try:
            parsed = urlsplit(value)
            host = parsed.hostname
            path = parsed.path
        except ValueError:
            return None
    else:
        scp_match = re.match(
            r"^(?:[^@/:\s]+@)?(?P<host>[^:/\s]+):(?P<path>.+)$", value
        )
        if scp_match:
            host = scp_match.group("host")
            path = scp_match.group("path")
        else:
            # Accept a bare host/path only as a convenience for config/table
            # values; it is still required to contain a host and repository.
            bare_match = re.match(r"^(?P<host>[^/\s]+)/(?P<path>.+)$", value)
            if not bare_match:
                return None
            host = bare_match.group("host")
            path = bare_match.group("path")

    if not host or not path:
        return None

    try:
        path = unquote(path).replace("\\", "/")
    except Exception:
        return None
    path = re.sub(r"/+", "/", path).strip("/")
    if path.lower().endswith(".git"):
        path = path[:-4]
    path = posixpath.normpath(path)
    if path in {"", ".", ".."} or path.startswith("../"):
        return None

    return f"{host.lower().rstrip('.')}/{path}"


def default_config_path(home: Optional[Path] = None) -> Path:
    """Return the per-machine config path without creating it."""

    home_path = Path.home() if home is None else Path(home).expanduser()
    return home_path.resolve() / ".repo-relay" / "config.json"


def _resolve_path(value: str | Path) -> Path:
    return Path(value).expanduser().resolve()


def _valid_absolute_path(value: Any) -> Optional[Path]:
    if not isinstance(value, str) or not value.strip():
        return None
    path = Path(value).expanduser()
    if not path.is_absolute():
        return None
    return path.resolve()


def load_config(config_path: Optional[str | Path] = None) -> ConfigResult:
    """Read and validate v1 config; never create or modify the config file."""

    path = (
        _resolve_path(config_path)
        if config_path is not None
        else default_config_path()
    )
    if not path.exists():
        return ConfigResult(
            path=path,
            present=False,
            valid=None,
            config=None,
            errors=(),
            scan_roots=(),
            max_scan_depth=DEFAULT_MAX_SCAN_DEPTH,
        )
    if not path.is_file():
        return ConfigResult(
            path=path,
            present=True,
            valid=False,
            config=None,
            errors=("config_path_is_not_a_file",),
            scan_roots=(),
            max_scan_depth=DEFAULT_MAX_SCAN_DEPTH,
        )

    errors: list[str] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return ConfigResult(
            path=path,
            present=True,
            valid=False,
            config=None,
            errors=(f"invalid_json:{type(exc).__name__}",),
            scan_roots=(),
            max_scan_depth=DEFAULT_MAX_SCAN_DEPTH,
        )

    if not isinstance(data, dict):
        return ConfigResult(
            path=path,
            present=True,
            valid=False,
            config=None,
            errors=("config_root_must_be_object",),
            scan_roots=(),
            max_scan_depth=DEFAULT_MAX_SCAN_DEPTH,
        )

    version = data.get("version")
    if isinstance(version, bool) or version != 1:
        errors.append("version_must_be_1")

    control_repo = _valid_absolute_path(data.get("control_repo"))
    if control_repo is None:
        errors.append("control_repo_must_be_absolute")

    control_remote = data.get("control_remote")
    normalized_control_remote = normalize_remote(control_remote)
    if normalized_control_remote != CANONICAL_REMOTE:
        errors.append("control_remote_must_match_canonical")
    elif control_remote != normalized_control_remote:
        errors.append("control_remote_must_be_normalized")

    environment_id = data.get("environment_id")
    if not isinstance(environment_id, str) or not environment_id.strip():
        errors.append("environment_id_must_be_nonempty")

    raw_scan_roots = data.get("scan_roots", [])
    scan_roots: list[Path] = []
    if not isinstance(raw_scan_roots, list):
        errors.append("scan_roots_must_be_list")
    else:
        for index, raw_root in enumerate(raw_scan_roots):
            root = _valid_absolute_path(raw_root)
            if root is None:
                errors.append(f"scan_root_{index}_must_be_absolute")
            else:
                scan_roots.append(root)

    max_scan_depth = data.get("max_scan_depth", DEFAULT_MAX_SCAN_DEPTH)
    if (
        isinstance(max_scan_depth, bool)
        or not isinstance(max_scan_depth, int)
        or max_scan_depth < 0
    ):
        errors.append("max_scan_depth_must_be_nonnegative_integer")
        max_scan_depth = DEFAULT_MAX_SCAN_DEPTH

    if errors:
        return ConfigResult(
            path=path,
            present=True,
            valid=False,
            config=None,
            errors=tuple(errors),
            scan_roots=tuple(scan_roots),
            max_scan_depth=max_scan_depth,
        )

    assert control_repo is not None
    assert isinstance(environment_id, str)
    return ConfigResult(
        path=path,
        present=True,
        valid=True,
        config=RelayConfig(
            version=1,
            control_repo=control_repo,
            control_remote=CANONICAL_REMOTE,
            environment_id=environment_id.strip(),
            scan_roots=tuple(scan_roots),
            max_scan_depth=max_scan_depth,
        ),
        errors=(),
        scan_roots=tuple(scan_roots),
        max_scan_depth=max_scan_depth,
    )


def run_git(repo: Path, *args: str, timeout: float = 10.0) -> GitResult:
    """Run one local Git read with optional locks disabled."""

    env = os.environ.copy()
    env["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=str(repo),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return GitResult(returncode=1, error=f"{type(exc).__name__}:{exc}")
    return GitResult(
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def _git_root(path: Path) -> tuple[Optional[Path], Optional[str]]:
    candidate = _resolve_path(path)
    if not candidate.exists() or not candidate.is_dir():
        return None, "path_missing"
    result = run_git(candidate, "rev-parse", "--show-toplevel")
    if result.returncode != 0 or not result.stdout.strip():
        return None, "not_git_repository"
    return _resolve_path(result.stdout.strip()), None


def _git_remotes(root: Path) -> tuple[list[dict[str, Any]], Optional[str]]:
    result = run_git(root, "remote", "-v")
    if result.returncode != 0:
        return [], result.error or "git_remote_failed"
    remotes: list[dict[str, Any]] = []
    for line in result.stdout.splitlines():
        if "\t" not in line or " (" not in line:
            continue
        name, remainder = line.split("\t", 1)
        url, direction = remainder.rsplit(" (", 1)
        direction = direction.rstrip(")")
        normalized = normalize_remote(url)
        remotes.append(
            {
                "name": name,
                "direction": direction,
                "normalized": normalized,
            }
        )
    return remotes, None


def inspect_git_repository(path: str | Path) -> dict[str, Any]:
    """Return a JSON-safe, credential-free Git inspection."""

    requested = _resolve_path(path)
    root, root_error = _git_root(requested)
    if root is None:
        return {
            "path": str(requested),
            "is_git": False,
            "error": root_error,
            "branch": None,
            "head": None,
            "worktree": "UNKNOWN",
            "changes": [],
            "remotes": [],
            "remote_keys": [],
        }

    remotes, remote_error = _git_remotes(root)
    status = run_git(root, "status", "--porcelain=v1", "--untracked-files=all")
    branch = run_git(root, "symbolic-ref", "--short", "-q", "HEAD")
    head = run_git(root, "rev-parse", "HEAD")
    changes = status.stdout.splitlines() if status.returncode == 0 else []
    branch_name = branch.stdout.strip() if branch.returncode == 0 else "DETACHED"
    head_value = head.stdout.strip() if head.returncode == 0 else None
    remote_keys = sorted(
        {
            remote["normalized"]
            for remote in remotes
            if remote.get("normalized") is not None
        }
    )
    result: dict[str, Any] = {
        "path": str(root),
        "is_git": True,
        "branch": branch_name or "DETACHED",
        "head": head_value,
        "worktree": "CLEAN" if not changes and status.returncode == 0 else "DIRTY",
        "changes": changes,
        "remotes": remotes,
        "remote_keys": remote_keys,
    }
    if remote_error:
        result["remote_error"] = remote_error
    if status.returncode != 0:
        result["status_error"] = status.error or status.stderr.strip() or "git_status_failed"
        result["worktree"] = "UNKNOWN"
    if head.returncode != 0 and head.error:
        result["head_error"] = head.error
    return result


def _is_git_checkout(path: Path) -> bool:
    marker = path / ".git"
    return marker.is_dir() or marker.is_file()


def _iter_scan_dirs(root: Path, max_depth: int) -> Iterable[Path]:
    """Walk directories through a finite depth without following symlinks."""

    root = _resolve_path(root)
    if not root.exists() or not root.is_dir():
        return
    queue: list[tuple[Path, int]] = [(root, 0)]
    seen: set[Path] = set()
    while queue:
        current, depth = queue.pop(0)
        current = current.resolve()
        if current in seen:
            continue
        seen.add(current)
        yield current
        if depth >= max_depth:
            continue
        try:
            children = sorted(current.iterdir(), key=lambda item: item.name)
        except OSError:
            continue
        for child in children:
            if child.name == ".git" or child.is_symlink():
                continue
            try:
                if child.is_dir():
                    queue.append((child, depth + 1))
            except OSError:
                continue


def _validate_control_candidate(path: Path) -> tuple[Optional[Path], str, dict[str, Any]]:
    inspection = inspect_git_repository(path)
    if not inspection.get("is_git"):
        return None, str(inspection.get("error") or "not_git_repository"), inspection
    if CANONICAL_REMOTE not in inspection.get("remote_keys", []):
        return None, "remote_mismatch", inspection
    return Path(inspection["path"]), "valid", inspection


def discover_control(
    *,
    explicit_path: Optional[str | Path] = None,
    config_result: Optional[ConfigResult] = None,
    scan_roots: Optional[Sequence[str | Path]] = None,
    max_scan_depth: Optional[int] = None,
) -> dict[str, Any]:
    """Discover exactly one control repository or return a blocking result."""

    config = config_result or load_config()
    rejected: list[dict[str, str]] = []
    checked: list[str] = []

    direct_source: Optional[str] = None
    direct_path: Optional[Path] = None
    if explicit_path is not None:
        direct_source = "explicit"
        direct_path = _resolve_path(explicit_path)
    elif config.valid and config.config is not None:
        direct_source = "config"
        direct_path = config.config.control_repo

    if direct_path is not None:
        checked.append(str(direct_path))
        root, reason, _ = _validate_control_candidate(direct_path)
        if root is not None:
            return {
                "status": "found",
                "path": str(root),
                "source": direct_source,
                "candidates": [str(root)],
                "checked": checked,
                "rejected": rejected,
            }
        rejected.append({"path": str(direct_path), "reason": reason})

    roots = scan_roots
    if roots is None:
        roots = config.scan_roots
    depth = config.max_scan_depth if max_scan_depth is None else max_scan_depth
    if isinstance(depth, bool) or not isinstance(depth, int) or depth < 0:
        depth = DEFAULT_MAX_SCAN_DEPTH

    candidates: dict[str, Path] = {}
    for raw_root in roots or ():
        root = _resolve_path(raw_root)
        if not root.exists() or not root.is_dir():
            rejected.append({"path": str(root), "reason": "scan_root_missing"})
            continue
        for candidate in _iter_scan_dirs(root, depth):
            if not _is_git_checkout(candidate):
                continue
            candidate_key = str(candidate)
            checked.append(candidate_key)
            valid_root, reason, _ = _validate_control_candidate(candidate)
            if valid_root is not None:
                candidates[str(valid_root)] = valid_root
            elif reason not in {"remote_mismatch", "not_git_repository"}:
                rejected.append({"path": candidate_key, "reason": reason})

    sorted_candidates = sorted(candidates)
    if len(sorted_candidates) > 1:
        return {
            "status": "ambiguous",
            "path": None,
            "source": "scan",
            "candidates": sorted_candidates,
            "checked": checked,
            "rejected": rejected,
        }
    if len(sorted_candidates) == 1:
        return {
            "status": "found",
            "path": sorted_candidates[0],
            "source": "scan",
            "candidates": sorted_candidates,
            "checked": checked,
            "rejected": rejected,
        }
    return {
        "status": "missing",
        "path": None,
        "source": None,
        "candidates": [],
        "checked": checked,
        "rejected": rejected,
    }


def _read_text(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def _field_map(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    wanted = {
        "state": "State",
        "base commit": "Base commit",
        "branch": "Branch",
        "working tree": "Working tree",
        "environment": "Environment",
        "sync": "Sync",
        "last updated": "Last updated",
    }
    for line in text.splitlines():
        match = re.match(r"^\s*([^:#]+):\s*(.*?)\s*$", line)
        if not match:
            continue
        key = match.group(1).strip().lower()
        if key in wanted:
            fields[wanted[key]] = match.group(2).strip()
    return fields


def _section(text: str, heading: str) -> Optional[str]:
    pattern = re.compile(
        rf"^##\s+{re.escape(heading)}\s*$\n(.*?)(?=^##\s+|\Z)",
        re.IGNORECASE | re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(text)
    if not match:
        return None
    value = match.group(1).strip()
    return value or None


def _is_placeholder(value: Optional[str]) -> bool:
    if value is None:
        return True
    stripped = value.strip()
    return not stripped or stripped.startswith("_") or "待" in stripped


def inspect_current_document(root: Path) -> dict[str, Any]:
    path = root / ".agent" / "CURRENT.md"
    text = _read_text(path)
    if text is None:
        return {"path": str(path), "status": "missing", "fields": {}, "resume": None}
    fields = _field_map(text)
    return {
        "path": str(path),
        "status": "present",
        "fields": fields,
        "resume": _section(text, "Resume"),
        "current": _section(text, "Current"),
        "blocker": _section(text, "Blocker"),
    }


def inspect_relay_document(root: Path) -> dict[str, Any]:
    path = root / ".agent" / "RELAY.md"
    text = _read_text(path)
    return {
        "path": str(path),
        "status": "present" if text is not None else "missing",
        "has_repo_relay_heading": bool(
            text and re.search(r"^#\s+Repo Relay\s*$", text, re.IGNORECASE | re.MULTILINE)
        ),
    }


def inspect_agents_pointer(root: Path) -> dict[str, Any]:
    path = root / "AGENTS.md"
    text = _read_text(path)
    if text is None:
        return {"path": str(path), "status": "missing", "pointer": False}
    pointer = ".agent/RELAY.md" in text and bool(
        re.search(r"repo\s+relay", text, re.IGNORECASE)
    )
    return {
        "path": str(path),
        "status": "present" if pointer else "missing_pointer",
        "pointer": pointer,
    }


def inspect_business_documents(root: Path) -> dict[str, Any]:
    return {
        "current": inspect_current_document(root),
        "relay": inspect_relay_document(root),
        "agents": inspect_agents_pointer(root),
    }


def _split_table_row(line: str) -> list[str]:
    value = line.strip()
    if value.startswith("|"):
        value = value[1:]
    if value.endswith("|"):
        value = value[:-1]
    return [cell.strip() for cell in value.split("|")]


def _is_table_separator(line: str) -> bool:
    cells = _split_table_row(line)
    return bool(cells) and all(bool(re.fullmatch(r":?-{3,}:?", cell)) for cell in cells)


def markdown_tables(text: str) -> list[list[dict[str, str]]]:
    """Parse simple Markdown tables without treating filenames as identity."""

    lines = text.splitlines()
    tables: list[list[dict[str, str]]] = []
    index = 0
    while index + 1 < len(lines):
        if "|" not in lines[index] or not _is_table_separator(lines[index + 1]):
            index += 1
            continue
        headers = _split_table_row(lines[index])
        index += 2
        rows: list[dict[str, str]] = []
        while index < len(lines) and "|" in lines[index] and lines[index].strip():
            cells = _split_table_row(lines[index])
            if len(cells) < len(headers):
                cells += [""] * (len(headers) - len(cells))
            rows.append(
                {
                    header.strip().lower(): cells[position].strip()
                    for position, header in enumerate(headers)
                    if header.strip()
                }
            )
            index += 1
        tables.append(rows)
    return tables


def _cell(row: Mapping[str, str], *names: str) -> str:
    for name in names:
        value = row.get(name.lower())
        if value is not None:
            return value.strip()
    return ""


def _urls(value: str) -> Iterable[str]:
    for match in re.finditer(r"https?://[^\s)]+", value):
        yield match.group(0).rstrip(".,;")


def _repository_key_from_cell(value: str) -> Optional[str]:
    for candidate in _urls(value):
        normalized = normalize_remote(candidate)
        if normalized:
            return normalized
    normalized = normalize_remote(value)
    if normalized:
        return normalized
    return None


def _link_target(value: str) -> Optional[str]:
    match = re.search(r"\]\(([^)]+)\)", value)
    return match.group(1).strip() if match else None


def _safe_control_path(root: Path, target: str) -> Optional[Path]:
    if not target or target.startswith(("http://", "https://")):
        return None
    candidate = (root / target).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        return None
    return candidate


def _inventory_rows(root: Path) -> tuple[list[dict[str, str]], dict[str, Any]]:
    path = root / "INVENTORY.md"
    text = _read_text(path)
    if text is None:
        return [], {"path": str(path), "status": "missing", "row_count": 0}
    rows = [
        row
        for table in markdown_tables(text)
        for row in table
        if _cell(row, "project")
    ]
    return rows, {"path": str(path), "status": "present", "row_count": len(rows)}


def _portfolio_rows(root: Path) -> tuple[list[dict[str, str]], dict[str, Any]]:
    path = root / "PROJECTS.md"
    text = _read_text(path)
    if text is None:
        return [], {"path": str(path), "status": "missing", "row_count": 0}
    rows = [
        row
        for table in markdown_tables(text)
        for row in table
        if _cell(row, "project") and _cell(row, "state")
    ]
    return rows, {"path": str(path), "status": "present", "row_count": len(rows)}


def _match_inventory(
    root: Path, remote_keys: Sequence[str]
) -> tuple[Optional[dict[str, Any]], dict[str, Any], list[dict[str, str]]]:
    rows, document = _inventory_rows(root)
    matches = [
        row
        for row in rows
        if any(
            _repository_key_from_cell(_cell(row, column)) in remote_keys
            for column in ("github", "gitee", "repository")
        )
    ]
    if not matches:
        return None, document, []
    project_name = _cell(matches[0], "project")
    details: list[dict[str, str]] = []
    for row in matches:
        summary_target = _link_target(_cell(row, "summary"))
        summary_path = _safe_control_path(root, summary_target or "")
        details.append(
            {
                "name": _cell(row, "project"),
                "discovery": _cell(row, "discovery"),
                "summary_path": str(summary_path) if summary_path else None,
            }
        )
    return (
        {
            "name": project_name,
            "github": _repository_key_from_cell(_cell(matches[0], "github")),
            "gitee": _repository_key_from_cell(_cell(matches[0], "gitee")),
            "discovery": _cell(matches[0], "discovery"),
            "summary": {
                "path": details[0]["summary_path"],
                "status": (
                    "present"
                    if details[0]["summary_path"] and Path(details[0]["summary_path"]).is_file()
                    else "missing"
                    if details[0]["summary_path"]
                    else "not_declared"
                ),
            },
            "duplicate_count": len(matches),
        },
        document,
        details,
    )


def _match_portfolio(root: Path, project_name: Optional[str]) -> tuple[Optional[dict[str, Any]], dict[str, Any], list[dict[str, str]]]:
    rows, document = _portfolio_rows(root)
    if not project_name:
        return None, document, []
    exact = [row for row in rows if _cell(row, "project") == project_name]
    matches = exact or [
        row
        for row in rows
        if _cell(row, "project").casefold() == project_name.casefold()
    ]
    if not matches:
        return None, document, []
    details = [
        {"name": _cell(row, "project"), "state": _cell(row, "state")}
        for row in matches
    ]
    first = matches[0]
    return (
        {
            "name": _cell(first, "project"),
            "state": _cell(first, "state"),
            "environment": _cell(first, "environment"),
            "current": _cell(first, "current"),
            "resume": _cell(first, "resume"),
            "notes": _cell(first, "notes"),
            "duplicate_count": len(matches),
        },
        document,
        details,
    )


def _compare_base_commit(root: Path, base: Optional[str], head: Optional[str]) -> dict[str, Any]:
    if _is_placeholder(base):
        return {"relation": "missing", "base": base, "head": head}
    if not head:
        return {"relation": "unavailable", "base": base, "head": head}
    assert base is not None
    valid_base = run_git(root, "rev-parse", "--verify", f"{base}^{{commit}}")
    if valid_base.returncode != 0:
        return {"relation": "invalid_base", "base": base, "head": head}
    resolved_base = valid_base.stdout.strip()
    if resolved_base == head:
        return {
            "relation": "aligned",
            "base": base,
            "resolved_base": resolved_base,
            "head": head,
        }
    base_to_head = run_git(root, "merge-base", "--is-ancestor", resolved_base, head)
    if base_to_head.returncode == 0:
        return {
            "relation": "ahead",
            "base": base,
            "resolved_base": resolved_base,
            "head": head,
        }
    head_to_base = run_git(root, "merge-base", "--is-ancestor", head, resolved_base)
    if head_to_base.returncode == 0:
        return {
            "relation": "behind",
            "base": base,
            "resolved_base": resolved_base,
            "head": head,
        }
    return {
        "relation": "diverged",
        "base": base,
        "resolved_base": resolved_base,
        "head": head,
    }


def _finding(code: str, severity: str, message: str, path: Optional[str] = None) -> dict[str, Any]:
    result: dict[str, Any] = {"code": code, "severity": severity, "message": message}
    if path:
        result["path"] = path
    return result


def _finalize(payload: dict[str, Any]) -> dict[str, Any]:
    payload["ok"] = not any(
        finding.get("severity") == "blocking" for finding in payload.get("findings", [])
    )
    return payload


def _config_summary(config: ConfigResult) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "path": str(config.path),
        "present": config.present,
        "valid": config.valid,
        "errors": list(config.errors),
        "max_scan_depth": config.max_scan_depth,
    }
    if config.config is not None:
        summary.update(
            {
                "control_repo": str(config.config.control_repo),
                "control_remote": config.config.control_remote,
                "environment_id": config.config.environment_id,
                "scan_roots": [str(root) for root in config.config.scan_roots],
            }
        )
    return summary


def _control_document_summary(root: Path) -> dict[str, Any]:
    inventory_rows, inventory = _inventory_rows(root)
    portfolio_rows, portfolio = _portfolio_rows(root)
    return {
        "inventory": inventory,
        "portfolio": portfolio,
        "project_summary_count": (
            len(list((root / "projects").glob("*.md")))
            if (root / "projects").is_dir()
            else 0
        ),
        "inventory_row_count": len(inventory_rows),
        "portfolio_row_count": len(portfolio_rows),
    }


def _management_for_repo(
    current: Mapping[str, Any], control_root: Path
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    remote_keys = [key for key in current.get("remote_keys", []) if isinstance(key, str)]
    inventory_match, inventory_document, inventory_duplicates = _match_inventory(
        control_root, remote_keys
    )
    project_name = inventory_match.get("name") if inventory_match else None
    portfolio_match, portfolio_document, portfolio_duplicates = _match_portfolio(
        control_root, project_name
    )
    if inventory_match and inventory_match.get("duplicate_count", 0) > 1:
        findings.append(
            _finding(
                "inventory_identity_conflict",
                "blocking",
                "multiple Inventory rows match the current repository remote",
                inventory_document.get("path"),
            )
        )
    if portfolio_match and portfolio_match.get("duplicate_count", 0) > 1:
        findings.append(
            _finding(
                "portfolio_identity_conflict",
                "blocking",
                "multiple Portfolio rows match the current project",
                portfolio_document.get("path"),
            )
        )
    if inventory_match:
        summary_status = inventory_match.get("summary", {}).get("status")
        if summary_status != "present":
            findings.append(
                _finding(
                    "project_summary_missing"
                    if summary_status == "missing"
                    else "project_summary_not_declared",
                    "warning",
                    "Inventory project summary is not available at its canonical path",
                    inventory_match.get("summary", {}).get("path")
                    or inventory_document.get("path"),
                )
            )

    if not inventory_match:
        findings.append(
            _finding(
                "project_unmanaged",
                "warning",
                "current repository remote is not recorded in Inventory",
                inventory_document.get("path"),
            )
        )
        management_state = "UNMANAGED"
    elif not portfolio_match:
        management_state = "INVENTORY_ONLY"
    else:
        state = str(portfolio_match.get("state") or "").strip().upper()
        management_state = state if state in PORTFOLIO_STATES else "PORTFOLIO_STATE_UNKNOWN"
        if state not in PORTFOLIO_STATES:
            findings.append(
                _finding(
                    "portfolio_state_unknown",
                    "blocking",
                    f"Portfolio state is not a v1 state: {state or '<empty>'}",
                    portfolio_document.get("path"),
                )
            )

    project = {
        "name": project_name,
        "remote_keys": remote_keys,
        "management_state": management_state,
        "inventory": inventory_match
        or {
            "present": False,
            "document": inventory_document,
        },
        "portfolio": portfolio_match
        or {
            "present": False,
            "document": portfolio_document,
        },
    }
    management_documents = {
        "inventory": inventory_document,
        "portfolio": portfolio_document,
        "inventory_duplicates": inventory_duplicates,
        "portfolio_duplicates": portfolio_duplicates,
    }
    return project, findings, management_documents


def _base_payload(mode: str, config: ConfigResult, discovery: dict[str, Any]) -> dict[str, Any]:
    environment_id = config.config.environment_id if config.config else None
    return {
        "mode": mode,
        "ok": discovery.get("status") == "found",
        "environment": {
            "id": environment_id,
            "config_path": str(config.path),
            "config_status": "valid"
            if config.valid is True
            else "invalid"
            if config.valid is False
            else "missing",
        },
        "config": _config_summary(config),
        "control_repository": {**discovery, "canonical_remote": CANONICAL_REMOTE},
        "current_repository": None,
        "documents": {},
        "project": None,
        "findings": [],
        "available_next_modes": [],
    }


def build_status(
    *,
    repo_path: Optional[str | Path] = None,
    config_path: Optional[str | Path] = None,
    control_repo: Optional[str | Path] = None,
    scan_roots: Optional[Sequence[str | Path]] = None,
    max_scan_depth: Optional[int] = None,
) -> dict[str, Any]:
    """Build the v1 status contract without writing any file or Git state."""

    config = load_config(config_path)
    discovery = discover_control(
        explicit_path=control_repo,
        config_result=config,
        scan_roots=scan_roots,
        max_scan_depth=max_scan_depth,
    )
    payload = _base_payload("status", config, discovery)
    findings: list[dict[str, Any]] = payload["findings"]
    requested_repo = _resolve_path(repo_path or Path.cwd())
    initial_current_git = inspect_git_repository(requested_repo)
    payload["current_repository"] = initial_current_git
    if initial_current_git.get("is_git"):
        initial_root = Path(initial_current_git["path"])
        initial_documents = inspect_business_documents(initial_root)
        payload["documents"] = initial_documents
        payload["current_repository"]["consistency"] = _compare_base_commit(
            initial_root,
            initial_documents["current"].get("fields", {}).get("Base commit"),
            initial_current_git.get("head"),
        )
    if config.valid is False:
        findings.append(
            _finding(
                "config_invalid",
                "warning",
                "configuration is invalid; only safe explicit or scan inputs can be used",
                str(config.path),
            )
        )

    if discovery.get("status") != "found":
        status = discovery.get("status")
        code = {
            "ambiguous": "control_repository_ambiguous",
            "missing": "control_repository_not_found",
        }.get(status, "control_repository_blocked")
        findings.append(
            _finding(
                code,
                "blocking",
                f"control repository discovery stopped with status {status}",
            )
        )
        payload["available_next_modes"] = ["configure"] if status != "ambiguous" else ["configure"]
        return payload

    control_root = Path(discovery["path"])
    control_git = inspect_git_repository(control_root)
    payload["control_repository"] = {
        **discovery,
        "canonical_remote": CANONICAL_REMOTE,
        "git": control_git,
    }
    control_docs = _control_document_summary(control_root)
    payload["control_repository"]["documents"] = control_docs
    if control_docs["inventory"]["status"] != "present":
        findings.append(
            _finding(
                "inventory_missing",
                "blocking",
                "control repository is missing INVENTORY.md",
                control_docs["inventory"]["path"],
            )
        )
    if control_docs["portfolio"]["status"] != "present":
        findings.append(
            _finding(
                "portfolio_missing",
                "blocking",
                "control repository is missing PROJECTS.md",
                control_docs["portfolio"]["path"],
            )
        )

    current_git = initial_current_git
    payload["current_repository"] = current_git
    if not current_git.get("is_git"):
        findings.append(
            _finding(
                "current_repository_not_git",
                "blocking",
                "current path is not inside a Git worktree",
                current_git.get("path"),
            )
        )
        payload["available_next_modes"] = ["status", "configure"]
        return _finalize(payload)

    current_root = Path(current_git["path"])
    is_business_repository = current_root != control_root
    if is_business_repository:
        business_documents = inspect_business_documents(current_root)
        current_doc = business_documents["current"]
        fields = current_doc.get("fields", {})
        consistency = _compare_base_commit(
            current_root,
            fields.get("Base commit"),
            current_git.get("head"),
        )
    else:
        business_documents = {
            "current": {
                "path": str(current_root / ".agent" / "CURRENT.md"),
                "status": "not_applicable",
                "fields": {},
                "resume": None,
            },
            "relay": inspect_relay_document(current_root),
            "agents": inspect_agents_pointer(current_root),
        }
        current_doc = business_documents["current"]
        fields = {}
        consistency = {
            "relation": "not_applicable",
            "base": None,
            "head": current_git.get("head"),
        }
    payload["documents"] = business_documents
    payload["current_repository"]["consistency"] = consistency

    if not is_business_repository:
        payload["project"] = {
            "name": "project-control",
            "management_state": "CONTROL_REPOSITORY",
            "remote_keys": current_git.get("remote_keys", []),
        }
    else:
        project, management_findings, management_documents = _management_for_repo(
            current_git, control_root
        )
        payload["project"] = project
        payload["management_documents"] = management_documents
        findings.extend(management_findings)

    if current_git.get("worktree") == "DIRTY":
        findings.append(
            _finding(
                "dirty_worktree",
                "warning",
                "current repository has uncommitted or untracked changes",
                current_git.get("path"),
            )
        )
    if is_business_repository and control_git.get("worktree") == "DIRTY":
        findings.append(
            _finding(
                "control_dirty_worktree",
                "warning",
                "control repository has uncommitted or untracked changes",
                control_git.get("path"),
            )
        )

    if is_business_repository:
        if current_doc.get("status") != "present":
            findings.append(
                _finding(
                    "current_missing",
                    "warning",
                    "business repository is missing .agent/CURRENT.md",
                    current_doc.get("path"),
                )
            )
        if business_documents["relay"].get("status") != "present":
            findings.append(
                _finding(
                    "relay_missing",
                    "warning",
                    "business repository is missing .agent/RELAY.md",
                    business_documents["relay"].get("path"),
                )
            )
        if not business_documents["agents"].get("pointer"):
            findings.append(
                _finding(
                    "agents_pointer_missing",
                    "warning",
                    "AGENTS.md does not contain the minimal .agent/RELAY.md pointer",
                    business_documents["agents"].get("path"),
                )
            )

        relation = consistency["relation"]
        if relation == "missing":
            findings.append(
                _finding(
                    "current_base_missing",
                    "warning",
                    "CURRENT does not contain a usable Base commit",
                    current_doc.get("path"),
                )
            )
        elif relation != "aligned":
            severity = "blocking" if relation in {"invalid_base", "diverged"} else "warning"
            findings.append(
                _finding(
                    "current_base_stale",
                    severity,
                    f"CURRENT Base commit is {relation} relative to HEAD; inspect history and diff first",
                    current_doc.get("path"),
                )
            )
            if relation == "diverged":
                findings.append(
                    _finding(
                        "current_base_conflict",
                        "blocking",
                        "CURRENT Base commit and HEAD are on different histories",
                        current_doc.get("path"),
                    )
                )

        declared_worktree = str(fields.get("Working tree", "")).upper()
        actual_worktree = current_git.get("worktree")
        if declared_worktree in {"CLEAN", "DIRTY"} and actual_worktree in {"CLEAN", "DIRTY"}:
            if declared_worktree != actual_worktree:
                findings.append(
                    _finding(
                        "current_worktree_declaration_conflict",
                        "blocking",
                        f"CURRENT says {declared_worktree}, Git reports {actual_worktree}",
                        current_doc.get("path"),
                    )
                )

        declared_branch = fields.get("Branch")
        if declared_branch and not _is_placeholder(declared_branch):
            if declared_branch != current_git.get("branch"):
                findings.append(
                    _finding(
                        "current_branch_declaration_conflict",
                        "blocking",
                        f"CURRENT says branch {declared_branch}, Git reports {current_git.get('branch')}",
                        current_doc.get("path"),
                    )
                )

    if discovery.get("rejected"):
        findings.append(
            _finding(
                "control_discovery_fallback",
                "warning",
                "one or more explicit/configured control paths were rejected before discovery succeeded",
            )
        )

    management_state = payload.get("project", {}).get("management_state")
    relay_documents_complete = bool(
        current_doc.get("status") == "present"
        and business_documents["relay"].get("status") == "present"
        and business_documents["agents"].get("pointer")
    )
    if current_root == control_root:
        payload["available_next_modes"] = ["portfolio", "status"]
    elif management_state in {"UNMANAGED", "INVENTORY_ONLY"}:
        payload["available_next_modes"] = ["onboard", "resume", "portfolio", "status"]
    elif not relay_documents_complete:
        payload["available_next_modes"] = [
            "onboard",
            "resume",
            "checkpoint",
            "transfer",
            "portfolio",
            "status",
        ]
    else:
        payload["available_next_modes"] = [
            "resume",
            "checkpoint",
            "transfer",
            "portfolio",
            "status",
        ]
    return _finalize(payload)


def build_resume(**kwargs: Any) -> dict[str, Any]:
    """Add the read-only Base/HEAD inspection needed before following Resume."""

    payload = build_status(**kwargs)
    payload["mode"] = "resume"
    resume: dict[str, Any] = {
        "pointer": None,
        "inspection_required": False,
        "inspection_completed": False,
        "intermediate_commits": [],
        "diff_stat": [],
    }
    current_documents = payload.get("documents", {})
    current_doc = current_documents.get("current", {})
    resume["pointer"] = current_doc.get("resume")
    consistency = payload.get("current_repository", {}).get("consistency", {})
    relation = consistency.get("relation")
    if relation in {"ahead", "behind", "diverged", "invalid_base"}:
        resume["inspection_required"] = True
        root = Path(payload["current_repository"]["path"])
        base = consistency.get("resolved_base") or consistency.get("base")
        head = consistency.get("head")
        if base and head and relation not in {"missing", "invalid_base", "unavailable"}:
            commit_range = f"{head}..{base}" if relation == "behind" else f"{base}..{head}"
            log_result = run_git(root, "log", "--oneline", "--decorate", commit_range)
            diff_result = run_git(root, "diff", "--stat", commit_range)
            if log_result.returncode == 0:
                resume["intermediate_commits"] = log_result.stdout.splitlines()
            if diff_result.returncode == 0:
                resume["diff_stat"] = diff_result.stdout.splitlines()
            resume["inspection_completed"] = (
                log_result.returncode == 0 and diff_result.returncode == 0
            )
        if not resume["inspection_completed"]:
            payload["findings"].append(
                _finding(
                    "resume_inspection_failed",
                    "blocking",
                    "Base/HEAD history and diff inspection did not complete",
                    payload.get("current_repository", {}).get("path"),
                )
            )
    if relation == "behind":
        payload["findings"].append(
            _finding(
                "resume_checkout_behind_base",
                "blocking",
                "current HEAD is behind the Base commit recorded by CURRENT; synchronize or select the intended checkout before resuming",
                current_doc.get("path"),
            )
        )
    resume["can_follow_resume"] = bool(
        resume["pointer"]
        and relation in {"aligned", "ahead"}
        and payload.get("current_repository", {}).get("worktree") == "CLEAN"
        and (relation == "aligned" or resume["inspection_completed"])
    )
    if not resume["pointer"] and current_doc.get("status") != "not_applicable":
        payload["findings"].append(
            _finding(
                "resume_pointer_missing",
                "warning",
                "CURRENT has no Resume section to follow",
                current_doc.get("path"),
            )
        )
    payload["resume"] = resume
    return _finalize(payload)


def build_portfolio(
    *,
    config_path: Optional[str | Path] = None,
    control_repo: Optional[str | Path] = None,
    scan_roots: Optional[Sequence[str | Path]] = None,
    max_scan_depth: Optional[int] = None,
) -> dict[str, Any]:
    """Summarize PROJECTS.md only; do not scan business repositories."""

    config = load_config(config_path)
    discovery = discover_control(
        explicit_path=control_repo,
        config_result=config,
        scan_roots=scan_roots,
        max_scan_depth=max_scan_depth,
    )
    payload = _base_payload("portfolio", config, discovery)
    findings: list[dict[str, Any]] = payload["findings"]
    if config.valid is False:
        findings.append(
            _finding(
                "config_invalid",
                "warning",
                "configuration is invalid; only safe explicit or scan inputs can be used",
                str(config.path),
            )
        )
    if discovery.get("status") != "found":
        findings.append(
            _finding(
                "control_repository_not_available",
                "blocking",
                "portfolio summary stopped because the control repository is not uniquely discoverable",
            )
        )
        payload["available_next_modes"] = ["configure"]
        return _finalize(payload)

    root = Path(discovery["path"])
    text = _read_text(root / "PROJECTS.md")
    if text is None:
        findings.append(
            _finding("portfolio_missing", "blocking", "PROJECTS.md is missing", str(root / "PROJECTS.md"))
        )
        payload["available_next_modes"] = ["configure"]
        return _finalize(payload)

    rows = [
        row
        for table in markdown_tables(text)
        for row in table
        if _cell(row, "project") and _cell(row, "state")
    ]
    entries: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    stale_prompts: list[dict[str, Any]] = []
    prompt_pattern = re.compile(r"待核对|待确认|陈旧|STALE|stale|unknown", re.IGNORECASE)
    for row in rows:
        state = _cell(row, "state").upper()
        entry = {
            "project": _cell(row, "project"),
            "state": state,
            "environment": _cell(row, "environment"),
            "current": _cell(row, "current"),
            "resume": _cell(row, "resume"),
            "notes": _cell(row, "notes"),
        }
        entries.append(entry)
        counts[state] = counts.get(state, 0) + 1
        prompts = {
            key: value
            for key, value in entry.items()
            if key in {"current", "resume", "notes"}
            and value
            and prompt_pattern.search(value)
        }
        if prompts:
            stale_prompts.append({"project": entry["project"], "fields": prompts})
    if any(state not in PORTFOLIO_STATES for state in counts):
        findings.append(
            _finding(
                "portfolio_state_unknown",
                "blocking",
                "PROJECTS.md contains a state outside the v1 Portfolio state set",
                str(root / "PROJECTS.md"),
            )
        )
    payload["portfolio"] = {
        "path": str(root / "PROJECTS.md"),
        "entry_count": len(entries),
        "entries": entries,
        "counts": counts,
        "stale_prompts": stale_prompts,
        "business_repository_scan": "not_performed",
    }
    payload["available_next_modes"] = ["status", "resume", "checkpoint", "transfer"]
    return _finalize(payload)


def format_human(payload: Mapping[str, Any]) -> str:
    """Render a compact human-readable view of the JSON contract."""

    lines = [f"Repo Relay v1 {payload.get('mode', 'status')}"]
    environment = payload.get("environment", {})
    lines.append(
        f"Environment: {environment.get('id') or 'UNKNOWN'} "
        f"(config {environment.get('config_status')})"
    )
    control = payload.get("control_repository", {})
    lines.append(
        f"Control repository: {control.get('path') or 'NOT FOUND'} "
        f"[{control.get('status', 'unknown')}]"
    )
    current = payload.get("current_repository")
    if current:
        lines.append(
            f"Current repository: {current.get('path')} "
            f"branch={current.get('branch') or 'UNKNOWN'} "
            f"HEAD={current.get('head') or 'UNKNOWN'} "
            f"worktree={current.get('worktree', 'UNKNOWN')}"
        )
    project = payload.get("project")
    if project:
        lines.append(
            f"Management: {project.get('management_state', 'UNKNOWN')} "
            f"project={project.get('name') or 'UNKNOWN'}"
        )
    documents = payload.get("documents")
    if documents:
        lines.append(
            "Pointers: "
            f"CURRENT={documents.get('current', {}).get('status')} "
            f"RELAY={documents.get('relay', {}).get('status')} "
            f"AGENTS={documents.get('agents', {}).get('status')}"
        )
    portfolio = payload.get("portfolio")
    if portfolio:
        lines.append(
            f"Portfolio: {portfolio.get('entry_count', 0)} entries "
            f"counts={portfolio.get('counts', {})}"
        )
    findings = payload.get("findings", [])
    lines.append(f"Findings: {len(findings)}")
    for finding in findings:
        lines.append(
            f"- [{finding.get('severity', 'info').upper()}] "
            f"{finding.get('code')}: {finding.get('message')}"
        )
    next_modes = payload.get("available_next_modes", [])
    lines.append("Next modes: " + (", ".join(next_modes) if next_modes else "none"))
    return "\n".join(lines)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode",
        nargs="?",
        default="status",
        choices=("status", "resume", "portfolio"),
        help="read-only discovery mode (default: status)",
    )
    parser.add_argument("--repo", dest="repo_path", help="current repository or subdirectory")
    parser.add_argument("--control-repo", help="explicit control repository path")
    parser.add_argument("--config", dest="config_path", help="explicit config.json path")
    parser.add_argument(
        "--scan-root",
        action="append",
        dest="scan_roots",
        help="bounded scan root; may be repeated",
    )
    parser.add_argument("--max-scan-depth", type=int)
    parser.add_argument("--json", action="store_true", help="emit the machine-readable contract")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parser().parse_args(argv)
    common = {
        "config_path": args.config_path,
        "control_repo": args.control_repo,
        "scan_roots": args.scan_roots,
        "max_scan_depth": args.max_scan_depth,
    }
    if args.mode == "portfolio":
        payload = build_portfolio(**common)
    elif args.mode == "resume":
        payload = build_resume(repo_path=args.repo_path, **common)
    else:
        payload = build_status(repo_path=args.repo_path, **common)
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(format_human(payload))
    return 0 if payload.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
