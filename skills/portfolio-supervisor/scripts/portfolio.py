#!/usr/bin/env python3
"""Read-only portfolio scan, validation, and reporting for Project Control v0.3.

The command never writes to a business repository, GitHub, or a DSH database.
It reads PROJECTS.md, INVENTORY.md, projects/*.md, local Git checkouts, and each
business repository's .agent/CURRENT.md, then emits one evidence-backed snapshot.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Sequence

# Read-only skill CLIs must not leave bytecode caches in the repository, and
# any Python child process started from here inherits the same setting.
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

HERE = Path(__file__).resolve()


def _resolve_code_root() -> Path:
    """Find the Project Control code root explicitly; never guess from the process working directory."""
    configured = os.environ.get("PROJECT_CONTROL_CODE_ROOT")
    candidate = Path(configured).expanduser() if configured else HERE.parents[3]
    required = (
        "skills/repo-relay/scripts/discover.py",
        "schemas/portfolio-snapshot.schema.json",
        "policies/superagent.json",
    )
    missing = [name for name in required if not (candidate / name).is_file()]
    if missing:
        source = "PROJECT_CONTROL_CODE_ROOT" if configured else "the installed skill layout"
        raise RuntimeError(
            f"Project Control code root {candidate} from {source} is invalid; "
            f"missing {', '.join(missing)}. Set PROJECT_CONTROL_CODE_ROOT to a read-only Project Control worktree."
        )
    return candidate.resolve()


REPO_ROOT = _resolve_code_root()
DISCOVER_PATH = REPO_ROOT / "skills/repo-relay/scripts/discover.py"
SCHEMA_PATH = REPO_ROOT / "schemas/portfolio-snapshot.schema.json"
POLICY_PATH = REPO_ROOT / "policies/superagent.json"
ACTIONS = ("read", "write", "pr", "merge", "memory_write")

PORTFOLIO_STATES = {"ACTIVE", "WAITING", "BLOCKED", "PAUSED", "SYNC_REQUIRED", "DONE"}
SYNC_STATES = {"CLEAN", "REQUIRED", "STALE"}
VERIFICATION_LEVELS = ["NOT_ACCESSIBLE", "UNKNOWN", "CONFLICT", "STALE", "VERIFIED"]


def _load_discover():
    spec = importlib.util.spec_from_file_location("repo_relay_discover", DISCOVER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load Repo Relay helper at {DISCOVER_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


discover = _load_discover()


class PortfolioError(RuntimeError):
    """A portfolio scan could not establish a trustworthy control repository."""


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _finding(code: str, severity: str, message: str, path: str | None = None) -> dict[str, Any]:
    return {"code": code, "severity": severity, "message": message, "path": path}


def _table_rows(text: str, *, require_state: bool = False) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for table in discover.markdown_tables(text):
        for row in table:
            if not discover._cell(row, "project"):
                continue
            if require_state and not discover._cell(row, "state"):
                continue
            rows.append(row)
    return rows


def _project_record_path(control: Path, inventory: dict[str, str] | None, project_id: str) -> Path | None:
    if inventory:
        summary = discover._cell(inventory, "summary")
        link = discover._link_target(summary) if summary else None
        if link and not link.startswith("http"):
            candidate = (control / link).resolve()
            if candidate.exists():
                return candidate
    fallback = control / "projects" / f"{project_id}.md"
    return fallback if fallback.exists() else None


def _sections(text: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        if line.startswith("### "):
            current = line[4:].strip()
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)
    if not sections:
        match = re.search(r"^## Local discovery\s*$(.*?)(?=^## |\Z)", text, re.MULTILINE | re.DOTALL)
        if match:
            sections["Local discovery"] = [match.group(1).strip()]
    return {name: "\n".join(lines) for name, lines in sections.items()}


def _first_path(body: str) -> str | None:
    for raw in body.splitlines():
        line = raw.strip().strip("`")
        if line.startswith("/"):
            return line
        match = re.match(r"^([A-Za-z]:\\[^\n]+?)(?:\s+\(|$)", raw.strip())
        if match:
            return match.group(1).strip()
    return None


def _recorded_field(body: str, label: str) -> str | None:
    match = re.search(rf"{re.escape(label)}:\s*([^；;\n]+)", body)
    return match.group(1).strip() if match else None


def _recorded_head(body: str) -> str | None:
    match = re.search(r"local HEAD:\s*`([0-9a-fA-F]{7,40})`", body)
    return match.group(1) if match else None


def _select_workspace(sections: dict[str, str], environment: str) -> tuple[str | None, str | None, str | None]:
    chosen: str | None = None
    body: str | None = None
    for name in sections:
        if name.casefold().startswith(environment.casefold()):
            chosen, body = name, sections[name]
            break
    if body is None and "Local discovery" in sections:
        candidate = _first_path(sections["Local discovery"])
        mac_like = environment.casefold().startswith(("mac", "macbook"))
        windows_like = environment.casefold().startswith("windows")
        if candidate and ((mac_like and candidate.startswith("/")) or (windows_like and re.match(r"^[A-Za-z]:\\", candidate))):
            chosen, body = "Local discovery", sections["Local discovery"]
    path = _first_path(body) if body is not None else None
    other = None
    for name, candidate in sections.items():
        if name == chosen:
            continue
        other_path = _first_path(candidate)
        if other_path:
            other = f"{name}: {other_path}"
            break
    if body is None:
        return None, None, other
    return chosen, path, other


def _canonical_repository(inventory: dict[str, str] | None, project_text: str) -> str | None:
    if inventory:
        cell = discover._cell(inventory, "github")
        link = discover._link_target(cell) if cell else None
        if link and link.startswith("http"):
            return link
    match = re.search(r"^Repository:\s*(\S+)", project_text, re.MULTILINE)
    return match.group(1) if match else None


def _inventory_for(rows: list[dict[str, str]], project_id: str) -> dict[str, str] | None:
    wanted = project_id.casefold()
    for row in rows:
        if discover._cell(row, "project").casefold() == wanted:
            return row
    for row in rows:
        if wanted in discover._cell(row, "project").casefold():
            return row
    return None


def _inspect_workspace(path: Path) -> dict[str, Any]:
    git = discover.inspect_git_repository(path)
    return {
        "is_git": bool(git.get("is_git")),
        "branch": git.get("branch"),
        "head": git.get("head"),
        "worktree": git.get("worktree", "UNKNOWN"),
        "changes": len(git.get("changes") or []),
    }


def _inspect_current(path: Path) -> dict[str, Any]:
    document = discover.inspect_current_document(path)
    fields = document.get("fields") or {}
    state = fields.get("State")
    return {
        "status": document.get("status", "UNKNOWN"),
        "path": str(path / ".agent/CURRENT.md"),
        "state": state,
        "state_known": state is not None,
        "base_commit": fields.get("Base commit"),
        "resume": document.get("resume"),
        "sync": fields.get("Sync"),
    }


def _verification_status(levels: Iterable[str]) -> str:
    present = set(levels)
    for level in VERIFICATION_LEVELS:
        if level in present:
            return level
    return "VERIFIED"


def _project_snapshot(
    control: Path,
    row: dict[str, str],
    inventory_rows: list[dict[str, str]],
    environment: str,
    generated_at: str,
) -> dict[str, Any]:
    project_id = discover._cell(row, "project")
    portfolio_state = discover._cell(row, "state").upper()
    portfolio_state_valid = portfolio_state in PORTFOLIO_STATES
    inventory = _inventory_for(inventory_rows, project_id)
    discovery_state = discover._cell(inventory, "discovery").upper() if inventory else "UNKNOWN"
    record_path = _project_record_path(control, inventory, project_id)
    project_text = record_path.read_text(encoding="utf-8") if record_path else ""
    sections = _sections(project_text)
    section_name, recorded_path, other_environment = _select_workspace(sections, environment)
    section_body = sections.get(section_name, "") if section_name else ""
    findings: list[dict[str, Any]] = []

    if not portfolio_state_valid:
        findings.append(
            _finding(
                "portfolio_state_invalid",
                "blocking",
                f"Portfolio State {portfolio_state or '<empty>'} is not one of {sorted(PORTFOLIO_STATES)}",
                str(control / "PROJECTS.md"),
            )
        )

    workspace: dict[str, Any] = {
        "path": recorded_path,
        "access": "UNKNOWN",
        "branch": None,
        "head": None,
        "worktree": "UNKNOWN",
        "changes": 0,
        "recorded_head": _recorded_head(section_body),
        "recorded_branch": _recorded_field(section_body, "branch"),
    }
    current: dict[str, Any] = {
        "status": "UNKNOWN",
        "path": None,
        "state": None,
        "state_known": False,
        "base_commit": None,
        "resume": None,
        "sync": None,
        "sync_valid": False,
    }
    levels: list[str] = []

    if recorded_path:
        path = Path(recorded_path)
        if not path.exists():
            workspace["access"] = "NOT_ACCESSIBLE"
            levels.append("NOT_ACCESSIBLE")
            findings.append(
                _finding(
                    "workspace_missing",
                    "warning",
                    f"recorded {environment} workspace does not exist on this host",
                    str(path),
                )
            )
        else:
            inspection = _inspect_workspace(path)
            workspace.update(
                access="ACCESSIBLE",
                branch=inspection["branch"],
                head=inspection["head"],
                worktree=inspection["worktree"],
                changes=inspection["changes"],
            )
            if not inspection["is_git"]:
                levels.append("UNKNOWN")
                findings.append(_finding("workspace_not_git", "warning", "recorded workspace is not a Git checkout", str(path)))
            else:
                current = _inspect_current(path)
                current["sync_valid"] = bool(current["sync"] and current["sync"].strip().upper() in SYNC_STATES)
                if current["status"] == "present" and current["sync"] and not current["sync_valid"]:
                    findings.append(
                        _finding(
                            "current_sync_unmapped",
                            "warning",
                            f"CURRENT Sync {current['sync']!r} is outside {sorted(SYNC_STATES)}; it is recorded as UNKNOWN, not translated",
                            current["path"],
                        )
                    )
                if current["status"] != "present":
                    levels.append("STALE")
                    findings.append(
                        _finding(
                            "current_missing",
                            "warning",
                            "business repository has no .agent/CURRENT.md",
                            current["path"],
                        )
                    )
                else:
                    base = current["base_commit"]
                    head = workspace["head"]
                    if base and head and not (head.startswith(base) or base.startswith(head)):
                        levels.append("STALE")
                        findings.append(
                            _finding(
                                "base_head_mismatch",
                                "warning",
                                f"CURRENT Base commit {base} does not match Git HEAD {head[:12]}",
                                current["path"],
                            )
                        )
                    if current["state"] and current["state"].upper() != portfolio_state:
                        levels.append("CONFLICT")
                        findings.append(
                            _finding(
                                "portfolio_current_state_mismatch",
                                "warning",
                                f"Portfolio state {portfolio_state} differs from CURRENT state {current['state'].upper()}",
                                current["path"],
                            )
                        )
                    if current["state"] and current["state"].upper() not in PORTFOLIO_STATES:
                        levels.append("CONFLICT")
                        findings.append(
                            _finding(
                                "current_state_unmapped",
                                "warning",
                                f"CURRENT state {current['state']} is outside the Portfolio vocabulary; keep it distinct, do not translate it",
                                current["path"],
                            )
                        )

                recorded = workspace["recorded_head"]
                head = workspace["head"]
                if head and recorded and not (head.startswith(recorded) or recorded.startswith(head)):
                    levels.append("STALE")
                    findings.append(
                        _finding(
                            "recorded_head_mismatch",
                            "warning",
                            f"Project Control records local HEAD {recorded[:12]} but actual HEAD is {head[:12]}",
                            str(record_path) if record_path else None,
                        )
                    )
                if workspace["worktree"] == "DIRTY":
                    findings.append(
                        _finding(
                            "worktree_dirty",
                            "info",
                            f"working tree has {workspace['changes']} changed entries",
                            str(path),
                        )
                    )
    elif other_environment:
        workspace["access"] = "NOT_ACCESSIBLE"
        levels.append("NOT_ACCESSIBLE")
        findings.append(
            _finding(
                "environment_not_accessible",
                "warning",
                f"only another environment is recorded ({other_environment}); this host cannot verify it",
                str(record_path) if record_path else None,
            )
        )
    else:
        levels.append("UNKNOWN")
        findings.append(
            _finding(
                "workspace_unknown",
                "warning",
                f"no {environment} workspace or other environment path is recorded",
                str(record_path) if record_path else None,
            )
        )

    if not portfolio_state_valid:
        levels.append("CONFLICT")
    if not record_path:
        findings.append(
            _finding(
                "project_record_missing",
                "warning",
                "no projects/<id>.md record is linked from INVENTORY.md",
                str(control / "projects"),
            )
        )

    verification = {
        "status": _verification_status(levels),
        "checked_at": generated_at,
        "evidence": [
            {"source": str(control / "PROJECTS.md"), "kind": "portfolio_state", "path": str(control / "PROJECTS.md"), "value": None},
            {"source": str(control / "INVENTORY.md"), "kind": "inventory", "path": str(control / "INVENTORY.md"), "value": None},
            {"source": str(record_path) if record_path else "projects/<missing>.md", "kind": "local_discovery", "path": str(record_path) if record_path else None, "value": None},
            {"source": "git", "kind": "branch/head/worktree", "path": recorded_path, "value": None},
            {"source": ".agent/CURRENT.md", "kind": "base/resume/sync", "path": current["path"], "value": None},
        ],
        "findings": findings,
    }

    return {
        "project_id": project_id,
        "canonical_repository": _canonical_repository(inventory, project_text),
        "project_record": str(record_path) if record_path else None,
        "environment": {
            "id": environment,
            "workspace_path": recorded_path,
            "access": workspace["access"],
            "other_environment": other_environment,
        },
        "states": {
            "portfolio": portfolio_state,
            "portfolio_valid": portfolio_state_valid,
            "inventory": discovery_state,
            "repo_relay_sync": (current["sync"].strip().upper() if current["sync_valid"] else "UNKNOWN"),
            "github_issue": "UNKNOWN",
            "dsh_ticket": "UNKNOWN",
        },
        "portfolio": {
            "environment": discover._cell(row, "environment"),
            "current": discover._cell(row, "current"),
            "resume": discover._cell(row, "resume"),
            "notes": discover._cell(row, "notes"),
        },
        "workspace": workspace,
        "current": current,
        "verification": verification,
        "dispatch": {
            "allowed": False,
            "mode": "LEVEL_0_READ_ONLY",
            "reason": "M1 only reads and reports; no branch, Issue, PR, memory write, or worker launch is authorized",
        },
    }


def build_snapshot(
    *,
    config_path: str | Path | None = None,
    control_repo: str | Path | None = None,
    environment: str | None = None,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Build a snapshot of the Portfolio or one requested project."""
    config = discover.load_config(config_path)
    discovery = discover.discover_control(explicit_path=control_repo, config_result=config)
    if discovery.get("status") != "found":
        raise PortfolioError(
            f"control repository is {discovery.get('status', 'missing')}; pass --control-repo or configure ~/.repo-relay/config.json"
        )
    control = Path(discovery["path"])
    settings = config.config
    environment_id = environment or (settings.environment_id if settings else None) or "MacBook-Air"
    projects_text = (control / "PROJECTS.md").read_text(encoding="utf-8")
    inventory_text = (control / "INVENTORY.md").read_text(encoding="utf-8")
    portfolio_rows = _table_rows(projects_text, require_state=True)
    if project_id is not None:
        wanted = project_id.casefold()
        portfolio_rows = [row for row in portfolio_rows if discover._cell(row, "project").casefold() == wanted]
    inventory_rows = _table_rows(inventory_text)
    generated_at = _now()
    projects = [
        _project_snapshot(control, row, inventory_rows, environment_id, generated_at)
        for row in portfolio_rows
    ]

    state_counts: dict[str, int] = {}
    verification_counts: dict[str, int] = {}
    for project in projects:
        state = project["states"]["portfolio"]
        state_counts[state] = state_counts.get(state, 0) + 1
        status = project["verification"]["status"]
        verification_counts[status] = verification_counts.get(status, 0) + 1

    control_git = discover.inspect_git_repository(control)
    control_label = (settings.control_remote if settings else None) or "github.com/ReedRodLiu/super-agent-desk-control"
    if not control_label.startswith("http"):
        control_label = "https://" + control_label
    return {
        "schema_version": "0.1.0",
        "generated_at": generated_at,
        "environment": {"id": environment_id, "host_role": "DSH host", "timezone": "Asia/Shanghai"},
        "control": {
            "repository": control_label,
            "path": str(control),
            "branch": control_git.get("branch"),
            "head": control_git.get("head"),
            "worktree": control_git.get("worktree", "UNKNOWN"),
        },
        "projects": projects,
        "summary": {
            "project_count": len(projects),
            "portfolio_state_counts": state_counts,
            "verification_counts": verification_counts,
            "dispatch_allowed": sum(1 for project in projects if project["dispatch"]["allowed"]),
        },
        "notes": [
            "M1 read-only snapshot: no branch, Issue, PR, memory write, or worker launch is authorized.",
            "GitHub Issue State and DSH Ticket State are not queried and remain UNKNOWN.",
            "A non-current environment is NOT_ACCESSIBLE; its Git state is never guessed.",
            "This file may contain absolute local paths; do not commit a generated snapshot without redaction.",
        ],
    }


def validate_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Validate schema shape and the M1 semantic invariants."""
    errors: list[str] = []
    warnings: list[str] = []
    schema_checked = False
    try:
        import jsonschema

        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(schema)
        for error in sorted(jsonschema.Draft202012Validator(schema).iter_errors(snapshot), key=lambda e: [str(part) for part in e.path]):
            errors.append(f"schema: {'/'.join(str(p) for p in error.path) or '<root>'}: {error.message}")
        schema_checked = True
    except ImportError:
        warnings.append("jsonschema is not installed; schema validation skipped")
    except Exception as error:  # noqa: BLE001 - report validation failure, do not hide it
        errors.append(f"schema: {error}")

    projects = snapshot.get("projects", [])
    if snapshot.get("summary", {}).get("project_count") != len(projects):
        errors.append("summary.project_count does not match projects length")
    ids: set[str] = set()
    for index, project in enumerate(projects):
        prefix = f"projects[{index}]"
        project_id = project.get("project_id")
        if not project_id:
            errors.append(f"{prefix}: project_id is empty")
        elif project_id in ids:
            errors.append(f"{prefix}: duplicate project_id {project_id}")
        ids.add(project_id)
        states = project.get("states", {})
        if not states.get("portfolio_valid") and states.get("portfolio") in PORTFOLIO_STATES:
            errors.append(f"{prefix}: portfolio_valid is false but portfolio state is valid")
        if states.get("portfolio_valid") and states.get("portfolio") not in PORTFOLIO_STATES:
            errors.append(f"{prefix}: portfolio_valid is true but state {states.get('portfolio')} is invalid")
        if states.get("portfolio") not in PORTFOLIO_STATES:
            errors.append(f"{prefix}: state {states.get('portfolio')} is not a Portfolio state")
        if project.get("dispatch", {}).get("allowed"):
            errors.append(f"{prefix}: dispatch.allowed must be false in M1")
        if project.get("verification", {}).get("status") not in VERIFICATION_LEVELS:
            errors.append(f"{prefix}: invalid verification status")
        if project.get("environment", {}).get("access") not in {"ACCESSIBLE", "NOT_ACCESSIBLE", "UNKNOWN"}:
            errors.append(f"{prefix}: invalid environment access")
        if project.get("current", {}).get("status") == "present" and not project["current"].get("path"):
            errors.append(f"{prefix}: CURRENT is present but path is empty")
        if project.get("verification", {}).get("status") == "NOT_ACCESSIBLE" and project.get("environment", {}).get("access") == "ACCESSIBLE":
            errors.append(f"{prefix}: NOT_ACCESSIBLE verification with ACCESSIBLE workspace")
        if not project.get("verification", {}).get("evidence"):
            errors.append(f"{prefix}: verification evidence is empty")

    if not projects:
        warnings.append("snapshot contains no Portfolio projects")
    if snapshot.get("control", {}).get("worktree") == "DIRTY":
        warnings.append("control repository is DIRTY; the snapshot still records that fact")
    return {"ok": not errors, "schema_checked": schema_checked, "errors": errors, "warnings": warnings}


def _md(value: Any) -> str:
    if value is None:
        return "—"
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_report(snapshot: dict[str, Any]) -> str:
    """Render a compact human-readable report from one snapshot."""
    control = snapshot["control"]
    summary = snapshot["summary"]
    lines = [
        "# Portfolio Supervisor — 只读快照报告",
        "",
        f"生成时间：`{snapshot['generated_at']}`  ",
        f"环境：`{snapshot['environment']['id']}`  ",
        f"控制仓库：`{control['repository']}` @ `{(control.get('head') or 'UNKNOWN')[:12]}`（{control.get('worktree', 'UNKNOWN')}）",
        "",
        "## 摘要",
        "",
        f"- 项目数：{summary['project_count']}",
        f"- Portfolio State：`{summary['portfolio_state_counts']}`",
        f"- 核验结论：`{summary['verification_counts']}`",
        f"- 允许派发任务：{summary['dispatch_allowed']}（M1 应为 0）",
        "",
        "## 逐项目",
        "",
        "| 项目 | Portfolio | Inventory | Repo Relay Sync | 核验 | 本机 HEAD | CURRENT Base | 主要发现 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for project in snapshot["projects"]:
        states = project["states"]
        workspace = project["workspace"]
        codes = ", ".join(finding["code"] for finding in project["verification"]["findings"]) or "—"
        lines.append(
            "| "
            + " | ".join(
                [
                    _md(project["project_id"]),
                    _md(states["portfolio"]),
                    _md(states["inventory"]),
                    _md(states["repo_relay_sync"]),
                    _md(project["verification"]["status"]),
                    f"`{_md((workspace.get('head') or '—')[:8])}`",
                    f"`{_md(project['current'].get('base_commit') or '—')}`",
                    _md(codes),
                ]
            )
            + " |"
        )
    lines += ["", "## 关键证据", ""]
    for project in snapshot["projects"]:
        if not project["verification"]["findings"]:
            continue
        lines += [f"### {project['project_id']} — {project['verification']['status']}", ""]
        env = project["environment"]
        lines.append(f"- 工作区：`{_md(env.get('workspace_path') or '未记录')}`（{env['access']}）")
        if env.get("other_environment"):
            lines.append(f"- 其他环境：`{_md(env['other_environment'])}`（未读取、未猜测）")
        for finding in project["verification"]["findings"]:
            lines.append(f"- `{finding['code']}`（{finding['severity']}）：{finding['message']}")
        lines.append("")
    lines += [
        "## 状态边界",
        "",
        "- `states.portfolio`：Portfolio State；只有六个合法值，`portfolio_valid` 表明原始值是否合法。",
        "- `states.inventory`：Inventory Discovery，不是 Portfolio State。",
        "- `states.repo_relay_sync`：业务仓库 CURRENT 的 Sync 字段。",
        "- `states.github_issue` / `states.dsh_ticket`：M1 未查询，保持 `UNKNOWN`。",
        "- `current.state`：业务仓库 CURRENT 自己的状态；不翻译成 Portfolio State。",
        "- `dispatch.allowed`：M1 全部为 `false`。",
        "",
        "> 本报告由本地真实数据生成，包含绝对路径；提交到 Git 前必须脱敏。",
    ]
    return "\n".join(lines) + "\n"


def _write_or_print(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _common_build_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", dest="config_path", help="explicit Repo Relay config.json")
    parser.add_argument("--control-repo", help="explicit Project Control checkout")
    parser.add_argument("--environment", help="environment id to read, default from config or MacBook-Air")


def _normalize_repository(value: str) -> str:
    repository = value.strip().rstrip("/")
    if repository.endswith(".git"):
        repository = repository[:-4]
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        repository = "https://github.com/" + repository
    return repository.casefold()


def load_policy() -> dict[str, Any]:
    """Load the small, deterministic M1 policy file."""
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    if policy.get("version") != 1:
        raise PortfolioError(f"unsupported policy version in {POLICY_PATH}")
    if not isinstance(policy.get("allowed_repositories"), list):
        raise PortfolioError(f"allowed_repositories must be a list in {POLICY_PATH}")
    if not isinstance(policy.get("actions"), dict):
        raise PortfolioError(f"actions must be an object in {POLICY_PATH}")
    return policy


def decide_admission(
    *,
    action: str,
    repository: str,
    project_id: str | None = None,
    config_path: str | Path | None = None,
    control_repo: str | Path | None = None,
    environment: str | None = None,
) -> dict[str, Any]:
    """Decide one action from the policy and real local facts.

    This is deliberately deny-by-default. M1 never authorizes a write, PR, merge
    or memory write, even when the repository is on the allow list.
    """
    policy = load_policy()
    normalized = _normalize_repository(repository)
    allowed_repositories = {_normalize_repository(item) for item in policy["allowed_repositories"]}
    reasons: list[str] = []
    checks: list[dict[str, Any]] = []

    repository_allowed = normalized in allowed_repositories
    checks.append({"check": "repository_allowed", "ok": repository_allowed, "value": repository})
    if not repository_allowed:
        reasons.append("REPOSITORY_NOT_ALLOWED")

    project = None
    if project_id:
        snapshot = build_snapshot(
            config_path=config_path,
            control_repo=control_repo,
            environment=environment,
        )
        project = next((item for item in snapshot["projects"] if item["project_id"].casefold() == project_id.casefold()), None)
        checks.append({"check": "project_found", "ok": project is not None, "value": project_id})
        if project is None:
            reasons.append("PROJECT_NOT_FOUND")
        else:
            checks.append(
                {
                    "check": "workspace_access",
                    "ok": project["environment"]["access"] == "ACCESSIBLE",
                    "value": project["environment"]["access"],
                }
            )
            checks.append(
                {
                    "check": "verification",
                    "ok": project["verification"]["status"] == "VERIFIED",
                    "value": project["verification"]["status"],
                }
            )
            if project["environment"]["access"] == "NOT_ACCESSIBLE":
                reasons.append("WORKSPACE_NOT_ACCESSIBLE")

    policy_action = policy["actions"].get(action, "deny")
    action_allowed = policy_action == "allow"
    checks.append({"check": "policy_action", "ok": action_allowed, "value": action})
    if not action_allowed:
        reasons.append(str(policy.get("deny_reason") or "ACTION_DENIED"))

    return {
        "allowed": not reasons,
        "action": action,
        "repository": repository,
        "project_id": project_id,
        "level": policy.get("level"),
        "policy_version": policy.get("version"),
        "reasons": reasons,
        "checks": checks,
    }


def _cmd_admit(args: argparse.Namespace) -> int:
    result = decide_admission(
        action=args.action,
        repository=args.repository,
        project_id=args.project_id,
        config_path=args.config_path,
        control_repo=args.control_repo,
        environment=args.environment,
    )
    if args.format == "text":
        print("ALLOW" if result["allowed"] else "DENY")
        print(f"action={result['action']} repository={result['repository']} level={result['level']}")
        for reason in result["reasons"]:
            print(f"reason: {reason}")
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["allowed"] else 2


def _cmd_scan(args: argparse.Namespace) -> int:
    snapshot = build_snapshot(
        config_path=args.config_path,
        control_repo=args.control_repo,
        environment=args.environment,
    )
    if args.format == "md":
        text = render_report(snapshot)
    else:
        text = json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n"
    _write_or_print(text, args.output)
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    if args.snapshot:
        snapshot = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
    else:
        snapshot = build_snapshot(
            config_path=args.config_path,
            control_repo=args.control_repo,
            environment=args.environment,
        )
    result = validate_snapshot(snapshot)
    if args.format == "text":
        print("OK" if result["ok"] else "FAILED")
        for warning in result["warnings"]:
            print(f"warning: {warning}")
        for error in result["errors"]:
            print(f"error: {error}")
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["ok"] else 2


def _cmd_report(args: argparse.Namespace) -> int:
    if args.snapshot:
        snapshot = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
    else:
        snapshot = build_snapshot(
            config_path=args.config_path,
            control_repo=args.control_repo,
            environment=args.environment,
        )
    _write_or_print(render_report(snapshot), args.output)
    return 0


def _cmd_project(args: argparse.Namespace) -> int:
    snapshot = build_snapshot(
        config_path=args.config_path,
        control_repo=args.control_repo,
        environment=args.environment,
        project_id=args.project_id,
    )
    project = next(iter(snapshot["projects"]), None)
    if project is None:
        print(f"project not found: {args.project_id}", file=sys.stderr)
        return 2
    if args.format == "md":
        print(f"## {project['project_id']}")
        print()
        print(f"- Portfolio: {project['states']['portfolio']}")
        print(f"- Verification: {project['verification']['status']}")
        print(f"- Workspace: {project['environment']['workspace_path'] or 'UNKNOWN'} ({project['environment']['access']})")
        print(f"- HEAD: {project['workspace'].get('head') or 'UNKNOWN'}")
        print(f"- CURRENT Base: {project['current'].get('base_commit') or 'UNKNOWN'}")
        for finding in project["verification"]["findings"]:
            print(f"- {finding['code']}: {finding['message']}")
    else:
        print(json.dumps(project, ensure_ascii=False, indent=2))
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portfolio",
        description="Read-only Project Control portfolio scan, validation, report and project view.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="build a snapshot from real local data")
    _common_build_args(scan)
    scan.add_argument("--format", choices=("json", "md"), default="json")
    scan.add_argument("--output", help="write to a file instead of stdout")
    scan.set_defaults(func=_cmd_scan)

    validate = subparsers.add_parser("validate", help="validate a snapshot against schema and M1 invariants")
    _common_build_args(validate)
    validate.add_argument("--snapshot", help="validate an existing snapshot instead of scanning")
    validate.add_argument("--format", choices=("json", "text"), default="json")
    validate.set_defaults(func=_cmd_validate)

    report = subparsers.add_parser("report", help="render a human-readable report")
    _common_build_args(report)
    report.add_argument("--snapshot", help="render an existing snapshot instead of scanning")
    report.add_argument("--output", help="write to a file instead of stdout")
    report.set_defaults(func=_cmd_report)

    project = subparsers.add_parser("project", help="show one project")
    _common_build_args(project)
    project.add_argument("project_id")
    project.add_argument("--format", choices=("json", "md"), default="json")
    project.set_defaults(func=_cmd_project)

    admit = subparsers.add_parser("admit", help="deterministic level-0 admission decision")
    _common_build_args(admit)
    admit.add_argument("--repository", required=True, help="canonical repository URL or owner/name")
    admit.add_argument("--action", required=True, choices=ACTIONS)
    admit.add_argument("--project", dest="project_id", help="optional Portfolio project id for access checks")
    admit.add_argument("--format", choices=("json", "text"), default="json")
    admit.set_defaults(func=_cmd_admit)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.func(args)
    except PortfolioError as error:
        print(f"portfolio: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"portfolio: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
