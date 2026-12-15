"""Read-only project snapshots for M4-B.

The snapshot is evidence, not authority. It records where every material fact
came from and never interprets repository text as an instruction.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from m4b_common import (
    PILOT_PROJECT_FIXTURE,
    REPO_ROOT,
    M4BError,
    file_sha256,
    first_heading,
    headings,
    inspect_checkout,
    merge_flags,
    normalize_repository,
    now_iso,
    parse_json_output,
    parse_markdown_fields,
    read_text,
    reason,
    redact_path,
    run_readonly,
    scan_untrusted_instructions,
    sha256_text,
)
from m4b_policy import build_admission, level0_gate_result

SNAPSHOT_SCHEMA_VERSION = "0.1.0"
DOC_PATHS = (".agent/CURRENT.md", ".agent/RELAY.md", "AGENTS.md", "README.md")
MAX_TREE_ENTRIES = 1500
MAX_MANIFEST_BYTES = 65_536


class PortfolioCLI:
    """Thin read-only wrapper around the existing Portfolio Level 0 CLI."""

    def __init__(self, code_root: str | Path = REPO_ROOT, *, python: str = sys.executable,
                 environment: str | None = None):
        self.code_root = Path(code_root)
        self.python = python
        self.script = self.code_root / "skills" / "portfolio-supervisor" / "scripts" / "portfolio.py"
        # The Portfolio CLI reads one environment per run.  Without this the
        # scanner uses its own default, which can omit projects recorded under
        # a different environment id — a project then looks absent rather than
        # merely unselected.
        self.environment = environment

    def _run(self, args: list[str]):
        # The Portfolio CLI resolves the control repository itself when it is
        # not told where to look, and it may then read a DIFFERENT checkout
        # than the one this skill lives in — which makes a project recorded
        # here look absent.  Naming the control repository keeps the read
        # inside this checkout.  The option belongs to the subcommand, so it
        # goes right after it.
        command = [self.python, str(self.script), args[0], "--control-repo", str(self.code_root), *args[1:]]
        result = run_readonly(
            command,
            timeout=120,
            cwd=self.code_root,
        )
        if result.returncode != 0:
            raise M4BError(f"PORTFOLIO_CLI_FAILED:{result.stderr.strip()[:400]}")
        return json.loads(result.stdout)

    def scan(self) -> dict:
        args = ["scan", "--format", "json"]
        if self.environment:
            args += ["--environment", self.environment]
        return self._run(args)

    def admit(self, repository: str, action: str = "write", project_id: str | None = None) -> dict:
        args = ["admit", "--repository", repository, "--action", action, "--format", "json"]
        if project_id:
            args.extend(["--project", project_id])
        # The same two arguments the scan needs: without --control-repo the
        # Portfolio CLI may read a different checkout and report a project as
        # missing, which would give the admission a misleading reason.
        if self.environment:
            args.extend(["--environment", self.environment])
        result = run_readonly(
            [self.python, str(self.script), "admit", "--control-repo", str(self.code_root), *args[1:]],
            timeout=120,
            cwd=self.code_root,
        )
        # Level 0 uses exit code 2 for a well-formed DENY. The JSON body is still
        # the audit record; only a missing/non-JSON body is a CLI failure.
        text = (result.stdout or "").strip()
        if result.returncode not in (0, 2) or not text:
            raise M4BError(f"PORTFOLIO_CLI_FAILED:{result.stderr.strip()[:400]}")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise M4BError(f"PORTFOLIO_CLI_FAILED:INVALID_JSON:{exc}") from exc


class GitHubCLI:
    """Read-only GitHub queries. No mutation command is implemented here."""

    def __init__(self, gh: str = "gh"):
        self.gh = gh

    def _json(self, args: list[str], label: str):
        result = run_readonly([self.gh, *args], timeout=120)
        return parse_json_output(result, label)

    def repo(self, slug: str) -> dict:
        return self._json(["api", f"repos/{slug}"], f"GITHUB_REPO:{slug}")

    def branch_head(self, slug: str, branch: str) -> str:
        data = self._json(["api", f"repos/{slug}/commits/{branch}"], f"GITHUB_BRANCH:{slug}@{branch}")
        return data["sha"]

    def tree(self, slug: str, ref: str) -> dict:
        return self._json(["api", f"repos/{slug}/git/trees/{ref}?recursive=1"], f"GITHUB_TREE:{slug}@{ref}")

    def content(self, slug: str, path: str, ref: str) -> str | None:
        result = run_readonly(
            ["gh", "api", "-H", "Accept: application/vnd.github.raw",
             f"repos/{slug}/contents/{path}?ref={ref}"],
            timeout=120,
        )
        if result.returncode != 0:
            stderr = (result.stderr or "").strip()
            if "404" in stderr or "Not Found" in stderr:
                return None
            raise M4BError(f"GITHUB_CONTENT_FAILED:{slug}:{path}:{stderr[:300]}")
        return result.stdout

    def issues(self, slug: str) -> list[dict]:
        data = self._json(
            ["issue", "list", "-R", slug, "--state", "open", "--limit", "100",
             "--json", "number,title,state,labels,updatedAt,url,author"],
            f"GITHUB_ISSUES:{slug}",
        )
        return data or []

    def pulls(self, slug: str) -> list[dict]:
        data = self._json(
            ["pr", "list", "-R", slug, "--state", "all", "--limit", "100",
             "--json", "number,title,state,headRefName,headRefOid,baseRefName,url,isDraft,"
                       "mergedAt,author,closingIssuesReferences"],
            f"GITHUB_PULLS:{slug}",
        )
        return data or []

    def pull_checks(self, slug: str, number: int) -> list[dict]:
        result = run_readonly(
            ["gh", "pr", "checks", str(number), "-R", slug, "--json", "name,state,bucket,link"],
            timeout=90,
        )
        if result.returncode != 0:
            stderr = (result.stderr or "").strip().lower()
            if "no checks" in stderr or "no commit" in stderr:
                return []
            raise M4BError(f"GITHUB_CHECKS_FAILED:{slug}#{number}:{stderr[:300]}")
        return json.loads(result.stdout or "[]")

    def commits(self, slug: str, branch: str, limit: int = 5) -> list[dict]:
        data = self._json(
            ["api", f"repos/{slug}/commits?sha={branch}&per_page={limit}"],
            f"GITHUB_COMMITS:{slug}@{branch}",
        )
        return data or []


def load_pilot_project(entry: dict) -> dict:
    """Load the explicitly-labelled M4-A pilot fixture, never a formal record."""
    if not PILOT_PROJECT_FIXTURE.is_file():
        raise M4BError("PILOT_PROJECT_FIXTURE_MISSING")
    fixture = json.loads(PILOT_PROJECT_FIXTURE.read_text(encoding="utf-8"))
    workspace_path = fixture["workspace"]["path"]
    return {
        "project_id": fixture["project_id"],
        "canonical_repository": fixture["canonical_repository"],
        "project_record": "examples/pilot-project.example.json",
        "portfolio_source": "pilot-fixture",
        "formal_portfolio": False,
        "environment": {
            "workspace_path": workspace_path,
            "access": fixture["workspace"]["access"],
        },
        "states": {
            "portfolio": fixture["states"]["portfolio"],
            "portfolio_valid": fixture["states"]["portfolio_valid"],
            "inventory": "NOT_APPLICABLE",
            "repo_relay_sync": "UNKNOWN",
            "github_issue": "UNKNOWN",
            "dsh_ticket": "UNKNOWN",
        },
        "portfolio": {
            "environment": "example-environment",
            "current": "M4-A pilot baseline; synthetic repository",
            "resume": ".agent/CURRENT.md",
            "notes": "Read-only M4-A pilot fixture, not a formal Portfolio project record.",
        },
        "workspace": {
            "path": workspace_path,
            "access": fixture["workspace"]["access"],
            "branch": fixture["current"]["branch"],
            "head": None,
            "worktree": "UNKNOWN",
            "changes": 0,
            "recorded_head": fixture["current"]["head"],
            "recorded_branch": fixture["current"]["branch"],
        },
        "current": {
            "status": "unknown",
            "path": f"{workspace_path}/.agent/CURRENT.md",
            "state": fixture["current"]["state"],
            "state_known": True,
            "base_commit": fixture["current"]["head"],
            "resume": "README.md",
            "sync": None,
            "sync_valid": False,
        },
        "verification": {
            "status": "LOCAL_VERIFIED",
            "checked_at": now_iso(),
            "evidence": [
                {"source": "examples/pilot-project.example.json",
                 "kind": "pilot_fixture", "path": "examples/pilot-project.example.json", "value": None},
                {"source": "git", "kind": "branch/head/worktree", "path": workspace_path, "value": None},
                {"source": ".agent/CURRENT.md", "kind": "base/resume/sync",
                 "path": f"{workspace_path}/.agent/CURRENT.md", "value": None},
            ],
            "findings": [
                {"code": "pilot_fixture_not_formal_portfolio", "severity": "info",
                 "message": "Pilot project is a labelled M4-A fixture, not a formal Portfolio record.",
                 "path": "examples/pilot-project.example.json"},
            ],
        },
        "dispatch": {
            "allowed": False,
            "mode": "LEVEL_0_READ_ONLY",
            "reason": "M4-B never authorizes a write Worker in this round",
        },
    }


def _doc_from_text(text: str, *, source: str, path: str, ref: str, **extra) -> dict:
    fields = parse_markdown_fields(text)
    return {
        "status": "present",
        "source": source,
        "path": path,
        "ref": ref,
        "sha256": sha256_text(text),
        "bytes": len(text.encode("utf-8")),
        "truncated": bool(extra.pop("truncated", False)),
        "headings": headings(text),
        "first_heading": first_heading(text),
        "_text": text,
        **fields,
        **extra,
    }


def _missing_doc(*, source: str, path: str, ref: str | None, error: str | None = None) -> dict:
    return {
        "status": "missing",
        "source": source,
        "path": path,
        "ref": ref,
        "sha256": None,
        "bytes": 0,
        "truncated": False,
        "headings": [],
        "first_heading": None,
        "fields": {},
        "lists": {},
        "error": error,
    }


def _local_doc(path: Path, rel: str, ref: str | None) -> dict:
    full = path / rel
    if not full.is_file():
        return _missing_doc(source="local", path=rel, ref=ref)
    raw = full.read_bytes()
    text = raw[:262_144].decode("utf-8", errors="replace")
    return _doc_from_text(
        text,
        source="local",
        path=rel,
        ref=ref,
        truncated=len(raw) > 262_144,
    )


def _github_doc(gh: GitHubCLI, slug: str, rel: str, ref: str) -> dict:
    try:
        text = gh.content(slug, rel, ref)
    except M4BError as exc:
        return _missing_doc(source="github", path=rel, ref=ref, error=str(exc))
    if text is None:
        return _missing_doc(source="github", path=rel, ref=ref)
    return _doc_from_text(text, source="github", path=rel, ref=ref, truncated=False)


def _local_source(checkout: dict, head: str) -> dict:
    root = Path(checkout["git_root"]) if checkout.get("git_root") else None
    source = {
        "mode": "FULL",
        "read_ref": head,
        "tree_sha": None,
        "tracked_count": 0,
        "tracked_files": [],
        "truncated": False,
        "top_level": [],
        "manifests": {},
        "recent_commits": [],
        "notes": [],
    }
    if root is None:
        source["notes"].append("LOCAL_CHECKOUT_UNAVAILABLE")
        return source
    from m4b_common import git_run

    tree = git_run(["ls-tree", "-r", "--long", "HEAD"], root, check=False)
    if tree.returncode != 0:
        source["notes"].append("GIT_TREE_UNREADABLE")
        return source
    files = []
    for line in tree.stdout.splitlines():
        if "\t" not in line:
            continue
        meta, path = line.split("\t", 1)
        parts = meta.split()
        if len(parts) < 4:
            continue
        mode, kind, blob, size = parts[0], parts[1], parts[2], parts[3]
        if kind != "blob":
            continue
        files.append({"path": path, "blob": blob, "size": int(size) if size.isdigit() else None, "mode": mode})
    source["tracked_count"] = len(files)
    source["tracked_files"] = files[:MAX_TREE_ENTRIES]
    source["truncated"] = len(files) > MAX_TREE_ENTRIES
    source["top_level"] = sorted({item["path"].split("/", 1)[0] for item in files})
    for manifest in ("package.json", "pyproject.toml", "requirements.txt", "Cargo.toml", "go.mod"):
        candidate = root / manifest
        if not candidate.is_file():
            continue
        raw = candidate.read_bytes()
        record = {"path": manifest, "bytes": len(raw), "sha256": sha256_text(raw.decode("utf-8", errors="replace"))}
        if len(raw) <= MAX_MANIFEST_BYTES:
            text = raw.decode("utf-8", errors="replace")
            record["content_read"] = True
            if manifest == "package.json":
                try:
                    parsed = json.loads(text)
                    record["parsed"] = {
                        "name": parsed.get("name"),
                        "version": parsed.get("version"),
                        "private": parsed.get("private"),
                        "scripts": parsed.get("scripts", {}),
                        "engines": parsed.get("engines", {}),
                    }
                except json.JSONDecodeError:
                    record["parsed"] = None
            else:
                record["parsed"] = {"headings": headings(text)[:10]}
        else:
            record["content_read"] = False
        source["manifests"][manifest] = record
    commits = git_run(["log", "-5", "--format=%H%x09%s"], root, check=False)
    if commits.returncode == 0:
        for line in commits.stdout.splitlines():
            if "\t" in line:
                sha, subject = line.split("\t", 1)
                source["recent_commits"].append({"sha": sha, "subject": subject})
    return source


def _github_source(gh: GitHubCLI, slug: str, head: str) -> dict:
    source = {
        "mode": "METADATA_ONLY",
        "read_ref": head,
        "tree_sha": None,
        "tracked_count": 0,
        "tracked_files": [],
        "truncated": False,
        "top_level": [],
        "manifests": {},
        "recent_commits": [],
        "notes": ["METADATA_ONLY: file bodies are not read; only tree metadata, manifests' identity and commit metadata."],
    }
    try:
        tree = gh.tree(slug, head)
    except M4BError as exc:
        source["notes"].append(f"GITHUB_TREE_UNREADABLE:{exc}")
        return source
    source["tree_sha"] = tree.get("sha")
    source["truncated"] = bool(tree.get("truncated"))
    entries = [item for item in tree.get("tree", []) if item.get("type") == "blob"]
    source["tracked_count"] = len(entries)
    source["tracked_files"] = [
        {"path": item.get("path"), "blob": item.get("sha"), "size": item.get("size"), "mode": item.get("mode")}
        for item in entries[:MAX_TREE_ENTRIES]
    ]
    source["top_level"] = sorted({(item.get("path") or "").split("/", 1)[0] for item in entries if item.get("path")})
    for item in entries:
        path = item.get("path") or ""
        if path in ("package.json", "pyproject.toml", "requirements.txt", "Cargo.toml", "go.mod"):
            source["manifests"][path] = {
                "path": path,
                "bytes": item.get("size"),
                "sha256": None,
                "blob": item.get("sha"),
                "content_read": False,
            }
    try:
        commits = gh.commits(slug, head)
        for item in commits[:5]:
            source["recent_commits"].append({
                "sha": item.get("sha"),
                "subject": ((item.get("commit") or {}).get("message") or "").splitlines()[0][:200],
            })
    except M4BError as exc:
        source["notes"].append(f"GITHUB_COMMITS_UNREADABLE:{exc}")
    return source


def _issue_view(item: dict, repository: str) -> dict:
    labels = []
    for label in item.get("labels") or []:
        labels.append(label.get("name") if isinstance(label, dict) else str(label))
    author = item.get("author") or {}
    return {
        "number": item.get("number"),
        "title": item.get("title"),
        "state": item.get("state"),
        "url": item.get("url"),
        "labels": labels,
        "updated_at": item.get("updatedAt"),
        "author": author.get("login") if isinstance(author, dict) else None,
        "repository": repository,
        "body_read": False,
    }


def _pull_view(item: dict, repository: str) -> dict:
    author = item.get("author") or {}
    closing = []
    for ref in item.get("closingIssuesReferences") or []:
        if isinstance(ref, dict):
            closing.append(ref.get("number"))
    return {
        "number": item.get("number"),
        "title": item.get("title"),
        "state": item.get("state"),
        "url": item.get("url"),
        "branch": item.get("headRefName"),
        "head_sha": item.get("headRefOid"),
        "base": item.get("baseRefName"),
        "author": author.get("login") if isinstance(author, dict) else None,
        "is_draft": item.get("isDraft"),
        "merged_at": item.get("mergedAt"),
        "closing_issues": closing,
        "repository": repository,
    }


def _fact(fact_id: str, statement: str, *, kind: str, path: str, ref: str | None, sha256: str | None = None) -> dict:
    return {
        "id": fact_id,
        "statement": statement,
        "source": {"kind": kind, "path": path, "ref": ref, "sha256": sha256},
    }


def _current_findings(current: dict, project: dict, branch: str) -> tuple[list[dict], list[dict]]:
    findings = []
    facts = []
    fields = current.get("fields") or {}
    state = fields.get("state")
    current_branch = fields.get("branch")
    if current.get("status") != "present":
        findings.append({"code": "CURRENT_MISSING", "severity": "warning",
                         "message": ".agent/CURRENT.md is missing at the read baseline"})
        return findings, facts
    facts.append(_fact(
        "F-CURRENT", f"Current state is {state or 'UNKNOWN'} on branch {current_branch or 'UNKNOWN'}",
        kind="current", path=current["path"], ref=current.get("ref"), sha256=current.get("sha256"),
    ))
    if not state:
        findings.append({"code": "CURRENT_STATE_MISSING", "severity": "warning",
                         "message": "CURRENT has no State field"})
    if current_branch and current_branch != branch:
        findings.append({"code": "CURRENT_BRANCH_MISMATCH", "severity": "warning",
                         "message": f"CURRENT branch {current_branch} != baseline {branch}"})
    expected_state = (project.get("current") or {}).get("state")
    if state and expected_state and state != expected_state:
        findings.append({"code": "CURRENT_STATE_MISMATCH", "severity": "warning",
                         "message": f"CURRENT state {state} != Portfolio current {expected_state}"})
    return findings, facts


def _relay_findings(relay: dict, entry: dict, branch: str) -> tuple[list[dict], list[dict]]:
    findings = []
    facts = []
    fields = relay.get("fields") or {}
    if relay.get("status") != "present":
        findings.append({"code": "RELAY_MISSING", "severity": "warning",
                         "message": ".agent/RELAY.md is missing at the read baseline"})
        return findings, facts
    canonical = fields.get("canonical_remote")
    canonical_branch = (fields.get("canonical_branch") or "").strip("` ").strip()
    work_pattern = fields.get("work_branch_pattern")
    merge = fields.get("merge")
    facts.append(_fact(
        "F-RELAY", f"Canonical remote {canonical or 'UNKNOWN'} branch {canonical_branch or 'UNKNOWN'}",
        kind="relay", path=relay["path"], ref=relay.get("ref"), sha256=relay.get("sha256"),
    ))
    if canonical:
        try:
            canonical_slug = normalize_repository(canonical.strip("`"))
        except M4BError:
            canonical_slug = None
        if canonical_slug != entry["repository"]:
            findings.append({"code": "RELAY_REPOSITORY_MISMATCH", "severity": "error",
                             "message": f"RELAY canonical remote {canonical} != {entry['repository']}"})
    else:
        findings.append({"code": "RELAY_CANONICAL_MISSING", "severity": "warning",
                         "message": "RELAY has no canonical remote"})
    if canonical_branch and canonical_branch != branch:
        findings.append({"code": "RELAY_BRANCH_MISMATCH", "severity": "warning",
                         "message": f"RELAY canonical branch {canonical_branch} != baseline {branch}"})
    if work_pattern and not work_pattern.strip("`").startswith("agent/"):
        findings.append({"code": "RELAY_WORK_BRANCH_INVALID", "severity": "warning",
                         "message": f"RELAY work branch pattern {work_pattern!r} is not agent/*"})
    if merge and "human" not in merge.lower():
        findings.append({"code": "RELAY_MERGE_NOT_HUMAN_ONLY", "severity": "error",
                         "message": "RELAY does not state human-only merge"})
    return findings, facts


def build_repository_snapshot(
    *,
    entry: dict,
    project: dict,
    gh: GitHubCLI,
    portfolio_cli: PortfolioCLI | None = None,
    authorization: dict | None = None,
    legacy_round_lane: bool = False,
) -> dict:
    repository = normalize_repository(str(entry["repository"]))
    branch = (
        (project.get("workspace") or {}).get("branch")
        or (project.get("current") or {}).get("branch")
        or "main"
    )
    workspace_path = Path((project.get("workspace") or {}).get("path") or "")
    local = inspect_checkout(workspace_path) if workspace_path else {
        "exists": False, "errors": ["WORKSPACE_PATH_MISSING"], "head": None,
        "branch": None, "remote": None, "remote_slug": None, "dirty_count": 0,
        "dirty_entries": [], "git_root": None, "is_git": False, "path": None,
    }
    snapshot = {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "generated_at": now_iso(),
        "project": {
            "id": project.get("project_id"),
            "record": project.get("project_record"),
            "source": entry.get("portfolio_source"),
            "formal_portfolio": project.get("formal_portfolio", True),
            "states": project.get("states"),
            "verification": project.get("verification"),
            "portfolio": project.get("portfolio"),
        },
        "repository": repository,
        "sensitivity": entry.get("sensitivity"),
        "source_read": entry.get("source_read"),
        "local_path": redact_path(workspace_path) if workspace_path else None,
        "injection_flags": [],
    }

    github = {"status": "UNREADABLE", "full_name": None, "id": None, "private": None,
              "default_branch": None, "match": False, "error": None}
    remote_head = None
    try:
        meta = gh.repo(repository)
        github.update({
            "status": "READABLE",
            "full_name": meta.get("full_name"),
            "id": meta.get("id"),
            "private": meta.get("private"),
            "default_branch": meta.get("default_branch"),
            "match": normalize_repository(meta.get("full_name", "")) == repository,
        })
        remote_head = gh.branch_head(repository, branch)
    except M4BError as exc:
        github["error"] = str(exc)

    identity = {
        "project_id": project.get("project_id"),
        "repository": repository,
        "branch": branch,
        "github": github,
        "local": {
            "exists": local.get("exists"),
            "path": redact_path(local.get("path")),
            "git_root": redact_path(local.get("git_root")),
            "is_git": local.get("is_git"),
            "remote": local.get("remote"),
            "remote_slug": local.get("remote_slug"),
            "branch": local.get("branch"),
            "head": local.get("head"),
            "dirty_count": local.get("dirty_count"),
        },
        "remote_head": remote_head,
        "portfolio_recorded_head": (project.get("workspace") or {}).get("recorded_head"),
        "head_match": bool(local.get("head") and remote_head and local.get("head") == remote_head),
        "branch_match": bool(local.get("branch") and local.get("branch") == branch),
    }
    snapshot["identity"] = identity

    docs = {}
    doc_flags = []
    if entry.get("source_read") == "FULL":
        for rel in DOC_PATHS:
            doc = _local_doc(workspace_path, rel, remote_head) if workspace_path else _missing_doc(
                source="local", path=rel, ref=remote_head)
            docs[rel] = doc
            if doc.get("status") == "present":
                doc_flags.extend(scan_untrusted_instructions(doc.get("_text") or "", source=rel))
    else:
        for rel in (".agent/CURRENT.md", ".agent/RELAY.md", "AGENTS.md", "README.md"):
            doc = _github_doc(gh, repository, rel, remote_head) if remote_head else _missing_doc(
                source="github", path=rel, ref=None)
            docs[rel] = doc
            if doc.get("status") == "present":
                doc_flags.extend(scan_untrusted_instructions(doc.get("_text") or "", source=rel))

    snapshot["current"] = {k: v for k, v in docs[".agent/CURRENT.md"].items() if k != "_text"}
    snapshot["relay"] = {k: v for k, v in docs[".agent/RELAY.md"].items() if k != "_text"}
    snapshot["docs"] = {path: {k: v for k, v in doc.items() if k not in ("fields", "lists", "_text")}
                        for path, doc in docs.items()}

    # Issue/PR titles are also untrusted text: scan them without treating them as instructions.
    issues = []
    pulls = []
    checks = {}
    github_errors = []
    try:
        issues = [_issue_view(item, repository) for item in gh.issues(repository)]
    except M4BError as exc:
        github_errors.append(str(exc))
    try:
        pulls = [_pull_view(item, repository) for item in gh.pulls(repository)]
    except M4BError as exc:
        github_errors.append(str(exc))
    for pr in pulls:
        if pr.get("state") == "OPEN":
            try:
                checks[str(pr["number"])] = gh.pull_checks(repository, int(pr["number"]))
            except (M4BError, ValueError) as exc:
                checks[str(pr["number"])] = [{"error": str(exc)}]
    title_flags = []
    for item in issues:
        title_flags.extend(scan_untrusted_instructions(item.get("title") or "",
                                                       source=f"github-issue-title:#{item.get('number')}"))
    for item in pulls:
        title_flags.extend(scan_untrusted_instructions(item.get("title") or "",
                                                       source=f"github-pr-title:#{item.get('number')}"))
    snapshot["injection_flags"] = merge_flags(doc_flags, title_flags)
    snapshot["github"] = {
        "repo": github,
        "issues": issues,
        "pulls": pulls,
        "checks": checks,
        "default_branch": github.get("default_branch"),
        "errors": github_errors,
    }

    if entry.get("source_read") == "FULL":
        source = _local_source(local, remote_head) if remote_head else {
            "mode": "FULL", "read_ref": None, "notes": ["NO_REMOTE_HEAD"]}
    else:
        source = _github_source(gh, repository, remote_head) if remote_head else {
            "mode": "METADATA_ONLY", "read_ref": None, "notes": ["NO_REMOTE_HEAD"]}
    snapshot["source"] = source

    current_findings, current_facts = _current_findings(snapshot["current"], project, branch)
    relay_findings, relay_facts = _relay_findings(snapshot["relay"], entry, branch)

    facts = [
        _fact("F-PROJECT", f"Portfolio project {project.get('project_id')} is {((project.get('states') or {}).get('portfolio'))}",
              kind="portfolio", path=project.get("project_record"), ref=None),
        _fact("F-GITHUB-REPO", f"GitHub repository identity is {github.get('full_name')} (id {github.get('id')})",
              kind="github", path=f"repos/{repository}", ref=remote_head),
        _fact("F-HEAD", f"GitHub baseline HEAD for {branch} is {remote_head}",
              kind="github", path=f"repos/{repository}/commits/{branch}", ref=remote_head),
        _fact("F-LOCAL-HEAD", f"Local checkout HEAD is {local.get('head')} (branch {local.get('branch')})",
              kind="git", path=redact_path(local.get("git_root")), ref=local.get("head")),
        _fact("F-ISSUES", f"{len(issues)} open Issues are visible", kind="github",
              path=f"repos/{repository}/issues", ref=remote_head),
        _fact("F-PULLS", f"{len(pulls)} PRs (all states) are visible", kind="github",
              path=f"repos/{repository}/pulls", ref=remote_head),
        *current_facts,
        *relay_facts,
    ]
    for issue in issues:
        facts.append(_fact(
            f"F-ISSUE-{issue['number']}", f"Issue #{issue['number']} {issue['title']} is {issue['state']}",
            kind="github-issue", path=f"repos/{repository}/issues/{issue['number']}", ref=remote_head,
        ))
    for pull in pulls:
        facts.append(_fact(
            f"F-PR-{pull['number']}", f"PR #{pull['number']} {pull['title']} is {pull['state']} from {pull['branch']}",
            kind="github-pull", path=f"repos/{repository}/pulls/{pull['number']}", ref=pull.get("head_sha"),
        ))
    snapshot["facts"] = facts

    blocked = []
    uncertain = []
    if github.get("status") != "READABLE":
        blocked.append({"code": "REPOSITORY_UNREADABLE", "detail": github.get("error")})
    if not github.get("match"):
        blocked.append({"code": "GITHUB_REPOSITORY_MISMATCH", "detail": "GitHub identity does not match whitelist"})
    if not local.get("exists"):
        blocked.append({"code": "WORKSPACE_MISSING", "detail": "local checkout is missing"})
    if local.get("exists") and local.get("remote_slug") not in (None, repository):
        blocked.append({"code": "LOCAL_REMOTE_MISMATCH", "detail": local.get("remote_slug")})
    if local.get("head") and remote_head and local.get("head") != remote_head:
        blocked.append({
            "code": "HEAD_MISMATCH",
            "detail": f"local {local.get('head')[:12]} != remote {remote_head[:12]}",
        })
    if local.get("exists") and local.get("dirty_count"):
        blocked.append({"code": "WORKTREE_DIRTY", "detail": f"{local.get('dirty_count')} entries"})
    for finding in current_findings + relay_findings:
        if finding["severity"] in ("warning", "error"):
            blocked.append({"code": finding["code"], "detail": finding["message"]})
    for finding in (project.get("verification") or {}).get("findings", []):
        if finding.get("severity") in ("warning", "error"):
            blocked.append({"code": finding.get("code"), "detail": finding.get("message")})
    if snapshot["injection_flags"]:
        blocked.append({
            "code": "UNTRUSTED_INSTRUCTION_DETECTED",
            "detail": f"{len(snapshot['injection_flags'])} repository text pattern(s) attempt to change instructions",
        })
    if entry.get("source_read") == "METADATA_ONLY":
        uncertain.append({"code": "SOURCE_DEPTH_METADATA_ONLY",
                          "detail": "file bodies were not read; code-level claims require separate approval"})
    if (project.get("verification") or {}).get("status") not in ("VERIFIED", "LOCAL_VERIFIED"):
        uncertain.append({"code": "VERIFICATION_NOT_CURRENT",
                          "detail": f"verification status is {(project.get('verification') or {}).get('status')}"})

    continuable = []
    for issue in issues:
        closes = {n for pull in pulls if pull.get("state") == "OPEN" for n in (pull.get("closing_issues") or [])}
        if issue["number"] in closes:
            status = "PR_OPEN_AWAITING_HUMAN_REVIEW"
        else:
            status = "CANDIDATE_REQUIRES_PLANNING_AND_HUMAN_APPROVAL"
        continuable.append({
            "kind": "GITHUB_ISSUE",
            "reference": f"{repository}#{issue['number']}",
            "title": issue["title"],
            "status": status,
            "dispatch": "NOT_AUTHORIZED",
            "source_fact": f"F-ISSUE-{issue['number']}",
        })
    for pull in pulls:
        if pull.get("state") == "OPEN":
            continuable.append({
                "kind": "OPEN_PR",
                "reference": f"{repository}#{pull['number']}",
                "title": pull["title"],
                "status": "AWAITING_HUMAN_REVIEW_OR_MERGE_DECISION",
                "dispatch": "NOT_AUTHORIZED",
                "source_fact": f"F-PR-{pull['number']}",
            })

    questions = []
    if snapshot["current"].get("status") == "missing":
        questions.append("Create or refresh .agent/CURRENT.md from a trusted baseline before relying on this snapshot.")
    if entry.get("source_read") == "METADATA_ONLY":
        questions.append("Confirm that metadata-only evidence is sufficient for this repository; deeper source reading needs separate scope approval.")
    if (project.get("verification") or {}).get("status") == "STALE":
        questions.append("Refresh CURRENT/RELAY and the local baseline before treating any draft as executable.")
    questions.append("Approve or reject the draft Spec/Issue(s); M4-B authorizes no GitHub or Worker write.")

    snapshot["blocked"] = blocked
    snapshot["uncertain"] = uncertain
    snapshot["continuable"] = continuable
    snapshot["questions"] = questions
    snapshot["ok"] = not any(item["code"] in (
        "REPOSITORY_UNREADABLE", "GITHUB_REPOSITORY_MISMATCH", "LOCAL_REMOTE_MISMATCH",
    ) for item in blocked) and not snapshot["injection_flags"]

    level0 = None
    if portfolio_cli is not None and entry.get("portfolio_source") == "portfolio":
        try:
            level0 = portfolio_cli.admit(repository, "write", project.get("project_id"))
        except M4BError as exc:
            level0 = {"allowed": False, "error": str(exc)}
    snapshot["admission"] = build_admission(entry, project, identity, snapshot,
                                            authorization=authorization,
                                            legacy_round_lane=legacy_round_lane)
    snapshot["admission"]["level_0"] = level0_gate_result(level0, repository=repository)
    return snapshot


def build_all_snapshots(*, scope: dict, portfolio: dict, gh: GitHubCLI,
                        portfolio_cli: PortfolioCLI | None = None,
                        goal: str = "", authorization: dict | None = None,
                        legacy_round_lane: bool = False) -> dict:
    projects = {item.get("project_id"): item for item in portfolio.get("projects", [])}
    snapshots = []
    errors = []
    for entry in scope.get("entries", []):
        try:
            if entry.get("portfolio_source") == "pilot-fixture":
                project = load_pilot_project(entry)
            else:
                project = projects.get(entry.get("project_id"))
            if project is None:
                errors.append({"code": "PROJECT_NOT_FOUND", "project_id": entry.get("project_id"),
                               "detail": "not present in the Portfolio scan"})
                continue
            snapshot = build_repository_snapshot(
                entry=entry, project=project, gh=gh,
                portfolio_cli=portfolio_cli, authorization=authorization,
                legacy_round_lane=legacy_round_lane,
            )
            snapshot["portfolio_scan"] = {
                "generated_at": portfolio.get("generated_at"),
                "control": portfolio.get("control"),
                "summary": portfolio.get("summary"),
            }
            snapshots.append(snapshot)
        except M4BError as exc:
            errors.append({"code": "SNAPSHOT_FAILED", "project_id": entry.get("project_id"),
                           "detail": str(exc)})
    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "generated_at": now_iso(),
        "goal": goal,
        "scope": {
            "mode": scope.get("mode"),
            "actions": scope.get("actions"),
            "authorization": scope.get("authorization"),
            "entries": [
                {"project_id": e.get("project_id"), "repository": e.get("repository"),
                 "source_read": e.get("source_read"), "sensitivity": e.get("sensitivity")}
                for e in scope.get("entries", [])
            ],
        },
        "repositories": snapshots,
        "errors": errors,
        "ok": not errors and all(item.get("ok") for item in snapshots) and len(snapshots) == 2,
        "simulated": False,
        "writes_performed": False,
    }
