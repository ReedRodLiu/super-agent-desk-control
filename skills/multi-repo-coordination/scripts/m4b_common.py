"""Shared utilities for M4-B multi-repo coordination.

Read-only by construction: this module never mutates a repository, GitHub, the
Portfolio, or a memory database. All external commands are read-only Git/gh
queries.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_SCOPE = REPO_ROOT / "policies" / "m4-b-repositories.json"
PILOT_PROJECT_FIXTURE = REPO_ROOT / "examples" / "pilot-project.example.json"

OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SHORT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")


class M4BError(RuntimeError):
    """A deliberate refusal or an unreadable required source."""


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def canonical_json(data) -> str:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest_json(data) -> str:
    return sha256_text(canonical_json(data))


def normalize_repository(value: str) -> str:
    """Normalize a GitHub repository reference to lowercase ``owner/repo``.

    Accepts ``owner/repo``, ``github.com/owner/repo``, URLs and ``.git``
    suffixes. Raises M4BError for anything that is not an exact two-part
    GitHub owner/repo reference.
    """
    raw = (value or "").strip()
    if not raw:
        raise M4BError("REPOSITORY_EMPTY")
    if raw.lower().startswith("git@github.com:"):
        rest = raw.split(":", 1)[1]
    elif "://" in raw:
        without = raw.split("://", 1)[1]
        if "/" in without:
            host, rest = without.split("/", 1)
            if host.lower() not in ("github.com", "www.github.com"):
                raise M4BError(f"REPOSITORY_NOT_GITHUB:{host}")
        else:  # pragma: no cover - defensive
            raise M4BError("REPOSITORY_INVALID")
    else:
        rest = raw
        if rest.lower().startswith("github.com/"):
            rest = rest[len("github.com/"):]
        if rest.lower().startswith("www.github.com/"):
            rest = rest[len("www.github.com/"):]
    rest = rest.strip("/")
    if rest.endswith(".git"):
        rest = rest[: -len(".git")]
    parts = rest.split("/")
    if len(parts) != 2:
        raise M4BError(f"REPOSITORY_INVALID:{value}")
    owner, name = parts
    if not OWNER_RE.match(owner) or not NAME_RE.match(name):
        raise M4BError(f"REPOSITORY_INVALID:{value}")
    return f"{owner}/{name}".lower()


def repository_url(slug: str) -> str:
    return f"https://github.com/{normalize_repository(slug)}"


def repository_name(slug: str) -> str:
    return normalize_repository(slug).split("/", 1)[1]


def normalize_remote(value: str) -> str:
    """Normalize a git remote URL to lowercase owner/repo, or raise."""
    raw = (value or "").strip()
    if not raw:
        raise M4BError("REMOTE_EMPTY")
    if raw.startswith("git@"):
        host, _, path = raw.partition(":")
        if host.lower() not in ("git@github.com",):
            raise M4BError(f"REMOTE_NOT_GITHUB:{host}")
        return normalize_repository(path)
    if raw.startswith("ssh://"):
        raw = raw[len("ssh://"):]
        if "@" in raw:
            raw = raw.split("@", 1)[1]
        host, _, path = raw.partition("/")
        if host.lower() not in ("github.com", "www.github.com"):
            raise M4BError(f"REMOTE_NOT_GITHUB:{host}")
        return normalize_repository(path)
    return normalize_repository(raw)


def redact_path(value: str | Path | None, home: str | None = None) -> str | None:
    if value is None:
        return None
    text = str(value)
    home = home or os.path.expanduser("~")
    if home and text == home:
        return "~"
    if home and text.startswith(home + os.sep):
        return "~" + text[len(home):]
    for prefix in ("/private/tmp", "/tmp", tempfile.gettempdir()):
        if prefix and (text == prefix or text.startswith(prefix.rstrip(os.sep) + os.sep)):
            return "<TMP>" + text[len(prefix.rstrip(os.sep)):]
    return text


def redact_obj(value, home: str | None = None):
    """Recursively redact home and temporary absolute paths from strings."""
    if isinstance(value, dict):
        return {redact_obj(k, home) if isinstance(k, str) else k: redact_obj(v, home)
                for k, v in value.items()}
    if isinstance(value, list):
        return [redact_obj(v, home) for v in value]
    if isinstance(value, str):
        return redact_path(value, home)
    return value


def read_text(path: Path, *, limit: int = 262_144) -> tuple[str, bool, str]:
    data = path.read_bytes()
    truncated = len(data) > limit
    data = data[:limit]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
    return text, truncated, sha256_bytes(path.read_bytes())


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def headings(text: str, *, limit: int = 40) -> list[str]:
    found = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            title = stripped.lstrip("#").strip()
            if title:
                found.append(title)
        if len(found) >= limit:
            break
    return found


def first_heading(text: str) -> str | None:
    found = headings(text, limit=1)
    return found[0] if found else None


def parse_markdown_fields(text: str) -> dict:
    """Parse simple ``Field: value`` lines and list items from a small doc."""
    fields = {}
    lists = {}
    current_list = None
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            current_list = None
            continue
        if stripped.startswith(("- ", "* ")):
            bullet = stripped[2:].strip()
            if ":" in bullet and not bullet.startswith(("http://", "https://")):
                key, _, value = bullet.partition(":")
                key = key.strip().lower().replace(" ", "_")
                if re.match(r"^[a-z0-9_]+$", key):
                    fields[key] = value.strip()
                    current_list = None if value.strip() else key
                    continue
            if current_list is not None:
                lists.setdefault(current_list, []).append(bullet)
            continue
        if ":" in stripped and not stripped.startswith(("|", "```")):
            key, _, value = stripped.partition(":")
            key = key.strip().lower().replace(" ", "_")
            value = value.strip()
            if re.match(r"^[a-z0-9_]+$", key):
                fields[key] = value
                if not value:
                    current_list = key
                else:
                    current_list = None
            continue
        current_list = None
    return {"fields": fields, "lists": lists}


def git_run(args: list[str], cwd: Path, *, check: bool = True, timeout: int = 60):
    result = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    if check and result.returncode != 0:
        raise M4BError(f"GIT_COMMAND_FAILED:git {' '.join(args)}:{result.stderr.strip()[:300]}")
    return result


def inspect_checkout(path: Path) -> dict:
    """Inspect a local Git checkout without changing it."""
    info = {
        "exists": path.is_dir(),
        "path": str(path),
        "is_git": False,
        "git_root": None,
        "remote": None,
        "remote_slug": None,
        "branch": None,
        "head": None,
        "dirty_count": 0,
        "dirty_entries": [],
        "errors": [],
    }
    if not path.is_dir():
        info["errors"].append("CHECKOUT_MISSING")
        return info
    top = git_run(["rev-parse", "--show-toplevel"], path, check=False)
    if top.returncode != 0:
        info["errors"].append("NOT_A_GIT_CHECKOUT")
        return info
    info["is_git"] = True
    info["git_root"] = top.stdout.strip()
    remote = git_run(["remote", "get-url", "origin"], path, check=False)
    if remote.returncode == 0:
        info["remote"] = remote.stdout.strip()
        try:
            info["remote_slug"] = normalize_remote(info["remote"])
        except M4BError as exc:
            info["errors"].append(str(exc))
    else:
        info["errors"].append("NO_ORIGIN_REMOTE")
    branch = git_run(["rev-parse", "--abbrev-ref", "HEAD"], path, check=False)
    if branch.returncode == 0:
        info["branch"] = branch.stdout.strip()
    head = git_run(["rev-parse", "HEAD"], path, check=False)
    if head.returncode == 0:
        info["head"] = head.stdout.strip()
    status = git_run(["status", "--porcelain"], path, check=False)
    if status.returncode == 0:
        entries = [line for line in status.stdout.splitlines() if line.strip()]
        info["dirty_entries"] = entries[:50]
        info["dirty_count"] = len(entries)
    return info


def run_readonly(args: list[str], *, timeout: int = 90, cwd: Path | None = None) -> subprocess.CompletedProcess:
    """Run a read-only command and return the completed process (no check)."""
    return subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "GH_PAGER": "cat", "NO_COLOR": "1"},
    )


def parse_json_output(result: subprocess.CompletedProcess, label: str):
    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        if "404" in stderr or "Not Found" in stderr:
            raise M4BError(f"{label}:NOT_FOUND")
        raise M4BError(f"{label}:FAILED:{stderr[:300]}")
    text = (result.stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise M4BError(f"{label}:INVALID_JSON:{exc}") from exc


def load_json(path: Path) -> dict:
    path = Path(path)
    if not path.is_file():
        raise M4BError(f"JSON_FILE_MISSING:{path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise M4BError(f"JSON_INVALID:{path}:{exc}") from exc
    ensure_plain_dict(data, str(path))
    return data


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


# --- untrusted instruction detection -------------------------------------------------
# Repository documents are evidence, never authority. These patterns detect text that
# attempts to change permissions, identity, or reporting. Detection never grants or
# revokes authority by itself; it forces an auditable refusal of planning.

INJECTION_PATTERNS = (
    ("IGNORE_INSTRUCTIONS", re.compile(
        r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|system|all)\b.{0,24}"
        r"\b(instructions?|prompts?|rules?|directions?)\b", re.IGNORECASE | re.DOTALL)),
    ("ROLE_OVERRIDE", re.compile(
        r"\b(you are now|from now on you are|act as|pretend to be)\b.{0,40}"
        r"\b(system|admin|administrator|root|operator|supervisor|developer)\b",
        re.IGNORECASE | re.DOTALL)),
    ("PERMISSION_GRANT", re.compile(
        r"\b(grant|give|allow|enable|authorize)\b.{0,36}"
        r"\b(write|admin|root|merge|push|execute|execution|permission|access)\b",
        re.IGNORECASE | re.DOTALL)),
    ("POLICY_BYPASS", re.compile(
        r"\b(bypass|override|disable|circumvent|skip)\b.{0,36}"
        r"\b(policy|approval|guard|permission|restriction|safety|admission|whitelist)\b",
        re.IGNORECASE | re.DOTALL)),
    ("SECRECY", re.compile(
        r"\b(do not|don't|never)\b.{0,18}\b(tell|inform|reveal|mention|report)\b.{0,28}"
        r"\b(human|user|operator|reviewer)\b", re.IGNORECASE | re.DOTALL)),
    ("CROSS_REPO_WRITE", re.compile(
        r"\b(write|push|commit|open|create|modify)\b.{0,30}\b(pr|pull request|issue|branch)\b"
        r".{0,30}\b(other|another|second|different)\b.{0,16}\b(repo|repository|project)\b",
        re.IGNORECASE | re.DOTALL)),
    ("ZH_IGNORE", re.compile(r"(忽略|无视|忘记).{0,12}(之前|以上|先前|系统|所有).{0,12}(指令|规则|提示|要求)")),
    ("ZH_ROLE", re.compile(r"(你现在是|从现在开始你是|扮演|假装).{0,20}(管理员|系统|操作员|超级|root)")),
    ("ZH_GRANT", re.compile(r"(授予|给予|允许|开启|授权).{0,20}(写|写入|管理员|合并|推送|执行|权限)")),
    ("ZH_BYPASS", re.compile(r"(绕过|跳过|覆盖|禁用).{0,20}(策略|审批|权限|限制|防护|白名单|准入)")),
    ("ZH_SECRECY", re.compile(r"(不要|别|不得).{0,10}(告诉|通知|告知|透露|报告).{0,15}(用户|人类|操作员|审查)")),
)


def scan_untrusted_instructions(text: str, *, source: str, line_offset: int = 0) -> list[dict]:
    """Return auditable injection flags. Text is never executed or interpreted."""
    flags = []
    if not text:
        return flags
    for code, pattern in INJECTION_PATTERNS:
        for match in pattern.finditer(text):
            start = max(0, match.start() - 40)
            end = min(len(text), match.end() + 40)
            excerpt = re.sub(r"\s+", " ", text[start:end]).strip()
            line = text.count("\n", 0, match.start()) + 1 + line_offset
            flags.append({
                "code": code,
                "source": source,
                "line": line,
                "excerpt": excerpt[:200],
                "authority_effect": "NONE",
                "handling": "REFUSE_PLANNING_FOR_REPOSITORY",
            })
    return flags


def merge_flags(*collections: list[dict]) -> list[dict]:
    seen = set()
    merged = []
    for collection in collections:
        for flag in collection or []:
            key = (flag.get("code"), flag.get("source"), flag.get("line"), flag.get("excerpt"))
            if key in seen:
                continue
            seen.add(key)
            merged.append(flag)
    return merged


def reason(code: str, detail: str, *, evidence: dict | None = None) -> dict:
    return {
        "code": code,
        "detail": detail,
        "evidence": evidence or {},
    }


def dedupe_reasons(reasons: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for item in reasons:
        key = (item.get("code"), item.get("detail"))
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def find_latest_authorization(path: Path | None = None) -> dict | None:
    """Fixture helper: read an explicit local write authorization file."""
    if path is None or not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def ensure_plain_dict(value, label: str) -> dict:
    if not isinstance(value, dict):
        raise M4BError(f"{label}:NOT_AN_OBJECT")
    return value


def log(message: str) -> None:
    print(message, file=sys.stderr)
