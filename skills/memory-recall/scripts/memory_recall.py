#!/usr/bin/env python3
"""Bounded, read-only memory recall for Basic Memory and Deja-vu.

The wrapper only calls search/read commands. It never calls write-note,
edit-note, delete-note, deja remember, deja delete, or deja forget.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import unicodedata
from datetime import datetime
from pathlib import Path
from typing import Any, Sequence

# Read-only skill CLIs must not leave bytecode caches in the repository, and
# any Python child process started from here inherits the same setting.
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

DEFAULT_PROJECT = "reedrod-ai-memory"
MAX_LIMIT = 5
MAX_CHARS = 4000
MAX_NOTE_BYTES = 2_000_000
METADATA_PREFIX_BYTES = 64 * 1024
MAX_WARNINGS = 20
TRUNCATION_MARKER = "\n…[truncated]"
VAULT_BACKEND = "vault-markdown"
SKIP_FILE_GLOBS = ("*.db*", "*.tmp")
SKIP_DIR_NAMES = frozenset({"__pycache__"})
FRONTMATTER_FENCES = frozenset({"---", "..."})
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{3,127}$")
FIELD_WEIGHTS = (("title", 3.0), ("tags", 2.0), ("permalink", 1.5), ("body", 1.0))
SECRET_PATTERNS = (
    (re.compile(r"(?i)(gh[pousr]_[A-Za-z0-9]{20,})"), "[REDACTED_TOKEN]"),
    (re.compile(r"(?i)(sk-[A-Za-z0-9]{16,})"), "[REDACTED_TOKEN]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{16,}"), r"\1[REDACTED]"),
    (
        re.compile(r"(?i)(password|passwd|pwd|token|secret|api[_-]?key|authorization)(\s*[:=]\s*)([^\s&\"']+)"),
        r"\1\2[REDACTED]",
    ),
)


class MemoryRecallError(RuntimeError):
    """A read-only recall command failed.

    ``status`` is a stable, JSON-safe identifier so a caller can distinguish
    a missing config from a missing note without parsing prose. ``details``
    holds optional JSON-safe context (configured project names, warnings, …).
    """

    def __init__(self, message: str, *, status: str = "ERROR", details: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.details = details


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _default_project() -> str:
    return os.environ.get("MEMORY_PROJECT", DEFAULT_PROJECT)


def _basic_home() -> Path:
    configured = os.environ.get("BASIC_MEMORY_CONFIG_DIR")
    return Path(configured).expanduser() if configured else Path.home() / ".basic-memory"


def _deja_home() -> Path:
    configured = os.environ.get("DEJA_INDEX_DIR")
    return Path(configured).expanduser() if configured else Path.home() / ".cache/deja"


def _binary(value: str | None, default: Path) -> str:
    if value:
        candidate = Path(value).expanduser()
        if candidate.parent != Path(".") or os.sep in value:
            if not candidate.is_file():
                raise MemoryRecallError(f"binary path is not a file: {value}")
            if not os.access(candidate, os.X_OK):
                raise MemoryRecallError(f"binary path is not executable: {value}")
            return str(candidate)
        found = shutil.which(value)
        if not found:
            raise MemoryRecallError(f"binary is not on PATH: {value}")
        return found
    found = shutil.which(default.name)
    return found or str(default)


def _redact(value: Any) -> Any:
    if isinstance(value, str):
        text = value
        for pattern, replacement in SECRET_PATTERNS:
            text = pattern.sub(replacement, text)
        return text
    if isinstance(value, dict):
        return {key: _redact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return value


def _validate_query(query: str) -> str:
    value = query.strip()
    if not value or len(value) > 500 or "\x00" in value:
        raise MemoryRecallError("query must be non-empty and at most 500 characters")
    if value.startswith("-"):
        raise MemoryRecallError("query must not start with '-'")
    return value


def _validate_identifier(identifier: str) -> str:
    value = identifier.strip()
    if not value or len(value) > 256 or "\x00" in value or "\n" in value:
        raise MemoryRecallError("invalid memory identifier")
    if value.startswith(("/", "~", "\\")) or re.match(r"^[A-Za-z]:", value):
        raise MemoryRecallError("memory identifier must be a permalink or title, not a path")
    if ".." in re.split(r"[\\/]+", value):
        raise MemoryRecallError("memory identifier must not contain '..'")
    if "://" in value:
        raise MemoryRecallError("memory identifier must not use a URL scheme")
    return value


def _validate_session_id(session_id: str) -> str:
    if not SESSION_ID_RE.fullmatch(session_id):
        raise MemoryRecallError("invalid session id")
    return session_id


def _truncate(text: Any, max_chars: int) -> tuple[str, bool]:
    value = "" if text is None else str(text)
    if len(value) <= max_chars:
        return value, False
    return value[:max_chars] + "\n…[truncated]", True


def _clean(text: Any, max_chars: int) -> tuple[str, bool]:
    return _truncate(_redact(text), max_chars)


def _clamp_limit(value: int) -> int:
    return max(1, min(MAX_LIMIT, int(value)))


def _clamp_chars(value: int) -> int:
    return max(1, min(MAX_CHARS, int(value)))


def _run(command: list[str], timeout: int = 30) -> str:
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[:800]
        raise MemoryRecallError(f"{' '.join(command[:3])} failed: {detail}")
    return result.stdout


def _basic_vault(project: str) -> str | None:
    config_path = _basic_home() / "config.json"
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
        entry = (config.get("projects") or {}).get(project) or {}
        return entry.get("path")
    except (OSError, json.JSONDecodeError):
        return None


# ---------------------------------------------------------------------------
# Read-only Markdown vault adapter (the default basic-search backend)
# ---------------------------------------------------------------------------


def _load_config() -> dict[str, Any]:
    """Read Basic Memory's config without touching the index or the CLI."""
    config_path = _basic_home() / "config.json"
    try:
        raw = config_path.read_text(encoding="utf-8-sig")
    except FileNotFoundError as error:
        raise MemoryRecallError(
            f"Basic Memory config not found: {config_path}",
            status="CONFIG_NOT_FOUND",
            details={"config_path": str(config_path)},
        ) from error
    except OSError as error:
        raise MemoryRecallError(
            f"Basic Memory config is unreadable: {config_path}",
            status="CONFIG_UNREADABLE",
            details={"config_path": str(config_path)},
        ) from error
    try:
        config = json.loads(raw)
    except json.JSONDecodeError as error:
        raise MemoryRecallError(
            f"Basic Memory config is not valid JSON: {config_path}",
            status="CONFIG_INVALID",
            details={"config_path": str(config_path)},
        ) from error
    if not isinstance(config, dict):
        raise MemoryRecallError(
            f"Basic Memory config must be a JSON object: {config_path}",
            status="CONFIG_INVALID",
            details={"config_path": str(config_path)},
        )
    return config


def _project_vault(project: str) -> Path:
    """Resolve ``projects[project].path`` to an existing vault directory."""
    config = _load_config()
    projects = config.get("projects")
    if projects is None:
        projects = {}
    if not isinstance(projects, dict):
        raise MemoryRecallError(
            "Basic Memory config 'projects' must be an object",
            status="CONFIG_INVALID",
            details={"config_path": str(_basic_home() / "config.json")},
        )
    names = sorted(str(name) for name in projects)
    entry = projects.get(project)
    if not isinstance(entry, dict):
        raise MemoryRecallError(
            f"Basic Memory project is not configured: {project}",
            status="PROJECT_NOT_FOUND",
            details={"project": project, "configured_projects": names},
        )
    raw_path = entry.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise MemoryRecallError(
            f"Basic Memory project has no vault path: {project}",
            status="VAULT_NOT_FOUND",
            details={"project": project, "vault_path": None, "configured_projects": names},
        )
    vault = Path(raw_path).expanduser()
    if not vault.is_dir():
        raise MemoryRecallError(
            f"Basic Memory vault directory not found: {vault}",
            status="VAULT_NOT_FOUND",
            details={"project": project, "vault_path": str(vault), "configured_projects": names},
        )
    return vault


def _relative_posix(path: Path, vault: Path) -> str:
    try:
        return path.relative_to(vault).as_posix()
    except ValueError:
        return path.name


def _warn(warnings: list[str], message: str) -> None:
    if len(warnings) < MAX_WARNINGS:
        warnings.append(message)
    elif len(warnings) == MAX_WARNINGS:
        warnings.append(f"additional warnings omitted (limit {MAX_WARNINGS})")


def _split_inline_items(text: str) -> list[str]:
    items: list[str] = []
    buffer: list[str] = []
    quote: str | None = None
    for character in text:
        if quote is not None:
            buffer.append(character)
            if character == quote:
                quote = None
        elif character in "\"'":
            quote = character
            buffer.append(character)
        elif character == ",":
            items.append("".join(buffer))
            buffer = []
        else:
            buffer.append(character)
    items.append("".join(buffer))
    return [item.strip() for item in items if item.strip()]


def _unescape_double_quoted(text: str) -> str:
    replacements = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "/": "/"}

    def replace(match: re.Match[str]) -> str:
        return replacements.get(match.group(1), match.group(1))

    return re.sub(r"\\(.)", replace, text)


def _parse_scalar(value: str) -> Any:
    value = value.strip()
    if not value:
        return None
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        quote = value[0]
        inner = value[1:-1]
        return _unescape_double_quoted(inner) if quote == '"' else inner.replace("''", "'")
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_inline_items(inner)]
    return value


def _parse_frontmatter_lines(lines: list[str]) -> dict[str, Any]:
    frontmatter: dict[str, Any] = {}
    index = 0
    while index < len(lines):
        raw = lines[index]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            index += 1
            continue
        match = re.match(r"^([^:]+?)\s*:\s*(.*)$", raw)
        if not match:
            index += 1
            continue
        key = match.group(1).strip().strip("\"'")
        value = match.group(2).strip()
        if value.startswith(("|", ">")):
            block: list[str] = []
            index += 1
            while index < len(lines):
                follower = lines[index]
                if not follower.strip():
                    block.append("")
                    index += 1
                    continue
                if not follower.startswith((" ", "\t")):
                    break
                block.append(follower.strip())
                index += 1
            frontmatter[key] = ("\n" if value.startswith("|") else " ").join(block).strip("\n")
            continue
        if value == "":
            items: list[Any] = []
            cursor = index + 1
            while cursor < len(lines):
                item_match = re.match(r"^\s*-\s*(.*)$", lines[cursor])
                if not item_match:
                    break
                item = _parse_scalar(item_match.group(1).strip())
                if item not in (None, ""):
                    items.append(item)
                cursor += 1
            frontmatter[key] = items if items else None
            index = cursor if items else index + 1
            continue
        frontmatter[key] = _parse_scalar(value)
        index += 1
    return frontmatter


def _parse_frontmatter(text: str) -> tuple[dict[str, Any] | None, str, int]:
    """Return ``(frontmatter, body, body_start_line)`` from note text.

    Missing or malformed frontmatter yields ``(None, text, 1)``: the body stays
    searchable and no metadata is invented.
    """
    if text.startswith("\ufeff"):
        text = text[1:]
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        return None, text, 1
    closing: int | None = None
    for index in range(1, len(lines)):
        if lines[index].strip() in FRONTMATTER_FENCES:
            closing = index
            break
    if closing is None:
        return None, text, 1
    frontmatter = _parse_frontmatter_lines(lines[1:closing])
    body = "\n".join(lines[closing + 1 :])
    return frontmatter, body, closing + 2


def _frontmatter_get(frontmatter: dict[str, Any] | None, key: str) -> Any:
    if not frontmatter:
        return None
    if key in frontmatter:
        return frontmatter[key]
    folded = key.casefold()
    for existing, value in frontmatter.items():
        if str(existing).casefold() == folded:
            return value
    return None


def _frontmatter_tags(frontmatter: dict[str, Any] | None) -> list[str]:
    raw = _frontmatter_get(frontmatter, "tags")
    if raw is None:
        return []
    if isinstance(raw, str):
        parts: list[Any] = raw.split(",") if "," in raw else [raw]
    elif isinstance(raw, (list, tuple)):
        parts = list(raw)
    else:
        parts = [raw]
    tags: list[str] = []
    for item in parts:
        if item is None:
            continue
        text = str(item).strip()
        if text and text not in tags:
            tags.append(text)
    return tags


def _slug_segment(value: str) -> str:
    text = unicodedata.normalize("NFC", str(value)).strip().lower()
    text = re.sub(r"[\s_]+", "-", text)
    text = re.sub(r"[^\w-]+", "-", text, flags=re.UNICODE)
    text = re.sub(r"-{2,}", "-", text).strip("-")
    return text or "note"


def _derive_permalink(project: str, file_path: str) -> str:
    """Best-effort canonical permalink; always marked ``derived`` by the caller."""
    path = Path(file_path)
    parts = [_slug_segment(project)]
    parts.extend(_slug_segment(part) for part in path.with_suffix("").parts)
    return "/".join(part for part in parts if part)


def _iter_markdown_files(vault: Path, warnings: list[str], *, include_unsafe: bool = False) -> list[Path]:
    """List ``*.md`` files under ``vault`` without following any symlink.

    ``include_unsafe`` keeps symlinked and non-regular ``*.md`` paths so a
    single-note read can report a specific status instead of ``not_found``.
    Callers that read content must reject those paths (see
    ``_read_note_candidate``); the path is never opened here.
    """
    candidates: list[Path] = []

    def on_error(error: OSError) -> None:
        location = getattr(error, "filename", None) or str(vault)
        _warn(warnings, f"directory unreadable: {location}")

    for dirpath, dirnames, filenames in os.walk(vault, followlinks=False, onerror=on_error):
        kept: list[str] = []
        for name in sorted(dirnames):
            directory = Path(dirpath) / name
            relative_directory = _relative_posix(directory, vault)
            if name.startswith("."):
                _warn(warnings, f"hidden directory skipped: {relative_directory}")
                continue
            if name in SKIP_DIR_NAMES:
                _warn(warnings, f"ignored directory skipped: {relative_directory}")
                continue
            if directory.is_symlink():
                _warn(warnings, f"symlink directory skipped: {relative_directory}")
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            candidate = Path(dirpath) / name
            relative_candidate = _relative_posix(candidate, vault)
            if name.startswith("."):
                if name.endswith(".md"):
                    _warn(warnings, f"hidden note skipped: {relative_candidate}")
                continue
            if not name.endswith(".md"):
                continue
            if any(fnmatch.fnmatch(name, pattern) for pattern in SKIP_FILE_GLOBS):
                _warn(warnings, f"ignored note skipped: {relative_candidate}")
                continue
            if candidate.is_symlink():
                if include_unsafe:
                    candidates.append(candidate)
                else:
                    _warn(warnings, f"symlink note skipped: {relative_candidate}")
                continue
            if not candidate.is_file():
                if include_unsafe:
                    candidates.append(candidate)
                else:
                    _warn(warnings, f"non-regular note skipped: {relative_candidate}")
                continue
            candidates.append(candidate)
    return candidates


def _load_note(
    path: Path,
    vault: Path,
    root_resolved: Path,
    project: str,
    warnings: list[str],
    stats: dict[str, int],
) -> dict[str, Any] | None:
    relative = _relative_posix(path, vault)
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        _warn(warnings, f"unreadable note skipped: {relative}")
        stats["skipped"] += 1
        return None
    if root_resolved not in resolved.parents:
        _warn(warnings, f"note outside vault skipped: {relative}")
        stats["skipped"] += 1
        return None
    try:
        size = resolved.stat().st_size
    except OSError:
        _warn(warnings, f"unreadable note skipped: {relative}")
        stats["skipped"] += 1
        return None
    if size > MAX_NOTE_BYTES:
        _warn(warnings, f"oversized note skipped ({size} bytes): {relative}")
        stats["skipped"] += 1
        return None
    try:
        raw = path.read_bytes()
    except OSError:
        _warn(warnings, f"unreadable note skipped: {relative}")
        stats["skipped"] += 1
        return None
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        _warn(warnings, f"invalid UTF-8 note skipped (byte {error.start}): {relative}")
        stats["skipped"] += 1
        return None
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    frontmatter, body, body_start_line = _parse_frontmatter(text)
    title_value = _frontmatter_get(frontmatter, "title")
    if isinstance(title_value, str) and title_value.strip():
        title = title_value.strip()
    else:
        title = path.stem
    permalink_value = _frontmatter_get(frontmatter, "permalink")
    if isinstance(permalink_value, str) and permalink_value.strip():
        permalink = permalink_value.strip()
        derived = False
    else:
        permalink = _derive_permalink(project, relative)
        derived = True
    updated_value = _frontmatter_get(frontmatter, "updated")
    updated_at = updated_value.strip() if isinstance(updated_value, str) and updated_value.strip() else None
    return {
        "path": path,
        "file_path": relative,
        "title": title,
        "permalink": permalink,
        "derived": derived,
        "tags": _frontmatter_tags(frontmatter),
        "updated_at": updated_at,
        "body": body,
        "body_start_line": body_start_line,
        "frontmatter": frontmatter,
    }


def _inventory(vault: Path, project: str, warnings: list[str]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    try:
        root_resolved = vault.resolve(strict=True)
    except OSError as error:
        raise MemoryRecallError(
            f"Basic Memory vault is unreadable: {vault}",
            status="VAULT_NOT_FOUND",
            details={"vault_path": str(vault)},
        ) from error
    stats = {"scanned": 0, "skipped": 0}
    notes: list[dict[str, Any]] = []
    for path in _iter_markdown_files(vault, warnings):
        stats["scanned"] += 1
        note = _load_note(path, vault, root_resolved, project, warnings, stats)
        if note is not None:
            notes.append(note)
    return notes, stats


def _fold_text(value: str) -> str:
    return unicodedata.normalize("NFC", value).casefold()


def _fold_with_offsets(value: str) -> tuple[str, list[int]]:
    """Casefold ``value`` and map every folded character to its source index.

    The input is normalized to NFC first, matching ``_fold_text``. A character
    such as ``ß`` casefolds to several characters; every folded character it
    produces keeps that source index, so a match in folded space can be
    translated back into coordinates of the original string.
    """
    normalized = unicodedata.normalize("NFC", value)
    folded_parts: list[str] = []
    offsets: list[int] = []
    for index, character in enumerate(normalized):
        folded = character.casefold()
        if not folded:
            continue
        folded_parts.append(folded)
        offsets.extend([index] * len(folded))
    return "".join(folded_parts), offsets


def _query_tokens(query: str) -> tuple[str, list[str]]:
    folded = _fold_text(query)
    tokens: list[str] = []
    seen: set[str] = set()
    for token in re.split(r"\s+", folded):
        if token and token not in seen:
            seen.add(token)
            tokens.append(token)
    return folded, tokens


def _match_note(note: dict[str, Any], tokens: list[str]) -> tuple[float, list[str]] | None:
    fields = {
        "title": _fold_text(note["title"]),
        "tags": _fold_text(" ".join(note["tags"])),
        "permalink": _fold_text(note["permalink"] or ""),
        "body": _fold_text(note["body"]),
    }
    matched: set[str] = set()
    score = 0.0
    for token in tokens:
        found = False
        for name, weight in FIELD_WEIGHTS:
            if token in fields[name]:
                score += weight
                matched.add(name)
                found = True
        if not found:
            return None
    return score, [name for name, _weight in FIELD_WEIGHTS if name in matched]


def _line_start(text: str, line_offset: int) -> int:
    start = 0
    for _ in range(line_offset):
        newline = text.find("\n", start)
        if newline == -1:
            return len(text)
        start = newline + 1
    return start


def _body_match(body: str, phrase: str, tokens: list[str]) -> tuple[int, int] | None:
    """Return ``(start, length)`` of the first body match in ORIGINAL coordinates."""
    folded, offsets = _fold_with_offsets(body)

    def locate(needle: str) -> tuple[int, int] | None:
        if not needle:
            return None
        index = folded.find(needle)
        if index == -1:
            return None
        start = offsets[index]
        end = offsets[index + len(needle) - 1] + 1
        return start, end - start

    if phrase:
        located = locate(phrase)
        if located is not None:
            return located
    best: tuple[int, int] | None = None
    for token in tokens:
        located = locate(token)
        if located is not None and (best is None or located[0] < best[0]):
            best = located
    return best


def _build_search_item(
    note: dict[str, Any],
    score: float,
    matched_in: list[str],
    max_chars: int,
    phrase: str,
    tokens: list[str],
) -> tuple[dict[str, Any], bool]:
    body = note["body"]
    if "body" in matched_in:
        located = _body_match(body, phrase, tokens)
    else:
        located = None
    window = max_chars + 1
    if located is not None:
        index, match_length = located
        line_offset = body.count("\n", 0, index)
        line = note["body_start_line"] + line_offset
        line_start = _line_start(body, line_offset)
        if index - line_start + match_length <= max_chars:
            start = line_start
        else:
            start = max(line_start, index - max(0, (max_chars - match_length) // 2))
        chunk = body[start : start + window]
    else:
        focus = re.search(r"\S", body)
        line = None
        if focus is None:
            start = 0
            chunk = ""
        else:
            line_offset = body.count("\n", 0, focus.start())
            start = _line_start(body, line_offset)
            chunk = body[start : start + window]
    chunk_end = start + len(chunk)
    snippet, cut = _clean(chunk, max_chars)
    item = {
        "title": note["title"],
        "permalink": note["permalink"],
        "permalink_source": "derived" if note["derived"] else "frontmatter",
        "derived": note["derived"],
        "score": round(score, 3),
        "file_path": note["file_path"],
        "updated_at": note["updated_at"],
        "line": line,
        "matched_in": matched_in,
        "snippet": snippet,
    }
    return item, cut or chunk_end < len(body)


def _basic_search_vault(query: str, *, limit: int, max_chars: int, project: str) -> dict[str, Any]:
    vault = _project_vault(project)
    warnings: list[str] = []
    notes, stats = _inventory(vault, project, warnings)
    if not notes:
        raise MemoryRecallError(
            "Basic Memory vault contains no readable Markdown notes",
            status="vault_unreadable",
            details={
                "vault_path": str(vault),
                "notes_scanned": stats["scanned"],
                "notes_skipped": stats["skipped"],
                "warnings": warnings,
            },
        )
    phrase, tokens = _query_tokens(query)
    matches: list[tuple[float, dict[str, Any], list[str]]] = []
    for note in notes:
        match = _match_note(note, tokens)
        if match is not None:
            score, matched_in = match
            matches.append((score, note, matched_in))
    matches.sort(key=lambda entry: (-entry[0], (entry[1]["permalink"] or "").casefold(), entry[1]["file_path"]))
    total_matches = len(matches)
    items: list[dict[str, Any]] = []
    truncated = False
    for score, note, matched_in in matches[:limit]:
        item, cut = _build_search_item(note, score, matched_in, max_chars, phrase, tokens)
        items.append(item)
        truncated = truncated or cut
    return {
        "ok": True,
        "source": "basic-memory",
        "status": "ok" if items else "no_results",
        "query": query,
        "project": project,
        "retrieved_at": _now(),
        "command": [
            "memory-recall",
            "basic-search",
            query,
            "--project",
            project,
            "--limit",
            str(limit),
        ],
        "index_path": str(_basic_home() / "memory.db"),
        "vault_path": str(vault),
        "limit": limit,
        "max_chars": max_chars,
        "count": len(items),
        "truncated": truncated,
        "items": items,
        "retrieval": {
            "backend": VAULT_BACKEND,
            "mode": "keyword",
            "keyword_only": True,
            "index_used": False,
            "vault_path": str(vault),
            "notes_scanned": stats["scanned"],
            "notes_skipped": stats["skipped"],
        },
        "total_matches": total_matches,
        "more_results": total_matches > len(items),
        "warnings": warnings,
    }


def _basic_search_bm(
    query: str,
    *,
    limit: int,
    max_chars: int,
    project: str,
    bm: str,
) -> dict[str, Any]:
    """Legacy explicit-bm backend, kept only for compatibility."""
    executable = _binary(bm, Path.home() / ".local/bin/bm")
    command = [executable, "tool", "search-notes", query, "--json", "--page-size", str(limit), "--project", project, "--local"]
    payload = json.loads(_run(command))
    items = []
    truncated = False
    for result in (payload.get("results") or [])[:limit]:
        content = result.get("matched_chunk") or result.get("content") or ""
        snippet, cut = _clean(content, max_chars)
        truncated = truncated or cut
        items.append(
            {
                "title": result.get("title"),
                "permalink": result.get("permalink"),
                "permalink_source": "basic-memory",
                "score": result.get("score"),
                "file_path": result.get("file_path"),
                "updated_at": result.get("updated_at"),
                "snippet": snippet,
            }
        )
    total = payload.get("total")
    if not isinstance(total, int) or total < len(items):
        total = len(items)
    vault_path = _basic_vault(project)
    return {
        "ok": True,
        "source": "basic-memory",
        "status": "ok" if items else "no_results",
        "query": query,
        "project": project,
        "retrieved_at": _now(),
        "command": command,
        "index_path": str(_basic_home() / "memory.db"),
        "vault_path": vault_path,
        "limit": limit,
        "max_chars": max_chars,
        "count": len(items),
        "truncated": truncated,
        "items": items,
        "retrieval": {
            "backend": "bm",
            "mode": "bm-cli",
            "keyword_only": False,
            "index_used": True,
            "vault_path": vault_path,
        },
        "total_matches": total,
        "more_results": total > len(items),
        "warnings": [],
    }


def basic_search(
    query: str,
    *,
    limit: int = 3,
    max_chars: int = 1200,
    project: str | None = None,
    bm: str | None = None,
) -> dict[str, Any]:
    """Search Basic Memory.

    The default backend reads the configured Markdown vault and never starts a
    subprocess. Passing ``bm`` explicitly keeps the legacy ``bm tool
    search-notes`` backend for compatibility; that path is not used by the
    read-only Supervisor.
    """
    project = project or _default_project()
    query = _validate_query(query)
    limit = _clamp_limit(limit)
    max_chars = _clamp_chars(max_chars)
    if bm is not None:
        return _basic_search_bm(query, limit=limit, max_chars=max_chars, project=project, bm=bm)
    return _basic_search_vault(query, limit=limit, max_chars=max_chars, project=project)


def _normalize_title(value: str) -> str:
    """Casefold and collapse whitespace for title lookup (never for output)."""
    return re.sub(r"\s+", " ", _fold_text(value)).strip()


def _read_note_candidate(path: Path, vault: Path) -> dict[str, Any]:
    """Load one note for a read without ever following a symlink.

    Metadata (title/permalink) is best effort: a file that cannot be returned
    still needs to be findable so the caller gets a specific read status rather
    than a misleading ``not_found``. ``status`` is ``None`` only when ``raw``
    holds the complete, valid UTF-8 file bytes.
    """
    relative = _relative_posix(path, vault)
    candidate: dict[str, Any] = {
        "path": path,
        "file_path": relative,
        "title": path.stem,
        "permalink": None,
        "frontmatter": None,
        "body": "",
        "raw": None,
        "status": None,
        "error": None,
    }
    try:
        info = os.lstat(path)
    except OSError:
        candidate["status"] = "note_unreadable"
        candidate["error"] = f"note is unreadable: {relative}"
        return candidate
    if stat.S_ISLNK(info.st_mode):
        candidate["status"] = "note_symlink"
        candidate["error"] = f"note is a symlink and is never followed: {relative}"
        return candidate
    if not stat.S_ISREG(info.st_mode):
        candidate["status"] = "note_not_regular"
        candidate["error"] = f"note is not a regular file: {relative}"
        return candidate
    oversized = info.st_size > MAX_NOTE_BYTES
    try:
        if oversized:
            with path.open("rb") as handle:
                raw = handle.read(METADATA_PREFIX_BYTES)
        else:
            raw = path.read_bytes()
    except OSError:
        candidate["status"] = "note_unreadable"
        candidate["error"] = f"note is unreadable: {relative}"
        return candidate
    oversized = oversized or len(raw) > MAX_NOTE_BYTES
    try:
        text = raw.decode("utf-8-sig")
        decoded = True
    except UnicodeDecodeError:
        text = raw.decode("utf-8-sig", errors="replace")
        decoded = False
    frontmatter, body, _body_start_line = _parse_frontmatter(text)
    candidate["frontmatter"] = frontmatter
    candidate["body"] = body
    title_value = _frontmatter_get(frontmatter, "title")
    if isinstance(title_value, str) and title_value.strip():
        candidate["title"] = title_value.strip()
    permalink_value = _frontmatter_get(frontmatter, "permalink")
    if isinstance(permalink_value, str) and permalink_value.strip():
        candidate["permalink"] = permalink_value.strip()
    if oversized:
        candidate["status"] = "note_too_large"
        candidate["error"] = f"note is larger than {MAX_NOTE_BYTES} bytes: {relative}"
        return candidate
    if not decoded:
        candidate["status"] = "note_invalid_utf8"
        candidate["error"] = f"note is not valid UTF-8: {relative}"
        return candidate
    candidate["raw"] = raw
    return candidate


def _read_candidates(vault: Path, warnings: list[str] | None = None) -> list[dict[str, Any]]:
    collected = warnings if warnings is not None else []
    return [
        _read_note_candidate(path, vault)
        for path in _iter_markdown_files(vault, collected, include_unsafe=True)
    ]


def _read_candidate_entry(candidate: dict[str, Any]) -> dict[str, Any]:
    return {
        "title": candidate["title"],
        "permalink": candidate["permalink"],
        "file_path": candidate["file_path"],
    }


def _resolve_read_candidate(
    candidates: list[dict[str, Any]],
    identifier: str,
    *,
    project: str,
    vault: Path,
) -> dict[str, Any]:
    """Resolve exact permalink, casefold permalink, exact title, folded title.

    Only frontmatter permalinks are authoritative; a derived permalink is
    reported for provenance but never used to resolve an identifier.
    """
    target = unicodedata.normalize("NFC", identifier)
    folded = _fold_text(identifier)
    normalized_title = _normalize_title(identifier)
    steps = (
        ("permalink", lambda note: note["permalink"] is not None and unicodedata.normalize("NFC", note["permalink"]) == target),
        ("permalink_casefold", lambda note: note["permalink"] is not None and _fold_text(note["permalink"]) == folded),
        ("title", lambda note: unicodedata.normalize("NFC", note["title"]) == target),
        ("title_casefold", lambda note: _normalize_title(note["title"]) == normalized_title),
    )
    for matched_by, predicate in steps:
        matches = [note for note in candidates if predicate(note)]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            matches.sort(key=lambda note: ((note["permalink"] or "").casefold(), note["file_path"]))
            raise MemoryRecallError(
                f"identifier matches multiple notes: {identifier}",
                status="ambiguous_identifier",
                details={
                    "identifier": identifier,
                    "project": project,
                    "matched_by": matched_by,
                    "candidates": [_read_candidate_entry(note) for note in matches],
                },
            )
    raise MemoryRecallError(
        f"note not found in project vault: {identifier}",
        status="not_found",
        details={"identifier": identifier, "project": project, "vault_path": str(vault.absolute())},
    )


def _basic_read_vault(identifier: str, *, max_chars: int, project: str) -> dict[str, Any]:
    vault = _project_vault(project)
    warnings: list[str] = []
    candidates = _read_candidates(vault, warnings)
    if not any(candidate["status"] is None for candidate in candidates):
        for candidate in candidates:
            if candidate["status"] is not None and candidate["error"]:
                _warn(warnings, candidate["error"])
        raise MemoryRecallError(
            "Basic Memory vault contains no readable Markdown notes",
            status="vault_unreadable",
            details={
                "identifier": identifier,
                "project": project,
                "vault_path": str(vault.absolute()),
                "notes_scanned": len(candidates),
                "notes_skipped": sum(1 for candidate in candidates if candidate["status"] is not None),
                "warnings": warnings,
            },
        )
    note = _resolve_read_candidate(candidates, identifier, project=project, vault=vault)
    if note["status"] is not None:
        raise MemoryRecallError(
            note["error"] or f"note cannot be read: {note['file_path']}",
            status=note["status"],
            details={"identifier": identifier, "project": project, "file_path": note["file_path"]},
        )
    raw = note["raw"] if note["raw"] is not None else b""
    body = note["body"]
    content, truncated = _clean(body, max_chars)
    permalink = note["permalink"]
    permalink_source = "frontmatter"
    if permalink is None:
        permalink = _derive_permalink(project, note["file_path"])
        permalink_source = "derived"
    vault_display = str(vault.absolute())
    return {
        "ok": True,
        "source": "basic-memory",
        "status": "ok",
        "identifier": identifier,
        "project": project,
        "retrieved_at": _now(),
        "command": ["memory-recall", "basic-read", identifier, "--project", project, "--max-chars", str(max_chars)],
        "index_path": str(_basic_home() / "memory.db"),
        "vault_path": vault_display,
        "title": note["title"],
        "permalink": permalink,
        "permalink_source": permalink_source,
        "file_path": note["file_path"],
        "frontmatter": _redact(note["frontmatter"]),
        "checksum": hashlib.sha256(raw).hexdigest(),
        "checksum_algorithm": "sha256",
        "truncated": truncated,
        "total_chars": len(body),
        "content": content,
        "retrieval": {
            "backend": VAULT_BACKEND,
            "mode": "read",
            "keyword_only": False,
            "index_used": False,
            "vault_path": vault_display,
            "notes_scanned": len(candidates),
            "notes_skipped": sum(1 for candidate in candidates if candidate["status"] is not None),
        },
    }


def _basic_read_bm(
    identifier: str,
    *,
    max_chars: int,
    project: str,
    bm: str,
) -> dict[str, Any]:
    """Legacy explicit-bm read, kept unchanged for compatibility."""
    executable = _binary(bm, Path.home() / ".local/bin/bm")
    command = [executable, "tool", "read-note", identifier, "--json", "--project", project, "--local"]
    payload = json.loads(_run(command))
    content, truncated = _clean(payload.get("content"), max_chars)
    vault_path = _basic_vault(project)
    return {
        "ok": True,
        "source": "basic-memory",
        "status": "ok",
        "identifier": identifier,
        "project": project,
        "retrieved_at": _now(),
        "command": command,
        "index_path": str(_basic_home() / "memory.db"),
        "vault_path": vault_path,
        "title": payload.get("title"),
        "permalink": payload.get("permalink"),
        "file_path": payload.get("file_path"),
        "frontmatter": _redact(payload.get("frontmatter")),
        "checksum": payload.get("checksum"),
        "truncated": truncated,
        "content": content,
        "retrieval": {
            "backend": "bm",
            "mode": "read",
            "index_used": True,
            "vault_path": vault_path,
        },
    }


def basic_read(
    identifier: str,
    *,
    max_chars: int = 4000,
    project: str | None = None,
    bm: str | None = None,
) -> dict[str, Any]:
    """Read one Basic Memory note.

    The default backend reads the configured Markdown vault and never starts a
    subprocess. Passing ``bm`` explicitly keeps the legacy ``bm tool read-note``
    backend for compatibility.
    """
    project = project or _default_project()
    identifier = _validate_identifier(identifier)
    max_chars = _clamp_chars(max_chars)
    if bm is not None:
        return _basic_read_bm(identifier, max_chars=max_chars, project=project, bm=bm)
    return _basic_read_vault(identifier, max_chars=max_chars, project=project)


def _first_snippet(hit: dict[str, Any], max_chars: int) -> tuple[str, bool]:
    snippets = hit.get("snippets") or []
    if snippets:
        return _clean(snippets[0], max_chars)
    for message in (hit.get("session") or {}).get("messages") or []:
        if message.get("text"):
            return _clean(message["text"], max_chars)
    return "", False


def history_search(
    query: str,
    *,
    limit: int = 3,
    max_chars: int = 1200,
    deja: str | None = None,
) -> dict[str, Any]:
    query = _validate_query(query)
    limit = _clamp_limit(limit)
    max_chars = _clamp_chars(max_chars)
    executable = _binary(deja, Path.home() / ".local/bin/deja")
    command = [executable, "--json", "--limit", str(limit), query]
    payload = json.loads(_run(command))
    items = []
    truncated = False
    for hit in (payload.get("hits") or [])[:limit]:
        session = hit.get("session") or {}
        snippet, cut = _first_snippet(hit, max_chars)
        truncated = truncated or cut
        items.append(
            {
                "session_id": session.get("id"),
                "harness": session.get("harness"),
                "project": session.get("project"),
                "title": session.get("title"),
                "started": session.get("started"),
                "updated": session.get("updated"),
                "score": hit.get("score"),
                "snippet": snippet,
            }
        )
    return {
        "ok": True,
        "source": "deja-vu",
        "query": query,
        "retrieved_at": _now(),
        "command": command,
        "index_path": str(_deja_home() / "index.db"),
        "limit": limit,
        "max_chars": max_chars,
        "count": len(items),
        "truncated": truncated,
        "items": items,
    }


def history_read(
    session_id: str,
    *,
    limit: int = 3,
    max_chars: int = 2000,
    deja: str | None = None,
) -> dict[str, Any]:
    session_id = _validate_session_id(session_id)
    limit = _clamp_limit(limit)
    max_chars = _clamp_chars(max_chars)
    executable = _binary(deja, Path.home() / ".local/bin/deja")
    command = [executable, "show", session_id, "--json", "--limit", str(limit)]
    payload = json.loads(_run(command))
    session = payload.get("session") or {}
    messages = []
    truncated = False
    for message in (session.get("messages") or [])[:limit]:
        text, cut = _clean(message.get("text"), max_chars)
        truncated = truncated or cut
        messages.append({"role": message.get("role"), "text": text})
    return {
        "ok": True,
        "source": "deja-vu",
        "session_id": session.get("id") or session_id,
        "harness": session.get("harness"),
        "project": session.get("project"),
        "title": session.get("title"),
        "started": session.get("started"),
        "updated": session.get("updated"),
        "retrieved_at": _now(),
        "command": command,
        "index_path": str(_deja_home() / "index.db"),
        "window": payload.get("window"),
        "limit": limit,
        "max_chars": max_chars,
        "truncated": truncated,
        "messages": messages,
    }


def sources(*, bm: str | None = None, deja: str | None = None) -> dict[str, Any]:
    """Report configured paths and the Deja version without probing bm.

    ``bm`` is accepted for CLI compatibility but is never resolved or executed;
    ``basic_memory.version`` stays ``None``. Only the Deja version is probed.
    """
    bm_path = _basic_home()
    deja_path = _deja_home()
    deja_bin = _binary(deja, Path.home() / ".local/bin/deja")
    deja_version: str | None = None
    try:
        deja_version = _run([deja_bin, "version"], timeout=10).strip().splitlines()[0]
    except (MemoryRecallError, OSError, IndexError, subprocess.TimeoutExpired):
        deja_version = None
    return {
        "ok": True,
        "basic_memory": {
            "config": str(bm_path / "config.json"),
            "index": str(bm_path / "memory.db"),
            "vault": _basic_vault(_default_project()),
            "version": None,
            "accessible": bm_path.exists(),
        },
        "deja": {
            "index": str(deja_path / "index.db"),
            "version": deja_version,
            "accessible": deja_path.exists(),
        },
    }


def propose(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
    return {
        "ok": False,
        "allowed": False,
        "reason": "MEMORY_WRITE_NOT_ENABLED",
        "message": "M2 is read-only. Use the Basic Memory MCP/CLI review flow outside this wrapper to write an approved candidate.",
    }


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--limit", type=int, default=3)
    parser.add_argument("--max-chars", type=int, default=1200)
    parser.add_argument("--project", default=None)
    parser.add_argument(
        "--bm",
        help=(
            "explicit bm executable (legacy Basic Memory CLI backend) for "
            "basic-search and basic-read; both default to the read-only vault and "
            "only run bm when this is set. history-* accept it for compatibility "
            "but always use --deja"
        ),
    )
    parser.add_argument("--deja")
    parser.add_argument("--format", choices=("json", "text"), default="json")


def _print_result(result: dict[str, Any], fmt: str) -> None:
    if fmt == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if not result.get("ok"):
        print(f"DENY: {result.get('reason')}")
        return
    if "items" in result:
        print(f"{result['source']}: {result['count']} result(s), limit={result['limit']}")
        for item in result["items"]:
            label = item.get("title") or item.get("session_id")
            source = item.get("permalink") or item.get("session_id")
            print(f"- {label} [{source}]")
            print(f"  {item.get('snippet', '').replace(chr(10), ' ')[:200]}")
    elif "messages" in result:
        print(f"deja-vu session {result['session_id']} ({len(result['messages'])} message(s))")
        for message in result["messages"]:
            print(f"- {message.get('role')}: {message.get('text', '').replace(chr(10), ' ')[:200]}")
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="memory-recall", description="Bounded read-only Basic Memory and Deja-vu recall")
    sub = parser.add_subparsers(dest="command", required=True)

    basic_search_parser = sub.add_parser("basic-search", help="search Basic Memory notes")
    basic_search_parser.add_argument("query")
    _add_common(basic_search_parser)
    basic_search_parser.set_defaults(func=lambda args: basic_search(args.query, limit=args.limit, max_chars=args.max_chars, project=args.project, bm=args.bm))

    basic_read_parser = sub.add_parser("basic-read", help="read one Basic Memory note")
    basic_read_parser.add_argument("identifier")
    _add_common(basic_read_parser)
    basic_read_parser.set_defaults(func=lambda args: basic_read(args.identifier, max_chars=args.max_chars, project=args.project, bm=args.bm))

    history_search_parser = sub.add_parser("history-search", help="search Deja-vu sessions")
    history_search_parser.add_argument("query")
    _add_common(history_search_parser)
    history_search_parser.set_defaults(func=lambda args: history_search(args.query, limit=args.limit, max_chars=args.max_chars, deja=args.deja))

    history_read_parser = sub.add_parser("history-read", help="read a bounded window of one Deja-vu session")
    history_read_parser.add_argument("session_id")
    _add_common(history_read_parser)
    history_read_parser.set_defaults(func=lambda args: history_read(args.session_id, limit=args.limit, max_chars=args.max_chars, deja=args.deja))

    propose_parser = sub.add_parser("propose", help="refuse writes; M2 does not enable memory proposals")
    propose_parser.set_defaults(func=lambda args: propose())

    sources_parser = sub.add_parser(
        "sources",
        help="show read-only data locations and the Deja version (never probes bm)",
    )
    sources_parser.add_argument(
        "--bm",
        help="accepted for compatibility; sources never resolves or executes bm",
    )
    sources_parser.add_argument("--deja")
    sources_parser.add_argument("--format", choices=("json", "text"), default="json")
    sources_parser.set_defaults(func=lambda args: sources(bm=args.bm, deja=args.deja))

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = args.func(args)
    except (MemoryRecallError, OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        status = error.status if isinstance(error, MemoryRecallError) else "ERROR"
        details = error.details if isinstance(error, MemoryRecallError) else None
        print(
            json.dumps(
                {"ok": False, "status": status, "error": str(error), "details": details},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 2
    _print_result(result, getattr(args, "format", "json"))
    if result.get("reason") == "MEMORY_WRITE_NOT_ENABLED":
        return 2
    return 0 if result.get("ok", False) else 2


if __name__ == "__main__":
    sys.exit(main())
