"""Shared primitives: canonical hashing, atomic writes, append-only log, locks, clocks.

Nothing here talks to GitHub, DSH or a signing key. The durability claims
(atomic ledger write, hash-chained event log, exclusive runner lock) are
implemented here and proved by ``tests/test_ledger.py``.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import secrets
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def canonical_json(value: Any) -> str:
    """The exact bytes a hash covers: sorted keys, no insignificant whitespace."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_json(value: Any) -> str:
    return sha256_text(canonical_json(value))


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_iso(value: str) -> datetime:
    text = str(value).strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def seconds_between(start: str, end: str) -> float:
    return (parse_iso(end) - parse_iso(start)).total_seconds()


def new_goal_id() -> str:
    return "g-" + secrets.token_hex(8)


def read_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def ensure_dir(path: str | Path, mode: int = 0o700) -> Path:
    target = Path(path)
    target.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target, mode)
    except OSError:  # pragma: no cover - restrictive umask only
        pass
    return target


def atomic_write_text(path: str | Path, text: str, *, mode: int = 0o600) -> None:
    """Write to a temp file in the same directory, fsync, rename, fsync the directory.

    A reader never observes a partially written ledger: the rename is atomic within
    one filesystem, and the directory fsync makes the rename durable.
    """
    target = Path(path)
    ensure_dir(target.parent)
    fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    directory = os.open(str(target.parent), os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def atomic_write_json(path: str | Path, value: Any, *, mode: int = 0o600) -> None:
    atomic_write_text(path, json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", mode=mode)


def append_line(path: str | Path, line: str) -> None:
    """Append one line and fsync it, so a crash cannot lose an accepted transition."""
    target = Path(path)
    ensure_dir(target.parent)
    with open(target, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.chmod(target, 0o600)
    except OSError:  # pragma: no cover
        pass


def event_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    return sha256_json({**payload, "prev": prev_hash})


@contextmanager
def file_lock(path: str | Path, *, blocking: bool = True) -> Iterator[bool]:
    """Exclusive ``flock`` on ``path``; yields True when the lock was acquired.

    ``flock`` is released by the kernel when the process dies, which is why the
    runner lock is the dead-man anchor rather than a pid file.
    """
    target = Path(path)
    ensure_dir(target.parent)
    handle = open(target, "a+")
    acquired = False
    try:
        flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
        try:
            fcntl.flock(handle, flags)
            acquired = True
        except BlockingIOError:
            acquired = False
        yield acquired
    finally:
        if acquired:
            try:
                fcntl.flock(handle, fcntl.LOCK_UN)
            except OSError:  # pragma: no cover
                pass
        handle.close()


def write_lock_holder(path: str | Path, pid: int, started_at: str) -> None:
    """Record the holder for diagnostics. Advisory only: the flock is authoritative."""
    atomic_write_text(path, f"pid={pid}\nstarted_at={started_at}\n")


def read_lock_holder(path: str | Path) -> dict[str, Any]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return {}
    facts: dict[str, Any] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            facts[key.strip()] = value.strip()
    return facts


def pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def monotonic_seconds() -> float:
    return time.monotonic()
