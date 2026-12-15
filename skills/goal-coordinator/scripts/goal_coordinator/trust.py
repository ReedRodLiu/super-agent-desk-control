"""The trust boundary: what the coordinator may read about signatures, gate and spool.

Everything here is *read-only*. The coordinator never signs, never holds a key, and
never claims an OS-level boundary. What it can do is:

* ask whether the Store's Key-Value records say an Issue was already authorised
  (``local-operator-issue:<repo>#<n>``) — the replay guard;
* read the shared write-gate status so it can refuse on a conflict rather than take over;
* locate the spool and the held approvals directory, and move a file between them
  without re-serialising it.

The real deployment reads the Store through a **read-only connection to the Store
itself** (``file:<path>?mode=ro``) — M4 §四 condition 3 retired the JSON export, because
an export is a copy and a copy can be stale, and "no consumption record in a stale copy"
must never be read as "consumed" or "unconsumed".

"Must never be read as unconsumed" is the load-bearing half, and it is why
:meth:`ReadOnlyTrust.store_snapshot` returns a :class:`StoreSnapshot` rather than a plain
map: ``ok=False`` means the bytes came from a copy, or the Store could not be read, and
every consumer that needs *absence* (the one-Issue replay guard, the "approval not yet
consumed" stop fact) must then answer "unproven" instead of "clean". Positive evidence —
a record that *is* there — counts no matter where it was read from.
"""

from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import gate_status as gate_status_probe
from . import states


class TrustError(Exception):
    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


SQLITE_MAGIC = b"SQLite format 3\x00"

STORE_NOT_CONFIGURED = "STORE_NOT_CONFIGURED"
STORE_UNREADABLE = "STORE_UNREADABLE"
STORE_IS_A_COPY = "STORE_IS_A_COPY"


@dataclass(frozen=True)
class StoreSnapshot:
    """What the Store said, and whether its *silence* means anything.

    ``ok`` is the load-bearing field: only when it is true may a caller conclude that a
    record is absent. A copy (JSON export) or an unreadable Store still yields whatever
    records it contains — positive evidence ("this Issue was already authorised") is
    real no matter how the bytes were obtained — but its silence proves nothing, and
    "no consumption record" is exactly the kind of silence a stop must not trust.
    """

    ok: bool
    kv: dict[str, Any]
    error: str | None = None
    source: str = ""


def read_store(path: Path | None) -> StoreSnapshot:
    """The Store's KV map plus whether absence is meaningful (M4 §四 condition 3).

    * the Vendor's own ``orchestrator.sqlite`` — ``file:...?mode=ro``, the production
      shape, and the only shape whose silence means "no record";
    * a JSON export — a copy. Its records still count as *evidence of consumption*, but
      a missing record in a copy must never be read as "not consumed";
    * no path, a missing file, a corrupt file — unproven, never clean.
    """
    if path is None:
        return StoreSnapshot(False, {}, STORE_NOT_CONFIGURED,
                             "no Store configured: pass --store-export <the Store's own path>")
    path = Path(path)
    try:
        with path.open("rb") as handle:
            is_sqlite = handle.read(len(SQLITE_MAGIC)) == SQLITE_MAGIC
    except OSError as error:
        return StoreSnapshot(False, {}, f"{STORE_UNREADABLE}: {error}", str(path))
    if not is_sqlite:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            return StoreSnapshot(False, {}, f"{STORE_UNREADABLE}: {error}", str(path))
        # S13: a malformed copy is unproven, not a crash. ``dict("owned")`` raises.
        if not isinstance(payload, dict):
            return StoreSnapshot(False, {}, f"{STORE_UNREADABLE}: the copy is not an object", str(path))
        try:
            kv = payload.get("kv") if "kv" in payload else payload
            records = dict(kv or {}) if isinstance(kv, (dict, list, tuple)) else {}
        except (TypeError, ValueError) as error:
            return StoreSnapshot(False, {}, f"{STORE_UNREADABLE}: {error}", str(path))
        if not isinstance(kv if "kv" in payload else payload, dict):
            return StoreSnapshot(False, {}, f"{STORE_UNREADABLE}: the copy's kv is not a map", str(path))
        return StoreSnapshot(False, records, STORE_IS_A_COPY,
                             f"{path} is a copy of the Store; a missing record in a copy proves nothing")
    try:
        # S12: the path is operator-supplied and must be escaped into the URI. A raw
        # f-string lets ``?`` or ``#`` truncate the filename, so SQLite opens (and
        # accepts writes to) a *different* database than the one the operator named.
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5.0)
    except sqlite3.Error as error:
        return StoreSnapshot(False, {}, f"{STORE_UNREADABLE}: {error}", str(path))
    records: dict[str, Any] = {}
    try:
        for key, value in connection.execute("select key, value from kv"):
            try:
                records[str(key)] = json.loads(value)
            except (TypeError, ValueError):
                records[str(key)] = value
    except sqlite3.Error as error:
        return StoreSnapshot(False, {}, f"{STORE_UNREADABLE}: {error}", str(path))
    finally:
        connection.close()
    return StoreSnapshot(True, records, None, str(path))


@dataclass
class ReadOnlyTrust:
    spool_dir: Path
    approvals_dir: Path
    quarantine_dir: Path
    public_key_path: str
    store_export: Path | None = None
    gate_state_dir: str | None = None
    gate_script: str | None = None
    gate_ticket: str | None = None
    gate_token: str | None = None
    store_copy_is_store: bool = False
    _extra_kv: dict[str, Any] = field(default_factory=dict)

    # -- key material -----------------------------------------------------------------------------------------

    def public_key_text(self) -> str:
        return Path(self.public_key_path).expanduser().read_text(encoding="utf-8").strip() + "\n"

    def signing_key_reachable(self) -> dict[str, Any]:
        """Fail-closed convenience check: is any signing material reachable from here?

        This is a same-trust-domain guard, not an OS boundary: a same-UID process can
        still read a private key. It protects against *accident* — a runner started in a
        shell that exported the key — not against a hostile operator.
        """
        findings: list[str] = []
        if os.environ.get("GOAL_OPERATOR_KEY"):
            findings.append("GOAL_OPERATOR_KEY is set in the runner environment")
        for key, value in os.environ.items():
            if key in {"HOME", "PATH", "PWD", "SHELL", "TMPDIR"} or not value:
                continue
            lowered = str(value).lower()
            if (".pem" in lowered or "private" in lowered) and "public" not in lowered:
                candidate = Path(str(value)).expanduser()
                if candidate.exists() and candidate.is_file():
                    findings.append(f"{key} reaches key-looking material at {candidate}")
        runtime_root = Path(self.spool_dir).expanduser().parent
        for candidate in runtime_root.rglob("*") if runtime_root.exists() else []:
            if candidate.is_file() and candidate.suffix in {".pem", ".key"} and "public" not in candidate.name:
                findings.append(f"key material inside the runtime tree: {candidate}")
        return {"ok": not findings, "findings": findings,
                "boundary": "same-trust-domain convenience check, not OS isolation"}

    # -- store KV ---------------------------------------------------------------------------------------------

    def store_snapshot(self) -> StoreSnapshot:
        """The Store, with the one thing a copy cannot provide: meaningful silence.

        A rig whose Store *is* a JSON file (the fixture world, and the R6 harness that
        drives the real CLI against a fixture bridge) declares that with
        ``store_copy_is_store=True``. Production never does: there the Store is
        ``orchestrator.sqlite``, and a JSON export is a copy.
        """
        if self.store_export is None:
            if self.store_copy_is_store or self._extra_kv:
                return StoreSnapshot(True, dict(self._extra_kv), None, "in-memory (fixture)")
            return StoreSnapshot(False, {}, STORE_NOT_CONFIGURED,
                                 "no Store configured: pass --store-export <the Store's own path>")
        snapshot = read_store(Path(self.store_export))
        records = dict(snapshot.kv)
        records.update(self._extra_kv)
        if snapshot.ok or (snapshot.error == STORE_IS_A_COPY and self.store_copy_is_store):
            return StoreSnapshot(True, records, None, snapshot.source)
        return StoreSnapshot(False, records, snapshot.error, snapshot.source)

    def store_status(self) -> dict[str, Any]:
        """A human-readable answer to "can this rig's Store be trusted about silence?"."""
        snapshot = self.store_snapshot()
        return {"ok": snapshot.ok, "error": snapshot.error, "source": snapshot.source,
                "records": len(snapshot.kv)}

    def _kv(self) -> dict[str, Any]:
        records = self.store_snapshot().kv
        records.update(self._extra_kv)
        return records

    def issue_authorised(self, issue_key: str) -> str | None:
        """The Store's own replay guard: ``local-operator-issue:<repo>#<n>``."""
        value = self._kv().get(f"local-operator-issue:{issue_key}")
        if isinstance(value, dict):
            return value.get("approvalId") or value.get("id") or json.dumps(value)
        return value

    def approval_state(self, approval_id: str) -> dict[str, Any] | None:
        value = self._kv().get(f"local-operator-approval:{approval_id}")
        return value if isinstance(value, dict) else None

    def record_issue_authorised(self, issue_key: str, approval_id: str) -> None:
        """Fixture-only: model the Store write the host performs after it accepts a record."""
        self._extra_kv[f"local-operator-issue:{issue_key}"] = {"approvalId": approval_id}

    # -- gate -------------------------------------------------------------------------------------------------

    def gate_status(self) -> dict[str, Any]:
        """Ask the Gate, never guess at its files (M1-T2).

        Three distinct answers are possible and the caller must not collapse them:

        * ``configured: False, verified: False`` — this rig has no gate at all (fixtures);
        * ``verified: True, held: bool`` — the Gate answered for itself;
        * ``verified: False, error: <code>`` — a gate *is* configured but could not be read.

        The last case is the dangerous one: it must never be reported as idle.
        """
        return gate_status_probe.facts(self.gate_state_dir)

    def gate_takeover(self) -> None:
        raise TrustError(states.R_GATE_CONFLICT, "the coordinator never takes over a gate lease")


def fixture_trust(root: Path, *, public_key_path: str) -> ReadOnlyTrust:
    root = Path(root)
    return ReadOnlyTrust(
        spool_dir=root / "local-operator/spool",
        approvals_dir=root / "local-operator/held",
        quarantine_dir=root / "local-operator/quarantine",
        public_key_path=public_key_path,
        store_export=root / "store-export.json",
        store_copy_is_store=True,
        gate_state_dir=str(root / "write-gate"),
    )
