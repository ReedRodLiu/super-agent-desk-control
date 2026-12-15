"""The Gate's status, asked from the Gate — never inferred from its private files.

The coordinator used to decide whether the write gate was idle by globbing
``<gate-state-dir>/*.held``. That file never existed: the real gate keeps a single
``write-gate.json`` lease next to ``write-gate.lock`` and ``write-gate-audit.jsonl``
(``skills/host-execution-gate/scripts/host_gate.py`` ``LEASE_NAME``/``LOCK_NAME``/
``AUDIT_NAME``), so ``Governance.preflight`` could never raise ``R_GATE_CONFLICT`` in
production and the "gate is free" claim was an unverified assumption.

M1-T2 replaces the guess with the interface the gate already publishes:
``host_gate.py status --state-dir <dir> --json`` returns the live lease, whether its
holder/owner/child are alive, whether it is stale or expired. Three outcomes are kept
apart on purpose:

* **configured and answered** — the gate's own verdict, ``verified: True``;
* **configured but unreadable** — ``ok: False`` with a reason; callers must treat this as
  *not* idle (fail closed) and never as "free";
* **not configured** — ``configured: False``; a fixture or a bare test rig has no gate, and
  callers may proceed only while saying so explicitly.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

GATE_ENV = "DSH_WRITE_GATE_SCRIPT"
PYTHON_ENV = "DSH_WRITE_GATE_PYTHON"
SCRIPT_RELATIVE = Path("skills") / "host-execution-gate" / "scripts" / "host_gate.py"
DEFAULT_TIMEOUT = 30.0


class GateStatusError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def gate_script() -> Path:
    """Locate ``host_gate.py``: explicit env first, then the checkout this code lives in."""
    override = os.environ.get(GATE_ENV)
    if override:
        path = Path(override).expanduser()
        if not path.is_file():
            raise GateStatusError("GATE_SCRIPT_MISSING", f"{GATE_ENV} points at {path}, which is not a file")
        return path
    for parent in Path(__file__).resolve().parents:
        candidate = parent / SCRIPT_RELATIVE
        if candidate.is_file():
            return candidate
    raise GateStatusError("GATE_SCRIPT_MISSING", f"no host_gate.py found under any parent of {Path(__file__).resolve()}")


def python_bin() -> str:
    return os.environ.get(PYTHON_ENV) or sys.executable or "python3"


def _unreadable_lease(path: Path) -> str | None:
    """Why a lease file the Gate reported absent is not honestly absent, or None.

    Shapes that must never be read as "no lease":
      * the path exists but cannot be inspected (mode, ownership, I/O error);
      * it is a **symlink** — `Path.exists()` follows links, so a dangling link reads as
        "absent" and a link to /dev/null reads as "empty" (security review R2-F1). The Gate
        never writes a symlink, so one is tampering or a mistake: fail closed;
      * it is not a regular file (a FIFO, a directory, a device);
      * it is a zero-byte file. An earlier revision exempted this, on the theory that
        `host_gate.py` created the path before writing; that was wrong. `write_lease` is atomic
        (`tmp` + `os.replace`) and 2,013,403 samples across a live hold never observed a
        zero-byte lease, so an empty one is somebody else's artefact (security review R2-F5);
      * it is not JSON, is not UTF-8, or parses without a token.
    """
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        return f"{path} cannot be inspected ({error}); a lease that cannot be inspected is not absent"
    if stat.S_ISLNK(info.st_mode):
        return (f"{path} is a symbolic link; the gate never writes one, and `exists()` would "
                f"read its target, so it cannot be evidence of 'no lease'")
    if not stat.S_ISREG(info.st_mode):
        return f"{path} is not a regular file; it cannot be evidence of 'no lease'"
    if info.st_size == 0:
        return (f"{path} exists but is empty; the gate writes leases atomically, so an empty "
                f"file is not a lease the gate wrote and is not proof of 'no lease'")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as error:
        return f"{path} exists but cannot be read ({error}); a lease that cannot be read is not absent"
    except UnicodeDecodeError as error:
        return f"{path} exists but is not UTF-8 ({error}); a lease that cannot be decoded is not absent"
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return f"{path} exists but is not valid JSON; a lease that cannot be parsed is not absent"
    if not isinstance(value, dict) or not value.get("token"):
        return f"{path} exists but carries no lease token; the gate reported no lease for it"
    return None


def _ask(state_path: Path, script: Path) -> dict[str, Any]:
    """One ``host_gate.py status`` call, parsed and sanity-checked. Raises on refusal."""
    command = [python_bin(), str(script), "status", "--state-dir", str(state_path), "--json"]
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   timeout=DEFAULT_TIMEOUT, check=False)
    except FileNotFoundError as error:
        raise GateStatusError("GATE_UNREADABLE", f"cannot run {python_bin()}: {error}") from error
    except subprocess.TimeoutExpired as error:
        raise GateStatusError("GATE_UNREADABLE", f"host_gate.py status timed out after {DEFAULT_TIMEOUT}s") from error
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise GateStatusError("GATE_UNREADABLE",
                              f"host_gate.py status exited {completed.returncode}: {detail[:400]}")
    try:
        parsed = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise GateStatusError("GATE_UNREADABLE", f"host_gate.py status returned no JSON: {completed.stdout[:300]}") from error
    if not isinstance(parsed, dict) or parsed.get("ok") is not True:
        raise GateStatusError("GATE_UNREADABLE", f"host_gate.py status refused: {json.dumps(parsed)[:300]}")
    return parsed


def status(state_dir: str | Path) -> dict[str, Any]:
    """Run ``host_gate.py status --json`` and return its verdict."""
    state_path = Path(state_dir).expanduser()
    script = gate_script()
    parsed = _ask(state_path, script)
    # F-7 (security review): `host_gate.py`'s `read_lease()` returns None for BOTH "no file" and
    # "file I could not parse/read", so `status()` answers `{"ok": true, "held": false}` for a
    # truncated, corrupt or permission-000 lease. That is the pilot-4 lie in a new place: a lease
    # we cannot read is not an empty lease.
    #
    # The probe stays the authority — this is a cross-check, not a second Gate state machine.
    lease_file = state_path / "write-gate.json"
    if parsed.get("held") is not True and not parsed.get("stale") and not parsed.get("expired") \
            and not parsed.get("lease"):
        problem = _unreadable_lease(lease_file)
        if problem:
            # The probe ran *before* this read, so a lease created in that gap would look like a
            # disagreement. Re-read once through the Gate before refusing: the second answer
            # either shows the lease (and agrees) or the disagreement is real.
            second = _ask(state_path, script)
            # Accept the retry only when the canonical classifier would NOT call it idle.
            # Accepting on "any lease field is truthy" was subtly wider than normalise()'s own
            # rule (security review R3-INFO-2): a fact with `lease` set but held/stale/expired
            # all false passes that predicate and still classifies idle. The real host_gate
            # computes held and stale as strict complements, so this is unreachable through it —
            # but the narrower test costs nothing and removes the reasoning step.
            from . import gate_facts as _facts  # local: avoid a cycle at import time
            if _facts.normalise(dict(second, ticket=(second.get("lease") or {}).get("ticket_id")
                                     or (second.get("lease") or {}).get("ticket")))["state"] != _facts.IDLE:
                parsed = second
            else:
                raise GateStatusError("GATE_UNREADABLE", problem)
    lease = parsed.get("lease") or {}
    parsed.setdefault("held", bool(parsed.get("holder_alive") or parsed.get("child_alive")))
    parsed["ticket"] = lease.get("ticket_id") or lease.get("ticket")
    parsed["repository"] = lease.get("repository")
    return parsed


# --- the one Gate fact contract (M4-C1 pilot 4, §B1) -----------------------------------------------
#
# `gate_facts` owns the vocabulary and the mapping; this module owns the probe. `facts()` is the
# only place a *probe* becomes a Gate fact, so no consumer has to interpret `ok`/`held`/`lease`.

from . import gate_facts as _gate_facts

NOT_CONFIGURED = _gate_facts.NOT_CONFIGURED
UNREADABLE = _gate_facts.UNREADABLE
IDLE = _gate_facts.IDLE
HELD = _gate_facts.HELD
STALE = _gate_facts.STALE
STATES = _gate_facts.STATES
state_of = _gate_facts.state_of
is_idle = _gate_facts.is_idle
refusal = _gate_facts.refusal


def facts(state_dir: str | Path | None) -> dict[str, Any]:
    """Ask the Gate once and return the canonical Gate fact. Never raises, never guesses."""
    if state_dir is None or str(state_dir) == "":
        return _gate_facts.not_configured()
    try:
        answer = status(state_dir)
    except GateStatusError as error:
        return _gate_facts.unreadable(error.code, error.detail, state_dir=str(state_dir))
    except Exception as error:  # noqa: BLE001 - a probe that cannot run is unreadable, never idle
        # GS-2/G-2: the docstring says "never raises"; a broken interpreter, a permission
        # error or an OS-level failure is the same answer as a refused probe.
        return _gate_facts.unreadable("GATE_UNREADABLE", f"{type(error).__name__}: {error}",
                                      state_dir=str(state_dir))
    answer.setdefault("state_dir", str(state_dir))
    fact = _gate_facts.normalise(answer)
    fact["state_dir"] = str(state_dir)
    return fact
