"""Host API client: the only surface through which the coordinator can arm or stop DSH.

Three rules, all enforced here rather than in the caller:

1. **Whole-block writes.** ``PUT settings/<block>`` replaces the block, so a partial
   save silently resets fields (``maxAuthorizationAgeSeconds``, ``publicKey``,
   ``spoolDir``, ``executor.prepare``). Every write echoes the full config read
   moments earlier and only the allowlisted fields may differ from the snapshot.
2. **Revision CAS.** Every save carries the block revision it was based on; a ``409``
   means someone else changed the block and is reported as ``SETTINGS_DRIFT``. It is
   never retried.
3. **Allowlist.** The runner may change exactly ``enabled`` and ``config.allowedIssue``.
   Any other difference — including ``executor.prepare`` — is drift and stops the goal.

The client is deliberately dumb: it makes requests and returns parsed JSON. The
*policy* (what may be written, when) lives in ``governance.py``, so the client cannot be
reused by another component to widen the allowlist.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from . import states
from .host_state import SOURCE_BLOCK, read_host_state, read_paused


#: The source block the coordinator arms and disarms. The adapter owns the value; this
#: name is kept so callers have not had to change.
SETTINGS_BLOCK = SOURCE_BLOCK
ALLOWED_FIELD_PATHS = ("enabled", "config.allowedIssue")


class HostError(Exception):
    def __init__(self, reason: str, detail: str, *, status: int | None = None) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail
        self.status = status


def _deep_get(value: dict[str, Any], path: str) -> Any:
    node: Any = value
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return _MISSING
        node = node[part]
    return node


class _Missing:
    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return "<missing>"


_MISSING = _Missing()


def settings_drift(snapshot: dict[str, Any], current: dict[str, Any],
                   *, allowed_paths: tuple[str, ...] = ALLOWED_FIELD_PATHS) -> list[str]:
    """Every path that changed outside the allowlist. Absence counts as drift."""
    changed: list[str] = []
    keys = sorted(set(snapshot) | set(current))
    for key in keys:
        if key == "config":
            continue
        if _deep_get(snapshot, key) is _MISSING and _deep_get(current, key) is _MISSING:
            continue
        if _deep_get(snapshot, key) != _deep_get(current, key):
            changed.append(key)
    config_keys = sorted(set(snapshot.get("config") or {}) | set(current.get("config") or {}))
    for key in config_keys:
        path = f"config.{key}"
        is_missing = key not in (snapshot.get("config") or {})
        # An absent allowedIssue is drift, never "no restriction".
        if path in allowed_paths:
            changed.append(path)
            continue
        if is_missing != (key not in (current.get("config") or {})):
            changed.append(path)
            continue
        if (snapshot.get("config") or {}).get(key) != (current.get("config") or {}).get(key):
            changed.append(path)
    outside = [path for path in changed if path not in allowed_paths]
    return outside


class Host(Protocol):
    """The surface the coordinator and the runner use. One implementation talks HTTP to
    the real panel; one is an in-process fixture used by the isolated tests."""

    def get_settings(self) -> dict[str, Any]: ...
    def get_state(self) -> dict[str, Any]: ...
    def get_block(self, block: str) -> dict[str, Any]: ...
    def put_block(self, block: str, value: dict[str, Any], revision: int) -> dict[str, Any]: ...
    def pause(self, paused: bool) -> dict[str, Any]: ...
    def list_tickets(self, state: str | None = None) -> dict[str, Any]: ...
    def get_ticket(self, ticket_id: str) -> dict[str, Any]: ...
    def stop_ticket(self, ticket_id: str) -> dict[str, Any]: ...
    def retry_ticket(self, ticket_id: str) -> dict[str, Any]: ...


@dataclass
class PanelHost:
    """Loopback panel client. The panel is an internal operator surface, not a published
    contract: it requires ``x-orchestrator-request: 1``, a matching ``Host`` header, and
    a ``revision`` on every save (N6 in the design's notes)."""

    base_url: str
    timeout: float = 10.0

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = self.base_url.rstrip("/") + "/" + path.lstrip("/")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("x-orchestrator-request", "1")
        request.add_header("accept", "application/json")
        if data is not None:
            request.add_header("content-type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            payload = {}
            try:
                payload = json.loads(error.read().decode("utf-8"))
            except Exception:  # pragma: no cover - non-JSON error body
                payload = {"error": str(error)}
            if error.code == 409:
                raise HostError(states.R_SETTINGS_DRIFT,
                                f"{method} {path}: stale revision ({payload.get('error')})",
                                status=error.code) from error
            raise HostError(states.R_SETTINGS_DRIFT, f"{method} {path}: {error.code} {payload.get('error')}",
                            status=error.code) from error
        except (urllib.error.URLError, TimeoutError) as error:
            raise HostError(states.R_SETTINGS_DRIFT, f"{method} {path}: cannot reach the panel: {error}") from error

    def get_settings(self) -> dict[str, Any]:
        return self._request("GET", "settings")

    def get_state(self) -> dict[str, Any]:
        """``GET state``: the authoritative read of the executor pause flag.

        The settings view carries no ``paused``, so a caller must never take it from
        ``GET settings``; see :mod:`goal_coordinator.host_state`.
        """
        return self._request("GET", "state")

    def get_block(self, block: str) -> dict[str, Any]:
        """One settings block, derived from the authoritative views.

        The panel has no ``GET settings/<block>`` route. ``source:<id>`` and the
        ``policy``/``eval``/``executor`` blocks come from the settings view; ``pause``
        comes from ``GET state`` and carries no revision, because the panel does not
        expose one.
        """
        if block == "pause":
            return {"block": "pause", "revision": None, "value": {"paused": read_paused(self)}}
        state = read_host_state(self)
        if block.startswith("source:"):
            source = state.source(block)
            return {"block": block, "revision": source.revision,
                    "value": {"enabled": source.enabled, "config": dict(source.config)}}
        return state.block(block)

    def put_block(self, block: str, value: dict[str, Any], revision: int) -> dict[str, Any]:
        return self._request("PUT", f"settings/{block}", {"value": value, "revision": revision})

    def pause(self, paused: bool) -> dict[str, Any]:
        return self._request("POST", "executor/pause", {"paused": paused})

    def list_tickets(self, state: str | None = None) -> dict[str, Any]:
        query = f"?state={state}" if state else ""
        return self._request("GET", f"tickets{query}")

    def get_ticket(self, ticket_id: str) -> dict[str, Any]:
        return self._request("GET", f"tickets/{ticket_id}")

    def stop_ticket(self, ticket_id: str) -> dict[str, Any]:
        return self._request("POST", f"tickets/{ticket_id}/stop")

    def retry_ticket(self, ticket_id: str) -> dict[str, Any]:
        return self._request("POST", f"tickets/{ticket_id}/retry")

    def probe(self) -> dict[str, Any]:
        """Pre-flight probe pinned by the design (N6): read the host status once.

        Both the pause flag and the settings view are read through the adapter, so the
        probe reports the same facts the coordinator will act on and never invents a
        ``pause`` revision the panel does not expose.
        """
        state = read_host_state(self)
        source = state.sources.get("local-operator")
        return {
            "ok": source is not None,
            "policy_version": state.policy_version,
            "source_revision": source.revision if source else None,
            "executor_revision": state.block_revisions.get("executor"),
            "paused": state.paused,
            "pause_read": state.state_read,
            "block_value": ({"enabled": source.enabled, "config": dict(source.config)}
                            if source else None),
        }


# --- governance: the only place that decides what may be written -----------------------------------------------

def build_armed_value(snapshot_config: dict[str, Any], *, issue: int) -> dict[str, Any]:
    """The value sent in a PUT: the full snapshot echoed, only allowedIssue changed."""
    value = {"enabled": True, "config": json.loads(json.dumps(snapshot_config))}
    value["config"]["allowedIssue"] = int(issue)
    return value


def build_disarmed_value(snapshot_config: dict[str, Any]) -> dict[str, Any]:
    """Disarm: enabled=false and allowedIssue removed, everything else echoed."""
    config = json.loads(json.dumps(snapshot_config))
    config.pop("allowedIssue", None)
    return {"enabled": False, "config": config}


def write_allowed(*, before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """Return every changed path that is outside the allowlist (empty == legal write)."""
    changes: list[str] = []
    if before.get("enabled") != after.get("enabled"):
        changes.append("enabled")
    config_before = dict(before.get("config") or {})
    config_after = dict(after.get("config") or {})
    for key in sorted(set(config_before) | set(config_after)):
        if config_before.get(key) != config_after.get(key) or (key in config_before) != (key in config_after):
            changes.append(f"config.{key}")
    return [path for path in changes if path not in ALLOWED_FIELD_PATHS]


def prepare_drift(snapshot: dict[str, Any], manager: dict[str, Any]) -> bool:
    """``executor.prepare`` is a single global setting; the runner refuses to arm the host
    when it is not the reviewed string, because it runs shell as the operator."""
    return snapshot.get("prepare") != manager.get("prepare")


def allowed_issue_drift(block_value: dict[str, Any], *, live_issue: int | None) -> str | None:
    """``allowedIssue`` must be present and equal to the live Issue while a ticket works.

    An absent ``allowedIssue`` is treated as drift, never as "no restriction": the Vendor
    reads an absent field as "any Issue is approvable", which is the opposite of what the
    coordinator wants during a run.
    """
    config = (block_value or {}).get("config") or {}
    if live_issue is None:
        return None
    if "allowedIssue" not in config:
        return "ALLOWED_ISSUE_ABSENT"
    if config.get("allowedIssue") != live_issue:
        return "ALLOWED_ISSUE_MISMATCH"
    return None


def spool_approvals(spool_dir: str | Path) -> list[Path]:
    """Exactly the ``approval-*.json`` records; ``audit.jsonl`` and ``replies.jsonl`` live
    in the same directory and must never be touched."""
    directory = Path(spool_dir).expanduser()
    if not directory.exists():
        return []
    return sorted(path for path in directory.iterdir() if path.is_file() and path.name.startswith("approval-"))
