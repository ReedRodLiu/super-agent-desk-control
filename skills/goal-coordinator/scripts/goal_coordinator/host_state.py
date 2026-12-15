"""Host status adapter: the single, auditable read of the DSH panel's run state.

Why this module exists
----------------------
The DSH panel exposes two *different* views of "settings", and they disagree:

* ``GET /orchestrator/api/settings`` returns the narrow panel view —
  ``{policyVersion, blocks: {policy, eval, executor}, sources: [...], environment}``.
  It has **no** ``paused`` and **no** ``pause`` block.
* ``GET /orchestrator/api/state`` returns ``{setup, load, masterId, paused, health}``,
  which is the supported read for the executor pause flag.

An earlier revision of this coordinator read ``paused`` out of the settings view. Its
own fixture modelled that shape, so the unit tests could not see the difference; against
the real panel the value was always ``None``, which meant ``detect_dead_man`` never fired
and ``disarm`` could never prove a clean stop. This module is now the single place that
decides where each host fact comes from, so no caller can silently infer ``paused``
from a document that never carried it.

Contract enforced here
----------------------
1. ``paused`` is read from ``GET state`` only. It is never taken from the settings view
   and never defaulted to ``None``.
2. ``paused`` must be exactly a ``bool``. A missing field or a wrong type raises
   ``HostStateError`` — "unknown" is not "not paused".
3. One ``HostState`` is produced from reads made back-to-back. Callers must not stitch
   a ``paused`` from one read onto a source block read at another time.
4. Every read records where it came from and when, so evidence can show provenance and
   the revision each write was based on.
5. A failed read raises rather than returning a half-filled state.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from .util import now_iso


STATE_READ = "GET /orchestrator/api/state"
SETTINGS_READ = "GET /orchestrator/api/settings"

#: The source block the coordinator arms and disarms.
SOURCE_BLOCK = "source:local-operator"

#: Blocks the panel's settings view carries. ``pause`` is deliberately absent: the
#: panel's settings view does not include it, so it must never be read from there.
PANEL_BLOCKS = ("policy", "eval", "executor")


class HostStateError(Exception):
    """The host could not be read, or returned a value this adapter cannot trust."""


@dataclass(frozen=True)
class SourceState:
    """One ``source:<id>`` entry of the panel settings view."""

    id: str
    enabled: bool
    config: Mapping[str, Any]
    revision: int


@dataclass(frozen=True)
class HostState:
    """One consistent read of the host, captured back-to-back."""

    paused: bool
    sources: Mapping[str, SourceState]
    block_values: Mapping[str, Any]
    block_revisions: Mapping[str, int]
    policy_version: str | None
    active_workers: int | None
    state_read: str
    settings_read: str
    captured_at: str

    def source(self, block: str) -> SourceState:
        """The state of ``source:<id>``, or ``HostStateError`` when it is absent."""
        if not block.startswith("source:"):
            raise HostStateError(f"{block!r} is not a source block")
        id_ = block[len("source:"):]
        try:
            return self.sources[id_]
        except KeyError:
            raise HostStateError(f"source {id_!r} is not in the settings view") from None

    def block(self, name: str) -> dict[str, Any]:
        """``policy``/``eval``/``executor`` as ``{block, revision, value}``.

        ``pause`` is not a settings block: it has no revision on the panel and must be
        read through :func:`read_paused` instead.
        """
        if name == "pause":
            raise HostStateError(
                f"'pause' is not a settings block in the panel view; read it from {STATE_READ}")
        if name not in self.block_revisions:
            raise HostStateError(f"block {name!r} is not in the panel settings view")
        return {"block": name, "revision": self.block_revisions[name],
                "value": self.block_values[name]}

    def armed(self, block: str = SOURCE_BLOCK) -> bool:
        """Armed = the given source is enabled and the host is not paused.

        ``paused`` is a ``bool`` by construction, so a host that cannot be read never
        reaches this expression.
        """
        return self.source(block).enabled and not self.paused


def parse_state_view(payload: Any, *, source: str = STATE_READ) -> bool:
    """Extract the authoritative pause flag, fail-closed on anything else."""
    if not isinstance(payload, dict):
        raise HostStateError(f"{source} did not return an object")
    if "paused" not in payload:
        raise HostStateError(f"{source} returned no 'paused' field")
    paused = payload["paused"]
    if not isinstance(paused, bool):
        raise HostStateError(
            f"{source} returned 'paused' of type {type(paused).__name__}, expected bool")
    return paused


def parse_settings_view(payload: Any, *, source: str = SETTINGS_READ):
    """Parse the panel settings view into sources, block values and revisions."""
    if not isinstance(payload, dict):
        raise HostStateError(f"{source} did not return an object")
    blocks = payload.get("blocks")
    if not isinstance(blocks, dict):
        raise HostStateError(f"{source} returned no 'blocks' object")
    block_values: dict[str, Any] = {}
    block_revisions: dict[str, int] = {}
    for name in PANEL_BLOCKS:
        entry = blocks.get(name)
        if not isinstance(entry, dict):
            raise HostStateError(f"{source} returned no '{name}' block")
        value = entry.get("value")
        if not isinstance(value, dict):
            raise HostStateError(f"{source} returned a non-object value for '{name}'")
        revision = entry.get("revision")
        if not isinstance(revision, int) or isinstance(revision, bool):
            raise HostStateError(f"{source} returned a non-integer revision for '{name}'")
        block_values[name] = value
        block_revisions[name] = revision

    raw_sources = payload.get("sources")
    if not isinstance(raw_sources, list):
        raise HostStateError(f"{source} returned no 'sources' array")
    sources: dict[str, SourceState] = {}
    for entry in raw_sources:
        if not isinstance(entry, dict):
            raise HostStateError(f"{source} returned a non-object source entry")
        sid = entry.get("id")
        if not isinstance(sid, str) or not sid:
            raise HostStateError(f"{source} returned a source entry with no id")
        value = entry.get("value")
        if not isinstance(value, dict):
            raise HostStateError(f"{source} returned a non-object value for source {sid!r}")
        enabled = value.get("enabled")
        if not isinstance(enabled, bool):
            raise HostStateError(f"{source} returned a non-boolean 'enabled' for source {sid!r}")
        config = value.get("config")
        if config is None:
            config = {}
        if not isinstance(config, dict):
            raise HostStateError(f"{source} returned a non-object 'config' for source {sid!r}")
        revision = entry.get("revision")
        if not isinstance(revision, int) or isinstance(revision, bool):
            raise HostStateError(f"{source} returned a non-integer revision for source {sid!r}")
        sources[sid] = SourceState(id=sid, enabled=enabled, config=config, revision=revision)

    policy_version = payload.get("policyVersion")
    if policy_version is not None and not isinstance(policy_version, str):
        raise HostStateError(f"{source} returned a non-string 'policyVersion'")
    return sources, block_values, block_revisions, policy_version


def read_paused(host: Any) -> bool:
    """The authoritative pause flag alone. Never defaulted, never inferred."""
    try:
        return parse_state_view(host.get_state())
    except HostStateError:
        raise
    except Exception as error:  # noqa: BLE001 - a read failure is never "not paused"
        raise HostStateError(f"cannot read the pause state from {STATE_READ}: {error}") from error


def read_host_state(host: Any, *, at: str | None = None) -> HostState:
    """Read the host status as one consistent snapshot.

    Both reads happen back-to-back and are returned together; a failure in either is
    ``HostStateError``, never a partial state that looks complete.
    """
    try:
        state_payload = host.get_state()
    except Exception as error:  # noqa: BLE001
        raise HostStateError(f"cannot read the pause state from {STATE_READ}: {error}") from error
    paused = parse_state_view(state_payload)
    try:
        settings_payload = host.get_settings()
    except Exception as error:  # noqa: BLE001
        raise HostStateError(f"cannot read the settings view from {SETTINGS_READ}: {error}") from error
    sources, block_values, block_revisions, policy_version = parse_settings_view(settings_payload)

    load = state_payload.get("load")
    active_workers = load.get("running") if isinstance(load, dict) else None
    if active_workers is not None and (not isinstance(active_workers, int)
                                       or isinstance(active_workers, bool)):
        active_workers = None
    return HostState(
        paused=paused,
        sources=sources,
        block_values=block_values,
        block_revisions=block_revisions,
        policy_version=policy_version,
        active_workers=active_workers,
        state_read=STATE_READ,
        settings_read=SETTINGS_READ,
        captured_at=at or now_iso(),
    )
