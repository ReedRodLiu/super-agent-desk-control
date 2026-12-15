"""Governance: the guards between "the operator said yes" and "the host may work".

This module owns the only two host-facing write paths in the coordinator:

* **arm** — move exactly one signed approval into the spool, pin ``allowedIssue`` to that
  Issue, unpause the executor;
* **disarm** — pause, disable the source, move ``approval-*.json`` out of the spool
  byte-for-byte, then read the host back and assert every one of those facts.

Everything else (ledger, state machine, predicates) is read-only with respect to the
host. The duplicate-Worker guards are implemented as one function, ``preflight``, so
they cannot drift away from the arm path.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import bounds
from . import gate_status as gate_status_probe, states
from . import runtime_admission
from .approval_contract import MAX_AUTH_AGE_DEFAULT, verify_approval
from .host_api import (
    SETTINGS_BLOCK, build_armed_value, build_disarmed_value, prepare_drift, settings_drift,
    spool_approvals, write_allowed,
)
from .host_state import read_host_state
from .util import now_iso, sha256_bytes


class GovernanceError(Exception):
    def __init__(self, reason: str, detail: str, **extra: Any) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail
        self.extra = extra


def _approval_ttl(document: dict[str, Any]) -> int:
    """The Tier-2 approval TTL to judge against: the SIGNED one, else the Vendor default."""
    value = (document.get("bounds") or {}).get("approval_ttl_seconds")
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return MAX_AUTH_AGE_DEFAULT
    return min(value, MAX_AUTH_AGE_DEFAULT)


@dataclass
class Governance:
    """All host-facing verbs in one place. ``host`` is the panel API or the fixture."""

    host: Any
    trust: Any
    repository: str
    operator: str
    agent_login: str | None = None
    ledger: Any = None
    #: Asks the Portfolio for this project's state *now*. ``None`` means the rig has no
    #: Portfolio to ask (fixtures, bare tests); the dispatch then records that it did not.
    portfolio_probe: Any = None
    project_id: str | None = None
    environment: str | None = None

    # -- reads ------------------------------------------------------------------------------------------------

    def settings_snapshot(self) -> dict[str, Any]:
        """One consistent read of the host: the pause flag and the settings view.

        Both reads happen back-to-back inside the adapter, so the snapshot cannot
        stitch a ``paused`` from one moment onto a source block read at another.
        ``paused`` comes from ``GET state`` only — the panel settings view has no such
        field, and an absent value is never treated as "not paused". An unreadable host
        raises rather than producing a snapshot that looks complete.
        """
        state = read_host_state(self.host)
        source = state.source(SETTINGS_BLOCK)
        executor = state.block_values.get("executor") or {}
        return {
            "block": SETTINGS_BLOCK,
            "revision": source.revision,
            "value": {"enabled": source.enabled, "config": json.loads(json.dumps(source.config))},
            "policy_version": state.policy_version,
            "executor_revision": state.block_revisions.get("executor"),
            "prepare": executor.get("prepare"),
            "paused": state.paused,
            "pause_read": state.state_read,
            "sources": {sid: {"enabled": s.enabled, "revision": s.revision}
                        for sid, s in state.sources.items()},
            "active_workers": state.active_workers,
            "captured_at": state.captured_at,
            "at": now_iso(),
        }

    def open_tickets(self) -> list[dict[str, Any]]:
        payload = self.host.list_tickets(state="open")
        rows = payload.get("tickets") if isinstance(payload, dict) else payload
        return [row for row in (rows or []) if isinstance(row, dict)]

    # -- guards -----------------------------------------------------------------------------------------------

    def _store_status(self) -> dict[str, Any]:
        """Can this rig's Store prove *absence*? (M4 A-1)

        Two guards here ask the Store a negative question: "was this Issue ever
        authorised?" and "was this approval already used?". A Store that cannot be read,
        or a JSON copy of one, cannot answer a negative question — its silence may be a
        stale copy's silence. ``{"ok": False, ...}`` is therefore a refusal, not a pass.
        """
        if not hasattr(self.trust, "store_status"):
            return {"ok": False, "error": "the trust object has no Store to ask"}
        try:
            return dict(self.trust.store_status())
        except Exception as error:  # noqa: BLE001 - unreadable is not a pass
            return {"ok": False, "error": str(error)}

    def preflight(self, document: dict[str, Any], *, key: str, snapshot: dict[str, Any]) -> dict[str, Any]:
        """Every duplicate-Worker guard. Returns facts, or raises ``GovernanceError``."""
        record = (document.get("tickets") or {}).get(key)
        if not record:
            raise GovernanceError(states.R_THIRD_TICKET, f"{key} is not in this goal's authorisation")
        issue = record.get("issue")
        if not issue:
            raise GovernanceError(states.R_APPROVAL_MISSING, f"{key} has no Issue number")
        facts: dict[str, Any] = {"issue": int(issue), "key": key}

        # GS-11 (M4-C1 environment round): the machine that will run this write is admitted
        # here, before any guard whose answer depends on it. Pilot 4 recorded a version
        # string and a launcher hash and called that the environment; rc.5 replaced the
        # bytes the Host actually executes without changing either. A real-act goal does
        # not get to arm a Host it cannot name.
        try:
            admitted = runtime_admission.for_write(document, host=self.host)
        except runtime_admission.RuntimeAdmissionError as error:
            # The refusal is a governance refusal, in the same shape as every other one, so
            # the runner stops on it exactly the way it stops on a Gate conflict.
            raise GovernanceError(states.R_ENVIRONMENT_DRIFT, error.detail,
                                  **error.findings) from None
        if admitted is not None:
            facts["runtime_admission"] = admitted

        # 1. The Store's own one-Issue-ever guard.
        issued_key = f"{self.repository}#{int(issue)}"
        already = self.trust.issue_authorised(issued_key)
        facts["issue_kv"] = already
        if already:
            raise GovernanceError(states.R_REPLAY_APPROVAL,
                                  f"{issued_key} already has a Local Operator state in the Store")
        store = self._store_status()
        if not store.get("ok"):
            # M4 A-1: a guard that cannot read the Store must not read its silence as
            # "never authorised". Refusing here is the only answer that is not a guess.
            raise GovernanceError(states.R_HOST_UNVERIFIED,
                                  "the Store cannot prove that this Issue was never authorised, "
                                  f"so the one-Issue guard cannot be established: {store.get('error')}")

        # 2. The coordinator's own record. M2: there is no stored execution status any
        #    more, so "already in flight" means *we requested a dispatch for it* — a
        #    fact this ledger owns. Whether a Ticket exists is the Host's answer.
        if record.get("dispatch"):
            raise GovernanceError(states.R_DUPLICATE_RISK,
                                  f"{key} already has a dispatch request in the ledger "
                                  f"(recorded at {(record.get('dispatch') or {}).get('at')})")

        # 3. Sibling approvals and the spool.
        facts["held"] = [p.name for p in spool_approvals(self.trust.approvals_dir)]
        spooled = [p.name for p in spool_approvals(self.trust.spool_dir)]
        facts["spooled"] = spooled
        if spooled:
            raise GovernanceError(states.R_ORPHAN_APPROVAL,
                                  f"the spool already holds {spooled}")

        # 4. No open Ticket the ledger does not know.
        known = {record.get("ticket_id") for record in (document.get("tickets") or {}).values()}
        for ticket in self.open_tickets():
            ticket_id = ticket.get("id") or ticket.get("ticket_id")
            if ticket_id and ticket_id not in known:
                raise GovernanceError(states.R_ORPHAN_TICKET,
                                      f"an open Ticket {ticket_id} is not in this ledger")

        # 5. Settings allowlist, prepare command, and CAS state.
        # One consistent read: the source block and the executor block come from the
        # same settings view, so they cannot disagree about the moment they describe.
        state = read_host_state(self.host)
        source = state.source(SETTINGS_BLOCK)
        current = {"block": SETTINGS_BLOCK, "revision": source.revision,
                   "value": {"enabled": source.enabled, "config": dict(source.config)}}
        drift = settings_drift(snapshot.get("value") or {}, current.get("value") or {})
        facts["settings_drift"] = drift
        if drift:
            raise GovernanceError(states.R_SETTINGS_DRIFT, f"source block drifted: {drift}")
        executor = state.block_values.get("executor") or {}
        if prepare_drift({"prepare": snapshot.get("prepare")},
                         {"prepare": executor.get("prepare")}):
            raise GovernanceError(states.R_SETTINGS_DRIFT, "executor.prepare changed since authorization")
        facts["revision"] = source.revision
        facts["settings"] = current

        # 5b. While a ticket is live, allowedIssue must be pinned to exactly its Issue.
        from .host_api import allowed_issue_drift
        live = None
        decided = bounds.decided(document)
        for other_key in document.get("order") or []:
            other = (document.get("tickets") or {}).get(other_key) or {}
            # M2: "live" is "dispatched and not yet decided by the predicate" — the
            # same derivation `bounds.live_ticket` uses. It used to read a status.
            if other_key not in decided and other.get("dispatch"):
                live = other.get("issue")
        drift_pin = allowed_issue_drift(current.get("value") or {}, live_issue=live)
        facts["allowed_issue_drift"] = drift_pin
        if drift_pin:
            raise GovernanceError(states.R_SETTINGS_DRIFT, f"allowedIssue: {drift_pin}")

        # 6. Gate lease — from the Gate's own status call (M1-T2).
        lease = self.trust.gate_status()
        facts["gate"] = lease
        problem = gate_status_probe.refusal(lease, own_ticket=record.get("ticket_id"))
        if problem:
            raise GovernanceError(states.R_GATE_CONFLICT, problem)
        return facts

    # -- arm --------------------------------------------------------------------------------------------------

    def _selected_approval(self, document: dict[str, Any], *, key: str) -> tuple[dict[str, Any], Path]:
        """Return the one held approval that verifies for this ledger ticket."""
        record = document["tickets"][key]
        issue = int(record["issue"])
        candidates = self._approvals_for_issue(spool_approvals(self.trust.approvals_dir), issue)
        if not candidates:
            raise GovernanceError(states.R_APPROVAL_MISSING,
                                  f"no held approval for issue #{issue}; run `goal approve --ticket {key}`")
        # Review F-19: names are uuid4 and sort arbitrarily, so a stale file must never
        # shadow the fresh signature. Verify every candidate and arm with one that
        # verifies; only if none does is this an error (expired beats invalid).
        approval = None
        reasons: list[str] = []
        for candidate in candidates:
            try:
                loaded = json.loads(Path(candidate).read_text(encoding="utf-8"))
            except (OSError, ValueError, TypeError) as error:
                reasons.append(f"unreadable: {error}")
                continue
            reason = verify_approval(loaded, public_key_text=self.trust.public_key_text(),
                                     repository=self.repository,
                                     max_age_seconds=_approval_ttl(document))
            if reason:
                reasons.append(reason)
                continue
            approval = loaded
            matching = Path(candidate)
            break
        if approval is None:
            if "expired" in reasons:
                raise GovernanceError(states.R_APPROVAL_EXPIRED,
                                      f"every approval for #{issue} expired; run `goal approve --ticket {key}`")
            raise GovernanceError(states.R_APPROVAL_INVALID,
                                  f"no approval for #{issue} verifies: {sorted(set(reasons))}")
        if approval.get("issueTitleSha256") != record["title_sha256"]:
            raise GovernanceError(states.R_APPROVAL_INVALID,
                                  "the approval binds a different Issue title than this plan")
        if approval.get("issueBodySha256") != record["body_sha256"]:
            raise GovernanceError(states.R_APPROVAL_INVALID,
                                  "the approval binds a different Issue body than this plan")
        return approval, matching

    def held_approval(self, document: dict[str, Any], *, key: str) -> dict[str, Any]:
        """Return a valid held approval without moving it or consulting used state."""
        approval, _matching = self._selected_approval(document, key=key)
        return approval

    def arm(self, document: dict[str, Any], *, key: str, snapshot: dict[str, Any],
            facts: dict[str, Any] | None = None) -> dict[str, Any]:
        """Move the approval into the spool, pin the Issue, unpause, then verify."""
        record = document["tickets"][key]
        issue = int(record["issue"])
        approval, matching = self._selected_approval(document, key=key)
        if self.trust.approval_state(approval["id"]):
            # The Store's KV already holds a record for this approval id: it was used
            # before. No field inside the approval file — including any marker a
            # forger might add — can override what the Store says.
            raise GovernanceError(states.R_REPLAY_APPROVAL, "this approval id was already used")
        store = self._store_status()
        if not store.get("ok"):
            raise GovernanceError(states.R_HOST_UNVERIFIED,
                                  "the Store cannot prove that this approval was never used, "
                                  f"so the replay guard cannot be established: {store.get('error')}")

        armed = build_armed_value((snapshot.get("value") or {}).get("config") or {}, issue=issue)
        illegal = write_allowed(before=snapshot.get("value") or {}, after=armed)
        if illegal:
            raise GovernanceError(states.R_SCOPE_VIOLATION, f"the arm write would change {illegal}")

        # Arm against the *current* block revision: the revision moved when the previous
        # ticket was disarmed, and a stale value must be refused as drift, not guessed.
        current = self.host.get_block(SETTINGS_BLOCK)
        drift = settings_drift((snapshot.get("value") or {}), current.get("value") or {})
        if drift:
            raise GovernanceError(states.R_SETTINGS_DRIFT,
                                  f"the source block changed outside the allowlist: {drift}")
        # M1 (architecture review): `preflight` identified the machine, but `arm` is the write
        # — the `put_block` that unpauses a Host. Those were two different moments, so the
        # admission is re-taken here, immediately before the write, and the two must agree.
        try:
            write_time = runtime_admission.for_write(document, host=self.host)
        except runtime_admission.RuntimeAdmissionError as error:
            raise GovernanceError(states.R_ENVIRONMENT_DRIFT, error.detail,
                                  **error.findings) from None
        if (facts or {}).get("runtime_admission") and write_time and \
                write_time.get("app") != (facts or {}).get("runtime_admission", {}).get("app"):
            raise GovernanceError(
                states.R_ENVIRONMENT_DRIFT,
                "the environment changed between the preflight and the write; refusing to arm")
        self.host.put_block(SETTINGS_BLOCK, armed, int(current["revision"]))
        # Record the publication itself. The Host can archive the record at any
        # point after the rename, including before the settings read below.
        landed = self._move_byte_for_byte(Path(matching), Path(self.trust.spool_dir))
        self.host.pause(False)

        after = self.settings_snapshot()
        checks = {
            "allowed_issue_pinned": ((after.get("value") or {}).get("config") or {}).get("allowedIssue") == issue,
            "source_enabled": bool((after.get("value") or {}).get("enabled")),
            "executor_unpaused": after.get("paused") is False,
            "one_approval_spooled": True,  # the atomic move returned successfully
        }
        if not all(checks.values()):
            raise GovernanceError(states.R_SETTINGS_DRIFT,
                                  f"the host did not take the armed state: {[k for k, v in checks.items() if not v]}",
                                  facts={"verified": checks, "settings": after})
        self.trust.record_issue_authorised(f"{self.repository}#{issue}", approval["id"])
        return {
            "issue": issue,
            "approval_id": approval["id"],
            "approval_file": Path(matching).name,
            "spooled": [landed["name"]],
            "spool_bytes_at_arm": [landed],
            "signed_bytes": {"name": landed["name"], "sha256": landed["sha256"]},
            "revision": after["revision"],
            "policy_version": after["policy_version"],
            "settings": after,
            "verified": checks,
            "at": now_iso(),
        }

    def _move_byte_for_byte(self, source: Path, destination: Path) -> dict[str, str]:
        """Return evidence of the published record even if the Host consumes it immediately."""
        destination.mkdir(parents=True, exist_ok=True, mode=0o700)
        target = destination / source.name
        if target.exists():
            raise GovernanceError(states.R_ORPHAN_APPROVAL, f"{target} already exists in the spool")
        os.chmod(source, 0o600)
        digest = sha256_bytes(source.read_bytes())
        os.replace(source, target)
        return {"name": target.name, "sha256": digest, "mode": "0o600"}

    def _approvals_for_issue(self, paths: list[Path], issue: int) -> list[Path]:
        """Every spooled approval naming this Issue, in file-name order."""
        found = []
        for path in paths:
            try:
                if int(json.loads(path.read_text(encoding="utf-8")).get("issue", -1)) == issue:
                    found.append(path)
            except (OSError, ValueError, TypeError):
                continue
        return found

    # -- disarm -----------------------------------------------------------------------------------------------

    def disarm(self, document: dict[str, Any], *, verify_only: bool = False) -> dict[str, Any]:
        """Pause, disable, quarantine, then read back and assert.

        Raises ``GovernanceError(STOP_FAILED)`` carrying the facts when anything cannot be
        confirmed; the caller records ``STOP_FAILED`` and never a clean stop.
        """
        snapshot = (document.get("settings") or {}).get("snapshot") or {}
        facts: dict[str, Any] = {"at": now_iso()}
        errors: list[str] = []

        if not verify_only:
            try:
                self.host.pause(True)
            except Exception as error:  # noqa: BLE001 - a failed pause is a fact, not a traceback
                errors.append(f"pause: {error}")
            # Rebase on the CURRENT block value, not the authorize-time snapshot: a
            # setting the host changed while the ticket ran (within its own authority)
            # must be preserved, not silently reverted. Drift against the snapshot is
            # recorded as a fact, and the prepare read-back below stays pinned to the
            # snapshot so prepare drift still fails the stop.
            try:
                current = self.host.get_block(SETTINGS_BLOCK)
                current_value = current.get("value") or {}
                snapshot_value = snapshot.get("value") or {}
                current_config = dict(current_value.get("config") or {})
                snapshot_config = dict(snapshot_value.get("config") or {})
                preserved = sorted(
                    key for key in set(current_config) | set(snapshot_config)
                    if key != "allowedIssue"
                    and current_config.get(key) != snapshot_config.get(key))
                disarmed = build_disarmed_value(current_config)
                illegal = write_allowed(before=current_value, after=disarmed)
                if illegal:
                    raise GovernanceError(states.R_SCOPE_VIOLATION,
                                          f"the disarm write would change {illegal}")
                self.host.put_block(SETTINGS_BLOCK, disarmed, int(current["revision"]))
                facts["config_drift_preserved"] = preserved
            except GovernanceError:
                raise
            except Exception as error:  # noqa: BLE001
                errors.append(f"disable: {error}")
            quarantined: list[str] = []
            for path in spool_approvals(self.trust.spool_dir):
                target = Path(self.trust.quarantine_dir)
                target.mkdir(parents=True, exist_ok=True, mode=0o700)
                try:
                    os.replace(path, target / path.name)
                    quarantined.append(path.name)
                except OSError as error:  # pragma: no cover - filesystem refusal
                    errors.append(f"quarantine {path.name}: {error}")
            facts["quarantined"] = quarantined

        after = self.settings_snapshot()
        checks = {
            "paused_true": after.get("paused") is True,
            "source_disabled": (after.get("value") or {}).get("enabled") is False,
            "allowed_issue_absent": "allowedIssue" not in ((after.get("value") or {}).get("config") or {}),
            "spool_has_no_approval": not spool_approvals(self.trust.spool_dir),
            "prepare_unchanged": after.get("prepare") == snapshot.get("prepare") if snapshot else True,
        }
        facts["verified"] = checks
        facts["after"] = after
        facts["gate"] = self.trust.gate_status()
        # M4-C1 §B1: a disarmed lane with a lease still on the Gate is not a completed handoff.
        # Pilot 4 recorded `verdict.clean: true` here while the Tier-1 lease was still held.
        gate_state = gate_status_probe.state_of(facts["gate"])
        checks["gate_idle"] = gate_state in (gate_status_probe.IDLE, gate_status_probe.NOT_CONFIGURED)
        if gate_state in (gate_status_probe.UNREADABLE, gate_status_probe.STALE, gate_status_probe.HELD):
            errors.append(f"the gate is not idle ({gate_state}: {facts['gate'].get('detail')})")
        if not all(checks.values()):
            errors.append(f"verification failed: {[k for k, v in checks.items() if not v]}")
        if errors:
            raise GovernanceError(states.R_STOP_FAILED, "; ".join(errors), facts=facts)
        return facts


