"""Call the **installed Vendor's** approval implementation instead of mirroring it.

M1-T1 exists because the coordinator hand-copied four things from the installed Vendor
(``super-agent-desk``, the Super Agent Desk engine — originally the ``dsh-superagent``
prototype): the canonical approval payload, the signature encoding, the strict record
schema and the pre-GitHub error order. Three real pilots then failed on that seam (the
third one because the mirrored signature kept its base64 ``=`` padding and the mirrored
payload used `", "` separators instead of the Vendor's compact form).

This module removes the copy. Every call below runs the Vendor's own code, loaded from the
Vendor checkout that this machine actually has installed:

* ``payload``  -> ``approvalPayload``            (canonical JSON array, field order included)
* ``sign``     -> ``approvalPayload`` + node's ed25519 signature, ``base64url`` unpadded
* ``verify``   -> ``ApprovalSchema.parse`` + ``LocalOperatorConfigSchema`` + ``approvalError``
* ``info``     -> the Vendor file hashes, so a contract test can pin the version it tested
* ``authorize``/``verify_record`` -> the Vendor's own ``local-operator`` CLI

Nothing here computes a payload, encodes a signature or re-implements a schema. If the
Vendor is missing, every entry point fails closed with a message that names the path it
looked for; the coordinator must never fall back to its old mirror.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

BRIDGE = Path(__file__).with_name("vendor_approval_bridge.mjs")
VENDOR_ENV = "DSH_SUPERAGENT_ROOT"
NODE_ENV = "DSH_NODE_BIN"
#: The released engine this control plane drives: `super-agent-desk` (the Super Agent Desk
#: engine). Sibling of this repository in the released layout, or anywhere on the parent
#: walk; it must be built (`pnpm install && pnpm build`) so `lib/` exists.
ENGINE_PACKAGE = Path("super-agent-desk")
#: The upstream prototype checkout (`vendor/dsh-superagent`) this project was originally
#: developed against: still accepted as a legacy location, after the engine.
VENDOR_PACKAGE = Path("vendor") / "dsh-superagent"
LIB_RELATIVE = Path("lib") / "local-operator.js"
CLI_RELATIVE = Path("lib") / "local-operator-cli.js"
DEFAULT_TIMEOUT = 60.0

# The Vendor code this project was accepted against (M1-T4). These are literals on
# purpose: a pin that is computed from the file it is checking proves nothing. When the
# Vendor is upgraded on purpose, update this block in the same commit that re-runs the
# contract tests, so the diff shows the acceptance rather than hiding it.
#
# The values below accept the released `super-agent-desk` engine 0.1.0 — the renamed,
# unified Desktop candidate (direct execution, Issue drafts, shared gate policy, the
# desktop-direct authorization path) that this control plane now ships against.
ALLOW_DRIFT_ENV = "DSH_SUPERAGENT_ALLOW_DRIFT"
VENDOR_PINS: dict[str, str] = {
    "packageVersion": "0.1.0",
    "packageSha256": "0de910f88d4b4a03e9b3db0537dbea4f4a2dabf96eac64c7dca2d13615000878",
    "libSha256": "0ee1e0376fcc409267ad9a6e11811aee59fd2679a7f85d4984a08c8bf881a790",
    "sourceSha256": "3d37f9be031ebb2bcbb679a43682e183b02dc1ec3f487e222e8d9d4468aa8695",
    "cliSha256": "7435ac0e2cde16821f22de84a72a54fcaa708738d925b61917b0d482d4e46e32",
    # GS-12 (M4 §五): the same package also decides whether a write-gate lease is released.
    # Pinning only the approval path let a Vendor with different executor code pass as
    # "accepted", which is exactly the failure the fourth pilot hit. These two values cover
    # the lease lifecycle, source and the bundle that is actually imported.
    "executorSourceSha256": "f2eeea704ebb49e6c120adbea12759a6336626bd9cf230d09bcb826f43f0dbba",
    "executorBundleSha256": "0a3d329bc4b42a54a348c3af52f0d5fc5fc9ee245e0c764c075c4c0ea505627e",
    # F-3 (security review): the two keys above hash two files, but the loaded module is the
    # whole import closure. A security review edited an imported chunk and left `lib/index.js`
    # byte-identical — and the old pins passed. This is the Merkle root over all 94 reachable
    # files (relative path, NUL, bytes, NUL, sorted), which is the GS-10 lesson applied to the
    # Vendor half: pin what runs, not the file that happens to be named first.
    "bundleClosureSha256": "c64088a806c7152835f9339e454283ff16b1cdfef8ee83cd53a44dc0f2affbdf",
    "bundleClosureFiles": "94",
    # M4-C1 T2 adapter: DSH 0.2.2-rc.5 removed the subagents service methods the executor
    # stopped a worker's tree with, so the executor now interrupts each descendant and drains
    # a tree only at a host stop. The three pins above moved with that source change.
    # F-2 (security review round 2): `cordis.patch.yml` is executed content — `package.json`
    # declares `dsh.bundle.patch`, and the loader uses it to decide which plugins the bundle
    # layer inserts. Hashing only modules left the layer that loads them unpinned.
    "cordisPatchSha256": "46873c9053d8828407fe8f5bed6f10ebee88fd78e8fad8e7c6e5881586032b38",
}


class VendorApprovalError(Exception):
    """The Vendor could not be reached, or it refused the record it was given."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


_cached_root: Path | None = None
_cached_info: dict[str, Any] | None = None
_payload_cache: dict[tuple, str] = {}


def _candidate_roots() -> list[Path]:
    override = os.environ.get(VENDOR_ENV)
    if override:
        # An explicit override is the only candidate: a typo must fail closed instead of
        # silently falling back to whichever Vendor happens to sit next to the checkout.
        return [Path(override).expanduser()]
    candidates: list[Path] = []
    here = Path(__file__).resolve()
    for parent in here.parents:
        # The released engine first: `super-agent-desk` sits next to this control plane in
        # the released layout (both repositories side by side), so the parent walk finds a
        # built engine checkout before any legacy location.
        candidates.append(parent / ENGINE_PACKAGE)
        # Then the upstream prototype location this project was developed against.
        candidates.append(parent / VENDOR_PACKAGE)
    candidates.append(Path.cwd() / ENGINE_PACKAGE)
    candidates.append(Path.cwd() / VENDOR_PACKAGE)
    return candidates


def vendor_root() -> Path:
    """Locate the installed Vendor checkout; refuse loudly instead of guessing."""
    global _cached_root
    if _cached_root is not None:
        return _cached_root
    seen: list[str] = []
    for candidate in _candidate_roots():
        seen.append(str(candidate))
        if (candidate / LIB_RELATIVE).is_file():
            _cached_root = candidate
            return candidate
    raise VendorApprovalError(
        "VENDOR_NOT_FOUND",
        f"no installed Vendor at any of: {', '.join(seen)} (set {VENDOR_ENV} to override)",
    )


def node_bin() -> str:
    return os.environ.get(NODE_ENV) or "node"


def vendor_paths() -> dict[str, str]:
    root = vendor_root()
    return {
        "root": str(root),
        "lib": str(root / LIB_RELATIVE),
        "cli": str(root / CLI_RELATIVE),
        "bridge": str(BRIDGE),
    }


def _run_bridge(mode: str, payload: dict[str, Any]) -> dict[str, Any]:
    if mode != "info":  # info() is what the pin check itself reads
        require_pinned()
    paths = vendor_paths()
    command = [node_bin(), paths["bridge"], paths["lib"], mode]
    try:
        completed = subprocess.run(
            command, input=json.dumps(payload), capture_output=True, text=True,
            timeout=DEFAULT_TIMEOUT, check=False,
        )
    except FileNotFoundError as error:
        raise VendorApprovalError("VENDOR_UNREACHABLE", f"cannot run {node_bin()}: {error}") from error
    except subprocess.TimeoutExpired as error:
        raise VendorApprovalError("VENDOR_UNREACHABLE", f"the Vendor bridge timed out after {DEFAULT_TIMEOUT}s") from error
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise VendorApprovalError("VENDOR_FAILED", f"{mode} failed: {detail[:600]}")
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise VendorApprovalError("VENDOR_FAILED", f"{mode} returned no JSON: {completed.stdout[:400]}") from error


def info() -> dict[str, Any]:
    """The Vendor files this machine actually loads, with their hashes (M1-T4 pinning)."""
    global _cached_info
    if _cached_info is None:
        paths = vendor_paths()
        _cached_info = _run_bridge("info", {})
        _cached_info["node"] = node_bin()
        _cached_info["root"] = str(vendor_root())
        cli = Path(paths["cli"])
        root = Path(paths["root"])
        _cached_info["cliPath"] = str(cli)
        _cached_info["cliSha256"] = hashlib.sha256(cli.read_bytes()).hexdigest()
        _cached_info["packageSha256"] = hashlib.sha256(
            (root / "package.json").read_bytes()).hexdigest()
    return dict(_cached_info)


def _payload_key(approval: dict[str, Any]) -> tuple:
    return (
        approval["version"], approval["id"], approval["repository"], approval["issue"],
        approval["issueUrl"], approval["issueTitleSha256"], approval["issueBodySha256"],
        approval["operator"], approval["issuedAt"], approval["expiresAt"], approval["nonce"],
    )


def check_pins(pins: dict[str, str] | None = None) -> dict[str, Any]:
    """Compare the installed Vendor with the accepted pins.

    Returns ``{ok, drift, checked}``; ``drift`` lists the keys that differ. With
    ``DSH_SUPERAGENT_ALLOW_DRIFT=1`` a drift is reported and allowed (the caller records
    it); otherwise the caller refuses. Refusing is the default: silently consuming a
    different Vendor is exactly the class of defect this round exists to remove.
    """
    accepted = dict(VENDOR_PINS if pins is None else pins)
    try:
        observed = info()
    except VendorApprovalError as error:
        return {"ok": False, "drift": [], "checked": sorted(accepted), "error": str(error)}
    drift = [key for key, expected in sorted(accepted.items())
             if str(observed.get(key, "")) != expected]
    allowed = os.environ.get(ALLOW_DRIFT_ENV) == "1"
    return {"ok": not drift, "drift": drift, "checked": sorted(accepted),
            "observed": {key: observed.get(key) for key in sorted(accepted)},
            "allowed": allowed}


def require_pinned() -> dict[str, Any]:
    """Fail closed unless the Vendor matches the pins (or drift is explicitly allowed)."""
    verdict = check_pins()
    if verdict["drift"] and not verdict.get("allowed"):
        raise VendorApprovalError(
            "VENDOR_DRIFT",
            "the installed vendor does not match the accepted pins "
            f"({', '.join(verdict['drift'])}); re-run the contract tests against the new "
            f"version and update VENDOR_PINS, or set {ALLOW_DRIFT_ENV}=1 to record the drift")
    return verdict


def payload(approval: dict[str, Any]) -> str:
    """``approvalPayload(approval)`` as the Vendor computes it."""
    key = _payload_key(approval)
    cached = _payload_cache.get(key)
    if cached is None:
        try:
            cached = _run_bridge("payload", {"approval": approval})["payload"]
        except KeyError as error:  # pragma: no cover - the Vendor always answers
            raise VendorApprovalError("VENDOR_FAILED", "the bridge returned no payload") from error
        _payload_cache[key] = cached
    return cached


def sign(approval: dict[str, Any], *, private_key_pem: str) -> str:
    """Sign the Vendor's canonical payload; the encoding comes from the Vendor's path."""
    result = _run_bridge("sign", {"approval": approval, "privateKey": private_key_pem})
    signature = result.get("signature")
    if not isinstance(signature, str) or not signature:
        raise VendorApprovalError("VENDOR_FAILED", "the Vendor signed nothing")
    return signature


def verify(approval: dict[str, Any], *, public_key_text: str, repository: str,
           operator: str | None = None, now: str | None = None,
           max_age_seconds: int | None = None,
           clock_skew_seconds: int | None = None) -> str | None:
    """Run the Vendor's ``ApprovalSchema`` + ``approvalError``; a Vendor reason string, or None."""
    payload_in: dict[str, Any] = {
        "approval": approval,
        "publicKey": public_key_text,
        "repository": repository,
        "operator": operator or approval.get("operator") or "operator",
    }
    if now:
        payload_in["now"] = now
    if max_age_seconds:
        payload_in["maxAuthorizationAgeSeconds"] = int(max_age_seconds)
    if clock_skew_seconds is not None:
        payload_in["clockSkewSeconds"] = int(clock_skew_seconds)
    result = _run_bridge("verify", payload_in)
    if result.get("ok"):
        return None
    error = result.get("error") or "invalid_record"
    if error == "invalid_record" and result.get("detail"):
        return "invalid_record"
    return str(error)


def verify_record(*, record_path: str | Path, public_key_path: str | Path) -> dict[str, Any]:
    """The Vendor CLI's own ``verify``: schema, signature and the time window, nothing of ours."""
    require_pinned()
    paths = vendor_paths()
    command = [node_bin(), paths["cli"], "verify", "--record", str(record_path),
               "--public-key", str(public_key_path)]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=DEFAULT_TIMEOUT, check=False)
    if completed.returncode == 0:
        try:
            return {"ok": True, **json.loads(completed.stdout)}
        except json.JSONDecodeError:
            return {"ok": True, "stdout": completed.stdout.strip()}
    detail = (completed.stderr or completed.stdout or "").strip()
    return {"ok": False, "detail": detail[:600]}


def authorize_via_cli(*, spool_dir: str | Path, private_key_path: str | Path, repository: str,
                      issue: int, operator: str | None = None, gh: str | None = None,
                      ttl_seconds: int | None = None) -> dict[str, Any]:
    """Produce one approval with the Vendor's own CLI; returns ``{path, record, stdout}``.

    The Vendor reads the Issue through ``gh`` itself, hashes the live title and body,
    builds its canonical payload, signs it, validates it against ``ApprovalSchema`` and
    writes ``<spool>/approval-<id>.json`` at mode 0600 with ``wx``. The coordinator only
    supplies the spool, the key and the Issue number.
    """
    require_pinned()  # a drifted Vendor is not asked to sign anything
    paths = vendor_paths()
    spool = Path(spool_dir).expanduser()
    spool.mkdir(parents=True, exist_ok=True, mode=0o700)
    command = [node_bin(), paths["cli"], "authorize",
               "--spool", str(spool),
               "--private-key", str(Path(private_key_path).expanduser()),
               "--repository", repository,
               "--issue", str(int(issue))]
    if operator:
        command += ["--operator", operator]
    if gh:
        command += ["--gh", gh]
    if ttl_seconds:
        command += ["--expires-in", str(int(ttl_seconds))]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=DEFAULT_TIMEOUT, check=False)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise VendorApprovalError("VENDOR_FAILED", f"the Vendor refused to authorize: {detail[:600]}")
    written = sorted(spool.glob("approval-*.json"), key=lambda path: path.stat().st_mtime)
    if not written:
        raise VendorApprovalError("VENDOR_FAILED", f"the Vendor wrote no approval into {spool}")
    record = json.loads(written[-1].read_text(encoding="utf-8"))
    # The record is returned exactly as the Vendor wrote it: the schema is strict, so a
    # convenience key added here would make the Vendor refuse its own output.
    return {"path": str(written[-1]), "record": record, "stdout": completed.stdout.strip()}