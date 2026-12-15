"""The only module that touches private key material.

It is imported by the human CLI (``goal authorize`` / ``goal approve`` / ``goal keygen``)
and by nothing else. ``tests/test_key_separation.py`` walks the AST of every other
module and fails if ``signing`` (or ``cryptography...PrivateKey``) appears, and also
fails if any non-CLI entry point can reach it.

The functions here are deliberately narrow: generate a key, sign one goal authorization, sign one
Issue-bound approval. They never read a plan, never call the host, and never decide
whether a signature is warranted — that is the operator's command.
"""

from __future__ import annotations

import base64
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from . import states, vendor_approval
from .approval_contract import (
    APPROVAL_VERSION, MAX_APPROVAL_SECONDS, MIN_APPROVAL_SECONDS, MAX_AUTH_AGE_DEFAULT,
)
from .util import canonical_json, now_iso, parse_iso, sha256_text


class SigningError(Exception):
    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


def _require_private_key(path: str | Path) -> ed25519.Ed25519PrivateKey:
    key_path = Path(path).expanduser()
    if not key_path.is_file():
        raise SigningError(states.R_APPROVAL_INVALID, f"no private key at {key_path}")
    mode = key_path.stat().st_mode & 0o777
    if mode & 0o077:
        raise SigningError(states.R_APPROVAL_INVALID,
                           f"{key_path} is mode {oct(mode)}; a signing key must be 0600")
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise SigningError(states.R_APPROVAL_INVALID, "the key is not Ed25519")
    return key


def _private_key_pem(path: str | Path) -> str:
    """The private key as text, for the Vendor's signing path. Never logged, never stored."""
    return Path(path).expanduser().read_text(encoding="utf-8")


def generate_keypair(private_path: str | Path, public_path: str | Path) -> dict[str, str]:
    """Create a pair the operator keeps outside the runtime tree and the repository."""
    private_path, public_path = Path(private_path).expanduser(), Path(public_path).expanduser()
    if private_path.exists() or public_path.exists():
        raise SigningError(states.R_APPROVAL_INVALID, "refusing to overwrite an existing key")
    private_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    key = ed25519.Ed25519PrivateKey.generate()
    fd = os.open(str(private_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ))
    except BaseException:
        private_path.unlink(missing_ok=True)
        raise
    os.chmod(private_path, 0o600)
    public_path.write_bytes(key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    os.chmod(public_path, 0o644)
    return {"private_key": str(private_path), "public_key": str(public_path)}


def sign_round_authorization(authorization: dict[str, Any], private_key_path: str | Path) -> dict[str, Any]:
    """Sign a round-scoped write authorization (SPEC-GAP-2, Tier-1b).

    Same operator keypair as the Tier-1 envelope, same canonical_json payload
    scheme, base64url signature with padding stripped. The payload is every
    field except ``signature``; verification lives in the verify-only
    ``round_admission`` module, which never imports this file. Signing a round
    authorization is exclusively a human CLI action — the coordinator and the
    runner must not reach it (tests/test_key_separation.py keeps that graph).
    """
    key = _require_private_key(private_key_path)
    payload = {k: v for k, v in authorization.items() if k != "signature"}
    signature = key.sign(canonical_json(payload).encode("utf-8"))
    return {**payload,
            "signature": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")}


def sign_goal_authorization(authorization: dict[str, Any], private_key_path: str | Path) -> dict[str, Any]:
    """Sign the merged goal-level authorization (M3: one object, one signature).

    This is the same primitive and the same key as ``sign_round_authorization``:
    canonical JSON of every field but ``signature``, ed25519, base64url with the
    padding stripped. What changed in M3 is the *payload* — the round lane's
    fields plus the execution manifest hash, the bounds object and an optional
    execution deadline — so one signature now covers what previously needed a
    round authorization and a Tier-1 envelope. Verification lives in the
    verify-only ``goal_authorization`` module, which never imports this file.
    """
    key = _require_private_key(private_key_path)
    payload = {k: v for k, v in authorization.items() if k != "signature"}
    signature = key.sign(canonical_json(payload).encode("utf-8"))
    return {**payload,
            "signature": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")}


def sign_approval(*, repository: str, issue: int, issue_title: str, issue_body: str,
                  operator: str, private_key_path: str | Path,
                  ttl_seconds: int = MAX_AUTH_AGE_DEFAULT, issued_at: str | None = None,
                  approval_id: str | None = None, nonce: str | None = None) -> dict[str, Any]:
    """Sign one Vendor-shaped approval for exactly one Issue.

    The TTL is capped at the host's 900 s default and this round never raises it: a
    longer window would retire the property that made M4-B's approval defensible.
    """
    if ttl_seconds > MAX_AUTH_AGE_DEFAULT:
        raise SigningError(states.R_APPROVAL_INVALID,
                           f"refusing a {ttl_seconds}s approval: the host cap is {MAX_AUTH_AGE_DEFAULT}s "
                           "and raising it is out of scope for M4-C1")
    if ttl_seconds < MIN_APPROVAL_SECONDS:
        raise SigningError(states.R_APPROVAL_INVALID,
                           f"the Vendor schema requires at least {MIN_APPROVAL_SECONDS}s")
    key = _require_private_key(private_key_path)
    issued = issued_at or now_iso()
    expires_at = (parse_iso(issued) + timedelta(seconds=ttl_seconds)).astimezone(timezone.utc)
    approval = {
        "version": APPROVAL_VERSION,
        "id": approval_id or str(uuid.uuid4()),
        "repository": repository,
        "issue": int(issue),
        "issueUrl": f"https://github.com/{repository}/issues/{int(issue)}",
        "issueTitleSha256": sha256_text(issue_title),
        "issueBodySha256": sha256_text(issue_body),
        "operator": operator,
        "issuedAt": issued,
        "expiresAt": expires_at.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "nonce": nonce or _nonce(),
    }
    # M1-T1: the canonical payload and the signature encoding belong to the Vendor.
    # ``vendor_approval.sign`` imports the Vendor's ``approvalPayload`` and signs it with
    # node's ed25519 support, which is why the returned record is base64url *unpadded*
    # (86 characters) and separates the array elements with "," exactly like the record the
    # Vendor itself verifies. The old line here used ``base64.urlsafe_b64encode`` (which
    # keeps "==") over a Python ``json.dumps`` payload (which used ", ").
    approval["signature"] = vendor_approval.sign(approval, private_key_pem=_private_key_pem(private_key_path))
    return approval


def write_approval(path: str | Path, approval: dict[str, Any]) -> str:
    """Write an approval byte-exact at mode 0600, refusing to overwrite."""
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    body = json.dumps(approval, indent=2, sort_keys=True) + "\n"
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(body)
    os.chmod(target, 0o600)
    return str(target)


def _nonce() -> str:
    import secrets
    return secrets.token_urlsafe(24)
