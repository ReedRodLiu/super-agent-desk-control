"""Signature, key and *approval* primitives — the contract the Vendor actually speaks.

M3-T1 retired the Tier-1 envelope and M4 §四 condition 4 renamed this module after what
is left in it: the per-Issue approval payload, its verification (delegated to the
installed Vendor's own schema, see ``vendor_approval``), the Ed25519 primitives both
lanes share, the key-reachability scan and the Issue digest.

The goal-level authorization is one signed object owned by ``goal_authorization.py``;
nothing here builds or validates one. If you are looking for "the envelope", it no
longer exists — this name is the honest one.
"""



from __future__ import annotations

import base64
import json
import secrets
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from . import states
from . import vendor_approval
from .util import canonical_json, now_iso, parse_iso, sha256_text


KEY_ENV = "GOAL_OPERATOR_KEY"
ENVELOPE_VERSION = 1
APPROVAL_VERSION = 1
MIN_APPROVAL_SECONDS = 60
MAX_APPROVAL_SECONDS = 86400
MAX_AUTH_AGE_DEFAULT = 900   # the Vendor's default cap; this round never raises it


# --- verification -----------------------------------------------------------------------------------------------

def verify_signature(payload: dict[str, Any], signature: str, public_key_text: str) -> bool:
    try:
        key = serialization.load_pem_public_key(public_key_text.encode("utf-8"))
    except (ValueError, TypeError):
        return False
    if not isinstance(key, ed25519.Ed25519PublicKey):
        return False
    raw = signature + "=" * (-len(signature) % 4)
    try:
        key.verify(base64.urlsafe_b64decode(raw.encode("ascii")), canonical_json(payload).encode("utf-8"))
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def public_key_pem(path: str | Path) -> str:
    return Path(path).expanduser().read_text(encoding="utf-8").strip() + "\n"


def key_reachability(*, runtime: str | Path, env: dict[str, str] | None = None) -> dict[str, Any]:
    """Fail-closed check run before ``goal run`` starts.

    This is a same-trust-domain convenience check, not an OS isolation boundary: a
    same-UID process can still read a private key. It defeats *accident* — a runner
    started from a shell that exported the key — not a hostile operator.
    """
    import os

    findings: list[str] = []
    environment = dict(os.environ if env is None else env)
    if environment.get(KEY_ENV):
        findings.append(f"{KEY_ENV} is set for this process")
    for name, value in environment.items():
        if name in {"HOME", "PATH", "PWD", "SHELL", "TMPDIR"} or not value:
            continue
        lowered = str(value).lower()
        if ("private" in lowered or ".pem" in lowered) and "public" not in lowered:
            candidate = Path(str(value)).expanduser()
            if candidate.is_file():
                findings.append(f"{name} reaches key-looking material at {candidate}")
    root = Path(runtime).expanduser()
    if root.exists():
        for candidate in root.rglob("*"):
            if candidate.is_file() and candidate.suffix in {".pem", ".key"} and "public" not in candidate.name.lower():
                findings.append(f"key material inside the runtime tree: {candidate}")
    return {"ok": not findings, "findings": findings,
            "boundary": "same-trust-domain convenience check, not OS isolation"}


# --- Plan Envelope (Tier 1) -------------------------------------------------------------------------------------

def _bounds_errors(bounds: dict) -> list[str]:
    """Bounds are validated in ONE place now (M3-T2): the signed payload's validator."""
    if not isinstance(bounds, dict):
        return ["BOUNDS_NOT_OBJECT"]
    from . import goal_authorization  # noqa: PLC0415 - that module imports this one

    return goal_authorization.bounds_errors(bounds)


def approval_payload(approval: dict[str, Any]) -> str:
    """The Vendor's ``approvalPayload``, called from the Vendor's own module.

    This used to be a hand-written mirror built with ``json.dumps``. It was wrong in a way
    no test here could see: Python's default separators are ``", "`` while the Vendor
    builds the array with ``JSON.stringify`` (``","``), so a coordinator-signed approval
    had a different canonical payload from the one the Vendor verifies. M1-T1 removes the
    mirror; the payload now comes from ``vendor_approval``.
    """
    return vendor_approval.payload(approval)


def verify_approval(approval: dict[str, Any], *, public_key_text: str, repository: str,
                    operator: str | None = None,
                    max_age_seconds: int = MAX_AUTH_AGE_DEFAULT, now: str | None = None,
                    clock_skew_seconds: int = 30) -> str | None:
    """Ask the Vendor whether this approval is acceptable: a Vendor reason string, or None.

    The checks are no longer ours. ``vendor_approval.verify`` runs the Vendor's
    ``ApprovalSchema.parse`` followed by its ``approvalError`` in the Vendor's own order
    (``repository_mismatch`` -> ``issue_url_mismatch`` -> ``operator_mismatch`` ->
    ``signature_invalid`` -> ``time_window_invalid`` -> ``time_window_too_long`` ->
    ``issued_in_future`` -> ``expired``). The reason strings were already identical, so
    every caller keeps its contract.

    ``operator`` is the actor this goal expects; when omitted the record's own operator is
    used, which makes ``operator_mismatch`` unreachable exactly as it was before.
    """
    return vendor_approval.verify(
        approval, public_key_text=public_key_text, repository=repository, operator=operator,
        now=now, max_age_seconds=max_age_seconds, clock_skew_seconds=clock_skew_seconds,
    )


def approval_error_code(reason: str | None) -> str | None:
    if reason == "expired":
        return states.R_APPROVAL_EXPIRED
    if reason:
        return states.R_APPROVAL_INVALID
    return None


def digest_issue(issue_title: str, issue_body: str) -> dict[str, str]:
    return {"issueTitleSha256": sha256_text(issue_title), "issueBodySha256": sha256_text(issue_body)}
