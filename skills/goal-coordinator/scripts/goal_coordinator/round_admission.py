"""Verification of signed round-scoped authorizations (SPEC-GAP-2, Tier-1b).

This module is the admission CONSUMER. It is deliberately verify-only: it
imports the public-key verification primitive from ``approval_contract`` and never
touches a private key, so nothing in the runner/verify path can forge or
re-sign an authorization (the key-separation AST test keeps ``signing`` off
this import graph). The authorization used to be produced by the human CLI lane in
``goal_coordinator.signing.sign_round_authorization`` with the operator's existing
Tier-1 ed25519 keypair; that lane is retired in M3 (its artifacts stay readable here)
and only the goal-shaped object authorizes execution now. There is no second key
hierarchy: one operator ed25519 key signs both shapes.

Trust boundary, stated honestly: the operator-supplied public key, the revocation JSONL
file and the ledger all live on the SAME user account as this process. An
adversary who already runs as this UID could edit the key file, delete
revocations or rewrite the ledger. What this module DOES defeat is the
provenance-less self-report: a caller-supplied dict that merely claims
``allowed: true`` (the bug this round fixes) cannot survive signature,
expiry, TTL, action-pin, ticket-cap, revocation and plan/boundary/goal-hash
binding. It is an advisory, cryptographically-backed control inside one
trust domain -- NOT OS isolation. It is also NOT a pinned-key scheme: the
public key is supplied on each invocation (``--public-key``), so the trust
root is the operator's own command, and an attacker who can already run code
as this UID can verify against a key they own. Pinning a fingerprint on disk
would move that boundary only as far as the same UID's own file edits; the
honest statement is that key custody, not this module, is the boundary.

Authorization shape (frozen by docs/m4-c1-r4/SPEC-GAP-2.md section 2.1)::

    {
      "version": 1,
      "kind": "m4-c1-round-authorization",
      "authorization_id": "<uuid4>",
      "nonce": "<>=16 chars>",
      "operator": "<human operator id>",
      "scope": "round-scoped-pilot-execution",
      "goal_text_sha256": "<hex64>",
      "plan_sha256": "<hex64>",
      "boundary_sha256": "<hex64>",
      "repository": "<owner/repo-B>",
      "repository_id": <GitHub numeric repo id>,
      "project_id": "<Portfolio project id>",
      "environment": "<Portfolio environment id>",
      "max_tickets": 1 | 2,
      "actions": {"issue_create": true, "pr_create": true, "branch_push": true,
                  "merge": false, "memory_write": false, "third_repo": false,
                  "third_issue": false, "unattended": false},
      "issued_at": "<ISO-8601 Z>",
      "expires_at": "<ISO-8601 Z, <= issued_at + 86400s>",
      "signature": "<base64url ed25519 over canonical_json(payload-minus-signature)>"
    }
"""
from __future__ import annotations

import hmac
import json
import re
import secrets
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .approval_contract import verify_signature
from .util import canonical_json, parse_iso, sha256_text

ROUND_AUTHORIZATION_KIND = "m4-c1-round-authorization"
ROUND_AUTHORIZATION_VERSION = 1
ROUND_AUTHORIZATION_SCOPE = "round-scoped-pilot-execution"
MAX_ROUND_TTL_SECONDS = 86400
MIN_NONCE_LENGTH = 16
MIN_TICKETS = 1
MAX_TICKETS = 2
#: These five actions must be explicitly false in every round authorization.
PINNED_FALSE_ACTIONS = ("merge", "memory_write", "third_repo", "third_issue", "unattended")
#: These three are the pilot-lane write actions a round authorization may grant.
GRANTABLE_ACTIONS = ("issue_create", "pr_create", "branch_push")

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_UUIDISH = re.compile(r"^[0-9a-fA-F-]{8,64}$")

# Reason codes (frozen by the spec section 2.2).
ROUND_AUTH_SIGNATURE_INVALID = "ROUND_AUTH_SIGNATURE_INVALID"
ROUND_AUTH_MALFORMED = "ROUND_AUTH_MALFORMED"
ROUND_AUTH_EXPIRED = "ROUND_AUTH_EXPIRED"
ROUND_AUTH_NOT_YET_VALID = "ROUND_AUTH_NOT_YET_VALID"
ROUND_AUTH_TTL_TOO_LONG = "ROUND_AUTH_TTL_TOO_LONG"
ROUND_AUTH_ACTIONS_WIDENED = "ROUND_AUTH_ACTIONS_WIDENED"
ROUND_AUTH_TICKET_LIMIT = "ROUND_AUTH_TICKET_LIMIT"
ROUND_REPO_MISMATCH = "ROUND_REPO_MISMATCH"
ROUND_REPO_ID_MISMATCH = "ROUND_REPO_ID_MISMATCH"
ROUND_PROJECT_MISMATCH = "ROUND_PROJECT_MISMATCH"
ROUND_ENVIRONMENT_MISMATCH = "ROUND_ENVIRONMENT_MISMATCH"
ROUND_HASH_MISMATCH = "ROUND_HASH_MISMATCH"
ROUND_AUTH_REVOKED = "ROUND_AUTH_REVOKED"

ROUND_AUTH_REASON_CODES = (
    ROUND_AUTH_SIGNATURE_INVALID,
    ROUND_AUTH_MALFORMED,
    ROUND_AUTH_EXPIRED,
    ROUND_AUTH_NOT_YET_VALID,
    ROUND_AUTH_TTL_TOO_LONG,
    ROUND_AUTH_ACTIONS_WIDENED,
    ROUND_AUTH_TICKET_LIMIT,
    ROUND_REPO_MISMATCH,
    ROUND_REPO_ID_MISMATCH,
    ROUND_PROJECT_MISMATCH,
    ROUND_ENVIRONMENT_MISMATCH,
    ROUND_HASH_MISMATCH,
    ROUND_AUTH_REVOKED,
)


def _reason(code: str, detail: str) -> dict[str, str]:
    return {"code": code, "detail": detail}


def payload_of(authorization: dict) -> dict:
    """The signed payload: every field except ``signature``."""
    return {key: value for key, value in authorization.items() if key != "signature"}


def admission_sha256(authorization: dict) -> str:
    """Stable content hash of the signed payload (provenance anchor)."""
    return sha256_text(canonical_json(payload_of(authorization)))


def normalize_repo_slug(value: Any) -> str:
    """Best-effort lowercase ``owner/repo`` from any GitHub URL/SSH form."""
    text = str(value or "").strip().lower()
    text = text.removeprefix("https://").removeprefix("http://")
    if text.startswith("git@github.com:"):
        text = text[len("git@github.com:"):]
    if text.startswith("github.com/"):
        text = text[len("github.com/"):]
    text = text.removesuffix(".git")
    parts = [part for part in text.split("/") if part]
    return "/".join(parts[:2])


def _parse_stamp(value: Any) -> datetime | None:
    try:
        stamp = parse_iso(str(value))
    except (ValueError, TypeError):
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp


def revoked(*, authorization_id: str | None = None, nonce: str | None = None,
            revocations_path: Any = None) -> bool:
    """True when a revocation JSONL entry names this authorization_id or nonce.

    Each line is a JSON object; a line revokes an authorization when its
    ``authorization_id`` equals the given id OR its ``nonce`` equals the given
    nonce. A missing file means "no revocations recorded". Malformed lines are
    skipped (honest limitation: the file is same-UID mutable, so it is an
    operational kill-switch, not a cryptographic guarantee). Consulted on EVERY
    verification, including re-verification at authorize/run/resume.
    """
    if revocations_path is None:
        return False
    path = Path(revocations_path)
    if not path.is_file():
        return False
    wanted = {value for value in (authorization_id, nonce) if value}
    if not wanted:
        return False
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(entry, dict):
            continue
        if str(entry.get("authorization_id") or "") in wanted and entry.get("authorization_id"):
            return True
        if str(entry.get("nonce") or "") in wanted and entry.get("nonce"):
            return True
    return False


def _structural_reasons(authorization: Any) -> list[dict[str, str]]:
    reasons: list[dict[str, str]] = []

    def malformed(detail: str) -> None:
        reasons.append(_reason(ROUND_AUTH_MALFORMED, detail))

    if not isinstance(authorization, dict):
        malformed("authorization must be a JSON object")
        return reasons
    if authorization.get("kind") != ROUND_AUTHORIZATION_KIND:
        malformed(f"kind must be {ROUND_AUTHORIZATION_KIND!r}")
    if authorization.get("version") != ROUND_AUTHORIZATION_VERSION:
        malformed("version must be 1")
    if authorization.get("scope") != ROUND_AUTHORIZATION_SCOPE:
        malformed(f"scope must be {ROUND_AUTHORIZATION_SCOPE!r}")
    auth_id = str(authorization.get("authorization_id") or "")
    if not _UUIDISH.match(auth_id):
        malformed("authorization_id must be a non-empty UUID-ish string")
    nonce = str(authorization.get("nonce") or "")
    if len(nonce) < MIN_NONCE_LENGTH:
        malformed(f"nonce must be at least {MIN_NONCE_LENGTH} characters")
    if not str(authorization.get("operator") or "").strip():
        malformed("operator must name the human authorization channel")
    for field in ("goal_text_sha256", "plan_sha256", "boundary_sha256"):
        if not _HEX64.match(str(authorization.get(field) or "")):
            malformed(f"{field} must be 64 lowercase hex characters")
    if not normalize_repo_slug(authorization.get("repository")):
        malformed("repository must be a GitHub slug")
    repo_id = authorization.get("repository_id")
    if isinstance(repo_id, bool) or not isinstance(repo_id, (int, str)) or not str(repo_id).strip():
        malformed("repository_id must be the GitHub numeric repository id")
    if not str(authorization.get("project_id") or "").strip():
        malformed("project_id is required")
    if not str(authorization.get("environment") or "").strip():
        malformed("environment is required")
    if not isinstance(authorization.get("actions"), dict):
        malformed("actions must be an object")
    if _parse_stamp(authorization.get("issued_at")) is None:
        malformed("issued_at must be ISO-8601")
    if _parse_stamp(authorization.get("expires_at")) is None:
        malformed("expires_at must be ISO-8601")
    if not str(authorization.get("signature") or "").strip():
        malformed("signature is required")
    return reasons


def verify_round_authorization(
    authorization: Any,
    *,
    public_key_text: str,
    now: Any = None,
    expected: dict | None = None,
    revocations_path: Any = None,
) -> dict[str, Any]:
    """Verify one round authorization. Never trusts a self-reported flag.

    Returns ``{"ok": bool, "reasons": [{"code","detail"}], "provenance": {...}}``.
    ``expected`` may bind any subset of: ``repository`` / ``repository_id`` /
    ``project_id`` / ``environment`` (live Portfolio facts) and
    ``goal_text_sha256`` / ``plan_sha256`` / ``boundary_sha256`` (the just-parsed
    plan). Values named in ``expected`` are hard pins; keys absent from
    ``expected`` are not compared here (for example ``coordination admit`` binds
    the live facts and the plan hashes are bound later at ``goal init``).
    """
    # M3-T1: one authorization object, one verifier. The merged goal-level
    # authorization subsumes this lane, so a caller that holds the newer object
    # (the coordination admit lane does) gets the goal verifier's answer instead
    # of a "wrong kind" refusal. Round-shaped objects signed before M3 keep
    # verifying here, because historical pilots' artifacts stay readable.
    #
    # Honest statement of the minting surface (review pass 2, D-11): the signer
    # `signing.sign_round_authorization` still EXISTS, but no production path calls
    # it — its only callers are this repo's tests, the isolated evidence scripts, and
    # the archived operator script from the third pilot (which nothing imports). The
    # two production guards are what matter: `goal authorize` refuses a round-shaped
    # artifact for a real-act goal, and `goal init` records one only as the persistent
    # round overlay, so a round-kind object can never become execution authority.
    if isinstance(authorization, dict) and authorization.get("kind") == "m4-c1-goal-authorization":
        from . import goal_authorization  # noqa: PLC0415 - avoids an import cycle

        return goal_authorization.verify_goal_authorization(
            authorization, public_key_text=public_key_text, now=now,
            expected=expected, revocations_path=revocations_path,
        )
    reasons = _structural_reasons(authorization)
    if isinstance(authorization, dict):
        signature = str(authorization.get("signature") or "")
        if not signature:
            reasons.append(_reason(ROUND_AUTH_SIGNATURE_INVALID, "authorization carries no signature"))
        elif not verify_signature(payload_of(authorization), signature, public_key_text):
            reasons.append(_reason(ROUND_AUTH_SIGNATURE_INVALID,
                                  "ed25519 signature does not verify against the operator public key supplied on this call"))
    ok_hard = not reasons
    if ok_hard:
        issued = _parse_stamp(authorization["issued_at"])
        expiry = _parse_stamp(authorization["expires_at"])
        reference = now if isinstance(now, datetime) else (_parse_stamp(now) if now else datetime.now(timezone.utc))
        if reference is None:
            reasons.append(_reason(ROUND_AUTH_MALFORMED, "now is not ISO-8601"))
        else:
            ttl = (expiry - issued).total_seconds()
            if ttl > MAX_ROUND_TTL_SECONDS:
                reasons.append(_reason(ROUND_AUTH_TTL_TOO_LONG,
                                       f"round authorization TTL {int(ttl)}s exceeds the {MAX_ROUND_TTL_SECONDS}s ceiling"))
            if reference < issued:
                reasons.append(_reason(ROUND_AUTH_NOT_YET_VALID,
                                       f"not valid before {authorization['issued_at']}"))
            if reference > expiry:
                reasons.append(_reason(ROUND_AUTH_EXPIRED,
                                       f"expired at {authorization['expires_at']}"))
        actions = authorization.get("actions") or {}
        widened = [name for name in PINNED_FALSE_ACTIONS if actions.get(name) is not False]
        if widened:
            reasons.append(_reason(ROUND_AUTH_ACTIONS_WIDENED,
                                   f"forbidden actions must be explicitly false: {','.join(widened)}"))
        for name in GRANTABLE_ACTIONS:
            if name in actions and actions[name] is not True:
                reasons.append(_reason(ROUND_AUTH_ACTIONS_WIDENED,
                                       f"granted action {name} must be true or absent, not {actions[name]!r}"))
        unknown = sorted(set(actions) - set(PINNED_FALSE_ACTIONS) - set(GRANTABLE_ACTIONS))
        if unknown:
            reasons.append(_reason(ROUND_AUTH_ACTIONS_WIDENED, f"unknown actions are not grantable: {','.join(unknown)}"))
        limit = authorization.get("max_tickets")
        if isinstance(limit, bool) or not isinstance(limit, int) or not MIN_TICKETS <= limit <= MAX_TICKETS:
            reasons.append(_reason(ROUND_AUTH_TICKET_LIMIT,
                                   f"max_tickets must be {MIN_TICKETS} or {MAX_TICKETS}; got {limit!r}"))
        if revoked(authorization_id=str(authorization.get("authorization_id") or ""),
                   nonce=str(authorization.get("nonce") or ""),
                   revocations_path=revocations_path):
            reasons.append(_reason(ROUND_AUTH_REVOKED,
                                   "authorization_id or nonce appears in the revocation log"))

    expected = expected or {}
    if ok_hard:
        comparisons = (
            ("repository", normalize_repo_slug(authorization.get("repository")), "ROUND_REPO_MISMATCH", "repository does not match the live Portfolio record", normalize_repo_slug),
            ("repository_id", str(authorization.get("repository_id")).strip().lower(), "ROUND_REPO_ID_MISMATCH", "repository_id does not match the GitHub repository behind the whitelisted slug", lambda value: str(value).strip().lower()),
            ("project_id", str(authorization.get("project_id")), "ROUND_PROJECT_MISMATCH", "project_id does not match the whitelisted entry", lambda value: str(value)),
            ("environment", str(authorization.get("environment")).strip().casefold(), "ROUND_ENVIRONMENT_MISMATCH", "environment does not match the live Portfolio record", lambda value: str(value).strip().casefold()),
        )
        for field, got, code, detail, fold in comparisons:
            if field in expected and expected[field] is not None:
                want = fold(expected[field])
                if want != got:
                    reasons.append(_reason(code, f"{detail}: expected {want!r}, authorization says {got!r}"))
        for field in ("goal_text_sha256", "plan_sha256", "boundary_sha256"):
            if field in expected and expected[field] is not None:
                if str(expected[field]) != str(authorization.get(field)):
                    reasons.append(_reason(ROUND_HASH_MISMATCH,
                                           f"{field} does not match the just-parsed plan ({expected[field]}); "
                                           "the authorization was signed for a different goal/plan/boundary"))

    provenance = {
        "verification": "ed25519 operator-supplied-public-key",
        "advisory_boundary": "same-UID advisory control, not OS isolation",
    }
    if isinstance(authorization, dict):
        provenance.update({
            "authorization_id": authorization.get("authorization_id"),
            "nonce": authorization.get("nonce"),
            "operator": authorization.get("operator"),
            "scope": authorization.get("scope"),
            "issued_at": authorization.get("issued_at"),
            "expires_at": authorization.get("expires_at"),
            "repository": authorization.get("repository"),
            "repository_id": authorization.get("repository_id"),
            "project_id": authorization.get("project_id"),
            "environment": authorization.get("environment"),
            "max_tickets": authorization.get("max_tickets"),
            "actions": authorization.get("actions"),
            "goal_text_sha256": authorization.get("goal_text_sha256"),
            "plan_sha256": authorization.get("plan_sha256"),
            "boundary_sha256": authorization.get("boundary_sha256"),
            "admission_sha256": admission_sha256(authorization),
        })
    result: dict[str, Any] = {"ok": not reasons, "reasons": reasons, "provenance": provenance}
    if not reasons:
        result["verified"] = _mint(authorization, provenance)
    return result


# Review F-3b: an HMAC key minted once per process. A wrapper only counts as
# verified when it carries a token computed with this key over ITS payload, so a
# duck-typed stand-in (SimpleNamespace, a dict, a hand-rolled class) cannot buy
# writes. The key is not part of any public API; a hostile in-process caller can
# still read it -- that is the same-UID boundary the admission statement names.
# This is a defence against misuse, not OS isolation.
_MINT_KEY = secrets.token_bytes(32)


def _token_for(payload: dict) -> str:
    material = canonical_json(payload).encode("utf-8")
    return hmac.new(_MINT_KEY, material, hashlib.sha256).hexdigest()


class VerifiedRoundAuthorization:
    """The only object ``m4b_policy`` accepts as a write authorization.

    Review F-3: ``build_admission`` used to grant ``writes_authorized`` for any
    complete-shaped dict whose signature it never looked at. Verification was a
    call-site convention, not a property of the value. Verification now RETURNS
    this wrapper; :func:`is_verified` accepts it only when the process-minted
    token matches the payload, so neither a dict nor a look-alike object can
    carry execution rights by itself.
    """

    kind = "verified-round-authorization"

    def __init__(self, authorization: dict, provenance: dict, token: str):
        if not isinstance(authorization, dict):
            raise TypeError("a verified authorization wraps a dict payload")
        self.authorization = dict(authorization)
        self.provenance = dict(provenance or {})
        self._token = str(token)

    @property
    def admission_sha256(self) -> str:
        return str(self.provenance.get("admission_sha256") or admission_sha256(self.authorization))

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<VerifiedRoundAuthorization {self.authorization.get('authorization_id')}>"


def _mint(authorization: dict, provenance: dict) -> VerifiedRoundAuthorization:
    """Mint the wrapper for an authorization this process JUST verified."""
    return VerifiedRoundAuthorization(authorization, provenance, _token_for(authorization))


def is_verified(candidate: Any) -> bool:
    """True only for a wrapper minted by a verifier in this package.

    M3-T1 folds the round lane into the goal lane, so a caller that asks "did a
    verifier vouch for this?" must accept either mint. Both are HMAC tokens bound
    to the payload they were minted for, so neither can be forged by hand.
    """
    if isinstance(candidate, VerifiedRoundAuthorization):
        try:
            return hmac.compare_digest(candidate._token, _token_for(candidate.authorization))
        except (AttributeError, TypeError, ValueError):
            return False
    from . import goal_authorization  # noqa: PLC0415 - avoids an import cycle

    return goal_authorization.is_verified(candidate)


def extract_authorization(candidate: Any) -> dict | None:
    """Accept the ``coordination admit`` output or the signed auth itself.

    A dict that merely self-reports ``allowed: true`` (no ``kind``/payload) is
    NOT an authorization and yields None -- that self-trust was the GAP-2 bug.
    """
    if not isinstance(candidate, dict):
        return None
    if candidate.get("kind") == ROUND_AUTHORIZATION_KIND:
        return candidate
    for key in ("authorization", "round_authorization"):
        inner = candidate.get(key)
        if isinstance(inner, dict) and inner.get("kind") == ROUND_AUTHORIZATION_KIND:
            return inner
    if isinstance(candidate.get("result"), dict):
        return extract_authorization(candidate["result"])
    return None
