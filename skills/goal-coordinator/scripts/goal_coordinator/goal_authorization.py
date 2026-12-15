"""The single goal-level authorization (M3-T1).

M3 merges the round-scoped authorization and the Tier-1 envelope into ONE signed
object. Before M3 a goal needed two operator signatures over two different
documents before it could think about executing: a round authorization (which
said "this repository may be written for this plan") and a Tier-1 envelope
(which said "these tickets, in this order, under these bounds"). Each had its
own payload shape, its own verifier, and — because both were stored in the
ledger — its own chance to drift from the other.

This module is the CONSUMER of the merged object. Like ``round_admission`` it is
verify-only: it imports the signature primitive, never a private key, so nothing
in the runner/verify path can mint authority (``test_key_separation`` keeps
``signing`` off this module's import graph).

What the single authorization binds, and why each part is here rather than in
the ledger:

* the plan and boundary bytes (``plan_sha256`` / ``boundary_sha256``) — the plan
  file holds the execution order, the dependency graph and the issue mapping, so
  hashing it binds all three at once;
* a canonical manifest hash — a second, independent digest over exactly the
  facts the runner acts on (order, issue numbers, frozen title/body hashes,
  blockers, files, dependency semantics, merge method). The manifest is
  *recomputed* at verification time; if the ledger's idea of the plan drifts
  from the signed one, this digest is what notices;
* the execution bounds — one copy, inside the signed object, so no ledger field
  can quietly widen them;
* the repository / repository id / project / environment — the identity the
  round lane already bound;
* the goal id — derived from the signed content (see :func:`goal_id_for`), which
  is how "authorization first, goal id afterwards" is satisfied without a second
  signature and without a future-id circular dependency.

Trust boundary, stated honestly: the public key, the revocation JSONL, the
runtime directory and the ledger all live on the same user account as this
process. This is an advisory, cryptographically-backed control inside one trust
domain, NOT OS isolation. Key custody, not this module, is the boundary.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .approval_contract import MAX_APPROVAL_SECONDS, verify_signature
from .ledger import LedgerError
from . import states
from .round_admission import normalize_repo_slug, revoked
from .util import canonical_json, parse_iso, sha256_text

GOAL_AUTHORIZATION_KIND = "m4-c1-goal-authorization"
GOAL_AUTHORIZATION_VERSION = 2
GOAL_AUTHORIZATION_SCOPE = "goal-scoped-execution"
MAX_TTL_SECONDS = 86400
MIN_NONCE_LENGTH = 16
MAX_TICKETS = 2
MAX_PR_COUNT = 2
#: Actions that must be explicitly false: they are not the pilot lane's to grant.
PINNED_FALSE_ACTIONS = ("merge", "memory_write", "third_repo", "third_issue", "unattended")
#: The only write actions a goal authorization may grant.
GRANTABLE_ACTIONS = ("issue_create", "pr_create", "branch_push")
DEPENDENCY_SEMANTICS = ("logical", "structural")
MERGE_METHODS = ("none", "merge-commit")

REASON_SIGNATURE_INVALID = "GOAL_AUTH_SIGNATURE_INVALID"
REASON_MALFORMED = "GOAL_AUTH_MALFORMED"
REASON_EXPIRED = "GOAL_AUTH_EXPIRED"
REASON_NOT_YET_VALID = "GOAL_AUTH_NOT_YET_VALID"
REASON_TTL_TOO_LONG = "GOAL_AUTH_TTL_TOO_LONG"
REASON_ACTIONS_WIDENED = "GOAL_AUTH_ACTIONS_WIDENED"
REASON_TICKET_LIMIT = "GOAL_AUTH_TICKET_LIMIT"
REASON_BOUNDS_INVALID = "GOAL_AUTH_BOUNDS_INVALID"
REASON_REPO_MISMATCH = "GOAL_REPO_MISMATCH"
REASON_REPO_ID_MISMATCH = "GOAL_REPO_ID_MISMATCH"
REASON_PROJECT_MISMATCH = "GOAL_PROJECT_MISMATCH"
REASON_ENVIRONMENT_MISMATCH = "GOAL_ENVIRONMENT_MISMATCH"
REASON_HASH_MISMATCH = "GOAL_HASH_MISMATCH"
REASON_MANIFEST_MISMATCH = "GOAL_MANIFEST_MISMATCH"
REASON_REVOKED = "GOAL_AUTH_REVOKED"

REASON_CODES = (
    REASON_SIGNATURE_INVALID, REASON_MALFORMED, REASON_EXPIRED, REASON_NOT_YET_VALID,
    REASON_TTL_TOO_LONG, REASON_ACTIONS_WIDENED, REASON_TICKET_LIMIT, REASON_BOUNDS_INVALID,
    REASON_REPO_MISMATCH, REASON_REPO_ID_MISMATCH, REASON_PROJECT_MISMATCH,
    REASON_ENVIRONMENT_MISMATCH, REASON_HASH_MISMATCH, REASON_MANIFEST_MISMATCH,
    REASON_REVOKED,
)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_UUIDISH = re.compile(r"^[0-9a-fA-F-]{8,64}$")


def _reason(code: str, detail: str) -> dict[str, str]:
    return {"code": code, "detail": detail}


class GoalAuthorizationError(LedgerError):
    """A refusal with a reason code, optional detail and the verifier's reasons.

    ``reasons`` is carried so a caller (the CLI, a test) can see WHICH verification
    failed rather than only that something did.
    """

    def __init__(self, reason: str, detail: str = "", *, reasons: Any = None) -> None:
        super().__init__(reason, detail)
        self.reasons = list(reasons or [])


def payload_of(authorization: dict) -> dict:
    """The signed payload: every field except ``signature``."""
    return {key: value for key, value in authorization.items() if key != "signature"}


def authorization_sha256(authorization: dict) -> str:
    """Stable content hash of the signed payload (the provenance anchor)."""
    return sha256_text(canonical_json(payload_of(authorization)))


def goal_id_for(authorization: dict) -> str:
    """The goal id this authorization creates, derived from its signed content.

    The authorization is signed before the goal exists, and the goal id must not
    be something the signature could not have covered. Deriving it from the
    signed fields inverts the problem instead of adding a second signature: the
    id is a pure function of the authorization, so a "binding" is verifiable by
    recomputation and the same authorization can never name two goals.
    """
    material = canonical_json({
        "kind": GOAL_AUTHORIZATION_KIND,
        "version": GOAL_AUTHORIZATION_VERSION,
        "authorization_id": authorization.get("authorization_id"),
        "nonce": authorization.get("nonce"),
        "plan_sha256": authorization.get("plan_sha256"),
        "boundary_sha256": authorization.get("boundary_sha256"),
        "project_id": authorization.get("project_id"),
        "environment": authorization.get("environment"),
    })
    return "g-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def manifest_of(*, execution_order: list[str], issues: list[dict[str, Any]],
                dependency_semantics: str, merge_method: str) -> dict[str, Any]:
    """The canonical execution manifest: exactly the facts the runner acts on."""
    rows = []
    for entry in issues:
        rows.append({
            "key": str(entry.get("key")),
            "title_sha256": str(entry.get("title_sha256") or ""),
            "body_sha256": str(entry.get("body_sha256") or ""),
            "blocked_by": [str(item) for item in entry.get("blocked_by") or []],
            "files": [str(item) for item in entry.get("files") or []],
        })
    return {
        "execution_order": [str(key) for key in execution_order],
        "issues": sorted(rows, key=lambda row: row["key"]),
        "dependency_semantics": str(dependency_semantics),
        "merge_method": str(merge_method),
    }


def manifest_sha256(manifest: dict[str, Any]) -> str:
    return sha256_text(canonical_json(manifest))


def manifest_from_document(document: dict[str, Any]) -> dict[str, Any] | None:
    """Rebuild the manifest from a ledger, without trusting any stored copy."""
    order = [str(key) for key in document.get("order") or []]
    tickets = document.get("tickets") or {}
    if not order or not tickets:
        return None
    issues = []
    for key in order:
        record = tickets.get(key) or {}
        issues.append({
            "key": key,
            "title_sha256": str(record.get("title_sha256") or ""),
            "body_sha256": str(record.get("body_sha256") or ""),
            "blocked_by": [str(item) for item in record.get("blocked_by") or []],
            "files": [str(item) for item in record.get("files") or []],
        })
    bounds = document.get("bounds") or {}
    return manifest_of(
        execution_order=order, issues=issues,
        dependency_semantics=str(bounds.get("dependency_semantics") or "logical"),
        merge_method=str(bounds.get("merge_method") or "none"),
    )


def issue_numbers_of(*, order: list[str], issues: list[dict[str, Any]]) -> dict[str, int]:
    """The task->Issue mapping, as far as it exists at signing time.

    A plan that ADOPTS existing Issues knows their numbers when the operator
    signs, so the mapping is bound by the signature. A plan that has the vendor
    CREATE its Issues cannot know them in advance — the number is then a Vendor
    fact produced after signing, and binding it would require a second signature
    (exactly the duplication M3 removes). Keys without a number are simply absent
    from the map; at authorize the ledger may only fill in numbers for keys the
    authorization did not already pin, and must agree where it did.
    """
    numbers: dict[str, int] = {}
    by_key = {str(entry.get("key")): entry for entry in issues}
    for key in order:
        number = int(by_key.get(str(key), {}).get("number") or 0)
        if number > 0:
            numbers[str(key)] = number
    return numbers



def build_authorization(
    *,
    authorization_id: str,
    nonce: str,
    operator: str,
    goal_text_sha256: str,
    plan_sha256: str,
    boundary_sha256: str,
    manifest_sha256: str,
    repository: str,
    repository_id: Any,
    project_id: str,
    environment: str,
    execution_order: list[str],
    issue_numbers: dict[str, int],
    bounds: dict[str, Any],
    issued_at: str,
    expires_at: str,
    execution_deadline_at: str | None = None,
    max_tickets: int | None = None,
    actions: dict[str, bool] | None = None,
) -> dict[str, Any]:
    """Assemble the UNSIGNED payload the operator then signs.

    Kept here (not in ``signing``) because assembling a payload needs no key, and
    keeping the shape next to its verifier is what stops the two drifting apart.
    ``signing.sign_goal_authorization`` is the only thing that adds a signature.
    """
    granted = {"branch_push": True, "pr_create": True}
    granted.update(actions or {})
    for name in PINNED_FALSE_ACTIONS:
        granted.setdefault(name, False)
    return {
        "kind": GOAL_AUTHORIZATION_KIND,
        "version": GOAL_AUTHORIZATION_VERSION,
        "scope": GOAL_AUTHORIZATION_SCOPE,
        "authorization_id": str(authorization_id),
        "nonce": str(nonce),
        "operator": str(operator),
        "goal_text_sha256": str(goal_text_sha256),
        "plan_sha256": str(plan_sha256),
        "boundary_sha256": str(boundary_sha256),
        "manifest_sha256": str(manifest_sha256),
        "repository": str(repository),
        "repository_id": repository_id,
        "project_id": str(project_id),
        "environment": str(environment),
        "execution_order": [str(key) for key in execution_order],
        "issue_numbers": {str(key): int(value) for key, value in (issue_numbers or {}).items()},
        "max_tickets": int(max_tickets if max_tickets is not None else len(execution_order)),
        "actions": granted,
        "bounds": dict(bounds),
        "issued_at": str(issued_at),
        "expires_at": str(expires_at),
        "execution_deadline_at": execution_deadline_at,
    }


def _parse_stamp(value: Any) -> datetime | None:
    try:
        stamp = parse_iso(str(value))
    except (ValueError, TypeError):
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp


def _structural_reasons(authorization: Any) -> list[dict[str, str]]:
    reasons: list[dict[str, str]] = []

    def malformed(detail: str) -> None:
        reasons.append(_reason(REASON_MALFORMED, detail))

    if not isinstance(authorization, dict):
        malformed("authorization must be a JSON object")
        return reasons
    if authorization.get("kind") != GOAL_AUTHORIZATION_KIND:
        malformed(f"kind must be {GOAL_AUTHORIZATION_KIND!r}")
    if authorization.get("version") != GOAL_AUTHORIZATION_VERSION:
        malformed(f"version must be {GOAL_AUTHORIZATION_VERSION}")
    if authorization.get("scope") != GOAL_AUTHORIZATION_SCOPE:
        malformed(f"scope must be {GOAL_AUTHORIZATION_SCOPE!r}")
    if not _UUIDISH.match(str(authorization.get("authorization_id") or "")):
        malformed("authorization_id must be a non-empty UUID-ish string")
    if len(str(authorization.get("nonce") or "")) < MIN_NONCE_LENGTH:
        malformed(f"nonce must be at least {MIN_NONCE_LENGTH} characters")
    if not str(authorization.get("operator") or "").strip():
        malformed("operator must name the human authorization channel")
    for field in ("goal_text_sha256", "plan_sha256", "boundary_sha256", "manifest_sha256"):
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
    if not isinstance(authorization.get("bounds"), dict):
        malformed("bounds must be an object")
    if _parse_stamp(authorization.get("issued_at")) is None:
        malformed("issued_at must be ISO-8601")
    if _parse_stamp(authorization.get("expires_at")) is None:
        malformed("expires_at must be ISO-8601")
    deadline = authorization.get("execution_deadline_at")
    if deadline is not None and _parse_stamp(deadline) is None:
        malformed("execution_deadline_at must be ISO-8601 when present")
    if not str(authorization.get("signature") or "").strip():
        malformed("signature is required")
    return reasons


def _bounds_reasons(bounds: dict[str, Any], *, tickets_in_manifest: int | None = None) -> list[dict[str, str]]:
    """The verify path's view of the signed bounds — the SAME validator ``authorize`` uses.

    D-1 of the architecture review: this function used to re-implement the rules, so the
    verify path accepted signed bounds that ``authorize`` then refused (different TTL floor,
    different PR floor, no cross-field invariant, no unknown-key rejection). It now delegates
    to ``bounds.validate_bounds`` and adds only the manifest/ticket-count message, so there is
    exactly one rule set for one signed object.
    """
    return [_reason(REASON_BOUNDS_INVALID, detail)
            for detail in bounds_errors(bounds, tickets_in_manifest=tickets_in_manifest)]


def bounds_errors(bounds: dict[str, Any], *, tickets_in_manifest: int | None = None) -> list[str]:
    """The signed-bounds validator, as plain strings (``authorize`` records these).

    Delegates to ``bounds.validate_bounds`` — the ONE bounds schema. Two validators
    for one signed object is how a rule ends up enforced on the path that reads it
    and not on the path that acts on it; the cross-field invariant (logical may not
    merge, structural must merge) lives there and is therefore enforced here too.
    """
    from . import bounds as bounds_mod  # local: goal_authorization is imported early

    errors = list(bounds_mod.validate_bounds(bounds))
    limit = bounds.get("max_tickets")
    if (tickets_in_manifest is not None and isinstance(limit, int)
            and not isinstance(limit, bool) and tickets_in_manifest > limit):
        errors.append(f"the manifest declares {tickets_in_manifest} tickets but "
                      f"bounds.max_tickets is {limit}")
    return errors


def verify_goal_authorization(
    authorization: Any,
    *,
    public_key_text: str,
    now: Any = None,
    expected: dict[str, Any] | None = None,
    manifest: dict[str, Any] | None = None,
    revocations_path: Any = None,
) -> dict[str, Any]:
    """Verify one goal authorization. A self-reported flag never buys authority.

    ``expected`` may bind any subset of ``repository`` / ``repository_id`` /
    ``project_id`` / ``environment`` / ``goal_text_sha256`` / ``plan_sha256`` /
    ``boundary_sha256`` and ``goal_id`` (the goal this ledger claims to be).
    ``manifest``, when supplied, is compared to the signed ``manifest_sha256``.
    """
    reasons = _structural_reasons(authorization)
    if isinstance(authorization, dict):
        signature = str(authorization.get("signature") or "")
        if not signature:
            reasons.append(_reason(REASON_SIGNATURE_INVALID, "authorization carries no signature"))
        elif not verify_signature(payload_of(authorization), signature, public_key_text):
            reasons.append(_reason(REASON_SIGNATURE_INVALID,
                                   "ed25519 signature does not verify against the operator "
                                   "public key supplied on this call"))

    if not reasons:
        issued = _parse_stamp(authorization["issued_at"])
        expiry = _parse_stamp(authorization["expires_at"])
        reference = (now if isinstance(now, datetime)
                     else (_parse_stamp(now) if now else datetime.now(timezone.utc)))
        if reference is None:
            reasons.append(_reason(REASON_MALFORMED, "now is not ISO-8601"))
        else:
            ttl = (expiry - issued).total_seconds()
            if ttl > MAX_TTL_SECONDS:
                reasons.append(_reason(REASON_TTL_TOO_LONG,
                                       f"authorization TTL {int(ttl)}s exceeds the {MAX_TTL_SECONDS}s ceiling"))
            if reference < issued:
                reasons.append(_reason(REASON_NOT_YET_VALID,
                                       f"not valid before {authorization['issued_at']}"))
            if reference > expiry:
                reasons.append(_reason(REASON_EXPIRED, f"expired at {authorization['expires_at']}"))
            deadline = _parse_stamp(authorization.get("execution_deadline_at")) \
                if authorization.get("execution_deadline_at") else None
            if deadline is not None and reference > deadline:
                reasons.append(_reason(REASON_EXPIRED,
                                       f"execution deadline {authorization['execution_deadline_at']} passed"))

        actions = authorization.get("actions") or {}
        widened = [name for name in PINNED_FALSE_ACTIONS if actions.get(name) is not False]
        if widened:
            reasons.append(_reason(REASON_ACTIONS_WIDENED,
                                   f"forbidden actions must be explicitly false: {','.join(widened)}"))
        for name in GRANTABLE_ACTIONS:
            if name in actions and actions[name] is not True:
                reasons.append(_reason(REASON_ACTIONS_WIDENED,
                                       f"granted action {name} must be true or absent, not {actions[name]!r}"))
        unknown = sorted(set(actions) - set(PINNED_FALSE_ACTIONS) - set(GRANTABLE_ACTIONS))
        if unknown:
            reasons.append(_reason(REASON_ACTIONS_WIDENED,
                                   f"unknown actions are not grantable: {','.join(unknown)}"))

        ticket_limit = authorization.get("max_tickets")
        if isinstance(ticket_limit, bool) or not isinstance(ticket_limit, int) or not 1 <= ticket_limit <= MAX_TICKETS:
            reasons.append(_reason(REASON_TICKET_LIMIT,
                                   f"max_tickets must be 1 or {MAX_TICKETS}; got {ticket_limit!r}"))

        bounds = authorization.get("bounds") or {}
        tickets_in_manifest = None
        if manifest is not None:
            tickets_in_manifest = len(manifest.get("execution_order") or [])
        reasons.extend(_bounds_reasons(bounds, tickets_in_manifest=tickets_in_manifest))
        if (manifest is not None and isinstance(ticket_limit, int)
                and len(manifest.get("execution_order") or []) > ticket_limit):
            reasons.append(_reason(REASON_TICKET_LIMIT,
                                   "the manifest declares more tickets than max_tickets"))

        if revoked(authorization_id=str(authorization.get("authorization_id") or ""),
                   nonce=str(authorization.get("nonce") or ""),
                   revocations_path=revocations_path):
            reasons.append(_reason(REASON_REVOKED,
                                   "authorization_id or nonce appears in the revocation log"))

    expected = expected or {}
    if not reasons:
        comparisons = (
            ("repository", normalize_repo_slug(authorization.get("repository")),
             REASON_REPO_MISMATCH, "repository does not match the live Portfolio record",
             normalize_repo_slug),
            ("repository_id", str(authorization.get("repository_id")).strip().lower(),
             REASON_REPO_ID_MISMATCH, "repository_id does not match the repository behind the slug",
             lambda value: str(value).strip().lower()),
            ("project_id", str(authorization.get("project_id")),
             REASON_PROJECT_MISMATCH, "project_id does not match the whitelisted entry",
             lambda value: str(value)),
            ("environment", str(authorization.get("environment")).strip().casefold(),
             REASON_ENVIRONMENT_MISMATCH, "environment does not match the live Portfolio record",
             lambda value: str(value).strip().casefold()),
        )
        for field, got, code, detail, fold in comparisons:
            if field in expected and expected[field] is not None:
                want = fold(expected[field])
                if want != got:
                    reasons.append(_reason(code, f"{detail}: expected {want!r}, authorization says {got!r}"))
        for field in ("goal_text_sha256", "plan_sha256", "boundary_sha256"):
            if field in expected:
                if expected[field] is None or not str(expected[field]).strip():
                    # An expected value that is *present but empty* is a broken binding,
                    # not an absent one. Skipping it is the fail-open class this whole
                    # round exists to close (R5 read a missing field as consent).
                    reasons.append(_reason(REASON_HASH_MISMATCH,
                                           f"the ledger records no {field} to bind the "
                                           "authorization against"))
                elif str(expected[field]) != str(authorization.get(field)):
                    reasons.append(_reason(REASON_HASH_MISMATCH,
                                           f"{field} does not match what was parsed "
                                           f"({expected[field]}); the authorization was signed for "
                                           "a different goal, plan or boundary"))
        signed_numbers = authorization.get("issue_numbers")
        if isinstance(signed_numbers, dict) and signed_numbers and "issue_numbers" in expected:
            ledger_numbers = expected.get("issue_numbers") or {}
            for key, number in sorted(signed_numbers.items()):
                actual = ledger_numbers.get(key)
                if actual is None:
                    reasons.append(_reason(REASON_MANIFEST_MISMATCH,
                                           f"the authorization binds task {key} to Issue #{number} "
                                           "but this goal has no Issue for that task"))
                elif int(actual) != int(number):
                    reasons.append(_reason(REASON_MANIFEST_MISMATCH,
                                           f"task {key} is bound to Issue #{number} by the signed "
                                           f"authorization but this goal points at Issue #{actual}"))
        if expected.get("goal_id") is not None:
            want = str(expected["goal_id"])
            derived = goal_id_for(authorization)
            if want != derived:
                reasons.append(_reason(REASON_HASH_MISMATCH,
                                       f"this authorization creates goal {derived}, not {want}"))
        if manifest is not None:
            want_manifest = str(authorization.get("manifest_sha256") or "")
            got_manifest = manifest_sha256(manifest)
            if want_manifest != got_manifest:
                reasons.append(_reason(REASON_MANIFEST_MISMATCH,
                                       "the execution manifest (order, issues, dependency semantics, "
                                       "merge method) does not hash to the signed manifest_sha256"))

    provenance = {
        "verification": "ed25519 operator-supplied-public-key",
        "advisory_boundary": "same-UID advisory control, not OS isolation",
        "goal_id": goal_id_for(authorization) if isinstance(authorization, dict) else None,
    }
    if isinstance(authorization, dict):
        provenance.update({
            "authorization_id": authorization.get("authorization_id"),
            "nonce": authorization.get("nonce"),
            "operator": authorization.get("operator"),
            "scope": authorization.get("scope"),
            "issued_at": authorization.get("issued_at"),
            "expires_at": authorization.get("expires_at"),
            "execution_deadline_at": authorization.get("execution_deadline_at"),
            "repository": authorization.get("repository"),
            "repository_id": authorization.get("repository_id"),
            "project_id": authorization.get("project_id"),
            "environment": authorization.get("environment"),
            "max_tickets": authorization.get("max_tickets"),
            "actions": authorization.get("actions"),
            "bounds": authorization.get("bounds"),
            "manifest_sha256": authorization.get("manifest_sha256"),
            "goal_text_sha256": authorization.get("goal_text_sha256"),
            "plan_sha256": authorization.get("plan_sha256"),
            "boundary_sha256": authorization.get("boundary_sha256"),
            "authorization_sha256": authorization_sha256(authorization),
            # The provenance key the earlier layers already consume: one content
            # hash, two names, because M1/M2 records refer to it as the admission
            # hash and the ledger's authorization block refers to it as the
            # authorization hash. Keeping both names on one value means no reader
            # has to special-case the merged object.
            "admission_sha256": authorization_sha256(authorization),
        })
    result: dict[str, Any] = {"ok": not reasons, "reasons": reasons, "provenance": provenance}
    if not reasons:
        result["verified"] = _mint(authorization, provenance)
    return result


_MINT_KEY = secrets.token_bytes(32)


def _token_for(payload: dict) -> str:
    material = canonical_json(payload).encode("utf-8")
    return hmac.new(_MINT_KEY, material, hashlib.sha256).hexdigest()


class VerifiedGoalAuthorization:
    """The wrapper that says "this process verified these bytes, just now".

    Same threat model as ``VerifiedRoundAuthorization``: it defeats misuse (a
    dict or a look-alike object cannot carry authority by itself), not a hostile
    same-UID caller.
    """

    kind = "verified-goal-authorization"

    def __init__(self, authorization: dict, provenance: dict, token: str):
        if not isinstance(authorization, dict):
            raise TypeError("a verified authorization wraps a dict payload")
        self.authorization = dict(authorization)
        self.provenance = dict(provenance or {})
        self._token = str(token)

    @property
    def authorization_sha256(self) -> str:
        return str(self.provenance.get("authorization_sha256") or authorization_sha256(self.authorization))

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<VerifiedGoalAuthorization {self.authorization.get('authorization_id')}>"


def _mint(authorization: dict, provenance: dict) -> VerifiedGoalAuthorization:
    return VerifiedGoalAuthorization(authorization, provenance, _token_for(authorization))


def is_verified(candidate: Any) -> bool:
    if not isinstance(candidate, VerifiedGoalAuthorization):
        return False
    try:
        return hmac.compare_digest(candidate._token, _token_for(candidate.authorization))
    except (AttributeError, TypeError, ValueError):
        return False


def extract_authorization(candidate: Any) -> dict | None:
    """Accept the signed authorization itself, or a wrapper that carries it."""
    if not isinstance(candidate, dict):
        return None
    if candidate.get("kind") == GOAL_AUTHORIZATION_KIND:
        return candidate
    for key in ("authorization", "goal_authorization", "round_authorization"):
        inner = candidate.get(key)
        if isinstance(inner, dict) and inner.get("kind") == GOAL_AUTHORIZATION_KIND:
            return inner
    if isinstance(candidate.get("result"), dict):
        return extract_authorization(candidate["result"])
    return None


def stored_authorization(document: dict[str, Any]) -> dict | None:
    """The signed bytes the ledger recorded at authorize time, if any."""
    block = document.get("goal_authorization")
    if not isinstance(block, dict):
        return None
    return extract_authorization(block) or extract_authorization(block.get("document"))


def expected_from_document(document: dict[str, Any]) -> dict[str, Any]:
    """The bindings a stored authorization must still satisfy for this ledger."""
    return {
        "goal_id": document.get("goal_id"),
        "goal_text_sha256": (document.get("goal") or {}).get("text_sha256"),
        "plan_sha256": (document.get("plan") or {}).get("sha256"),
        "boundary_sha256": ((document.get("plan") or {}).get("boundary") or {}).get("sha256"),
        "repository": (document.get("goal") or {}).get("repository"),
        "project_id": (document.get("goal") or {}).get("project_id"),
        "environment": ((document.get("admission") or {}).get("evidence") or {}).get("bindings", {}).get("environment"),
    }


# -- the three entry points every execution path shares -------------------------------
def require_live_authorization(document: dict[str, Any], governance: Governance, *,
                                now: Any = None, revocations_path: Any = None) -> None:
    """Refuse when the single signed authorization no longer covers this goal."""
    stored = stored_authorization(document)
    if stored is None:
        if document.get("admission", {}).get("mode") == "real-act":
            raise GoalAuthorizationError(states.R_ADMISSION_DENIED,
                            "this goal claims a real admission but carries no signed goal "
                            "authorization; re-init with --admission real-act")
        return
    # Drift first: when the ledger's bounds copy was edited, the verification would
    # also fail (the manifest is a function of the bounds), and "bounds.X is Y in the
    # ledger but Z in the authorization" is the diagnosis an operator can act on. Both
    # orders refuse; neither is weaker than the other.
    drift = signed_bounds_drift(document)
    if drift:
        raise GoalAuthorizationError(states.R_ENVELOPE_BOUNDS_DRIFT, drift)
    errors = authorization_errors(document, public_key_text=governance.trust.public_key_text(),
                                  now=now, revocations_path=revocations_path)
    if errors:
        codes = ", ".join(str(item.get("code")) for item in errors)
        raise GoalAuthorizationError(states.R_ENVELOPE_EXPIRED,
                        f"the goal authorization is not usable ({codes})", reasons=errors)


def authorization_errors(document: dict[str, Any], *, public_key_text: str,
                         now: Any = None, revocations_path: Any = None) -> list[dict[str, Any]]:
    """Re-verify the ONE signed authorization this goal runs under (M3-T1).

    Every execution entry point (tick, approve, resume) calls this instead of
    validating a second, separately-signed envelope. It returns ``[]`` when the
    goal carries no signed authorization at all (the labelled fixture rig, which
    cannot hold authority because its admission is synthetic), so callers can
    tell "verified" from "not applicable" and refuse the latter where authority
    is required.
    """
    stored = stored_authorization(document)
    if stored is None:
        return []
    return verify_goal_authorization(
        stored, public_key_text=public_key_text, now=now,
        expected={**expected_from_document(document),
                  "issue_numbers": {str(key): int((document["tickets"].get(key) or {}).get("issue") or 0)
                                    for key in document.get("order") or []}},
        manifest=manifest_from_document(document),
        revocations_path=revocations_path,
    )["reasons"]


def signed_bounds_drift(document: dict[str, Any]) -> str | None:
    """The ledger's bounds copy must be the signed one, character for character."""
    stored = stored_authorization(document)
    if stored is None:
        return None
    signed = stored.get("bounds") or {}
    ledger = document.get("bounds") or {}
    for key in sorted(set(signed) | set(ledger)):
        if key == "approval_ttl_seconds":
            # The runtime may narrow the signed approval TTL (a shorter window is
            # strictly safer); it may never widen it.
            if int(ledger.get(key) or 0) > int(signed.get(key) or 0):
                return (f"bounds.{key} is {ledger.get(key)!r} in the ledger but "
                        f"{signed.get(key)!r} in the signed authorization")
            continue
        if signed.get(key) != ledger.get(key):
            return (f"bounds.{key} is {ledger.get(key)!r} in the ledger but "
                    f"{signed.get(key)!r} in the signed authorization")
    return None
