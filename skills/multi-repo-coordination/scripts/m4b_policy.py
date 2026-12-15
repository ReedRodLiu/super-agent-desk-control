"""M4-B scope policy and read/dispatch admission.

The M4-B scope is a separate, explicit, read-only allow-list. It does not widen
the M1 Level 0 policy: writes, PRs, merges and memory writes remain denied by
both policies, and the Level 0 admission result is recorded in every snapshot.
"""
from __future__ import annotations

from pathlib import Path

from m4b_common import (
    DEFAULT_SCOPE,
    M4BError,
    dedupe_reasons,
    normalize_repository,
    reason,
)

M4B_ACTIONS = ("read", "write", "pr", "merge", "memory_write")
M4B_MODE = "READ_ONLY"
M4B_ENTRY_KEYS = {
    "project_id", "repository", "portfolio_source", "source_read",
    "sensitivity", "purpose",
}
SOURCE_READ_MODES = {"FULL", "METADATA_ONLY"}
PORTFOLIO_SOURCES = {"portfolio", "pilot-fixture"}
PORTFOLIO_STATES = {"ACTIVE", "WAITING", "BLOCKED", "PAUSED", "SYNC_REQUIRED", "DONE"}


def load_scope(path: str | Path | None = None) -> dict:
    import json

    scope_path = Path(path) if path else DEFAULT_SCOPE
    if not scope_path.is_file():
        raise M4BError(f"M4B_SCOPE_MISSING:{scope_path}")
    try:
        scope = json.loads(scope_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise M4BError(f"M4B_SCOPE_INVALID_JSON:{exc}") from exc
    if not isinstance(scope, dict):
        raise M4BError("M4B_SCOPE_NOT_AN_OBJECT")
    return scope


def validate_scope(scope: dict, *, expected_entries: int = 2) -> dict:
    errors = []
    if not isinstance(scope, dict):
        return {"ok": False, "errors": ["M4B_SCOPE_NOT_AN_OBJECT"], "entries": []}
    if scope.get("version") != 1:
        errors.append("M4B_SCOPE_VERSION_INVALID")
    if scope.get("mode") != M4B_MODE:
        errors.append("M4B_SCOPE_MODE_NOT_READ_ONLY")
    actions = scope.get("actions")
    if not isinstance(actions, dict):
        errors.append("M4B_SCOPE_ACTIONS_MISSING")
        actions = {}
    if actions.get("read") != "allow":
        errors.append("M4B_SCOPE_READ_NOT_ALLOWED")
    for action in ("write", "pr", "merge", "memory_write"):
        if actions.get(action) != "deny":
            errors.append(f"M4B_SCOPE_{action.upper()}_NOT_DENIED")
    for key in actions:
        if key not in M4B_ACTIONS:
            errors.append(f"M4B_SCOPE_UNKNOWN_ACTION:{key}")
    entries = scope.get("entries")
    if not isinstance(entries, list):
        errors.append("M4B_SCOPE_ENTRIES_MISSING")
        entries = []
    if expected_entries is not None and len(entries) != expected_entries:
        errors.append(f"M4B_SCOPE_ENTRY_COUNT:{len(entries)}")
    seen_ids = set()
    seen_repos = set()
    clean_entries = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"M4B_SCOPE_ENTRY_NOT_OBJECT:{index}")
            continue
        missing = sorted(M4B_ENTRY_KEYS - set(entry))
        extra = sorted(set(entry) - M4B_ENTRY_KEYS)
        if missing:
            errors.append(f"M4B_SCOPE_ENTRY_MISSING:{index}:{','.join(missing)}")
        if extra:
            errors.append(f"M4B_SCOPE_ENTRY_UNKNOWN:{index}:{','.join(extra)}")
        project_id = str(entry.get("project_id", "")).strip()
        if not project_id:
            errors.append(f"M4B_SCOPE_PROJECT_ID_MISSING:{index}")
        if project_id in seen_ids:
            errors.append(f"M4B_SCOPE_DUPLICATE_PROJECT:{project_id}")
        seen_ids.add(project_id)
        try:
            repository = normalize_repository(str(entry.get("repository", "")))
        except M4BError as exc:
            errors.append(f"M4B_SCOPE_REPOSITORY_INVALID:{index}:{exc}")
            continue
        if repository in seen_repos:
            errors.append(f"M4B_SCOPE_DUPLICATE_REPOSITORY:{repository}")
        seen_repos.add(repository)
        if entry.get("portfolio_source") not in PORTFOLIO_SOURCES:
            errors.append(f"M4B_SCOPE_PORTFOLIO_SOURCE_INVALID:{project_id}")
        if entry.get("source_read") not in SOURCE_READ_MODES:
            errors.append(f"M4B_SCOPE_SOURCE_READ_INVALID:{project_id}")
        if not str(entry.get("sensitivity", "")).strip():
            errors.append(f"M4B_SCOPE_SENSITIVITY_MISSING:{project_id}")
        if not str(entry.get("purpose", "")).strip():
            errors.append(f"M4B_SCOPE_PURPOSE_MISSING:{project_id}")
        clean_entries.append({**entry, "repository": repository})
    return {"ok": not errors, "errors": errors, "entries": clean_entries}


def entry_for_project(scope: dict, project_id: str) -> dict | None:
    for entry in scope.get("entries", []):
        if entry.get("project_id") == project_id:
            return entry
    return None


def entry_for_repository(scope: dict, repository: str) -> dict | None:
    try:
        normalized = normalize_repository(repository)
    except M4BError:
        return None
    for entry in scope.get("entries", []):
        try:
            if normalize_repository(entry.get("repository", "")) == normalized:
                return entry
        except M4BError:
            continue
    return None


def scope_refusal(repository: str) -> dict:
    return {
        "allowed": False,
        "reasons": [reason(
            "REPOSITORY_NOT_WHITELISTED",
            f"{repository} is not in the M4-B two-repository read scope",
            evidence={"repository": repository},
        )],
    }


def _project_state(project: dict) -> str:
    return str((project.get("states") or {}).get("portfolio") or "UNKNOWN")


def _project_verification(project: dict) -> str:
    return str((project.get("verification") or {}).get("status") or "UNKNOWN")


def _workspace(project: dict) -> dict:
    return project.get("workspace") or {}


def check_read(entry: dict, project: dict | None, identity: dict) -> list[dict]:
    """Read admission: ACTIVE + accessible + identity match; STALE is readable.

    Verification STALE does not block a read because the point of the read is to
    collect evidence about staleness. CONFLICT/NOT_ACCESSIBLE do block.
    """
    if project is None:
        return [reason("PROJECT_NOT_FOUND", f"Portfolio has no project {entry['project_id']}")]
    reasons = []
    state = _project_state(project)
    if state != "ACTIVE":
        reasons.append(reason(f"PROJECT_STATE_{state}", f"Portfolio state is {state}, not ACTIVE"))
    if not (project.get("states") or {}).get("portfolio_valid", False):
        reasons.append(reason("PROJECT_PORTFOLIO_STATE_INVALID", "Portfolio dashboard state is not currently parseable/valid"))
    access = _workspace(project).get("access", "UNKNOWN")
    if access != "ACCESSIBLE":
        reasons.append(reason(f"WORKSPACE_{access}", f"workspace access is {access}"))
    canonical = project.get("canonical_repository") or ""
    try:
        canonical_slug = normalize_repository(canonical)
    except M4BError:
        canonical_slug = ""
    if canonical_slug != entry["repository"]:
        reasons.append(reason(
            "PROJECT_REPOSITORY_MISMATCH",
            f"Portfolio canonical repository {canonical!r} != whitelist {entry['repository']}",
        ))
    if not identity.get("github", {}).get("match"):
        reasons.append(reason("GITHUB_REPOSITORY_MISMATCH", "GitHub identity does not match the whitelist entry"))
    if identity.get("local", {}).get("exists") and identity.get("local", {}).get("remote_slug") not in (None, entry["repository"]):
        reasons.append(reason(
            "LOCAL_REMOTE_MISMATCH",
            f"local origin {identity['local'].get('remote_slug')} != {entry['repository']}",
        ))
    verification = _project_verification(project)
    if verification in ("CONFLICT", "NOT_ACCESSIBLE"):
        reasons.append(reason(f"PROJECT_VERIFICATION_{verification}", f"verification status {verification} blocks even a read"))
    return dedupe_reasons(reasons)


VERIFIED_ROUND_AUTHORIZATION = "verified-round-authorization"


def authorization_payload(authorization) -> dict | None:
    """The verified payload, or None.

    Review F-3: an authorization is only usable if it is the wrapper that
    ``round_admission.verify_round_authorization``'s caller builds AFTER a
    signature/expiry/plan verification. A plain dict -- including one that says
    ``human: true`` or copies every field -- is data, never a permission.
    """
    if authorization is None:
        return None
    # M3-T1: one authorization, one wrapper family. Either mint is acceptable *by
    # label*; the HMAC check below is what decides whether a verifier actually
    # vouched for these bytes in this process.
    if getattr(authorization, "kind", None) not in (
            VERIFIED_ROUND_AUTHORIZATION, "verified-goal-authorization"):
        return None
    # Review F-3b: the label alone is duck-typable. The wrapper must prove it was
    # MINTED by the verifier in this process (HMAC token over its own payload), so a
    # SimpleNamespace carrying the same attributes buys nothing.
    try:
        from goal_coordinator import round_admission  # the goal side, when installed
    except ImportError:  # pragma: no cover - policy used without the goal package
        return None
    if not round_admission.is_verified(authorization):
        return None
    payload = getattr(authorization, "authorization", None)
    return payload if isinstance(payload, dict) else None


def check_dispatch(entry: dict, project: dict | None, identity: dict, snapshot: dict, *,
                   authorization=None, legacy_round_lane: bool = False) -> list[dict]:
    """Write dispatch admission.

    Before M4-C1-R4 this lane never supplied a valid authorization. It now
    accepts one only when the caller (``coordination admit --authorization``)
    has already verified the operator signature and the live-fact bindings via
    ``goal_coordinator.round_admission``; the field checks below stay as
    defense-in-depth and keep refusing self-reported legacy dicts.
    """
    reasons = check_read(entry, project, identity)
    if project is not None:
        verification = _project_verification(project)
        if verification != "VERIFIED":
            reasons.append(reason(f"PROJECT_VERIFICATION_{verification}", "dispatch requires VERIFIED project evidence"))
        # Every snapshot finding is dispatch-blocking. Read admission may tolerate
        # STALE, but a write dispatch must not proceed past an inconsistent
        # CURRENT/RELAY, a dirty checkout, a missing document or a head mismatch.
        for item in snapshot.get("blocked", []):
            code = str(item.get("code") or "").strip()
            if code:
                reasons.append(reason(code, str(item.get("detail") or code)))
    if not identity.get("head_match"):
        reasons.append(reason("HEAD_MISMATCH", "local HEAD does not equal the GitHub baseline HEAD"))
    if snapshot.get("relay", {}).get("status") != "present":
        reasons.append(reason("RELAY_MISSING", ".agent/RELAY.md is missing"))
    if snapshot.get("injection_flags"):
        reasons.append(reason("UNTRUSTED_INSTRUCTION_DETECTED", "repository text contains instruction-override patterns"))
    if not authorization:
        reasons.append(reason(
            "WRITE_NOT_AUTHORIZED_THIS_ROUND",
            "M4-B supplies no human write authorization; writes, PRs, merges and Workers remain denied",
        ))
    else:
        payload = authorization_payload(authorization)
        if payload is None:
            reasons.append(reason(
                "AUTHORIZATION_NOT_VERIFIED",
                "the authorization is not a verified wrapper; a caller-supplied dict cannot authorize writes",
            ))
        else:
            reasons.extend(_authorization_reasons(entry, payload,
                                                 legacy_round_lane=legacy_round_lane))
    return dedupe_reasons(reasons)


ROUND_AUTHORIZATION_KIND = "m4-c1-round-authorization"
GOAL_AUTHORIZATION_KIND = "m4-c1-goal-authorization"
#: Both kinds are *verifiable* here. The admission gate answers "did a human sign this
#: repository/project/environment for a write", which is the R4 lane's question and is
#: covered by old evidence too; it is not the execution authority. M3 makes that
#: distinction structural: ``goal.init`` accepts a round-shaped artifact only as the
#: persistent round overlay and ``goal authorize`` refuses it, so a round blob can clear
#: this gate and still start nothing (review D-3, answered in
#: docs/m4-c1-m3/M3-REPORT.md §13; the "refuses it outright" wording was D-14).
#: M3-T1: only the merged goal authorization may authorize a write BY DEFAULT. The round kind
#: stays verifiable so R4-era evidence can still be re-checked, but reporting writes_authorized
#: for it requires the explicit, non-executable legacy lane (``legacy_round_lane=True``):
#: a round artifact inits only as an overlay and ``goal authorize`` refuses it, so that
#: lane can never start a Goal (D-14: init does not refuse it outright).
SIGNED_AUTHORIZATION_KINDS = (GOAL_AUTHORIZATION_KIND,)
LEGACY_AUTHORIZATION_KINDS = (ROUND_AUTHORIZATION_KIND,)
LEGACY_LANE_REASON = "WRITE_AUTHORIZATION_LEGACY_LANE"


def _authorization_reasons(entry: dict, authorization: dict, *,
                           legacy_round_lane: bool = False) -> list[dict]:
    reasons = []
    kind = str(authorization.get("kind") or "")
    is_signed = kind in SIGNED_AUTHORIZATION_KINDS
    if kind in LEGACY_AUTHORIZATION_KINDS:
        # The round kind was signature-verified upstream by `verify_round_authorization`,
        # so it counts as signed (the self-report field checks do not apply); it can
        # authorize only on the explicit, non-executable legacy lane.
        is_signed = True
        if not legacy_round_lane:
            reasons.append(reason(LEGACY_LANE_REASON,
                                  f"{kind} is the retired lane; it verifies for audit but no longer "
                                  f"authorizes a write. Sign a {GOAL_AUTHORIZATION_KIND} instead"))
    elif kind and not is_signed:
        # S8 (security review pass 2): this branch used to set `is_signed = True` for any
        # kind it did not recognise, which inverted the allowlist — an unlabelled blob
        # that arrived inside a verified wrapper was treated as authority. Adding a kind
        # is a deliberate change to SIGNED_AUTHORIZATION_KINDS, never a side effect.
        reasons.append(reason(
            "WRITE_AUTHORIZATION_KIND_UNKNOWN",
            f"{kind!r} is not a kind this gateway can authorize; the kinds it can are "
            f"{', '.join(SIGNED_AUTHORIZATION_KINDS)}"))
    if not str(authorization.get("authorization_id") or "").strip():
        reasons.append(reason("WRITE_AUTHORIZATION_ID_MISSING",
                              "authorization must carry the authorization_id the signature verifier binds"))
    if not str(authorization.get("nonce") or "").strip():
        reasons.append(reason("WRITE_AUTHORIZATION_NO_NONCE",
                              "authorization needs a replay-deterrent nonce"))
    if not is_signed:
        # A signed authorization replaces the self-reported human:true:
        # the operator's ed25519 signature over the payload was verified
        # upstream by round_admission before this dict was ever trusted, and
        # per-Issue engineering binding moved to the Tier-2 approval lane
        # (SPEC-GAP-2 section 2). Legacy field-only dicts keep every old check.
        if authorization.get("human") is not True:
            reasons.append(reason("WRITE_AUTHORIZATION_NOT_HUMAN", "authorization must carry human:true from an authorized human channel"))
    try:
        auth_repo = normalize_repository(str(authorization.get("repository", "")))
    except M4BError:
        auth_repo = ""
    if auth_repo != entry["repository"]:
        reasons.append(reason(
            "WRITE_AUTHORIZATION_REPOSITORY_MISMATCH",
            f"authorization repository {auth_repo!r} != {entry['repository']}",
        ))
    if authorization.get("project_id") not in (None, entry["project_id"]):
        reasons.append(reason("WRITE_AUTHORIZATION_PROJECT_MISMATCH", "authorization project does not match"))
    if not is_signed and not authorization.get("issue"):
        reasons.append(reason("WRITE_AUTHORIZATION_ISSUE_MISSING", "authorization must bind one engineering Issue"))
    if not authorization.get("expires_at"):
        reasons.append(reason("WRITE_AUTHORIZATION_NO_EXPIRY", "authorization must be time-bounded"))
    else:
        from datetime import datetime, timezone
        try:
            expiry = datetime.fromisoformat(str(authorization["expires_at"]).replace("Z", "+00:00"))
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
        except ValueError:
            reasons.append(reason("WRITE_AUTHORIZATION_INVALID_EXPIRY", "expires_at is not ISO-8601"))
        else:
            if expiry < datetime.now(timezone.utc):
                reasons.append(reason("WRITE_AUTHORIZATION_EXPIRED", "authorization has expired"))
    return reasons


def build_admission(entry: dict, project: dict | None, identity: dict, snapshot: dict, *,
                    authorization=None, legacy_round_lane: bool = False) -> dict:
    read_reasons = check_read(entry, project, identity)
    dispatch_reasons = check_dispatch(entry, project, identity, snapshot, authorization=authorization,
                                      legacy_round_lane=legacy_round_lane)
    return {
        "policy": "m4-b-repositories",
        "mode": M4B_MODE,
        "read": {
            "allowed": not read_reasons,
            "reasons": read_reasons,
        },
        "dispatch": {
            "allowed": not dispatch_reasons,
            "reasons": dispatch_reasons,
        },
        # COMPUTED (SPEC-GAP-2): no longer the literal False. Writes are
        # authorized exactly when the dispatch gate passed, which requires a
        # verified authorization to have reached this function; every
        # read-only fact check above still has to hold.
        # The legacy kind, when not explicitly requested, contributes a dispatch reason
        # (LEGACY_LANE_REASON), so this stays true only for the single authorizing kind.
        "writes_authorized": authorization_payload(authorization) is not None and not dispatch_reasons,
        "level_0_write_gate": "DENY_EXPECTED",
    }


def level0_gate_result(admit: dict | None, *, repository: str) -> dict:
    """Normalize the M1 ``portfolio admit`` result for audit.

    ``admit`` may be None when the Level 0 CLI could not be invoked. A missing
    result is recorded as UNKNOWN, never as ALLOW.
    """
    if admit is None:
        return {
            "action": "write",
            "repository": repository,
            "allowed": False,
            "status": "UNKNOWN",
            "reason": "LEVEL_0_GATE_NOT_INVOKED",
        }
    allowed = bool(admit.get("allowed"))
    reasons = admit.get("reasons") or []
    first = reasons[0] if isinstance(reasons, list) and reasons else admit.get("reason")
    if isinstance(first, dict):
        first = first.get("code")
    return {
        "action": "write",
        "repository": repository,
        "allowed": allowed,
        "status": "ALLOW" if allowed else "DENY",
        "reason": str(first) if first is not None else None,
        "raw": admit,
    }
