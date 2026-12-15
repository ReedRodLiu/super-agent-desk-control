"""Goal-level orchestration for the human-run commands.

``goal init`` / ``goal authorize`` / ``goal approve`` / ``goal accept-ticket`` /
``goal accept`` / ``goal resume`` / ``goal stop`` all live or delegate here. The
runner's per-tick work is in ``runner``; the only host writes are in ``governance``;
signing is in ``signing`` and is imported by this module's *CLI caller* only.

``init`` and ``authorize`` are the two places where an operator decision becomes
durable state, so both write the ledger first and the host second, and both refuse
rather than partially succeed.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import (bounds, evidence, goal_authorization, plan as plan_mod, portfolio_gate,
               report as report_mod, round_admission, states)
from .bounds import build_bounds
from .approval_contract import (
    MAX_AUTH_AGE_DEFAULT, public_key_pem, verify_approval,
)
from .governance import Governance, GovernanceError
from .ledger import (Ledger, LedgerError, goal_paths, goals_root, repository_identity,
                     ticket_record)
from .util import now_iso, sha256_bytes, sha256_json, sha256_text, parse_iso, atomic_write_json, ensure_dir


class GoalError(Exception):
    def __init__(self, reason: str, detail: str, **extra: Any) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail
        self.extra = extra


# --- init -------------------------------------------------------------------------------------------------------

@dataclass
class InitResult:
    ledger: Ledger
    document: dict[str, Any]
    plan: plan_mod.PlanView

    def as_dict(self) -> dict[str, Any]:
        return {"goal_id": self.document["goal_id"], "state": self.document["state"],
                "execution_order": self.document["plan"]["execution_order"],
                "declaration_order": self.document["plan"]["declaration_order"],
                "control_order": (self.document["plan"]["control"] or {}).get("execution_order"),
                "tickets": list(self.document["order"]),
                "admission": self.document["admission"]["mode"]}


def init(*, runtime: str | Path, plan_path: str, project_json: str | None = None,
         repo_path: str | None = None, existing_issues: str | None = None,
         existing_pulls: str | None = None, skills_root: str | None = None,
         admission_mode: str = "fixture-admitted", admission: dict[str, Any] | None = None,
         public_key_text: str | None = None, revocations_path: str | None = None,
         now: str | None = None, goal_id: str | None = None) -> InitResult:
    """Validate a plan and write the PLANNED ledger. Writes nothing else, anywhere.

    ``real-act`` admission (SPEC-GAP-2) consumes a signed round-scoped
    authorization — the ``coordination admit --authorization`` output or the
    signed authorization itself — and re-verifies it against the operator
    public key supplied on this call, with every binding recomputed from the plan that was
    *just parsed* (goal text, plan file, boundary) plus the project record.
    A self-reported ``allowed``/``human``/``real_level0_verified`` dict is not
    admission and is refused. This is same-UID advisory control, not OS
    isolation; the formal Level-0 READ_ONLY gate still denies writes.
    """
    if admission_mode not in {"fixture-admitted", "real-act"}:
        raise GoalError(states.R_ADMISSION_DENIED, f"unknown admission mode {admission_mode!r}")
    # SPEC-R5: a real-act init must verify the signed round authorization *before* the plan
    # can be validated, because validation asks the formal Level-0 policy about this
    # repository and the authorization is exactly what replaces that one answer, for one
    # repository, for one round. Two passes read the same file; the hashes must agree or the
    # verdict does not transfer to what was validated.
    preview: dict[str, Any] | None = None
    overlay: dict[str, Any] | None = None
    verdict: dict[str, Any] | None = None
    authorization: dict[str, Any] | None = None
    if admission_mode == "real-act":
        if not str(public_key_text or "").strip():
            raise GoalError(states.R_ADMISSION_DENIED,
                            "public key required for real-act: a round authorization is only "
                            "evidence once it verifies against the operator key supplied on this call")
        if not project_json:
            # Review F-12: the environment id and repository id are bound from the
            # Portfolio project record. Without it the authorization would be bound to
            # nothing but the plan's own text, so refuse instead of silently skipping.
            raise GoalError(states.R_ADMISSION_DENIED,
                            "real-act admission requires --project-json: the environment and "
                            "repository id the authorization is bound to come from that record")
        preview = plan_mod.preview(plan_path)
        # M3-T1: one execution lane. A round-shaped artifact is still accepted at init —
        # it carries the R4/R5 evidence contracts (overlay, project state, revocation) and
        # those tests are the record of what that lane did — but it authorizes nothing:
        # ``authorize`` refuses it (no signed goal authorization), the ledger records it as
        # the round overlay, and ``goal stop`` closes it. That is the documented migration
        # path for a goal that was admitted under the retired lane (D-9 of the review):
        # stop it and re-init from a signed goal authorization, never revive it.
        authorization = goal_authorization.extract_authorization(admission)
        legacy_round = authorization is None
        if legacy_round:
            authorization = round_admission.extract_authorization(admission)
        if authorization is None:
            raise GoalError(states.R_ADMISSION_DENIED,
                            "a real-act admission requires a signed goal authorization "
                            "(the coordination admit output or the authorization itself); a "
                            "caller-supplied allowed/human/authorized dict proves nothing")
        expected: dict[str, Any] = {
            "goal_text_sha256": sha256_text(preview["goal"]),
            "plan_sha256": preview["sha256"],
            "boundary_sha256": preview["boundary"]["sha256"],
            "repository": preview["repository"],
            "project_id": preview["project_id"],
        }
        if project_json:
            try:
                record = json.loads(Path(project_json).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                record = {}
            environment = (record.get("environment") or {}).get("id") \
                if isinstance(record.get("environment"), dict) else record.get("environment")
            environment = environment or (record.get("portfolio") or {}).get("environment")
            if environment:
                expected["environment"] = environment
            if record.get("repository_id") is not None:
                expected["repository_id"] = record["repository_id"]
        if legacy_round:
            # The retired lane: verify it, keep its provenance, and let the rest of the
            # pipeline treat it as an admission overlay only. Nothing signs a goal id here,
            # so the ledger id stays caller/random as it was before M3.
            legacy_verdict = round_admission.verify_round_authorization(
                authorization, public_key_text=public_key_text, now=now,
                expected=expected, revocations_path=revocations_path)
            if not legacy_verdict["ok"]:
                raise GoalError(states.R_ADMISSION_DENIED,
                                "the round authorization did not verify against this plan and project",
                                reasons=legacy_verdict["reasons"])
            _refuse_consumed_authorization(runtime, legacy_verdict["provenance"])
            verdict = legacy_verdict
        # The goal id is a function of the signed bytes, so it is decided here —
        # before anything is created — and never randomised afterwards.
        if not legacy_round:
            derived_goal = goal_authorization.goal_id_for(authorization)
            if goal_id is not None and goal_id != derived_goal:
                raise GoalError(states.R_ADMISSION_DENIED,
                                f"the ledger id {goal_id} is not the goal this authorization "
                                f"creates ({derived_goal})")
            goal_id = derived_goal
            verdict = goal_authorization.verify_goal_authorization(
                authorization, public_key_text=public_key_text, now=now,
                expected={**expected, "goal_id": derived_goal},
                revocations_path=revocations_path)
            if not verdict["ok"]:
                raise GoalError(states.R_ADMISSION_DENIED,
                                "the goal authorization did not verify against this plan and project",
                                reasons=verdict["reasons"])
        _refuse_consumed_authorization(runtime, verdict["provenance"])

        # SPEC-R5: the verified authorization becomes the *admission overlay* the plan is
        # validated with. It replaces exactly one answer — the Level-0 repository allowlist
        # for the repository this authorization names — and carries its provenance into the
        # plan view and then into the ledger, so the ledger can say what stood in for the
        # formal gate. Project state, workspace, HEAD and verification stay enforced.
        # M1-T3 (5), first read: the Portfolio fact this Goal is admitted under. The record
        # handed to `init` is the Portfolio supervisor's own export, and `plan.validate` is
        # what already refuses a project that is not ACTIVE at this point (R5 contract); the
        # fact is carried into the ledger so the second read at materialise can be compared
        # with it instead of being an unrecorded belief.
        portfolio = portfolio_gate.recorded(record)
        overlay = {
            "kind": ("goal-authorization"
                     if goal_authorization.extract_authorization(authorization) is not None
                     else "round-authorization"),
            "allowed": True,
            "action": "write",
            "level": 0,
            "reasons": [],
            "repository": preview["repository"],
            "project_id": preview["project_id"],
            "environment": expected.get("environment"),
            "repository_id": expected.get("repository_id"),
            "authorization_id": verdict["provenance"].get("authorization_id"),
            "admission_sha256": verdict["provenance"]["admission_sha256"],
            "source": ("goal-authorization: verified signed m4-c1-goal-authorization"
                       if goal_authorization.extract_authorization(authorization) is not None
                       else "round-authorization: verified signed m4-c1-round-authorization"),
            "local_fixture": False,
            "real_level0_verified": False,
            "portfolio": portfolio,
        }

    view = plan_mod.validate(plan_path, project_json=project_json, repo_path=repo_path,
                             existing_issues=existing_issues, existing_pulls=existing_pulls,
                             skills_root=skills_root, admission_overlay=overlay)
    if not view.validation.get("ok"):
        raise GoalError(states.R_PLAN_INVALID, "the plan failed validation",
                        errors=view.validation.get("errors"))
    if preview is not None:
        if (view.sha256 != preview["sha256"]
                or view.boundary.get("sha256") != preview["boundary"]["sha256"]
                or view.goal != preview["goal"]):
            raise GoalError(states.R_PLAN_INVALID,
                            "the plan changed between the round-authorization check and "
                            "validation, so the verdict does not apply to what was validated; "
                            "nothing was written")
    # SPEC-R5: an adopted Issue's text is the text the plan froze for it. A binding may carry
    # that text's hash (the Issue was written before the freeze, as #3/#4 were), so the plan's
    # fields are not required to render the same bytes; the binding hash is the authority, and
    # check_bindings already proved the caller's live row hashes to it. The ledger stores that
    # adopted body, so the Tier-2 signature binds exactly what the Issue says.
    for key, binding in (view.bindings or {}).items():
        number = binding["number"]
        body = (view.issue_bodies or {}).get(number, _issue_body(view.issue_by_id(key)))
        if sha256_text(body) != binding["body_sha256"]:
            raise GoalError(states.R_PLAN_INVALID,
                            f"{key} adopts Issue #{number}, but the body the caller supplied "
                            "does not hash to the frozen body_sha256")
    if admission_mode == "fixture-admitted" and not admission:
        # The fixture admission is derived from the plan's own labelled fixture project
        # record, never from a prompt claim and never from the real Portfolio. It is
        # stamped `real_level0_verified: false` and cannot be mistaken for a real one.
        admission = {
            "allowed": True,
            "level": 0,
            "reasons": [],
            "source": "fixture-admitted: labelled synthetic project record (not a Portfolio "
                      "observation, not a real Level-0 admission)",
            "project_record": project_json,
            "real_level0_verified": False,
        }

    ledger = Ledger.create(runtime, goal_text=view.goal, project_id=view.project_id,
                           repository=view.repository, goal_id=goal_id)

    def mutate(document: dict[str, Any]) -> None:
        # The plan/tickets/order/bounds record below is identical for both modes:
        # a real-act ledger that skipped it would re-verify against missing hashes.
        if verdict is not None:
            provenance = verdict["provenance"]
            if goal_authorization.extract_authorization(authorization) is not None:
                # M3-T1: the signed object is recorded as its own block, at init, so
                # every later entry point re-verifies the same bytes rather than a
                # second signature minted at authorize time.
                document["goal_authorization"] = {
                    "document": authorization,
                    "authorization_sha256": provenance.get("authorization_sha256")
                    or provenance.get("admission_sha256"),
                    "goal_id": provenance.get("goal_id") or goal_id,
                    "verified_at": now or now_iso(),
                    "verified": {
                        "signature": True, "identity": True, "plan": True,
                        "revoked": False,
                    },
                }
            document["admission"] = {
                "mode": "real-act",
                "level": None,
                "ok": True,
                "reasons": [],
                "evidence": {
                    "provenance": provenance,
                    "authorization": authorization,
                    "revocations_path": revocations_path,
                    "admission_sha256": provenance["admission_sha256"],
                    # The init-time expectation (plan view + live project record):
                    # the source reverify binds against, never the authorization itself.
                    "bindings": dict(expected),
                    # M1-T3 (5), first of the two Portfolio reads: the fact this Goal was
                    # admitted under, kept so the materialise read can be compared with it
                    # instead of being an unrecorded belief.
                    "portfolio": portfolio,
                },
                "real_level0_verified": False,
                "statement": (
                    "Level-0 READ_ONLY denies writes; round-scoped signed authorization "
                    f"verified (admission_sha256 {provenance['admission_sha256']}) - "
                    "same-UID advisory, not OS isolation. real_level0_verified stays false: "
                    "the formal Portfolio gate was not consulted and still denies writes."
                ),
            }
        else:
            document["admission"] = {
                "mode": admission_mode,
                "level": (admission or {}).get("level"),
                "ok": bool((admission or {}).get("allowed")),
                "reasons": list((admission or {}).get("reasons") or []),
                "evidence": admission,
                "real_level0_verified": False,
                "statement": (
                    "Fixture admission only. Real Level-0 admission: NOT YET VERIFIED FOR M4-C1. "
                    "The real project remains WAITING/paused/READ_ONLY and the coordinator never "
                    "relaxes the global Level-0 rule to obtain admission."
                ),
            }
        document["plan"] = {
            "path": str(view.path),
            "sha256": view.sha256,
            "spec_sha256": sha256_json(view.spec),
            "execution_order": view.execution_order,
            "declaration_order": view.declaration_order,
            "validation": view.validation,
            "control": view.control,
            "boundary": view.boundary,
            "contract_conflict": plan_mod.CONTRACT_CONFLICT,
        }
        document["tickets"] = {}
        for issue in view.issues:
            key = str(issue.get("id"))
            binding = view.bindings.get(key) or {}
            adopted = (view.issue_bodies or {}).get(binding.get("number"))
            body = adopted if adopted is not None else _issue_body(issue)
            document["tickets"][key] = ticket_record(
                key=key, title=str(issue.get("title") or ""), body=body, issue=None,
                blocked_by=[str(item) for item in (issue.get("blocked_by") or [])],
                files=[str(item) for item in (issue.get("files") or [])],
                acceptance_criteria=[str(item) for item in (issue.get("acceptance_criteria") or [])],
                code_dependency=plan_mod.code_dependency_records(view)[key],
                existing_issue=view.bindings.get(key),
            )
            # Review F1: the Tier-2 signature binds the Issue body, so the body the plan
            # renders must survive into the ledger. Without this, the CLI signed an empty
            # body and the host refused the first approval with "binds a different body".
            document["tickets"][key]["body"] = body
        document["order"] = list(view.execution_order)
        # The plan's dependency semantics is a property of the frozen plan, so it is
        # recorded in the bounds the runner reads. Without this a plan that declares
        # "logical" would be authorized with "structural" bounds, and the envelope
        # validator would refuse the mismatch (found by the R5 isolated chain).
        document["bounds"] = build_bounds(
            dependency_semantics=view.dependency_semantics,
            merge_method=("none" if str(view.dependency_semantics) == "logical"
                          else "merge-commit"),
        )
        document["goal"]["text"] = view.goal

    ledger.update(mutate, kind="plan_recorded",
                  data={"plan_sha256": view.sha256, "order": view.execution_order,
                        "control_order": view.control["execution_order"],
                        "code_dependency_verified": False})
    return InitResult(ledger, ledger.read(), view)


def _issue_body(issue: dict[str, Any]) -> str:
    """The Issue body the plan implies, built deterministically from the plan fields.

    It is written into the ledger at init, so the Tier-2 signature and the host's
    title/body-hash binding both refer to one known string.
    """
    lines: list[str] = []
    lines.append(f"## What to build\n\n{issue.get('what_to_build', '')}".rstrip())
    criteria = issue.get("acceptance_criteria") or []
    if criteria:
        lines.append("\n## Acceptance criteria\n")
        lines.extend(f"- [ ] {item}" for item in criteria)
    testing = issue.get("testing") or []
    if testing:
        lines.append("\n## Testing\n")
        lines.extend(f"- {item}" for item in testing)
    refs = issue.get("spec_refs") or []
    if refs:
        lines.append("\n## Spec references\n")
        lines.extend(f"- `{item}`" for item in refs)
    blocked = issue.get("blocked_by") or []
    lines.append("\n## Dependencies\n")
    lines.append(f"- blocked by: {', '.join(blocked) if blocked else 'none'}")
    return "\n".join(lines).strip() + "\n"


def _refuse_consumed_authorization(runtime, provenance: dict) -> None:
    """One round authorization opens one goal: refuse a replay inside this runtime.

    The scan is advisory (same-UID ledger files are attacker-writable), so it
    is a duplicate-use tripwire, not the security boundary — the boundary is
    the signature plus the plan-hash binding, and a re-run against a tampered
    plan fails there. Honest scope, as stated in SPEC-GAP-2 §2.3.
    """
    fingerprint = (provenance.get("admission_sha256"), provenance.get("authorization_id"))
    if not fingerprint[0]:
        return
    root = goals_root(runtime)
    if not root.is_dir():
        return
    for entry in sorted(root.iterdir()):
        if not entry.is_dir() or not entry.name.startswith("g-"):
            continue
        try:
            document = json.loads((entry / "goal.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        admission = document.get("admission") or {}
        evidence_block = admission.get("evidence") or {}
        recorded = (evidence_block.get("provenance") or {}).get("admission_sha256") \
            or evidence_block.get("admission_sha256")
        if recorded and (recorded, (evidence_block.get("provenance") or {}).get("authorization_id")) == fingerprint:
            raise GoalError(states.R_CROSS_GOAL,
                            f"this round authorization was already consumed by goal {entry.name}; "
                            "one signed authorization opens exactly one goal")


ADMISSION_MODES = ("fixture-admitted", "real-act")


def admission_mode(document: dict[str, Any]) -> str:
    """The ledger's admission mode, or a refusal — never an unvalidated string.

    Review R6-1: every gate below used to read the mode with ``.get()`` and treat
    "anything that is not the value I care about" as "not real-act", so a ledger whose
    admission block was missing or misspelled silently skipped the round authorization
    re-verification and the host-label gate. An unreadable admission is not a fixture.
    """
    admission = document.get("admission") or {}
    mode = admission.get("mode")
    if mode not in ADMISSION_MODES:
        raise GoalError(states.R_ADMISSION_DENIED,
                        f"the ledger records no valid admission mode ({mode!r}); expected one of "
                        f"{', '.join(ADMISSION_MODES)}")
    return str(mode)


#: The recorded-mode reader under a name the ``authorize`` signature cannot shadow
#: (that function takes an ``admission_mode`` parameter of its own).
recorded_mode = admission_mode


def _envelope_admission(admission_block: dict) -> Any:
    """The envelope's stated admission: legacy string, or the real-act object."""
    if (admission_block or {}).get("mode") != "real-act":
        return (admission_block or {}).get("mode")
    evidence_block = admission_block.get("evidence") or {}
    sha = evidence_block.get("admission_sha256") \
        or (evidence_block.get("provenance") or {}).get("admission_sha256")
    return {"mode": "real-act", "admission_sha256": sha}


def reverify_real_admission(document: dict, *, public_key_text, revocations_path=None,
                             now=None, runtime=None) -> dict | None:
    """Re-verify the round authorization behind a ``real-act`` ledger (SPEC-GAP-2).

    Returns the fresh provenance, or ``None`` for a non-real-act ledger.
    Raises ``ADMISSION_DENIED`` when the stored authorization no longer
    verifies: signature, expiry, revocation, or any binding recomputed from
    the ledger itself (goal text, plan, boundary, repository, project) fails,
    or the stored document was tampered with after init.
    """
    admission = document.get("admission") or {}
    if admission_mode(document) != "real-act":
        return None
    # Review F-5: a library caller that forgets the kwarg must not get a
    # revocation-blind re-verification; the runtime-local log is the default.
    if revocations_path is None and runtime is not None:
        revocations_path = str(Path(runtime) / "revocations.jsonl")
    if revocations_path is None:
        # Review F-5b: a revocation-blind check is not the check. Library callers must
        # say where revocations live rather than inherit "none exist".
        raise GoalError(states.R_ADMISSION_DENIED,
                        "reverify needs a revocation source: pass revocations_path or runtime")
    if not str(public_key_text or "").strip():
        raise GoalError(states.R_ADMISSION_DENIED,
                        "public key required for real-act: the stored round authorization "
                        "cannot be re-verified without the operator public key")
    evidence_block = admission.get("evidence") or {}
    # M3-T1: the signed object lives in its own ledger block. The admission
    # evidence keeps a copy for audit; the authority is the block, and if the two
    # disagree the block wins and the copy is reported as tampering.
    authorization = goal_authorization.stored_authorization(document) \
        or evidence_block.get("authorization")
    if not isinstance(authorization, dict) or \
            authorization.get("kind") not in (round_admission.ROUND_AUTHORIZATION_KIND,
                                              goal_authorization.GOAL_AUTHORIZATION_KIND):
        raise GoalError(states.R_ADMISSION_DENIED,
                        "the ledger records no signed authorization to re-verify")
    recomputed = goal_authorization.authorization_sha256(authorization) \
        if authorization.get("kind") == goal_authorization.GOAL_AUTHORIZATION_KIND \
        else round_admission.admission_sha256(authorization)
    recorded = evidence_block.get("admission_sha256") \
        or (evidence_block.get("provenance") or {}).get("admission_sha256")
    if recorded and recorded != recomputed:
        raise GoalError(states.R_ADMISSION_DENIED,
                        "the stored authorization no longer hashes to the recorded "
                        "admission_sha256: the ledger evidence was modified")
    expected = {
        "goal_text_sha256": (document.get("goal") or {}).get("text_sha256"),
        "plan_sha256": (document.get("plan") or {}).get("sha256"),
        "boundary_sha256": ((document.get("plan") or {}).get("boundary") or {}).get("sha256"),
        "repository": (document.get("goal") or {}).get("repository"),
        "project_id": (document.get("goal") or {}).get("project_id"),
    }
    # Review F-5: environment/repository_id used to be read from the SAME
    # authorization being verified, so those comparisons could never fail. Bind
    # them from the facts recorded at init (plan view + live Portfolio record);
    # a ledger without those bindings simply omits them rather than pretending.
    bindings = evidence_block.get("bindings") or {}
    if bindings.get("environment"):
        expected["environment"] = bindings["environment"]
    # Review R6-2: a binding that is *present but empty* used to be dropped, so the
    # authorization's own value stopped being compared against anything. Absence still
    # means "was never bound" (the Portfolio record carried no id); a recorded null that
    # faces a named authorization field is a refusal, not a skip.
    for name, stated in (("environment", authorization.get("environment")),
                         ("repository_id", authorization.get("repository_id"))):
        if name not in bindings:
            continue
        recorded = bindings[name]
        blank = recorded is None or (isinstance(recorded, str) and not recorded.strip())
        if blank and stated not in (None, ""):
            raise GoalError(states.R_ADMISSION_DENIED,
                            f"the ledger recorded no {name} binding, so the authorization's "
                            f"{name} ({stated!r}) cannot be re-verified against anything")
        if not blank:
            expected[name] = recorded
    if authorization.get("kind") == goal_authorization.GOAL_AUTHORIZATION_KIND:
        expected["goal_id"] = document.get("goal_id")
        # S6 of the security review: the ledger's own frozen Issue numbers are part of the
        # expected map here too, so a consistently re-signed Issue-map move is refused at this
        # layer instead of only by the Runner's per-tick guard. Only a goal whose every signed
        # number is an adopted Issue can be compared here: a ticket the Vendor has yet to
        # create has no number at authorize time, and the signed object says 0 for it.
        signed_numbers = authorization.get("issue_numbers") or {}
        frozen = {str(key): int(((document.get("tickets", {}).get(key) or {})
                                 .get("existing_issue") or {}).get("number") or 0)
                  for key in (document.get("order") or [])}
        if (isinstance(signed_numbers, dict) and signed_numbers
                and all(int(value) > 0 for value in signed_numbers.values())):
            expected["issue_numbers"] = {key: frozen[key] for key in signed_numbers
                                         if key in frozen}
        verdict = goal_authorization.verify_goal_authorization(
            authorization, public_key_text=public_key_text, now=now,
            expected=expected,
            manifest=goal_authorization.manifest_from_document(document),
            revocations_path=revocations_path)
        detail = "the goal authorization behind this goal no longer verifies"
    else:
        verdict = round_admission.verify_round_authorization(
            authorization, public_key_text=public_key_text, now=now,
            expected=expected, revocations_path=revocations_path)
        detail = "the round authorization behind this goal no longer verifies"
    if not verdict["ok"]:
        raise GoalError(states.R_ADMISSION_DENIED, detail, reasons=verdict["reasons"])
    return verdict["provenance"]


def assert_admission_matches_host(document: dict[str, Any], governance: Any) -> None:
    """Review F-6: the synthetic admission LABEL must not drive a real host.

    ``goal init`` defaults to ``--admission fixture-admitted``. Nothing used to stop
    that goal from being pointed at the real panel/repository via ``--github cli
    --host panel``: the label was not a gate. A fixture-admitted goal may only run
    against the fixture host; real execution requires the signed round lane.
    """
    mode = admission_mode(document)
    if mode != "fixture-admitted":
        return
    host = getattr(governance, "host", None)
    # Identified by its declared name rather than by importing the fixture world: the
    # import graph from `runner` must not reach the module that touches signing keys.
    if host is not None and type(host).__name__ == "FixtureHost":
        return
    raise GoalError(states.R_ADMISSION_DENIED,
                    "this goal was initialized with the synthetic fixture-admitted label; it may only "
                    "drive the fixture host. Real execution requires `goal init --admission real-act` "
                    "with a signed round authorization")


# --- authorize (Tier 1 + T1 signature) -------------------------------------------------------------------------

@dataclass
class AuthorizeResult:
    document: dict[str, Any]
    authorization: dict[str, Any]
    issues: list[dict[str, Any]]

    def as_dict(self) -> dict[str, Any]:
        signed = (self.authorization or {}).get("document") or {}
        return {"state": self.document["state"], "issues": self.issues,
                "signed": bool(signed),
                "authorization_id": signed.get("authorization_id"),
                "authorization_sha256": (self.authorization or {}).get("authorization_sha256"),
                "expires_at": signed.get("expires_at"),
                "goal_id": self.document.get("goal_id")}


def _plan_declared_dependency_semantics(document: dict[str, Any]) -> str:
    """SPEC-GAP-1: the dependency semantics the plan bytes declare, verified against init.

    The plan file is re-read and re-hashed: the bytes must still be the ones init pinned,
    so a plan edited after init cannot change what authorize cross-checks against.
    Absent field means "structural" — never an implicit widening to logical.
    """
    plan_path = Path(str(document["plan"]["path"]))
    try:
        raw_bytes = plan_path.read_bytes()
    except OSError as error:
        raise GoalError("ENVELOPE_PLAN_SHA_MISMATCH", f"the plan file cannot be re-read: {error}") from error
    if sha256_bytes(raw_bytes) != document["plan"]["sha256"]:
        raise GoalError("ENVELOPE_PLAN_SHA_MISMATCH",
                        "the plan bytes changed since init; re-init before authorizing")
    try:
        raw = json.loads(raw_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise GoalError("ENVELOPE_PLAN_SHA_MISMATCH", f"the plan file is not readable JSON: {error}") from error
    if not isinstance(raw, dict):
        raise GoalError("ENVELOPE_PLAN_SHA_MISMATCH", "the plan is not a JSON object")
    return plan_mod.dependency_semantics_of(raw)


# The three verification helpers live in `goal_authorization` (which imports no key
# material) and are re-exported here for the CLI-facing names. Keeping them out of this
# module is what stops `runner` from reaching `signing` transitively.
authorization_errors = goal_authorization.authorization_errors
signed_bounds_drift = goal_authorization.signed_bounds_drift
require_live_authorization = goal_authorization.require_live_authorization


def authorize(*, runtime: str | Path, goal_id: str, governance: Governance, github,
              issues_creator, operator: str, ttl_minutes: int = 120,
              approval_ttl_seconds: int = MAX_AUTH_AGE_DEFAULT,
              admission_mode: str | None = None,
              revocations_path: str | None = None,
              bounds_overrides: dict[str, Any] | None = None, now: str | None = None) -> AuthorizeResult:
    """Write the policy block once, create both Issues, sign Tier 1 and T1, and set AUTHORIZED.

    ``issues_creator`` is injected so the *network* stays in
    the CLI and the *GitHub write* stays in a caller that a human runs; this function
    orchestrates and records. If any step fails, nothing is armed and the ledger stays
    ``PLANNED``.
    """
    ledger = Ledger.load(runtime, goal_id)
    document = ledger.read()
    if document["state"] != states.PLANNED:
        raise GoalError(states.R_ILLEGAL_TRANSITION, f"the goal is already {document['state']}")
    assert_admission_matches_host(document, governance)
    if admission_mode and admission_mode != document["admission"]["mode"]:
        raise GoalError(states.R_ADMISSION_DENIED,
                        "the admission mode cannot change after init without a new goal")
    # SPEC-GAP-2 §2.3.3: a real-act goal re-verifies its round authorization before
    # anything is written to a host: expiry, revocation, and every binding
    # recomputed from this very ledger. A fixture-admitted goal is untouched.
    # The revocation log defaults to the runtime-local file the CLI documents
    # (§2.2); a library call that forgets the kwarg must not get a revocation-blind
    # re-verification. A missing file is an empty log, so fixture runs are unchanged.
    reverify_real_admission(document, public_key_text=governance.trust.public_key_text(),
                            revocations_path=revocations_path or str(Path(runtime) / "revocations.jsonl"),
                            now=now)

    # G0: both Issues must be authored by the agent login.
    issues = issues_creator(document)
    if len(issues) != len(document["order"]):
        raise GoalError(states.R_SCOPE_VIOLATION, "the number of created Issues differs from the order")
    agent_login = governance.agent_login or document.get("host", {}).get("agent_login")
    if not agent_login:
        # Fail closed: without a stated agent login there is no G0, and the host would
        # later reject every approval with issue_author_mismatch.
        raise GoalError(states.R_ADMISSION_DENIED,
                        "the agent GitHub login must be stated for G0; authorize refuses to "
                        "sign an Issue whose author it cannot check")
    def _login(value: Any) -> str:
        # A raw `gh issue list --json author` row carries {"login": ...}; accept both shapes
        # (review round 2, L2) so the G0 check does not depend on who fetched the row.
        if isinstance(value, dict):
            value = value.get("login")
        return str(value or "")

    wrong = [issue for issue in issues if _login(issue.get("author")) != agent_login]
    if wrong:
        raise GoalError(states.R_ADMISSION_DENIED,
                        f"Issue(s) {sorted(item.get('number') for item in wrong)} were not authored "
                        f"by {agent_login}; the host would reject them with issue_author_mismatch")

    # SPEC-R5: an adopted Issue is dispatched by the number the plan froze, not by position,
    # and the live record must still be the one the plan froze. A plan that binds some tickets
    # and not others is refused: mixing "adopt #3" with "use whatever came back third" is how
    # a binding silently detaches from the ticket that carries it.
    bound_keys = [key for key in document["order"]
                  if (document["tickets"][key].get("existing_issue") or {}).get("number")]
    if bound_keys:
        if len(bound_keys) != len(document["order"]):
            raise GoalError(states.R_SCOPE_VIOLATION,
                            "the plan binds only some tickets to existing Issues; every ticket must "
                            "either adopt a frozen Issue or none may")
        by_number = {int(item["number"]): item for item in issues if item.get("number") is not None}
        ordered = []
        for key in document["order"]:
            binding = document["tickets"][key]["existing_issue"]
            live = by_number.get(int(binding["number"]))
            if live is None:
                raise GoalError(states.R_SCOPE_VIOLATION,
                                f"{key} adopts Issue #{binding['number']}, but the issues creator did "
                                "not return it")
            if str(live.get("title") or "") != str(binding["title"]):
                raise GoalError(states.R_ADMISSION_DENIED,
                                f"Issue #{binding['number']} title changed after the plan froze {key}")
            if sha256_text(str(live.get("body") or "")) != str(binding["body_sha256"]):
                raise GoalError(states.R_ADMISSION_DENIED,
                                f"Issue #{binding['number']} body changed after the plan froze {key}")
            author = live.get("author")
            if isinstance(author, dict):
                author = author.get("login")
            if str(author or "").casefold() != str(binding["author"]).casefold():
                raise GoalError(states.R_ADMISSION_DENIED,
                                f"Issue #{binding['number']} has another author than the frozen binding")
            if str(live.get("state") or "").upper() != "OPEN":
                raise GoalError(states.R_ADMISSION_DENIED,
                                f"Issue #{binding['number']} is not OPEN; an adopted Issue must be open")
            ordered.append(live)
        # Review F3: the rows above come from a file the caller supplies. An adopted Issue is
        # only signed once GitHub itself still says it is the frozen Issue and still OPEN.
        if github is None:
            raise GoalError(states.R_ADMISSION_DENIED,
                            "an adopted Issue must be re-read from GitHub before it is signed; "
                            "no GitHub client was supplied")
        for key in document["order"]:
            binding = document["tickets"][key]["existing_issue"]
            number = int(binding["number"])
            remote = github.issue(number)
            if not remote:
                raise GoalError(states.R_ADMISSION_DENIED,
                                f"Issue #{number} cannot be re-read from GitHub ({key})")
            if str(remote.get("state") or "").upper() != "OPEN":
                raise GoalError(states.R_ADMISSION_DENIED,
                                f"Issue #{number} is {remote.get('state')} on GitHub; an adopted "
                                "Issue must be OPEN at signing time")
            if sha256_text(str(remote.get("body") or "")) != str(binding["body_sha256"]):
                raise GoalError(states.R_ADMISSION_DENIED,
                                f"Issue #{number} body on GitHub is not the frozen body ({key})")
            if str(remote.get("title") or "").strip() != str(binding["title"]).strip():
                raise GoalError(states.R_ADMISSION_DENIED,
                                f"Issue #{number} title on GitHub is not the frozen title ({key})")
            remote_author = remote.get("author")
            if isinstance(remote_author, dict):
                remote_author = remote_author.get("login")
            if str(remote_author or "").casefold() != str(binding["author"]).casefold():
                raise GoalError(states.R_ADMISSION_DENIED,
                                f"Issue #{number} author on GitHub is not the frozen author ({key})")
        issues = ordered

    # Freeze the settings snapshot the runner will diff against, then set the policy once.
    snapshot = governance.settings_snapshot()

    manifest = []
    for issue, key in zip(issues, document["order"]):
        record = document["tickets"][key]
        manifest.append({
            "issue": issue["number"],
            "ticket_key": key,
            "title_sha256": sha256_text(issue["title"]),
            "body_sha256": sha256_text(issue["body"]),
            "title": issue["title"],
            "blocked_by": record["blocked_by"],
            "files": record["files"],
        })

    # SPEC-GAP-1: the plan-declared dependency semantics, read from the plan bytes at
    # authorize time. The bytes must still hash to what init recorded.
    plan_declared = _plan_declared_dependency_semantics(document)
    stored = goal_authorization.stored_authorization(document)
    if stored is not None:
        # M3-T1: authorize no longer mints anything. The operator signed one object
        # before init; this call re-verifies those exact bytes against the goal that
        # now exists — plan, boundary, manifest, issue mapping, bounds, identity and
        # the revocation log — and records the verification. Every limit the runner
        # later obeys is read out of that signed payload, never out of a ledger field.
        execution_manifest = goal_authorization.manifest_of(
            execution_order=document["order"],
            issues=[{"key": item["ticket_key"], "title_sha256": item["title_sha256"],
                     "body_sha256": item["body_sha256"],
                     "blocked_by": item["blocked_by"], "files": item["files"]}
                    for item in manifest],
            dependency_semantics=str(
                (stored.get("bounds") or {}).get("dependency_semantics") or plan_declared),
            merge_method=str((stored.get("bounds") or {}).get("merge_method") or "none"),
        )
        expected_numbers = {item["ticket_key"]: int(item["issue"]) for item in manifest}
        verdict = goal_authorization.verify_goal_authorization(
            stored, public_key_text=governance.trust.public_key_text(), now=now,
            expected={**goal_authorization.expected_from_document(document),
                      "issue_numbers": expected_numbers},
            manifest=execution_manifest, revocations_path=revocations_path)
        if not verdict["ok"]:
            raise GoalError(states.R_ENVELOPE_INVALID,
                            "the goal authorization does not cover this goal as authorized",
                            reasons=verdict["reasons"])
        bounds_value = json.loads(json.dumps(stored.get("bounds") or {}))
        if str(bounds_value.get("dependency_semantics")) != str(plan_declared):
            raise GoalError(states.R_ENVELOPE_BOUNDS_DRIFT,
                            "the signed bounds name dependency semantics "
                            f"{bounds_value.get('dependency_semantics')!r} but the plan declares "
                            f"{plan_declared!r}")
        for key, value in (bounds_overrides or {}).items():
            # An override may only narrow what the operator signed, never widen it.
            if key == "actions":
                continue
            if value != bounds_value.get(key):
                raise GoalError(states.R_BOUNDS_EXCEEDED,
                                f"bounds override {key}={value!r} differs from the signed "
                                f"authorization ({bounds_value.get(key)!r}); signed limits cannot "
                                "be restated by a caller")
        bounds_value["approval_ttl_seconds"] = min(
            int(approval_ttl_seconds), int(bounds_value.get("approval_ttl_seconds") or approval_ttl_seconds))
        errors = goal_authorization.bounds_errors(
            bounds_value, tickets_in_manifest=len(manifest))
        if errors:
            raise GoalError(states.R_BOUNDS_EXCEEDED, f"the bounds are not acceptable: {errors}")
        authorization_block = {
            "document": stored,
            "authorization_sha256": verdict["provenance"]["authorization_sha256"],
            "goal_id": verdict["provenance"]["goal_id"],
            "manifest_sha256": stored.get("manifest_sha256"),
            "verified_at": now or now_iso(),
            "verified": {
                "signature": True, "identity": True, "manifest": True,
                "issue_numbers": True, "revoked": False, "bounds": True,
            },
        }
    else:
        # No signed authority: this is the labelled fixture rig, which cannot carry
        # authority anywhere (its host is in-process and its admission is synthetic).
        # The ledger says so instead of pretending a signature exists.
        if admission_mode is None:
            admission_mode = (document.get("admission") or {}).get("mode")
        if recorded_mode(document) == "real-act":
            raise GoalError(states.R_ADMISSION_DENIED,
                            "this goal claims a real admission but the ledger records no signed "
                            "goal authorization; re-init with --admission real-act")
        bounds_value = json.loads(json.dumps(document.get("bounds") or build_bounds()))
        for key, value in (bounds_overrides or {}).items():
            if key == "actions":
                bounds_value.setdefault("actions", {}).update(value)
            else:
                bounds_value[key] = value
        bounds_value["approval_ttl_seconds"] = approval_ttl_seconds
        if str(bounds_value.get("dependency_semantics")) != str(plan_declared):
            raise GoalError(states.R_ENVELOPE_BOUNDS_DRIFT,
                            "the bounds name dependency semantics "
                            f"{bounds_value.get('dependency_semantics')!r} but the plan declares "
                            f"{plan_declared!r}")
        errors = goal_authorization.bounds_errors(
            bounds_value, tickets_in_manifest=len(manifest))
        if errors:
            raise GoalError(states.R_BOUNDS_EXCEEDED, f"the bounds are not acceptable: {errors}")
        authorization_block = None

    def mutate(target: dict[str, Any]) -> None:
        if authorization_block is not None:
            target["goal_authorization"] = authorization_block
        target["settings"]["snapshot"] = snapshot
        target["settings"]["prepare_command"] = snapshot.get("prepare")
        target["bounds"] = bounds_value
        target["host"]["repository"] = document["goal"]["repository"]
        target["host"]["agent_login"] = agent_login
        target["settings"]["operator"] = operator
        for item in manifest:
            ticket = target["tickets"][item["ticket_key"]]
            ticket["issue"] = item["issue"]
            ticket["title_sha256"] = item["title_sha256"]
            ticket["body_sha256"] = item["body_sha256"]

    ledger.update(mutate, kind="goal_authorization_recorded",
                  data={"issues": manifest, "bounds": bounds_value,
                        "settings_revision": snapshot.get("revision"),
                        "prepare": snapshot.get("prepare"),
                        "authorization_sha256": (authorization_block or {}).get("authorization_sha256"),
                        "signed": authorization_block is not None})
    ledger.transition(states.AUTHORIZED, "authorize",
                      data={"operator": operator, "issues": [item["issue"] for item in manifest],
                            "settings_revision": snapshot.get("revision"),
                            "signed_authorization": authorization_block is not None})
    return AuthorizeResult(ledger.read(), authorization_block or {}, manifest)


# --- approve (Tier 2 at the hand-off) ---------------------------------------------------------------------------

def approve(*, runtime: str | Path, goal_id: str, key: str, governance: Governance,
            signer, operator: str, ttl_seconds: int = MAX_AUTH_AGE_DEFAULT,
            now: str | None = None, revocations_path: str | None = None) -> dict[str, Any]:
    """Sign the next ticket's approval at the hand-off. Refuses re-signing and replay."""
    if ttl_seconds > MAX_AUTH_AGE_DEFAULT:
        raise GoalError(states.R_APPROVAL_INVALID,
                        f"the approval TTL is capped at {MAX_AUTH_AGE_DEFAULT}s and C1 does not raise it")
    ledger = Ledger.load(runtime, goal_id)
    document = ledger.read()
    # AWAITING_APPROVAL is the hand-off. PAUSED is accepted only when the pause IS
    # the missing/invalid/expired signature: the pause detail tells the operator to
    # run `goal approve`, so refusing there was a one-way door (review F-1/F-1b --
    # an expired Tier-2 TTL reaches it in normal operation). Any other pause keeps
    # refusing.
    signature_pauses = (states.R_APPROVAL_MISSING, states.R_APPROVAL_EXPIRED,
                        states.R_APPROVAL_INVALID)
    allowed = (states.AUTHORIZED, states.AWAITING_APPROVAL)
    if document["state"] == states.PAUSED and document.get("state_reason") in signature_pauses:
        allowed = allowed + (states.PAUSED,)
    # Review F-23: a stop (or an unrelated pause) at an UNSIGNED hand-off is the same
    # one-way door -- `resume` needs the signature that was never collected. A stopped
    # goal has nothing armed, and a signature only ever binds the *next* ticket, so
    # signing there is safe; `resume` still revalidates everything before dispatch.
    if document["state"] in (states.STOPPED, states.STOP_FAILED):
        allowed = allowed + (document["state"],)
    if document["state"] not in allowed:
        raise GoalError(states.R_ILLEGAL_TRANSITION,
                        f"a per-ticket signature is only valid at the hand-off, not in {document['state']}")
    assert_admission_matches_host(document, governance)
    record = document["tickets"].get(key)
    if not record:
        raise GoalError(states.R_THIRD_TICKET, f"{key} is not in this goal's authorisation")
    # M2: "already used" is *not* ours to decide from a stored status. A dispatch
    # request is the coordinator's own fact; whether the Vendor consumed the approval,
    # and whether a Ticket exists, are the Store's and the Host's to say.
    if record.get("dispatch"):
        raise GoalError(states.R_REPLAY_APPROVAL,
                        f"{key} already has a dispatch request in the ledger")

    expected = bounds.next_ticket(document)
    if expected != key:
        # SPEC-GAP-1: the refusal is identical under both semantics; only the
        # reason code must describe the FROZEN dependency, never a merge the
        # plan did not ask for. Absent/unknown semantics stay structural.
        semantics = (document.get("bounds") or {}).get("dependency_semantics")
        reason = (states.R_PREDECESSOR_NOT_ACCEPTED if semantics == "logical"
                  else states.R_PREDECESSOR_NOT_MERGED)
        raise GoalError(reason,
                        f"the next ticket is {expected}; {key} cannot be signed before its predecessor is accepted")

    # M3-T1: one signed object. Expiry, revocation, identity, manifest and issue
    # mapping are re-verified here, not just in the runner.
    require_live_authorization(document, governance, now=now or now_iso(),
                                revocations_path=revocations_path)
    # Review F-9: a revoked/expired round authorization must not collect a fresh
    # per-ticket signature either; execution re-checks, but the signature is cheap.
    reverify_real_admission(document, public_key_text=governance.trust.public_key_text(),
                            revocations_path=revocations_path or str(Path(runtime) / "revocations.jsonl"),
                            now=now, runtime=runtime)

    issue = int(record["issue"])
    issue_facts = _read_issue(github_like=governance, repository=document["goal"]["repository"],
                              number=issue, document=document)
    signature = signer(repository=document["goal"]["repository"], issue=issue,
                       issue_title=issue_facts["title"], issue_body=issue_facts["body"],
                       operator=operator, ttl_seconds=ttl_seconds,
                       issued_at=now or now_iso())
    reason = verify_approval(signature, public_key_text=governance.trust.public_key_text(),
                             repository=document["goal"]["repository"],
                             max_age_seconds=MAX_AUTH_AGE_DEFAULT, now=now or now_iso())
    if reason:
        raise GoalError(states.R_APPROVAL_INVALID, f"the new signature does not verify: {reason}")

    written = signer.write(signature) if hasattr(signer, "write") else None
    superseded = _supersede_older_approvals(governance.trust.approvals_dir, issue=issue,
                                            keep_id=signature["id"])
    def mutate(target: dict[str, Any]) -> None:
        target["approvals"].append({
            "id": signature["id"], "issue": issue, "ticket": key,
            "issued_at": signature["issuedAt"], "expires_at": signature["expiresAt"],
            "nonce": signature["nonce"], "operator": operator,
            # No "used" flag here either: consumption is the Vendor's fact (M2-T2).
        })
    ledger.update(mutate, kind="tier2_signed",
                  data={"ticket": key, "issue": issue, "approval_id": signature["id"],
                        "expires_at": signature["expiresAt"], "written": written,
                        "superseded": superseded})
    return {"ticket": key, "issue": issue, "approval_id": signature["id"],
            "expires_at": signature["expiresAt"], "file": written, "superseded": superseded}


def _supersede_older_approvals(approvals_dir: str | Path, *, issue: int, keep_id: str) -> list[str]:
    """Review F-19/F-25: a fresh signature retires the older files for the same Issue.

    They are never deleted (an operator may want the audit trail), only moved into the
    ``superseded/`` sub-directory, which the spool scan does not read: the spool lists
    files directly under the approvals directory, so a retired record can never be armed
    again even if the newest file disappears. A crash between the write and the move
    still leaves the newest file the one that verifies.
    """
    renamed: list[str] = []
    retired_dir = Path(approvals_dir) / "superseded"
    for path in sorted(Path(approvals_dir).glob("approval-*.json")):
        try:
            approval = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(approval, dict):
                continue
            # Review F-24: a stray record with a non-numeric issue must not raise here,
            # after the fresh file is written and before the ledger records the event.
            other_issue = int(approval.get("issue", -1))
        except (OSError, ValueError, TypeError):
            continue
        if approval.get("id") == keep_id or other_issue != issue:
            continue
        retired_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        target = retired_dir / path.name
        while target.exists():
            target = target.with_name(f"{target.stem}-{uuid.uuid4().hex[:8]}.json")
        try:
            path.rename(target)
        except OSError:
            continue
        renamed.append(f"superseded/{target.name}")
    return renamed


def _read_issue(*, github_like, repository: str, number: int, document: dict[str, Any]) -> dict[str, Any]:
    """The Issue facts a signature binds. Uses the recorded hashes when the body is known."""
    record = next((r for r in document["tickets"].values() if r.get("issue") == number), None)
    if record is None:
        raise GoalError(states.R_APPROVAL_MISSING, f"issue #{number} is not in this goal")
    return {"title": record["title"], "body": record.get("body") or _body_from_record(record)}


def _body_from_record(record: dict[str, Any]) -> str:
    # The ledger stores the body hash; the CLI passes the body it will hash for signing.
    return record.get("body") or ""


def record_body(*, runtime: str | Path, goal_id: str, key: str, body: str) -> str:
    """Persist the exact Issue body used for the Tier-2 signature."""
    ledger = Ledger.load(runtime, goal_id)
    def mutate(document: dict[str, Any]) -> None:
        document["tickets"][key]["body"] = body
        document["tickets"][key]["body_sha256"] = sha256_text(body)
    ledger.update(mutate, kind="issue_body_recorded", data={"ticket": key})
    return sha256_text(body)


# --- human accept / resume / stop ------------------------------------------------------------------------------

def accept_ticket(*, runtime: str | Path, goal_id: str, key: str, sha: str, operator: str,
                  note: str = "") -> dict[str, Any]:
    """Record a human acceptance of one ticket's head, binding it to that exact SHA.

    Also re-pins an ALREADY accepted ticket (review F-2): the logical dependency keeps
    checking the live PR, so a force-push or a reopened PR after acceptance would
    otherwise brick the goal with no way to record the new head. The re-pin is the same
    human act, at the new exact SHA, and updates the ticket's pinned head with the
    acceptance so the two can never disagree. It is allowed at the hand-off
    (AWAITING_APPROVAL) and in a PAUSED hand-off (a signature pause), never in an
    arbitrary pause and never as a way to accept an unstarted ticket.
    """
    ledger = Ledger.load(runtime, goal_id)
    document = ledger.read()
    record = document["tickets"].get(key)
    if not record:
        raise GoalError(states.R_THIRD_TICKET, f"{key} is not in this goal")
    existing = (document.get("accepts") or {}).get(key)
    # M2: an acceptance is itself the "accepted" fact — there is no second status to
    # agree with it, so a re-pin is simply "there is already an acceptance".
    repin = existing is not None
    if document["state"] != states.RUNNING:
        signature_pauses = (states.R_APPROVAL_MISSING, states.R_APPROVAL_EXPIRED,
                            states.R_APPROVAL_INVALID)
        allowed = repin and (
            document["state"] == states.AWAITING_APPROVAL
            or (document["state"] == states.PAUSED
                and document.get("state_reason") in signature_pauses))
        if not allowed:
            raise GoalError(states.R_ILLEGAL_TRANSITION,
                            f"accept-ticket applies while RUNNING, not {document['state']}"
                            + ("" if not repin else " (a re-pin is allowed at the hand-off)"))
    if existing and existing.get("sha") == sha:
        ledger.record("accept_ticket_idempotent", {"ticket": key, "sha": sha})
        return {"idempotent": True, **existing}

    def mutate(target: dict[str, Any]) -> None:
        target["accepts"][key] = {"sha": sha, "operator": operator, "at": now_iso(), "note": note,
                                  **({"re_pinned_from": existing.get("sha")} if repin else {})}
        # Keep the PINNED head and the acceptance in lock-step: the logical gate refuses
        # (ACCEPT_SHA_STALE) the moment they diverge, so a re-pin must move both.
        if repin:
            target["tickets"][key]["head_sha"] = sha
    ledger.update(mutate, kind="ticket_accept_re_pinned" if repin else "ticket_accept_recorded",
                  data={"ticket": key, "sha": sha, "operator": operator})
    return ledger.read()["accepts"][key]


def goal_accept(*, runtime: str | Path, goal_id: str, operator: str, note: str = "") -> dict[str, Any]:
    """The final human acceptance. ``COMPLETED`` is unreachable without this."""
    ledger = Ledger.load(runtime, goal_id)
    document = ledger.read()
    if document["state"] == states.COMPLETED:
        ledger.record("goal_accept_idempotent", {"operator": operator})
        return {"idempotent": True, "goal_id": goal_id, "state": states.COMPLETED}
    if document["state"] != states.REVIEW:
        raise GoalError(states.R_GOAL_NOT_ACCEPTED,
                        f"the goal is {document['state']}; only REVIEW can be accepted")
    if not bounds.all_accepted(document):
        raise GoalError(states.R_GOAL_NOT_ACCEPTED, "not every ticket is accepted")
    def mutate(target: dict[str, Any]) -> None:
        target["goal_accept"] = {"operator": operator, "at": now_iso(), "note": note}
    ledger.transition(states.COMPLETED, "goal_accept", data={"operator": operator, "note": note},
                      mutate=mutate)
    final = ledger.read()
    rendered = report_mod.render(final)
    atomic_write_json(Path(ledger.paths.evidence_dir) / "report.json", {"markdown": rendered, "at": now_iso()})
    (Path(ledger.paths.evidence_dir) / "report.md").write_text(rendered, encoding="utf-8")
    ledger.update(lambda doc: doc.__setitem__("report", {"path": str(Path(ledger.paths.evidence_dir) / "report.md"),
                                                          "generated_at": now_iso()}),
                  kind="report_written", data={})
    return {"goal_id": goal_id, "state": states.COMPLETED, "report": str(Path(ledger.paths.evidence_dir) / "report.md")}


def resume(*, runtime: str | Path, goal_id: str, reason: str, governance: Governance,
           github=None, base=None, by: str = "operator",
           revocations_path: str | None = None) -> dict[str, Any]:
    """Resume from PAUSED/STOPPED/STOP_FAILED. Never signs; revalidates everything."""
    if not reason or not reason.strip():
        raise GoalError(states.R_HUMAN_ONLY, "a resume requires a human reason")
    ledger = Ledger.load(runtime, goal_id)
    document = ledger.read()
    if document["state"] not in states.RESUMABLE_STATES:
        raise GoalError(states.R_ILLEGAL_TRANSITION, f"cannot resume from {document['state']}")
    assert_admission_matches_host(document, governance)
    # SPEC-GAP-2 §2.3.3: a real-act goal re-checks expiry/revocation/binding on
    # resume; the revocation log defaults to the runtime-local file (§2.2).
    reverify_real_admission(document, public_key_text=governance.trust.public_key_text(),
                            revocations_path=revocations_path or str(Path(runtime) / "revocations.jsonl"),
                            runtime=runtime)
    require_live_authorization(document, governance, now=now_iso(),
                                revocations_path=revocations_path)
    inside = bounds.within_bounds(document, now=now_iso())
    if not inside["ok"]:
        raise GoalError(states.R_BOUNDS_EXCEEDED, f"the bounds are exhausted: {inside['exceeded']}")
    next_key = bounds.next_ticket(document)
    record = (document.get("tickets") or {}).get(next_key or "") or {}
    # M2: "in flight" is "we requested this dispatch and no human accepted it yet".
    already_dispatched = bool(record.get("dispatch"))
    # Review F-19/F-23: resume never inspects the approval spool. A ticket that is not
    # dispatched is not armed, so there is nothing to protect; landing in the hand-off
    # lets the next tick wait on APPROVAL_MISSING (F-1) instead of pre-judging which of
    # several approval files is the fresh one (file names are uuid4 and sort arbitrarily).
    # Review F-1c: RUNNING means "advance the live ticket". When nothing is live (the
    # next ticket was never dispatched -- e.g. a resume after an expired signature), a
    # resume that jumped to RUNNING left every tick refusing DUPLICATE_RISK: a second
    # one-way door. Land on the hand-off state instead, where the next tick materialises.
    if already_dispatched:
        target = states.RUNNING          # continue the live ticket
    elif next_key is not None:
        target = states.AWAITING_APPROVAL  # the hand-off: the next ticket is not armed yet
    else:
        target = states.REVIEW           # nothing left to dispatch; the human accept is pending

    def mutate(state: dict[str, Any]) -> None:
        state["resume"] = {"reason": reason, "at": now_iso(), "by": by}
    ledger.transition(target, "resume", reason=reason, data={"by": by, "note": reason},
                      mutate=mutate)
    return {"goal_id": goal_id, "state": target, "next": next_key, "reason": reason}


def record_stop_admission_mismatch(ledger: Ledger, document: dict[str, Any],
                                   governance: Any) -> None:
    """Review F-6b: stopping is fail-safe, so it is never blocked -- but a
    fixture-admitted goal pointed at a real host is recorded, not silenced.

    ``run``/``authorize``/``approve``/``resume`` refuse that pairing; ``stop`` must
    still disarm whatever is armed, because refusing to stop is the unsafe choice.
    """
    mode = str((document.get("admission") or {}).get("mode") or "")
    if mode != "fixture-admitted":
        return
    host = getattr(governance, "host", None)
    # Identified by its declared name rather than by importing the fixture world: the
    # import graph from `runner` must not reach the module that touches signing keys.
    if host is not None and type(host).__name__ == "FixtureHost":
        return
    ledger.record("admission_host_mismatch_while_stopping",
                  {"detail": "a fixture-admitted goal is being stopped against a non-fixture "
                             "host; stopping is fail-safe and was not blocked"})


def stop(*, runtime: str | Path, goal_id: str, reason: str, governance: Governance,
         by: str = "operator", wait_seconds: int = 120,
         acknowledge_unreadable_detail: str | None = None) -> dict[str, Any]:
    """The kill switch: verify-then-declare, from ``stop``."""
    ledger = Ledger.load(runtime, goal_id)
    document = ledger.read()
    if document["state"] in states.TERMINAL_STATES:
        raise GoalError(states.R_ILLEGAL_TRANSITION, f"the goal is already {document['state']}")
    record_stop_admission_mismatch(ledger, document, governance)
    from .stop import stop as stop_sequence
    ledger.transition(states.STOPPING, "stop_requested", reason=reason,
                      data={"by": by, "note": reason})
    outcome = stop_sequence(governance, ledger.read(), reason=reason, by=by,
                            wait_seconds=wait_seconds,
                            acknowledge_unreadable_detail=acknowledge_unreadable_detail)
    if outcome.ok:
        ledger.transition(states.STOPPED, "stop_verified", reason=reason,
                          data={"facts": outcome.facts})
        return {"state": states.STOPPED, "verified": True, "facts": outcome.facts}
    ledger.transition(states.STOP_FAILED, "stop_unverified", reason=reason,
                      data={"facts": outcome.facts})
    return {"state": states.STOP_FAILED, "verified": False, "facts": outcome.facts}
