#!/usr/bin/env python3
"""``goal`` — the human-facing CLI for one bounded goal.

The commands split into two families, and the split is the security property:

**Human-only (may touch signing material, may write GitHub):**
    goal keygen     generate the operator's Ed25519 pair
    goal init       validate a plan, write the PLANNED ledger
    goal authorize  one review: verify the signed authorization, create both Issues, sign T1
    goal approve    sign the *next* ticket at the hand-off (900 s)
    goal accept-ticket  record a human acceptance of a ticket head
    goal accept     the final human goal acceptance
    goal resume     revalidate and resume; never signs
    goal stop       the kill switch

**Runner (no key, no GitHub write):**
    goal run        the sequencer loop (foreground, one goal)
    goal status     read-only
    goal report     read-only

Every command prints one JSON object on stdout and exits 0 on success, 1 on a refusal.
No command prints or logs a private key.
"""

from __future__ import annotations

import argparse
import os
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))

from goal_coordinator import goal as goal_mod, report as report_mod, states  # noqa: E402
from goal_coordinator.approval_contract import MAX_AUTH_AGE_DEFAULT, public_key_pem  # noqa: E402
from goal_coordinator.gh import GitHubError  # noqa: E402
from goal_coordinator.governance import Governance, GovernanceError  # noqa: E402
from goal_coordinator.host_api import PanelHost  # noqa: E402
from goal_coordinator.ledger import (  # noqa: E402
    Ledger, LedgerError, RepositoryIdentityError, repository_identity,
)
from goal_coordinator.plan import PlanError, sha256_text  # noqa: E402
from goal_coordinator.runner import Runner  # noqa: E402


def _print(payload: dict) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0 if payload.get("ok", True) else 1


def _fail(reason: str, detail: str, **extra) -> int:
    print(json.dumps({"ok": False, "reason": reason, "detail": detail, **extra}, indent=2, sort_keys=True))
    return 1


# --- wiring -----------------------------------------------------------------------------------------------------


def _signed_approval_ttl(document: dict) -> int:
    """The approval TTL the operator signed, capped by the Vendor's own ceiling.

    D-2 of the architecture review: the arm path used to judge every Tier-2 approval
    against the constant ``MAX_AUTH_AGE_DEFAULT``, so a signed ``approval_ttl_seconds`` of
    60 could be outlived by a 900 s approval signed with the CLI default. A signed bound
    that no consumer reads is not a bound, so the reader is here and the constant is only
    the fallback for a ledger with no signed bounds (the labelled fixture rig).
    """
    value = (document.get("bounds") or {}).get("approval_ttl_seconds")
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return MAX_AUTH_AGE_DEFAULT
    return min(value, MAX_AUTH_AGE_DEFAULT)

def _governance_from_args(args) -> Governance:
    """Two host backends: the real loopback panel, or the isolated fixture world."""
    if args.host == "fixture":
        from goal_coordinator.fixture import FixtureHost, FixtureLocalOperator, World as _World
        world = _World.attach(Path(args.fixture_root))
        ledger = Ledger.load(args.runtime, args.goal)
        return world.governance(operator=args.operator, ledger=ledger)
    trust = _trust_from_args(args)
    ledger = None
    if getattr(args, "goal", None) and getattr(args, "runtime", None):
        try:
            ledger = Ledger.load(args.runtime, args.goal)
        except LedgerError:
            ledger = None
    # M1-T3 (5): a panel rig is a real rig, so the Portfolio is asked before every
    # materialise. A fixture rig has no Portfolio to ask and records that it did not.
    from goal_coordinator import portfolio_gate
    probe = portfolio_gate.live if portfolio_gate.control_root() is not None else None
    return Governance(host=PanelHost(base_url=args.panel_url), trust=trust,
                      repository=args.repository, operator=args.operator,
                      agent_login=args.agent_login, ledger=ledger,
                      portfolio_probe=probe)


def _trust_from_args(args):
    from goal_coordinator.trust import ReadOnlyTrust
    missing = [name for name, value in (
        ("--spool-dir", args.spool_dir), ("--held-dir", args.held_dir),
        ("--quarantine-dir", args.quarantine_dir), ("--public-key", args.public_key),
        ("--repository", args.repository)) if not value]
    if missing:
        raise GovernanceError(
            states.R_SCOPE_VIOLATION,
            "these commands need explicit wiring so the coordinator never guesses a path: "
            + ", ".join(missing),
        )
    return ReadOnlyTrust(
        spool_dir=Path(args.spool_dir),
        approvals_dir=Path(args.held_dir),
        quarantine_dir=Path(args.quarantine_dir),
        public_key_path=args.public_key,
        store_export=Path(args.store_export) if args.store_export else None,
        gate_state_dir=args.gate_state_dir,
    )


def _github_from_args(args):
    if args.github == "fixture":
        raise SystemExit("the fixture world is driven in-process; see tests/test_e2e.py")
    from goal_coordinator.gh import CliGitHub
    return CliGitHub(repository=args.repository, gh=args.gh or "gh")


def _base_from_args(args):
    from goal_coordinator.gitrepo import LocalBase
    return LocalBase(path=Path(args.base))


# --- commands ---------------------------------------------------------------------------------------------------

def cmd_keygen(args) -> int:
    from goal_coordinator import signing
    try:
        paths = signing.generate_keypair(args.private_key, args.public_key)
    except signing.SigningError as error:
        return _fail(error.reason, error.detail)
    return _print({"ok": True, **paths,
                   "warning": "keep the private key outside the runtime tree, the repository, and the Worker's reach"})


def _revocations_path(args) -> str:
    """SPEC-GAP-2 §2.2: the revocation log is an explicit --revocations path,
    defaulting under the runtime dir. It is consulted at every verification, so
    the default is not optional — a revocation dropped into the runtime dir
    without the operator remembering a flag still takes effect."""
    explicit = str(getattr(args, "revocations", "") or "").strip()
    if explicit:
        return explicit
    runtime = str(getattr(args, "runtime", "") or "").strip()
    if not runtime:
        return ""
    return str(Path(runtime).expanduser() / "revocations.jsonl")


def cmd_init(args) -> int:
    admission = None
    if args.admission_json:
        raw = args.admission_json
        candidate = raw[1:] if raw.startswith("@") else raw
        try:
            if Path(candidate).is_file():
                raw = Path(candidate).read_text(encoding="utf-8")
        except OSError:
            pass
        try:
            admission = json.loads(raw)
        except ValueError as error:
            return _fail(states.R_ADMISSION_DENIED, f"--admission-json is not valid JSON: {error}")
    public_key_text = None
    if args.admission == "real-act":
        if not str(args.public_key or "").strip():
            return _fail(states.R_ADMISSION_DENIED,
                         "public key required for real-act: pass --public-key <operator pem>")
        try:
            public_key_text = Path(args.public_key).read_text(encoding="utf-8")
        except OSError as error:
            return _fail(states.R_ADMISSION_DENIED, f"the operator public key is unreadable: {error}")
    try:
        result = goal_mod.init(
            runtime=args.runtime, plan_path=args.plan, project_json=args.project_json,
            repo_path=args.repo_path, existing_issues=args.existing_issues,
            existing_pulls=args.existing_pulls, skills_root=args.skills_root,
            admission_mode=args.admission, admission=admission,
            public_key_text=public_key_text, revocations_path=_revocations_path(args) or None,
        )
    except goal_mod.GoalError as error:
        return _fail(error.reason, error.detail, **error.extra)
    return _print({"ok": True, **result.as_dict()})


def cmd_authorize(args) -> int:  # noqa: C901
    """Freeze the settings snapshot, verify the signed goal authorization, and accept
    the Issues the *human session* created. The coordinator itself never creates an Issue and
    never writes the policy block here: the block is written later, once per ticket,
    by `arm` inside the field allowlist (enabled + config.allowedIssue), and restored
    by `disarm`. What authorize does touch on the host is nothing — it only reads and
    records the snapshot the guards will check against."""
    from goal_coordinator import signing
    if not args.issues_json:
        return _fail(states.R_HUMAN_ONLY,
                     "`goal authorize` needs --issues-json with the Issues the human session created "
                     "(the coordinator never creates an Issue itself)")
    ledger = Ledger.load(args.runtime, args.goal)
    document = ledger.read()
    # R6: the repository every signed binding below names is read through the one
    # accessor, so a ledger whose schema does not name one is a refusal here instead of
    # a KeyError traceback later (or, worse, a signature over None).
    try:
        goal_repository = repository_identity(document)
    except RepositoryIdentityError as error:
        return _fail(error.reason, str(error))
    # Read the Issues file first: a missing or malformed file is an operator error, not
    # a reason to call the host.
    try:
        created = json.loads(Path(args.issues_json).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return _fail(states.R_SCOPE_VIOLATION, f"cannot read the Issues file: {error}")
    try:
        governance = _governance_from_args(args)
    except Exception as error:  # noqa: BLE001 - including GovernanceError
        return _fail(getattr(error, "reason", states.R_SETTINGS_DRIFT), str(error))
    created_issues = created.get("issues") if isinstance(created, dict) else created
    if not isinstance(created_issues, list) or len(created_issues) != len(document["order"]):
        return _fail(states.R_SCOPE_VIOLATION, "the Issues file does not match the plan's ticket count")

    def creator(doc):
        return created_issues

    # Review F3: an adopted Issue is re-read from GitHub before it is signed, so the CLI
    # must hand authorize a real read client. `gh` is the same binary the read commands
    # already use; nothing is written and no token is passed through.
    from goal_coordinator.gh import CliGitHub
    github_client = None
    if any((document["tickets"][key].get("existing_issue") or {}).get("number")
           for key in document.get("order") or []):
        github_client = CliGitHub(repository=goal_repository,
                                  gh=os.environ.get("GH_CLI") or "gh")
    try:
        result = goal_mod.authorize(
            runtime=args.runtime, goal_id=args.goal, governance=governance,
            github=github_client, issues_creator=creator,
            operator=args.operator, ttl_minutes=args.ttl_minutes,
            approval_ttl_seconds=min(args.approval_ttl, _signed_approval_ttl(document)),
            revocations_path=_revocations_path(args) or None,
            bounds_overrides=json.loads(args.bounds_json) if args.bounds_json else None,
        )
    except goal_mod.GoalError as error:
        return _fail(error.reason, error.detail, **error.extra)
    except GitHubError as error:
        # The live Issue re-read (review F3) can fail: say so as a refusal, not a traceback.
        return _fail(error.reason, error.detail)

    # M3-T1: authorize signs nothing. The one signed object was minted by the
    # operator BEFORE init (`goal keygen` + the operator's own signer), and
    # authorize re-verified those exact bytes against this goal. What still needs a
    # signature here is the per-Issue Tier-2 approval below — the Vendor's own
    # protocol, which M3 does not touch.

    first = doc_next = result.document["order"][0]
    record = result.document["tickets"][first]
    try:
        # S1R (security review pass 2): `document` here is the snapshot read BEFORE
        # `authorize` ran, so it does not yet carry the signed authorization's bounds —
        # a signed 60 s `approval_ttl_seconds` was still signed as 900 s at this point
        # while the arm judged it at 60. Read the post-authorize document, exactly as
        # `cmd_approve` already does with `ledger.read()`.
        approval = signing.sign_approval(
            repository=goal_repository, issue=int(record["issue"]),
            issue_title=record["title"], issue_body=record.get("body") or "",
            operator=args.operator, private_key_path=args.private_key,
            ttl_seconds=min(args.approval_ttl, _signed_approval_ttl(result.document)),
        )
        held = signing.write_approval(
            Path(ledger.paths.approvals_dir) / f"approval-{approval['id']}.json", approval)
    except signing.SigningError as error:
        return _fail(error.reason, error.detail)

    def store_approval(doc):
        doc["approvals"].append({
            "id": approval["id"], "issue": int(record["issue"]), "ticket": first,
            "issued_at": approval["issuedAt"], "expires_at": approval["expiresAt"],
            "nonce": approval["nonce"], "operator": args.operator,
            # No "used" flag: whether the Vendor consumed it is the Vendor's KV, not ours.
        })

    ledger.update(store_approval, kind="tier2_signed",
                  data={"ticket": first, "issue": int(record["issue"]),
                        "approval_id": approval["id"], "held": held, "signed_by": "goal authorize"})
    return _print({"ok": True, "state": ledger.read()["state"], "goal_id": args.goal,
                   "issues": [item["issue"] for item in result.issues],
                   "goal_authorization": {
                       "signed": bool(result.authorization),
                       "authorization_id": (result.authorization or {}).get("document", {}).get("authorization_id"),
                       "authorization_sha256": (result.authorization or {}).get("authorization_sha256"),
                       "expires_at": (result.authorization or {}).get("document", {}).get("expires_at"),
                   },
                   "tier2_approval": {"ticket": first, "issue": int(record["issue"]),
                                      "id": approval["id"], "expires_at": approval["expiresAt"],
                                      "held": held},
                   "next": f"goal run --goal {args.goal}"})


def cmd_approve(args) -> int:
    from goal_coordinator import signing
    ledger = Ledger.load(args.runtime, args.goal)
    document = ledger.read()
    record = document["tickets"].get(args.ticket)
    if not record:
        return _fail(states.R_THIRD_TICKET, f"{args.ticket} is not in this goal")
    try:
        governance = _governance_from_args(args)
    except Exception as error:  # noqa: BLE001
        return _fail(states.R_SETTINGS_DRIFT, f"cannot reach the host: {error}")

    class Signer:
        def __call__(self, **kwargs):
            return signing.sign_approval(private_key_path=args.private_key, **kwargs)

        def write(self, approval):
            return signing.write_approval(
                Path(ledger.paths.approvals_dir) / f"approval-{approval['id']}.json", approval)

    try:
        result = goal_mod.approve(runtime=args.runtime, goal_id=args.goal, key=args.ticket,
                                  governance=governance, signer=Signer(), operator=args.operator,
                                  ttl_seconds=min(args.approval_ttl, _signed_approval_ttl(ledger.read())),
                                  revocations_path=_revocations_path(args) or None)
    except goal_mod.GoalError as error:
        return _fail(error.reason, error.detail, **error.extra)
    return _print({"ok": True, **result,
                   "next": f"goal run --goal {args.goal}"})


def cmd_run(args) -> int:
    """The sequencer. Refuses to start when signing material is reachable.

    The runner holds its lock across the whole loop and manages the active marker
    itself (written inside the lock, cleared on exit). While the goal is waiting for a
    PR, CI, or the operator's review it stays RUNNING and waits — bounded by the
    per-ticket deadline — instead of stopping."""
    from goal_coordinator.approval_contract import key_reachability
    reach = key_reachability(runtime=args.runtime)
    if not reach["ok"]:
        return _fail(states.R_KEY_REACHABLE,
                     "the runner refuses to start with signing material in its environment",
                     findings=reach["findings"])
    ledger = Ledger.load(args.runtime, args.goal)
    document = ledger.read()
    # Review F-14 / R6: the runner acted on whatever repository the caller named. It must
    # be the ledger's repository -- a mismatch is a scope violation, not a warning.
    # The identity comes from the ledger schema's one home (goal.repository); the guard is
    # *two-sided* so neither a wrong value nor an omitted one can reach the host: an absent
    # --repository is refused here rather than left for a later wiring error, and the
    # ledger itself must name a repository before anything is compared against it.
    try:
        goal_repository = repository_identity(document)
    except RepositoryIdentityError as error:
        return _fail(error.reason, str(error))
    claimed_repository = str(getattr(args, "repository", "") or "").strip()
    if not claimed_repository:
        return _fail(states.R_SCOPE_VIOLATION,
                     "goal run needs an explicit --repository: the scope guard never reads "
                     "an omitted repository as a match")
    if claimed_repository != goal_repository:
        return _fail(states.R_SCOPE_VIOLATION,
                     f"--repository {claimed_repository} is not this goal's repository "
                     f"({goal_repository})")
    try:
        governance = _governance_from_args(args)
    except Exception as error:  # noqa: BLE001
        return _fail(states.R_SETTINGS_DRIFT, f"cannot reach the host: {error}")
    # SPEC-GAP-2: a real-act goal re-verifies its round authorization every time
    # the sequencer is asked to start — expiry, revocation, binding to this ledger.
    try:
        goal_mod.reverify_real_admission(ledger.read(),
                                         public_key_text=governance.trust.public_key_text(),
                                         revocations_path=_revocations_path(args) or None,
                                         runtime=args.runtime)
    except goal_mod.GoalError as error:
        return _fail(error.reason, error.detail, **error.extra)
    try:
        goal_mod.assert_admission_matches_host(ledger.read(), governance)
    except goal_mod.GoalError as error:
        return _fail(error.reason, error.detail, **error.extra)
    github = _github_from_args(args)
    base = _base_from_args(args)
    runner = Runner(ledger, governance, github, base,
                    dispatch_timeout_seconds=args.dispatch_timeout,
                    tick_seconds=args.interval)
    result = runner.run(once=args.once)
    if result.get("refused"):
        return _fail(result["refused"],
                     f"another runner holds the lock ({result.get('holder')})")
    return _print({"ok": True, **result})


def cmd_status(args) -> int:
    ledger = Ledger.load(args.runtime, args.goal)
    document = ledger.read()
    chain = ledger.verify_chain()
    return _print({"ok": True, **ledger.summary(), "chain": chain,
                   "target": (document.get("tickets") or {}).get((document.get("order") or [""])[0], {})})


def cmd_report(args) -> int:
    ledger = Ledger.load(args.runtime, args.goal)
    document = ledger.read()
    rendered = report_mod.render(document)
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    return _print({"ok": True, "markdown": rendered, "summary": report_mod.summary(document),
                   "out": args.out})


def cmd_accept_ticket(args) -> int:
    try:
        result = goal_mod.accept_ticket(runtime=args.runtime, goal_id=args.goal, key=args.ticket,
                                        sha=args.sha, operator=args.operator, note=args.note or "")
    except goal_mod.GoalError as error:
        return _fail(error.reason, error.detail, **error.extra)
    return _print({"ok": True, **result})


def cmd_accept(args) -> int:
    try:
        result = goal_mod.goal_accept(runtime=args.runtime, goal_id=args.goal,
                                      operator=args.operator, note=args.note or "")
    except goal_mod.GoalError as error:
        return _fail(error.reason, error.detail, **error.extra)
    return _print({"ok": True, **result})


def cmd_resume(args) -> int:
    ledger = Ledger.load(args.runtime, args.goal)
    try:
        governance = _governance_from_args(args)
    except Exception as error:  # noqa: BLE001
        return _fail(states.R_SETTINGS_DRIFT, f"cannot reach the host: {error}")
    try:
        result = goal_mod.resume(runtime=args.runtime, goal_id=args.goal, reason=args.reason,
                                 governance=governance, by=args.operator,
                                 revocations_path=_revocations_path(args) or None)
    except goal_mod.GoalError as error:
        return _fail(error.reason, error.detail, **error.extra)
    return _print({"ok": True, **result})


def cmd_stop(args) -> int:
    try:
        governance = _governance_from_args(args)
    except Exception as error:  # noqa: BLE001
        return _fail(states.R_SETTINGS_DRIFT, f"cannot reach the host: {error}")
    try:
        result = goal_mod.stop(runtime=args.runtime, goal_id=args.goal, reason=args.reason,
                               governance=governance, by=args.operator,
                               wait_seconds=args.stop_wait,
                               acknowledge_unreadable_detail=args.acknowledge_unreadable_detail)
    except goal_mod.GoalError as error:
        return _fail(error.reason, error.detail, **error.extra)
    return _print({"ok": result["verified"], **result})


# --- parser -----------------------------------------------------------------------------------------------------

def _common(parser: argparse.ArgumentParser, *, require_goal: bool = True) -> None:
    parser.add_argument("--runtime", required=True, help="the directory that holds goals/<goal_id>/")
    if require_goal:
        parser.add_argument("--goal", required=True, help="goal id")
    parser.add_argument("--host", choices=("panel", "fixture"), default="panel")
    parser.add_argument("--fixture-root")
    parser.add_argument("--panel-url", default="http://127.0.0.1:3084")
    parser.add_argument("--repository")
    parser.add_argument("--operator", default="operator")
    parser.add_argument("--agent-login", help="the deployment's GitHub login; G0 refuses to sign an Issue whose author it cannot check")
    parser.add_argument("--public-key")
    parser.add_argument("--private-key")
    parser.add_argument("--spool-dir")
    parser.add_argument("--held-dir")
    parser.add_argument("--quarantine-dir")
    parser.add_argument("--store-export")
    parser.add_argument("--gate-state-dir")
    parser.add_argument("--approval-ttl", type=int, default=MAX_AUTH_AGE_DEFAULT)
    parser.add_argument("--revocations", help="JSONL revocation log consulted whenever a "
                                              "real-act round authorization is verified "
                                              "(default: <runtime>/revocations.jsonl)")


def cmd_render(args) -> int:
    """Print the exact Issue body the round will bind (review round 2, M1; round 3, L1).

    For a ticket that creates a new Issue, that is the plan's render — the operator pastes
    these bytes. For a ticket that adopts an Issue, the body is the Issue's own text, so
    the caller must supply the same ``--existing-issues`` file the round will use; without
    it the command refuses rather than printing a render the round would ignore. Read-only:
    it writes only the optional --out file.
    """
    from goal_coordinator import plan as plan_mod  # noqa: PLC0415

    try:
        view = plan_mod.preview(args.plan)
    except plan_mod.PlanError as error:
        return _fail(error.reason, error.detail)
    rows: list[dict] = []
    if args.existing_issues:
        try:
            payload = json.loads(Path(args.existing_issues).expanduser().read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            return _fail(states.R_PLAN_INVALID, f"cannot read --existing-issues: {error}")
        rows = payload.get("issues") if isinstance(payload, dict) else payload
        if not isinstance(rows, list):
            return _fail(states.R_PLAN_INVALID, "--existing-issues carries no issues list")
    raw = view["raw"]
    repository = str(raw.get("repository") or "")
    issues = raw.get("issues") or []
    rendered: list[dict] = []
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        ticket = str(issue.get("id") or "")
        if args.ticket and ticket != args.ticket:
            continue
        binding = issue.get("existing_issue") or {}
        if not isinstance(binding, dict):
            return _fail(states.R_PLAN_INVALID,
                         f"{ticket} carries an existing_issue that is not an object; "
                         "the plan is not adoptable")
        try:
            number = int(binding["number"]) if binding.get("number") is not None else None
        except (TypeError, ValueError):
            return _fail(states.R_PLAN_INVALID,
                         f"{ticket} binds a non-numeric Issue number; the plan is not adoptable")
        if number is not None:
            row = next((item for item in rows
                        if isinstance(item, dict) and item.get("number") == number), None)
            if row is None:
                return _fail(states.R_PLAN_INVALID,
                             f"{ticket} adopts Issue #{number}: its body is the Issue's own "
                             "text, so pass --existing-issues (the file the round will use)")
            body = str(row.get("body") or "")
            if sha256_text(body) != str(binding.get("body_sha256") or ""):
                return _fail(states.R_PLAN_INVALID,
                             f"{ticket} adopts Issue #{number}, but that row's body does not "
                             "hash to the frozen body_sha256")
            source = f"adopted Issue #{number}"
        else:
            body = goal_mod._issue_body(issue)
            source = "plan render (new Issue)"
        rendered.append({"ticket": ticket, "title": str(issue.get("title") or ""),
                         "body": body, "body_sha256": sha256_text(body),
                         "bytes": len(body.encode("utf-8")), "source": source})
    if args.ticket and not rendered:
        return _fail(states.R_PLAN_INVALID, f"the plan has no ticket {args.ticket!r}")
    if args.out:
        target = Path(args.out).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        if len(rendered) == 1:
            target.write_bytes(rendered[0]["body"].encode("utf-8"))
        else:
            target.write_text(json.dumps(rendered, indent=2, ensure_ascii=False) + "\n",
                              encoding="utf-8")
    print(json.dumps({"plan_sha256": view["sha256"], "repository": repository,
                      "issues": rendered},
                     indent=2, ensure_ascii=False))
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="goal", description="M4-C1 Goal Coordinator")
    sub = root.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="generate the operator's Ed25519 pair")
    keygen.add_argument("--private-key", required=True)
    keygen.add_argument("--public-key", required=True)
    keygen.set_defaults(func=cmd_keygen)

    render_p = sub.add_parser("render", help="print the exact Issue body the plan implies")
    render_p.add_argument("--plan", required=True)
    render_p.add_argument("--ticket", help="one ticket id; default: every Issue in the plan")
    render_p.add_argument("--existing-issues", help="the same file the round passes to init; "
                                                    "required to render a ticket that adopts an Issue")
    render_p.add_argument("--out", help="write the body (one ticket) or a JSON array (all)")
    render_p.set_defaults(func=cmd_render)

    init_p = sub.add_parser("init", help="validate a plan and write the PLANNED ledger")
    _common(init_p, require_goal=False)
    init_p.add_argument("--plan", required=True)
    init_p.add_argument("--project-json")
    init_p.add_argument("--repo-path")
    init_p.add_argument("--existing-issues", required=True,
                        help='JSON: {"repository": "owner/name", "issues": [{number,title,body,'
                             'author,state,url}]}; OPEN Issues the round may adopt, plus any '
                             'open Issue that must not be duplicated')
    init_p.add_argument("--existing-pulls")
    init_p.add_argument("--skills-root")
    init_p.add_argument("--admission", choices=("fixture-admitted", "real-act"), default="fixture-admitted")
    init_p.add_argument("--admission-json")
    init_p.set_defaults(func=cmd_init)

    authorize_p = sub.add_parser("authorize", help="re-verify the signed goal authorization, re-read the adopted Issues, issue the T1 approval")
    _common(authorize_p)
    authorize_p.add_argument("--issues-json", required=True,
                             help='JSON: {"repository": "owner/name", "issues": [...]} — the live '
                                  'rows for the adopted numbers; authorize re-reads each from GitHub')
    authorize_p.add_argument("--ttl-minutes", type=int, default=120)
    authorize_p.add_argument("--bounds-json")
    authorize_p.set_defaults(func=cmd_authorize)

    approve_p = sub.add_parser("approve", help="sign the next ticket at the hand-off (≤900 s)")
    _common(approve_p)
    approve_p.add_argument("--ticket", required=True)
    approve_p.set_defaults(func=cmd_approve)

    run_p = sub.add_parser("run", help="the sequencer (foreground, one goal)")
    _common(run_p)
    run_p.add_argument("--once", action="store_true")
    run_p.add_argument("--interval", type=float, default=30.0)
    run_p.add_argument("--dispatch-timeout", type=int, default=180)
    run_p.add_argument("--base", required=True)
    run_p.add_argument("--github", choices=("cli",), default="cli")
    run_p.add_argument("--gh")
    run_p.set_defaults(func=cmd_run)

    status_p = sub.add_parser("status", help="read-only summary")
    _common(status_p)
    status_p.set_defaults(func=cmd_status)

    report_p = sub.add_parser("report", help="deterministic goal report")
    _common(report_p)
    report_p.add_argument("--out")
    report_p.set_defaults(func=cmd_report)

    accept_ticket_p = sub.add_parser("accept-ticket", help="record a human acceptance of a ticket head")
    _common(accept_ticket_p)
    accept_ticket_p.add_argument("--ticket", required=True)
    accept_ticket_p.add_argument("--sha", required=True)
    accept_ticket_p.add_argument("--note")
    accept_ticket_p.set_defaults(func=cmd_accept_ticket)

    accept_p = sub.add_parser("accept", help="the final human goal acceptance")
    _common(accept_p)
    accept_p.add_argument("--note")
    accept_p.set_defaults(func=cmd_accept)

    resume_p = sub.add_parser("resume", help="resume after a pause or stop; never signs")
    _common(resume_p)
    resume_p.add_argument("--reason", required=True)
    resume_p.set_defaults(func=cmd_resume)

    stop_p = sub.add_parser("stop", help="the kill switch: verify, then declare")
    _common(stop_p)
    stop_p.add_argument("--reason", required=True)
    stop_p.add_argument("--stop-wait", type=int, default=120)
    stop_p.add_argument(
        "--acknowledge-unreadable-detail", metavar="WHY",
        help="M4 §四 condition 2: a human reason that opens ONLY the two stop facts that are "
             "unproven because the Host served the ticket list but not its detail pages. It "
             "cannot open a fact that is proven false and it never reaches the acceptance "
             "predicates; the reason is recorded in the stop facts.")
    stop_p.set_defaults(func=cmd_stop)
    return root


# M3-T4: the operator's three capability groups. Each group name is an alias for the
# command it contains, so the surface reads as three verbs while every command keeps its
# own name and its own authority. A group token is a pure prefix rewrite: no command
# gains a flag, an authority or a default it did not already have.
GROUPS: dict[str, str] = {
    "prepare": ("keygen", "render", "init", "authorize"),
    "advance": ("approve", "run"),
    "inspect": ("status", "report", "accept-ticket", "accept", "resume", "stop"),
}


def _expand_group(argv: list[str]) -> list[str]:
    """``goal prepare init …`` -> ``goal init …``; anything else is left untouched."""
    if len(argv) >= 2 and argv[0] in GROUPS and argv[1] in GROUPS[argv[0]]:
        return [argv[1], *argv[2:]]
    return argv


def main(argv: list[str] | None = None) -> int:
    argv = _expand_group(list(sys.argv[1:] if argv is None else argv))
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except (LedgerError, PlanError, goal_mod.GoalError, GovernanceError) as error:
        return _fail(getattr(error, "reason", states.R_ILLEGAL_TRANSITION), str(error),
                     errors=getattr(error, "errors", None) or [])
    except FileNotFoundError as error:
        return _fail(states.R_CROSS_GOAL, f"no such file: {error}")


if __name__ == "__main__":
    raise SystemExit(main())
