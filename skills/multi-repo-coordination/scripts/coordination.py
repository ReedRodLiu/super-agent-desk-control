#!/usr/bin/env python3
"""M4-B command line: read-only multi-repository coordination.

Every command is read-only with respect to Git and GitHub. ``simulate`` operates
on an in-memory contract model and never starts a Ticket or a Worker.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
SCRIPTS = HERE.parent
REPO_ROOT = SCRIPTS.parents[2]
sys.path.insert(0, str(SCRIPTS))

from m4b_common import M4BError, load_json, now_iso, redact_obj, write_json  # noqa: E402
from m4b_policy import load_scope, validate_scope  # noqa: E402
from m4b_snapshot import GitHubCLI, PortfolioCLI, build_all_snapshots  # noqa: E402
from m4b_planner import build_coordination_plan, load_plan_file  # noqa: E402
from m4b_contract import WriterContract, simulated_authorization  # noqa: E402


def _validate_with_schema(data: dict, schema_name: str) -> list[str]:
    try:
        import jsonschema  # noqa: PLC0415
    except ImportError:
        return ["JSONSCHEMA_UNAVAILABLE"]
    schema_path = REPO_ROOT / "schemas" / schema_name
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    return [f"{'/'.join(str(p) for p in e.path)}: {e.message}" for e in validator.iter_errors(data)]


def cmd_scan(args) -> int:
    scope = load_scope(args.scope)
    validation = validate_scope(scope)
    if not validation["ok"]:
        print(json.dumps({"ok": False, "errors": validation["errors"]}, indent=2))
        return 2
    portfolio = PortfolioCLI(args.code_root, environment=args.environment).scan()
    scope = {**scope, "entries": validation["entries"]}
    result = build_all_snapshots(
        scope=scope,
        portfolio=portfolio,
        gh=GitHubCLI(args.gh),
        portfolio_cli=PortfolioCLI(args.code_root, environment=args.environment),
        goal=args.goal,
        legacy_round_lane=getattr(args, "legacy_round_lane", False),
    )
    result["generated_at"] = now_iso()
    result = redact_obj(result)
    if args.out:
        write_json(Path(args.out), result)
    print(json.dumps({
        "ok": result["ok"],
        "out": args.out,
        "repositories": [
            {
                "project_id": item["project"]["id"],
                "repository": item["repository"],
                "read_allowed": item["admission"]["read"]["allowed"],
                "dispatch_allowed": item["admission"]["dispatch"]["allowed"],
                "blocked": [b["code"] for b in item["blocked"]],
                "injection_flags": len(item["injection_flags"]),
            }
            for item in result["repositories"]
        ],
        "errors": result["errors"],
    }, indent=2))
    return 0 if result["ok"] else 1


def cmd_coordinate(args) -> int:
    snapshots = load_json(Path(args.snapshots))
    plans = []
    plan_dir = Path(args.plans_dir)
    if plan_dir.is_dir():
        for path in sorted(plan_dir.glob("*.plan.json")):
            plans.append(load_plan_file(path))
    dependencies = load_json(Path(args.dependencies)) if args.dependencies else []
    result = build_coordination_plan(
        goal=args.goal or snapshots.get("goal") or "",
        snapshots=snapshots,
        plans=plans,
        dependencies=dependencies,
        constraints=args.constraint or [],
    )
    schema_errors = _validate_with_schema(result, "m4-b-coordination.schema.json")
    if schema_errors and schema_errors != ["JSONSCHEMA_UNAVAILABLE"]:
        result["schema_errors"] = schema_errors
        result["ok"] = False
    result = redact_obj(result)
    if args.out:
        write_json(Path(args.out), result)
    print(json.dumps({
        "ok": result["ok"],
        "out": args.out,
        "repositories": [
            {"project_id": r["project_id"], "plan_status": r["plan_status"],
             "read_allowed": r["read_allowed"], "dispatch_allowed": r["dispatch_allowed"]}
            for r in result["repositories"]
        ],
        "refusals": [r["code"] for r in result["refusals"]],
        "execution_order": result["execution_order"],
    }, indent=2))
    return 0 if result["ok"] else 1


def _load_round_admission():
    """Import the goal-coordinator's verify-only round admission module.

    SPEC-GAP-2 reuses the existing operator keypair and canonical signing
    scheme; the verifier lives in one place and imports no private-key
    material. Import is lazy so the read lane keeps working even when the
    sibling skill is not on the path (a missing verifier then refuses the
    write lane rather than silently allowing it).
    """
    coord_scripts = REPO_ROOT / "skills" / "goal-coordinator" / "scripts"
    if str(coord_scripts) not in sys.path:
        sys.path.insert(0, str(coord_scripts))
    from goal_coordinator import round_admission  # noqa: PLC0415
    return round_admission


def _verify_round_authorization(args, entry, project, gh):
    """Return ``(authorization_or_None, reasons, provenance)`` for the write lane.

    ``reasons`` are ``{"code","detail"}`` dicts; a non-None authorization means
    the signature AND every live-fact binding verified.
    """
    from m4b_common import reason  # noqa: PLC0415
    try:
        round_admission = _load_round_admission()
    except ImportError as exc:
        return None, [reason("ROUND_VERIFIER_UNAVAILABLE", f"round_admission could not be imported: {exc}")], None
    try:
        authorization = json.loads(Path(args.authorization).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, [reason("ROUND_AUTH_MALFORMED", f"--authorization file unreadable: {exc}")], None
    if not str(args.public_key or "").strip():
        return None, [reason("PUBLIC_KEY_NOT_PINNED",
                             "--authorization requires --public-key: this lane verifies against the key you pass, never a stored one")], None
    try:
        public_key_text = Path(args.public_key).read_text(encoding="utf-8")
    except OSError as exc:
        return None, [reason("PUBLIC_KEY_NOT_PINNED", f"public key unreadable: {exc}")], None
    expected = {"repository": entry["repository"], "project_id": entry["project_id"]}
    environment = (project.get("environment") or {}).get("id") if isinstance(project.get("environment"), dict) else None
    environment = environment or project.get("portfolio", {}).get("environment")
    # Review F-10: a missing LIVE environment is a refusal, never a fallback to the
    # value the caller passed on the command line -- that would let the caller
    # supply both sides of the comparison.
    if not environment:
        return None, [reason("ROUND_ENVIRONMENT_MISMATCH",
                             "the live Portfolio project record carries no environment id; "
                             "the authorization cannot be bound (a caller-supplied --environment is not accepted)")], None
    expected["environment"] = environment
    try:
        meta = gh.repo(entry["repository"]) or {}
    except Exception:  # noqa: BLE001 - a failed read must refuse, never crash the lane
        meta = {}
    if meta.get("id") is not None:
        expected["repository_id"] = meta.get("id")
    else:
        return None, [reason("ROUND_REPO_ID_MISMATCH",
                             "GitHub repository id behind the whitelisted slug is unreadable; the authorization cannot be bound")], None
    verdict = round_admission.verify_round_authorization(
        authorization,
        public_key_text=public_key_text,
        expected=expected,
        revocations_path=(args.revocations or None),
    )
    provenance = {
        "source": "coordination admit",
        "verification": "ed25519 operator-supplied-public-key",
        "advisory_boundary": "same-UID advisory control, not OS isolation",
    }
    provenance.update({key: verdict["provenance"].get(key)
                       for key in ("authorization_id", "nonce", "admission_sha256", "expires_at",
                                   "repository", "repository_id", "project_id", "environment")})
    if not verdict["ok"]:
        return None, [reason(item["code"], item["detail"]) for item in verdict["reasons"]], provenance
    # Review F-3: hand the gate a value that PROVES verification happened, not the
    # raw dict. build_admission accepts only this wrapper.
    return verdict["verified"], [], provenance


def cmd_admit(args) -> int:
    scope = load_scope(args.scope)
    validation = validate_scope(scope)
    if not validation["ok"]:
        print(json.dumps({"ok": False, "errors": validation["errors"]}, indent=2))
        return 2
    entries = validation["entries"]
    entry = next((e for e in entries
                  if e["repository"].lower() == args.repository.lower()
                  or e["project_id"] == args.project), None)
    if entry is None:
        print(json.dumps({"ok": False, "allowed": False, "reasons": [
            {"code": "REPOSITORY_NOT_WHITELISTED", "detail": args.repository}]}, indent=2))
        return 1
    if args.authorization and args.action != "write":
        print(json.dumps({"ok": False,
                          "error": "--authorization is consumed only by --action write; the read lane does not take authorizations"},
                         indent=2))
        return 2
    portfolio = PortfolioCLI(args.code_root, environment=args.environment).scan()
    from m4b_snapshot import load_pilot_project  # noqa: PLC0415
    if entry["portfolio_source"] == "pilot-fixture":
        project = load_pilot_project(entry)
    else:
        project = next((p for p in portfolio["projects"] if p.get("project_id") == entry["project_id"]), None)
    from m4b_snapshot import GitHubCLI, build_repository_snapshot  # noqa: PLC0415
    if project is None:
        result = {
            "ok": False, "allowed": False, "repository": entry["repository"],
            "project_id": entry["project_id"], "action": args.action,
            "reasons": [{"code": "PROJECT_NOT_FOUND", "detail": "Portfolio has no matching project"}],
        }
        print(json.dumps(result, indent=2))
        return 1
    gh = GitHubCLI(args.gh)
    authorization = None
    verify_reasons = []
    provenance = None
    if args.action == "write" and args.authorization:
        authorization, verify_reasons, provenance = _verify_round_authorization(args, entry, project, gh)
    snapshot = build_repository_snapshot(
        entry=entry, project=project, gh=gh,
        authorization=authorization,
        legacy_round_lane=getattr(args, "legacy_round_lane", False),
    )
    admission = snapshot.get("admission") or {}
    selected = admission.get(args.action if args.action == "read" else "dispatch") or {}
    reasons = list(selected.get("reasons") or [])
    if verify_reasons:
        from m4b_common import dedupe_reasons  # noqa: PLC0415
        reasons = dedupe_reasons(reasons + verify_reasons)
        selected = {"allowed": False, "reasons": reasons}
    result = {
        "ok": bool(selected.get("allowed")),
        "allowed": bool(selected.get("allowed")),
        "repository": entry["repository"],
        "project_id": entry["project_id"],
        "action": args.action,
        "reasons": reasons,
        "identity": snapshot.get("identity"),
        "read_baseline": snapshot.get("identity", {}).get("remote_head"),
        "blocked": snapshot.get("blocked"),
        "writes_authorized": bool(admission.get("writes_authorized")) and bool(selected.get("allowed")),
        "tickets_created": 0,
        "workers_started": 0,
    }
    if provenance is not None:
        result["provenance"] = provenance
        if authorization is not None:
            # Serialize the PAYLOAD: the verified wrapper is a type, not JSON.
            result["authorization"] = getattr(authorization, "authorization", None)
    print(json.dumps(result, indent=2))
    return 0 if result["allowed"] else 1


def cmd_simulate(args) -> int:
    snapshots = load_json(Path(args.snapshots))
    plans = [load_plan_file(path) for path in sorted(Path(args.plans_dir).glob("*.plan.json"))]
    scenario = load_json(Path(args.scenario))
    contract = WriterContract(
        snapshots=snapshots["repositories"],
        plans=plans,
        runtime_root=scenario["runtime_root"],
        agent_login=scenario.get("agent_login", "ReedRodLiu"),
    )
    steps = []

    def dispatch(spec: dict) -> dict:
        snapshot = next(item for item in snapshots["repositories"]
                        if item["project"]["id"] == spec["project_id"])
        authorization = simulated_authorization(
            project_id=spec["project_id"],
            repository=snapshot["repository"],
            issue=spec["issue_number"],
            nonce=spec["nonce"],
            expires_at=spec["expires_at"],
        )
        return contract.request_dispatch(
            project_id=spec["project_id"],
            issue_id=spec["issue_id"],
            issue_number=spec["issue_number"],
            authorization=authorization,
            head_sha=spec.get("head_sha") or snapshot["identity"]["remote_head"],
            worktree=spec.get("worktree"),
            branch=spec.get("branch"),
        )

    first = dispatch(scenario["dispatch"])
    steps.append({"step": "first_dispatch", "result": first})
    execution = (first.get("ticket") or {}).get("execution_name")

    duplicate = dispatch({**scenario["dispatch"], "nonce": scenario["dispatch"]["nonce"] + "-dup"})
    steps.append({"step": "duplicate_ticket", "result": duplicate})
    second = dispatch(scenario["second_dispatch"])
    steps.append({"step": "second_write_worker", "result": second})

    if execution:
        steps.append({"step": "replay", "result": contract.replay(
            nonce=scenario["dispatch"]["nonce"], ticket_id=(first.get("ticket") or {}).get("ticket_id"))})
        steps.append({"step": "recovery", "result": contract.recover(execution)})
        for label, pr in (scenario.get("bad_pulls") or {}).items():
            steps.append({"step": f"reject_{label}", "result": contract.report_pull(
                execution=execution, pr=pr,
                expected_head_sha=scenario["dispatch"].get("head_sha") or snapshots["repositories"][0]["identity"]["remote_head"],
            )})
        if scenario.get("pull"):
            steps.append({"step": "report_pull", "result": contract.report_pull(
                execution=execution, pr=scenario["pull"],
                expected_head_sha=scenario["pull"]["headRefOid"],
            )})
            steps.append({"step": "second_worker_after_pr", "result": dispatch(scenario["second_dispatch"])})
    result = {
        "schema_version": "0.1.0",
        "generated_at": now_iso(),
        "mode": "SIMULATED_EXECUTION_CONTRACT",
        "simulated": True,
        "writes_performed": False,
        "tickets_created": len(contract.tickets),
        "workers_started": 0,
        "steps": steps,
        "contract_status": contract.status(),
    }
    result = redact_obj(result)
    write_json(Path(args.out), result)
    print(json.dumps({
        "ok": first.get("ok", False),
        "out": args.out,
        "steps": [{"step": s["step"], "ok": s["result"].get("ok"),
                   "reasons": [r["code"] for r in s["result"].get("reasons", [])]} for s in steps],
    }, indent=2))
    return 0 if first.get("ok") else 1


def cmd_check(args) -> int:
    data = load_json(Path(args.file))
    schema = args.schema
    if schema == "auto":
        schema = "m4-b-snapshot.schema.json" if "repositories" not in data else "m4-b-coordination.schema.json"
        if "repositories" in data and "scope" in data:
            schema = "m4-b-snapshot.schema.json"
    errors = _validate_with_schema(data, schema)
    print(json.dumps({"ok": not errors, "schema": schema, "errors": errors}, indent=2))
    return 0 if not errors else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="coordinate")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan")
    scan.add_argument("--scope", default=str(REPO_ROOT / "policies" / "m4-b-repositories.json"))
    scan.add_argument("--code-root", default=str(REPO_ROOT))
    scan.add_argument("--environment", default="",
                      help="Portfolio environment id to read; empty uses the Portfolio CLI default")
    scan.add_argument("--gh", default="gh")
    scan.add_argument("--goal", default="")
    scan.add_argument("--out", required=True)
    scan.set_defaults(func=cmd_scan)

    coordinate = sub.add_parser("coordinate")
    coordinate.add_argument("--snapshots", required=True)
    coordinate.add_argument("--plans-dir", required=True)
    coordinate.add_argument("--dependencies")
    coordinate.add_argument("--constraint", action="append")
    coordinate.add_argument("--goal", default="")
    coordinate.add_argument("--out", required=True)
    coordinate.set_defaults(func=cmd_coordinate)

    admit = sub.add_parser("admit")
    admit.add_argument("--repository", required=True)
    admit.add_argument("--project", default="")
    admit.add_argument("--action", choices=("read", "write"), default="read")
    admit.add_argument("--gh", default="gh")
    admit.add_argument("--scope", default=str(REPO_ROOT / "policies" / "m4-b-repositories.json"))
    admit.add_argument("--code-root", default=str(REPO_ROOT))
    admit.add_argument("--environment", default="",                       help="Portfolio environment id to read; empty uses the Portfolio CLI default")
    admit.add_argument("--authorization", default="",
                       help="M3-T1: the signed m4-c1-goal-authorization JSON file; consumed only by --action write")
    admit.add_argument("--legacy-round-lane", action="store_true", dest="legacy_round_lane",
                       help="historical R4 verification only: allow a retired m4-c1-round-authorization to report "
                            "writes_authorized so past evidence can be re-checked. goal init refuses a round "
                            "artifact regardless, so this lane can never start a Goal")
    admit.add_argument("--public-key", default="",
                       help="the operator ed25519 public key PEM to verify against (required with --authorization)")
    admit.add_argument("--revocations", default="",
                       help="JSONL revocation log consulted during authorization verification")
    admit.set_defaults(func=cmd_admit)

    simulate = sub.add_parser("simulate")
    simulate.add_argument("--snapshots", required=True)
    simulate.add_argument("--plans-dir", required=True)
    simulate.add_argument("--scenario", required=True)
    simulate.add_argument("--out", required=True)
    simulate.set_defaults(func=cmd_simulate)

    check = sub.add_parser("check")
    check.add_argument("--file", required=True)
    check.add_argument("--schema", default="auto")
    check.set_defaults(func=cmd_check)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except M4BError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
