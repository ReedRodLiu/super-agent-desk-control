#!/usr/bin/env python3
"""Sign the ONE goal-level authorization — the operator's lane (M3-T1).

The authorization is signed *before* ``goal init``: the goal id is a pure function of the
signed bytes (``goal_authorization.goal_id_for``), so nothing has to be created first and
there is no second signature to attach later.

This entry point only assembles and signs. It never starts a Host, never talks to the
Store, never creates an Issue, and never decides that a signature is warranted — that is
the human running it. It refuses to overwrite an existing ``--out`` and refuses a private
key that is readable by anyone else.

Example (fixture-free, real operator lane):

    python3 skills/goal-coordinator/scripts/sign-goal-authorization.py \\
        --plan <frozen-plan.json> \\
        --project-json <project.json> \\
        --existing-issues <issues-live.json> \\
        --repository example-org/example-pilot-b --operator ReedRodLiu \\
        --private-key "$HOME/.dsh/operator-keys/<round>/operator-private.pem" \\
        --public-key "$HOME/.dsh/operator-keys/<round>/operator-public.pem" \\
        --out tmp/<round>/sign/goal-authorization.json
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))

from goal_coordinator import (  # noqa: E402
    bounds as bounds_mod, goal as goal_mod, goal_authorization as ga, plan as plan_mod,
    signing, states,
)
from goal_coordinator.util import now_iso, sha256_text  # noqa: E402


def _fail(reason: str, detail: str, **extra) -> int:
    print(json.dumps({"ok": False, "reason": reason, "detail": detail, **extra},
                     indent=2, sort_keys=True))
    return 1


def _topological(issues: list[dict]) -> list[str]:
    """Dependency-first execution order, the same rule ``init`` applies."""
    pending = {str(issue["id"]): [str(item) for item in issue.get("blocked_by") or []]
               for issue in issues}
    order: list[str] = []
    while pending:
        ready = [key for key, blocked in pending.items()
                 if all(str(item) in order for item in blocked)]
        if not ready:
            raise ValueError(f"the plan's dependencies are cyclic: {sorted(pending)}")
        for key in sorted(ready):
            order.append(key)
            pending.pop(key)
    return order


def _issues_for(issues: list[dict], *, order: list[str], existing_issues: Path | None) -> list[dict]:
    """The manifest rows: what the plan says each ticket is, and which Issue it adopts."""
    adopted: dict[int, dict] = {}
    if existing_issues is not None:
        document = json.loads(existing_issues.read_text(encoding="utf-8"))
        for row in document.get("issues") or []:
            number = int(row.get("number") or 0)
            if number:
                adopted[number] = row
    by_id = {str(issue["id"]): issue for issue in issues}
    rows = []
    for key in order:
        issue = by_id[key]
        binding = issue.get("existing_issue") or {}
        number = int(binding.get("number") or 0)
        title = str(issue.get("title") or "")
        if number:
            row = adopted.get(number)
            if row is None:
                raise ValueError(f"{key} adopts Issue #{number} but it is not in --existing-issues")
            if row.get("title") != title:
                raise ValueError(f"{key}: the Issue title drifted from the plan")
            body = str(row.get("body") or "")
            if sha256_text(body) != str(binding.get("body_sha256") or ""):
                raise ValueError(f"{key}: the Issue body no longer hashes to the plan's pin")
        else:
            body = goal_mod._issue_body(issue)
            number = 0
        rows.append({
            "key": key,
            "number": number,
            "title_sha256": sha256_text(title),
            "body_sha256": sha256_text(body),
            "blocked_by": [str(item) for item in issue.get("blocked_by") or []],
            "files": [str(item) for item in issue.get("files") or []],
        })
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--project-json", required=True)
    parser.add_argument("--existing-issues")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--repository-id", type=int, default=None,
                        help="the GitHub numeric repository id; required when the project record "
                             "does not carry one (the authorization binds it, so a slug alone is "
                             "not enough)")
    parser.add_argument("--operator", required=True)
    parser.add_argument("--private-key", required=True)
    parser.add_argument("--public-key", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--ttl-minutes", type=int, default=115)
    parser.add_argument("--execution-deadline-minutes", type=int, default=120)
    parser.add_argument("--bounds-json")
    parser.add_argument("--max-tickets", type=int, default=2)
    parser.add_argument("--authorization-id", default=None)
    parser.add_argument("--nonce", default=None)
    args = parser.parse_args(argv)

    out = Path(args.out).expanduser()
    if out.exists():
        return _fail(states.R_SCOPE_VIOLATION,
                     f"refusing to overwrite the existing authorization at {out}")
    key_path = Path(args.private_key).expanduser()
    mode = stat.S_IMODE(key_path.stat().st_mode)
    if mode & 0o077:
        return _fail(states.R_KEY_REACHABLE,
                     f"{key_path} is {oct(mode)}; an operator key must be 0600")

    preview = plan_mod.preview(args.plan)
    issues_doc = list(preview["raw"].get("issues") or [])
    if preview["repository"] != args.repository:
        return _fail(states.R_SCOPE_VIOLATION,
                     f"the plan is for {preview['repository']}, not {args.repository}")
    record = json.loads(Path(args.project_json).read_text(encoding="utf-8"))
    repository_id = args.repository_id if args.repository_id is not None else record.get("repository_id")
    if not isinstance(repository_id, int) or isinstance(repository_id, bool):
        return _fail(states.R_PLAN_INVALID,
                     "the project record carries no numeric repository_id; pass --repository-id "
                     "(the authorization binds the repository's GitHub id, not just its slug)")
    environment = ((record.get("environment") or {}).get("id")
                   if isinstance(record.get("environment"), dict)
                   else record.get("environment")) or (record.get("portfolio") or {}).get("environment")
    try:
        order = _topological(issues_doc)
        issues = _issues_for(issues_doc, order=order,
                             existing_issues=(Path(args.existing_issues)
                                              if args.existing_issues else None))
    except (OSError, ValueError, KeyError) as error:
        return _fail(states.R_PLAN_INVALID, f"cannot bind the plan to its Issues: {error}")

    plan_bounds = (preview["raw"].get("bounds") or {}) if isinstance(preview["raw"], dict) else {}
    overrides = dict(plan_bounds)
    if args.bounds_json:
        overrides.update(json.loads(args.bounds_json))
    try:
        bounds_value = bounds_mod.build_bounds(max_tickets=args.max_tickets, **{
            key: value for key, value in overrides.items()
            if key in bounds_mod.DEFAULT_BOUNDS and key != "max_tickets"})
    except TypeError as error:
        return _fail(states.R_STRICT_PLAN_INVALID if hasattr(states, "R_STRICT_PLAN_INVALID")
                     else states.R_PLAN_INVALID, f"the bounds are not usable: {error}")
    errors = bounds_mod.validate_bounds(bounds_value)
    if errors:
        return _fail(states.R_BOUNDS_EXCEEDED, f"the bounds are not acceptable: {errors}")

    manifest = ga.manifest_of(
        execution_order=order, issues=issues,
        dependency_semantics=bounds_value["dependency_semantics"],
        merge_method=bounds_value["merge_method"])
    issued = datetime.now(timezone.utc)
    payload = ga.build_authorization(
        authorization_id=args.authorization_id or str(uuid.uuid4()),
        nonce=args.nonce or os.urandom(16).hex(),
        operator=args.operator,
        goal_text_sha256=sha256_text(preview["goal"]),
        plan_sha256=preview["sha256"],
        boundary_sha256=preview["boundary"]["sha256"],
        manifest_sha256=ga.manifest_sha256(manifest),
        repository=args.repository,
        repository_id=repository_id,
        project_id=preview["project_id"],
        environment=str(environment or ""),
        execution_order=order,
        issue_numbers={row["key"]: int(row["number"] or 0) for row in issues},
        bounds=bounds_value,
        issued_at=issued.isoformat().replace("+00:00", "Z"),
        expires_at=(issued + timedelta(minutes=args.ttl_minutes)).isoformat().replace("+00:00", "Z"),
        execution_deadline_at=(issued + timedelta(minutes=args.execution_deadline_minutes)
                               ).isoformat().replace("+00:00", "Z"),
        max_tickets=args.max_tickets,
    )
    signed = signing.sign_goal_authorization(payload, key_path)
    verdict = ga.verify_goal_authorization(
        signed, public_key_text=Path(args.public_key).expanduser().read_text(encoding="utf-8"),
        expected={"goal_id": ga.goal_id_for(signed), "repository": args.repository,
                  "repository_id": repository_id,
                  "project_id": preview["project_id"], "environment": str(environment or ""),
                  "goal_text_sha256": payload["goal_text_sha256"],
                  "plan_sha256": payload["plan_sha256"],
                  "boundary_sha256": payload["boundary_sha256"]},
        manifest=manifest)
    if not verdict["ok"]:
        return _fail(verdict["reasons"][0]["code"] if verdict["reasons"] else states.R_ENVELOPE_INVALID,
                     "the signed authorization does not verify with the key it was signed with",
                     reasons=verdict["reasons"])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(signed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    out.chmod(0o600)
    print(json.dumps({
        "ok": True,
        "authorization_id": signed["authorization_id"],
        "authorization_sha256": ga.authorization_sha256(signed),
        "goal_id": ga.goal_id_for(signed),
        "issued_at": signed["issued_at"],
        "expires_at": signed["expires_at"],
        "execution_deadline_at": signed.get("execution_deadline_at"),
        "issued": signed["issued_at"],
        "now": now_iso(),
        "ttl_minutes": args.ttl_minutes,
        "manifest_sha256": ga.manifest_sha256(manifest),
        "out": str(out),
        "note": "signed before init; the goal id above is what init will create",
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())