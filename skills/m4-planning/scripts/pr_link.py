#!/usr/bin/env python3
"""Read-only validation for a PR/Issue/Ticket link.

This is deliberately not a second tracker and never writes GitHub or DSH state.
A future PR flow may call it before reporting a PR to the host.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


BRANCH_PREFIX = "agent/"


def _closing_issue_numbers(pr: dict[str, Any]) -> set[int]:
    numbers: set[int] = set()
    for item in pr.get("closingIssuesReferences") or []:
        if isinstance(item, dict):
            number = item.get("number")
        else:
            number = item
        if isinstance(number, int):
            numbers.add(number)
        elif isinstance(number, str) and number.isdigit():
            numbers.add(int(number))
    return numbers


def validate_pr_link(
    pr: dict[str, Any],
    *,
    repository: str,
    issue: int,
    ticket: str,
    sha: str,
    base: str = "main",
    ticket_pr: int | None = None,
) -> dict[str, Any]:
    """Validate one PR against its authorized Issue and DSH Ticket.

    A PR is valid only when its URL belongs to ``repository``, it closes the
    authorized Issue, its head is ``agent/<ticket>`` at ``sha``, it targets
    ``base``, and it is open. Re-reporting the already-bound PR is idempotent;
    binding a different PR is rejected.
    """
    errors: list[str] = []
    expected_branch = f"{BRANCH_PREFIX}{ticket}"
    number = pr.get("number")
    url = str(pr.get("url") or "")
    expected_prefix = f"https://github.com/{repository}/pull/"

    if not isinstance(number, int) or number <= 0:
        errors.append("PR_NUMBER_INVALID")
    if not url.lower().startswith(expected_prefix.lower()):
        errors.append("PR_REPOSITORY_MISMATCH")
    if pr.get("state") != "OPEN":
        errors.append("PR_NOT_OPEN")
    if pr.get("headRefName") != expected_branch:
        errors.append("PR_BRANCH_NOT_TICKET_SHORTNAME")
    if pr.get("headRefOid") != sha:
        errors.append("PR_HEAD_SHA_MISMATCH")
    if pr.get("baseRefName") != base:
        errors.append("PR_BASE_MISMATCH")
    if issue not in _closing_issue_numbers(pr):
        errors.append("PR_ISSUE_NOT_CLOSED")

    already_bound = False
    if ticket_pr is not None:
        if ticket_pr == number:
            already_bound = True
        else:
            errors.append("TICKET_ALREADY_BOUND_TO_OTHER_PR")

    return {
        "ok": not errors,
        "errors": errors,
        "already_bound": already_bound,
        "repository": repository,
        "issue": issue,
        "pr": number,
        "expected_branch": expected_branch,
        "head_sha": pr.get("headRefOid"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only PR/Issue/Ticket link check")
    parser.add_argument("--pr-json", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--issue", required=True, type=int)
    parser.add_argument("--ticket", required=True, help="DSH_SUPERAGENT_NAME / ticket short name")
    parser.add_argument("--sha", required=True)
    parser.add_argument("--base", default="main")
    parser.add_argument("--ticket-pr", type=int)
    args = parser.parse_args(argv)

    text = sys.stdin.read() if args.pr_json == "-" else Path(args.pr_json).read_text(encoding="utf-8")
    result = validate_pr_link(
        json.loads(text),
        repository=args.repository,
        issue=args.issue,
        ticket=args.ticket,
        sha=args.sha,
        base=args.base,
        ticket_pr=args.ticket_pr,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
