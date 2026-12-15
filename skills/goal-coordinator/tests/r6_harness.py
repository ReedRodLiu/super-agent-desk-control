"""R6: the real CLI, on the real panel path, against an isolated host.

Why this file exists. Round 2 of the real pilot stopped at ``goal run
--repository example-org/example-pilot-b``: the CLI read the goal's repository from
``document.get("repository")``, a field the Ledger schema has never had, so every
legitimate panel invocation was refused with SCOPE_VIOLATION. Worse, the same read in
the Runner passed ``None`` into ``validate_envelope``, whose ``if repository`` guard then
skipped the signature's repository comparison entirely.

The gap that let both survive a whole round was not the missing test *count*: every CLI
test that reached the panel branch expected a refusal, so the happy path never ran. This
harness closes that gap by running the path itself:

    real CLI subprocess -> _trust_from_args -> CLI scope guard -> admission re-verify
    -> goal-authorization verification -> Runner -> first tick -> a legal decision on the host

Nothing in that path is re-implemented here. ``goal.py`` runs as a subprocess exactly as
an operator runs it; the round authorization is really signed and really re-verified; the
Ledger is the real Ledger; ``PanelHost`` speaks real HTTP; ``ReadOnlyTrust`` reads the
real spool. The pieces that are *not* production are the ones that cannot be:

  * the Vendor panel host    -> an isolated ``FixtureHost`` behind a local HTTP bridge
  * GitHub                   -> a read-only ``FixtureGitHub`` (Issues #3/#4 only)
  * the hash fixture's gh shim -> a stub ``gh`` answering three read-only questions
  * the Worker               -> nothing runs; the host creates the Ticket, no code is
                                written anywhere, no PR, no CI

Each of those is recorded as a replaced boundary in the transcript, so no run of this
file may be read as "a real Goal pilot succeeded".

Only two tests need this file: ``test_r6_repository_contract.py`` (the contract, in
pytest) and ``isolated-tests/r6/run-positive.py`` (the same chain with a JSONL
transcript). Both call ``IsolatedChain``.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

HERE = Path(__file__).resolve()
SCRIPTS = HERE.parents[1] / "scripts"
ROOT = HERE.parents[3]
#: The frozen acceptance copy (ENVIRONMENT-PINS §4.1/§6). The installed App lost its
#: app.asar to the Nov 22 prompt-injection purge, so the rig rehearses against the copy
#: when present, and against the installed App when not — the same thing the rig measured
#: before the purge. Neither present means the rig cannot pass real-act admission, which
#: is the designed refusal, not a skip.
FROZEN_COPY = ROOT.parent / "env-freeze" / "DeepSeek Harness.app"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from goal_coordinator import states  # noqa: E402
from goal_coordinator.approval_contract import public_key_pem  # noqa: E402
from goal_coordinator.fixture import FixtureError, HostLoop, World  # noqa: E402
from goal_coordinator.host_api import settings_drift  # noqa: E402
from goal_coordinator.ledger import Ledger  # noqa: E402
from goal_coordinator.util import sha256_text  # noqa: E402

CLI = SCRIPTS / "goal.py"
COORDINATION = ROOT / "skills/multi-repo-coordination/scripts/coordination.py"
PORTFOLIO = ROOT / "skills/portfolio-supervisor/bin/portfolio"
PILOT_REPO = Path("/home/developer/super-agent/pilot-runtime-b/repo-b")
FROZEN_PLAN = ROOT / "docs/m4-c1-r5/frozen/plan-c1-adopted-candidate.json"

REPOSITORY = "example-org/example-pilot-b"
# A real sibling repository from the Portfolio: the right *shape*, the wrong goal.
OTHER_REPOSITORY = "example-org/example-pilot"
REPOSITORY_ID = 1447764943
PROJECT = "example-pilot-b"
ENVIRONMENT = "example-environment"
OPERATOR = "ReedRodLiu"
AGENT_LOGIN = "ReedRodLiu"
BASELINE = "1bca6ad0626db6df2fa9e43ecd2a124bf9f0134e"

ISSUE_NUMBERS = {"c1-t1": 3, "c1-t2": 4}


class ChainError(AssertionError):
    """A step of the isolated chain failed. The message names the step and the bytes."""


class IsolatedChain:
    """One throwaway R6 world: control copy, pilot repo copy, runtime, keys, host."""

    def __init__(self, root: str | Path, *, cli: str | Path | None = None) -> None:
        self.root = Path(root)
        # Which `goal.py` to run. The default is this checkout's CLI; the R5
        # reproduction points it at a copy of the frozen 080aa70 scripts tree so the
        # *same* chain runs against the code that refused the round-2 pilot.
        self.cli_path = Path(cli) if cli is not None else CLI
        # A frozen CLI (the R5 reproduction) predates the merged goal authorization and
        # can only read a round-shaped artifact. Minting one here is a *test comparison*,
        # never an active Runner path: production signing has no round-shaped entry point.
        self.legacy_round = Path(self.cli_path) != CLI
        self.control = self.root / "control"
        self.runtime = self.root / "runtime"
        self.repo = self.root / "repo"
        self.world_root = self.root / "world"
        self.keys = self.root / "keys"
        self.bin = self.root / "bin"
        self.sign = self.root / "sign"
        self.evidence = self.root / "evidence"
        self.transcript: list[dict[str, Any]] = []
        self.world: World | None = None
        self.loop: HostLoop | None = None
        self.bridge: PanelBridge | None = None
        self.external_panel_url: str | None = None
        self.external_spool_dir: Path | None = None
        self.issue_bodies: dict[int, str] = {}
        # Which bundle this rig declares it is running. A rig goal really is `real-act` and
        # its client really is `PanelHost`, so GS-11's admission applies to it. None = run the
        # installed App and be judged by the one accepted row (what a real run does).
        # A path here declares a *different* bundle, which the admission measures and refuses
        # unless it matches the pins — that is how the red half of the acceptance evidence is
        # made, and it is a real drift rather than a selectable weaker judgement.
        self.admission_bundle: str | None = None
        #: When a rig launches a REAL managed Host (external process, not the in-process
        #: fixture panel), it sets this to the profile passed to `--profile`, and the
        #: admission then walks the OS identity chain against that port and refuses on any
        #: disagreement. None = the in-process fixture panel serves this rig.
        self.host_profile: str | None = None
        self.goal_id: str | None = None
        self.authorization_payload: dict[str, Any] = {}
        self.plan_path = self.sign / "plan-bound.json"
        self.issues_path = self.sign / "issues.json"
        self.authorization_path = self.sign / "round-authorization.json"
        self.admit_path = self.sign / "admit.json"
        self.project_json = self.root / "project.json"
        self.revocations = self.runtime / "revocations.jsonl"

    # -- evidence -------------------------------------------------------------------------------------------

    def record(self, step: str, ok: bool, note: str, **extra: Any) -> None:
        row = {"step": step, "ok": bool(ok), "note": note, **extra}
        self.transcript.append(row)
        print(("PASS  " if ok else "FAIL  ") + step + " :: " + note)

    def require(self, step: str, condition: bool, note: str, **extra: Any) -> None:
        self.record(step, condition, note, **extra)
        if not condition:
            raise ChainError(f"{step}: {note}")

    # -- paths ----------------------------------------------------------------------------------------------

    @property
    def ledger_path(self) -> Path:
        assert self.goal_id, "the chain has no goal yet"
        return self.runtime / "goals" / self.goal_id / "goal.json"

    def ledger(self) -> Ledger:
        assert self.goal_id, "the chain has no goal yet"
        return Ledger.load(str(self.runtime), self.goal_id)

    def document(self) -> dict[str, Any]:
        return self.ledger().read()

    def approvals_dir(self) -> Path:
        return self.runtime / "goals" / str(self.goal_id) / "approvals"

    def spool_dir(self) -> Path:
        # A rig pointed at a real Host owns its spool explicitly: the Vendor polls
        # whatever directory its own source config names, so the two must be one path.
        if self.external_spool_dir:
            return Path(self.external_spool_dir)
        assert self.world is not None, "the host is not running"
        return Path(self.world.host.sources["local-operator"]["value"]["config"]["spoolDir"])

    def public_key_path(self) -> Path:
        return self.keys / "operator-public.pem"

    def private_key_path(self) -> Path:
        return self.keys / "operator-private.pem"

    # -- environment ----------------------------------------------------------------------------------------

    def env(self) -> dict[str, str]:
        """The child environment: the isolated control root, the gh stub, no key paths.

        ``PROJECT_CONTROL_CODE_ROOT`` is load-bearing: the operator's shell exports the
        real control repository, and inheriting it would send every command at the real
        PROJECTS.md. The operator private key is deliberately NOT exported and NOT inside
        the runtime tree, because ``goal run`` refuses to start when it can reach it
        (``key_reachability``).
        """
        env = dict(os.environ)
        env["PATH"] = str(self.bin) + os.pathsep + env.get("PATH", "")
        env["PROJECT_CONTROL_CODE_ROOT"] = str(self.control)
        # A rig goal really is `real-act` and its client really is `PanelHost`, so GS-11's
        # environment admission applies to it too. The rig does not get to declare what is
        # accepted: with no judgement it is judged against the single accepted row, which
        # is what a real run is. `"superseded"` asks for the historical row instead, and
        # the admission then refuses this machine — that is the red half of the acceptance
        # evidence, not a way to make anything pass.
        env.pop("DSH_ACCEPTANCE_BUNDLE", None)
        env.pop("DSH_CLI", None)
        env.pop("DSH_ACCEPTANCE_CANDIDATE", None)
        env.pop("DSH_ACCEPTANCE_PIN_ROW", None)
        # N3: the fixture declaration is only for the IN-PROCESS panel. A rig that booted a
        # real managed Host (external App process serving `external_panel_url`) instead names
        # that Host's profile, and the admission walks the OS chain against the port owner —
        # the declaration is then CHECKED against the process argv, never trusted.
        if self.host_profile:
            env.pop("DSH_FIXTURE_PANEL", None)
            env["DSH_HOST_PROFILE"] = str(self.host_profile)
        elif self.external_panel_url:
            # An external URL but no named profile: the rig is pointing at a process it
            # cannot identify. The admission must refuse, and the rig must not pre-clear it
            # by leaking a fixture declaration inherited from the parent environment.
            env.pop("DSH_FIXTURE_PANEL", None)
            env.pop("DSH_HOST_PROFILE", None)
        else:
            env["DSH_FIXTURE_PANEL"] = "1"
        # The machine the rig rehearses against is the FROZEN ACCEPTANCE COPY, declared by
        # path (never inferred). The installed App lost its app.asar to the Nov 22 purge
        # (ENVIRONMENT-PINS §5), so /Applications no longer measures up; the copy is the
        # environment under test and the admission measures it on every tick.
        if FROZEN_COPY.is_dir():
            env["DSH_ACCEPTANCE_BUNDLE"] = str(FROZEN_COPY)
        if self.admission_bundle:
            env["DSH_ACCEPTANCE_BUNDLE"] = str(self.admission_bundle)
        for name in list(env):
            if name.startswith("GOAL_") or name.startswith("DSH_WRITE_GATE"):
                env.pop(name, None)
        return env

    def cli(self, *argv: str, expect: int | None = 0, timeout: float = 300.0) -> dict[str, Any]:
        """Run ``goal.py`` as a subprocess -- the real entry point, never a library call."""
        command = [sys.executable, str(self.cli_path), *argv]
        proc = subprocess.run(command, capture_output=True, text=True, env=self.env(),
                              cwd=str(ROOT), timeout=timeout)
        stdout = proc.stdout.strip()
        payload: dict[str, Any] = {}
        if stdout.startswith("{"):
            payload = json.loads(stdout)
        result = {"argv": argv, "rc": proc.returncode, "stdout": stdout,
                  "stderr": proc.stderr.strip(), "payload": payload}
        if expect is not None and proc.returncode != expect:
            raise ChainError(
                f"goal.py {' '.join(argv)} exited {proc.returncode}, expected {expect}\n"
                f"stdout: {stdout[-2000:]}\nstderr: {proc.stderr[-2000:]}")
        return result

    def tool(self, argv: list[str], *, timeout: float = 300.0) -> subprocess.CompletedProcess:
        return subprocess.run(argv, capture_output=True, text=True, env=self.env(),
                              cwd=str(ROOT), timeout=timeout)

    # -- prepare --------------------------------------------------------------------------------------------

    def prepare(self) -> None:
        """Build the isolated world: control copy, pilot copy, keys, scope, plan, gh stub."""
        # The public release does not carry the private acceptance fixtures (the pilot
        # repository and the frozen r5 plan are operator-local). A missing fixture is not
        # a failure of the coordinator: it means this checkout cannot run the acceptance
        # rig, so the rig says so and skips instead of erroring on a path that was
        # scrubbed on purpose.
        if not PILOT_REPO.is_dir():
            raise unittest.SkipTest(
                f"acceptance rig needs the private pilot repository at {PILOT_REPO}; "
                f"this checkout does not carry it (public release)")
        if not FROZEN_PLAN.is_file():
            raise unittest.SkipTest(
                f"acceptance rig needs the frozen r5 plan at {FROZEN_PLAN}; "
                f"this checkout does not carry it (public release)")
        if self.root.exists():
            # Boundary (security review F-13, §3 of the final round): a rig may only wipe a
            # real directory that is clearly a scratch root — never the workspace, the repo,
            # the home directory, or an empty-name path. A mis-built `root` must raise here,
            # not recurse into an operator tree.
            resolved = self.root.resolve()
            forbidden = {Path("/").resolve(), Path.home().resolve(), ROOT.resolve(),
                         ROOT.parent.resolve()}
            if resolved in forbidden or resolved.parent == resolved:
                raise ChainError(f"refusing to wipe {resolved}: not a scratch directory")
            if not resolved.is_dir():
                raise ChainError(f"refusing to wipe {resolved}: not a directory")
            shutil.rmtree(resolved)
        for path in (self.runtime, self.world_root, self.keys, self.bin, self.sign, self.evidence):
            path.mkdir(parents=True, exist_ok=True)
        # `.git` is kept on purpose: the control copy must look like a control
        # repository to the Portfolio CLI, which validates the candidate by reading its
        # Git root. Nothing is ever committed in the copy.
        shutil.copytree(ROOT, self.control,
                        ignore=shutil.ignore_patterns("tmp", "work", "__pycache__"))
        self._activate_project()
        self._copy_pilot()
        self._write_gh_stub()
        self._write_scope()
        self._write_keys()
        self._write_plan_bindings()
        self._write_project_record()
        self.write_empty_store()
        self.record("00 isolated world", True,
                    "control copy (B flipped ACTIVE in the COPY only), pilot repo copied at "
                    "its baseline, an empty Store (its silence is authoritative), no gate "
                    "domain, no worker")

    def _activate_project(self) -> None:
        projects = self.control / "PROJECTS.md"
        text = projects.read_text(encoding="utf-8")
        marker = f"| {PROJECT} | WAITING |"
        if marker not in text:
            raise ChainError("the isolated control copy does not have B WAITING; the "
                             "chain cannot make it ACTIVE without knowing the row shape")
        projects.write_text(text.replace(marker, f"| {PROJECT} | ACTIVE |", 1), encoding="utf-8")
        record_path = self.control / "projects" / f"{PROJECT}.md"
        body = record_path.read_text(encoding="utf-8")
        record_path.write_text(body.replace(str(PILOT_REPO), str(self.repo), 1), encoding="utf-8")

    def _copy_pilot(self) -> None:
        shutil.copytree(PILOT_REPO, self.repo, symlinks=True)

    def _write_gh_stub(self) -> None:
        """A read-only ``gh`` at the process boundary: no network, no real Issue/PR.

        It answers from the isolated world's own state, so the coordinator's real
        ``CliGitHub`` reads exactly what the fixture Vendor issued. Nothing is mocked
        inside the coordinator: this is the same stub-the-remote boundary the R5 chain
        used, extended to the five queries the execution path asks.
        """
        self.bin.mkdir(exist_ok=True)
        gh = self.bin / "gh"
        view_path = str(self.root / "github-view.json")
        issues_path = str(self.root / "issues-view.json")
        gh.write_text(f"""#!{sys.executable}
import json, sys
argv = sys.argv[1:]
view_path, issues_path = {view_path!r}, {issues_path!r}
try:
    view = json.load(open(view_path, encoding="utf-8"))
except OSError:
    view = {{}}
issues = view.get("issues")
if issues is None:
    try:
        issues = json.load(open(issues_path, encoding="utf-8"))
    except OSError:
        issues = []


def dump(payload):
    print(json.dumps(payload)); sys.exit(0)


def fail():
    sys.stderr.write("stub gh: unsupported " + " ".join(argv) + chr(10)); sys.exit(1)


if not argv:
    fail()
if argv[0] == "api" and len(argv) > 1:
    path = argv[1]
    if path.endswith("/check-runs") and "/commits/" in path:
        sha = path.split("/commits/", 1)[1].rsplit("/check-runs", 1)[0]
        dump({{"check_runs": (view.get("checks") or {{}}).get(sha, [])}})
    if path.endswith("/reviews") and "/pulls/" in path:
        pr = int(path.split("/pulls/", 1)[1].rsplit("/reviews", 1)[0])
        dump((view.get("reviews") or {{}}).get(str(pr), []))
    if "/issues/" in path:
        number = int(path.rsplit("/", 1)[-1])
        for row in issues:
            if int(row["number"]) == number:
                dump({{"number": number, "title": row["title"], "body": row.get("body") or "",
                       "state": row["state"], "user": {{"login": row["author"]}},
                       "html_url": "https://github.com/{REPOSITORY}/issues/" + str(number)}})
        fail()
    if path.startswith("repos/") and "/commits/" in path:
        dump({{"sha": "{BASELINE}"}})
    if path.startswith("repos/") and path.count("/") == 2:
        dump({{"id": {REPOSITORY_ID}, "full_name": "{REPOSITORY}"}})
    fail()
if argv[0] == "pr" and len(argv) > 2:
    pulls = list((view.get("pulls") or {{}}).items())
    rows = [row for _num, row in pulls]
    if argv[1] == "view":
        for row in rows:
            if int(row["number"]) == int(argv[2]):
                dump(row)
        fail()
    if argv[1] == "list":
        branch = argv[argv.index("--head") + 1] if "--head" in argv else None
        dump([row for row in rows if branch is None or row["headRefName"] == branch])
    fail()
fail()
""", encoding="utf-8")
        gh.chmod(0o755)

    def sync_github_view(self) -> None:
        """Publish the isolated Vendor's GitHub facts for the stub to answer from."""
        assert self.world is not None
        github = self.world.github
        issues = [{"number": number, "title": row["title"], "body": row.get("body") or "",
                   "state": row.get("state") or "OPEN", "author": row.get("author") or AGENT_LOGIN}
                  for number, row in sorted(github.issues.items())]
        pulls = {}
        for number, row in sorted(github.pulls.items()):
            merged = bool(row.get("merged"))
            pulls[str(number)] = {
                "number": number, "url": row["url"],
                "state": "MERGED" if merged else str(row.get("state") or "OPEN").upper(),
                "headRefName": row["headRefName"], "headRefOid": row["headRefOid"],
                "baseRefName": row["baseRefName"],
                "closingIssuesReferences": list(row.get("closingIssuesReferences") or []),
                "mergeCommit": {"oid": row["merge_commit"]} if row.get("merge_commit") else None,
                "mergedAt": "merged" if merged else None,
            }
        checks = {sha: [{"id": index, **row} for index, row in enumerate(rows)]
                  for sha, rows in github.checks.items()}
        reviews = {str(pr): [{"id": row["id"], "state": row["state"],
                              "user": {"login": row.get("author")},
                              "commit_id": row.get("commit_id"),
                              "submitted_at": row.get("submitted_at")}
                             for row in rows]
                   for pr, rows in github.review_rows.items()}
        (self.root / "github-view.json").write_text(
            json.dumps({"issues": issues, "pulls": pulls, "checks": checks,
                        "reviews": reviews}, indent=2) + "\n", encoding="utf-8")

    def _write_scope(self) -> None:
        """A round scope this round authored -- never the revoked round's text."""
        scope = {
            "version": 1,
            "level": 0,
            "mode": "READ_ONLY",
            "description": (
                "M4-C1-R6 isolated verification scope. This round is development only: it "
                "does not authorize a pilot, and the write lane exists only through the "
                "signed round authorization minted inside the isolated runtime below."),
            "authorization": {
                "reference": "M4-C1-R6 operator approval: minimal fix + isolated verification only",
                "read_scope": "THE_TWO_ENTRIES_BELOW",
                "write_scope": "REPO_B_ONLY_VIA_THE_ISOLATED_ROUND_AUTHORIZATION",
                "human_approval_required_for": [
                    "GitHub Issue or PR creation",
                    "Ticket dispatch",
                    "merge or push",
                    "adding a third repository",
                    "expanding a task across repositories",
                ],
            },
            "actions": {"read": "allow", "write": "deny", "pr": "deny", "merge": "deny",
                        "memory_write": "deny"},
            "entries": [
                {"project_id": PROJECT, "repository": REPOSITORY, "portfolio_source": "portfolio",
                 "source_read": "FULL", "sensitivity": "SYNTHETIC",
                 "purpose": "The single repository this isolated round may write, and only "
                            "with the signed round authorization plus one live per-Issue approval."},
                {"project_id": "example-pilot", "repository": OTHER_REPOSITORY,
                 "portfolio_source": "pilot-fixture", "source_read": "FULL",
                 "sensitivity": "SYNTHETIC",
                 "purpose": "Synthetic read-only sibling that preserves the two-entry M4-B "
                            "scope shape; this round writes nothing here."},
            ],
        }
        (self.root / "scope.json").write_text(json.dumps(scope, indent=2) + "\n", encoding="utf-8")

    def _write_keys(self) -> None:
        self.cli("keygen", "--private-key", str(self.private_key_path()),
                 "--public-key", str(self.public_key_path()))
        # The private key lives beside the runtime, never inside it: `goal run` refuses to
        # start when a key it can reach is on disk in the runtime tree.
        self.record("01 keys", True, "real `goal keygen` CLI; private key outside the runtime tree")

    def _write_plan_bindings(self) -> None:
        """Bind the plan's two Issues to the bytes those Issues carry in the fixture GitHub.

        The text is defined here and hashed here, so adoption has something real to
        compare: the plan freezes the hash, the Issue carries the body, and ``authorize``
        re-reads the Issue rather than trusting either copy.
        """
        plan = json.loads(FROZEN_PLAN.read_text(encoding="utf-8"))
        from goal_coordinator.goal import _issue_body  # noqa: PLC0415 - test-time import

        rows = []
        bodies: dict[str, str] = {}
        for issue in plan["issues"]:
            key = str(issue["id"])
            number = ISSUE_NUMBERS[key]
            # A rig that talks to a real Vendor must freeze the bodies the live Issues
            # actually carry: the Vendor re-reads them and refuses a mismatch.
            body = self.issue_bodies.get(number) or _issue_body(issue)
            bodies[key] = body
            issue["existing_issue"] = {"number": number, "title": issue["title"],
                                       "body_sha256": sha256_text(body), "author": AGENT_LOGIN}
            rows.append({"number": number, "title": issue["title"], "body": body,
                         "author": AGENT_LOGIN, "state": "OPEN",
                         "url": f"https://github.com/{REPOSITORY}/issues/{number}"})
        self.bodies = bodies
        self.plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
        self.issues_path.write_text(
            json.dumps({"repository": REPOSITORY, "issues": rows}, indent=2) + "\n", encoding="utf-8")
        (self.root / "issues-view.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")

    def _write_project_record(self) -> None:
        proc = self.tool([str(PORTFOLIO), "project", PROJECT, "--format", "json",
                          "--environment", ENVIRONMENT, "--control-repo", str(self.control)])
        if proc.returncode != 0:
            raise ChainError(f"the Portfolio CLI could not read {PROJECT}:\n{proc.stderr[-2000:]}")
        self.project_json.write_text(proc.stdout, encoding="utf-8")

    # -- the real lane: authorization, admit, init, authorize -------------------------------------------------

    def mint_authorization(self) -> Path:
        """One signed goal authorization (M3): the plan, the manifest and the bounds."""
        from goal_coordinator import goal_authorization as ga, plan as plan_mod, signing  # noqa: PLC0415

        preview = plan_mod.preview(self.plan_path)
        plan = json.loads(self.plan_path.read_text(encoding="utf-8"))
        issues = []
        numbers = {}
        for entry in plan.get("issues") or []:
            key = str(entry.get("id"))
            binding = entry.get("existing_issue") or {}
            body = (self.bodies or {}).get(key, "")
            issues.append({"key": key, "title_sha256": sha256_text(str(entry.get("title") or "")),
                           "body_sha256": sha256_text(body),
                           "blocked_by": [str(item) for item in entry.get("blocked_by") or []],
                           "files": [str(item) for item in entry.get("files") or []]})
            if binding.get("number"):
                numbers[key] = int(binding["number"])
        # The ledger's order is the plan's *execution* order (dependencies first), not
        # the declaration order in the file, so the signed manifest must use the same
        # topological walk init will compute.
        manifest = ga.manifest_of(
            execution_order=_execution_order(plan["issues"]),
            issues=issues, dependency_semantics=str(preview["dependency_semantics"]),
            merge_method=("none" if str(preview["dependency_semantics"]) == "logical"
                          else "merge-commit"),
        )
        now = _utcnow()
        payload = ga.build_authorization(
            authorization_id=_uuid(),
            nonce=os.urandom(16).hex(),
            operator=OPERATOR,
            goal_text_sha256=sha256_text(preview["goal"]),
            plan_sha256=preview["sha256"],
            boundary_sha256=preview["boundary"]["sha256"],
            manifest_sha256=ga.manifest_sha256(manifest),
            repository=REPOSITORY, repository_id=REPOSITORY_ID,
            project_id=PROJECT, environment=ENVIRONMENT,
            execution_order=manifest["execution_order"], issue_numbers=numbers,
            bounds={"max_tickets": 2, "max_writers": 1, "max_prs": 2,
                    "per_ticket_deadline_min": 45, "max_wall_clock_min": 120,
                    "approval_ttl_seconds": 900,
                    "dependency_semantics": manifest["dependency_semantics"],
                    "merge_method": manifest["merge_method"]},
            issued_at=_stamp(now), expires_at=_stamp(now + _minutes(115)),
            execution_deadline_at=_stamp(now + _minutes(120)),
            actions={"issue_create": True},
        )
        self.authorization_payload = payload
        if self.legacy_round:
            legacy = {
                "kind": "m4-c1-round-authorization", "version": 1,
                "scope": "round-scoped-pilot-execution",
                "authorization_id": payload["authorization_id"], "nonce": payload["nonce"],
                "operator": OPERATOR, "goal_text_sha256": payload["goal_text_sha256"],
                "plan_sha256": payload["plan_sha256"],
                "boundary_sha256": payload["boundary_sha256"],
                "repository": REPOSITORY, "repository_id": REPOSITORY_ID,
                "project_id": PROJECT, "environment": ENVIRONMENT, "max_tickets": 2,
                "actions": {"branch_push": True, "issue_create": True, "memory_write": False,
                            "merge": False, "pr_create": True, "third_issue": False,
                            "third_repo": False, "unattended": False},
                "issued_at": payload["issued_at"], "expires_at": payload["expires_at"],
            }
            signed = signing.sign_round_authorization(legacy, self.private_key_path())
            self.authorization_path.write_text(json.dumps(signed, indent=2) + "\n",
                                              encoding="utf-8")
            self.require("02 round authorization (frozen-CLI comparison)", True,
                         "a legacy round-shaped artifact, minted only so the frozen 080aa70 "
                         "CLI can be driven on the same input; production cannot mint one",
                         authorization_id=legacy["authorization_id"])
            self.authorization_payload = legacy
            return self.authorization_path
        signed = signing.sign_goal_authorization(payload, self.private_key_path())
        self.authorization_path.write_text(json.dumps(signed, indent=2) + "\n", encoding="utf-8")
        verdict = ga.verify_goal_authorization(
            signed, public_key_text=self.public_key_text(),
            expected={"repository": REPOSITORY, "repository_id": REPOSITORY_ID,
                      "project_id": PROJECT, "environment": ENVIRONMENT,
                      "goal_text_sha256": payload["goal_text_sha256"],
                      "plan_sha256": payload["plan_sha256"],
                      "boundary_sha256": payload["boundary_sha256"]},
            manifest=manifest)
        self.require("02 goal authorization", bool(verdict["ok"]),
                     "a real signed m4-c1-goal-authorization verifies against the plan, the "
                     "manifest and the live Portfolio facts" if verdict["ok"]
                     else f"reasons: {verdict['reasons']}",
                     authorization_id=payload["authorization_id"],
                     goal_id=ga.goal_id_for(payload))
        return self.authorization_path

    def public_key_text(self) -> str:
        return self.public_key_path().read_text(encoding="utf-8")

    def admit(self) -> dict[str, Any]:
        """The real coordination gate, with the real signed authorization."""
        proc = self.tool([
            sys.executable, str(COORDINATION), "admit",
            "--repository", REPOSITORY, "--project", PROJECT, "--action", "write",
            "--gh", str(self.bin / "gh"), "--scope", str(self.root / "scope.json"),
            "--code-root", str(self.control), "--environment", ENVIRONMENT,
            "--authorization", str(self.authorization_path),
            "--public-key", str(self.public_key_path()),
            "--revocations", str(self.revocations),
            # M3-T1 D-3: a legacy round artifact verifies for audit only. This chain exists to
            # drive the FROZEN 080aa70 CLI on the same input, so it asks for the retired lane
            # explicitly; production keeps it off and the lane can never start a Goal.
            *(["--legacy-round-lane"] if self.legacy_round else []),
        ])
        payload = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {}
        self.require("03 coordination admit", proc.returncode == 0 and payload.get("allowed") is True,
                     f"rc={proc.returncode} allowed={payload.get('allowed')} "
                     f"writes_authorized={payload.get('writes_authorized')} "
                     f"tickets_created={payload.get('tickets_created')} "
                     f"workers_started={payload.get('workers_started')} "
                     f"reasons={payload.get('reasons')}",
                     reasons=payload.get("reasons"), stdout=proc.stdout[-2000:],
                     stderr=proc.stderr[-2000:])
        self.admit_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return payload

    def init(self) -> dict[str, Any]:
        result = self.cli(
            "init", "--runtime", str(self.runtime), "--plan", str(self.plan_path),
            "--project-json", str(self.project_json), "--repo-path", str(self.repo),
            "--existing-issues", str(self.issues_path), "--admission", "real-act",
            "--admission-json", str(self.admit_path), "--public-key", str(self.public_key_path()))
        payload = result["payload"]
        self.goal_id = payload.get("goal_id")
        self.require("04 goal init", bool(self.goal_id) and payload.get("state") == states.PLANNED,
                     f"real CLI init consumed the admission; goal {self.goal_id} is PLANNED",
                     state=payload.get("state"), order=payload.get("execution_order"))
        return payload

    def authorize(self) -> dict[str, Any]:
        # `authorize` is a panel command in production: it freezes the live settings
        # snapshot the Runner later compares against, so it takes the same wiring.
        result = self.cli("authorize", *self.goal_args(
            "--issues-json", str(self.issues_path),
            "--private-key", str(self.private_key_path())))
        payload = result["payload"]
        self.require("05 goal authorize", payload.get("state") == states.AUTHORIZED,
                     "the real CLI verified the signed goal authorization and issued the first T1 approval",
                     state=payload.get("state"))
        return payload

    # -- the isolated host, over real HTTP --------------------------------------------------------------------

    def start_host(self) -> None:
        """Stand up the isolated panel and the Local Operator poll behind a real socket."""
        self.world = World(root=self.world_root, repository=REPOSITORY, agent_login=AGENT_LOGIN,
                           operator=OPERATOR)
        config = self.world.host.sources["local-operator"]["value"]["config"]
        # The host must trust the *operator's* key -- the one `goal keygen` made and the
        # one the CLI signs with -- not the fixture world's own throwaway pair.
        config["publicKey"] = public_key_pem(self.public_key_path())
        config["operator"] = OPERATOR
        self.world.host.save()
        self._seed_github_issues()
        self.sync_github_view()
        self.loop = HostLoop(self.world, interval=0.2)
        self.loop.start()
        self.bridge = PanelBridge(self.world.host)
        self.bridge.start()
        self.record("06 isolated host", True,
                    f"FixtureHost serving the panel's routes over HTTP at {self.bridge.url}; "
                    "the Local Operator poll runs in-process; no Worker is started",
                    url=self.bridge.url)

    def _seed_github_issues(self) -> None:
        """Put the two Issues #3/#4 in the fixture GitHub, with the bytes the plan froze.

        These are the real Vendor GitHub's read path: `authorize` re-reads each adopted
        Issue, and the Local Operator checks the author, state, title hash and body hash
        of the Issue the approval names. Nothing is created for real.
        """
        assert self.world is not None
        rows = json.loads((self.root / "issues-view.json").read_text(encoding="utf-8"))
        self.world.github.next_issue = min(int(row["number"]) for row in rows)
        for row in sorted(rows, key=lambda item: int(item["number"])):
            self.world.github.create_issue(title=row["title"], body=row["body"],
                                           author=row["author"])
        self.world.snapshot()

    def stop_host(self) -> None:
        if self.bridge is not None:
            self.bridge.stop()
            self.bridge = None
        if self.loop is not None:
            self.loop.stop()
            self.loop = None

    def panel_url(self) -> str:
        # A rig may point the CLI at a real, separately started Host instead of the
        # in-process bridge (M3's authorization → real consumption chain does).
        if self.external_panel_url:
            return self.external_panel_url
        assert self.bridge is not None, "the isolated host is not running"
        return self.bridge.url

    def write_store_export(self) -> Path:
        """Write this rig's Store as a *real* SQLite store, not a JSON copy.

        The coordinator reads the Store itself (``file:...?mode=ro``), and it must be
        able to trust that store's *silence* — "no consumption record" is how a stop
        proves an approval was not consumed. A copy cannot be trusted about silence
        (M4 A-1/A-8), so this rig supplies the production shape: a ``kv`` table with the
        same key/value convention the Vendor uses.
        """
        assert self.world is not None
        path = self.root / "store.sqlite"
        converted: dict[str, Any] = {}
        for key, value in self.world.operator_store.kv.items():
            # The fixture Store names the consumed-Issue record ``<repo>#<n>``; the real
            # Store names the raw table key ``local-operator-issue:<repo>#<n>``, which is
            # what ``ReadOnlyTrust.issue_authorised`` reads (see the same convention in
            # tests/test_e2e.py). Translate here, at the export boundary.
            if key.startswith(f"{REPOSITORY}#"):
                converted[f"local-operator-issue:{key}"] = value
            converted[key] = value
        if path.exists():
            path.unlink()
        connection = sqlite3.connect(str(path))
        try:
            connection.execute("create table if not exists kv (key text primary key, value text not null)")
            connection.executemany(
                "insert or replace into kv (key, value) values (?, ?)",
                [(str(key), json.dumps(value)) for key, value in converted.items()])
            connection.commit()
        finally:
            connection.close()
        return path

    def store_export_path(self) -> Path:
        return self.root / "store.sqlite"

    def write_empty_store(self) -> Path:
        """Create this rig's Store with no records, before the fixture world exists.

        The coordinator refuses to trust silence it cannot attribute (M4 A-1), so the
        Store has to exist from the first command, not appear after the first dispatch.
        An empty Store here is the *truth* of an isolated world: nothing has been
        consumed yet.
        """
        path = self.store_export_path()
        if path.exists():
            return path
        connection = sqlite3.connect(str(path))
        try:
            connection.execute("create table if not exists kv (key text primary key, value text not null)")
            connection.commit()
        finally:
            connection.close()
        return path

    def goal_args(self, *extra: str) -> list[str]:
        """The panel-mode wiring every command needs, spelled out exactly as production does."""
        args = ["--runtime", str(self.runtime), "--goal", str(self.goal_id),
                "--host", "panel", "--panel-url", self.panel_url(),
                "--repository", REPOSITORY, "--operator", OPERATOR,
                "--agent-login", AGENT_LOGIN,
                "--public-key", str(self.public_key_path()),
                "--spool-dir", str(self.spool_dir()),
                "--held-dir", str(self.approvals_dir()),
                "--quarantine-dir", str(self.runtime / "goals" / str(self.goal_id) / "quarantine"),
                "--gate-state-dir", str(self.root / "write-gate")]
        store = self.store_export_path()
        if store.exists():
            args += ["--store-export", str(store)]
        return args + list(extra)

    def run_once(self, *extra: str, expect: int | None = 0, timeout: float = 120.0) -> dict[str, Any]:
        """The command that failed in round 2, run for real."""
        return self.cli("run", *self.goal_args("--base", str(self.repo), "--once",
                                               "--dispatch-timeout", "20",
                                               "--gh", str(self.bin / "gh"), *extra),
                        expect=expect, timeout=timeout)

    def status(self, *extra: str) -> dict[str, Any]:
        return self.cli("status", *self.goal_args(*extra))

    # -- the whole positive lane, in the order production uses it --------------------------------------------

    def bootstrap(self) -> "IsolatedChain":
        """Run every step the round-2 pilot ran, up to (not including) the tick."""
        self.prepare()
        self.mint_authorization()
        self.admit()
        self.init()
        # The panel is up for `authorize` too: production authorizes against a live host,
        # and the settings snapshot authorize freezes is what the Runner later diffs.
        self.start_host()
        self.authorize()
        return self

    def first_tick(self, **kwargs: Any) -> dict[str, Any]:
        """`goal run` once, and hand back the decision the tick actually reached."""
        result = self.run_once(**kwargs)
        ticks = result["payload"].get("ticks") or []
        tick = ticks[0] if ticks else {}
        document = self.document()
        key = document["order"][0]
        ticket = document["tickets"][key]
        state = _execution_state(document, key)
        evidence = {"rc": result["rc"], "state": document["state"],
                    "reason": document["state_reason"], "tick": tick,
                    "ticket": {"key": document["order"][0], "execution": state,
                               "ticket_id": ticket.get("ticket_id"),
                               "branch": ticket.get("branch")},
                    "counters": document["counters"]}
        self.record("07 first tick", state == "DISPATCHED",
                    f"the tick reached {evidence['state']} and dispatched {evidence['ticket']['key']} "
                    f"as Ticket {ticket.get('ticket_id')} on {ticket.get('branch')}",
                    tick=jsonable(tick), counters=jsonable(document["counters"]))
        return evidence

    # -- convenience for the negative controls ---------------------------------------------------------------

    def rewrite_authorization(self, *, repository: str | None = None,
                              drop: bool = False) -> dict[str, Any]:
        """Record a really signed goal authorization that names another repository.

        The event is real, so the chain still verifies: this is not a corrupt ledger,
        it is an authorized-looking ledger whose *signature* names the wrong repository
        (or names none). The Runner must refuse it on its own, which is the second
        layer M3 has to keep after deleting the envelope.
        """
        from goal_coordinator import signing  # noqa: PLC0415
        ledger = self.ledger()
        document = ledger.read()
        payload = json.loads(json.dumps(document["goal_authorization"]["document"]))
        payload.pop("signature", None)
        if drop:
            payload.pop("repository", None)
        if repository is not None:
            payload["repository"] = repository
        signed = signing.sign_goal_authorization(payload, self.private_key_path())

        # The hashes the ledger records must follow the object it now holds, otherwise
        # the admission re-verification fires first and the case never reaches the
        # Runner. Refreshing them keeps the production hash guard intact (it still
        # refuses an object whose bytes disagree with the recorded hash) while making
        # this a *consistently recorded* forgery — exactly what the Runner's own check
        # has to catch.
        from goal_coordinator import goal_authorization as ga  # noqa: PLC0415
        digest = ga.authorization_sha256(signed)

        def mutate(target: dict[str, Any]) -> None:
            target["goal_authorization"]["document"] = signed
            target["goal_authorization"]["authorization_sha256"] = digest
            evidence = (target.get("admission") or {}).get("evidence") or {}
            evidence["authorization"] = signed
            evidence["admission_sha256"] = digest
            if isinstance(evidence.get("provenance"), dict):
                evidence["provenance"]["admission_sha256"] = digest
            target["admission"]["evidence"] = evidence

        ledger.update(mutate, kind="goal_authorization_r6_negative",
                      data={"note": "r6 negative control", "authorization_sha256": digest})
        return signed

    def rewrite_goal_repository(self, value: Any) -> None:
        """Null the repository the Ledger schema requires, or point it at another goal."""
        ledger = self.ledger()

        def mutate(target: dict[str, Any]) -> None:
            target["goal"]["repository"] = value

        ledger.update(mutate, kind="goal_repository_r6_negative")


class PanelBridge:
    """The panel's HTTP contract in front of ``FixtureHost``.

    ``PanelHost`` is the production client: it speaks HTTP to the Vendor host with the
    ``x-orchestrator-request`` header, treats a 409 as a stale revision and any other
    error as drift. Pointing it at this bridge means the *only* substituted thing on that
    hop is the host implementation itself -- the client, the retry, the CAS and the
    refusal semantics all stay production code.
    """

    def __init__(self, host: Any) -> None:
        self.host = host
        self.lock = threading.Lock()
        # Every request the production client made, in order: the evidence that the panel
        # hop really went over HTTP and which routes the coordinator used.
        self.log: list[tuple[str, str]] = []
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        assert self.server is not None, "the bridge is not running"
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def start(self) -> None:
        bridge = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *_args: Any) -> None:  # keep the test output clean
                return

            def _send(self, status: int, payload: Any) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _body(self) -> dict[str, Any]:
                length = int(self.headers.get("content-length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                try:
                    return json.loads(raw or b"{}")
                except ValueError:
                    return {}

            def _guard(self) -> bool:
                if self.headers.get("x-orchestrator-request") != "1":
                    self._send(400, {"error": "missing x-orchestrator-request"})
                    return False
                return True

            def _call(self, how, *args: Any, **kwargs: Any) -> None:
                try:
                    with bridge.lock:
                        self._send(200, how(*args, **kwargs))
                except FixtureError as error:
                    stale = "changed" in str(error).lower() or "revision" in str(error).lower()
                    self._send(409 if stale else 400, {"error": str(error)})

            def do_GET(self) -> None:  # noqa: N802
                bridge.log.append(("GET", self.path))
                if not self._guard():
                    return
                parsed = urlparse(self.path)
                path = parsed.path
                if path == "/settings":
                    return self._call(bridge.host.get_settings)
                if path == "/state":
                    return self._call(bridge.host.get_state)
                if path == "/tickets":
                    state = parse_qs(parsed.query).get("state", [None])[0]
                    return self._call(bridge.host.list_tickets, state=state)
                if path.startswith("/tickets/"):
                    return self._call(bridge.host.get_ticket, unquote(path.split("/", 2)[2]))
                self._send(404, {"error": f"no route {path}"})

            def do_PUT(self) -> None:  # noqa: N802
                bridge.log.append(("PUT", self.path))
                if not self._guard():
                    return
                path = urlparse(self.path).path
                if path.startswith("/settings/"):
                    block = unquote(path.split("/", 2)[2])
                    body = self._body()
                    return self._call(bridge.host.put_block, block, body.get("value"),
                                      body.get("revision"))
                self._send(404, {"error": f"no route {path}"})

            def do_POST(self) -> None:  # noqa: N802
                bridge.log.append(("POST", self.path))
                if not self._guard():
                    return
                path = urlparse(self.path).path
                body = self._body()
                if path == "/executor/pause":
                    return self._call(bridge.host.pause, bool(body.get("paused")))
                if path.startswith("/tickets/"):
                    parts = path.split("/")
                    if len(parts) == 4 and parts[3] == "stop":
                        return self._call(bridge.host.stop_ticket, unquote(parts[2]))
                    if len(parts) == 4 and parts[3] == "retry":
                        return self._call(bridge.host.retry_ticket, unquote(parts[2]))
                self._send(404, {"error": f"no route {path}"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True,
                                       name="r6-panel-bridge")
        self.thread.start()
        while self.server.server_address is None:  # pragma: no cover - bind is synchronous
            time.sleep(0.01)

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


# -- small helpers ------------------------------------------------------------------------------------------


def _utcnow():
    from datetime import datetime, timezone  # noqa: PLC0415
    return datetime.now(timezone.utc)


def _minutes(count: int):
    from datetime import timedelta  # noqa: PLC0415
    return timedelta(minutes=count)


def _stamp(value) -> str:
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _uuid() -> str:
    import uuid  # noqa: PLC0415
    return str(uuid.uuid4())


def _execution_order(issues: list[dict[str, Any]]) -> list[str]:
    """Dependency-first order over the plan's issues, stable on declaration order."""
    pending = [str(item["id"]) for item in issues]
    blocked = {str(item["id"]): [str(entry) for entry in item.get("blocked_by") or []]
               for item in issues}
    ordered: list[str] = []
    while pending:
        ready = [key for key in pending
                 if all(dep in ordered for dep in blocked.get(key, []) if dep in blocked)]
        if not ready:
            raise ChainError(f"the plan's dependencies are cyclic: {pending}")
        for key in ready:
            ordered.append(key)
            pending.remove(key)
    return ordered


def _execution_state(document: dict, key: str) -> str:
    """The derived execution state, the same rule `harness.execution_state` uses."""
    record = (document.get("tickets") or {}).get(key) or {}
    decided = (document.get("predicates") or {}).get(key) or {}
    if decided.get("ok") or key in (document.get("accepts") or {}):
        return "ACCEPTED"
    if record.get("ticket_id"):
        return "DISPATCHED"
    if record.get("dispatch"):
        return "DISPATCH_REQUESTED"
    return "PLANNED"


def jsonable(value: Any) -> Any:
    """JSON round-trip so a transcript row can be written without custom encoders."""
    return json.loads(json.dumps(value, default=str))


def drift_paths(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """The allowlist check, run from the test side to prove nothing else was written."""
    return settings_drift(before, after)