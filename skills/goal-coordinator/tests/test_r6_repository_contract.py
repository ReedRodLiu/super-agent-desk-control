"""R6: the repository contract, proven through the real CLI.

Round 2's pilot stopped at step 8. Every step before it had succeeded — signed round
authorization, real coordination admit, real ``goal init``, real ``goal authorize`` —
and then:

    {"detail": "--repository example-org/example-pilot-b is not this goal's
     repository (None)", "ok": false, "reason": "SCOPE_VIOLATION"}

The scope guard read ``document["repository"]``, a top-level field the Ledger never
writes; the repository lives at ``document["goal"]["repository"]``. The Runner had the
same defect one layer down, where it passed that same ``None`` into the Envelope check
and the check then compared nothing at all.

These tests run ``skills/goal-coordinator/scripts/goal.py`` as a subprocess — the real
entry point, never an internal function — against an isolated control repository, an
isolated copy of the pilot checkout, an isolated runtime, throwaway keys, and a panel
host that answers over a real socket. Nothing here contacts GitHub, the real Store, the
real Vendor host, or starts a Worker.

What is real in this file: the CLI, argparse wiring, ``_trust_from_args``, the scope
guard, the signed round authorization and its verification, the admission overlay, the
Envelope signing and validation, the Ledger, the Runner and every tick decision.
What is substituted: the Vendor host's *implementation* (an HTTP bridge to the fixture
host the project already uses for its own end-to-end tests) and the Vendor's GitHub
(a stub answering the two read-only questions the chain asks). Both substitutions are
at the process boundary and are named in the transcripts.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness  # noqa: E402
import r6_harness as H  # noqa: E402

from goal_coordinator import states  # noqa: E402
from goal_coordinator import goal_authorization as GA  # noqa: E402
from goal_coordinator.ledger import Ledger  # noqa: E402
from goal_coordinator.signing import generate_keypair  # noqa: E402
from goal_coordinator.trust import read_store  # noqa: E402

R5_HEAD = "080aa70f25a11d86c419792ee9ee3dd355f9aacb"


# -- helpers ------------------------------------------------------------------------------------------------


def make_chain(tmp_path: Path, name: str = "chain", *, cli: Path | None = None) -> H.IsolatedChain:
    return H.IsolatedChain(tmp_path / name, cli=cli)


def cli(argv: list[str], *, env: dict[str, str] | None = None) -> dict:
    """Run the real CLI once, outside a chain, and hand back the parsed verdict."""
    import os

    child = dict(env or os.environ)
    child.pop("PROJECT_CONTROL_CODE_ROOT", None)
    proc = subprocess.run([sys.executable, str(H.CLI), *argv], capture_output=True,
                          text=True, env=child, cwd=str(H.ROOT), timeout=300)
    stdout = proc.stdout.strip()
    return {"rc": proc.returncode, "stdout": stdout, "stderr": proc.stderr.strip(),
            "payload": json.loads(stdout) if stdout.startswith("{") else {}}


def bare_goal(runtime: Path, *, repository=H.REPOSITORY, host_repository: str | None = None,
              goal_repository=H.REPOSITORY) -> str:
    """A Ledger written by the real constructor — the canonical shape, no admission.

    The scope guard runs before admission is re-verified and before the panel is
    contacted, so the guard's own behaviour is observable on a freshly created ledger.
    Tests that need the whole production chain use ``bootstrap()`` instead.
    """
    ledger = Ledger.create(runtime, goal_text="Add temperature display helpers",
                           project_id=H.PROJECT, repository=repository)
    goal_id = ledger.paths.root.name

    def mutate(target: dict) -> None:
        target["goal"]["repository"] = goal_repository
        if host_repository is not None:
            target["host"]["repository"] = host_repository

    if repository != goal_repository or host_repository is not None:
        ledger.update(mutate, kind="r6_guard_fixture")
    return goal_id


def guard_argv(runtime: Path, goal_id: str, keys: Path, *, repository: str) -> list[str]:
    """The panel wiring ``goal run`` needs, with a panel URL that is never contacted."""
    return ["run", "--runtime", str(runtime), "--goal", goal_id,
            "--host", "panel", "--panel-url", "http://127.0.0.1:9",
            "--base", str(runtime.parent / "repo"),
            "--repository", repository, "--operator", H.OPERATOR,
            "--agent-login", H.AGENT_LOGIN, "--public-key", str(keys / "operator-public.pem"),
            "--spool-dir", str(runtime / "spool"), "--held-dir", str(runtime / "held"),
            "--quarantine-dir", str(runtime / "quarantine"),
            "--gate-state-dir", str(runtime / "write-gate")]


@pytest.fixture()
def keys(tmp_path: Path) -> Path:
    directory = tmp_path / "keys"
    directory.mkdir()
    generate_keypair(directory / "operator-private.pem", directory / "operator-public.pem")
    return directory


def r5_cli(tmp_path: Path) -> Path:
    """The frozen 080aa70 ``goal.py``, extracted from Git — the code that refused round 2.

    The R5 head lives in the acceptance repository's history. A public checkout of the
    control plane (or a shallow clone) does not carry that object, and the regression
    it reproduces — the round-2 scope-violation stop — is judged on the operator's
    machine, where the history exists. No history, no reproduction; skip loudly rather
    than fail on an object that was never shipped.
    """
    if subprocess.run(["git", "cat-file", "-e", f"{R5_HEAD}^{{commit}}"],
                      cwd=str(H.ROOT), capture_output=True).returncode != 0:
        pytest.skip(
            f"R5 head {R5_HEAD[:12]} is not in this repository's history "
            "(the round-2 regression is judged on the acceptance repository)")
    target = tmp_path / "r5-code"
    target.mkdir()
    # The whole skills tree, not just the coordinator: the CLI resolves its sibling
    # skills (the Matt bridge) relative to its own location, and a partial copy would
    # fail for a reason that has nothing to do with this contract.
    archive = subprocess.run(["git", "archive", R5_HEAD, "skills"],
                             cwd=str(H.ROOT), capture_output=True, check=True)
    subprocess.run(["tar", "-x", "-C", str(target)], input=archive.stdout, check=True)
    return target / "skills/goal-coordinator/scripts/goal.py"


# -- the positive path: the command that failed in round 2 -----------------------------------------------


@pytest.fixture(scope="module")
def positive(tmp_path_factory) -> H.IsolatedChain:
    """One real chain, exercised all the way to the first tick.

    Module-scoped because the chain is the expensive part (a control copy, a pilot copy,
    a real admission and a real authorize). Tests that mutate the ledger build their own.
    """
    chain = H.IsolatedChain(tmp_path_factory.mktemp("r6-positive") / "chain")
    chain.bootstrap()
    # The tick is part of the fixture: every test below reads the same decision, so no
    # test depends on the order pytest happens to run them in.
    chain.tick_evidence = chain.first_tick()
    yield chain
    chain.stop_host()


def test_r6_real_cli_run_reaches_a_legal_first_tick(positive: H.IsolatedChain) -> None:
    """`goal run --host panel --repository <the goal's own repository>` must execute."""
    evidence = positive.tick_evidence

    assert evidence["rc"] == 0
    assert evidence["state"] == states.RUNNING, evidence["reason"]
    assert evidence["ticket"]["execution"] == "DISPATCHED"
    assert evidence["ticket"]["ticket_id"], "the tick dispatched no Ticket"
    assert evidence["ticket"]["branch"] == f"agent/add-celsius-display-label-{evidence['ticket']['ticket_id']}"
    assert evidence["counters"]["dispatch_requests"] == 1
    assert evidence["counters"]["tickets_observed"] == 1
    assert "failures" not in evidence["counters"]  # M2/M3: no writer, so no counter
    # The tick is a decision, not merely an absence of an exception: the arm wrote the
    # allowlist entry, unpaused the executor and moved one approval into the spool.
    detail = evidence["tick"].get("detail") or {}
    assert evidence["tick"].get("acted") is True
    # M2 renamed the tick's own word: the observation, not the request, is the event.
    assert detail["detail"] in {"dispatch observed", "materialised"}, detail
    assert detail["ticket_id"], detail
    # The arm's own post-checks, all of them the host's verdict rather than a local claim.
    # M2: the arm facts live on the `dispatch_requested` event (the request is ours to
    # record; the observation is the Host's), not in the tick's detail.
    requests = [event for event in positive.ledger().events()
                if event["kind"] == "dispatch_requested"]
    assert len(requests) == 1, [event["kind"] for event in positive.ledger().events()]
    verified = requests[0]["data"]["verified"]
    assert verified == {"allowed_issue_pinned": True, "executor_unpaused": True,
                        "one_approval_spooled": True, "source_enabled": True}, verified
    # And the host really is armed with Issue #3 of *this* repository's plan: the
    # allowlist value is what a Worker would read before touching the checkout.
    assert positive.world is not None
    block = positive.world.host.sources["local-operator"]["value"]
    assert block["enabled"] is True
    assert block["config"]["allowedIssue"] == 3


def test_r6_first_tick_was_consumed_by_the_isolated_host(positive: H.IsolatedChain) -> None:
    """The approval that armed the host was accepted, once, and became the Vendor Ticket."""
    assert positive.world is not None
    chain = positive
    entries = [json.loads(line) for line in
               (chain.world.operator_store.spool / "audit.jsonl")
               .read_text(encoding="utf-8").splitlines() if line]
    accepted = [row for row in entries if row["event"] == "accepted" and row.get("ticket")]
    assert len(accepted) == 1, entries
    # Nothing was rejected on the way in: this was a first-time accept, not a retry that
    # eventually worked.
    polled = [row for row in (chain.loop.dispatch_results if chain.loop else [])
              if row.get("rejected")]
    assert polled == [], polled
    tickets = chain.world.host.tickets
    assert len(tickets) == 1, tickets
    assert tickets[0]["id"] == accepted[0]["ticket"]
    assert tickets[0]["state"] != "ended"


def test_r6_panel_hop_went_over_http(positive: H.IsolatedChain) -> None:
    """The production client really talked to the host: the routes prove it."""
    assert positive.bridge is not None
    routes = [f"{method} {path}" for method, path in positive.bridge.log]
    assert any(route.startswith("GET /settings") for route in routes), routes
    assert "PUT /settings/source:local-operator" in routes, routes
    assert "POST /executor/pause" in routes, routes


def test_r6_ledger_and_signed_authorization_agree_on_the_repository(
        positive: H.IsolatedChain) -> None:
    """Every place the repository is authoritative carries the same string (M3)."""
    document = positive.document()
    assert document["goal"]["repository"] == H.REPOSITORY
    assert document["host"]["repository"] == H.REPOSITORY
    signed = document["goal_authorization"]["document"]
    assert signed["repository"] == H.REPOSITORY
    assert signed["kind"] == GA.GOAL_AUTHORIZATION_KIND


# -- the CLI scope guard: four refusals, each at the guard ------------------------------------------------


def test_r6_guard_allows_the_goals_own_repository(tmp_path: Path, keys: Path) -> None:
    """Control for the negative cases: the guard is not simply refusing everything."""
    runtime = tmp_path / "runtime"
    goal_id = bare_goal(runtime)
    verdict = cli(guard_argv(runtime, goal_id, keys, repository=H.REPOSITORY))
    # The guard passes; the command then stops on the admission the fixture never had,
    # which is a *different* reason and a different location.
    assert verdict["payload"].get("reason") != states.R_SCOPE_VIOLATION, verdict


def test_r6_guard_refuses_another_repository(tmp_path: Path, keys: Path) -> None:
    runtime = tmp_path / "runtime"
    goal_id = bare_goal(runtime)
    verdict = cli(guard_argv(runtime, goal_id, keys, repository=H.OTHER_REPOSITORY))
    assert verdict["rc"] == 1
    assert verdict["payload"]["reason"] == states.R_SCOPE_VIOLATION
    assert H.OTHER_REPOSITORY in verdict["payload"]["detail"]
    assert f"({H.REPOSITORY})" in verdict["payload"]["detail"]


def test_r6_guard_refuses_an_omitted_repository(tmp_path: Path, keys: Path) -> None:
    """An omitted repository is not a match: the guard never reads absence as consent."""
    runtime = tmp_path / "runtime"
    goal_id = bare_goal(runtime)
    verdict = cli(guard_argv(runtime, goal_id, keys, repository=""))
    assert verdict["rc"] == 1
    assert verdict["payload"]["reason"] == states.R_SCOPE_VIOLATION
    assert "explicit --repository" in verdict["payload"]["detail"]


def test_r6_guard_refuses_a_ledger_without_a_repository(tmp_path: Path, keys: Path) -> None:
    runtime = tmp_path / "runtime"
    goal_id = bare_goal(runtime, goal_repository=None)
    verdict = cli(guard_argv(runtime, goal_id, keys, repository=H.REPOSITORY))
    assert verdict["rc"] == 1
    assert verdict["payload"]["reason"] == states.R_SCOPE_VIOLATION
    assert "REPOSITORY_MISSING" in verdict["payload"]["detail"]


def test_r6_guard_refuses_a_non_string_repository(tmp_path: Path, keys: Path) -> None:
    runtime = tmp_path / "runtime"
    goal_id = bare_goal(runtime, goal_repository=1447764943)
    verdict = cli(guard_argv(runtime, goal_id, keys, repository=H.REPOSITORY))
    assert verdict["rc"] == 1
    assert verdict["payload"]["reason"] == states.R_SCOPE_VIOLATION
    assert "REPOSITORY_INVALID" in verdict["payload"]["detail"]


def test_r6_guard_refuses_goal_and_host_repository_disagreement(tmp_path: Path, keys: Path) -> None:
    runtime = tmp_path / "runtime"
    goal_id = bare_goal(runtime, host_repository=H.OTHER_REPOSITORY)
    verdict = cli(guard_argv(runtime, goal_id, keys, repository=H.REPOSITORY))
    assert verdict["rc"] == 1
    assert verdict["payload"]["reason"] == states.R_SCOPE_VIOLATION
    assert "REPOSITORY_HOST_MISMATCH" in verdict["payload"]["detail"]


# -- the second layer: the Runner's own Envelope check ---------------------------------------------------


def test_a_forged_authorization_is_refused_at_both_layers(tmp_path: Path) -> None:
    """A consistently recorded but foreign authorization is refused twice over.

    Two layers, deliberately tested apart (operator requirement): the *admission*
    re-verification refuses it when the CLI runs, and the Runner's own tick guard
    refuses it independently of that path. Neither check is weakened to let the other
    one be observed — the harness forges an object with correctly refreshed hashes, so
    the refusal cannot be blamed on a stale hash.
    """
    from goal_coordinator import goal as goal_mod

    chain = make_chain(tmp_path, "authorization-other")
    chain.bootstrap()
    try:
        chain.rewrite_authorization(repository=H.OTHER_REPOSITORY)
        # Layer 1 — the CLI: the admission re-verification sees a foreign repository.
        refused = chain.run_once(expect=1)
        assert refused["payload"]["reason"] == states.R_ADMISSION_DENIED, refused["payload"]
        assert GA.REASON_REPO_MISMATCH in json.dumps(refused["payload"]), refused["payload"]
        document = chain.document()
        assert harness.execution_state(document, document["order"][0]) == "PLANNED"
        # Layer 2 — the Runner's own guard, called directly on the same ledger.
        problems = goal_mod.authorization_errors(
            document, public_key_text=chain.public_key_text())
        assert problems, "the Runner's guard accepted a foreign authorization"
        assert GA.REASON_REPO_MISMATCH in json.dumps(problems), problems
    finally:
        chain.stop_host()


def test_an_authorization_without_a_repository_is_refused_at_both_layers(tmp_path: Path) -> None:
    """Dropping the field cannot make the comparison vacuous, at either layer."""
    from goal_coordinator import goal as goal_mod

    chain = make_chain(tmp_path, "authorization-no-repo")
    chain.bootstrap()
    try:
        chain.rewrite_authorization(drop=True)
        refused = chain.run_once(expect=1)
        assert refused["payload"]["reason"] == states.R_ADMISSION_DENIED, refused["payload"]
        document = chain.document()
        problems = goal_mod.authorization_errors(
            document, public_key_text=chain.public_key_text())
        assert problems, "the Runner's guard accepted an authorization with no repository"
        # The payload no longer matches the signature, so the signature is what catches
        # the edit: there is no separate optional field to leave out any more.
        # Either the structural check or the signature catches the edited payload —
        # the point is that it is refused, never skipped.
        assert (GA.REASON_SIGNATURE_INVALID in json.dumps(problems)
                or GA.REASON_MALFORMED in json.dumps(problems)), problems
    finally:
        chain.stop_host()


def test_authorization_repository_binding_is_not_optional(positive: H.IsolatedChain) -> None:
    """``expected`` without a repository still binds the signed field.

    The R5 fail-open was a call site passing ``None`` into a comparison written as
    ``if repository and …``. In M3 the payload always names a repository and the
    verifier always compares it, so an unsigned edit and a foreign repository are both
    refusals rather than skipped checks.
    """
    signed = dict(positive.document()["goal_authorization"]["document"])
    tampered = dict(signed)
    tampered.pop("repository")
    verdict = GA.verify_goal_authorization(
        tampered, public_key_text=positive.public_key_text(), expected={"goal_id": positive.goal_id})
    assert not verdict["ok"]
    assert GA.REASON_SIGNATURE_INVALID in json.dumps(verdict), verdict
    foreign = dict(signed, repository=H.OTHER_REPOSITORY)
    verdict = GA.verify_goal_authorization(
        foreign, public_key_text=positive.public_key_text(), expected={"goal_id": positive.goal_id})
    assert not verdict["ok"]
    assert GA.REASON_REPO_MISMATCH in json.dumps(verdict) or \
           GA.REASON_SIGNATURE_INVALID in json.dumps(verdict), verdict


# -- R5 and R6 on identical input -------------------------------------------------------------------------


def test_r5_head_refuses_the_repository_r6_accepts(tmp_path: Path) -> None:
    """The same chain, the same plan, the same repository: 080aa70 refuses, R6 runs.

    The R5 half is the reproduction of the round-2 stop; the R6 half is the control that
    proves the R5 refusal was not caused by the fixture.
    """
    frozen_cli = r5_cli(tmp_path)
    assert frozen_cli.exists()

    r5 = H.IsolatedChain(tmp_path / "r5", cli=frozen_cli)
    r5.bootstrap()
    try:
        refused = r5.run_once(expect=1)
    finally:
        r5.stop_host()
    assert refused["payload"]["reason"] == states.R_SCOPE_VIOLATION
    assert refused["payload"]["detail"] == (
        f"--repository {H.REPOSITORY} is not this goal's repository (None)"), \
        refused["payload"]["detail"]
    # R5 never armed anything: the ledger is untouched by the refusal.
    r5_document = r5.document()
    assert harness.execution_state(r5_document, r5_document["order"][0]) == "PLANNED"

    r6 = H.IsolatedChain(tmp_path / "r6")
    r6.bootstrap()
    try:
        evidence = r6.first_tick()
    finally:
        r6.stop_host()
    assert evidence["state"] == states.RUNNING
    assert evidence["ticket"]["execution"] == "DISPATCHED"


# -- the guarantees that must survive the fix -------------------------------------------------------------


def test_revoked_round_authorization_still_refuses(tmp_path: Path) -> None:
    """A second init on a revoked authorization is refused, with the revocation named."""
    chain = make_chain(tmp_path, "revoked")
    chain.bootstrap()
    try:
        revocations = chain.runtime / "revocations.jsonl"
        record = {"authorization_id": chain.authorization_payload["authorization_id"],
                  "nonce": chain.authorization_payload["nonce"],
                  "reason": "R6 isolated test: the round was stopped",
                  "revoked_at": H._stamp(H._utcnow()), "revoked_by": "R6 test"}
        with revocations.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
        verdict = chain.cli(
            "init", "--runtime", str(chain.runtime), "--plan", str(chain.plan_path),
            "--project-json", str(chain.project_json), "--repo-path", str(chain.repo),
            "--existing-issues", str(chain.issues_path), "--admission", "real-act",
            "--admission-json", str(chain.admit_path),
            "--public-key", str(chain.public_key_path()), expect=1)
        assert verdict["payload"]["reason"] == states.R_ADMISSION_DENIED
        assert "GOAL_AUTH_REVOKED" in json.dumps(verdict["payload"]), verdict["payload"]
    finally:
        chain.stop_host()


def test_dispatch_layer_consumes_the_approval(tmp_path: Path) -> None:
    """Once dispatched, the same approval cannot be signed again through the CLI."""
    chain = make_chain(tmp_path, "replay")
    chain.bootstrap()
    try:
        chain.first_tick()
        verdict = chain.cli("approve", *chain.goal_args(
            "--ticket", "c1-t1", "--private-key", str(chain.private_key_path())), expect=1)
        # The hand-off is over: `approve` refuses outside AUTHORIZED/AWAITING_APPROVAL.
        assert verdict["payload"]["reason"] == states.R_ILLEGAL_TRANSITION, verdict["payload"]
        assert "only valid at the hand-off" in verdict["payload"]["detail"]
        # And the Store really did consume the Issue: the export the coordinator reads
        # carries the guard the next arm would hit.
        export = chain.write_store_export()
        kv = read_store(export).kv
        entry = kv.get(f"local-operator-issue:{H.REPOSITORY}#3")
        assert entry, kv
        assert entry.get("approvalId") if isinstance(entry, dict) else entry
    finally:
        chain.stop_host()


def test_consumed_issue_approval_refuses_at_the_arm(tmp_path: Path) -> None:
    """The Store's own replay guard, exercised against the real export and governance.

    A PLANNED Ticket whose Issue the Store has already consumed cannot exist in a real
    ledger — that is exactly the invariant this guard enforces — so the document is a
    copy of the real one with only that status reset. The guard is the production code:
    ``ReadOnlyTrust`` reading the real export, and ``Governance.preflight``'s second
    check, which runs before any settings comparison.
    """
    from goal_coordinator.governance import Governance
    from goal_coordinator.host_api import PanelHost
    from goal_coordinator.trust import ReadOnlyTrust

    chain = make_chain(tmp_path, "replay-guard")
    chain.bootstrap()
    try:
        chain.first_tick()
        export = chain.write_store_export()
        ledger = chain.ledger()
        trust = ReadOnlyTrust(
            spool_dir=str(chain.spool_dir()),
            approvals_dir=str(chain.approvals_dir()),
            quarantine_dir=str(chain.runtime / "goals" / str(chain.goal_id) / "quarantine"),
            public_key_path=str(chain.public_key_path()), store_export=str(export),
            gate_state_dir=str(chain.root / "write-gate"))
        assert trust.issue_authorised(f"{H.REPOSITORY}#3"), "the Store has no consumed record"
        governance = Governance(host=PanelHost(base_url=chain.panel_url()), trust=trust,
                                repository=H.REPOSITORY, operator=H.OPERATOR,
                                agent_login=H.AGENT_LOGIN, ledger=ledger)
        document = json.loads(json.dumps(ledger.read()))
        # M2: replay is refused on the request record (the ledger's own fact), not on
        # a status mirror — so the guard-only copy has to look never-dispatched.
        document["tickets"]["c1-t1"]["dispatch"] = None
        from goal_coordinator.governance import GovernanceError

        # This guard is exercised IN-PROCESS (the only place in this file that builds a
        # Governance without the CLI subprocess), so it must carry the same environment the
        # rig gives its children: the frozen acceptance copy as the measured bundle, and the
        # rig's declaration that its panel is served in-process (N3). Without the
        # declaration the in-process panel owner is just a non-bundle process and the
        # admission refuses — which is correct behaviour, not what this test is about.
        import os
        from unittest import mock
        rig_env = {"DSH_FIXTURE_PANEL": "1"}
        if H.FROZEN_COPY.is_dir():
            rig_env["DSH_ACCEPTANCE_BUNDLE"] = str(H.FROZEN_COPY)
        with mock.patch.dict(os.environ, rig_env):
            with pytest.raises(GovernanceError) as caught:
                governance.preflight(document, key="c1-t1",
                                     snapshot=document["settings"]["snapshot"])
        assert caught.value.reason == states.R_REPLAY_APPROVAL, caught.value
    finally:
        chain.stop_host()


def test_stopped_goal_does_not_resume_writes(tmp_path: Path) -> None:
    """After a verified stop, another tick refuses instead of re-arming."""
    chain = make_chain(tmp_path, "stopped")
    chain.bootstrap()
    try:
        chain.first_tick()
        stop = chain.cli("stop", *chain.goal_args("--reason", "R6 isolated test: stop"))
        assert stop["payload"]["ok"] is True, stop["payload"]
        assert stop["payload"]["state"] == states.STOPPED
        counters_before = chain.document()["counters"]

        result = chain.run_once()
        tick = (result["payload"].get("ticks") or [{}])[0]
        assert tick["acted"] is False
        assert tick["reason"], tick
        document = chain.document()
        assert document["state"] == states.STOPPED
        assert document["counters"]["tickets_observed"] == counters_before["tickets_observed"]
        assert document["runner"]["active"] in (False, None)
        # Nothing is armed after the stop: the source is disabled and no approval is spooled.
        assert chain.world is not None
        block = chain.world.host.sources["local-operator"]["value"]
        assert block["enabled"] is False
        assert not (chain.spool_dir() / "approval-3.json").exists()
        assert list(chain.spool_dir().glob("approval-*")) == []
    finally:
        chain.stop_host()

# -- the field-audit locks: the same fail-open class, closed --------------------------------------------
#
# The field audit found three more "optional-field" reads that could stop a check from
# running: the admission mode, the re-verified bindings, and the pinned plan sha. Each
# is locked here so the class cannot come back one error at a time.


def _ledger_copy(chain: H.IsolatedChain, target: Path) -> tuple[Path, str]:
    """Copy a chain's runtime so a test can damage one field and still re-verify."""
    import shutil

    target.mkdir(parents=True, exist_ok=True)
    source = chain.root / "runtime"
    destination = target / "runtime"
    shutil.copytree(source, destination)
    goal_id = chain.document()["goal_id"]
    return destination, goal_id


def test_unreadable_admission_mode_does_not_skip_reverification(positive: H.IsolatedChain) -> None:
    """A ledger whose admission mode is missing must refuse, not skip, both gates."""
    from goal_coordinator import goal as goal_mod

    document = json.loads(json.dumps(positive.document()))
    del document["admission"]["mode"]

    with pytest.raises(goal_mod.GoalError) as reverify:
        goal_mod.reverify_real_admission(
            document, public_key_text=positive.public_key_text(),
            revocations_path=str(positive.root / "runtime/revocations.jsonl"))
    assert reverify.value.reason == states.R_ADMISSION_DENIED
    assert "no valid admission mode" in reverify.value.detail

    with pytest.raises(goal_mod.GoalError) as host_gate:
        goal_mod.assert_admission_matches_host(document, object())
    assert host_gate.value.reason == states.R_ADMISSION_DENIED
    assert "no valid admission mode" in host_gate.value.detail


def test_recorded_null_binding_is_not_silently_dropped(positive: H.IsolatedChain) -> None:
    """A present-but-empty binding facing a named authorization field is a refusal."""
    from goal_coordinator import goal as goal_mod

    document = json.loads(json.dumps(positive.document()))
    evidence = document["admission"]["evidence"]
    authorization = dict(evidence.get("authorization") or {})
    authorization["repository_id"] = 1447764943
    evidence["authorization"] = authorization
    evidence.setdefault("bindings", {})["repository_id"] = None

    with pytest.raises(goal_mod.GoalError) as refusal:
        goal_mod.reverify_real_admission(
            document, public_key_text=positive.public_key_text(),
            revocations_path=str(positive.root / "runtime/revocations.jsonl"))
    assert refusal.value.reason == states.R_ADMISSION_DENIED
    assert "cannot be re-verified" in refusal.value.detail


def test_tick_refuses_a_ledger_without_a_pinned_plan(positive: H.IsolatedChain, tmp_path: Path) -> None:
    """A ledger with no `plan.sha256` must refuse the tick, not skip the signed-plan binding."""
    runtime, goal_id = _ledger_copy(positive, tmp_path)
    ledger = Ledger.load(runtime, goal_id)

    def unpin(target: dict) -> None:
        target["plan"]["sha256"] = None

    ledger.update(unpin, kind="r6_unpinned_plan")
    argv = guard_argv(runtime, goal_id, positive.root / "keys", repository=H.REPOSITORY)
    argv[argv.index("--panel-url") + 1] = positive.panel_url()
    result = cli(argv + ["--once", "--interval", "0.1", "--dispatch-timeout", "1",
                         "--github", "cli", "--gh", str(positive.root / "bin/gh")],
                 env=positive.env())
    # Layer 1 — the licence to run: the admission re-verification refuses a ledger that
    # has no plan hash to bind the signature against (present-but-null is a refusal).
    assert result["payload"]["reason"] == states.R_ADMISSION_DENIED, result["payload"]
    assert "GOAL_HASH_MISMATCH" in json.dumps(result["payload"]), result["payload"]
    # Layer 2 — the Runner's own guard on the same damaged ledger.
    from goal_coordinator import goal as goal_mod

    problems = goal_mod.authorization_errors(
        ledger.read(), public_key_text=positive.public_key_text())
    assert problems, "the Runner's guard accepted a ledger with no pinned plan hash"
    assert "GOAL_HASH_MISMATCH" in json.dumps(problems), problems


def test_approve_and_resume_never_read_the_raw_goal_field() -> None:
    """The two remaining envelope call sites must go through the accessor.

    A `null` in `goal.repository` used to silence `validate_envelope`'s comparison at
    both call sites. This lock is deliberately source-level: it names the accessor call
    that has to be there, so a revert to `document["goal"]["repository"]` fails here.
    """
    import inspect

    from goal_coordinator import goal as goal_mod

    for name in ("approve", "resume"):
        source = inspect.getsource(getattr(goal_mod, name))
        call = source.index("require_live_authorization(")
        # the call's arguments run to the closing paren at the same nesting depth
        depth, index = 0, call
        while True:
            index += 1
            if source[index] == "(":
                depth += 1
            elif source[index] == ")":
                depth -= 1
                if depth == 0:
                    break
        arguments = source[call:index + 1]
        # The verifier takes the document, not a raw repository string dug out of it.
        assert "document" in arguments, (name, arguments)
        assert "document[\"goal\"]" not in arguments, (name, arguments)
        # And the retired envelope cannot come back through this door.
        assert "validate_envelope(" not in source, name
