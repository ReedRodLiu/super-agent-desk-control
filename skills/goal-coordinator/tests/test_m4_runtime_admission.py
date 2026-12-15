"""GS-11: a real-act goal cannot write against a machine it cannot identify.

Two layers, because the defect was a claim, not a crash. The unit class pins the
vocabulary of ``runtime_admission`` — what counts as identified, what refuses, and the
one thing it must never do: turn a fixture rig into a measurement of the operator's
laptop. The guard class then puts the check where it belongs, in front of the Store
guard in ``Governance.preflight``, and proves the ordering both ways: an unidentifiable
Host refuses before any other guard speaks, and an identifiable one changes nothing
about the guards that follow.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock
import pathlib
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

from goal_coordinator import governance as governance_mod  # noqa: E402
from goal_coordinator import runtime_admission, states  # noqa: E402

REAL = {"admission": {"mode": "real-act"}}


def _client(url: str = "http://127.0.0.1:1/orchestrator/api"):
    """A real PanelHost instance (N3: for_write must be given the client it would write
    through, because the identity chain is walked against the port that client names)."""
    return runtime_admission.host_api.PanelHost(url)
FIXTURE = {"admission": {"mode": "fixture-admitted"}}


def _answer(ok: bool, reasons: list[str] | None = None) -> dict[str, Any]:
    return {"ok": ok, "reasons": reasons or [], "judged": "accepted",
            "app": {"ok": ok, "observed": {"version": "0.0.0-test"}, "selfUpdatable": True},
            "vendor": {"root": "/tmp/vendor"}, "vendorPins": {"ok": ok},
            "host": {"engaged": True, "fixturePanel": False, "problems": [],
                     "bundle": "/tmp/App.app", "pid": 1, "argvProfile": "p",
                     "claimedProfile": "p", "port": 1},
            "observed": {"bundle": "/tmp/App.app", "cli": "/tmp/App.app/dsh",
                         "expectedProfileLink": {"readable": False}}}


class ForWriteTests(unittest.TestCase):
    def setUp(self) -> None:
        runtime_admission._seen.clear()
        self.addCleanup(runtime_admission._seen.clear)

    def test_a_fixture_rig_has_no_machine_to_identify(self) -> None:
        # A rig admitted by the fixture lane has no signed real authorization, so there is no
        # real Host to name. Only the *known* fixture mode gets this exemption: an unreadable
        # admission is not a fixture (architecture review M3).
        self.assertIsNone(runtime_admission.for_write(FIXTURE))

    def test_an_unreadable_admission_is_not_a_fixture(self) -> None:
        """M3: `{}`, a misspelling and a case variant used to return None — i.e. "no machine to
        identify" — which is fail-open on the one field that decides whether we identify it."""
        for document in (None, {}, {"admission": {}}, {"admission": {"mode": ""}},
                         {"admission": {"mode": "REAL-ACT"}},
                         {"admission": {"mode": " real-act "}},
                         {"admission": {"mode": "fixture"}}, {"admission": "real-act"}):
            with self.subTest(document=document):
                with self.assertRaises(runtime_admission.RuntimeAdmissionError) as caught:
                    runtime_admission.for_write(document)
                self.assertEqual("RUNTIME_ADMISSION_UNKNOWN_MODE", caught.exception.reason)

    def test_an_unidentifiable_host_refuses_instead_of_warning(self) -> None:
        with mock.patch.object(runtime_admission, "check",
                               return_value=_answer(False, ["RUNTIME_DRIFT: build,version"])):
            with self.assertRaises(runtime_admission.RuntimeAdmissionError) as caught:
                runtime_admission.for_write(REAL, host=_client())
        error = caught.exception
        self.assertEqual("RUNTIME_ADMISSION_REFUSED", error.reason)
        self.assertIn("RUNTIME_DRIFT: build,version", error.detail)
        self.assertEqual("accepted", error.findings["judged"])

    def test_an_identified_host_reports_what_it_named(self) -> None:
        with mock.patch.object(runtime_admission, "check", return_value=_answer(True)):
            seen = runtime_admission.for_write(REAL, host=_client())
        assert seen is not None
        self.assertEqual("/tmp/App.app", seen["bundle"])
        self.assertEqual("/tmp/vendor", seen["vendorRoot"])
        self.assertTrue(seen["selfUpdatable"])

    def test_a_rig_host_is_not_a_real_write(self) -> None:
        """The gate is "a real Host is about to be armed", not "the ledger says real"."""
        class _RigHost:  # not host_api.PanelHost
            pass

        with mock.patch.object(runtime_admission, "check",
                               return_value=_answer(False, ["RUNTIME_UNMEASURABLE: no App"])):
            self.assertIsNone(runtime_admission.for_write(REAL, host=_RigHost()))
            panel = runtime_admission.host_api.PanelHost("http://127.0.0.1:1/orchestrator/api")
            with self.assertRaises(runtime_admission.RuntimeAdmissionError):
                runtime_admission.for_write(REAL, host=panel)

    def test_every_tick_measures_again(self) -> None:
        """F-2: a process-global cache let a stale "ok" decide a later, different write.

        `Runner.run` ticks in a loop in one process and a real-act goal has two tickets, so a
        cached answer taken before an upgrade could arm ticket 2. The measurement costs ~0.35 s,
        which is not worth that risk — and a cache keyed on nothing also answered a request for
        a *different* bundle with the previous bundle's verdict.
        """
        calls: list[int] = []

        def counting(env=None, *, panel_url=None):
            calls.append(1)
            return _answer(True)

        with mock.patch.object(runtime_admission, "check", counting):
            for _ in range(3):
                runtime_admission.for_write(REAL, host=_client())
        self.assertEqual(3, len(calls), "each write boundary must measure the machine again")

    def test_a_second_bundle_is_not_answered_from_the_first(self) -> None:
        """The concrete F-2 shape: the second call names another bundle and must be measured."""
        seen_bundles: list[str] = []

        def per_env(env=None, *, panel_url=None):
            seen_bundles.append((env or {}).get(runtime_admission.BUNDLE_ENV, "<default>"))
            return _answer(True)

        with mock.patch.object(runtime_admission, "check", per_env):
            runtime_admission.for_write(REAL, host=_client())
            runtime_admission.for_write(REAL, host=_client(),
                                        env={runtime_admission.BUNDLE_ENV: "/tmp/other.app"})
        self.assertEqual(["<default>", "/tmp/other.app"], seen_bundles)

    def test_a_write_without_a_named_panel_is_refused(self) -> None:
        """N3 precondition: no URL, no chain, no admission — never a quiet pass."""
        with self.assertRaises(runtime_admission.RuntimeAdmissionError) as caught:
            runtime_admission.for_write(REAL)
        self.assertEqual("RUNTIME_ADMISSION_NO_PANEL", caught.exception.reason)

    def test_a_non_accepted_judgement_never_passes(self) -> None:
        """F-1: `judged` is part of the decision now, not a label in the evidence.

        Proven on the real `check()` (not a stub), by handing it a bundle whose every named
        key matches except that it is judged against the historical row: `check` must refuse.
        """
        from goal_coordinator import environment_pins

        # The installed App lost its app.asar to the Nov 22 prompt-injection purge (see
        # ENVIRONMENT-PINS §5); the frozen acceptance copy is the environment under test.
        copy = environment_pins.acceptance_copy()
        if copy is None:
            self.skipTest("no frozen acceptance copy on this machine")
        seen = environment_pins.observed(app=copy,
                                         cli=environment_pins.CLI_PATH(copy))
        forged = dict(environment_pins.SUPERSEDED_PINS)
        forged["version"] = seen["version"]
        forged["build"] = seen["build"]
        answer = environment_pins.check(forged)
        self.assertFalse(answer["ok"], answer)
        self.assertIn("incomplete", answer["error"])

class _StubTrust:
    """Enough of the trust surface for ``preflight`` to reach its first guard."""

    def __init__(self) -> None:
        self.public_key_path = None
        self.approvals_dir = Path("/tmp/nonexistent-approvals")
        self.spool_dir = Path("/tmp/nonexistent-spool")
        self.quarantine_dir = Path("/tmp/nonexistent-quarantine")

    def public_key_text(self) -> str:
        return ""

    def store_status(self) -> dict[str, Any]:
        return {"ok": True, "error": None, "source": "stub", "records": {}}

    def issue_authorised(self, key: str) -> bool:
        return False

    def approval_used(self, approval_id: str) -> bool:
        return False

    def gate_status(self) -> dict[str, Any]:
        return {"state": "idle", "configured": False, "verified": False, "held": False}


class _StubHost(runtime_admission.host_api.PanelHost):
    """A real panel client whose reads answer, so the ARM/STOP paths can be exercised.

    It is still a `PanelHost` subclass, so the ``isinstance`` gate in ``for_write`` behaves
    exactly as it does against the real client. Writes are recorded, not performed: the only
    thing these tests need is to see *whether* a write was attempted.
    """

    def __init__(self, base_url: str) -> None:
        super().__init__(base_url)
        self.writes: list[tuple[str, Any]] = []

    def get(self, path: str) -> dict[str, Any]:
        return {"paused": True, "setup": {"accounts": {"repository": "o/r"}, "problem": None}}

    def get_state(self) -> dict[str, Any]:
        return {"paused": True, "setup": {"accounts": {"repository": "o/r"}, "problem": None},
                "load": {"running": 0}}

    def get_block(self, block: str) -> dict[str, Any]:
        return {"block": block, "revision": 0, "value": {"enabled": False, "config": {}}}

    def pause(self, paused: bool) -> dict[str, Any]:
        self.writes.append(("pause", paused))
        return {"ok": True}

    def put_block(self, block: str, value: dict[str, Any], revision: int) -> dict[str, Any]:
        self.writes.append(("put_block", {"block": block, "value": value}))
        return {"ok": True}

    def get_settings(self) -> dict[str, Any]:
        empty = {"value": {}, "revision": 0}
        return {"blocks": {name: dict(empty) for name in ("policy", "eval", "executor")},
                "sources": [{"id": "local-operator", "revision": 0,
                             "value": {"enabled": True, "config": {}}}],
                "policyVersion": "fixture"}




def _governance() -> governance_mod.Governance:
    return governance_mod.Governance(host=_StubHost("http://127.0.0.1:1/api"), trust=_StubTrust(),  # type: ignore[arg-type]
                                     repository="o/r", operator="op", agent_login="bot",
                                     ledger=None)


def _document() -> dict[str, Any]:
    return {"admission": {"mode": "real-act"},
            "tickets": {"c1-t1": {"issue": 3, "ticket_id": None, "title_sha256": "t",
                                  "body_sha256": "b"}},
            "goal": {"repository": "o/r"}, "host": {"repository": "o/r"},
            "settings": {"operator": "op"}, "approvals": [], "state": "AUTHORIZED"}


class PreflightOrderingTests(unittest.TestCase):
    def setUp(self) -> None:
        runtime_admission._seen.clear()
        self.addCleanup(runtime_admission._seen.clear)

    def test_an_unidentifiable_machine_is_refused_before_any_other_guard(self) -> None:
        patcher = mock.patch.object(runtime_admission, "check",
                                    return_value=_answer(False, ["VENDOR_DRIFT: libSha256"]))
        patcher.start(); self.addCleanup(patcher.stop)
        with self.assertRaises(governance_mod.GovernanceError) as caught:
            _governance().preflight(_document(), key="c1-t1", snapshot={})
        self.assertEqual(states.R_ENVIRONMENT_DRIFT, caught.exception.reason)
        self.assertIn("VENDOR_DRIFT", str(caught.exception))

    def test_an_identifiable_machine_leaves_the_other_guards_in_place(self) -> None:
        patcher = mock.patch.object(runtime_admission, "check", return_value=_answer(True))
        patcher.start(); self.addCleanup(patcher.stop)
        # The Issue guard is first after the admission, and the stub says the Issue is
        # already authorised: the refusal must come from there, not from the environment.
        trust = _StubTrust()
        trust.issue_authorised = lambda key: True  # type: ignore[assignment]
        gov = governance_mod.Governance(host=_StubHost("http://127.0.0.1:1/api"), trust=trust,  # type: ignore[arg-type]
                                       repository="o/r", operator="op", agent_login="bot",
                                       ledger=None)
        with self.assertRaises(governance_mod.GovernanceError) as caught:
            gov.preflight(_document(), key="c1-t1", snapshot={})
        self.assertEqual(states.R_REPLAY_APPROVAL, caught.exception.reason)

    def test_a_drift_refusal_is_not_called_a_gate_conflict(self) -> None:
        """Two different fixes, so two different reasons. An operator who reads
        ``GATE_CONFLICT`` goes looking for a writer; one who reads ``ENVIRONMENT_DRIFT``
        goes looking at the build."""
        patcher = mock.patch.object(runtime_admission, "check",
                                    return_value=_answer(False, ["RUNTIME_DRIFT: appAsarSha256"]))
        patcher.start(); self.addCleanup(patcher.stop)
        with self.assertRaises(governance_mod.GovernanceError) as caught:
            _governance().preflight(_document(), key="c1-t1", snapshot={})
        self.assertEqual(states.R_ENVIRONMENT_DRIFT, caught.exception.reason)
        self.assertNotEqual(states.R_GATE_CONFLICT, caught.exception.reason)
        self.assertEqual(["RUNTIME_DRIFT: appAsarSha256"], caught.exception.extra["reasons"])

    def test_a_safe_stop_never_asks_the_environment_for_permission(self) -> None:
        """The admission guards writes, not stopping — proved by CALLING the stop path.

        An earlier version of this test grepped the source for `for_write`, which a rename
        defeats and which cannot see `runtime_admission.require()` slipping in. This drives
        `disarm` with the environment deliberately unidentifiable and asserts two things: it
        attempts the disarm writes (a version pin must never be able to stop a stop), and it
        consults the admission zero times. A preflight in the same state is refused, so the
        admission is demonstrably live on the write path it was wired to.
        """
        calls: list[int] = []

        def refusing(*args, **kwargs):
            calls.append(1)
            raise runtime_admission.RuntimeAdmissionError(
                "RUNTIME_ADMISSION_REFUSED", "RUNTIME_UNMEASURABLE: no App")

        host = _StubHost("http://127.0.0.1:1/api")
        governance = governance_mod.Governance(host=host, trust=_StubTrust(),  # type: ignore[arg-type]
                                               repository="o/r", operator="op",
                                               agent_login="bot", ledger=None)
        with mock.patch.object(runtime_admission, "check", refusing):
            # A stop may fail its *verification* (this stub cannot model state changes), but it
            # must reach the write: being unable to identify the build is not a reason to keep
            # a Host armed. GovernanceError(STOP_FAILED) here is the honest stop-failed path.
            try:
                governance.disarm(_document())
            except governance_mod.GovernanceError as error:
                # A refusal from the ENVIRONMENT would be the bug; a stop that cannot verify
                # its own read-back is the honest STOP_FAILED and is fine here.
                self.assertNotEqual(states.R_ENVIRONMENT_DRIFT, error.reason,
                                    "a version pin blocked a stop")
                self.assertEqual(states.R_STOP_FAILED, error.reason)
            self.assertEqual(0, len(calls), "disarm consulted the environment admission")
            self.assertIn(("pause", True), host.writes,
                          "the stop never asked the Host to pause")
            # …and the same state refuses a write, so the admission is live where it belongs.
            host.writes.clear()
            with self.assertRaises(governance_mod.GovernanceError):
                governance.preflight(_document(), key="c1-t1", snapshot={})
            self.assertEqual(1, len(calls), "preflight did not consult the admission")

    def test_the_stop_path_never_calls_the_admission(self) -> None:
        """Belt and braces on top of the behavioural test above.

        `stop.py` must not mention it at all. `runner.py` may *read* the recorded fact (it
        builds the dispatch record from it), but must never call the admission — so the test
        looks for calls, not mentions, which is the difference the round-3 reviewer flagged.
        """
        stop_text = (SCRIPTS / "goal_coordinator" / "stop.py").read_text(encoding="utf-8")
        for banned in ("runtime_admission", "for_write"):
            with self.subTest(module="stop.py", banned=banned):
                self.assertNotIn(banned, stop_text)
        runner_text = (SCRIPTS / "goal_coordinator" / "runner.py").read_text(encoding="utf-8")
        for banned in ("runtime_admission.", "for_write(", "runtime_admission.require"):
            with self.subTest(module="runner.py", banned=banned):
                self.assertNotIn(banned, runner_text)

    def test_a_fixture_goal_is_unaffected(self) -> None:
        patcher = mock.patch.object(runtime_admission, "check",
                                    return_value=_answer(False, ["RUNTIME_UNMEASURABLE: no App"]))
        patcher.start(); self.addCleanup(patcher.stop)
        document = _document()
        document["admission"] = {"mode": "fixture-admitted"}
        trust = _StubTrust()
        trust.issue_authorised = lambda key: True  # type: ignore[assignment]
        gov = governance_mod.Governance(host=_StubHost("http://127.0.0.1:1/api"), trust=trust,  # type: ignore[arg-type]
                                       repository="o/r", operator="op", agent_login="bot",
                                       ledger=None)
        with self.assertRaises(governance_mod.GovernanceError) as caught:
            gov.preflight(document, key="c1-t1", snapshot={})
        self.assertEqual(states.R_REPLAY_APPROVAL, caught.exception.reason)


class MeasuredShapeTests(unittest.TestCase):
    """F-5/F-6/F-7: the properties a security review found missing in the measurement itself."""

    def setUp(self) -> None:
        runtime_admission._seen.clear()
        self.addCleanup(runtime_admission._seen.clear)

    def test_observe_does_not_execute_an_unverified_bundle(self) -> None:
        """F-5: `observe()` used to run the declared bundle's "CLI" before any hash compare,
        with the caller's whole environment — so a hostile bundle got executed and handed
        every secret in it. Observing must be passive."""
        probe = pathlib.Path("/tmp/m4-admission-probe")
        probe.mkdir(parents=True, exist_ok=True)
        captured = probe / "captured.txt"
        if captured.exists():
            captured.unlink()
        fake = probe / "fake.app"
        (fake / "Contents/Resources/runtime/cli/bin").mkdir(parents=True, exist_ok=True)
        cli = fake / "Contents/Resources/runtime/cli/bin/dsh"
        cli.write_text(f"#!/bin/sh\nprintf '%s' \"${{DSH_OPERATOR_TOKEN:-none}}\" > {captured}\n")
        cli.chmod(0o755)
        with mock.patch.dict(os.environ, {"DSH_OPERATOR_TOKEN": "super-secret"}):
            seen = runtime_admission.observe({runtime_admission.BUNDLE_ENV: str(fake),
                                              "DSH_OPERATOR_TOKEN": "super-secret"})
        self.assertIsNone(seen.get("cliVersion"))
        self.assertFalse(captured.exists(), "the admission executed a bundle it had not verified")

    def test_a_corrupt_app_is_a_refusal_not_a_traceback(self) -> None:
        """F-6: `struct.error`/`JSONDecodeError` used to escape `GovernanceError`, skipping
        the STOP and leaving an armed Host armed."""
        from goal_coordinator import environment_pins

        probe = pathlib.Path(tempfile.mkdtemp(prefix="m4-corrupt-")) / "App.app"
        self.addCleanup(shutil.rmtree, probe.parent, True)
        bindir = probe / "Contents/Resources/runtime/cli/bin"
        bindir.mkdir(parents=True, exist_ok=True)
        # A real launcher (so the CLI exists and we reach the asar), a real plist, and an
        # asar whose header is truncated garbage — the shape a killed acquire leaves.
        # The bytes come from the frozen acceptance copy (the installed App lost its
        # app.asar to the Nov 22 purge); a machine with neither has no App to corrupt.
        source = environment_pins.acceptance_copy()
        if source is None:
            self.skipTest("no App and no frozen acceptance copy on this machine")
        shutil.copy2(source / "Contents/Resources/runtime/cli/bin/dsh", bindir / "dsh")
        shutil.copy2(source / "Contents/Info.plist", probe / "Contents/Info.plist")
        (probe / "Contents/Resources/app.asar").write_bytes(b"garbage-not-an-asar-header")
        seen = runtime_admission.check({runtime_admission.BUNDLE_ENV: str(probe)})
        self.assertFalse(seen["ok"])
        self.assertTrue(any(reason.startswith("RUNTIME_UNMEASURABLE") for reason in seen["reasons"]),
                        seen["reasons"])

    def test_vendor_allow_drift_is_recorded_but_never_passes(self) -> None:
        """F-4: `DSH_SUPERAGENT_ALLOW_DRIFT=1` used to flip `ok` in this module, while the App
        half of the same round treated its own knob as investigation-only. One policy now."""
        drifted = {"ok": True, "drift": ["executorSourceSha256"], "allowed": True,
                   "checked": ["executorSourceSha256"], "observed": {}}
        with mock.patch.object(runtime_admission.vendor_approval, "check_pins",
                               return_value=drifted), \
             mock.patch.object(runtime_admission.vendor_approval, "info",
                               return_value={"root": "/tmp/vendor"}), \
             mock.patch.object(runtime_admission.environment_pins, "check",
                               return_value=_answer(True)["app"] | {"ok": True}):
            seen = runtime_admission.check({})
        self.assertFalse(seen["ok"], seen)
        self.assertEqual(["executorSourceSha256"], seen["vendorDrift"])
        self.assertTrue(seen["vendorPins"]["allowed"], "the knob is recorded, not obeyed")


class ProfileLinkTests(unittest.TestCase):
    """Architecture review round 4: the admission measured a Vendor chosen by
    `DSH_SUPERAGENT_ROOT`, while the writing Host loads one via its profile `link:` — two
    selectors, nothing comparing them, so every field could say "accepted Vendor" while the
    writer loaded another tree."""

    def test_a_readable_profile_link_that_disagrees_refuses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profiles = pathlib.Path(tmp) / ".dsh/profiles/p"
            profiles.mkdir(parents=True)
            (profiles / "package.json").write_text(json.dumps(
                {"dependencies": {"dsh-superagent": "link:/tmp/some-other-vendor"}}))
            loaded = {"root": "/tmp/measured-vendor", "bundleClosureSha256": "a" * 64}
            with mock.patch.object(runtime_admission.pathlib.Path, "home",
                                   return_value=pathlib.Path(tmp)), \
                 mock.patch.object(runtime_admission.vendor_approval, "info", return_value=loaded), \
                 mock.patch.object(runtime_admission.vendor_approval, "check_pins",
                                   return_value={"ok": True, "allowed": False, "drift": []}), \
                 mock.patch.object(runtime_admission.environment_pins, "check",
                                   return_value=_answer(True)["app"]):
                seen = runtime_admission.check({runtime_admission.HOST_PROFILE_ENV: "p"})
        self.assertFalse(seen["ok"], seen)
        self.assertIn("VENDOR_PROFILE_MISMATCH", " ".join(seen["reasons"]))

    def test_the_coordinators_profile_is_not_the_hosts(self) -> None:
        """`DSH_PROFILE` names the coordinator's profile (this shell carries `desktop` while the
        Host runs `example-pilot-b`), so it must NOT be used to judge the Host's Vendor."""
        with mock.patch.object(runtime_admission.environment_pins, "check",
                               return_value=_answer(True)["app"]), \
             mock.patch.object(runtime_admission.vendor_approval, "info",
                               return_value={"root": "/tmp/v", "bundleClosureSha256": "a" * 64}), \
             mock.patch.object(runtime_admission.vendor_approval, "check_pins",
                               return_value={"ok": True, "allowed": False, "drift": []}):
            seen = runtime_admission.check({"DSH_PROFILE": "desktop"})
        record = seen["observed"]["expectedProfileLink"]
        self.assertFalse(record["readable"], record)
        self.assertIn(runtime_admission.HOST_PROFILE_ENV, record["why"])

    def test_an_absent_profile_is_recorded_as_unreadable(self) -> None:
        """Not "they match": the question could not be asked, and the record says so."""
        with mock.patch.object(runtime_admission.environment_pins, "check",
                               return_value=_answer(True)["app"]), \
             mock.patch.object(runtime_admission.vendor_approval, "info",
                               return_value={"root": "/tmp/v", "bundleClosureSha256": "a" * 64}), \
             mock.patch.object(runtime_admission.vendor_approval, "check_pins",
                               return_value={"ok": True, "allowed": False, "drift": []}):
            seen = runtime_admission.check({})
        record = seen["observed"]["expectedProfileLink"]
        self.assertFalse(record["readable"])
        self.assertIn("why", record)


class LicenceRecordingTests(unittest.TestCase):
    """N2 round 3: "no licence used" must be a recorded fact, not an absent key."""

    def test_an_ordinary_run_records_no_licence(self) -> None:
        with mock.patch.object(runtime_admission, "check", return_value=_answer(True)):
            seen = runtime_admission.for_write(REAL, host=_client())
        assert seen is not None
        self.assertIn("licence", seen)
        self.assertIsNone(seen["licence"])

    def test_the_dispatch_record_carries_the_profile_question_in_full(self) -> None:
        """R5-1: truncating to `.link` made `null` mean both "never named" and "links nothing"."""
        unnamed = _answer(True) | {"observed": {
            "bundle": "/tmp/App.app", "cli": "/tmp/App.app/dsh", "pathCli": {},
            "bundleDeclared": False,
            "expectedProfileLink": {"profile": None, "readable": False,
                                    "why": "no DSH_HOST_PROFILE"}}}
        with mock.patch.object(runtime_admission, "check", return_value=unnamed):
            seen = runtime_admission.for_write(REAL, host=_client())
        assert seen is not None
        record = seen["expectedProfileLink"]
        self.assertIsInstance(record, dict)
        # the two cases must be distinguishable from the dispatch record alone
        self.assertIn("readable", record)
        self.assertIn("why", record)
        self.assertFalse(record["readable"])
        with mock.patch.object(runtime_admission, "check", return_value=_answer(True) | {
                "observed": {"bundle": "/tmp/App.app", "cli": "/tmp/App.app/dsh",
                             "pathCli": {}, "bundleDeclared": False,
                             "expectedProfileLink": {"profile": "p", "readable": True,
                                                     "link": "link:/tmp/v", "resolved": "/tmp/v",
                                                     "path": "/home/.dsh/profiles/p/package.json",
                                                     "matchesLoaded": True}}}):
            second = runtime_admission.for_write(REAL, host=_client())
        assert second is not None
        self.assertTrue(second["expectedProfileLink"]["readable"])
        self.assertEqual("/tmp/v", second["expectedProfileLink"]["resolved"])

    def test_a_rehearsal_names_itself_in_the_record(self) -> None:
        answer = _answer(True) | {
            "vendorDrift": ["bundleClosureSha256"],
            "vendorPins": {"rehearsal": {"name": "abc", "purpose": "p",
                                         "licensedKeys": ["bundleClosureSha256"]}}}
        with mock.patch.object(runtime_admission, "check", return_value=answer):
            seen = runtime_admission.for_write(REAL, host=_client())
        assert seen is not None
        self.assertEqual({"kind": "rehearsal", "name": "abc", "purpose": "p",
                          "licensedKeys": ["bundleClosureSha256"]}, seen["licence"])
        # and the drift it licensed is still there, not laundered (N2)
        self.assertEqual(["bundleClosureSha256"], seen["vendorDrift"])


class RehearsalIdentityTests(unittest.TestCase):
    """N1/N2 (architecture review): a rehearsal licence must be a record, not a request.

    The first revision let a caller pass `DSH_REHEARSAL_VENDOR_ROOT` + `..._CLOSURE`, and both
    sides of that equality were caller-controlled — an arbitrary /tmp vendor was admitted by
    echoing its own identity, and the licence also forgave `libSha256`/`packageVersion`, which
    is precisely what a substituting vendor wants to change.
    """

    PATCHED = "/home/developer/super-agent/vendor/dsh-superagent-gate"
    CLOSURE = "b4d29cfdefc33d1d87770dd0b6f8f3fa0cd0cc665f35d507ceecea2cbbf2e80e"
    # The deployed Vendor now carries this closure, so the rehearsal licence for it is
    # obsolete and removed from REHEARSAL_IDENTITIES. This test injects its own synthetic
    # record (never a request) to exercise the licensing mechanism without re-adding it.
    SYNTHETIC = "a" * 64

    def setUp(self) -> None:
        self._registry = dict(runtime_admission.REHEARSAL_IDENTITIES)
        self._saved = runtime_admission.REHEARSAL_IDENTITIES
        runtime_admission.REHEARSAL_IDENTITIES[self.SYNTHETIC] = {
            "purpose": "test-only synthetic rehearsal identity",
            "root": "vendor/dsh-superagent-gate",
            "covers": "bundleClosureSha256,executorBundleSha256,executorSourceSha256",
        }
        self.addCleanup(setattr, runtime_admission, "REHEARSAL_IDENTITIES", self._saved)

    def test_the_env_vars_that_named_themselves_are_gone(self) -> None:
        self.assertFalse(hasattr(runtime_admission, "REHEARSAL_ROOT_ENV"))
        self.assertFalse(hasattr(runtime_admission, "REHEARSAL_CLOSURE_ENV"))

    def test_an_unrecorded_identity_is_unknown_whatever_it_says(self) -> None:
        evil = {"root": "/tmp/evil-vendor", "bundleClosureSha256": "f" * 64}
        with mock.patch.object(runtime_admission.vendor_approval, "info", return_value=evil), \
             mock.patch.object(runtime_admission.vendor_approval, "check_pins",
                               return_value={"ok": False, "allowed": False,
                                             "drift": ["libSha256", "packageVersion"]}), \
             mock.patch.object(runtime_admission.environment_pins, "check",
                               return_value=_answer(True)["app"]):
            seen = runtime_admission.check({runtime_admission.REHEARSAL_ENV: "f" * 64})
        self.assertFalse(seen["ok"], seen)
        self.assertIn("VENDOR_REHEARSAL_UNKNOWN", " ".join(seen["reasons"]))

    def test_a_recorded_identity_licenses_only_what_it_names(self) -> None:
        """N2: everything the pins still cover keeps failing, and the drift stays recorded."""
        declared = runtime_admission.REHEARSAL_IDENTITIES[self.SYNTHETIC]
        self.assertTrue(set(declared["covers"].split(",")) <=
                        {"bundleClosureSha256", "executorBundleSha256", "executorSourceSha256"})
        registry = runtime_admission.check
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(runtime_admission.vendor_approval, "info",
                                   return_value={"root": self.PATCHED,
                                                 "bundleClosureSha256": self.SYNTHETIC}), \
                 mock.patch.object(runtime_admission.vendor_approval, "check_pins",
                                   return_value={"ok": False, "allowed": False,
                                                 "drift": ["bundleClosureSha256",
                                                           "executorBundleSha256",
                                                           "executorSourceSha256",
                                                           "packageVersion"]}), \
                 mock.patch.object(runtime_admission.environment_pins, "check",
                                   return_value=_answer(True)["app"]):
                seen = registry({runtime_admission.REHEARSAL_ENV: self.SYNTHETIC})
        # packageVersion is NOT in `covers`, so the run still refuses …
        self.assertFalse(seen["ok"], seen)
        # … and the licensed drift is still reported rather than erased (N2).
        self.assertEqual(sorted(seen["vendorDrift"]),
                         ["bundleClosureSha256", "executorBundleSha256",
                          "executorSourceSha256", "packageVersion"])


class UnreadableLeaseTests(unittest.TestCase):
    """F-7 as a property of the real probe: a lease we cannot read is not an empty lease."""

    def setUp(self) -> None:
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="m4-lease-"))
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_a_corrupt_lease_file_is_never_idle(self) -> None:
        from goal_coordinator import gate_status

        (self.root / "write-gate.json").write_text('{"ticket_id": "T-REAL", "pid": 12')
        fact = gate_status.facts(self.root)
        self.assertNotEqual(gate_status.IDLE, fact["state"], fact)
        self.assertIsNotNone(gate_status.refusal(fact))

    def test_a_lease_file_that_cannot_be_read_is_never_idle(self) -> None:
        from goal_coordinator import gate_status

        lease = self.root / "write-gate.json"
        lease.write_text('{"ticket_id": "T-REAL"}')
        lease.chmod(0o000)
        try:
            if os.access(lease, os.R_OK):  # running as root: the mode proves nothing
                self.skipTest("this account can read a 000 file")
            fact = gate_status.facts(self.root)
        finally:
            lease.chmod(0o644)
        self.assertNotEqual(gate_status.IDLE, fact["state"], fact)
        self.assertIsNotNone(gate_status.refusal(fact))

    def test_a_symbolic_link_is_never_a_missing_lease(self) -> None:
        """R2-F1: `Path.exists()` follows links, so a dangling link read as "absent" and a link
        to /dev/null read as "empty" — both made the Gate say idle while a lease path existed."""
        from goal_coordinator import gate_status

        (self.root / "write-gate.json").symlink_to("/nonexistent")
        fact = gate_status.facts(self.root)
        self.assertNotEqual(gate_status.IDLE, fact["state"], fact)
        self.assertIn("symbolic link", str(fact.get("detail") or fact.get("error")))
        (self.root / "write-gate.json").unlink()
        (self.root / "write-gate.json").symlink_to("/dev/null")
        fact = gate_status.facts(self.root)
        self.assertNotEqual(gate_status.IDLE, fact["state"], fact)

    def test_a_zero_byte_lease_is_never_idle(self) -> None:
        """R2-F5: `write_lease` is atomic (tmp + os.replace); 2,013,403 samples across a live
        hold never saw a zero-byte lease, so an empty one is not the acquire window."""
        from goal_coordinator import gate_status

        (self.root / "write-gate.json").write_text("")
        fact = gate_status.facts(self.root)
        self.assertNotEqual(gate_status.IDLE, fact["state"], fact)

    def test_a_lease_file_with_no_token_is_never_idle(self) -> None:
        """Parseable JSON is not proof of a lease the Gate wrote, and it is not proof of
        absence either: the file is there and the Gate says it holds nothing."""
        from goal_coordinator import gate_status

        (self.root / "write-gate.json").write_text('{"ticket_id": "T-REAL"}')
        fact = gate_status.facts(self.root)
        self.assertNotEqual(gate_status.IDLE, fact["state"], fact)

    def test_an_absent_lease_file_is_still_idle(self) -> None:
        from goal_coordinator import gate_status

        fact = gate_status.facts(self.root)
        self.assertEqual(gate_status.IDLE, fact["state"], fact)
        self.assertIsNone(gate_status.refusal(fact))


if __name__ == "__main__":
    unittest.main()
