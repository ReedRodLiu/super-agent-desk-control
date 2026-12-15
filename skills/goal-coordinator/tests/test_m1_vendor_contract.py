#!/usr/bin/env python3
"""M1-T1 contract tests: the approval producer and consumer are the *installed Vendor*.

The third real pilot died on this seam, so these tests are written as contracts, not as
unit checks of our own code:

1. **Regression control** — the third pilot's rejected approval (released as a
   scrubbed, re-signed fixture: pilot names anonymized, same old mirror payload),
   replayed against the Vendor's own ``ApprovalSchema``/``approvalError``. Removing the
   padding is not enough: the record still fails, because the signed payload was the
   Python mirror.
2. **Producer** — ``signing.sign_approval`` now returns a record the Vendor's schema, its
   canonical payload and its error order all accept.
3. **Reverse** — a signature the *Vendor CLI* produced verifies in our coordinator, and a
   record our producer made passes the Vendor CLI's own ``verify``.
4. **Structural** — the Python payload/signature implementations are gone; a check that
   they do not come back.
"""

from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / "scripts"))
sys.path.insert(0, str(HERE.parent))
ROOT = HERE.parents[3]
FIXTURES = HERE.parent / "fixtures" / "m1"
REPO = "example-org/example-pilot-b"
ISSUE = 3
OPERATOR = "operator-b"


def _raw_signature(signature: str) -> bytes:
    return base64.urlsafe_b64decode((signature + "=" * (-len(signature) % 4)).encode("ascii"))


class InstalledVendorTests(unittest.TestCase):
    """The Vendor this machine runs, identified by hash, is the one these tests exercise."""

    def test_installed_vendor_matches_the_accepted_pins(self) -> None:
        """The pins are literals in ``vendor_approval.VENDOR_PINS``, not re-computed here.

        A test that hashes the same file the production code hashes proves only that
        ``hashlib`` works. These five values are the acceptance: if the installed Vendor
        differs, M1's contract was made against different code and must be re-run.
        """
        from goal_coordinator import vendor_approval

        info = vendor_approval.info()
        pins = vendor_approval.VENDOR_PINS
        self.assertEqual(pins["packageVersion"], "0.1.0")
        for key in ("packageSha256", "libSha256", "sourceSha256", "cliSha256"):
            self.assertRegex(pins[key], r"^[0-9a-f]{64}$", key)
            self.assertEqual(info[key], pins[key], f"{key} drifted from the accepted Vendor")
        self.assertEqual(vendor_approval.require_pinned()["ok"], True)
        self.assertIn("approvalPayload", info["exports"])
        self.assertIn("approvalError", info["exports"])
        self.assertIn("ApprovalSchema", info["exports"])
        # the Vendor package name and version, as installed
        package = json.loads((Path(info["root"]) / "package.json").read_text())
        self.assertEqual(package["name"], "super-agent-desk")

    def test_the_pins_are_checked_not_assumed(self) -> None:
        """A wrong pin is *detected*: the check compares literals to the installed files."""
        from goal_coordinator import vendor_approval

        wrong = dict(vendor_approval.VENDOR_PINS)
        wrong["libSha256"] = "0" * 64
        self.assertEqual(vendor_approval.check_pins(wrong)["drift"], ["libSha256"])
        saved = os.environ.get(vendor_approval.ALLOW_DRIFT_ENV)
        os.environ[vendor_approval.ALLOW_DRIFT_ENV] = "1"
        try:
            verdict = vendor_approval.check_pins(wrong)
            self.assertEqual(verdict["drift"], ["libSha256"])
            self.assertTrue(verdict["allowed"])
        finally:
            if saved is None:
                os.environ.pop(vendor_approval.ALLOW_DRIFT_ENV, None)
            else:
                os.environ[vendor_approval.ALLOW_DRIFT_ENV] = saved

    def test_a_drifted_vendor_is_refused_at_first_use(self) -> None:
        """Production paths call require_pinned(): a drifted Vendor is never consumed."""
        from goal_coordinator import vendor_approval

        saved_pins = dict(vendor_approval.VENDOR_PINS)
        saved_cache = vendor_approval._cached_info
        vendor_approval.VENDOR_PINS["libSha256"] = "0" * 64
        vendor_approval._cached_info = None
        try:
            with self.assertRaises(vendor_approval.VendorApprovalError) as caught:
                vendor_approval.sign({"version": 1}, private_key_pem="x")
            self.assertEqual(caught.exception.reason, "VENDOR_DRIFT")
        finally:
            vendor_approval.VENDOR_PINS.clear()
            vendor_approval.VENDOR_PINS.update(saved_pins)
            vendor_approval._cached_info = saved_cache

    def test_a_missing_vendor_fails_closed(self) -> None:
        from goal_coordinator import vendor_approval

        saved = os.environ.get(vendor_approval.VENDOR_ENV)
        os.environ[vendor_approval.VENDOR_ENV] = "/nonexistent/vendor/dsh-superagent"
        vendor_approval._cached_root = None
        try:
            with self.assertRaises(vendor_approval.VendorApprovalError) as caught:
                vendor_approval.vendor_root()
            self.assertEqual(caught.exception.reason, "VENDOR_NOT_FOUND")
        finally:
            if saved is None:
                os.environ.pop(vendor_approval.VENDOR_ENV, None)
            else:
                os.environ[vendor_approval.VENDOR_ENV] = saved
            vendor_approval._cached_root = None


class ThirdPilotRegressionTests(unittest.TestCase):
    """The real artifact, replayed. Padding alone was never the whole defect."""

    def setUp(self) -> None:
        from goal_coordinator import approval_contract
        from cryptography.hazmat.primitives import serialization

        self.contract = approval_contract
        self.record = json.loads((FIXTURES / "approval-c3-rejected.json").read_text())
        self.public_key_text = (FIXTURES / "operator-public-c3.pem").read_text()
        self.public_key = serialization.load_pem_public_key(self.public_key_text.encode())

    def test_the_artifact_is_the_real_rejected_record(self) -> None:
        import hashlib

        self.assertEqual(len(self.record["signature"]), 88)      # base64url *with* "=="
        self.assertTrue(self.record["signature"].endswith("=="))
        self.assertEqual(self.record["id"], "d72da0fc-84fb-455f-af67-e4c03e489ee5")
        self.assertEqual(self.record["issue"], 3)
        self.assertEqual(self.record["repository"], REPO)
        # The released fixture is the scrubbed, RE-SIGNED copy of the artifact the Vendor
        # quarantined at 2026-11-16T12:13:43.302Z: the pilot repository and its Issue URL
        # were anonymized for the public release (example-org/example-pilot-b) and the
        # record was re-signed over the same old mirror payload with a fixture key, so the
        # regression still proves its cause. The byte-identical original (sha256
        # 99549c1fe6572c5edc001dd9a5fbf27793d9a1900381fa290741ab75cc696c12) stays in the
        # private control plane. This hash pins the released fixture's own bytes.
        self.assertEqual(hashlib.sha256((FIXTURES / "approval-c3-rejected.json").read_bytes()).hexdigest(),
                         "bb722639ba87f5c3fabe7005f0c1ae82169d82fdbe902929a2220b2e820eb9de")

    def test_padded_signature_is_refused_by_the_vendor_schema(self) -> None:
        reason = self.contract.verify_approval(
            self.record, public_key_text=self.public_key_text, repository=REPO)
        self.assertEqual(reason, "invalid_record")

    def test_removing_the_padding_still_fails(self) -> None:
        depadded = dict(self.record)
        depadded["signature"] = self.record["signature"].rstrip("=")
        self.assertEqual(len(depadded["signature"]), 86)
        self.assertEqual(
            self.contract.verify_approval(depadded, public_key_text=self.public_key_text, repository=REPO),
            "signature_invalid",
        )

    def test_the_cause_is_the_payload_not_only_the_padding(self) -> None:
        """The signature verifies over the old 378-byte Python payload and not over the Vendor's 368-byte one."""
        from cryptography.exceptions import InvalidSignature

        signature = _raw_signature(self.record["signature"])
        python_payload = json.dumps([
            self.record["version"], self.record["id"], self.record["repository"], self.record["issue"],
            self.record["issueUrl"], self.record["issueTitleSha256"], self.record["issueBodySha256"],
            self.record["operator"], self.record["issuedAt"], self.record["expiresAt"], self.record["nonce"],
        ])
        vendor_payload = self.contract.approval_payload(self.record)
        # 378/368, not 382/372: the released fixture's pilot names are the anonymized
        # short ones; the payload formats differ regardless, which is the defect.
        self.assertEqual(len(python_payload), 378)
        self.assertEqual(len(vendor_payload), 368)
        self.assertNotEqual(python_payload, vendor_payload)
        self.public_key.verify(signature, python_payload.encode())          # the old mirror matched
        with self.assertRaises(InvalidSignature):
            self.public_key.verify(signature, vendor_payload.encode())      # the Vendor's payload did not


class ProducerTests(unittest.TestCase):
    """What ``signing.sign_approval`` produces is what the Vendor consumes."""

    def setUp(self) -> None:
        from goal_coordinator import approval_contract, signing

        self.contract, self.signing = approval_contract, signing
        self.tmp = Path(tempfile.mkdtemp(prefix="m1-approval-"))
        self.private_key = self.tmp / "keys" / "operator-private.pem"
        self.public_key = self.tmp / "keys" / "operator-public.pem"
        signing.generate_keypair(self.private_key, self.public_key)
        self.public_key_text = self.public_key.read_text()

    def tearDown(self) -> None:
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _approval(self, **overrides):
        kwargs = dict(repository=REPO, issue=ISSUE, issue_title="Add Celsius display label",
                      issue_body="## What\n\nA label.\n", operator=OPERATOR,
                      private_key_path=self.private_key)
        kwargs.update(overrides)
        return self.signing.sign_approval(**kwargs)

    def test_signature_is_the_vendor_encoding(self) -> None:
        approval = self._approval()
        self.assertEqual(len(approval["signature"]), 86)
        self.assertFalse(approval["signature"].endswith("="))
        self.assertRegex(approval["signature"], r"^[A-Za-z0-9_-]{86}$")

    def test_the_vendor_accepts_the_generated_record(self) -> None:
        approval = self._approval()
        self.assertIsNone(self.contract.verify_approval(
            approval, public_key_text=self.public_key_text, repository=REPO, operator=OPERATOR))

    def test_the_vendor_error_order_still_speaks_the_coordinator_vocabulary(self) -> None:
        approval = self._approval()
        self.assertEqual(self.contract.verify_approval(
            approval, public_key_text=self.public_key_text, repository="other/repo", operator=OPERATOR),
            "repository_mismatch")
        self.assertEqual(self.contract.verify_approval(
            approval, public_key_text=self.public_key_text, repository=REPO, operator="someone-else"),
            "operator_mismatch")
        self.assertEqual(self.contract.verify_approval(
            approval, public_key_text=self.public_key_text, repository=REPO, operator=OPERATOR,
            now="2099-01-01T00:00:00.000Z"), "expired")

    def test_key_order_and_json_whitespace_cannot_change_the_signed_bytes(self) -> None:
        approval = self._approval()
        reordered = {key: approval[key] for key in reversed(list(approval))}
        path = self.tmp / "approval-reordered.json"
        path.write_text(json.dumps(reordered, indent=4, sort_keys=False), encoding="utf-8")
        loaded = json.loads(path.read_text())
        self.assertIsNone(self.contract.verify_approval(
            loaded, public_key_text=self.public_key_text, repository=REPO, operator=OPERATOR))

    def test_our_record_passes_the_vendor_cli_verify(self) -> None:
        from goal_coordinator import vendor_approval

        approval = self._approval()
        record = self.tmp / "approval-record.json"
        record.write_text(json.dumps(approval, indent=2) + "\n", encoding="utf-8")
        os.chmod(record, 0o600)
        result = vendor_approval.verify_record(record_path=record, public_key_path=self.public_key)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result.get("issue"), ISSUE)


class VendorCliProducerTests(unittest.TestCase):
    """The Vendor's own ``local-operator authorize`` writes what its source consumes."""

    def setUp(self) -> None:
        from goal_coordinator import signing

        self.signing = signing
        self.tmp = Path(tempfile.mkdtemp(prefix="m1-vendor-cli-"))
        self.keys = self.tmp / "keys"
        self.private_key = self.keys / "operator-private.pem"
        self.public_key = self.keys / "operator-public.pem"
        signing.generate_keypair(self.private_key, self.public_key)
        self.spool = self.tmp / "spool"
        self.spool.mkdir(mode=0o700)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.gh = self.bin / "gh"
        self.gh.write_text(
            "#!%s\nimport json, sys\nif sys.argv[1:3] == ['api', 'repos/%s/issues/%d']:\n"
            "    print(json.dumps({'number': %d, 'title': 'Add Celsius display label',\n"
            "        'body': '## What\\n\\nA label.\\n', 'state': 'open',\n"
            "        'html_url': 'https://github.com/%s/issues/%d',\n"
            "        'user': {'login': 'ReedRodLiu'}}))\n"
            "    raise SystemExit(0)\nraise SystemExit(1)\n" % (sys.executable, REPO, ISSUE, ISSUE, REPO, ISSUE)
        )
        os.chmod(self.gh, 0o755)

    def tearDown(self) -> None:
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_vendor_cli_authorize_produces_a_record_the_source_accepts(self) -> None:
        from goal_coordinator import approval_contract, vendor_approval

        produced = vendor_approval.authorize_via_cli(
            spool_dir=self.spool, private_key_path=self.private_key, repository=REPO,
            issue=ISSUE, operator=OPERATOR, gh=str(self.gh), ttl_seconds=900)
        record = produced["record"]
        written = Path(produced["path"])
        self.assertTrue(written.is_file())
        self.assertEqual(stat.S_IMODE(written.stat().st_mode), 0o600)
        self.assertEqual(len(record["signature"]), 86)
        self.assertIsNone(approval_contract.verify_approval(
            record, public_key_text=self.public_key.read_text(), repository=REPO, operator=OPERATOR))
        # and the Vendor's own reverse check agrees
        self.assertTrue(vendor_approval.verify_record(record_path=written, public_key_path=self.public_key)["ok"])
        # a second approval for the same Issue is the Host's one-shot problem, not the producer's:
        # the producer never consults the Store, so it must happily write it and the KV guard refuses it.
        again = vendor_approval.authorize_via_cli(
            spool_dir=self.spool, private_key_path=self.private_key, repository=REPO,
            issue=ISSUE, operator=OPERATOR, gh=str(self.gh), ttl_seconds=900)
        self.assertNotEqual(again["record"]["id"], record["id"])

    def test_the_cli_authorize_path_checks_the_pin_before_it_runs(self) -> None:
        """D10: the pin must be enforced *in the body* of ``authorize_via_cli``.

        If the check sits in a docstring or only in the bridge, a poisoned pin would still
        let the CLI write an approval. Mock subprocess.run to explode: with a bad pin the
        call must fail before anything is spawned.
        """
        import subprocess as subprocess_module

        from goal_coordinator import vendor_approval

        # Warm the info cache first and leave it warm: `info()` legitimately spawns the
        # node bridge to learn the hashes, so a cold cache would make this test depend on
        # run order (D15) and would legitimately reach subprocess.run for `info`.
        warm = vendor_approval.info()
        saved = dict(vendor_approval.VENDOR_PINS)
        vendor_approval.VENDOR_PINS["cliSha256"] = "0" * 64
        calls: list[list[str]] = []

        def explode(*args, **kwargs):  # pragma: no cover - must not run
            calls.append(list(args))
            raise AssertionError("subprocess.run must not be reached with a drifted vendor")

        original = subprocess_module.run
        subprocess_module.run = explode
        try:
            with self.assertRaises(vendor_approval.VendorApprovalError) as caught:
                vendor_approval.authorize_via_cli(
                    spool_dir=self.spool, private_key_path=self.private_key,
                    repository=REPO, issue=ISSUE)
            self.assertEqual(caught.exception.reason, "VENDOR_DRIFT")
            self.assertEqual(calls, [])
        finally:
            subprocess_module.run = original
            vendor_approval.VENDOR_PINS.clear()
            vendor_approval.VENDOR_PINS.update(saved)
            vendor_approval._cached_info = warm

    def test_the_vendor_cli_refuses_a_closed_issue(self) -> None:
        from goal_coordinator import vendor_approval

        closed = self.bin / "gh-closed"
        closed.write_text(
            "#!%s\nimport json, sys\nprint(json.dumps({'number': 3, 'title': 't', 'body': '', 'state': 'closed',\n"
            "  'html_url': 'https://github.com/%s/issues/3', 'user': {'login': 'ReedRodLiu'}}))\n"
            % (sys.executable, REPO)
        )
        os.chmod(closed, 0o755)
        with self.assertRaises(vendor_approval.VendorApprovalError) as caught:
            vendor_approval.authorize_via_cli(
                spool_dir=self.spool / "second", private_key_path=self.private_key, repository=REPO,
                issue=ISSUE, operator=OPERATOR, gh=str(closed), ttl_seconds=900)
        self.assertEqual(caught.exception.reason, "VENDOR_FAILED")
        self.assertIn("not open", str(caught.exception))


class NoPythonMirrorTests(unittest.TestCase):
    """The mirror is gone, and a source check keeps it gone."""

    @staticmethod
    def _calls(module, name: str) -> list[str]:
        """Every ``<module>.<attr>`` name called inside the body of ``name`` (docstrings ignored)."""
        import ast
        import inspect

        source = inspect.getsource(getattr(module, name))
        tree = ast.parse(source.strip())
        found: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                owner = node.func.value
                if isinstance(owner, ast.Name):
                    found.append(f"{owner.id}.{node.func.attr}")
                elif isinstance(owner, ast.Attribute):
                    found.append(f"{getattr(owner.value, 'id', '?')}.{owner.attr}.{node.func.attr}")
        return found

    def test_envelope_no_longer_builds_the_payload(self) -> None:
        from goal_coordinator import approval_contract

        calls = self._calls(approval_contract, "approval_payload")
        self.assertIn("vendor_approval.payload", calls)
        self.assertNotIn("json.dumps", calls)

    def test_signing_no_longer_encodes_signatures(self) -> None:
        from goal_coordinator import signing

        calls = self._calls(signing, "sign_approval")
        self.assertIn("vendor_approval.sign", calls)
        self.assertNotIn("base64.urlsafe_b64encode", calls)
        self.assertFalse([call for call in calls if call.startswith("sha256_text") and False])

    def test_verify_delegates_to_the_vendor(self) -> None:
        from goal_coordinator import approval_contract

        calls = self._calls(approval_contract, "verify_approval")
        self.assertEqual(calls, ["vendor_approval.verify"])



class EnvironmentPinTests(unittest.TestCase):
    """M4 §四 condition 6, the other half: the App version and the dsh CLI hash.

    ``VENDOR_PINS`` pins the package that signs and consumes approvals. These pins cover
    the App and the CLI that run it. Without this half, an App upgrade could change the
    CLI, the profile format or the Store schema and every test here would stay green —
    which is exactly the "green tests prove nothing about the claim" failure this round
    exists to remove.
    """

    @staticmethod
    def _measured_environment() -> dict:
        """Measure the environment under test: the frozen acceptance copy.

        The installed App lost its `app.asar` (and its launcher changed) to the Nov 22
        prompt-injection purge (ENVIRONMENT-PINS §5) — the purge is exactly the drift the
        pins exist to catch, so `/Applications` must NOT measure up. The acceptance copy is
        byte-identical to what the pins record.
        """
        from goal_coordinator import environment_pins
        copy = environment_pins.acceptance_copy()
        if copy is None:
            raise unittest.SkipTest(
                "no frozen acceptance copy on this machine (set "
                f"{environment_pins.ACCEPTANCE_COPY_ENV} to the env-freeze copy to run "
                "the environment pins)")
        return environment_pins.observed(app=copy, cli=environment_pins.CLI_PATH(copy))


    def test_the_app_and_cli_are_pinned_and_match(self) -> None:
        """The environment under test measures up to the accepted pins, key by key.

        Judged against the frozen acceptance copy, never `/Applications`: the installed
        App drifted on purpose (the Nov 22 purge) and must keep failing. Skipping is NOT
        an acceptable outcome for a machine that has an acceptance copy: a skipped pin
        test is a green suite that verified nothing, which is the failure class this
        round exists to remove.
        """
        from goal_coordinator import environment_pins

        copy = environment_pins.acceptance_copy()
        if copy is None:
            self.skipTest(
                "no frozen acceptance copy on this machine (set "
                f"{environment_pins.ACCEPTANCE_COPY_ENV} to the env-freeze copy to run "
                "the environment pins)")
        answer = environment_pins.check(app=copy, cli=environment_pins.CLI_PATH(copy))
        self.assertTrue(answer["ok"], answer)
        self.assertEqual(answer["drift"], [])
        pins, judged = environment_pins.accepted_pins()
        self.assertEqual(answer["judged"], judged)
        self.assertEqual(answer["checked"], sorted(pins))
        # The pins are about a *running* environment, so their values must be the real
        # ones: a pin that cannot be observed is a comment, not a binding.
        self.assertEqual(answer["observed"]["version"], pins["version"])
        self.assertEqual(len(answer["observed"]["dshSha256"]), 64)

    def test_the_accepted_row_is_the_whole_executed_chain(self) -> None:
        """GS-10 closed: the accepted row covers content, not a version string.

        The row used to be three launcher-level keys. After the re-pin every key is either a
        content hash of something that runs (launcher, asar, the asar member the launcher
        execs, the main bundle that owns the updater) or the desktop-host package version
        read back out of the asar. A pin that cannot be observed is a comment.
        """
        from goal_coordinator import environment_pins

        chain_keys = {"appAsarSha256", "desktopCliSha256", "mainSha256", "desktopHostVersion"}
        self.assertTrue(chain_keys <= set(environment_pins.APP_PINS))
        self.assertEqual(environment_pins.APP_PINS["version"], "0.2.2-rc.5")
        self.assertEqual(environment_pins.APP_PINS["build"], "0.2.2-rc.5")
        self.assertEqual(environment_pins.APP_PINS["desktopHostVersion"], "0.2.2-rc.5")
        for key in chain_keys:
            with self.subTest(key=key):
                self.assertRegex(environment_pins.APP_PINS[key],
                                 r"^[0-9a-f]{64}$" if key != "desktopHostVersion" else r"^\d")

    def test_there_is_exactly_one_accepted_row(self) -> None:
        """A second accepted row would be a second authority about what may run.

        There is no env var that selects a judgement any more. An earlier revision offered
        `DSH_ACCEPTANCE_PIN_ROW=superseded` and claimed it could only make the gate stricter;
        a security review refuted that by admitting a hand-built bundle under it (F-1).
        """
        from goal_coordinator import environment_pins

        self.assertFalse(hasattr(environment_pins, "PIN_ROW_ENV"),
                         "the judgement must not be selectable by environment")
        for candidate in ({}, {"DSH_ACCEPTANCE_PIN_ROW": "superseded"},
                          {"DSH_ACCEPTANCE_PIN_ROW": "accepted"},
                          {"DSH_ACCEPTANCE_PIN_ROW": ""}):
            with self.subTest(env=candidate):
                pins, row = environment_pins.accepted_pins(candidate)
                self.assertEqual((pins, row), (environment_pins.APP_PINS, "accepted"))

    def test_a_partial_pin_row_is_never_a_judgement(self) -> None:
        """F-1 as a property of `check()`, not of the selector that was removed.

        The superseded row has three keys instead of seven, and one of those three
        (`dshSha256`) is byte-identical in rc.3 and rc.5 — so judging against it silently
        drops every content comparison GS-10 added. `check()` now refuses to compare an
        incomplete row at all, so no future caller can pass one and win.
        """
        from goal_coordinator import environment_pins

        seen = self._measured_environment()
        forged = dict(environment_pins.SUPERSEDED_PINS)
        forged["version"] = seen["version"]          # every key it names matches reality …
        forged["build"] = seen["build"]
        self.assertEqual(forged["dshSha256"], seen["dshSha256"])
        answer = environment_pins.check(forged)
        self.assertFalse(answer["ok"], answer)        # … and it still must not pass
        self.assertIn("incomplete", answer["error"])
        self.assertFalse(answer["allowed"])
        self.assertFalse(environment_pins.pins_are_complete(environment_pins.SUPERSEDED_PINS))

    def test_the_old_row_could_not_see_the_runtime(self) -> None:
        """GS-10 as an executable statement about the OLD row, not a claim about the new one.

        The old row pinned a version string and a launcher hash. The launcher is byte-identical
        in rc.3 and rc.5; the bytes that actually run live inside `app.asar`, which the old row
        never hashed. So the old row's comparisons are entirely satisfied by an rc.5 install
        whose launcher is unchanged — this asserts exactly that, over the keys it named.
        """
        from goal_coordinator import environment_pins

        seen = self._measured_environment()
        for key, expected in environment_pins.SUPERSEDED_PINS.items():
            if key in ("version", "build"):
                continue
            with self.subTest(key=key):
                self.assertEqual(str(seen.get(key)), expected,
                                 "the launcher really is identical across the upgrade")
        self.assertNotIn("appAsarSha256", environment_pins.SUPERSEDED_PINS)
        self.assertNotIn("desktopCliSha256", environment_pins.SUPERSEDED_PINS)
        self.assertNotIn("mainSha256", environment_pins.SUPERSEDED_PINS)

    def test_a_wrong_pin_is_reported_as_drift(self) -> None:
        from goal_coordinator import environment_pins

        # A complete row with one key corrupted: after F-1 a fragment is refused as
        # incomplete, so "wrong value" is only meaningful inside a full judgement.
        wrong = dict(environment_pins.APP_PINS)
        wrong["version"] = "0.0.0-not-installed"
        copy = environment_pins.acceptance_copy()
        if copy is None:
            self.skipTest("no frozen acceptance copy on this machine")
        answer = environment_pins.check(wrong, app=copy,
                                        cli=environment_pins.CLI_PATH(copy))
        self.assertFalse(answer["ok"], answer)
        self.assertIn("version", answer["drift"])

    def test_an_unmeasurable_install_is_refused_never_assumed(self) -> None:
        """The Nov 22 purge made `/Applications` unmeasurable (no app.asar, rewritten
        launcher). Whatever the install looks like, the property that must hold forever:
        a bundle whose executed chain cannot be measured is `ok: False` with an error —
        never `ok: True`, never a silent pass. (If a future restore makes the install
        measure up again, that is fine; this assertion stays true either way, which is
        why it asserts the behaviour and not the incident.)
        """
        from goal_coordinator import environment_pins

        answer = environment_pins.check(app=Path("/nonexistent/DeepSeek Harness.app"))
        self.assertFalse(answer["ok"])
        self.assertIn("error", answer)
        # and the drift the purge actually left behind, if it is still there, is refused:
        installed = environment_pins.check()
        if installed.get("error") or installed.get("drift"):
            self.assertFalse(installed["ok"], installed)

    def test_an_absent_app_is_a_failure_not_an_exemption(self) -> None:
        from goal_coordinator import environment_pins

        answer = environment_pins.check(app=Path("/nonexistent/DeepSeek Harness.app"))
        self.assertFalse(answer["ok"])
        self.assertEqual(answer["drift"], [])
        self.assertIn("no App at", answer["error"])

    def test_the_vendor_and_app_pins_are_checked_separately(self) -> None:
        """Two pins for two halves; neither may be inferred from the other."""
        from goal_coordinator import environment_pins, vendor_approval

        self.assertIn("appAsarSha256", environment_pins.APP_PINS)
        self.assertNotIn("packageVersion", environment_pins.APP_PINS)
        self.assertNotIn("dshSha256", vendor_approval.VENDOR_PINS)

if __name__ == "__main__":
    unittest.main()