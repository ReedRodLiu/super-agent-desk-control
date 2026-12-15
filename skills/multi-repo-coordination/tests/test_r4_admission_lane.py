"""SPEC-GAP-2 acceptance: the REAL ``coordination.py admit`` lane consumes a
signed round authorization. Negative 13 (dispatch without a per-Issue Tier-2
signature) is exercised on the goal lane where Tier-2 lives
(test_r4_round_admission.py); negative 15 is split: the portfolio deny here,
the ledger real_level0_verified pin on the goal lane.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import r4_admission_support as r4
import m4b_test_support as support

COORDINATION = r4.COORDINATION


class AdmissionLane(unittest.TestCase):
    _scene = None

    @classmethod
    def setUpClass(cls):
        cls._tmp = support.temporary_root()
        cls.addClassCleanup(cls._tmp.cleanup)
        cls._scene = r4.build(Path(cls._tmp.name))

    def setUp(self):
        # tests mutate the scene (portfolio state, gh head, scope file);
        # restore the pristine fixture state before each case.
        scene = self._scene
        r4.set_head(scene, "acme/alpha", scene["heads"]["acme/alpha"])
        r4.set_head(scene, "acme/beta", scene["heads"]["acme/beta"])
        r4.set_repo_id(scene, "acme/alpha", r4.REPO_ID["acme/alpha"])
        r4.set_repo_id(scene, "acme/beta", r4.REPO_ID["acme/beta"])
        r4.set_portfolio_state(scene, "alpha", "ACTIVE")
        r4.set_portfolio_state(scene, "beta", "ACTIVE")

    def tearDown(self):
        if self._scene["gh_state"].exists():
            pass

    # -- helpers ------------------------------------------------------------
    def _auth_file(self, document: dict, name: str = "auth.json") -> Path:
        path = self._scene["root"] / name
        path.write_text(json.dumps(document, indent=2, sort_keys=True))
        return path

    def _admit_auth(self, document: dict, **kwargs):
        path = self._auth_file(document)
        return r4.run_admit(self._scene, "--authorization", str(path),
                            "--public-key", str(self._scene["public_key"]),
                            **kwargs)

    # -- positive control ---------------------------------------------------------
    def test_positive_control_write_admission_with_signed_authorization(self):
        result = self._admit_auth(r4.make_authorization(self._scene))
        self.assertEqual(result.get("reasons"), [], str(result))
        self.assertEqual(result["_exit"], 0, str(result))
        self.assertTrue(result["allowed"])
        self.assertTrue(result["writes_authorized"])
        self.assertEqual(result["provenance"]["source"], "coordination admit")
        self.assertEqual(result["provenance"]["verification"], "ed25519 operator-supplied-public-key")
        self.assertEqual(result["provenance"]["advisory_boundary"],
                         "same-UID advisory control, not OS isolation")
        self.assertRegex(result["provenance"]["admission_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(result["provenance"]["repository"], "acme/beta")
        self.assertEqual(result["provenance"]["repository_id"], 702)
        # the signed document is echoed so `goal init` consumes this very output
        self.assertEqual(result["authorization"]["kind"], "m4-c1-round-authorization")
        self.assertIn("signature", result["authorization"])

    # -- regression: lane without the flag is behaviorally identical ------------------
    def test_negative_1_write_without_authorization_is_refused(self):
        result = r4.run_admit(self._scene)
        self.assertEqual(result["_exit"], 1)
        self.assertFalse(result["allowed"])
        self.assertIs(result["writes_authorized"], False)
        self.assertIn("WRITE_NOT_AUTHORIZED_THIS_ROUND", r4.reason_codes(result))
        self.assertNotIn("provenance", result)
        self.assertNotIn("authorization", result)

    def test_read_lane_unchanged_and_takes_no_authorization(self):
        result = r4.run_admit(self._scene, action="read")
        self.assertEqual(result["_exit"], 0, str(result))
        self.assertTrue(result["allowed"])
        self.assertIs(result["writes_authorized"], False)
        self.assertNotIn("provenance", result)
        # --authorization is meaningless for the read lane: usage error
        path = self._auth_file(r4.make_authorization(self._scene))
        refused = r4.run_admit(self._scene, "--authorization", str(path),
                               "--public-key", str(self._scene["public_key"]),
                               action="read")
        self.assertEqual(refused["_exit"], 2, str(refused))

    # -- forged / signature negatives -------------------------------------------
    def test_negative_2_forged_unsigned_json_refused(self):
        document = r4.make_authorization(self._scene, signed=False)
        result = self._admit_auth(document)
        self.assertEqual(result["_exit"], 1)
        self.assertFalse(result["allowed"])
        self.assertIs(result["writes_authorized"], False)
        self.assertIn("ROUND_AUTH_MALFORMED", r4.reason_codes(result))
        self.assertNotIn("authorization", result)  # nothing echoed, nothing consumed

    def test_negative_3_wrong_signature_refused(self):
        other_private = self._scene["root"] / "keys" / "forger-private.pem"
        other_public = self._scene["root"] / "keys" / "forger-public.pem"
        from goal_coordinator import signing
        signing.generate_keypair(other_private, other_public)
        document = r4.make_authorization(self._scene, private_key=other_private)
        result = self._admit_auth(document)  # pinned key is the scene key
        self.assertEqual(result["_exit"], 1)
        self.assertIn("ROUND_AUTH_SIGNATURE_INVALID", r4.reason_codes(result))
        self.assertFalse(result["writes_authorized"])

    def test_forged_provenance_less_self_report_dict_refused(self):
        # legacy field-only dicts (allowed/human/issue/expires_at) are no
        # admission: without a verified signature nothing authorizes writes.
        legacy = {"human": True, "repository": "acme/beta", "project_id": "beta",
                  "issue": 12, "expires_at": "2099-01-01T00:00:00Z",
                  "allowed": True, "real_level0_verified": True}
        result = self._admit_auth(legacy)
        self.assertEqual(result["_exit"], 1)
        self.assertFalse(result["writes_authorized"])
        self.assertIn("ROUND_AUTH_MALFORMED", r4.reason_codes(result))

    def test_missing_pinned_public_key_refused(self):
        path = self._auth_file(r4.make_authorization(self._scene))
        result = r4.run_admit(self._scene, "--authorization", str(path))
        self.assertEqual(result["_exit"], 1)
        self.assertIn("PUBLIC_KEY_NOT_PINNED", r4.reason_codes(result))
        self.assertFalse(result["writes_authorized"])

    # -- expiry / revocation ---------------------------------------------------------
    def test_negative_4_expired_refused(self):
        document = r4.make_authorization(self._scene, issued_offset=-7200, expires_offset=-60)
        result = self._admit_auth(document)
        self.assertEqual(result["_exit"], 1)
        self.assertIn("ROUND_AUTH_EXPIRED", r4.reason_codes(result))

    def test_negative_5_revoked_refused_by_id_and_by_nonce(self):
        document = r4.make_authorization(self._scene)
        by_id = r4.revoke(self._scene, authorization_id=document["authorization_id"])
        result = r4.run_admit(self._scene, "--authorization", str(self._auth_file(document)),
                              "--public-key", str(self._scene["public_key"]),
                              "--revocations", str(by_id))
        self.assertEqual(result["_exit"], 1)
        self.assertIn("ROUND_AUTH_REVOKED", r4.reason_codes(result))
        fresh = r4.make_authorization(self._scene, authorization_id="22222222-2222-4333-8444-555555555555")
        by_nonce = r4.revoke(self._scene, nonce=None)
        by_nonce.unlink()  # replace with a nonce-only list
        by_nonce.write_text(json.dumps({"nonce": fresh["nonce"]}) + "\n")
        result = r4.run_admit(self._scene, "--authorization", str(self._auth_file(fresh)),
                              "--public-key", str(self._scene["public_key"]),
                              "--revocations", str(by_nonce))
        self.assertIn("ROUND_AUTH_REVOKED", r4.reason_codes(result))

    def test_not_yet_valid_ttl_too_long_actions_widened_ticket_limit(self):
        document = r4.make_authorization(self._scene, issued_offset=300, expires_offset=3900)
        result = self._admit_auth(document)
        self.assertIn("ROUND_AUTH_NOT_YET_VALID", r4.reason_codes(result))

        document = r4.make_authorization(self._scene, issued_offset=-60, expires_offset=86400 + 60)
        self.assertIn("ROUND_AUTH_TTL_TOO_LONG",
                      r4.reason_codes(self._admit_auth(document)))

        document = r4.make_authorization(
            self._scene, actions={"issue_create": True, "pr_create": True,
                                  "branch_push": True, "merge": True})
        self.assertIn("ROUND_AUTH_ACTIONS_WIDENED",
                      r4.reason_codes(self._admit_auth(document)))

        document = r4.make_authorization(self._scene, actions={"deploy_pets": True})
        self.assertIn("ROUND_AUTH_ACTIONS_WIDENED",
                      r4.reason_codes(self._admit_auth(document)))

    def test_negative_9_max_tickets_three_refused(self):
        document = r4.make_authorization(self._scene, max_tickets=3)
        result = self._admit_auth(document)
        self.assertEqual(result["_exit"], 1)
        self.assertIn("ROUND_AUTH_TICKET_LIMIT", r4.reason_codes(result))
        # one and two stay allowed by the pin itself (admission facts decide)
        ok = self._admit_auth(r4.make_authorization(self._scene, max_tickets=1,
                                                    authorization_id="33333333-3333-4333-8444-555555555555"))
        self.assertTrue(ok["allowed"], str(ok))

    # -- binding to live facts ------------------------------------------------------
    def test_negative_7_wrong_repository_id_refused(self):
        document = r4.make_authorization(self._scene, repository_id=701)  # alpha's id
        result = self._admit_auth(document)
        self.assertIn("ROUND_REPO_ID_MISMATCH", r4.reason_codes(result))

    def test_negative_8_authorization_for_repo_alpha_admits_nothing_on_beta(self):
        document = r4.make_authorization(self._scene, repository="acme/alpha", project_id="alpha")
        result = self._admit_auth(document)
        codes = r4.reason_codes(result)
        self.assertIn("ROUND_REPO_MISMATCH", codes)
        self.assertIn("ROUND_PROJECT_MISMATCH", codes)
        self.assertFalse(result["writes_authorized"])

    def test_negative_10_environment_mismatch_refused(self):
        document = r4.make_authorization(self._scene, environment="Windows-Workstation-01")
        result = self._admit_auth(document)
        self.assertIn("ROUND_ENVIRONMENT_MISMATCH", r4.reason_codes(result))

    def test_negative_11_portfolio_project_waiting_refused_despite_valid_authorization(self):
        r4.set_portfolio_state(self._scene, "beta", "WAITING")
        result = self._admit_auth(r4.make_authorization(self._scene))
        self.assertEqual(result["_exit"], 1)
        self.assertFalse(result["allowed"])
        codes = r4.reason_codes(result)
        self.assertTrue(any(code.startswith("PROJECT_STATE") for code in codes), codes)
        # policy gate refuses even with a signed authorization present
        self.assertFalse(result["writes_authorized"])

    def test_negative_12_head_mismatch_refused(self):
        other = support.init_repo(self._scene["root"] / "workspaces" / "elsewhere", "acme/elsewhere")
        r4.set_head(self._scene, "acme/beta", other)
        result = self._admit_auth(r4.make_authorization(self._scene))
        self.assertEqual(result["_exit"], 1)
        self.assertFalse(result["writes_authorized"])
        codes = r4.reason_codes(result)
        self.assertTrue(any("HEAD" in code for code in codes), codes)

    def test_unreadable_gh_still_refuses_round_admission(self):
        # repo id cannot be fetched → the binding cannot be checked → refuse
        broken = self._scene["root"] / "gh-broken"
        broken.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(3)\n")
        broken.chmod(0o755)
        result = r4.run_admit(self._scene, "--authorization",
                              str(self._auth_file(r4.make_authorization(self._scene))),
                              "--public-key", str(self._scene["public_key"]),
                              "--gh", str(broken))
        # The repo id cannot be read, so the binding cannot be checked: the lane
        # refuses (exit 1) naming both the unprovable binding and the GitHub
        # unreadability. This matches the baseline lane, which also refuses with
        # exit 1 rather than crashing.
        self.assertEqual(result["_exit"], 1)
        self.assertFalse(result["allowed"])
        self.assertFalse(result["writes_authorized"])
        codes = r4.reason_codes(result)
        self.assertIn("ROUND_REPO_ID_MISMATCH", codes)

    # -- negative 15: the formal Level-0 gate still denies ------------------------------
    def test_negative_15_formal_portfolio_admit_still_denies_write(self):
        proc = subprocess.run(
            [sys.executable, str(r4.PORTFOLIO), "admit", "--control-repo",
             str(self._scene["control"]), "--repository", "acme/beta",
             "--action", "write", "--project", "beta", "--format", "json"],
            capture_output=True, text=True)
        self.assertIn(proc.returncode, (1, 2), proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload.get("allowed", True))
        # and it is not consulting any round authorization
        self.assertNotIn("authorization", payload)

    # -- negative 16: a substituted scope document cannot widen ---------------------------
    def test_negative_16_scope_substitution_cannot_widen(self):
        scene = self._scene
        for mutate, needle in (
            ({"mode": "READ_WRITE"}, "M4B_SCOPE_MODE_NOT_READ_ONLY"),
            ({"actions": {"read": "allow", "write": "allow", "pr": "deny",
                          "merge": "deny", "memory_write": "deny"}},
             "M4B_SCOPE_WRITE_NOT_DENIED"),
        ):
            tampered = json.loads(scene["scope"].read_text())
            tampered.update(mutate)
            path = scene["root"] / "tampered-scope.json"
            path.write_text(json.dumps(tampered, indent=2, sort_keys=True))
            result = self._admit_auth(r4.make_authorization(scene), scope=path)
            self.assertEqual(result["_exit"], 2, str(result))
            self.assertTrue(needle in json.dumps(result), f"{needle} missing: {result}")
        # adding an authorization cannot widen: still exactly two entries,
        # READ_ONLY, writes never dispatchable for the third repo
        result = self._admit_auth(r4.make_authorization(scene, repository="acme/elsewhere",
                                                         project_id="elsewhere"),
                                  repository="acme/elsewhere")
        self.assertEqual(result["_exit"], 1)
        self.assertIn("REPOSITORY_NOT_WHITELISTED", r4.reason_codes(result))

    def test_scope_entries_cannot_be_a_single_repo_via_authorization(self):
        tampered = json.loads(self._scene["scope"].read_text())
        tampered["entries"] = [tampered["entries"][1]]
        path = self._scene["root"] / "one-entry-scope.json"
        path.write_text(json.dumps(tampered, indent=2, sort_keys=True))
        result = self._admit_auth(r4.make_authorization(self._scene), scope=path)
        self.assertEqual(result["_exit"], 2)
        self.assertTrue("M4B_SCOPE_ENTRY_COUNT" in json.dumps(result), str(result))


class TheRetiredLaneCannotAuthorizeByDefault(unittest.TestCase):
    """M3-T1 (architecture review D-3): the round artifact still verifies, but the DEFAULT
    admission path must not report it as write authority. The R4 evidence lane has to ask
    for the retired lane explicitly, and even then ``goal init`` refuses the artifact, so
    the lane can never start a Goal."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = support.temporary_root()
        cls.addClassCleanup(cls._tmp.cleanup)
        cls._scene = r4.build(Path(cls._tmp.name))

    def _admit(self, document: dict, *, legacy: bool) -> dict:
        path = self._scene["root"] / ("auth-legacy.json" if legacy else "auth-default.json")
        path.write_text(json.dumps(document, indent=2, sort_keys=True))
        return r4.run_admit(self._scene, "--authorization", str(path),
                            "--public-key", str(self._scene["public_key"]), legacy=legacy)

    def test_a_round_artifact_reports_no_write_authority_without_the_flag(self) -> None:
        result = self._admit(r4.make_authorization(self._scene), legacy=False)
        self.assertIn("WRITE_AUTHORIZATION_LEGACY_LANE", r4.reason_codes(result))
        self.assertFalse(result["writes_authorized"])
        self.assertFalse(result["allowed"])

    def test_the_explicit_lane_still_reproduces_the_historical_verdict(self) -> None:
        result = self._admit(r4.make_authorization(self._scene), legacy=True)
        self.assertNotIn("WRITE_AUTHORIZATION_LEGACY_LANE", r4.reason_codes(result))
        self.assertTrue(result["writes_authorized"])

    def test_an_unknown_kind_is_not_treated_as_authority(self) -> None:
        """S10 (security review pass 3): the S8 allowlist fix needs its own lock.

        `_authorization_reasons` is only ever reached with a *verified* payload, so this
        drives it directly: reverting the unknown-kind branch to `is_signed = True`
        must fail here, not only in a reviewer's worktree.
        """
        import m4b_policy

        entry = {"repository": "acme/beta", "project_id": "beta"}

        def payload(kind: str) -> dict:
            return {"kind": kind, "authorization_id": "a" * 36, "nonce": "n" * 16,
                    "repository": "acme/beta", "project_id": "beta",
                    "expires_at": "2999-01-01T00:00:00Z", "signature": "S" * 86}

        codes = {item["code"]
                 for item in m4b_policy._authorization_reasons(entry, payload("m4-c1-not-a-kind"))}
        self.assertIn("WRITE_AUTHORIZATION_KIND_UNKNOWN", codes)
        self.assertIn("WRITE_AUTHORIZATION_NOT_HUMAN", codes,
                      "an unknown kind must not bypass the self-report checks either")
        legacy = {item["code"] for item in m4b_policy._authorization_reasons(
            entry, payload("m4-c1-round-authorization"))}
        self.assertIn("WRITE_AUTHORIZATION_LEGACY_LANE", legacy)
        self.assertNotIn("WRITE_AUTHORIZATION_KIND_UNKNOWN", legacy)


if __name__ == "__main__":
    unittest.main()
