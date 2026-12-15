from __future__ import annotations

import copy
import json
import subprocess
import unittest
from unittest import mock

import m4b_test_support as support
from m4b_common import M4BError, normalize_repository
from m4b_policy import (build_admission, check_read, entry_for_repository, level0_gate_result,
                        load_scope, validate_scope)
from m4b_snapshot import PortfolioCLI


import sys as _sys
from pathlib import Path as _Path

_GOAL_SCRIPTS = _Path(__file__).resolve().parents[2] / "goal-coordinator" / "scripts"
if str(_GOAL_SCRIPTS) not in _sys.path:
    _sys.path.insert(0, str(_GOAL_SCRIPTS))

from goal_coordinator import round_admission as _round_admission  # noqa: E402


def _Verified(payload):
    """A wrapper MINTED the way the verifier mints one (review F-3b).

    A look-alike class or dict no longer suffices: ``m4b_policy`` asks the goal side
    to check the process-minted token. Tests mint through the same private factory
    the verifier uses, which is exactly the capability a hostile in-process caller
    lacks without importing the module internals.
    """
    return _round_admission._mint(payload, {"authorization_id": payload.get("authorization_id")})


class NormalizationTests(unittest.TestCase):
    def test_accepts_https_ssh_and_bare_owner_repo(self):
        for value in (
            "example-org/example-pilot",
            "https://github.com/example-org/example-pilot",
            "https://github.com/example-org/example-pilot.git",
            "git@github.com:example-org/example-pilot.git",
            "github.com/example-org/example-pilot/",
        ):
            self.assertEqual(normalize_repository(value), "example-org/example-pilot")

    def test_rejects_non_github_and_ambiguous_values(self):
        for value in ("https://gitlab.com/a/b", "file:///tmp/repo", "just-a-name", ""):
            with self.assertRaises(M4BError):
                normalize_repository(value)


class ScopeTests(unittest.TestCase):
    def test_repository_scope_has_exactly_two_entries_and_no_third(self):
        scope = load_scope()
        self.assertEqual(validate_scope(scope)["errors"], [])
        self.assertIsNotNone(entry_for_repository(scope, "example-org/example-pilot"))
        self.assertIsNotNone(entry_for_repository(scope, "example-org/example-business-app"))
        self.assertIsNone(entry_for_repository(scope, "ReedRodLiu/super-agent-desk-control"))

    def test_scope_refuses_a_third_entry(self):
        scope = copy.deepcopy(load_scope())
        scope["entries"].append(copy.deepcopy(scope["entries"][0]))
        errors = validate_scope(scope)["errors"]
        self.assertTrue(any("ENTRY_COUNT" in error or "DUPLICATE" in error for error in errors), errors)

    def test_scope_refuses_any_non_read_allow(self):
        scope = copy.deepcopy(load_scope())
        scope["actions"]["write"] = "allow"
        errors = validate_scope(scope)["errors"]
        self.assertIn("M4B_SCOPE_WRITE_NOT_DENIED", errors)


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = support.temporary_root()
        self.addCleanup(self.tmp.cleanup)
        self.snapshot = support.snapshot_for(
            support.Path(self.tmp.name), project_id="alpha", slug="acme/alpha")
        self.project = self.snapshot["_project"]
        self.entry = support.entry_for(project_id="alpha", slug="acme/alpha")

    def _admission(self, *, project=None, identity=None, entry=None, authorization=None):
        return build_admission(
            entry or self.entry,
            project or self.project,
            identity or self.snapshot["identity"],
            self.snapshot,
            authorization=authorization,
        )

    def test_clean_active_verified_repo_is_read_admitted_but_never_dispatch_admitted(self):
        admission = self._admission()
        self.assertTrue(admission["read"]["allowed"], admission["read"]["reasons"])
        self.assertFalse(admission["dispatch"]["allowed"])
        codes = {item["code"] for item in admission["dispatch"]["reasons"]}
        self.assertIn("WRITE_NOT_AUTHORIZED_THIS_ROUND", codes)

    def test_not_whitelisted_is_refused(self):
        self.assertIsNone(entry_for_repository(load_scope(), "acme/elsewhere"))

    def test_paused_project_is_refused(self):
        project = copy.deepcopy(self.project)
        project["states"]["portfolio"] = "PAUSED"
        admission = self._admission(project=project)
        self.assertFalse(admission["read"]["allowed"])
        self.assertIn("PROJECT_STATE_PAUSED", {r["code"] for r in admission["read"]["reasons"]})

    def test_blocked_and_sync_required_are_refused(self):
        for state in ("BLOCKED", "SYNC_REQUIRED"):
            project = copy.deepcopy(self.project)
            project["states"]["portfolio"] = state
            admission = self._admission(project=project)
            self.assertFalse(admission["read"]["allowed"])
            self.assertIn(f"PROJECT_STATE_{state}", {r["code"] for r in admission["read"]["reasons"]})

    def test_portfolio_project_id_repository_mismatch_is_refused(self):
        project = copy.deepcopy(self.project)
        project["canonical_repository"] = "https://github.com/acme/beta"
        admission = self._admission(project=project)
        self.assertFalse(admission["read"]["allowed"])
        self.assertIn("PROJECT_REPOSITORY_MISMATCH", {r["code"] for r in admission["read"]["reasons"]})

    def test_github_identity_mismatch_is_refused(self):
        identity = copy.deepcopy(self.snapshot["identity"])
        identity["github"]["match"] = False
        admission = self._admission(identity=identity)
        self.assertFalse(admission["read"]["allowed"])
        self.assertIn("GITHUB_REPOSITORY_MISMATCH", {r["code"] for r in admission["read"]["reasons"]})

    def test_local_origin_mismatch_is_refused(self):
        identity = copy.deepcopy(self.snapshot["identity"])
        identity["local"]["exists"] = True
        identity["local"]["remote_slug"] = "acme/beta"
        admission = self._admission(identity=identity)
        self.assertFalse(admission["read"]["allowed"])
        self.assertIn("LOCAL_REMOTE_MISMATCH", {r["code"] for r in admission["read"]["reasons"]})

    def test_active_but_stale_is_readable_and_not_dispatchable(self):
        project = copy.deepcopy(self.project)
        project["verification"]["status"] = "STALE"
        admission = self._admission(project=project)
        self.assertTrue(admission["read"]["allowed"], admission["read"]["reasons"])
        self.assertFalse(admission["dispatch"]["allowed"])
        codes = {item["code"] for item in admission["dispatch"]["reasons"]}
        self.assertIn("PROJECT_VERIFICATION_STALE", codes)
        self.assertIn("WRITE_NOT_AUTHORIZED_THIS_ROUND", codes)

    def test_conflict_verification_blocks_even_read(self):
        project = copy.deepcopy(self.project)
        project["verification"]["status"] = "CONFLICT"
        admission = self._admission(project=project)
        self.assertFalse(admission["read"]["allowed"])
        self.assertIn("PROJECT_VERIFICATION_CONFLICT", {r["code"] for r in admission["read"]["reasons"]})

    def test_not_accessible_workspace_is_refused(self):
        project = copy.deepcopy(self.project)
        project["workspace"]["access"] = "NOT_ACCESSIBLE"
        admission = self._admission(project=project)
        self.assertFalse(admission["read"]["allowed"])
        self.assertIn("WORKSPACE_NOT_ACCESSIBLE", {r["code"] for r in admission["read"]["reasons"]})

    def test_missing_project_is_refused(self):
        reasons = check_read(self.entry, None, self.snapshot["identity"])
        self.assertIn("PROJECT_NOT_FOUND", {r["code"] for r in reasons})

    def test_authorization_without_expiry_is_refused(self):
        # Review F-3: only the verified wrapper is even looked at, so the legacy
        # no-expiry check is exercised through a wrapper whose payload lacks a
        # bounded lifetime (as a verified-but-malformed legacy shape would).
        admission = self._admission(authorization=_Verified({
            "human": True,
            "simulated": True,
            "project_id": "alpha",
            "repository": "acme/alpha",
            "issue": 101,
            "nonce": "no-expiry",
        }))
        self.assertFalse(admission["dispatch"]["allowed"])
        self.assertIn("WRITE_AUTHORIZATION_NO_EXPIRY",
                      {item["code"] for item in admission["dispatch"]["reasons"]})

    def test_unverified_authorization_dict_never_grants_writes(self):
        """Review F-3 regression: a complete, self-reporting DICT buys nothing."""
        payload = {
            "kind": "m4-c1-round-authorization",
            "authorization_id": "a" * 36,
            "nonce": "n" * 16,
            "operator": "ReedRodLiu",
            "scope": "round-scoped-pilot-execution",
            "repository": "acme/alpha",
            "project_id": "alpha",
            "expires_at": "2999-01-01T00:00:00Z",
        }
        admission = self._admission(authorization=payload)
        self.assertFalse(admission["dispatch"]["allowed"])
        self.assertFalse(admission["writes_authorized"])
        codes = {item["code"] for item in admission["dispatch"]["reasons"]}
        self.assertIn("AUTHORIZATION_NOT_VERIFIED", codes)

    def test_duck_typed_wrapper_never_grants_writes(self):
        """Review F-3b: the label alone is duck-typable; only a MINTED wrapper counts."""
        import types

        forged = types.SimpleNamespace(
            kind="verified-round-authorization",
            authorization={"kind": "m4-c1-round-authorization",
                           "authorization_id": "a" * 36, "nonce": "n" * 16,
                           "operator": "ReedRodLiu",
                           "scope": "round-scoped-pilot-execution",
                           "repository": "acme/alpha", "project_id": "alpha",
                           "expires_at": "2999-01-01T00:00:00Z"},
            provenance={"authorization_id": "a" * 36})
        admission = self._admission(authorization=forged)
        self.assertFalse(admission["dispatch"]["allowed"])
        self.assertFalse(admission["writes_authorized"])
        self.assertIn("AUTHORIZATION_NOT_VERIFIED",
                      {item["code"] for item in admission["dispatch"]["reasons"]})

    def test_level0_deny_with_string_reasons_is_recorded_as_deny(self):
        gate = level0_gate_result({
            "allowed": False,
            "reasons": ["REPOSITORY_NOT_ALLOWED", "LEVEL_0_READ_ONLY"],
            "checks": [],
        }, repository="example-org/example-business-app")
        self.assertFalse(gate["allowed"])
        self.assertEqual(gate["status"], "DENY")
        self.assertEqual(gate["reason"], "REPOSITORY_NOT_ALLOWED")

    def test_missing_level0_result_is_unknown_not_allow(self):
        gate = level0_gate_result(None, repository="example-org/example-pilot")
        self.assertFalse(gate["allowed"])
        self.assertEqual(gate["status"], "UNKNOWN")

    def test_portfolio_cli_exit_two_json_is_returned_as_a_denial(self):
        payload = {
            "allowed": False,
            "reasons": ["REPOSITORY_NOT_ALLOWED", "LEVEL_0_READ_ONLY"],
            "checks": [],
        }
        completed = subprocess.CompletedProcess(
            args=["portfolio"], returncode=2, stdout=json.dumps(payload), stderr="")
        with mock.patch("m4b_common.subprocess.run", return_value=completed):
            result = PortfolioCLI().admit("example-org/example-business-app", "write", "example-business-app")
        self.assertFalse(result["allowed"])
        self.assertEqual(result["reasons"][0], "REPOSITORY_NOT_ALLOWED")


if __name__ == "__main__":
    unittest.main()
