"""M3 §七 — the authorization contract, verified at runtime rather than described.

Two groups:

* ``CrossRuntimeReplayTests`` — the deterministic goal id is not a replay defence.
  The same signed bytes may be replayed into a *fresh runtime* and produce a goal
  there, because the only consumption records are the per-runtime ledger and the
  Vendor's per-Issue KV. The test proves the limitation so the report cannot claim a
  guarantee nobody implemented: what *is* enforced is (a) one authorization can only
  ever name one goal id, (b) the same runtime refuses a second goal from the same
  authorization, and (c) the Vendor refuses the second Issue consumption.
* ``CliSurfaceTests`` — the command surface after M3-T4: the three capability groups,
  and the properties that must survive any convergence (stop, read-only status, human
  acceptance, verification).
"""

from __future__ import annotations

import json
import shutil
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "skills/goal-coordinator/scripts"))

from goal_coordinator import goal_authorization as GA  # noqa: E402
from goal_coordinator import signing, states  # noqa: E402

import r6_harness as H  # noqa: E402


class CrossRuntimeReplayTests(unittest.TestCase):
    """What a deterministic goal id does and does not buy (§四.1)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.root = H.ROOT / "tmp/m4-c1-m3/cross-runtime"
        if cls.root.exists():
            shutil.rmtree(cls.root)
        cls.chain = H.IsolatedChain(cls.root / "world")
        cls.chain.prepare()
        cls.auth_path = cls.chain.mint_authorization()
        cls.auth = json.loads(Path(cls.auth_path).read_text(encoding="utf-8"))
        cls.chain.admit()
        cls.chain.init()

    def test_one_authorization_names_exactly_one_goal(self) -> None:
        """The goal id is a pure function of the signed bytes, so no second id exists."""
        self.assertEqual(GA.goal_id_for(self.auth), self.chain.goal_id)
        copy = json.loads(json.dumps(self.auth))
        copy["nonce"] = "another-nonce-value-0001"
        self.assertNotEqual(GA.goal_id_for(copy), GA.goal_id_for(self.auth))

    def test_the_same_runtime_refuses_a_second_goal_from_one_authorization(self) -> None:
        with self.assertRaises(H.ChainError) as caught:
            self.chain.init()
        self.assertIn("already consumed by goal", str(caught.exception))
        self.assertIn("one signed authorization opens exactly one goal", str(caught.exception))

    def test_a_fresh_runtime_accepts_the_replay_and_that_is_the_limitation(self) -> None:
        """Honest negative: no global replay defence exists for the same signed bytes.

        A different runtime directory has no consumption record, so production accepts
        the same authorization again. The deterministic goal id keeps the *identity*
        stable (one goal, one name) but does not stop a second *runtime copy* from
        being created; the only global guard is the Vendor's one-Issue KV, which
        refuses the second consumption of the same Issue.
        """
        import subprocess

        second = self.chain.runtime.parent / "runtime-second"
        second.mkdir(parents=True, exist_ok=True)
        argv = [sys.executable, str(H.CLI), "init",
                "--runtime", str(second), "--plan", str(self.chain.plan_path),
                "--project-json", str(self.chain.project_json),
                "--repo-path", str(self.chain.repo),
                "--existing-issues", str(self.chain.issues_path),
                "--admission", "real-act", "--admission-json", str(self.chain.admit_path),
                "--public-key", str(self.chain.public_key_path())]
        proc = subprocess.run(argv, capture_output=True, text=True, cwd=str(H.ROOT),
                              env=self.chain.env(), check=False)
        payload = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {}
        self.assertTrue(payload.get("ok"), payload or proc.stderr[-1500:])
        self.assertEqual(payload.get("goal_id"), self.chain.goal_id,
                         "the same signed bytes name the same goal in both runtimes")
        self.assertTrue(Path(second, "goals", str(self.chain.goal_id), "goal.json").exists(),
                        "the second runtime holds a second goal copy")


class CliSurfaceTests(unittest.TestCase):
    """M3-T4: three capability groups, and the properties a convergence may not drop."""

    GROUPS = {
        "prepare": ("keygen", "render", "init", "authorize"),
        "advance": ("approve", "run"),
        "inspect": ("status", "report", "accept-ticket", "accept", "resume", "stop"),
    }

    def test_every_command_belongs_to_exactly_one_group(self) -> None:
        import goal  # the CLI module

        parser = goal.parser()
        advertised = {action for action in parser._subparsers._group_actions[0].choices}  # noqa: SLF001
        grouped = [name for names in self.GROUPS.values() for name in names]
        self.assertEqual(sorted(grouped), sorted(advertised))

    def test_the_surviving_properties_are_still_commands(self) -> None:
        import goal  # noqa: PLC0415

        for name, why in {
            "stop": "safe stop must work after expiry or revocation",
            "status": "read-only inspection",
            "report": "read-only evidence",
            "accept-ticket": "the human acceptance is the logical gate",
            "accept": "goal acceptance is human",
        }.items():
            self.assertIn(name, goal.parser()._subparsers._group_actions[0].choices, why)  # noqa: SLF001

    def test_a_group_name_is_only_an_alias(self) -> None:
        """`goal prepare init …` must be `goal init …`: no flag, no authority, no default."""
        import goal  # noqa: PLC0415

        self.assertEqual(goal._expand_group(["prepare", "init", "--runtime", "/r"]),
                         ["init", "--runtime", "/r"])
        self.assertEqual(goal._expand_group(["inspect", "stop", "--goal", "g-1"]),
                         ["stop", "--goal", "g-1"])
        # a command that is not in that group is left alone, so a typo fails loudly rather
        # than silently running a different command
        self.assertEqual(goal._expand_group(["prepare", "stop"]), ["prepare", "stop"])
        # every advertised command is reachable through exactly one group
        parser = goal.parser()
        advertised = set(parser._subparsers._group_actions[0].choices)  # noqa: SLF001
        grouped = {name for names in goal.GROUPS.values() for name in names}
        self.assertEqual(grouped, advertised)

    def test_authorize_signs_nothing(self) -> None:
        """M3-T1: authorize verifies the operator's signature; it never mints one."""
        source = Path(ROOT, "skills/goal-coordinator/scripts/goal_coordinator/goal.py").read_text()
        body = source[source.index("def authorize("):]
        body = body[:body.index("\ndef ")]
        self.assertNotIn("sign_envelope", body)
        self.assertNotIn("sign_goal_authorization", body)
        self.assertIn("verify_goal_authorization", body)

    def test_the_arm_judges_approvals_against_the_signed_ttl(self) -> None:
        """S9: a signed 60 s bound must be what the arm judges, not the 900 s constant.

        Security review pass 2 found that reverting ``governance.arm`` to the constant
        left the whole suite green, i.e. D-2's fix was guarded only by the reviewer's
        own scenario. These are the assertions that make the wiring itself a lock.
        """
        from goal_coordinator import governance

        signed = {"bounds": {"approval_ttl_seconds": 60}}
        self.assertEqual(governance._approval_ttl(signed), 60)
        # the Vendor ceiling still caps the other direction
        self.assertEqual(governance._approval_ttl({"bounds": {"approval_ttl_seconds": 10 ** 6}}),
                         governance.MAX_AUTH_AGE_DEFAULT)
        # a ledger with no signed bounds (the labelled fixture rig) keeps the default
        self.assertEqual(governance._approval_ttl({}), governance.MAX_AUTH_AGE_DEFAULT)

        source = Path(ROOT, "skills/goal-coordinator/scripts/goal_coordinator/governance.py").read_text()
        self.assertIn("max_age_seconds=_approval_ttl(document)", source,
                      "arm must pass the SIGNED ttl to verify_approval, not the constant")
        self.assertNotIn("max_age_seconds=MAX_AUTH_AGE_DEFAULT", source)

        cli = Path(ROOT, "skills/goal-coordinator/scripts/goal.py").read_text()
        authorize = cli[cli.index("def cmd_authorize("):cli.index("def cmd_approve(")]
        self.assertIn("_signed_approval_ttl(result.document)", authorize,
                      "S1R: the approval signed at authorize time must use the post-ratchet ledger")

    # The import-graph lock ("the runner cannot reach the signing key") already lives in
    # test_key_separation.py, in both its static and its cold-start subprocess form. M3
    # did not weaken it: the three verification guards moved into goal_authorization.py
    # precisely so `goal` would stop importing the signing module. Duplicating the walker
    # here would be a second implementation of one lock.


if __name__ == "__main__":
    unittest.main()