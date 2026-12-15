"""M4 A-1/A-8/S11–S13: the Store is the authority, and its silence must be *readable*.

Two guards ask the Store a negative question — "was this Issue ever authorised?" and "was
this approval already used?" — and seven stop checks ask it the same shape of question
("is there no consumption record?"). A Store that cannot be read, or a JSON copy of one,
cannot answer a negative question: its silence may be a stale copy's silence, or a
corrupt file's silence. The M4 architecture review (A-1) and the security review (S11)
both reproduced the same fail-open: `{}` from an unreadable Store made every one of those
questions answer "clean".

These tests pin the corrected semantics end to end:

* only the Vendor's own SQLite Store may prove absence;
* a copy's *records* still count (positive evidence is evidence), its silence does not;
* an unreadable Store is an unproven fact, never a pass — at the stop checks and at both
  Store-backed replay guards;
* the Store path is operator-supplied, so it is escaped into the URI (S12) and a
  malformed copy is data, not a crash (S13).
"""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / "scripts"))

from goal_coordinator import decisions as D  # noqa: E402
from goal_coordinator import host_facts as HF  # noqa: E402
from goal_coordinator.trust import (  # noqa: E402
    STORE_IS_A_COPY, STORE_NOT_CONFIGURED, STORE_UNREADABLE, ReadOnlyTrust, read_store)

REPO = "example-org/example-pilot-b"


def write_store(path: Path, rows: dict) -> Path:
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("create table if not exists kv (key text primary key, value text not null)")
        connection.executemany("insert or replace into kv (key, value) values (?, ?)",
                               [(key, json.dumps(value)) for key, value in rows.items()])
        connection.commit()
    finally:
        connection.close()
    return path


class ReadStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())

    def test_no_path_is_not_configured_never_clean(self) -> None:
        snapshot = read_store(None)
        self.assertFalse(snapshot.ok)
        self.assertEqual(snapshot.error, STORE_NOT_CONFIGURED)
        self.assertEqual(snapshot.kv, {})

    def test_the_vendor_store_is_the_only_shape_that_may_prove_absence(self) -> None:
        path = write_store(self.tmp / "orchestrator.sqlite",
                           {f"local-operator-issue:{REPO}#3": {"approvalId": "a-1"}})
        snapshot = read_store(path)
        self.assertTrue(snapshot.ok, snapshot)
        self.assertIsNone(snapshot.error)
        self.assertEqual(snapshot.kv[f"local-operator-issue:{REPO}#3"], {"approvalId": "a-1"})

    def test_a_json_copy_keeps_its_records_but_loses_its_silence(self) -> None:
        path = self.tmp / "store-export.json"
        path.write_text(json.dumps({"kv": {"local-operator-issue:X#9": {"approvalId": "z"}}}))
        snapshot = read_store(path)
        self.assertFalse(snapshot.ok)
        self.assertEqual(snapshot.error, STORE_IS_A_COPY)
        # Positive evidence is still evidence, wherever the bytes came from.
        self.assertIn("local-operator-issue:X#9", snapshot.kv)

    def test_a_copy_without_records_proves_nothing(self) -> None:
        path = self.tmp / "empty-export.json"
        path.write_text(json.dumps({"kv": {}}))
        snapshot = read_store(path)
        self.assertFalse(snapshot.ok)
        self.assertEqual(snapshot.kv, {})

    def test_a_malformed_copy_is_unreadable_not_a_crash(self) -> None:
        # S13: ``dict("owned")`` used to raise ValueError out of the guard.
        for payload in ('{"kv": "owned"}', '{"kv": 7}', '"not-an-object"', "{bad json"):
            path = self.tmp / f"copy-{abs(hash(payload))}.json"
            path.write_text(payload)
            snapshot = read_store(path)
            self.assertFalse(snapshot.ok, payload)
            self.assertIn(STORE_UNREADABLE, snapshot.error or "", payload)
            self.assertEqual(snapshot.kv, {}, payload)

    def test_a_missing_or_corrupt_store_is_unreadable(self) -> None:
        missing = read_store(self.tmp / "absent.sqlite")
        self.assertFalse(missing.ok)
        self.assertIn(STORE_UNREADABLE, missing.error or "")
        corrupt = self.tmp / "corrupt.sqlite"
        corrupt.write_bytes(b"not a database at all")
        self.assertFalse(read_store(corrupt).ok)

    def test_a_sqlite_file_without_a_kv_table_is_unreadable(self) -> None:
        path = self.tmp / "other.sqlite"
        connection = sqlite3.connect(str(path))
        connection.execute("create table something_else (x text)")
        connection.commit()
        connection.close()
        snapshot = read_store(path)
        self.assertFalse(snapshot.ok)

    def test_a_path_with_uri_metacharacters_reads_the_named_store_read_only(self) -> None:
        # S12: an unescaped ``file:{path}?mode=ro`` let ``?``/``#`` truncate the filename,
        # so SQLite opened — and would accept writes to — a *different* database.
        path = write_store(self.tmp / "st?re#1.sqlite", {"k": {"v": 1}})
        snapshot = read_store(path)
        self.assertTrue(snapshot.ok, snapshot)
        self.assertEqual(snapshot.kv["k"], {"v": 1})
        connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("insert into kv (key, value) values ('x', '1')")
        finally:
            connection.close()


class TrustStoreStatusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.key = self.tmp / "operator.pub"
        self.key.write_text("-----BEGIN PUBLIC KEY-----\nnot-used-here\n-----END PUBLIC KEY-----\n")

    def trust(self, **overrides) -> ReadOnlyTrust:
        base = dict(spool_dir=self.tmp / "spool", approvals_dir=self.tmp / "held",
                    quarantine_dir=self.tmp / "quarantine",
                    public_key_path=str(self.key))
        base.update(overrides)
        return ReadOnlyTrust(**base)

    def test_an_unconfigured_store_is_unproven(self) -> None:
        status = self.trust().store_status()
        self.assertFalse(status["ok"])
        self.assertEqual(status["error"], STORE_NOT_CONFIGURED)

    def test_a_declared_in_memory_store_is_authoritative(self) -> None:
        status = self.trust(store_copy_is_store=True).store_status()
        self.assertTrue(status["ok"], status)
        self.assertEqual(status["source"], "in-memory (fixture)")

    def test_the_sqlite_store_reports_its_state_and_record_count(self) -> None:
        path = write_store(self.tmp / "orchestrator.sqlite", {"k": {"v": 1}})
        status = self.trust(store_export=path).store_status()
        self.assertTrue(status["ok"], status)
        self.assertEqual(status["records"], 1)

    def test_a_copy_is_reported_as_a_copy(self) -> None:
        path = self.tmp / "copy.json"
        path.write_text(json.dumps({"kv": {"k": {"v": 1}}}))
        status = self.trust(store_export=path).store_status()
        self.assertFalse(status["ok"])
        self.assertEqual(status["error"], STORE_IS_A_COPY)


class ApprovalConsumptionTests(unittest.TestCase):
    """S11: "no record" is an answer; "could not read" is not."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.key = self.tmp / "operator.pub"
        self.key.write_text("-----BEGIN PUBLIC KEY-----\nnot-used-here\n-----END PUBLIC KEY-----\n")
        self.document = {"approvals": [{"id": "a-1", "issue": 3, "ticket": "c1-t1"}]}

    def governance(self, **overrides):
        trust = ReadOnlyTrust(spool_dir=self.tmp / "spool", approvals_dir=self.tmp / "held",
                              quarantine_dir=self.tmp / "quarantine",
                              public_key_path=str(self.key), **overrides)
        return type("G", (), {"trust": trust})()

    def test_an_unreadable_store_leaves_consumption_unproven(self) -> None:
        rows = HF.approval_consumption(self.governance(), self.document)
        self.assertFalse(rows["a-1"]["known"])
        self.assertIsNone(rows["a-1"]["consumed"])

    def test_a_copy_cannot_prove_an_approval_unused(self) -> None:
        path = self.tmp / "copy.json"
        path.write_text(json.dumps({"kv": {}}))
        rows = HF.approval_consumption(self.governance(store_export=path), self.document)
        self.assertFalse(rows["a-1"]["known"])
        self.assertIsNone(rows["a-1"]["consumed"])
        self.assertIn("cannot prove absence", rows["a-1"]["detail"])

    def test_a_record_in_a_copy_still_proves_consumption(self) -> None:
        path = self.tmp / "copy.json"
        path.write_text(json.dumps({"kv": {"local-operator-approval:a-1": {"status": "accepted"}}}))
        rows = HF.approval_consumption(self.governance(store_export=path), self.document)
        self.assertTrue(rows["a-1"]["known"])
        self.assertTrue(rows["a-1"]["consumed"])

    def test_a_status_of_none_is_a_non_answer_not_a_clean_store(self) -> None:
        # S22: a trust whose store_status() answers None must read as unproven, not as
        # "there is no record, therefore unused".
        class NoneStatus:
            approvals_dir = self.tmp / "held"
            spool_dir = self.tmp / "spool"

            def approval_state(self, approval_id):
                return None

            def store_status(self):
                return None

        rows = HF.approval_consumption(type("G", (), {"trust": NoneStatus()})(), self.document)
        self.assertFalse(rows["a-1"]["known"])
        self.assertIsNone(rows["a-1"]["consumed"])
        self.assertIn("cannot prove absence", rows["a-1"]["detail"])

    def test_a_trust_without_store_status_is_unproven_rather_than_clean(self) -> None:
        class NoStatus:
            approvals_dir = self.tmp / "held"
            spool_dir = self.tmp / "spool"

            def approval_state(self, approval_id):
                return None

        rows = HF.approval_consumption(type("G", (), {"trust": NoStatus()})(), self.document)
        self.assertFalse(rows["a-1"]["known"])
        self.assertIsNone(rows["a-1"]["consumed"])

    def test_the_store_can_prove_an_approval_unused(self) -> None:
        path = write_store(self.tmp / "orchestrator.sqlite", {})
        rows = HF.approval_consumption(self.governance(store_export=path), self.document)
        self.assertTrue(rows["a-1"]["known"])
        self.assertFalse(rows["a-1"]["consumed"])

    def test_an_unproven_consumption_never_produces_a_clean_stop(self) -> None:
        rows = HF.approval_consumption(self.governance(), self.document)
        facts = HF.Facts(
            at="2026-01-01T00:00:00Z", tickets=[], tickets_readable=True, ticket_error=None,
            ticket_source="host.list_tickets",
            gate={"configured": True, "verified": True, "held": False, "ticket": None},
            approvals=rows, issues={}, spool=[], paused=True,
            sources={"local-operator": {"id": "local-operator", "value": {"enabled": False}}},
            policy_version="pv")
        document = {"state": "STOPPING", "tickets": {"c1-t1": {"issue": 3}},
                    "order": ["c1-t1"], "counters": {}, "approvals": self.document["approvals"]}
        verdict = D.stop_checks(document=document, facts=facts)
        self.assertEqual(verdict["checks"]["approval_not_consumed"]["ok"], None)
        self.assertFalse(verdict["clean"], verdict)


class StoreBackedGuardTests(unittest.TestCase):
    """Both replay guards must refuse when the Store cannot answer their question."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        sys.path.insert(0, str(HERE.parents[1] / "scripts"))
        from goal_coordinator import governance as G
        from goal_coordinator import signing, states

        self.G, self.signing, self.states = G, signing, states
        self.private = self.tmp / "operator.key"
        self.public = self.tmp / "operator.pub"
        self.signing.generate_keypair(self.private, self.public)
        self.spool = self.tmp / "spool"
        self.held = self.tmp / "held"
        self.q = self.tmp / "q"
        for directory in (self.spool, self.held, self.q):
            directory.mkdir()
        self.approval = self.signing.sign_approval(
            repository=REPO, issue=3, issue_title="Title", issue_body="Body",
            operator="op", private_key_path=self.private)

    def trust(self, status):
        public = self.public.read_text(encoding="utf-8")

        class StubTrust:
            approvals_dir = self.held
            spool_dir = self.spool

            def issue_authorised(self, key):
                return False

            def approval_state(self, approval_id):
                return None

            def public_key_text(self):
                return public

            def store_status(self):
                return status

            def gate_status(self):
                return {"configured": False, "verified": True, "held": False}

            def record_issue_authorised(self, *args, **kwargs):
                raise AssertionError("no write may happen past a refused guard")

        return StubTrust()

    def document(self):
        import hashlib

        # A document with no admission block is not a fixture, it is a ledger that cannot say
        # what authorised it — the runtime admission refuses it before the Store guard runs
        # (architecture review M3). This test is about the Store guard, so it declares the
        # fixture lane the rest of these unit tests use.
        return {"state": "AUTHORIZED", "admission": {"mode": "fixture-admitted"},
                "tickets": {"c1-t1": {
                    "issue": 3, "title_sha256": hashlib.sha256(b"Title").hexdigest(),
                    "body_sha256": hashlib.sha256(b"Body").hexdigest()}},
                "order": ["c1-t1"], "counters": {},
                "approvals": [{"id": "a-0", "issue": 3, "ticket": "c1-t1"}]}

    def test_preflight_refuses_when_the_one_issue_guard_cannot_be_established(self) -> None:
        governance = self.G.Governance(host=None, trust=self.trust(
            {"ok": False, "error": STORE_UNREADABLE}), repository=REPO, operator="op")
        with self.assertRaises(self.G.GovernanceError) as caught:
            governance.preflight(self.document(), key="c1-t1", snapshot={})
        self.assertEqual(caught.exception.reason, self.states.R_HOST_UNVERIFIED)
        self.assertIn("cannot prove that this Issue was never authorised", str(caught.exception))

    def test_the_same_preflight_gets_past_that_guard_with_a_readable_store(self) -> None:
        governance = self.G.Governance(host=None, trust=self.trust(
            {"ok": True, "error": None, "records": 0}), repository=REPO, operator="op")
        with self.assertRaises(Exception) as caught:
            governance.preflight(self.document(), key="c1-t1", snapshot={})
        self.assertNotEqual(getattr(caught.exception, "reason", None),
                            self.states.R_HOST_UNVERIFIED, caught.exception)

    def test_arm_refuses_when_the_replay_guard_cannot_be_established(self) -> None:
        # A real signed approval in the held directory, so the refusal can only come from
        # the Store guard — everything before it (schema, TTL, sha bindings) passes.
        (self.held / f"approval-{self.approval['id']}.json").write_text(json.dumps(self.approval))
        governance = self.G.Governance(host=None, trust=self.trust(
            {"ok": False, "error": STORE_IS_A_COPY}), repository=REPO, operator="op")
        with self.assertRaises(self.G.GovernanceError) as caught:
            governance.arm(self.document(), key="c1-t1", snapshot={"value": {"config": {}}})
        self.assertEqual(caught.exception.reason, self.states.R_HOST_UNVERIFIED)
        self.assertIn("cannot prove that this approval was never used", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
