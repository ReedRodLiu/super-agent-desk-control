#!/usr/bin/env python3
"""Tests for bounded, read-only memory recall."""

from __future__ import annotations

import atexit
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# Keep ordinary test runs from leaving bytecode in the repository. The CLI has
# the same guard; this covers the direct importlib module load below.
sys.dont_write_bytecode = True


def _remove_test_module_bytecode() -> None:
    """Remove the cache Python wrote for this module before it could run.

    A discovered test module is compiled and cached before its first statement
    executes, so the in-module guard cannot prevent its own ``.pyc``. Remove
    just this module's cache (and the directory if now empty) at exit.
    """

    cache_dir = Path(__file__).resolve().parent / "__pycache__"
    for cached in cache_dir.glob(f"{Path(__file__).stem}.*.pyc"):
        try:
            cached.unlink()
        except OSError:
            pass
    try:
        cache_dir.rmdir()
    except OSError:
        pass


atexit.register(_remove_test_module_bytecode)

HERE = Path(__file__).resolve()
SKILL_ROOT = HERE.parents[1]
SCRIPT = SKILL_ROOT / "scripts/memory_recall.py"
SPEC = importlib.util.spec_from_file_location("memory_recall", SCRIPT)
assert SPEC and SPEC.loader
recall = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = recall
SPEC.loader.exec_module(recall)

BM_SCRIPT = r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as log:
    log.write(" ".join(args) + "\n")
if args and args[0] == "--version":
    print("Basic Memory version: fake-1")
elif len(args) > 1 and args[0] == "tool" and args[1] == "search-notes":
    print(json.dumps({"results": [
        {"title": "Alpha", "permalink": "proj/alpha", "score": 1.2, "file_path": "alpha.md", "updated_at": "2026-01-01", "matched_chunk": "A" * 200},
        {"title": "Beta", "permalink": "proj/beta", "score": 0.9, "file_path": "beta.md", "updated_at": "2026-01-02", "content": "B" * 200},
    ]}))
elif len(args) > 1 and args[0] == "tool" and args[1] == "read-note":
    print(json.dumps({"title": "Alpha", "permalink": "proj/alpha", "file_path": "alpha.md", "content": "C" * 200, "frontmatter": {"status": "ok"}, "checksum": "abc"}))
else:
    print(json.dumps({}))
'''

DEJA_SCRIPT = r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as log:
    log.write(" ".join(args) + "\n")
if args and args[0] == "version":
    print("deja fake-1")
elif args and args[0] == "show":
    print(json.dumps({"schema_version": 2, "session": {"id": "session-1", "harness": "codex", "project": "proj", "title": "Title", "started": "2026-01-01", "updated": "2026-01-02", "messages": [{"role": "user", "text": "D" * 200}, {"role": "assistant", "text": "E" * 200}]}, "window": {"offset": 0, "limit": 2, "total": 2, "returned": 2}}))
else:
    print(json.dumps({"schema_version": 2, "total": 2, "capped": False, "hits": [
        {"session": {"id": "session-1", "harness": "codex", "project": "proj", "title": "Title", "started": "2026-01-01", "updated": "2026-01-02"}, "snippets": ["F" * 200], "score": 1.0},
        {"session": {"id": "session-2", "harness": "claude", "project": "proj2", "title": "Title2", "started": "2026-01-03", "updated": "2026-01-04"}, "snippets": ["G" * 200], "score": 0.5},
    ]}))
'''


class MemoryRecallTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.bm = self.root / "bm"
        self.deja = self.root / "deja"
        self.bm.write_text(BM_SCRIPT, encoding="utf-8")
        self.deja.write_text(DEJA_SCRIPT, encoding="utf-8")
        for path in (self.bm, self.deja):
            path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.log = self.root / "calls.log"
        # The read paths resolve the vault through the real basic-memory config layout.
        # Point BASIC_MEMORY_CONFIG_DIR at a fixture config so the assertions do not
        # depend on ~/.basic-memory existing on the machine that runs the tests.
        self.bm_home = self.root / "basic-memory-config"
        self.bm_home.mkdir()
        (self.bm_home / "config.json").write_text(json.dumps({
            "projects": {
                "proj/alpha": {"path": str(self.root / "vault-alpha")},
                "reedrod-ai-memory": {"path": str(self.root / "vault-default")},
            },
        }), encoding="utf-8")
        self.env = mock.patch.dict(os.environ, {
            "FAKE_LOG": str(self.log),
            "BASIC_MEMORY_CONFIG_DIR": str(self.bm_home),
        })
        self.env.start()

    def tearDown(self) -> None:
        self.env.stop()
        self.tmp.cleanup()

    def calls(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def test_basic_search_is_bounded_and_provenanced(self) -> None:
        result = recall.basic_search("query", limit=2, max_chars=50, bm=str(self.bm))
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "basic-memory")
        self.assertEqual(result["count"], 2)
        self.assertEqual(len(result["items"]), 2)
        self.assertLessEqual(len(result["items"][0]["snippet"]), 70)
        self.assertEqual(result["items"][0]["permalink"], "proj/alpha")
        self.assertEqual(result["items"][0]["permalink_source"], "basic-memory")
        self.assertIn("search-notes", " ".join(result["command"]))
        self.assertIn("--page-size 2", self.calls()[0])
        self.assertEqual(result["retrieval"]["backend"], "bm")
        self.assertTrue(result["retrieval"]["index_used"])
        self.assertNotIn("write-note", " ".join(self.calls()))

    def test_basic_read_truncates(self) -> None:
        result = recall.basic_read("proj/alpha", max_chars=50, bm=str(self.bm))
        self.assertTrue(result["truncated"])
        self.assertLessEqual(len(result["content"]), 70)
        self.assertEqual(result["permalink"], "proj/alpha")
        self.assertIn("read-note", " ".join(result["command"]))
        self.assertNotIn("write-note", " ".join(self.calls()))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["retrieval"]["backend"], "bm")
        self.assertEqual(result["retrieval"]["mode"], "read")
        self.assertTrue(result["retrieval"]["index_used"])
        self.assertTrue(result["retrieval"]["vault_path"])

    def test_history_search_is_bounded(self) -> None:
        result = recall.history_search("query", limit=2, max_chars=50, deja=str(self.deja))
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "deja-vu")
        self.assertEqual(result["count"], 2)
        self.assertLessEqual(len(result["items"][0]["snippet"]), 70)
        self.assertEqual(result["items"][0]["session_id"], "session-1")
        self.assertIn("--limit 2", " ".join(result["command"]))
        self.assertNotIn("remember", " ".join(self.calls()))

    def test_history_read_limits_messages(self) -> None:
        result = recall.history_read("session-1", limit=2, max_chars=50, deja=str(self.deja))
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["messages"]), 2)
        self.assertLessEqual(len(result["messages"][0]["text"]), 70)
        self.assertEqual(result["window"]["returned"], 2)
        self.assertIn("show", " ".join(result["command"]))
        self.assertNotIn("remember", " ".join(self.calls()))

    def test_limits_are_clamped(self) -> None:
        result = recall.basic_search("query", limit=100, max_chars=99999, bm=str(self.bm))
        self.assertEqual(result["limit"], 5)
        self.assertEqual(result["max_chars"], 4000)
        self.assertIn("--page-size 5", self.calls()[0])

    def test_propose_is_denied_without_calling_either_tool(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = recall.main(["propose"])
        self.assertEqual(code, 2)
        self.assertFalse(self.log.exists())
        payload = json.loads(output.getvalue())
        self.assertFalse(payload["allowed"])
        self.assertEqual(payload["reason"], "MEMORY_WRITE_NOT_ENABLED")

    def test_invalid_identifier_is_rejected_without_calling_bm(self) -> None:
        for bad in ("/etc/passwd", "~/.ssh/id_rsa", "../secrets", "C:\\secret", "memory://x"):
            with self.assertRaises(recall.MemoryRecallError):
                recall.basic_read(bad, bm=str(self.bm))
        self.assertFalse(self.log.exists())

    def test_invalid_session_and_query_are_rejected(self) -> None:
        with self.assertRaises(recall.MemoryRecallError):
            recall.history_read("../../etc/passwd", deja=str(self.deja))
        with self.assertRaises(recall.MemoryRecallError):
            recall.basic_search("-leading-option", bm=str(self.bm))
        self.assertFalse(self.log.exists())

    def test_secret_like_content_is_redacted(self) -> None:
        text = "password=SECRET123 token=abc ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 Authorization: Bearer abcdefghijklmnopqrstuvwxyz"
        result = recall._redact(text)
        self.assertNotIn("SECRET123", result)
        self.assertNotIn("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", result)
        self.assertIn("[REDACTED", result)

    def test_missing_binary_path_is_rejected(self) -> None:
        with self.assertRaises(recall.MemoryRecallError):
            recall.basic_search("query", bm=str(self.root / "missing-binary"))

    def test_symlinked_binary_is_allowed(self) -> None:
        link = self.root / "bm-link"
        link.symlink_to(self.bm)
        result = recall.basic_search("query", limit=1, max_chars=20, bm=str(link))
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_project_env_override(self) -> None:
        with mock.patch.dict(os.environ, {"MEMORY_PROJECT": "pilot-memory"}):
            result = recall.basic_search("query", limit=1, max_chars=20, bm=str(self.bm))
        self.assertEqual(result["project"], "pilot-memory")
        self.assertIn("--project pilot-memory", " ".join(result["command"]))

    def test_sources_reports_paths_and_only_deja_version(self) -> None:
        result = recall.sources(bm=str(self.bm), deja=str(self.deja))
        self.assertTrue(result["ok"])
        self.assertIsNone(result["basic_memory"]["version"])
        self.assertEqual(result["deja"]["version"], "deja fake-1")
        self.assertTrue(result["basic_memory"]["accessible"])

    def test_sources_never_probes_bm(self) -> None:
        result = recall.sources(bm=str(self.bm), deja=str(self.deja))
        self.assertIsNone(result["basic_memory"]["version"])
        self.assertEqual(self.calls(), ["version"])

    def test_isolated_config_and_index_paths_are_provenanced(self) -> None:
        bm_config = self.root / "basic-memory"
        deja_index = self.root / "deja-index"
        vault = self.root / "vault"
        bm_config.mkdir()
        deja_index.mkdir()
        vault.mkdir()
        (bm_config / "config.json").write_text(
            json.dumps({"projects": {"pilot-memory": {"path": str(vault)}}}),
            encoding="utf-8",
        )

        with mock.patch.dict(
            os.environ,
            {
                "BASIC_MEMORY_CONFIG_DIR": str(bm_config),
                "DEJA_INDEX_DIR": str(deja_index),
                "MEMORY_PROJECT": "pilot-memory",
            },
        ):
            search = recall.basic_search("query", limit=1, max_chars=20, bm=str(self.bm))
            history = recall.history_search("query", limit=1, max_chars=20, deja=str(self.deja))
            sources = recall.sources(bm=str(self.bm), deja=str(self.deja))

        self.assertEqual(search["index_path"], str(bm_config / "memory.db"))
        self.assertEqual(search["vault_path"], str(vault))
        self.assertEqual(history["index_path"], str(deja_index / "index.db"))
        self.assertEqual(sources["basic_memory"]["config"], str(bm_config / "config.json"))
        self.assertEqual(sources["basic_memory"]["index"], str(bm_config / "memory.db"))
        self.assertEqual(sources["basic_memory"]["vault"], str(vault))
        self.assertEqual(sources["deja"]["index"], str(deja_index / "index.db"))


class VaultFixtureMixin:
    """Temporary vault/config fixture and helpers shared by vault tests."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.vault = self.root / "vault"
        self.config = self.root / "config"
        self.vault.mkdir()
        self.config.mkdir()
        self._write_config(
            {
                "pilot-memory": {"path": str(self.vault)},
                "empty-memory": {"path": str(self.root / "empty")},
                "gone-memory": {"path": str(self.root / "gone")},
            }
        )
        (self.root / "empty").mkdir()
        self.env = mock.patch.dict(
            os.environ,
            {"BASIC_MEMORY_CONFIG_DIR": str(self.config), "MEMORY_PROJECT": "pilot-memory"},
        )
        self.env.start()

        self._write(
            "alpha.md",
            "---\ntitle: Alpha Note\npermalink: pilot/alpha\n"
            "tags: [pilot, alpha]\nupdated: 2026-01-02\n---\n"
            "# Alpha\n\nalpha beta gamma\n",
        )
        self._write(
            "beta.md",
            "---\ntitle: Beta Note\ntags:\n  - pilot\n  - beta\n---\n"
            "Beta body without the other token.\n",
        )
        self._write(
            "zero-indent.md",
            "---\ntitle: Zero Indent\ntags:\n- deployment-test\n---\n# Zero Indent\n\nBody only.\n",
        )
        self._write(
            "cjk note.md",
            "---\ntitle: 中文 空格 测试笔记\n"
            "permalink: reedrod-ai-memory/验证示例/中文-空格-测试笔记\n"
            "tags:\n  - deployment-test\n---\n# 中文 空格 测试笔记\n\n内容包含 alpha 和中文标点，测试。\n",
        )
        self._write("sub/nested.md", "---\ntitle: Nested\npermalink: pilot/nested\n---\nnested alpha\n")
        self._write(
            "no-permalink.md",
            "---\ntitle: No Permalink\ntags: [pilot]\n---\nBody only.\n",
        )
        self._write("plain.md", "plain alpha body\n")
        self._write(
            "malformed.md",
            "---\ntitle: Malformed\ntags: [pilot]\nbody without closing fence\n",
        )
        crlf = (
            "\ufeff---\r\ntitle: CRLF Note\r\ntags: [crlf]\r\npermalink: pilot/crlf\r\n"
            "---\r\n\r\ncrlf alpha body\r\n"
        )
        (self.vault / "crlf.md").write_bytes(crlf.encode("utf-8"))

    def tearDown(self) -> None:
        self.env.stop()
        self.tmp.cleanup()

    def _write_config(self, projects: dict) -> None:
        (self.config / "config.json").write_text(json.dumps({"projects": projects}), encoding="utf-8")

    def _add_project(self, name: str, path: Path) -> None:
        config_path = self.config / "config.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config.setdefault("projects", {})[name] = {"path": str(path)}
        config_path.write_text(json.dumps(config), encoding="utf-8")

    def _write(self, relative: str, text: str) -> Path:
        path = self.vault / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        return path

    def _search(self, query: str, **kwargs):
        kwargs.setdefault("project", "pilot-memory")
        return recall.basic_search(query, **kwargs)

    def _read(self, identifier: str, **kwargs):
        kwargs.setdefault("project", "pilot-memory")
        return recall.basic_read(identifier, **kwargs)

    def _item(self, result: dict, file_path: str) -> dict:
        return next(item for item in result["items"] if item["file_path"] == file_path)

    @staticmethod
    def _snapshot_tree(root: Path) -> dict:
        """Names, types, modes, mtimes, sizes, and SHA-256 bytes under ``root``."""
        entries: dict[str, tuple] = {}
        root_info = root.lstat()
        entries["."] = ("dir", stat.S_IMODE(root_info.st_mode), root_info.st_mtime_ns)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            directory = Path(dirpath)
            dirnames.sort()
            filenames.sort()
            for name in dirnames:
                path = directory / name
                relative = path.relative_to(root).as_posix()
                if path.is_symlink():
                    entries[relative] = ("link", os.readlink(path))
                else:
                    info = path.lstat()
                    entries[relative] = ("dir", stat.S_IMODE(info.st_mode), info.st_mtime_ns)
            for name in filenames:
                path = directory / name
                relative = path.relative_to(root).as_posix()
                if path.is_symlink():
                    entries[relative] = ("link", os.readlink(path))
                    continue
                info = path.lstat()
                entries[relative] = (
                    "file",
                    stat.S_IMODE(info.st_mode),
                    info.st_mtime_ns,
                    info.st_size,
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                )
        return entries

    def _snapshot(self) -> dict:
        return self._snapshot_tree(self.vault)

    @contextlib.contextmanager
    def _no_side_effects(self):
        """Fail the test if the default backend reaches any write/exec path."""
        targets = (
            (recall.subprocess, "run", "subprocess.run"),
            (recall, "_run", "_run"),
            (recall, "_binary", "_binary"),
            (recall.os, "chmod", "os.chmod"),
            (recall.os, "remove", "os.remove"),
            (recall.os, "rename", "os.rename"),
            (recall.os, "replace", "os.replace"),
            (recall.os, "mkdir", "os.mkdir"),
            (recall.os, "makedirs", "os.makedirs"),
            (recall.os, "utime", "os.utime"),
            (Path, "write_text", "Path.write_text"),
            (Path, "write_bytes", "Path.write_bytes"),
            (Path, "chmod", "Path.chmod"),
            (tempfile, "mkstemp", "tempfile.mkstemp"),
            (tempfile, "mkdtemp", "tempfile.mkdtemp"),
            (tempfile, "NamedTemporaryFile", "tempfile.NamedTemporaryFile"),
            (tempfile, "TemporaryFile", "tempfile.TemporaryFile"),
            (tempfile, "SpooledTemporaryFile", "tempfile.SpooledTemporaryFile"),
        )
        with contextlib.ExitStack() as stack:
            for owner, name, label in targets:
                stack.enter_context(
                    mock.patch.object(owner, name, side_effect=AssertionError(f"{label} called"))
                )
            stack.enter_context(mock.patch("sqlite3.connect", side_effect=AssertionError("sqlite3.connect called")))
            yield


class VaultSearchTests(VaultFixtureMixin, unittest.TestCase):
    """Default basic-search backend: the read-only Markdown vault."""

    def test_hit_contract_provenance_and_body_line(self) -> None:
        result = self._search("alpha", limit=5, max_chars=200)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["source"], "basic-memory")
        self.assertEqual(result["retrieval"]["backend"], "vault-markdown")
        self.assertTrue(result["retrieval"]["keyword_only"])
        self.assertFalse(result["retrieval"]["index_used"])
        self.assertEqual(result["retrieval"]["vault_path"], str(self.vault))
        self.assertEqual(
            result["command"],
            ["memory-recall", "basic-search", "alpha", "--project", "pilot-memory", "--limit", "5"],
        )
        self.assertEqual(result["count"], len(result["items"]))
        self.assertGreaterEqual(result["total_matches"], result["count"])
        self.assertIsInstance(result["warnings"], list)

        alpha = self._item(result, "alpha.md")
        self.assertEqual(alpha["title"], "Alpha Note")
        self.assertEqual(alpha["permalink"], "pilot/alpha")
        self.assertEqual(alpha["permalink_source"], "frontmatter")
        self.assertFalse(alpha["derived"])
        self.assertEqual(alpha["score"], 7.5)
        self.assertEqual(alpha["updated_at"], "2026-01-02")
        self.assertEqual(alpha["matched_in"], ["title", "tags", "permalink", "body"])
        self.assertEqual(alpha["line"], 7)
        self.assertIn("alpha", alpha["snippet"])
        self.assertLessEqual(len(alpha["snippet"]), 216)

        gamma = self._search("gamma")
        self.assertEqual([item["file_path"] for item in gamma["items"]], ["alpha.md"])
        self.assertEqual(gamma["items"][0]["line"], 9)
        self.assertTrue(gamma["items"][0]["snippet"].startswith("alpha beta gamma"))

    def test_and_semantics_and_metadata_only_context(self) -> None:
        result = self._search("alpha beta")
        self.assertEqual([item["file_path"] for item in result["items"]], ["alpha.md"])
        self.assertEqual(result["items"][0]["score"], 8.5)

        tags = self._search("deployment-test")
        by_path = {item["file_path"]: item for item in tags["items"]}
        self.assertIn("zero-indent.md", by_path)
        self.assertIn("cjk note.md", by_path)
        for item in by_path.values():
            self.assertEqual(item["score"], 2.0)
            self.assertEqual(item["matched_in"], ["tags"])
            self.assertIsNone(item["line"])
            self.assertTrue(item["snippet"].startswith("# "))

    def test_cjk_space_and_punctuation_queries(self) -> None:
        result = self._search("中文")
        item = result["items"][0]
        self.assertEqual(item["file_path"], "cjk note.md")
        self.assertEqual(item["title"], "中文 空格 测试笔记")
        self.assertEqual(item["permalink"], "reedrod-ai-memory/验证示例/中文-空格-测试笔记")
        self.assertEqual(item["score"], 5.5)
        self.assertEqual(item["line"], 7)

        both = self._search("中文 空格")
        self.assertEqual(both["count"], 1)
        self.assertEqual(both["items"][0]["score"], 11.0)

        punctuation = self._search("验证示例/中文-空格-测试笔记")
        self.assertEqual(punctuation["count"], 1)
        self.assertEqual(punctuation["items"][0]["score"], 1.5)
        self.assertEqual(punctuation["items"][0]["matched_in"], ["permalink"])

    def test_zero_hits_no_results_and_cli_exit(self) -> None:
        result = self._search("zzzz")
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "no_results")
        self.assertEqual(result["count"], 0)
        self.assertEqual(result["items"], [])
        self.assertFalse(result["more_results"])

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = recall.main(["basic-search", "zzzz"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "no_results")

    def test_clamps_truncation_and_hard_cap(self) -> None:
        for index in range(6):
            self._write(f"cap-{index}.md", f"cap body {index}\n")
        capped = self._search("cap", limit=99, max_chars=99999)
        self.assertEqual(capped["limit"], 5)
        self.assertEqual(capped["max_chars"], 4000)
        self.assertEqual(capped["count"], 5)
        self.assertGreaterEqual(capped["total_matches"], 6)
        self.assertTrue(capped["more_results"])

        self._write("long.md", "alpha " + "x" * 5000 + "\n")
        long_result = self._search("xxxx", limit=1, max_chars=50)
        self.assertTrue(long_result["truncated"])
        self.assertTrue(long_result["items"][0]["snippet"].endswith(recall.TRUNCATION_MARKER))
        self.assertLessEqual(len(long_result["items"][0]["snippet"]), 66)

    def test_config_project_and_vault_statuses(self) -> None:
        with mock.patch.dict(os.environ, {"BASIC_MEMORY_CONFIG_DIR": str(self.root / "absent")}):
            with self.assertRaises(recall.MemoryRecallError) as caught:
                self._search("alpha")
        self.assertEqual(caught.exception.status, "CONFIG_NOT_FOUND")

        bad_config = self.root / "bad-config"
        bad_config.mkdir()
        (bad_config / "config.json").write_text("{not json", encoding="utf-8")
        with mock.patch.dict(os.environ, {"BASIC_MEMORY_CONFIG_DIR": str(bad_config)}):
            with self.assertRaises(recall.MemoryRecallError) as caught:
                self._search("alpha")
        self.assertEqual(caught.exception.status, "CONFIG_INVALID")

        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._search("alpha", project="unknown")
        self.assertEqual(caught.exception.status, "PROJECT_NOT_FOUND")
        self.assertIn("pilot-memory", caught.exception.details["configured_projects"])

        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._search("alpha", project="gone-memory")
        self.assertEqual(caught.exception.status, "VAULT_NOT_FOUND")

        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._search("alpha", project="empty-memory")
        self.assertEqual(caught.exception.status, "vault_unreadable")

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = recall.main(["basic-search", "alpha", "--project", "unknown"])
        self.assertEqual(code, 2)
        payload = json.loads(output.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["status"], "PROJECT_NOT_FOUND")
        self.assertIn("pilot-memory", payload["details"]["configured_projects"])

    def test_frontmatter_edge_cases_and_derived_permalink(self) -> None:
        crlf = self._item(self._search("crlf"), "crlf.md")
        self.assertEqual(crlf["title"], "CRLF Note")
        self.assertEqual(crlf["permalink"], "pilot/crlf")
        self.assertEqual(crlf["permalink_source"], "frontmatter")
        self.assertFalse(crlf["derived"])
        self.assertEqual(crlf["line"], 7)
        self.assertNotIn("\r", crlf["snippet"])

        malformed = self._item(self._search("malformed"), "malformed.md")
        self.assertEqual(malformed["title"], "malformed")
        self.assertEqual(malformed["permalink_source"], "derived")
        self.assertTrue(malformed["derived"])
        self.assertIn("body", malformed["matched_in"])
        self.assertEqual(malformed["permalink"], "pilot-memory/malformed")

        derived = self._item(self._search("no permalink"), "no-permalink.md")
        self.assertEqual(derived["title"], "No Permalink")
        self.assertEqual(derived["permalink"], "pilot-memory/no-permalink")
        self.assertEqual(derived["permalink_source"], "derived")
        self.assertTrue(derived["derived"])

        inline = self._item(self._search("alpha"), "alpha.md")
        self.assertIn("tags", inline["matched_in"])
        block = self._item(self._search("beta"), "beta.md")
        self.assertIn("tags", block["matched_in"])

    def test_casefold_snippet_uses_original_body_offsets(self) -> None:
        self._write("german.md", "---\ntitle: German Note\n---\n" + "ß" * 12 + " Straße\n")
        result = self._search("strasse", max_chars=10)
        item = self._item(result, "german.md")
        self.assertIn("Straße", item["snippet"])
        self.assertEqual(item["line"], 4)
        self.assertEqual(item["score"], 1.0)

    def test_inventory_warns_for_hidden_and_ignored_notes(self) -> None:
        self._write(".hidden.md", "hiddenonly")
        self._write("cache.db.md", "hiddenonly")
        result = self._search("hiddenonly")
        self.assertEqual(result["status"], "no_results")
        self.assertEqual(result["count"], 0)
        warnings = " | ".join(result["warnings"])
        self.assertIn("hidden note skipped: .hidden.md", warnings)
        self.assertIn("ignored note skipped: cache.db.md", warnings)
        self.assertNotIn("hiddenonly", json.dumps(result["items"]))

    def test_inventory_skips_bad_files_and_symlinks(self) -> None:
        (self.vault / "bad.md").write_bytes(b"---\ntitle: Bad\n---\n\xff\xfe alpha")
        (self.vault / "big.md").write_bytes(b"alpha" + b"x" * 2_000_001)
        self._write(".obsidian/secret.md", "hiddenonly")
        self._write(".hidden/secret.md", "hiddenonly")
        self._write("__pycache__/cache.md", "hiddenonly")
        self._write("cache.db.md", "hiddenonly")

        outside = self.root / "outside.md"
        outside.write_text("outsideonly alpha", encoding="utf-8")
        (self.vault / "link.md").symlink_to(outside)
        outside_dir = self.root / "outside-dir"
        outside_dir.mkdir()
        (outside_dir / "secret.md").write_text("outsideonly", encoding="utf-8")
        (self.vault / "linkdir").symlink_to(outside_dir)

        hidden = self._search("hiddenonly")
        self.assertEqual(hidden["status"], "no_results")
        self.assertEqual(hidden["count"], 0)

        locked = self._write("locked.md", "alpha locked\n")
        os.chmod(locked, 0o000)
        fifo = self.vault / "pipe.md"
        if hasattr(os, "mkfifo"):
            os.mkfifo(fifo)
        try:
            result = self._search("alpha", limit=5)
        finally:
            os.chmod(locked, 0o644)

        self.assertNotIn("bad.md", [item["file_path"] for item in result["items"]])
        self.assertNotIn("big.md", [item["file_path"] for item in result["items"]])
        self.assertNotIn("locked.md", [item["file_path"] for item in result["items"]])
        self.assertNotIn("pipe.md", [item["file_path"] for item in result["items"]])
        warnings = " | ".join(result["warnings"])
        self.assertIn("invalid UTF-8", warnings)
        self.assertIn("oversized", warnings)
        self.assertIn("symlink note skipped", warnings)
        self.assertIn("symlink directory skipped", warnings)
        if hasattr(os, "mkfifo"):
            self.assertIn("non-regular note skipped", warnings)
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            self.assertIn("unreadable note skipped", warnings)

    def test_default_search_never_calls_bm_or_writes(self) -> None:
        fake_bin = self.root / "fake-bin"
        fake_bin.mkdir()
        fake_bm = fake_bin / "bm"
        fake_bm.write_text(
            "#!/usr/bin/env python3\n"
            "import os, pathlib, sys\n"
            'pathlib.Path(os.environ["BM_MARKER"]).write_text("called")\n'
            "sys.exit(97)\n",
            encoding="utf-8",
        )
        fake_bm.chmod(0o755)
        marker = self.root / "bm-called"
        before_vault = self._snapshot_tree(self.vault)
        before_root = self._snapshot_tree(self.root)
        before_skill = self._snapshot_tree(SKILL_ROOT)

        environment = mock.patch.dict(
            os.environ,
            {
                "PATH": str(fake_bin) + os.pathsep + os.environ.get("PATH", ""),
                "BM_MARKER": str(marker),
            },
        )
        environment.start()
        try:
            with self._no_side_effects():
                result = self._search("alpha", limit=3)
        finally:
            environment.stop()

        self.assertTrue(result["ok"])
        self.assertFalse(marker.exists())
        self.assertEqual(before_vault, self._snapshot_tree(self.vault))
        self.assertEqual(before_root, self._snapshot_tree(self.root))
        self.assertEqual(before_skill, self._snapshot_tree(SKILL_ROOT))


class VaultHardeningTests(VaultFixtureMixin, unittest.TestCase):
    """Ticket 03: immutability, confinement, and explicit vault statuses."""

    def test_search_and_read_leave_vault_and_repo_untouched(self) -> None:
        before_vault = self._snapshot_tree(self.vault)
        before_root = self._snapshot_tree(self.root)
        before_skill = self._snapshot_tree(SKILL_ROOT)
        with self._no_side_effects():
            search = self._search("alpha", limit=5, max_chars=200)
            zero = self._search("zzzz")
            read = self._read("pilot/alpha")

        self.assertTrue(search["ok"])
        self.assertEqual(search["retrieval"]["backend"], "vault-markdown")
        self.assertFalse(search["retrieval"]["index_used"])
        self.assertEqual(zero["status"], "no_results")
        self.assertTrue(read["ok"])
        self.assertEqual(read["retrieval"]["backend"], "vault-markdown")
        self.assertFalse(read["retrieval"]["index_used"])
        self.assertEqual(read["checksum_algorithm"], "sha256")
        self.assertEqual(before_vault, self._snapshot_tree(self.vault))
        self.assertEqual(before_root, self._snapshot_tree(self.root))
        self.assertEqual(before_skill, self._snapshot_tree(SKILL_ROOT))

    def test_symlink_file_and_directory_escape_is_never_read(self) -> None:
        outside_dir = self.root / "outside"
        outside_dir.mkdir()
        outside = outside_dir / "secret.md"
        outside.write_text(
            "---\ntitle: Outside Secret\npermalink: outside/secret\n---\noutsideonly\n",
            encoding="utf-8",
        )
        (self.vault / "escape.md").symlink_to(outside)
        (self.vault / "escape-dir").symlink_to(outside_dir)

        search = self._search("outsideonly")
        self.assertEqual(search["status"], "no_results")
        self.assertEqual(search["count"], 0)
        warnings = " | ".join(search["warnings"])
        self.assertIn("symlink note skipped: escape.md", warnings)
        self.assertIn("symlink directory skipped: escape-dir", warnings)
        self.assertNotIn("outsideonly", json.dumps(search["items"]))
        self.assertNotIn("Outside Secret", json.dumps(search))

        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._read("escape")
        self.assertEqual(caught.exception.status, "note_symlink")
        self.assertEqual(caught.exception.details["file_path"], "escape.md")
        self.assertNotIn("outsideonly", str(caught.exception))
        self.assertNotIn("Outside Secret", str(caught.exception))

        for identifier in ("Outside Secret", "outside/secret", "escape-dir/secret"):
            with self.assertRaises(recall.MemoryRecallError) as caught:
                self._read(identifier)
            self.assertEqual(caught.exception.status, "not_found")
            self.assertNotIn("outsideonly", json.dumps(caught.exception.details))

        for bad in ("/etc/passwd", "~/.ssh/id_rsa", "../outside", "..\\outside", "C:\\secret", "memory://x"):
            with self.assertRaises(recall.MemoryRecallError):
                self._read(bad)

    def test_read_empty_vault_is_vault_unreadable(self) -> None:
        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._read("anything", project="empty-memory")
        error = caught.exception
        self.assertEqual(error.status, "vault_unreadable")
        self.assertEqual(error.details["notes_scanned"], 0)
        self.assertEqual(error.details["notes_skipped"], 0)
        self.assertEqual(error.details["warnings"], [])
        self.assertIn("no readable Markdown notes", str(error))
        self.assertNotIn("not_found", str(error))

    def test_read_invalid_utf8_only_vault_is_vault_unreadable(self) -> None:
        invalid = self.root / "invalid"
        invalid.mkdir()
        (invalid / "bad.md").write_bytes(b"---\ntitle: Bad\n---\n\xff\xfe")
        self._add_project("invalid-memory", invalid)

        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._read("Bad", project="invalid-memory")
        error = caught.exception
        self.assertEqual(error.status, "vault_unreadable")
        self.assertEqual(error.details["notes_scanned"], 1)
        self.assertEqual(error.details["notes_skipped"], 1)
        warnings = " | ".join(error.details["warnings"])
        self.assertIn("not valid UTF-8", warnings)
        self.assertIn("bad.md", warnings)

        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._search("anything", project="invalid-memory")
        self.assertEqual(caught.exception.status, "vault_unreadable")
        self.assertIn("invalid UTF-8", " | ".join(caught.exception.details["warnings"]))

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root bypasses permission checks")
    def test_unreadable_vault_is_vault_unreadable(self) -> None:
        blocked = self.root / "blocked"
        blocked.mkdir()
        (blocked / "note.md").write_text("alpha\n", encoding="utf-8")
        self._add_project("blocked-memory", blocked)
        os.chmod(blocked, 0o000)
        try:
            for operation in (
                lambda: self._read("Note", project="blocked-memory"),
                lambda: self._search("alpha", project="blocked-memory"),
            ):
                with self.assertRaises(recall.MemoryRecallError) as caught:
                    operation()
                self.assertEqual(caught.exception.status, "vault_unreadable")
                self.assertIn("directory unreadable", " | ".join(caught.exception.details["warnings"]))
        finally:
            os.chmod(blocked, 0o755)

    def test_read_config_project_and_vault_statuses(self) -> None:
        absent = self.root / "absent"
        with mock.patch.dict(os.environ, {"BASIC_MEMORY_CONFIG_DIR": str(absent)}):
            with self.assertRaises(recall.MemoryRecallError) as caught:
                self._read("pilot/alpha")
        self.assertEqual(caught.exception.status, "CONFIG_NOT_FOUND")

        for name, payload in (("malformed-config", "{not json"), ("array-config", "[]")):
            directory = self.root / name
            directory.mkdir()
            (directory / "config.json").write_text(payload, encoding="utf-8")
            with mock.patch.dict(os.environ, {"BASIC_MEMORY_CONFIG_DIR": str(directory)}):
                with self.assertRaises(recall.MemoryRecallError) as caught:
                    self._read("pilot/alpha")
            self.assertEqual(caught.exception.status, "CONFIG_INVALID")

        unreadable = self.root / "unreadable-config"
        (unreadable / "config.json").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"BASIC_MEMORY_CONFIG_DIR": str(unreadable)}):
            with self.assertRaises(recall.MemoryRecallError) as caught:
                self._read("pilot/alpha")
        self.assertEqual(caught.exception.status, "CONFIG_UNREADABLE")

        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._read("pilot/alpha", project="unknown")
        self.assertEqual(caught.exception.status, "PROJECT_NOT_FOUND")
        self.assertIn("pilot-memory", caught.exception.details["configured_projects"])

        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._read("pilot/alpha", project="gone-memory")
        self.assertEqual(caught.exception.status, "VAULT_NOT_FOUND")

    def test_cli_vault_unreadable_exit_and_payload(self) -> None:
        for command, status in (
            (["basic-read", "anything", "--project", "empty-memory"], "vault_unreadable"),
            (["basic-search", "alpha", "--project", "empty-memory"], "vault_unreadable"),
        ):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = recall.main(command)
            self.assertEqual(code, 2)
            payload = json.loads(output.getvalue())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["status"], status)
            self.assertNotIn("content", payload)
            self.assertIsInstance(payload["details"]["warnings"], list)

        absent = self.root / "absent"
        output = io.StringIO()
        with mock.patch.dict(os.environ, {"BASIC_MEMORY_CONFIG_DIR": str(absent)}):
            with contextlib.redirect_stdout(output):
                code = recall.main(["basic-read", "pilot/alpha"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output.getvalue())["status"], "CONFIG_NOT_FOUND")


class VaultReadTests(VaultFixtureMixin, unittest.TestCase):
    """Default basic-read backend: one note from the read-only Markdown vault."""

    def test_success_contract_checksum_and_body_without_frontmatter(self) -> None:
        result = self._read("pilot/alpha")
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["source"], "basic-memory")
        self.assertEqual(result["identifier"], "pilot/alpha")
        self.assertEqual(result["project"], "pilot-memory")
        self.assertEqual(result["title"], "Alpha Note")
        self.assertEqual(result["permalink"], "pilot/alpha")
        self.assertEqual(result["permalink_source"], "frontmatter")
        self.assertEqual(result["file_path"], "alpha.md")
        self.assertEqual(result["vault_path"], str(self.vault))
        self.assertEqual(result["index_path"], str(self.config / "memory.db"))
        self.assertEqual(result["checksum_algorithm"], "sha256")
        self.assertEqual(
            result["checksum"],
            hashlib.sha256((self.vault / "alpha.md").read_bytes()).hexdigest(),
        )
        self.assertFalse(result["truncated"])
        expected_body = "# Alpha\n\nalpha beta gamma\n"
        self.assertEqual(result["content"], expected_body)
        self.assertEqual(result["total_chars"], len(expected_body))
        self.assertEqual(result["frontmatter"]["title"], "Alpha Note")
        self.assertEqual(result["frontmatter"]["updated"], "2026-01-02")
        self.assertEqual(result["retrieval"]["backend"], "vault-markdown")
        self.assertEqual(result["retrieval"]["mode"], "read")
        self.assertFalse(result["retrieval"]["keyword_only"])
        self.assertFalse(result["retrieval"]["index_used"])
        self.assertEqual(result["retrieval"]["vault_path"], str(self.vault))
        self.assertEqual(
            result["command"],
            ["memory-recall", "basic-read", "pilot/alpha", "--project", "pilot-memory", "--max-chars", "4000"],
        )
        for key in (
            "ok",
            "source",
            "identifier",
            "project",
            "retrieved_at",
            "command",
            "index_path",
            "vault_path",
            "title",
            "permalink",
            "file_path",
            "frontmatter",
            "checksum",
            "truncated",
            "content",
            "status",
            "retrieval",
            "checksum_algorithm",
            "total_chars",
            "permalink_source",
        ):
            self.assertIn(key, result)

    def test_permalink_exact_and_casefold(self) -> None:
        exact = self._read("pilot/alpha")
        self.assertEqual(exact["file_path"], "alpha.md")

        casefold = self._read("PILOT/ALPHA")
        self.assertEqual(casefold["file_path"], "alpha.md")
        self.assertEqual(casefold["identifier"], "PILOT/ALPHA")
        self.assertEqual(casefold["permalink"], "pilot/alpha")

        cjk = self._read("reedrod-ai-memory/验证示例/中文-空格-测试笔记")
        self.assertEqual(cjk["file_path"], "cjk note.md")
        self.assertEqual(cjk["title"], "中文 空格 测试笔记")

        cjk_casefold = self._read("REEDROD-AI-MEMORY/验证示例/中文-空格-测试笔记")
        self.assertEqual(cjk_casefold["file_path"], "cjk note.md")

    def test_exact_identifier_wins_over_casefold(self) -> None:
        self._write("case-upper.md", "---\ntitle: Case Upper\npermalink: Case/One\n---\nupper\n")
        self._write("case-lower.md", "---\ntitle: Case Lower\npermalink: case/one\n---\nlower\n")
        lower = self._read("case/one")
        self.assertEqual(lower["file_path"], "case-lower.md")
        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._read("CASE/ONE")
        self.assertEqual(caught.exception.status, "ambiguous_identifier")
        self.assertEqual(
            {candidate["file_path"] for candidate in caught.exception.details["candidates"]},
            {"case-upper.md", "case-lower.md"},
        )

        self._write("title-exact.md", "---\ntitle: Order Test\npermalink: order/exact\n---\nexact\n")
        self._write("title-case.md", "---\ntitle: order test\npermalink: order/case\n---\ncase\n")
        exact_title = self._read("order test")
        self.assertEqual(exact_title["file_path"], "title-case.md")
        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._read("ORDER TEST")
        self.assertEqual(caught.exception.status, "ambiguous_identifier")

    def test_title_exact_casefold_whitespace_and_cjk(self) -> None:
        for identifier in ("Alpha Note", "alpha note"):
            self.assertEqual(self._read(identifier)["file_path"], "alpha.md")

        spaced = self._read("  Alpha   Note  ")
        self.assertEqual(spaced["file_path"], "alpha.md")
        self.assertEqual(spaced["identifier"], "Alpha   Note")

        cjk = self._read("中文   空格  测试笔记")
        self.assertEqual(cjk["file_path"], "cjk note.md")
        self.assertEqual(cjk["title"], "中文 空格 测试笔记")

    def test_missing_frontmatter_permalink_is_readable_by_title(self) -> None:
        note = self._read("No Permalink")
        self.assertEqual(note["file_path"], "no-permalink.md")
        self.assertEqual(note["permalink"], "pilot-memory/no-permalink")
        self.assertEqual(note["permalink_source"], "derived")
        self.assertEqual(note["frontmatter"]["title"], "No Permalink")

        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._read(note["permalink"])
        self.assertEqual(caught.exception.status, "not_found")
        self.assertNotIn("candidates", caught.exception.details)

        plain = self._read("plain")
        self.assertEqual(plain["file_path"], "plain.md")
        self.assertIsNone(plain["frontmatter"])
        self.assertEqual(plain["title"], "plain")
        self.assertEqual(plain["permalink"], "pilot-memory/plain")
        self.assertEqual(plain["permalink_source"], "derived")
        self.assertEqual(plain["content"], "plain alpha body\n")

    def test_ambiguity_reports_candidates_without_body(self) -> None:
        self._write("dup-a.md", "---\ntitle: Dup A\npermalink: pilot/duplicate\n---\nfirst body\n")
        self._write("dup-b.md", "---\ntitle: Dup B\npermalink: pilot/duplicate\n---\nsecond body\n")
        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._read("pilot/duplicate")
        error = caught.exception
        self.assertEqual(error.status, "ambiguous_identifier")
        self.assertEqual(error.details["identifier"], "pilot/duplicate")
        self.assertEqual(error.details["project"], "pilot-memory")
        self.assertEqual(error.details["matched_by"], "permalink")
        candidates = error.details["candidates"]
        self.assertEqual([candidate["file_path"] for candidate in candidates], ["dup-a.md", "dup-b.md"])
        for candidate in candidates:
            self.assertEqual(set(candidate), {"title", "permalink", "file_path"})
        self.assertNotIn("content", json.dumps(error.details))

        self._write("same-1.md", "---\ntitle: Same Title\npermalink: same/one\n---\none\n")
        self._write("same-2.md", "---\ntitle: Same Title\npermalink: same/two\n---\ntwo\n")
        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._read("same title")
        self.assertEqual(caught.exception.status, "ambiguous_identifier")
        self.assertEqual(caught.exception.details["matched_by"], "title_casefold")

    def test_not_found_and_no_substring_lookup(self) -> None:
        with self.assertRaises(recall.MemoryRecallError) as caught:
            self._read("pilot/does-not-exist")
        error = caught.exception
        self.assertEqual(error.status, "not_found")
        self.assertEqual(error.details["identifier"], "pilot/does-not-exist")
        self.assertEqual(error.details["project"], "pilot-memory")
        self.assertEqual(error.details["vault_path"], str(self.vault))
        self.assertNotIn("content", json.dumps(error.details))

        for identifier in ("Alpha", "gamma"):
            with self.assertRaises(recall.MemoryRecallError) as caught:
                self._read(identifier)
            self.assertEqual(caught.exception.status, "not_found")

    def test_truncation_and_redaction(self) -> None:
        self._write(
            "secret.md",
            "---\ntitle: Secret Note\napi_key: sk-abcdefghijklmnopqrst\n---\n"
            "password=SECRET123\ntoken=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n",
        )
        result = self._read("Secret Note")
        self.assertNotIn("SECRET123", result["content"])
        self.assertNotIn("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", result["content"])
        self.assertIn("[REDACTED", result["content"])
        self.assertNotIn("sk-abcdefghijklmnopqrst", json.dumps(result["frontmatter"]))

        truncated = self._read("Alpha Note", max_chars=5)
        self.assertTrue(truncated["truncated"])
        self.assertTrue(truncated["content"].endswith(recall.TRUNCATION_MARKER))
        self.assertEqual(len(truncated["content"]), 5 + len(recall.TRUNCATION_MARKER))
        self.assertEqual(truncated["total_chars"], len("# Alpha\n\nalpha beta gamma\n"))

    def test_read_failure_statuses_never_return_a_body(self) -> None:
        (self.vault / "bad.md").write_bytes(
            b"---\ntitle: Bad UTF8\npermalink: pilot/bad\n---\n\xff\xfe broken\n"
        )
        (self.vault / "big.md").write_bytes(
            b"---\ntitle: Big Note\npermalink: pilot/big\n---\n" + b"x" * 2_000_001
        )
        outside = self.root / "outside.md"
        outside.write_text("outsideonly\n", encoding="utf-8")
        (self.vault / "link.md").symlink_to(outside)
        locked = self._write("locked.md", "---\ntitle: Locked Note\n---\nlocked body\n")
        os.chmod(locked, 0o000)
        fifo = self.vault / "pipe.md"
        if hasattr(os, "mkfifo"):
            os.mkfifo(fifo)

        cases = [
            ("pilot/bad", "note_invalid_utf8", "bad.md"),
            ("pilot/big", "note_too_large", "big.md"),
            ("link", "note_symlink", "link.md"),
        ]
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            cases.append(("locked", "note_unreadable", "locked.md"))
        if hasattr(os, "mkfifo"):
            cases.append(("pipe", "note_not_regular", "pipe.md"))
        try:
            for identifier, status, file_path in cases:
                with self.assertRaises(recall.MemoryRecallError) as caught:
                    self._read(identifier)
                self.assertEqual(caught.exception.status, status)
                self.assertEqual(caught.exception.details["file_path"], file_path)
                self.assertIn(file_path, str(caught.exception))
                self.assertNotIn("outsideonly", str(caught.exception))
                self.assertNotIn("content", json.dumps(caught.exception.details))
        finally:
            os.chmod(locked, 0o644)

    def test_default_read_never_calls_bm_or_writes(self) -> None:
        fake_bin = self.root / "fake-bin"
        fake_bin.mkdir()
        fake_bm = fake_bin / "bm"
        fake_bm.write_text(
            "#!/usr/bin/env python3\n"
            "import os, pathlib, sys\n"
            'pathlib.Path(os.environ["BM_MARKER"]).write_text("called")\n'
            "sys.exit(97)\n",
            encoding="utf-8",
        )
        fake_bm.chmod(0o755)
        marker = self.root / "bm-called"
        before_vault = self._snapshot_tree(self.vault)
        before_root = self._snapshot_tree(self.root)
        before_skill = self._snapshot_tree(SKILL_ROOT)

        environment = mock.patch.dict(
            os.environ,
            {
                "PATH": str(fake_bin) + os.pathsep + os.environ.get("PATH", ""),
                "BM_MARKER": str(marker),
            },
        )
        environment.start()
        try:
            with self._no_side_effects():
                result = recall.basic_read("pilot/alpha")
        finally:
            environment.stop()

        self.assertEqual(result["content"], "# Alpha\n\nalpha beta gamma\n")
        self.assertFalse(result["retrieval"]["index_used"])
        self.assertFalse(marker.exists())
        self.assertEqual(before_vault, self._snapshot_tree(self.vault))
        self.assertEqual(before_root, self._snapshot_tree(self.root))
        self.assertEqual(before_skill, self._snapshot_tree(SKILL_ROOT))

    def test_cli_exit_codes_and_error_payloads(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = recall.main(["basic-read", "pilot/alpha", "--project", "pilot-memory"])
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["title"], "Alpha Note")

        self._write("dup-a.md", "---\ntitle: Dup A\npermalink: pilot/duplicate\n---\nfirst\n")
        self._write("dup-b.md", "---\ntitle: Dup B\npermalink: pilot/duplicate\n---\nsecond\n")
        for identifier, status in (
            ("pilot/absent", "not_found"),
            ("pilot/duplicate", "ambiguous_identifier"),
        ):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = recall.main(["basic-read", identifier, "--project", "pilot-memory"])
            self.assertEqual(code, 2)
            payload = json.loads(output.getvalue())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["status"], status)
            self.assertNotIn("content", payload)
            if status == "ambiguous_identifier":
                self.assertEqual(len(payload["details"]["candidates"]), 2)


REAL_VAULT_SMOKE = os.environ.get("MEMORY_RECALL_REAL_VAULT_SMOKE") == "1"


class RealVaultSmokeTests(unittest.TestCase):
    """Read-only smoke against the configured real vault, skipped by default."""

    @unittest.skipUnless(
        REAL_VAULT_SMOKE,
        "opt-in real-vault smoke; set MEMORY_RECALL_REAL_VAULT_SMOKE=1",
    )
    def test_search_and_read_real_vault(self) -> None:
        config_dir = Path(os.environ.get("BASIC_MEMORY_CONFIG_DIR", str(Path.home() / ".basic-memory")))
        config_path = config_dir / "config.json"
        if not config_path.is_file():
            self.skipTest(f"real config absent: {config_path}")
        project = os.environ.get("MEMORY_PROJECT", "reedrod-ai-memory")
        config = json.loads(config_path.read_text(encoding="utf-8"))
        entry = (config.get("projects") or {}).get(project) or {}
        vault = Path(str(entry.get("path", ""))).expanduser()
        if not vault.is_dir():
            self.skipTest(f"real vault absent: {vault}")

        search = recall.basic_search("project control", limit=5, max_chars=800, project=project)
        self.assertTrue(search["ok"])
        self.assertEqual(search["retrieval"]["backend"], "vault-markdown")
        self.assertTrue(search["retrieval"]["keyword_only"])
        self.assertFalse(search["retrieval"]["index_used"])
        self.assertGreaterEqual(search["count"], 1)
        for item in search["items"]:
            self.assertTrue(item["file_path"])
            self.assertTrue(item["snippet"])

        read = recall.basic_read(f"{project}/index", max_chars=1200, project=project)
        self.assertTrue(read["ok"])
        self.assertEqual(read["permalink"], f"{project}/index")
        self.assertFalse(read["retrieval"]["index_used"])
        self.assertEqual(read["checksum_algorithm"], "sha256")
        self.assertTrue(read["content"].strip())
        self.assertEqual(len(read["checksum"]), 64)


if __name__ == "__main__":
    unittest.main()
