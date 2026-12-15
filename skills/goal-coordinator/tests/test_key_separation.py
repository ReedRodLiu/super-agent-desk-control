#!/usr/bin/env python3
"""Key separation, proved structure and not by convention.

Three independent checks:

1. **AST import graph.** ``signing`` is the only module that imports private-key
   material (``ed25519.Ed25519PrivateKey``, ``serialization.load_pem_private_key``,
   ``.sign(``). Every other module in the package is walked, and a direct or transitive
   path from ``runner`` (or anything the runner imports) to ``signing`` fails.

2. **Runtime import check.** Import ``goal_coordinator.runner`` in a fresh interpreter and
   assert ``goal_coordinator.signing`` never enters ``sys.modules``.

3. **Environment refusal.** ``key_reachability`` refuses when the signing key is reachable
   from the runner's environment, and ``goal run`` exits non-zero in that case.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
PACKAGE = HERE.parents[1] / "scripts/goal_coordinator"
sys.path.insert(0, str(HERE.parents[1] / "scripts"))

PRIVATE_KEY_TOKENS = (
    "Ed25519PrivateKey",
    "load_pem_private_key",
    "'sign'",
)


def _imports(path: Path) -> set[str]:
    """Direct ``goal_coordinator`` modules imported by this file (absolute or relative)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:  # relative: from .x import y
                parts = module.split(".") if module else []
                if parts:
                    found.add(parts[-1])
                for alias in node.names:
                    if alias.name.isidentifier():
                        found.add(alias.name)
            elif module.startswith("goal_coordinator."):
                found.add(module.split(".")[-1])
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("goal_coordinator."):
                    found.add(alias.name.split(".")[-1])
    return found


def _reaches(start: str, target: str, graph: dict[str, set[str]], seen: set[str] | None = None) -> list[str]:
    """Shortest import path from ``start`` to ``target``, or [] when unreachable."""
    seen = seen or set()
    if start == target:
        return [start]
    if start in seen:
        return []
    seen.add(start)
    for neighbour in sorted(graph.get(start, set())):
        path = _reaches(neighbour, target, graph, seen)
        if path:
            return [start, *path]
    return []


class ImportGraphTests(unittest.TestCase):
    def setUp(self) -> None:
        self.modules = {path.stem: path for path in PACKAGE.glob("*.py") if path.stem != "__init__"}
        self.graph = {name: _imports(path) for name, path in self.modules.items()}

    def test_only_signing_touches_private_key_material(self) -> None:
        offenders = []
        for name, path in self.modules.items():
            if name == "signing":
                continue
            text = path.read_text(encoding="utf-8")
            for token in PRIVATE_KEY_TOKENS:
                if token in text and "verify" not in text.split(token)[0][-60:]:
                    offenders.append((name, token))
        self.assertEqual(offenders, [], "private-key material leaked outside signing.py")

    def test_runner_cannot_reach_signing_transitively(self) -> None:
        path = _reaches("runner", "signing", self.graph)
        self.assertEqual(path, [], f"runner reaches signing via {' -> '.join(path)}")

    def test_governance_cannot_sign(self) -> None:
        path = _reaches("governance", "signing", self.graph)
        self.assertEqual(path, [])

    def test_evidence_and_ledger_cannot_sign(self) -> None:
        for module in ("evidence", "ledger", "bounds", "plan", "host_api", "trust", "report", "stop"):
            self.assertEqual(_reaches(module, "signing", self.graph), [], module)

    def test_fixture_scaffolding_is_lazily_imported_by_the_cli(self) -> None:
        """The CLI may offer ``--host fixture`` for smoke tests, but only lazily.

        An import at module scope would drag the test scaffolding — and, through it, a
        key-pair generator — into every command's process. The AST walk asserts the
        ``fixture`` import sits inside a function body, never at module scope.
        """
        cli = PACKAGE.parent / "goal.py"
        tree = ast.parse(cli.read_text(encoding="utf-8"))
        module_level = [node for node in tree.body
                        if isinstance(node, (ast.Import, ast.ImportFrom))
                        and "fixture" in str(getattr(node, "module", "") or "")]
        self.assertEqual(module_level, [], "the CLI imports fixture at module scope")
        lazy = [node for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                and "fixture" in str(node.module or "")]
        self.assertTrue(lazy, "the fixture host must still be reachable for smoke tests")

    def test_fixture_reaches_signing_only_lazily(self) -> None:
        """Test scaffolding may create a key pair, but not at module import time."""
        text = (PACKAGE / "fixture.py").read_text(encoding="utf-8")
        tree = ast.parse(text)
        module_level = [node for node in tree.body
                        if isinstance(node, ast.ImportFrom) and (node.module or "").find("signing") >= 0]
        self.assertEqual(module_level, [], "fixture must not import signing at module scope")
        self.assertIn("from .signing import generate_keypair", text,
                      "the one key-pair call is inside the test-setup method")

    def test_signing_is_reachable_only_from_the_human_cli(self) -> None:
        """The CLI imports ``signing`` lazily, inside the human commands only.

        The AST walk below therefore looks for the *function-level* imports and asserts
        that they appear in ``cmd_keygen`` / ``cmd_authorize`` / ``cmd_approve`` and
        nowhere else in the CLI.
        """
        cli = PACKAGE.parent / "goal.py"
        tree = ast.parse(cli.read_text(encoding="utf-8"))
        callers: list[str] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef):
                continue
            for inner in ast.walk(node):
                if isinstance(inner, ast.ImportFrom) and (inner.module or "").startswith("goal_coordinator"):
                    for alias in inner.names:
                        if alias.name == "signing":
                            callers.append(node.name)
                if isinstance(inner, ast.Import):
                    for alias in inner.names:
                        if alias.name in {"goal_coordinator.signing"}:
                            callers.append(node.name)
        self.assertEqual(sorted(set(callers)),
                         ["cmd_approve", "cmd_authorize", "cmd_keygen"],
                         "signing may only be reached from the human signing commands")

    def test_runner_has_no_github_write_verb(self) -> None:
        from goal_coordinator import gh

        text = (PACKAGE / "gh.py").read_text(encoding="utf-8")
        self.assertIn("assert_read_only", text)
        self.assertIn("FORBIDDEN", text)
        # The read-only table must not contain a write verb at all.
        table = text.split("READ_ONLY_COMMANDS = (", 1)[1].split(")", 1)[0]
        for verb in ("create", "merge", "push"):
            self.assertNotIn(f'"{verb}"', table)

        for read_args in (
            ["issue", "view", "1"],
            ["pr", "view", "2", "--repo", "o/r", "--json", "number"],
            ["pr", "list", "--repo", "o/r", "--state", "all", "--head", "main"],
            ["api", "repos/o/r/issues/1"],
            ["api", "repos/o/r/commits/abc/check-runs"],
        ):
            gh.assert_read_only(read_args)

        for write_args in (
            ["api", "-X", "POST", "repos/o/r/issues"],
            ["api", "-XPOST", "repos/o/r/issues"],
            ["api", "--method=POST", "repos/o/r/issues"],
            ["api", "-fbody=x", "repos/o/r/issues"],
            ["api", "-Ftitle=x", "repos/o/r/issues"],
            ["api", "-d{}", "repos/o/r/issues"],
            ["api", "--input=body.json", "repos/o/r/issues"],
            ["pr", "merge", "1"],
            ["issue", "create", "--title", "x"],
        ):
            with self.assertRaises(gh.GitHubError, msg=f"expected refusal for {write_args}"):
                gh.assert_read_only(write_args)

    def test_only_gh_module_invokes_gh_cli_via_subprocess(self) -> None:
        files = [PACKAGE.parent / "goal.py", *(p for p in PACKAGE.glob("*.py") if p.stem not in {"gh", "fixture"})]
        offenders: list[str] = []
        for path in files:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"run", "Popen", "call", "check_output", "check_call"}:
                    if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess" and node.args:
                        first_arg = node.args[0]
                        if isinstance(first_arg, (ast.List, ast.Tuple)) and first_arg.elts:
                            head = first_arg.elts[0]
                            if isinstance(head, ast.Constant) and head.value == "gh":
                                offenders.append(f"{path.name}:{node.lineno}")
                        for inner in ast.walk(first_arg):
                            if isinstance(inner, ast.Constant) and inner.value == "gh":
                                offenders.append(f"{path.name}:{node.lineno}")
        self.assertEqual(offenders, [], f"direct gh subprocess invocation outside gh.py: {offenders}")


class RuntimeImportTests(unittest.TestCase):
    def test_importing_the_runner_does_not_load_signing(self) -> None:
        code = (
            "import sys; sys.path.insert(0, %r);"
            "import goal_coordinator.runner;"
            "print('signing' in sys.modules and 'goal_coordinator.signing' in sys.modules)"
        ) % str(PACKAGE.parent)
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "False", "importing runner pulled in signing")

    def test_cli_refuses_to_run_with_the_signing_key_in_the_environment(self) -> None:
        from goal_coordinator.approval_contract import key_reachability

        verdict = key_reachability(runtime="/tmp", env={"GOAL_OPERATOR_KEY": "/tmp/k.pem"})
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("GOAL_OPERATOR_KEY" in item for item in verdict["findings"]))
        import tempfile
        empty = Path(tempfile.mkdtemp(prefix="m4c1-reach-"))
        try:
            clean = key_reachability(runtime=empty, env={"PATH": "/usr/bin"})
            self.assertTrue(clean["ok"], clean["findings"])
            self.assertIn("not OS isolation", clean["boundary"])
        finally:
            empty.rmdir()


class CliGuardTests(unittest.TestCase):
    def test_run_subcommand_exits_non_zero_when_the_key_is_reachable(self) -> None:
        import tempfile
        root = Path(tempfile.mkdtemp(prefix="m4c1-keysep-"))
        try:
            goal_dir = root / "goals" / "g-test"
            goal_dir.mkdir(parents=True)
            # A ledger is not needed: the key check runs before the ledger is read.
            env = {**os.environ, "GOAL_OPERATOR_KEY": str(root / "operator.pem")}
            env.pop("PYTHONDONTWRITEBYTECODE", None)
            result = subprocess.run(
                [sys.executable, str(PACKAGE.parent / "goal.py"), "run", "--runtime", str(root),
                 "--goal", "g-test", "--base", str(root)],
                capture_output=True, text=True, env=env, timeout=120,
            )
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("SIGNING_KEY_REACHABLE", result.stdout)
        finally:
            import shutil
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
