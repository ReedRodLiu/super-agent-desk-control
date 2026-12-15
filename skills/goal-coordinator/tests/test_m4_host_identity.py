"""N3 (final round): the Host runtime identity chain, OS facts first.

The coordinator used to prove "the pinned bytes are installed" and nothing about the process
it was arming. This module's contract, tested here without a real App where possible:

* the port owner comes from `lsof`, the process facts from `ps` — a declaration
  (`DSH_HOST_PROFILE`) is CHECKED against the argv, never trusted;
* a non-bundle port owner that is not the rig's own (self/ancestor) process is refused;
* the bundle the running executable names for itself is measured against the pins;
* `for_write` refuses when the client carries no URL at all — an absent chain is the
  check's precondition, not a pass;
* the fixture declaration (`DSH_FIXTURE_PANEL`) can only exempt a panel the OS says is
  in-process; it cannot exempt a bundle process.

The live end-to-end walk against a booted frozen-copy Host is in
`isolated-tests/m4-env/environment-acceptance.py` (step 06) and its evidence JSON —
this file keeps the unit-level negatives deterministic.
"""

from __future__ import annotations

import http.server
import json
import os
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))

from goal_coordinator import host_identity as HI  # noqa: E402
from goal_coordinator import runtime_admission  # noqa: E402


class _Panel(http.server.ThreadingHTTPServer):
    def __init__(self) -> None:
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args: object) -> None:
                pass
        super().__init__(("127.0.0.1", 0), H)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/orchestrator/api"


class PortFactsTests(unittest.TestCase):
    def test_port_owner_is_read_from_the_os(self) -> None:
        panel = _Panel()
        self.addCleanup(panel.shutdown)
        owners = HI.port_owner(panel.server_address[1])
        self.assertIn(os.getpid(), owners["pids"],
                      "the server we just started must be owned by this process")

    def test_dead_port_reports_no_owner(self) -> None:
        panel = _Panel()
        port = panel.server_address[1]
        panel.shutdown()
        panel.server_close()
        owners = HI.port_owner(port)
        self.assertEqual([], owners["pids"])

    def test_process_facts_survive_spaces_in_paths(self) -> None:
        """`DeepSeek Harness.app` has two spaces; a naive argv split cuts the executable at
        'DeepSeek'. `comm=` returns it whole, and `args=` truncates when `comm=` shares the
        call — both measured on this machine, both handled here."""
        facts = HI.process_facts(os.getpid())
        self.assertEqual(os.getpid(), facts["pid"])
        self.assertTrue(facts["executable"], "ps must give us an executable")
        # lstart is exactly five fields: weekday month day time year
        self.assertEqual(5, len(facts["startedAt"].split()), facts["startedAt"])

    def test_bundle_and_profile_extraction(self) -> None:
        exe = "/x/env-freeze/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness"
        self.assertEqual("/x/env-freeze/DeepSeek Harness.app", HI.bundle_of_executable(exe))
        argv = [exe, "--expose-internals", "cli.js", "--profile", "p1", "--no-open"]
        self.assertEqual("p1", HI.profile_from_argv(argv))
        self.assertEqual("p1", HI.profile_from_argv([exe, "--profile=p1"]))
        self.assertIsNone(HI.profile_from_argv([exe, "--no-open"]))


class IdentifyTests(unittest.TestCase):
    def test_in_process_panel_is_a_declared_fixture_never_a_host(self) -> None:
        panel = _Panel()
        self.addCleanup(panel.shutdown)
        seen = HI.identify(panel.url, env={HI.HOST_PROFILE_ENV: "whatever"},
                           pins_check=lambda bundle: {"ok": True})
        self.assertTrue(seen["inProcessFixture"])
        self.assertTrue(seen["fixturePanel"])
        self.assertFalse(seen["engaged"])
        self.assertEqual([], seen["problems"])

    def test_foreign_non_bundle_owner_is_refused(self) -> None:
        """A server we do not own (not self, not ancestor) that is not an App bundle is a
        stranger: the coordinator must not arm a writer it cannot name."""
        import subprocess
        child = subprocess.Popen([sys.executable, "-c",
                                  "import http.server,time;"
                                  "s=http.server.HTTPServer(('127.0.0.1',0),"
                                  "type('H',(http.server.BaseHTTPRequestHandler,),{"
                                  "'do_GET':lambda self:(self.send_response(200),"
                                  "self.end_headers()),'log_message':lambda *a: None}));"
                                  "print(s.server_address[1],flush=True);s.serve_forever()"],
                                 stdout=subprocess.PIPE, text=True)
        try:
            port = int(child.stdout.readline())
            # detach the child from our ancestor chain expectation: it IS our child, and a
            # child is not an ancestor — the fixture exemption must not fire for it.
            seen = HI.identify(f"http://127.0.0.1:{port}/orchestrator/api",
                               env={HI.HOST_PROFILE_ENV: "p"},
                               pins_check=lambda bundle: {"ok": True})
            self.assertFalse(seen["engaged"])
            self.assertFalse(seen["inProcessFixture"])
            self.assertTrue(any("NOT_A_MANAGED_HOST_PROCESS" in problem
                                for problem in seen["problems"]), seen["problems"])
        finally:
            child.kill()
            child.wait()

    def test_missing_profile_name_refuses_a_real_host(self) -> None:
        """Scenario 'missing' from the brief: on the real write path an unnamed Host profile
        must be a refusal, not a silent skip."""
        fake_facts = {"pid": 4242, "startedAt": "Mon Jan 1 00:00:00 2026",
                      "executable": "/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness",
                      "argv": ["/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness",
                               "--profile", "example-pilot-b"]}
        with mock.patch.object(HI, "port_owner", return_value={"port": 1, "pids": [4242]}), \
             mock.patch.object(HI, "process_facts", return_value=fake_facts), \
             mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(HI.HOST_PROFILE_ENV, None)
            seen = HI.identify("http://127.0.0.1:1/orchestrator/api",
                               env={}, pins_check=lambda bundle: {"ok": True})
        self.assertTrue(seen["engaged"])
        self.assertTrue(any("HOST_PROFILE_UNNAMED" in p for p in seen["problems"]),
                        seen["problems"])

    def test_wrong_profile_name_refuses(self) -> None:
        """Scenario 'wrong': the claim contradicts the argv the OS reports."""
        fake_facts = {"pid": 4242, "startedAt": "Mon Jan 1 00:00:00 2026",
                      "executable": "/A/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness",
                      "argv": ["x", "--profile", "real-profile"]}
        with mock.patch.object(HI, "port_owner", return_value={"port": 1, "pids": [4242]}), \
             mock.patch.object(HI, "process_facts", return_value=fake_facts):
            seen = HI.identify("http://127.0.0.1:1/api",
                               env={HI.HOST_PROFILE_ENV: "claimed-profile"},
                               pins_check=lambda bundle: {"ok": True})
        self.assertTrue(any("HOST_PROFILE_MISMATCH" in p for p in seen["problems"]),
                        seen["problems"])

    def test_unaccepted_bundle_refuses(self) -> None:
        fake_facts = {"pid": 4242, "startedAt": "Mon Jan 1 00:00:00 2026",
                      "executable": "/A/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness",
                      "argv": ["x", "--profile", "p"]}
        with mock.patch.object(HI, "port_owner", return_value={"port": 1, "pids": [4242]}), \
             mock.patch.object(HI, "process_facts", return_value=fake_facts):
            seen = HI.identify("http://127.0.0.1:1/api", env={HI.HOST_PROFILE_ENV: "p"},
                               pins_check=lambda bundle: {"ok": False, "drift": ["appAsarSha256"]})
        self.assertTrue(any("HOST_BUNDLE_NOT_ACCEPTED" in p for p in seen["problems"]),
                        seen["problems"])


class VendorBindingTests(unittest.TestCase):
    def test_resolved_paths_are_compared_not_strings(self) -> None:
        """The brief: comparing the raw link string or the variable value is not proof."""
        identity = {"engaged": True, "claimedProfile": "p", "problems": []}
        with mock.patch.object(HI, "profile_vendor_link",
                               return_value={"profile": "p", "readable": True,
                                             "link": "link:/tmp/vendor-a",
                                             "resolved": "/real/vendor-a"}):
            problems = HI.vendor_binding(identity, vendor_root="/real/vendor-a/../vendor-a")
            self.assertEqual([], problems, "symlink/.. spellings of the same tree must match")
            problems = HI.vendor_binding(identity, vendor_root="/real/vendor-b")
            self.assertTrue(any("VENDOR_PROFILE_MISMATCH" in p for p in problems))

    def test_profile_linking_no_vendor_refuses(self) -> None:
        identity = {"engaged": True, "claimedProfile": "p", "problems": []}
        with mock.patch.object(HI, "profile_vendor_link",
                               return_value={"profile": "p", "readable": True,
                                             "link": None, "resolved": None}):
            problems = HI.vendor_binding(identity, vendor_root="/real/vendor-a")
        self.assertTrue(any("HOST_PROFILE_LINKS_NO_VENDOR" in p for p in problems))

    def test_unreadable_profile_refuses(self) -> None:
        """Scenario 'unreadable': a named profile whose manifest cannot be read is a refusal
        on the engaged path, never agreement-by-silence."""
        identity = {"engaged": True, "claimedProfile": "p", "problems": []}
        with mock.patch.object(HI, "profile_vendor_link",
                               return_value={"profile": "p", "readable": False,
                                             "why": "PermissionError"}):
            problems = HI.vendor_binding(identity, vendor_root="/real/vendor-a")
        self.assertTrue(any("HOST_PROFILE_UNREADABLE" in p for p in problems))


class ForWriteChainTests(unittest.TestCase):
    def setUp(self) -> None:
        runtime_admission._seen.clear()
        self.addCleanup(runtime_admission._seen.clear)

    def _client(self):
        return runtime_admission.host_api.PanelHost("http://127.0.0.1:1/orchestrator/api")

    def test_a_write_without_a_named_panel_is_refused(self) -> None:
        with self.assertRaises(runtime_admission.RuntimeAdmissionError) as caught:
            runtime_admission.for_write({"admission": {"mode": "real-act"}})
        self.assertEqual("RUNTIME_ADMISSION_NO_PANEL", caught.exception.reason)

    def test_the_panel_url_reaches_the_identity_chain(self) -> None:
        urls: list[str] = []

        def spy(env=None, *, panel_url=None):
            urls.append(panel_url or "")
            return {"ok": True, "reasons": [], "judged": "accepted",
                    "app": {"ok": True, "observed": {}, "selfUpdatable": False},
                    "vendor": {"root": "/v"}, "vendorPins": {"ok": True},
                    "vendorDrift": [],
                    "host": {"engaged": True, "fixturePanel": False, "problems": [],
                             "bundle": "/A/DeepSeek Harness.app", "pid": 1,
                             "startedAt": "x", "executable": "y", "argvProfile": "p",
                             "claimedProfile": "p", "port": 1},
                    "observed": {"bundle": "/b", "cli": "/c", "pathCli": {},
                                 "bundleDeclared": False,
                                 "expectedProfileLink": {"readable": False}}}

        with mock.patch.object(runtime_admission, "check", spy):
            runtime_admission.for_write({"admission": {"mode": "real-act"}},
                                        host=self._client())
        self.assertEqual(["http://127.0.0.1:1/orchestrator/api"], urls)

    def test_ok_without_an_engaged_chain_is_still_a_refusal(self) -> None:
        """The belt: no future edit may make 'check said ok' imply 'the writer is known'."""
        answer = {"ok": True, "reasons": [], "judged": "accepted",
                  "app": {"ok": True, "observed": {}, "selfUpdatable": False},
                  "vendor": {"root": "/v"}, "vendorPins": {"ok": True}, "vendorDrift": [],
                  "host": {"engaged": False, "fixturePanel": False, "problems": []},
                  "observed": {"bundle": "/b", "cli": "/c", "pathCli": {},
                               "bundleDeclared": False,
                               "expectedProfileLink": {"readable": False}}}
        with mock.patch.object(runtime_admission, "check", return_value=answer):
            with self.assertRaises(runtime_admission.RuntimeAdmissionError) as caught:
                runtime_admission.for_write({"admission": {"mode": "real-act"}},
                                            host=self._client())
        self.assertIn("HOST_IDENTITY_NOT_ENGAGED", str(caught.exception))

    def test_the_fixture_declaration_cannot_exempt_a_bundle_host(self) -> None:
        """DSH_FIXTURE_PANEL=1 only applies when the OS says the owner is the rig itself
        (`fixturePanel`). A bundle process owning the port is engaged, and its problems
        stand even if the variable is set."""
        answer = {"ok": False, "reasons": ["HOST_PROFILE_MISMATCH: claimed vs argv"],
                  "judged": "accepted",
                  "app": {"ok": True, "observed": {}, "selfUpdatable": False},
                  "vendor": {"root": "/v"}, "vendorPins": {"ok": True}, "vendorDrift": [],
                  "host": {"engaged": True, "fixturePanel": False, "problems": ["x"]},
                  "observed": {"bundle": "/b", "cli": "/c", "pathCli": {},
                               "bundleDeclared": False,
                               "expectedProfileLink": {"readable": False}}}
        with mock.patch.object(runtime_admission, "check", return_value=answer), \
             mock.patch.dict(os.environ, {runtime_admission.FIXTURE_PANEL_ENV: "1"}):
            with self.assertRaises(runtime_admission.RuntimeAdmissionError) as caught:
                runtime_admission.for_write({"admission": {"mode": "real-act"}},
                                            host=self._client())
        self.assertIn("HOST_PROFILE_MISMATCH", str(caught.exception))

    def test_the_identity_record_reaches_the_dispatch_answer(self) -> None:
        with mock.patch.object(runtime_admission, "check", return_value=_engaged_answer()):
            seen = runtime_admission.for_write({"admission": {"mode": "real-act"}},
                                               host=self._client())
        assert seen is not None
        self.assertTrue(seen["host"]["engaged"])
        self.assertEqual(4242, seen["host"]["pid"])
        self.assertEqual("example-pilot-b", seen["host"]["argvProfile"])


def _engaged_answer() -> dict:
    return {"ok": True, "reasons": [], "judged": "accepted",
            "app": {"ok": True, "observed": {"version": "0.2.2-rc.5"}, "selfUpdatable": True},
            "vendor": {"root": "/v"}, "vendorPins": {"ok": True}, "vendorDrift": [],
            "host": {"engaged": True, "fixturePanel": False, "problems": [],
                     "bundle": "/A/DeepSeek Harness.app", "pid": 4242,
                     "startedAt": "Mon Jan 1 00:00:00 2026", "executable": "e",
                     "argvProfile": "example-pilot-b", "claimedProfile": "example-pilot-b",
                     "port": 7777},
            "observed": {"bundle": "/b", "cli": "/c", "pathCli": {}, "bundleDeclared": True,
                         "expectedProfileLink": {"profile": "p", "readable": True,
                                                 "resolved": "/v"}}}


if __name__ == "__main__":
    unittest.main()
