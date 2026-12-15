"""Which process actually serves the panel, read from the OS — not from what was declared.

N3 (M4-C1): the admission could prove "the pinned bytes are installed" but never "the writer
is that program". The panel API exposes no pid/path/hash, and the brief forbids changing it.
What remains is the operating system's own facts, and they are enough for the chain the
operator asked for:

    accepted App/CLI -> managed launch -> the Host process -> the port it listens on
                     -> the profile it was started with -> the Vendor that profile links

* **port owner** — `lsof -nP -iTCP:<port> -sTCP:LISTEN` answers which pid serves the URL the
  coordinator is about to arm. A stale host on a recycled port, a host on the wrong port, or
  anything that is not the App is caught here, because the answer comes from the kernel, not
  from an environment variable.
* **process facts** — `ps` gives the start time, the executable path and the full argv. The
  argv carries `--profile <name>`: the profile the HOST runs, which is the fact
  `DSH_HOST_PROFILE` claims. Both are read, and a mismatch between the claim and the argv is
  a refusal — the declaration is checked against an observation, not trusted.
* **bundle from the exe path** — the executable lives inside the bundle
  (`<bundle>/Contents/MacOS/DeepSeek Harness`), so the running process *names* the bundle it
  came from. That bundle's executed chain is then measured against `APP_PINS` like any other.

Two deliberate limits, because the brief says no universal process-proving system:

* an **in-process** panel owner means the fixture rig's own HTTP server (r6_harness serves
  the panel from the coordinator process). That is recorded as `inProcessFixture: true` and
  the App chain is NOT claimed for it — a rig is a rehearsal of the code path, never a real
  write. The real-Host chain is proven against an external process instead.
* these are OS facts on a single-UID macOS account: same-UID tampering (rebinding lsof/ps,
  ptrace) is out of scope. This is an anti-mistake control (wrong port, stale process, wrong
  profile), not a hostile-local-privilege control, and it is reported as such.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

#: What the operator's managed launcher must export: the profile the HOST runs.
HOST_PROFILE_ENV = "DSH_HOST_PROFILE"

LSOF = "lsof"
PS = "ps"

#: The managed Host's own bundle name. Only an executable inside THIS bundle is the Host;
#: developer tools living inside some other `.app` (a system Python under `Xcode.app`) are
#: ordinary processes, not a Host, and must not be armed as one.
HOST_BUNDLE_NAME = "DeepSeek Harness.app"


class HostIdentityError(Exception):
    """The identity chain could not be walked at all (no lsof, no ps, unparseable output)."""


def _run(argv: list[str], timeout: float = 15.0) -> str:
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                                   check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise HostIdentityError(f"cannot run {argv[0]}: {error}") from error
    # `lsof -iTCP:<port> -sTCP:LISTEN` exits 1 with EMPTY stdout when nothing listens:
    # that is the answer "no owner", not a failed probe. Only a nonzero exit WITH output,
    # or a missing binary, is an error. (Conflating the two would turn every dead-port
    # check into PORT_OWNER_UNREADABLE and hide NO_HOST_ON_PORT.)
    if completed.returncode != 0 and completed.stdout.strip():
        raise HostIdentityError(f"{argv[0]} exited {completed.returncode}: {completed.stderr[:200]}")
    if completed.returncode != 0 and completed.stderr.strip():
        raise HostIdentityError(f"{argv[0]} exited {completed.returncode}: {completed.stderr[:200]}")
    return completed.stdout


def port_owner(pid_port: int) -> dict[str, Any]:
    """Which pids LISTEN on the port. Multiple owners are reported, never merged."""
    if not shutil.which(LSOF):
        raise HostIdentityError(f"{LSOF} is not available; the port owner cannot be read")
    out = _run([LSOF, "-nP", f"-iTCP:{pid_port}", "-sTCP:LISTEN"])
    pids = sorted({int(line.split()[1]) for line in out.splitlines()[1:]
                   if len(line.split()) >= 2 and line.split()[1].isdigit()})
    return {"port": pid_port, "pids": pids}


def process_facts(pid: int) -> dict[str, Any]:
    """Start time, executable path and argv of one pid, from `ps`.

    Two separate `ps` calls, each measured on this machine:

    * `pid=,lstart=,args=` gives the full argv — but asking for `comm=` in the SAME call
      truncates `args=` to a column width (observed: the argv lost `--profile` and everything
      after it). A parser that did not notice would report "the Host was started without
      --profile" for a Host that was, which is a false refusal with a confident reason.
    * `comm=` alone gives the executable path WHOLE. The argv cannot be split for this
      purpose: this machine's bundle is `…/DeepSeek Harness.app/…/DeepSeek Harness` (two
      spaces), so splitting argv cuts the path at `DeepSeek` and the bundle lookup then
      fails for the wrong reason.

    `lstart=` is exactly five fields (weekday, month, day, time, year), so everything after
    it in the args line is the argv, and the flags inside it are space-free.
    """
    out = _run([PS, "-p", str(pid), "-o", "pid=,lstart=,args="])
    line = (out or "").strip()
    if not line:
        raise HostIdentityError(f"ps returned nothing for pid {pid}")
    head = line.split(None, 6)
    if len(head) < 7:
        raise HostIdentityError(f"cannot parse ps output for pid {pid}: {line[:200]}")
    pid_text = head[0]
    started = " ".join(head[1:6])
    argv = head[6].split()
    comm = _run([PS, "-p", str(pid), "-o", "comm="]).strip()
    return {"pid": int(pid_text), "startedAt": started, "argv": argv,
            "executable": comm or (argv[0] if argv else None)}


def bundle_of_executable(executable: str | None) -> str | None:
    """The Host `.app` bundle a running executable belongs to, from its own path.

    Only the managed Host's own bundle counts: developer tools that happen to live inside
    some other `.app` (for example a system Python under `Xcode.app`) must not be mistaken
    for the Host, or a foreign server would be armed as one.
    """
    if not executable:
        return None
    marker = ".app/"
    index = executable.find(marker)
    if index == -1:
        return None
    bundle = executable[:index + len(marker) - 1]
    return bundle if bundle.endswith(HOST_BUNDLE_NAME) else None


def profile_from_argv(argv: list[str]) -> str | None:
    """The `--profile <name>` the managed launch actually passed to the Host."""
    for index, item in enumerate(argv):
        if item == "--profile" and index + 1 < len(argv):
            return argv[index + 1]
        if item.startswith("--profile="):
            return item.split("=", 1)[1]
    return None


def profile_vendor_link(profile_name: str) -> dict[str, Any]:
    """What the named profile's manifest links for the engine, resolved.

    The engine's package name is `super-agent-desk`; the upstream prototype was installed as
    `dsh-superagent`, and a profile linked against the old name is still readable so the
    mismatch is reported as a fact instead of a parse error.
    """
    path = Path.home() / ".dsh" / "profiles" / profile_name / "package.json"
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return {"profile": profile_name, "path": str(path), "readable": False,
                "why": f"{type(error).__name__}: {error}"}
    dependencies = manifest.get("dependencies") or {}
    link = dependencies.get("super-agent-desk") or dependencies.get("dsh-superagent") or ""
    resolved = None
    if isinstance(link, str) and link.startswith("link:"):
        resolved = os.path.realpath(link[len("link:"):])
    return {"profile": profile_name, "path": str(path), "link": link or None,
            "resolved": resolved, "readable": True}


def ancestor_pids() -> set[int]:
    """This process's whole parent chain, from `ps ppid`.

    Used ONLY to classify a NON-bundle port owner as the rig's own panel server — never to
    exempt a real Host. (If the operator starts the coordinator from inside the Host's own
    terminal, the Host is an ancestor of the coordinator; classifying by ancestry alone would
    then wave the real Host through as a fixture. The ancestry test is therefore applied only
    to processes that are not App-bundle executables in the first place.)
    """
    chain: set[int] = set()
    pid = os.getpid()
    for _ in range(64):  # hard bound: a corrupt ppid loop must not hang an admission
        out = _run([PS, "-p", str(pid), "-o", "ppid="]).strip()
        try:
            parent = int(out.splitlines()[-1])
        except (ValueError, IndexError):
            break
        if parent <= 1 or parent in chain:
            break
        chain.add(parent)
        pid = parent
    return chain


def _port_of(url: str) -> int | None:
    match = re.search(r"://[^:/]+:(\d+)", url or "")
    return int(match.group(1)) if match else None


def identify(panel_url: str | None, *, env: dict[str, str] | None = None,
             pins_check: Any = None) -> dict[str, Any]:
    """Walk the chain and return the observed facts plus every problem with them.

    ``pins_check(bundle)`` is injected so this module does not import
    ``environment_pins`` (which imports this one through runtime_admission).
    Returns ``{"engaged": bool, ...}``; ``engaged: False`` means there is no external
    Host process to identify (in-process fixture, or no URL) — recorded, never assumed ok.
    """
    environment = dict(os.environ if env is None else env)
    claimed_profile = (environment.get(HOST_PROFILE_ENV) or "").strip()
    result: dict[str, Any] = {"engaged": False, "claimedProfile": claimed_profile or None,
                              "inProcessFixture": False, "problems": []}
    port = _port_of(panel_url or "")
    if port is None:
        result["problems"].append(f"HOST_URL_UNPARSEABLE: {panel_url!r}")
        return result
    result["port"] = port
    try:
        owners = port_owner(port)
    except HostIdentityError as error:
        result["problems"].append(f"PORT_OWNER_UNREADABLE: {error}")
        return result
    result["portOwners"] = owners["pids"]
    if not owners["pids"]:
        result["problems"].append(f"NO_HOST_ON_PORT: nothing listens on {port}")
        return result
    if len(owners["pids"]) > 1:
        result["problems"].append(
            f"MULTIPLE_HOST_OWNERS: {owners['pids']} all listen on {port}")
        return result
    pid = owners["pids"][0]
    result["pid"] = pid
    try:
        facts = process_facts(pid)
    except HostIdentityError as error:
        result["problems"].append(f"PROCESS_FACTS_UNREADABLE: {error}")
        return result
    result["startedAt"] = facts["startedAt"]
    result["executable"] = facts["executable"]
    result["argvProfile"] = profile_from_argv(facts["argv"])
    bundle = bundle_of_executable(facts["executable"])
    result["bundle"] = bundle

    if bundle is None:
        # Not an App-bundle process. The only legitimate non-bundle panel owner is the rig's
        # own in-process HTTP server, which is this process or one of its ancestors. Anything
        # else — an unrelated python server, a stale mock, a different program — is refused:
        # the coordinator must not arm a writer it cannot name.
        if pid == os.getpid() or pid in ancestor_pids():
            result["inProcessFixture"] = True
            result["fixturePanel"] = True
            return result
        result["problems"].append(
            f"NOT_A_MANAGED_HOST_PROCESS: pid {pid} owns port {port} but its executable "
            f"({facts['executable']!r}) is not inside a .app bundle and it is not this "
            f"process's own fixture server")
        return result

    # A bundle process owns the panel: this is the real Host, engaged regardless of whether it
    # is our ancestor (a coordinator started from the Host's terminal must still be verified).
    result["engaged"] = True

    # The running process named its own bundle; measure THAT bundle against the pins.
    if pins_check is not None:
        try:
            verdict = pins_check(Path(bundle))
        except Exception as error:  # noqa: BLE001 — an unmeasurable bundle is a refusal
            verdict = {"ok": False, "error": f"{type(error).__name__}: {error}"}
        result["bundlePins"] = verdict
        if not verdict.get("ok"):
            if verdict.get("error"):
                result["problems"].append(f"HOST_BUNDLE_UNMEASURABLE: {verdict['error']}")
            else:
                result["problems"].append(
                    "HOST_BUNDLE_NOT_ACCEPTED: drift " + ",".join(verdict.get("drift", [])))

    # The profile the launcher claims must be the profile the process was actually given.
    if not claimed_profile:
        result["problems"].append(
            f"HOST_PROFILE_UNNAMED: {HOST_PROFILE_ENV} is not set; the real write path must "
            f"not guess (and DSH_PROFILE names the coordinator's profile, not the Host's)")
    elif result["argvProfile"] is None:
        result["problems"].append(
            "HOST_ARGV_HAS_NO_PROFILE: the process on the port was not started with "
            "--profile, so it cannot be the managed Host")
    elif result["argvProfile"] != claimed_profile:
        result["problems"].append(
            f"HOST_PROFILE_MISMATCH: {HOST_PROFILE_ENV}={claimed_profile!r} but the process "
            f"argv says {result['argvProfile']!r}")

    return result


def vendor_binding(identity: dict[str, Any], *, vendor_root: str | None) -> list[str]:
    """Problems for the last link: profile link (resolved) vs the measured Vendor root."""
    problems: list[str] = []
    profile = identity.get("claimedProfile")
    if identity.get("engaged") and profile and not identity.get("problems"):
        record = profile_vendor_link(profile)
        identity["profileVendor"] = record
        if not record.get("readable"):
            problems.append(f"HOST_PROFILE_UNREADABLE: {record.get('why')}")
        elif not record.get("resolved"):
            problems.append(
                f"HOST_PROFILE_LINKS_NO_VENDOR: profile {profile!r} has no super-agent-desk "
                f"link; the writing Host would load no Vendor at all")
        elif vendor_root and os.path.realpath(record["resolved"]) != os.path.realpath(vendor_root):
            problems.append(
                f"VENDOR_PROFILE_MISMATCH: profile {profile!r} links {record['resolved']} but "
                f"the admission measured {vendor_root}")
        elif not vendor_root:
            problems.append("VENDOR_ROOT_UNMEASURED: nothing to compare the profile link with")
    return problems
