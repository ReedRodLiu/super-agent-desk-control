"""What this machine actually runs, end to end, pinned and re-checked (GS-10).

The first version of this module pinned the App version/build and the 583-byte ``dsh``
launcher. That was not the executed content: the launcher is a shell script that execs

    Contents/MacOS/DeepSeek Harness --expose-internals \
        Contents/Resources/app.asar/dsh/node_modules/@deepseek-ai/dsh-desktop-host/lib/cli.js

so the bytes that actually run live *inside* ``app.asar``, and an App upgrade replaces them
while the launcher — and its hash — can stay identical. Pinning the launcher could therefore
have waved through a different runtime. These pins cover the whole chain: bundle identity,
launcher, ``app.asar``, the asar-internal desktop-host entry point and its package version,
plus the ``main`` bundle file that owns the updater.

M4 §四 condition 6 requires the version binding to cover *both* halves of the execution
environment. ``vendor_approval.VENDOR_PINS`` pins the Vendor package — the code that
signs, validates and consumes approvals. These pins cover the other half: the DeepSeek
Harness App and the ``dsh`` CLI inside it. An App upgrade can change the CLI that speaks
to the panel, the profile format, or the Store schema without touching the Vendor at
all, and the coordinator would notice none of it.

The check is deliberately the same shape as ``vendor_approval.check_pins``: read what is
installed, compare it with what was accepted, and report drift instead of silently
accepting it. ``DSH_ALLOW_ENVIRONMENT_DRIFT=1`` is for investigation only — a recorded
drift is never a pass in an acceptance run.
"""

from __future__ import annotations

import hashlib
import os
import plistlib
from pathlib import Path
import json
import struct
from typing import Any

#: The App bundle the operator runs. Absent on a machine that never ran the App.
APP = Path("/Applications/DeepSeek Harness.app")
#: The CLI the pilot commands actually invoke — and the only thing its hash can prove.
DSH_CLI = APP / "Contents" / "Resources" / "runtime" / "cli" / "bin" / "dsh"
ASAR = APP / "Contents" / "Resources" / "app.asar"
#: Members inside the asar whose bytes are the runtime.
DESKTOP_CLI_MEMBER = "dsh/node_modules/@deepseek-ai/dsh-desktop-host/lib/cli.js"
DESKTOP_HOST_PACKAGE_MEMBER = "dsh/node_modules/@deepseek-ai/dsh-desktop-host/package.json"
MAIN_MEMBER = "lib/main.js"
#: The feed file whose mere presence turns the App's own updater on
#: (``enabled = () => app.isPackaged && existsSync(join(process.resourcesPath, "app-update.yml"))``).
APP_UPDATE_YML = APP / "Contents" / "Resources" / "app-update.yml"

#: The frozen acceptance copy (ENVIRONMENT-PINS §4.1/§6): the environment under test. The
#: installed App lost its ``app.asar`` to the Nov 22 prompt-injection purge, so the pins
#: judge this byte-identical copy, never ``/Applications``. The recorded path is the
#: release form of the operator's ``env-freeze`` location; a machine that keeps the copy
#: elsewhere names it with ``DSH_ACCEPTANCE_BUNDLE`` — the same variable the managed
#: launcher already uses for the host bundle. No copy means the environment pins have
#: nothing to judge on this machine.
ACCEPTANCE_COPY_ENV = "DSH_ACCEPTANCE_BUNDLE"
RECORDED_ACCEPTANCE_COPY = Path("/home/developer/super-agent/env-freeze/DeepSeek Harness.app")


def acceptance_copy() -> Path | None:
    """The frozen acceptance copy this machine carries, or ``None`` when it has none."""
    override = os.environ.get(ACCEPTANCE_COPY_ENV)
    for candidate in ([Path(override).expanduser() if override else None,
                      RECORDED_ACCEPTANCE_COPY]):
        if candidate and (candidate / "Contents" / "Resources" / "app.asar").is_file():
            return candidate
    return None


class EnvironmentPinError(Exception):
    """The App or its CLI is not where the pins say it is, or cannot be read."""

#: The accepted environment — re-pinned 2026-11-22 to the frozen rc.5 candidate, under
#: ENVIRONMENT-PINS §4.1. This is what a real write execution is judged against, and it is
#: deliberately NOT updated by an upgrade: the operator decides. Nothing here is a version
#: string read off a plist; every value is a content hash of something the launcher, the
#: asar reader or the Host actually executes (GS-10).
#:
#: Why the chain and not just the launcher: ``dsh`` is 583 bytes of shell that execs
#: ``Contents/Resources/app.asar/dsh/node_modules/@deepseek-ai/dsh-desktop-host/lib/cli.js``.
#: An App upgrade replaces that member — and ``main.js``, which owns the updater — while the
#: launcher's hash can stay byte-identical. That is exactly how rc.3's pin stayed "green"
#: against an rc.5 install between 2026-11-20 06:39:59 and this round.
APP_PINS: dict[str, str] = {
    "version": "0.2.2-rc.5",
    "build": "0.2.2-rc.5",
    "dshSha256": "61647349bd61a5cfff40c338c7d5af767a22f409ddce36feabfb2f693d1e66af",
    "appAsarSha256": "6f019878f523428f452957dbaad601c6468051df4093eda8af751ec65226f88e",
    "desktopCliSha256": "ae3ca48751bead01d968c197420082a327f4e9f734ceb08c2e5bc2a9f2f037c1",
    "desktopHostVersion": "0.2.2-rc.5",
    "mainSha256": "837418111658dcc404ab991957dc3143af4c25dacf2781362a8785ee368fbb25",
}

#: The superseded rc.3 row, kept deliberately. ENVIRONMENT-PINS §4.1 step 2 requires the old
#: pin's refusal to be *recorded*, not assumed; keeping the row lets the acceptance evidence
#: reprove it on the real machine instead of describing a memory of one.
#:
#: It is a HISTORICAL record, not a selectable judgement. An earlier revision of this file
#: made it selectable via ``DSH_ACCEPTANCE_PIN_ROW=superseded`` and claimed that could only
#: make the gate stricter. That was false, and a security review proved it: this row has
#: three keys instead of seven, so selecting it *drops four comparisons* — and one of the
#: three it keeps, ``dshSha256``, is byte-identical in rc.3 and rc.5. A hand-built bundle
#: with a forged asar was admitted under it. A judgement that can be made weaker by an
#: environment variable is not a pin.
SUPERSEDED_PINS: dict[str, str] = {
    "version": "0.2.2-rc.3",
    "build": "0.2.2-rc.3",
    "dshSha256": "61647349bd61a5cfff40c338c7d5af767a22f409ddce36feabfb2f693d1e66af",
}

#: Every key the accepted judgement must have compared. A row that is missing any of these
#: cannot be a judgement at all, so this set is checked, not assumed (F-1).
REQUIRED_PIN_KEYS = frozenset({
    "version", "build", "dshSha256", "appAsarSha256", "desktopCliSha256",
    "desktopHostVersion", "mainSha256",
})


def accepted_pins(env: dict[str, str] | None = None) -> tuple[dict[str, str], str]:
    """The pins this run is judged against, and the label saying which row that was.

    There is exactly ONE judgement, always. It is not selectable: an environment variable
    that chose between two rows would let the caller weaken the check it is being subjected
    to, which is what an earlier revision did (see ``SUPERSEDED_PINS``). ``env`` is accepted
    only so callers that already carry one need not special-case the call.
    """
    del env  # the judgement is not selectable; kept in the signature for call sites
    return APP_PINS, "accepted"


def pins_are_complete(row: dict[str, str]) -> bool:
    """Whether ``row`` is a judgement rather than a fragment of one (F-1)."""
    return REQUIRED_PIN_KEYS <= set(row)


ALLOW_DRIFT_ENV = "DSH_ALLOW_ENVIRONMENT_DRIFT"


def asar_members(asar: Path) -> dict[str, Any]:
    """The asar header as a flat ``{member path: {offset, size}}`` map.

    ``app.asar`` is one signed blob; the runtime is inside it. Reading the header (about
    5.7 MB) rather than the file is what makes per-member hashing cheap enough to run
    before a write.
    """
    with asar.open("rb") as handle:
        handle.seek(12)
        size = struct.unpack("<I", handle.read(4))[0]
        raw = handle.read(size)
    header = json.loads(raw)
    members: dict[str, Any] = {}

    def walk(node: dict[str, Any], prefix: str) -> None:
        for name, meta in (node.get("files") or {}).items():
            path = f"{prefix}/{name}" if prefix else name
            if "files" in meta:
                walk(meta, path)
            elif "offset" in meta:
                members[path] = {"offset": int(meta["offset"]), "size": int(meta["size"])}
            else:
                members[path] = {"unpacked": True, "size": int(meta.get("size", 0))}
    walk(header, "")
    return {"__base__": 16 + size, "__members__": members}


def asar_read(members: dict[str, Any], asar: Path, member: str) -> bytes:
    """The bytes of one asar member.

    Unpacked members (``"unpacked": true``) live on disk next to the archive, at
    ``<asar parent>/<member>``; a copy made without them is not the same software, so
    reading them from the loose file keeps the measurement honest rather than failing.
    """
    entry = (members.get("__members__") or {}).get(member)
    if entry is None:
        raise EnvironmentPinError(f"{member} is not in {asar}")
    if entry.get("unpacked"):
        loose = asar.parent / asar.name.rstrip(".asar") / member
        if not loose.is_file():
            raise EnvironmentPinError(f"{member} is unpacked but {loose} does not exist")
        return loose.read_bytes()
    offset, size = int(entry["offset"]), int(entry["size"])
    with asar.open("rb") as handle:
        handle.seek(int(members["__base__"]) + offset)
        data = handle.read(size)
    if len(data) != size:
        raise EnvironmentPinError(f"{member} truncated inside {asar}")
    return data

def CLI_PATH(bundle: Path) -> Path:
    """The `dsh` launcher inside a given bundle — the same relative path in any copy."""
    return Path(bundle) / "Contents" / "Resources" / "runtime" / "cli" / "bin" / "dsh"


def observed(app: Path | None = None, cli: Path | None = None) -> dict[str, Any]:
    """Everything the pins describe, read from this machine right now."""
    bundle = Path(app) if app is not None else APP
    binary = Path(cli) if cli is not None else DSH_CLI
    plist = bundle / "Contents" / "Info.plist"
    if not plist.exists():
        raise EnvironmentPinError(f"no App at {bundle}: {plist} does not exist")
    if not binary.exists():
        raise EnvironmentPinError(f"no dsh CLI at {binary}")
    info = plistlib.loads(plist.read_bytes())
    observed = {
        "app": str(bundle),
        "version": str(info.get("CFBundleShortVersionString") or ""),
        "build": str(info.get("CFBundleVersion") or ""),
        "dsh": str(binary),
        "dshSha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
    }
    asar = bundle / "Contents" / "Resources" / "app.asar"
    if not asar.exists():
        raise EnvironmentPinError(f"no app.asar at {asar}")
    observed["appAsarSha256"] = hashlib.sha256(asar.read_bytes()).hexdigest()
    members = asar_members(asar)
    for key, member in (("desktopCliSha256", DESKTOP_CLI_MEMBER), ("mainSha256", MAIN_MEMBER)):
        body = asar_read(members, asar, member)
        observed[key] = hashlib.sha256(body).hexdigest()
    host_package = json.loads(asar_read(members, asar, DESKTOP_HOST_PACKAGE_MEMBER).decode("utf-8"))
    observed["desktopHostVersion"] = str(host_package.get("version") or "")
    # Not a pin, an inventory fact: the presence of this file is what turns the App's own
    # updater on, and it is why a pinned App cannot be assumed to stay pinned in place.
    observed["updateFeedPresent"] = (bundle / "Contents" / "Resources" / "app-update.yml").exists()
    return observed


def check(pins: dict[str, str] | None = None, *,
          app: Path | None = None, cli: Path | None = None,
          env: dict[str, str] | None = None) -> dict[str, Any]:
    """Compare the installed App/CLI with the pins this run is judged against.

    Returns ``{ok, drift, checked, observed, allowed, judged}``. A missing App is
    ``ok: False`` with an error rather than an exemption: a machine that cannot prove what
    it runs has not proven the version binding. ``judged`` is always ``accepted`` now that
    there is one row; the key stays so evidence written before the re-pin (which says
    ``candidate``) keeps meaning what it said.
    """
    environment = dict(os.environ if env is None else env)
    default, judged = accepted_pins(environment)
    accepted = dict(default if pins is None else pins)
    # A caller may pass a row to *test* an alternative, but a fragment is not a judgement:
    # comparing three keys and passing because they happen to match would be the GS-10
    # defect all over again, so completeness is part of the check (F-1).
    if not pins_are_complete(accepted):
        return {"ok": False, "drift": [], "checked": sorted(accepted), "judged": judged,
                "error": f"the pin row is incomplete: missing "
                         f"{sorted(REQUIRED_PIN_KEYS - set(accepted))}", "allowed": False}
    allowed = environment.get(ALLOW_DRIFT_ENV) == "1"
    try:
        seen = observed(app, cli)
    except EnvironmentPinError as error:
        return {"ok": False, "drift": [], "checked": sorted(accepted), "judged": judged,
                "error": str(error), "allowed": allowed}
    drift = [key for key, expected in sorted(accepted.items())
             if str(seen.get(key, "")) != expected]
    return {"ok": not drift, "drift": drift, "checked": sorted(accepted), "judged": judged,
            "observed": {key: seen.get(key) for key in sorted(accepted)},
            "allowed": allowed}