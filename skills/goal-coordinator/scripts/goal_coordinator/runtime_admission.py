"""Which machine a real write actually runs on, proved before it starts (brief m08691 §三).

M4 pinned a version string and a 583-byte shell script. Both survived an App upgrade that
replaced the bytes the Host runs: the launcher execs
``…/app.asar/dsh/node_modules/@deepseek-ai/dsh-desktop-host/lib/cli.js``, so the executed
content is inside the asar, and the pilot never recorded which ``dsh`` it started — this
machine has two, the App's (0.2.2-rc.5) and an npm-global one (0.1.0-rc.6) that is first on
``PATH``.

So this module answers three questions and refuses if any is unanswered:

* **identity** — the App bundle and the CLI that will run, by content hash, not by path or
  mtime;
* **loaded path** — the Vendor the profile resolves to, by root path and content hash;
* **frozen-ness** — whether an updater could replace what was just measured, and whether the
  run declared the bundle it is using instead of silently redirecting.

It is deliberately not a permission engine: it authorizes nothing, grants nothing, and is
consulted at exactly one place — before a real-act goal is allowed to tick.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
from typing import Any

from . import environment_pins
from . import host_api
from . import host_identity
from . import vendor_approval

#: Declaring a bundle outside the installed location is how the frozen acceptance copy is
#: run. It is never inferred: an undeclared path difference is a refusal, and a declared one
#: is recorded.
BUNDLE_ENV = "DSH_ACCEPTANCE_BUNDLE"
CLI_ENV = "DSH_CLI"

#: Isolated rehearsals of a Vendor patch must be able to LOAD that Vendor. An earlier revision
#: let a caller pass two env vars naming the root and closure to accept, and both sides of that
#: equality were caller-controlled — the architecture review admitted an arbitrary /tmp vendor by
#: echoing its own identity (N1), and it also forgave `libSha256`/`packageVersion`, which is
#: exactly what a substituting Vendor wants to change (N2).
#:
#: So the licence is now a *record*, not a request: this table is the one place a rehearsal
#: identity is written down, keyed by the closure root that was measured when the patch was
#: built. A caller cannot add an entry by exporting a variable; adding one is a reviewed change
#: to this file. Everything the accepted pins still cover — `libSha256`, `packageVersion`,
#: `sourceSha256`, `cliSha256`, `packageSha256` — stays enforced; only the executor/closure
#: drift a patch deliberately causes is licensed, and the fact is recorded so no record can
#: claim "no drift".
#:
#: Roots are WORKSPACE-RELATIVE (security review round 5): a machine-absolute path made the
#: identity portable to no other machine, and silently refused any rehearsal elsewhere.
#: The anchor is deliberately NOT the git repository — the engine checkout and the
#: isolated Vendor worktrees live BESIDE the control repo (…/opensource/…, …/vendor/…),
#: one level above this worktree, so "repo-relative" would name a path that does not
#: exist inside any repository. The comparison still uses realpath on both sides.
REHEARSAL_ROOT = pathlib.Path(__file__).resolve().parents[5]
#: Rehearsal licences for Vendor closures that are NOT the deployed official Vendor.
#: The M4-C1 §五 gate-lease lifecycle patch was deployed upstream and is part of the
#: accepted `super-agent-desk` engine closure, so its rehearsal licence is obsolete and
#: removed: leaving it would keep an unnecessary licence that can forgive drift on the
#: executor keys. A rehearsal is honoured only when the run names a RECORDED identity here
#: and the loaded Vendor actually has it; an empty registry means every rehearsal claim
#: is unknown (fail-closed).
REHEARSAL_IDENTITIES: dict[str, dict[str, str]] = {}

#: Names the rehearsal a run claims to be. It selects a row; it cannot create one.
REHEARSAL_ENV = "DSH_REHEARSAL_VENDOR"

#: The profile the HOST runs, named explicitly. `DSH_PROFILE` is the coordinator's own profile
#: (injected by dsh-shell-env), and conflating them would compare the wrong thing — see
#: `_profile_vendor_link`. The name lives in `host_identity` so the argv check shares it.
HOST_PROFILE_ENV = host_identity.HOST_PROFILE_ENV

#: Set by an isolated rig (r6_harness) whose panel is served in-process. It declares the rig
#: IS a fixture world; it cannot make a real Host's identity chain pass, because a bundle
#: process owning the port is never classified `fixturePanel`.
FIXTURE_PANEL_ENV = "DSH_FIXTURE_PANEL"


class RuntimeAdmissionError(Exception):
    def __init__(self, reason: str, detail: str, *, findings: dict[str, Any] | None = None):
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail
        self.findings = findings or {}


def _which_dsh() -> dict[str, Any]:
    """The ``dsh`` a bare command line would pick up, disclosed so a silent PATH swap is
    visible in the evidence rather than being assumed to be the App's own CLI."""
    found = shutil.which("dsh")
    record: dict[str, Any] = {"onPath": found}
    if found:
        try:
            real = os.path.realpath(found)
            record["resolvesTo"] = real
            record["sha256"] = _sha(pathlib.Path(real))
        except OSError as error:  # unreadable is not "absent"
            record["error"] = str(error)
    return record


def _sha(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def observe(env: dict[str, str] | None = None) -> dict[str, Any]:
    """Everything measurable about the environment, without judging it."""
    environment = dict(os.environ if env is None else env)
    declared = environment.get(BUNDLE_ENV, "").strip()
    bundle = pathlib.Path(declared) if declared else environment_pins.APP
    cli = environment_pins.CLI_PATH(bundle)
    seen: dict[str, Any] = {
        "bundle": str(bundle),
        "bundleDeclared": bool(declared),
        "expectedBundle": str(environment_pins.APP),
        "cli": str(cli),
        "updaterFeed": (bundle / "Contents" / "Resources" / "app-update.yml").exists(),
        "pathCli": _which_dsh(),
    }
    # F-5 (security review): an earlier revision ran `cli --version` here, on the DECLARED
    # bundle, before any hash was compared and with the caller's whole environment — so a
    # hostile bundle's "CLI" was executed and handed every secret in the environment. The
    # version is informational, so it is now taken only AFTER the pins proved the bundle
    # (see `check`), and then with a scrubbed environment.
    return seen


def _cli_version(cli: pathlib.Path, environment: dict[str, str]) -> dict[str, Any]:
    """The CLI's self-reported version, measured only for a bundle that already matched.

    Kept out of `observe()` on purpose: measuring is safe, executing a stranger is not.
    """
    scrubbed = {key: value for key, value in environment.items()
                if key in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "SYSTEMROOT")}
    scrubbed["ELECTRON_RUN_AS_NODE"] = "1"
    try:
        run = subprocess.run([str(cli), "--version"], capture_output=True, text=True,
                             timeout=60, env=scrubbed)
        return {"cliVersion": run.stdout.strip()}
    except (OSError, subprocess.SubprocessError) as error:
        return {"cliVersionError": f"{type(error).__name__}: {error}"}


def _profile_vendor_link(environment: dict[str, str]) -> dict[str, Any]:
    """What the Host's own profile would load, read from the profile manifest.

    **`DSH_PROFILE` is NOT the Host's profile.** It is injected by `dsh-shell-env` for child
    processes from whichever profile is running — and on this machine the coordinator's shell
    carries `DSH_PROFILE=desktop` while the Host that writes is launched with
    `--profile example-pilot-b`. Two scripts in this repo already warn about exactly that
    (``isolated-tests/m4/dual-ticket-real-host.py``, ``isolated-tests/m3/authorization-chain.py``
    both name the profile literally for this reason). Reading `DSH_PROFILE` here would compare
    the coordinator's profile to the Host's Vendor — a check that looks like it closes the gap
    and does not.

    So the profile must be *named*: `DSH_HOST_PROFILE` says which profile the Host is running,
    and nothing is inferred when it is absent. Returns
    ``{profile, path, link, resolved, readable, matchesLoaded, why}``; ``readable: False`` means
    the question could not be asked — never "they match".
    """
    name = (environment.get(HOST_PROFILE_ENV) or "").strip()
    if not name:
        return {"profile": None, "readable": False,
                "why": f"no {HOST_PROFILE_ENV}; the Host's profile is not named, and "
                       f"DSH_PROFILE names the coordinator's profile, not the Host's"}
    path = pathlib.Path.home() / ".dsh" / "profiles" / name / "package.json"
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return {"profile": name, "path": str(path), "readable": False, "why": str(error)[:200]}
    link = (((manifest.get("dependencies") or {}).get("super-agent-desk"))
            or ((manifest.get("dependencies") or {}).get("dsh-superagent")) or "")
    resolved = None
    if isinstance(link, str) and link.startswith("link:"):
        resolved = os.path.realpath(link[len("link:"):])
    return {"profile": name, "path": str(path), "link": link or None,
            "resolved": resolved, "readable": True}

def check(env: dict[str, str] | None = None, *, panel_url: str | None = None) -> dict[str, Any]:
    """The admission answer: ``{ok, reasons, judged, app, vendor, host, observed}``.

    Refusals are enumerated rather than collapsed, because the operator has to be able to
    see *which* half of the machine moved.
    """
    environment = dict(os.environ if env is None else env)
    reasons: list[str] = []
    observed = observe(environment)
    bundle = pathlib.Path(observed["bundle"])
    cli = pathlib.Path(observed["cli"])

    # 1. The App and its executed chain, by content.
    if not cli.is_file():
        reasons.append(f"RUNTIME_CLI_MISSING: no CLI at {cli}")
        app: dict[str, Any] = {"ok": False, "error": reasons[-1]}
    else:
        try:
            app = environment_pins.check(app=bundle, cli=cli, env=environment)
        except Exception as error:  # noqa: BLE001 - F-6: an unmeasurable App is a refusal
            # A corrupt asar header used to raise JSONDecodeError/struct.error straight
            # through the caller's `except GovernanceError`, skipping the STOP and leaving a
            # previously armed Host armed. Anything that stops the measurement is the same
            # answer as a failed one: refuse.
            app = {"ok": False, "drift": [], "judged": "accepted",
                   "error": f"{type(error).__name__}: {error}"}
            reasons.append(f"RUNTIME_UNMEASURABLE: {type(error).__name__}: {error}")
        if not app["ok"] and not reasons:
            if app.get("error"):
                reasons.append(f"RUNTIME_UNMEASURABLE: {app['error']}")
            else:
                reasons.append("RUNTIME_DRIFT: " + ",".join(app.get("drift", [])))

    # 2. The Vendor the Host actually loads, by root path and content.
    #
    # `vendor_approval` resolves its root from the process environment, so a caller who
    # hands us an `env` dict must have it applied here too — otherwise a rehearsal that
    # points at a different Vendor would measure the machine instead of the rehearsal, and
    # the answer would be a mismatch it could not explain.
    overrides = {key: environment[key] for key in
                 (vendor_approval.VENDOR_ENV, vendor_approval.ALLOW_DRIFT_ENV,
                  vendor_approval.NODE_ENV) if key in environment}
    saved = {key: os.environ.get(key) for key in overrides}
    for key, value in overrides.items():
        os.environ[key] = value
    vendor_approval._cached_root = None
    vendor_approval._cached_info = None
    try:
        vendor = vendor_approval.info()
        pins = vendor_approval.check_pins()
    except Exception as error:  # noqa: BLE001 — an unreadable Vendor is a refusal, not a crash
        vendor = {"root": None, "error": f"{type(error).__name__}: {error}"}
        pins = {"ok": False, "drift": [str(error)]}
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        vendor_approval._cached_root = None
        vendor_approval._cached_info = None
    if not pins.get("ok"):
        # F-4 (security review): `check_pins` treats DSH_SUPERAGENT_ALLOW_DRIFT=1 as "drift
        # reported and allowed", and an earlier revision let that flip this answer to ok. A
        # drift knob that a caller can set is a way to pass a check about the caller, so it
        # is now recorded (`allowed` stays in the fact) and changes nothing here. The same
        # knob was always investigation-only for the App half; the two halves now agree.
        reasons.append("VENDOR_DRIFT: " + ",".join(str(d) for d in pins.get("drift", [])))
    # A rehearsal is honoured only if the run names a RECORDED identity and the loaded Vendor
    # actually has it. Naming a row cannot widen the licence: the licensed keys are the ones the
    # declaration says a patch changes, and every other pin keeps its ordinary comparison (N2).
    rehearsal_name = environment.get(REHEARSAL_ENV, "").strip()
    rehearsal: dict[str, Any] | None = None
    if rehearsal_name:
        declared = REHEARSAL_IDENTITIES.get(rehearsal_name)
        loaded_root = str((vendor or {}).get("root") or "")
        loaded_closure = str((vendor or {}).get("bundleClosureSha256") or "")
        if declared is None:
            reasons.append(f"VENDOR_REHEARSAL_UNKNOWN: {rehearsal_name!r} is not a recorded identity")
        elif os.path.realpath(REHEARSAL_ROOT / declared["root"]) != os.path.realpath(loaded_root) or \
                rehearsal_name != loaded_closure:
            # The loaded Vendor is not the one that record describes — that is ordinary drift,
            # and the ordinary comparison below already reports it.
            rehearsal = {"name": rehearsal_name, "declared": declared["root"],
                         "loaded": loaded_root or None, "matched": False}
            reasons.append(
                f"VENDOR_REHEARSAL_MISMATCH: declared {declared['root']} / {rehearsal_name}; "
                f"loaded {loaded_root or '<none>'} / {loaded_closure or '<none>'}")
        else:
            licensed = {key.strip() for key in declared["covers"].split(",") if key.strip()}
            rehearsal = {"name": rehearsal_name, "root": loaded_root,
                         "closure": loaded_closure, "matched": True,
                         "licensedKeys": sorted(licensed), "purpose": declared["purpose"]}
            reasons = [reason for reason in reasons
                       if not (reason.startswith("VENDOR_DRIFT") and
                               set(reason.split(": ", 1)[1].split(",")) <= licensed)]
            # Nothing is deleted from the drift list: it is *recorded*, so a reader of the
            # ledger can never be told "no drift" about a run admitted under a licence (N2).
            pins = {**pins, "rehearsal": rehearsal}
    expected_root = environment.get(vendor_approval.VENDOR_ENV, "").strip()
    if expected_root and vendor.get("root") and \
            os.path.realpath(expected_root) != os.path.realpath(str(vendor["root"])):
        reasons.append(f"VENDOR_PATH_MISMATCH: loaded {vendor['root']}, expected {expected_root}")

    # `DSH_SUPERAGENT_ROOT` decides what *this measurement* looks at. The Host that will
    # actually write loads its Vendor through its profile's `link:` — a different selector,
    # with nothing comparing them (architecture review round 4). Before that finding, every
    # field of the record said "accepted Vendor" while the writing process could have loaded
    # another tree: the same gap as the unidentified Host, moved to the Vendor half.
    #
    # Two levels, deliberately:
    #   * a profile link that is readable and does not match is a REFUSAL — the two facts
    #     disagree, and only one of them decides what runs;
    #   * an unreadable profile is recorded but not refused, because a coordinator that has no
    #     profile to read (an isolated rig, a fixture) must not fail for the wrong reason; the
    #     absence is visible in `expectedProfileLink` instead of being silent.
    profile_link = _profile_vendor_link(environment)
    if profile_link.get("readable") and profile_link.get("resolved") and vendor.get("root"):
        profile_link["matchesLoaded"] = (
            os.path.realpath(profile_link["resolved"])
            == os.path.realpath(str(vendor["root"])))
    observed["expectedProfileLink"] = profile_link
    if profile_link.get("readable") and profile_link.get("link") \
            and vendor.get("root") and not profile_link.get("matchesLoaded"):
        reasons.append(
            f"VENDOR_PROFILE_MISMATCH: the profile links {profile_link['link']} but the "
            f"admission measured {vendor['root']}; the running Host would load different code")

    # 3. A different bundle is allowed only when it was declared, never by accident.
    if not observed["bundleDeclared"] and \
            os.path.realpath(str(bundle)) != os.path.realpath(environment_pins.APP):
        reasons.append(f"BUNDLE_UNDECLARED: running {bundle} without {BUNDLE_ENV}")
    # F-1: only a complete, accepted judgement may pass. `judged` is part of the answer now
    # rather than a label: a run judged against anything else is a refusal even if every
    # comparison it made happened to match.
    if app.get("ok") and app.get("judged") != "accepted":
        reasons.append(f"RUNTIME_JUDGEMENT_NOT_ACCEPTED: judged={app.get('judged')}")
    # 2b. N3: which PROCESS actually serves the panel the coordinator is about to arm.
    #     `panel_url` arrives from the real PanelHost client, so the answer is the OS's —
    #     port owner -> pid -> argv -> bundle -> pins — not a variable the launcher set.
    host_chain: dict[str, Any] = {"engaged": False, "why": "no panel URL given to admit"}
    if panel_url:
        host_chain = host_identity.identify(
            panel_url, env=environment,
            pins_check=lambda bundle: environment_pins.check(
                app=bundle, cli=environment_pins.CLI_PATH(bundle), env=environment))
        for problem in host_chain.get("problems") or []:
            reasons.append(problem)
        for problem in host_identity.vendor_binding(host_chain, vendor_root=vendor.get("root")):
            reasons.append(problem)
    observed["hostChain"] = host_chain
    if app.get("ok"):
        observed.update(_cli_version(cli, environment))
    if app.get("ok") and observed["updaterFeed"]:
        # Not a refusal: the feed file is what turns the App's updater on, so the record has
        # to say whether the measured bytes could be replaced underneath a long run.
        app = {**app, "selfUpdatable": True}
    return {"ok": not reasons, "reasons": reasons,
            "judged": app.get("judged", "accepted"), "app": app, "vendor": vendor,
            "vendorPins": pins, "vendorDrift": list(pins.get("drift") or []),
            "host": host_chain, "observed": observed}


def require(env: dict[str, str] | None = None, *, panel_url: str | None = None) -> dict[str, Any]:
    """``check()`` that refuses. Call this where a tick is about to write."""
    seen = check(env, panel_url=panel_url)
    if not seen["ok"]:
        raise RuntimeAdmissionError("RUNTIME_ADMISSION_REFUSED",
                                    "; ".join(seen["reasons"]), findings=seen)
    return seen


#: Every admission mode the coordinator can record. The gate below used to special-case only
#: ``real-act`` and treat *everything else* — including ``{}``, ``REAL-ACT`` and a ledger with
#: no admission block — as "a fixture, nothing to identify". That is fail-open on the one field
#: that decides whether the machine is identified at all (architecture review M3).
REAL_ADMISSION_MODES = ("real-act",)
KNOWN_ADMISSION_MODES = ("real-act", "fixture-admitted")
_seen: dict[str, Any] = {}


def for_write(document: dict[str, Any] | None = None, *, host: Any = None,
              env: dict[str, str] | None = None) -> dict[str, Any] | None:
    """The admission a coordinator must hold before it can turn an approval into a write.

    Two things have to be true before this asks anything of the machine, because only a
    real write is worth the cost: the goal was admitted by a signed real authorization
    (``real-act``), **and** the Host it would write through is the real panel client
    rather than a rig's stand-in. A fixture rig therefore never becomes a measurement of
    the operator's laptop, and a real goal never gets to arm a Host it cannot name.

    **Every tick measures again.** An earlier revision cached the answer in one process-global
    slot keyed by the literal string ``"seen"``. Both reviewers broke it: ``Runner.run`` ticks
    in a loop in one process, a real-act goal has two tickets, and the App carries its own
    updater, so ticket 2 could be admitted on a measurement taken before an upgrade — and a
    request naming a *different* bundle got the previous bundle's verdict. The measurement
    costs about 0.35 s, which is not worth a stale answer at a write boundary. There is no
    cache here any more, and `_seen` exists only so tests can observe that.

    A refusal raises rather than returning a warning — a drift that only printed is the GS-11
    bug again.
    """
    mode = (document or {}).get("admission")
    mode = (mode or {}).get("mode") if isinstance(mode, dict) else None
    if mode not in KNOWN_ADMISSION_MODES:
        # An unreadable or unknown admission is NOT a fixture: it is a ledger that cannot say
        # what authorised it, and the machine it would write to has not been identified.
        raise RuntimeAdmissionError(
            "RUNTIME_ADMISSION_UNKNOWN_MODE",
            f"the ledger records no recognised admission mode ({mode!r}); expected one of "
            f"{', '.join(KNOWN_ADMISSION_MODES)} — an unreadable admission is not a fixture",
            findings={"mode": mode})
    if mode not in REAL_ADMISSION_MODES:
        return None
    if host is not None and not isinstance(host, host_api.PanelHost):
        return None
    # N3: the URL comes from the client the write would actually go through, so the identity
    # chain (port owner -> pid -> argv -> bundle -> pins -> profile -> vendor) is walked
    # against the process being armed, every tick, with no cache. A real-act write that
    # cannot name the port its own client points at is refused — an absent chain is never
    # "nothing to check", it is the check's precondition.
    panel_url = getattr(host, "base_url", None) if host is not None else None
    if not panel_url:
        raise RuntimeAdmissionError(
            "RUNTIME_ADMISSION_NO_PANEL",
            "a real-act goal must name the panel URL its Host client writes through before "
            f"the identity chain can be walked (host={host!r} carries no base_url)",
            findings={"panelUrl": None})
    seen = check(env, panel_url=panel_url)
    _seen.clear()
    _seen["seen"] = seen
    if seen["ok"] and not (seen.get("host") or {}).get("engaged") \
            and not (seen.get("host") or {}).get("fixturePanel"):
        # ok without an engaged chain and without a declared fixture panel must not happen;
        # stated as a refusal so no future edit can make it happen quietly.
        seen = {**seen, "ok": False,
                "reasons": list(seen["reasons"]) + ["HOST_IDENTITY_NOT_ENGAGED"]}
    if not seen["ok"] and (seen.get("host") or {}).get("fixturePanel"):
        # The rig's own in-process panel server cannot be a managed Host, and the identity
        # chain has no meaning for it. The rig must DECLARE that it is a fixture panel —
        # the exemption is a request the caller makes about its own world, never a property
        # of a value a Host could set. A real Host (an App-bundle process owning the port)
        # is never classified `fixturePanel`, so this branch cannot exempt one.
        declared = str(dict(os.environ if env is None else env)
                      .get(FIXTURE_PANEL_ENV, "")).strip()
        if declared == "1":
            # Strip ONLY the reasons the identity chain itself produced — a fixture panel
            # has no Host to identify, so those questions do not apply to it. Every other
            # reason (RUNTIME_DRIFT, VENDOR_DRIFT, BUNDLE_UNDECLARED, …) survives, and the
            # run is re-admitted only when nothing is left: an earlier revision set
            # `ok: True` unconditionally here and re-opened the exact red-rig fail-open the
            # acceptance evidence exists to catch (step 05 caught it within minutes).
            chain_prefixes = ("HOST_PROFILE_UNNAMED", "HOST_PROFILE_MISMATCH",
                              "HOST_ARGV_HAS_NO_PROFILE", "HOST_IDENTITY_NOT_ENGAGED",
                              "VENDOR_PROFILE_MISMATCH", "NOT_A_MANAGED_HOST_PROCESS")
            kept = [reason for reason in seen["reasons"]
                    if not reason.startswith(chain_prefixes)]
            seen = {**seen, "ok": not kept, "fixturePanelDeclared": True, "reasons": kept}
    if not seen["ok"]:
        raise RuntimeAdmissionError(
            "RUNTIME_ADMISSION_REFUSED", "; ".join(seen["reasons"]),
            findings={"reasons": seen["reasons"], "judged": seen["judged"],
                      "bundle": seen["observed"]["bundle"],
                      "vendorRoot": (seen.get("vendor") or {}).get("root"),
                      "hostChain": seen.get("host")})
    rehearsal = (seen.get("vendorPins") or {}).get("rehearsal") or None
    # `pathCli` and `bundleDeclared` are disclosures, not decisions: the same machine has an
    # npm-global `dsh` first on PATH, and a run that redirected its bundle should say so in the
    # record rather than only in the measurement (architecture review round 4).
    return {"judged": seen["judged"], "bundle": seen["observed"]["bundle"],
            "cli": seen["observed"]["cli"], "app": seen["app"].get("observed"),
            "pathCli": seen["observed"].get("pathCli"),
            "bundleDeclared": seen["observed"].get("bundleDeclared"),
            # R5-1 (architecture review round 5): carry the whole record, not just `.link`.
            # Truncating to the link made the record say `null` for BOTH "no profile was ever
            # named" (always true today) and "a profile was named and links no Vendor" (which
            # on a real pilot would be alarming). A disclosure that cannot distinguish the two
            # is not a disclosure, and this round exists to stop shipping those.
            "expectedProfileLink": seen["observed"].get("expectedProfileLink"),
            # N3: the whole identity chain travels to the ledger, so a record can always be
            # read as one of exactly three things: a verified external Host (engaged), a
            # declared in-process fixture panel (fixturePanel), or a refusal that never
            # produced a dispatch at all.
            "host": {k: seen["host"].get(k) for k in
                     ("engaged", "inProcessFixture", "pid", "startedAt", "executable",
                      "argvProfile", "claimedProfile", "bundle", "port", "problems")}
                    if seen.get("host") else None,
            "vendorRoot": (seen.get("vendor") or {}).get("root"),
            "vendorDrift": seen.get("vendorDrift") or [],
            # Architecture review round 3: "no licence used" is a recorded fact, not an absent
            # key, so a reader of the ledger never has to infer it from a missing field.
            "licence": ({"kind": "rehearsal", "name": rehearsal.get("name"),
                         "purpose": rehearsal.get("purpose"),
                         "licensedKeys": rehearsal.get("licensedKeys")}
                        if rehearsal else None),
            "selfUpdatable": seen["app"].get("selfUpdatable", False)}
