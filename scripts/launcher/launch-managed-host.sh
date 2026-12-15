#!/bin/sh
# The only managed entry for a write-enabled DSH host.
#
# It fails closed: every check below must pass before the DSH command is exec'd,
# and no check may be satisfied by disabling the gate. There is deliberately no
# fallback that starts the host ungated.
#
# DSH_WRITE_GATE_DOMAIN is not a label: the vendor passes it verbatim as the
# gate state directory (`--state-dir`, DSH_WRITE_GATE_STATE_DIR). Every managed
# host for the same write scope must therefore use the same absolute path, or
# two hosts would each take a different flock and both write.
set -eu

fail() {
  echo "refusing to start: $*" >&2
  exit 2
}

[ -n "${DSH_WRITE_GATE_SCRIPT:-}" ] || fail "set DSH_WRITE_GATE_SCRIPT to host_gate.py"
[ -n "${DSH_WRITE_GATE_DOMAIN:-}" ] || fail "set DSH_WRITE_GATE_DOMAIN to the shared gate domain (absolute state directory)"
[ -n "${DSH_WRITE_GATE_POLICY:-}" ] || fail "set DSH_WRITE_GATE_POLICY to the human-approved write policy"
[ -n "${DSH_WRITE_GATE_REPOSITORY:-}" ] || fail "set DSH_WRITE_GATE_REPOSITORY to owner/repository"

[ "${DSH_WRITE_GATE_REQUIRED:-}" = 1 ] || \
  fail "DSH_WRITE_GATE_REQUIRED must be 1 in a managed write host"

[ -z "${DSH_WRITE_GATE_TOKEN:-}" ] || \
  fail "do not nest the B3 host inside the B2 'host-gate run' wrapper"

# Both trusted paths must be absolute: a relative path would resolve against the
# launcher's cwd and could be swapped before the host re-reads it.
case "$DSH_WRITE_GATE_SCRIPT" in
  /*) ;;
  *) fail "DSH_WRITE_GATE_SCRIPT must be an absolute path: $DSH_WRITE_GATE_SCRIPT" ;;
esac
case "$DSH_WRITE_GATE_POLICY" in
  /*) ;;
  *) fail "DSH_WRITE_GATE_POLICY must be an absolute path: $DSH_WRITE_GATE_POLICY" ;;
esac

# The gate script must be a real file; a typo must not surface as a python traceback.
[ -f "$DSH_WRITE_GATE_SCRIPT" ] || \
  fail "gate script not found: $DSH_WRITE_GATE_SCRIPT"
[ -r "$DSH_WRITE_GATE_SCRIPT" ] || \
  fail "gate script is not readable: $DSH_WRITE_GATE_SCRIPT"

# The domain is the shared mutex path, so it must be absolute and normalized:
# a relative value would resolve against each host's cwd and defeat single-writer.
case "$DSH_WRITE_GATE_DOMAIN" in
  /*) ;;
  *) fail "DSH_WRITE_GATE_DOMAIN must be an absolute path shared by every managed host: $DSH_WRITE_GATE_DOMAIN" ;;
esac
case "$DSH_WRITE_GATE_DOMAIN" in
  *..*) fail "DSH_WRITE_GATE_DOMAIN must not contain '..': $DSH_WRITE_GATE_DOMAIN" ;;
esac
[ "$DSH_WRITE_GATE_DOMAIN" != "/" ] || fail "DSH_WRITE_GATE_DOMAIN must not be /"

[ -f "$DSH_WRITE_GATE_POLICY" ] || \
  fail "write policy not found: $DSH_WRITE_GATE_POLICY"
[ -r "$DSH_WRITE_GATE_POLICY" ] || \
  fail "write policy is not readable: $DSH_WRITE_GATE_POLICY"

# Exactly one owner/name pair; the policy entry must match it exactly.
case "$DSH_WRITE_GATE_REPOSITORY" in
  */*) ;;
  *) fail "DSH_WRITE_GATE_REPOSITORY must be owner/repository: $DSH_WRITE_GATE_REPOSITORY" ;;
esac
repository_owner="${DSH_WRITE_GATE_REPOSITORY%%/*}"
repository_name="${DSH_WRITE_GATE_REPOSITORY#*/}"
case "$repository_name" in
  */*|'') fail "DSH_WRITE_GATE_REPOSITORY must be exactly owner/repository: $DSH_WRITE_GATE_REPOSITORY" ;;
esac
[ -n "$repository_owner" ] || \
  fail "DSH_WRITE_GATE_REPOSITORY must be exactly owner/repository: $DSH_WRITE_GATE_REPOSITORY"

export DSH_WRITE_GATE_SCRIPT DSH_WRITE_GATE_DOMAIN DSH_WRITE_GATE_POLICY
export DSH_WRITE_GATE_REPOSITORY DSH_WRITE_GATE_REQUIRED
export DSH_WRITE_GATE_PYTHON="${DSH_WRITE_GATE_PYTHON:-python3}"
export DSH_WRITE_GATE_TTL_SECONDS="${DSH_WRITE_GATE_TTL_SECONDS:-120}"

command -v "$DSH_WRITE_GATE_PYTHON" >/dev/null 2>&1 || \
  fail "gate python not found: $DSH_WRITE_GATE_PYTHON"

case "$DSH_WRITE_GATE_TTL_SECONDS" in
  ''|*[!0-9]*) fail "DSH_WRITE_GATE_TTL_SECONDS must be an integer: $DSH_WRITE_GATE_TTL_SECONDS" ;;
esac
[ "$DSH_WRITE_GATE_TTL_SECONDS" -ge 30 ] && [ "$DSH_WRITE_GATE_TTL_SECONDS" -le 3600 ] || \
  fail "DSH_WRITE_GATE_TTL_SECONDS must be between 30 and 3600: $DSH_WRITE_GATE_TTL_SECONDS"

if [ -n "${DSH_WRITE_GATE_MAX_WORKERS:-}" ] && [ "$DSH_WRITE_GATE_MAX_WORKERS" != 1 ]; then
  fail "DSH_WRITE_GATE_MAX_WORKERS must be 1: $DSH_WRITE_GATE_MAX_WORKERS"
fi

[ "$#" -gt 0 ] || fail "usage: launch-managed-host.sh <dsh command> [args...]"

# A managed write policy must itself require a signed Local Operator authorization;
# the gate silently skips that check when the policy omits it.
"$DSH_WRITE_GATE_PYTHON" - "$DSH_WRITE_GATE_POLICY" <<'PY' || exit 2
import json, sys
path = sys.argv[1]
try:
    policy = json.load(open(path, encoding="utf-8"))
except Exception as error:  # malformed JSON is a startup error, never a bypass
    sys.exit(f"refusing to start: cannot parse write policy {path}: {error}")
if not isinstance(policy, dict):
    sys.exit(f"refusing to start: write policy must be a JSON object: {path}")
authorization = policy.get("authorization")
if not isinstance(authorization, dict) or authorization.get("required") is not True:
    sys.exit("refusing to start: the write policy must set authorization.required=true")
sources = authorization.get("sources")
if not isinstance(sources, list) or not sources or not all(isinstance(s, str) and s for s in sources):
    sys.exit("refusing to start: the write policy must name a non-empty authorization.sources list")
if "local-operator" not in sources:
    sys.exit("refusing to start: the write policy must include local-operator in authorization.sources")
PY

# Fail before the host can create a worker: mode must be WRITE, the write action
# must be allowed, and this repository must match an entry exactly once.
"$DSH_WRITE_GATE_PYTHON" "$DSH_WRITE_GATE_SCRIPT" preflight \
  --repository "$DSH_WRITE_GATE_REPOSITORY" --policy "$DSH_WRITE_GATE_POLICY" >/dev/null

# preflight only answers "is this repository allowed somewhere in the policy".
# The host takes the repository from the ticket, not from this launcher, so bind
# the policy to exactly one writable entry: the named repository.
"$DSH_WRITE_GATE_PYTHON" - "$DSH_WRITE_GATE_POLICY" "$DSH_WRITE_GATE_REPOSITORY" <<'PY' || exit 2
import json, sys
path, repository = sys.argv[1], sys.argv[2]
policy = json.load(open(path, encoding="utf-8"))
entries = policy.get("entries") or []
writable = [entry for entry in entries
            if isinstance(entry, dict) and entry.get("write") == "allow"]
if len(writable) != 1 or writable[0].get("repository") != repository:
    sys.exit("refusing to start: the policy must allow writes to exactly one "
             f"repository ({repository}), found {[e.get('repository') for e in writable]}")
PY

# The gate state directory, not the DSH stateDir, is the mutex. Create it 0700 and
# prove it is writable before the host is allowed to start.
if [ ! -d "$DSH_WRITE_GATE_DOMAIN" ]; then
  mkdir -p -m 700 "$DSH_WRITE_GATE_DOMAIN" 2>/dev/null || \
    fail "cannot create gate state directory: $DSH_WRITE_GATE_DOMAIN"
fi
# An existing domain must be a private, account-owned directory: a world-writable
# or symlinked mutex is not a mutex. os.lstat does not follow a symlink.
"$DSH_WRITE_GATE_PYTHON" - "$DSH_WRITE_GATE_DOMAIN" <<'PY' || exit 2
import os, stat, sys
path = sys.argv[1]
try:
    st = os.lstat(path)
except OSError as error:
    sys.exit(f"refusing to start: cannot stat gate state directory {path}: {error}")
if stat.S_ISLNK(st.st_mode):
    sys.exit(f"refusing to start: gate state directory must not be a symlink: {path}")
if not stat.S_ISDIR(st.st_mode):
    sys.exit(f"refusing to start: gate state directory is not a directory: {path}")
if st.st_uid != os.getuid():
    sys.exit(f"refusing to start: gate state directory is not owned by this account: {path}")
if st.st_mode & 0o077:
    sys.exit(f"refusing to start: gate state directory must be 0700 (group/other bits set): {path}")
PY
[ -w "$DSH_WRITE_GATE_DOMAIN" ] || \
  fail "gate state directory is not writable: $DSH_WRITE_GATE_DOMAIN"

# A live holder, or a durable lease left by a crashed host, blocks this start.
# A crashed host's lease is released only by a human `recover` after checking
# the worker, its shell jobs and its subagents; never by a new launch.
schedule_status="$("$DSH_WRITE_GATE_PYTHON" "$DSH_WRITE_GATE_SCRIPT" status \
  --state-dir "$DSH_WRITE_GATE_DOMAIN" --json 2>/dev/null)" || \
  fail "cannot read gate state in $DSH_WRITE_GATE_DOMAIN"
# Parse rather than pattern-match the JSON: a compact-serialized status must not
# slip through as "free".
verdict="$("$DSH_WRITE_GATE_PYTHON" - "$schedule_status" <<'PY'
import json, sys
raw = sys.argv[1]
try:
    status = json.loads(raw)
except json.JSONDecodeError as error:
    print(f"unexpected gate status output: {error}")
else:
    if not isinstance(status, dict):
        print(f"unexpected gate status output: {status!r}")
    elif status.get("held"):
        print("busy")
    elif status.get("stale"):
        print("stale")
    elif status.get("ok"):
        print("free")
    else:
        print(f"unexpected gate status output: {status!r}")
PY
)"
case "$verdict" in
  free) ;;
  busy) fail "another live writer holds the gate lease in $DSH_WRITE_GATE_DOMAIN (WRITE_GATE_BUSY)" ;;
  stale) fail "a previous writer lease is still recorded in $DSH_WRITE_GATE_DOMAIN; stop the DSH host that recorded it, verify no worker/job/subagent survives, then run: host_gate.py recover --state-dir $DSH_WRITE_GATE_DOMAIN --confirm-no-writer --operator <name> --reason <why>" ;;
  *) fail "$verdict" ;;
esac

# Bind an operator-facing panel to this checked launch. exec preserves the PID and
# start time. The Issue command compares both to the actual listener.
if [ -n "${DSH_HOST_PROFILE:-}" ]; then
  "$DSH_WRITE_GATE_PYTHON" - "$$" <<'PYTHON' || fail "cannot record the managed Host launch"
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

pid = int(sys.argv[1])
profile = os.environ["DSH_HOST_PROFILE"]
if not re.fullmatch(r"[A-Za-z0-9_-]+", profile):
    sys.exit("invalid DSH_HOST_PROFILE")
started_at = subprocess.check_output(["ps", "-p", str(pid), "-o", "lstart="], text=True)
domain = Path(os.environ["DSH_WRITE_GATE_DOMAIN"])
policy = json.loads(Path(os.environ["DSH_WRITE_GATE_POLICY"]).read_text(encoding="utf-8"))
record = {
    "pid": pid,
    "startedAt": " ".join(started_at.split()),
    "repository": os.environ["DSH_WRITE_GATE_REPOSITORY"],
    "gateScript": str(Path(os.environ["DSH_WRITE_GATE_SCRIPT"]).resolve()),
    "localOperatorOnly": policy["authorization"]["sources"] == ["local-operator"],
}
with tempfile.TemporaryDirectory(dir=domain) as directory:
    temporary = Path(directory) / "launch.json"
    temporary.write_text(json.dumps(record), encoding="utf-8")
    temporary.chmod(0o600)
    temporary.replace(domain / f"managed-host-{profile}.json")
PYTHON
fi

exec "$@"
