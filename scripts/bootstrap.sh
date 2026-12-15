#!/usr/bin/env bash
# Install the Super Agent Desk engine plugin and this control plane into a
# fresh environment. Portable: no secrets, no absolute paths, no pushes.
#
# Usage:
#   ./scripts/bootstrap.sh [target-dir]
#
# Environment overrides:
#   DSH_PROFILE           DeepSeek Harness profile to install the engine into (default: "default")
#   ENGINE_INSTALL_SOURCE  engine plugin source (default: "github:ReedRodLiu/super-agent-desk";
#                          npm alternative: "super-agent-desk")
set -euo pipefail

TARGET_DIR="${1:-$HOME/super-agent/super-agent-desk-control}"
DSH_PROFILE="${DSH_PROFILE:-default}"
ENGINE_INSTALL_SOURCE="${ENGINE_INSTALL_SOURCE:-github:ReedRodLiu/super-agent-desk}"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "bootstrap: missing dependency: $1" >&2
    exit 1
  }
}

need git
need python3
need dsh

echo "==> Installing engine plugin (${ENGINE_INSTALL_SOURCE}) into profile '${DSH_PROFILE}'"
dsh plugin --profile "${DSH_PROFILE}" add "${ENGINE_INSTALL_SOURCE}"

echo "==> Cloning control plane to ${TARGET_DIR}"
git clone https://github.com/ReedRodLiu/super-agent-desk-control.git "${TARGET_DIR}"

echo "==> Verifying control-plane structure"
(
  cd "${TARGET_DIR}"
  python3 scripts/audit-control-plane.py --root .
)

cat <<'NEXT'
==> Bootstrap complete.

Next steps (see QUICKSTART.md in the cloned control plane):
  1. Create an operator private key OUTSIDE the repository (never commit it).
  2. Review the gate policy under policies/ (deny-by-default allowlists).
  3. Dispatch your first Issue with the single-Issue workflow.
NEXT
