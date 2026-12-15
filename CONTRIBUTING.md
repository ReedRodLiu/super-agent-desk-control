# Contributing to Super Agent Desk Control

Thanks for your interest in improving the control plane.

## Ground rules

- **No secrets, tokens, credentials, or private keys** in any commit, issue, or comment — including in test fixtures. Test keys must be clearly synthetic/public.
- **No absolute personal paths** in scripts or docs; use placeholders (`<path>`, `$HOME`, environment variables).
- **No scope creep in generated prose**: the control plane deliberately separates what is *verified* from what is *not verified*; keep those claim boundaries intact when editing skills.
- Fail-closed behavior (lease gating, admission, read-only GitHub access) must stay fail-closed. Do not turn refusals into warnings.

## Before opening a pull request

1. Run the deterministic control-plane audit:

   ```sh
   python3 scripts/audit-control-plane.py --root .
   ```

2. Run the Python tests for any skill you touched (Python 3.12):

   ```sh
   python3 -m pytest skills/<skill-name>/tests -q
   ```

3. Keep always-loaded files minimal: `AGENTS.md` and `.agent/RELAY.md` each stay within the audit's line budget (40 lines).

4. Markdown links must resolve locally (the audit checks this). Point to engine-repo concepts by URL, not by importing their docs here.

## Commit style

Small, focused commits with a one-line summary and, where useful, a short rationale. Evidence-style file names (`run.md`, evidence bundles) belong in your own environment, not in this repository.

## Reporting bugs and security issues

Bugs: open a GitHub issue with reproduction steps. Security: see [SECURITY.md](SECURITY.md) — never open a public issue for a vulnerability.
