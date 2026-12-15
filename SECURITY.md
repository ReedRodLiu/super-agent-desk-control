# Security Policy

## Supported versions

Only the latest tagged release of the control plane receives security fixes.

## Reporting a vulnerability

Do **not** open a public GitHub issue for a vulnerability, exposed credential, or leaked key.

Report it privately through GitHub's private vulnerability reporting on the
[repository security page](https://github.com/ReedRodLiu/super-agent-desk-control/security), or contact the maintainer directly via their GitHub profile. Include:

- What is affected (file, script, or skill) and the affected version/commit.
- Steps to reproduce or a proof of concept.
- Potential impact (e.g. lease bypass, write-gate circumvention, credential exposure).

You should receive an acknowledgment within a few days. Please do not disclose the issue publicly until a fix is released.

## Handling credentials and keys

- Operator private keys live **outside** the repository (e.g. `~/.dsh/keys/`, mode `0600`) and are passed by absolute path at invocation time. Never commit them.
- All credentials, tokens, or `.env` files are out of scope for commits; the audit and review process reject them.
- If you find a committed secret, treat it as compromised: rotate it immediately, then report privately.

## Trust model reminders

- The write gate is an operational single-writer lease, not OS-level isolation; it cannot block same-UID direct launches.
- GitHub access from skills is read-only by construction; do not widen it.
- Admission is deny-by-default; do not add repositories to policy allowlists without explicit human approval.
