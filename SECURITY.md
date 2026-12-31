# Security policy

## Reporting a vulnerability

Do **not** open a public issue. Use GitHub's private vulnerability reporting (Security → Report a vulnerability) on this repository.

Include the version (`sv --version`), your OS, and steps to reproduce. Expect an acknowledgement within 72 hours and a fix or mitigation plan within 14 days for confirmed issues. Reporters are credited unless they prefer otherwise.

## Scope

In scope: anything that lets an attacker covered by [THREAT_MODEL.md](THREAT_MODEL.md) learn or alter secrets. This includes cryptographic design or implementation flaws, integrity bypasses, leaks of values into logs, errors, argv or files, release signing problems, and agent socket access by another user.

Out of scope: attacks that require code execution as the vault owner while the vault is unlocked (documented as excluded), and weak master passwords chosen with `--allow-weak-password`.

## Supported versions

Before 1.0, only the latest release receives fixes.
