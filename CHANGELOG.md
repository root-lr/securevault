# Changelog

## [0.1.0] - unreleased

First version.

- Encrypted vault: Argon2id, AES-256-GCM, HKDF key hierarchy, encrypted names.
- Commands: `init`, `set`, `get` (`--clip`), `list`, `rm`, `run`, `import`, `export`, `gen`, `backup`, `audit`, `status`.
- Per-project profiles via `.sv.toml`.
- Unlock agent (`unlock` / `lock`) on Linux and macOS.
- `passwd`, `upgrade`, recovery key (`recovery`, `recover`).
- Tamper and rollback detection.
- CI: tests on 3 OSes, clippy, cargo-deny, network-crate ban, fuzzing; signed, reproducible releases with SLSA provenance and SBOM.
