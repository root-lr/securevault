# SecureVault (`sv`)

**Local-first encrypted secrets for developers.** Replace plaintext `.env` files with an encrypted vault on your machine, and inject secrets straight into your programs.

```console
$ sv init
$ sv import .env --delete
Imported into 'default': 3 created, 0 updated, 0 skipped
$ sv run -- npm run dev        # DATABASE_URL, STRIPE_KEY… are set for npm only
```

- **No cloud, no server, no account, no telemetry.** One encrypted SQLite file. The binary contains no network code: CI enforces it.
- **Proven cryptography.** Argon2id (RFC 9106) for the password, AES-256-GCM for data, HKDF-SHA256 for key separation. Every primitive comes from audited [RustCrypto](https://github.com/RustCrypto) crates. Details are in [CRYPTO.md](CRYPTO.md).
- **Even secret names are encrypted.** `strings vault.db` shows nothing useful.
- **Made for projects.** Profiles (`myapp-dev`, `myapp-prod`) are selected by a `.sv.toml` file you can commit.
- **One static binary** for Linux, macOS and Windows, with signed releases, SLSA provenance and an SBOM.

> **Status: pre-1.0, not yet externally audited.** Read [THREAT_MODEL.md](THREAT_MODEL.md) before relying on it.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/root-lr/securevault/main/install.sh | sh
```

The script verifies the minisign signature (when `minisign` is installed) and the SHA-256 checksum before installing to `~/.local/bin`. You can also download an archive from the Releases page, or build from source:

```sh
cargo install --locked --path crates/sv-cli
```

### Verify a release by hand

```sh
minisign -Vm SHA256SUMS -P <public key from RELEASING.md>
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify sv-v0.1.0-x86_64-unknown-linux-musl.tar.gz --repo root-lr/securevault
```

## Quick start

```sh
sv init --recovery            # create the vault and print a recovery key (store it offline)
sv set DATABASE_URL           # hidden prompt; or: echo "$VALUE" | sv set DATABASE_URL
sv list                       # names and dates, never values
sv get DATABASE_URL           # print; add --clip to copy, cleared after 30 s
sv run -- ./manage.py runserver
```

### Per-project profiles

```sh
cd ~/code/myapp
sv profile use myapp-dev --create   # writes .sv.toml (no secret inside: commit it)
sv import .env --delete
sv run -- npm run dev               # uses myapp-dev automatically, from any subfolder
sv --profile myapp-prod list        # or SV_PROFILE=myapp-prod
```

The active profile is resolved in this order: `--profile` or `SV_PROFILE`, then the nearest `.sv.toml`, then `default`.

### Enter the password once

```sh
sv unlock --timeout 30   # keep the data key in a locked-memory agent, 30 min idle timeout
sv run -- make test      # no prompt
sv lock                  # wipe it now
```

The agent is available on Linux and macOS, and lives at most 8 hours. On Windows, each command asks for the password.

`get --clip` uses X11 on Linux: on a pure Wayland session without XWayland, use `sv get NAME | wl-copy` instead.

## Commands

| Command | What it does |
| --- | --- |
| `sv init [--recovery]` | Create a vault. The KDF is calibrated to about 0.5 s on this machine. |
| `sv set NAME [--from-file F]` | Add or update a secret. The value comes from a hidden prompt, stdin or a file, never from argv. |
| `sv get NAME [--clip] [-n]` | Print a secret, or copy it to the clipboard and clear it after `--clip-timeout`. |
| `sv list` | List secret names in the profile. |
| `sv rm NAME [--yes]` | Delete a secret. |
| `sv run [--only A,B] [--clean-env] -- CMD…` | Run a command with the secrets as environment variables. On Unix it `exec`s, so no parent process keeps a copy. |
| `sv import FILE [--overwrite] [--delete]` | Import a `.env` file (`-` for stdin). |
| `sv export [--format dotenv\|json\|shell] [-o F] --yes` | Export in **clear**. A file is created with mode 0600 and never overwritten. |
| `sv gen [NAME] [--length N] [--charset …]` | Generate a random secret (unbiased) and store it, or print it if no NAME is given. |
| `sv profile list\|create\|delete\|use\|current` | Manage profiles. |
| `sv unlock [--timeout MIN]` / `sv lock` | Start or stop the unlock agent. |
| `sv status [--accept-rollback]` | Show the vault, format, KDF settings, profile and lock state, without unlocking. `--accept-rollback` accepts a deliberately restored older vault. |
| `sv passwd [--rotate-key]` | Change the master password. By default only the 32-byte data key is re-wrapped. `--rotate-key` re-encrypts everything under a new data key. |
| `sv upgrade [--kdf-memory MiB] [--kdf-passes N]` | Strengthen or recalibrate key derivation. |
| `sv recovery create\|remove\|status` | Manage the recovery key. Removing or replacing it rotates the data key. |
| `sv recover` | Set a new password using the recovery key. |
| `sv backup DEST` | Write an encrypted copy of the vault. Works without the password, so it suits cron. |
| `sv audit [--limit N]` | Show the local, encrypted log of who read or changed what (names only). |
| `sv completions bash\|zsh\|fish\|powershell\|elvish` | Print shell completions. |

Global flags: `--vault PATH` (`SV_VAULT`), `--profile NAME` (`SV_PROFILE`), `--json` (machine-readable output), `--no-agent`.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success |
| 1 | unexpected error |
| 2 | usage error (bad arguments, weak password, confirmation needed) |
| 3 | wrong password or recovery key |
| 4 | secret or profile not found |
| 5 | vault missing, or already exists |
| 6 | integrity check failed (the vault file was modified outside `sv`), or the vault is older than one seen before (rollback) |
| 127 | `sv run`: the command could not be started |

`sv run` otherwise returns the exit code of the command it runs.

### Scripts and CI

`SV_PASSWORD` provides the master password non-interactively. For `sv passwd`, the new password comes from `SV_NEW_PASSWORD`. For `sv recover`, the recovery key comes from `SV_RECOVERY_KEY`. Environment variables can be read by other processes running as the same user, so use these only in throwaway CI runners. `sv run` removes all three from the child's environment.

## Where things live

| What | Default location |
| --- | --- |
| Vault | Linux `~/.local/share/securevault/vault.db`, macOS `~/Library/Application Support/securevault/vault.db`, Windows `%LOCALAPPDATA%\securevault\vault.db` |
| Local state (rollback counter, agent socket) | Linux `~/.local/state/securevault/`, elsewhere `<local data dir>/securevault-state/` |

The vault file is created with mode 0600 in a 0700 directory. You can copy it to another machine: it opens with the same password.

## Security in one paragraph

Your password goes through Argon2id (64 MiB of memory, passes calibrated) to produce a key-encryption key. That key unwraps a random 256-bit data key, from which HKDF derives one key per purpose. Each secret is sealed with AES-256-GCM, using a fresh random nonce and associated data that binds it to its vault, profile and row. Names are stored only as keyed HMACs. A MAC over the whole vault state detects any change made outside `sv`, including a row put back from a backup. A write counter, checked against a locally stored value, detects a vault replaced by an older copy. See [CRYPTO.md](CRYPTO.md) for the full design and [THREAT_MODEL.md](THREAT_MODEL.md) for what it does and does not protect against.

## Project layout

```
crates/
  sv-crypto     KDF, AEAD, key hierarchy, header format    (no I/O, #![forbid(unsafe_code)])
  sv-store      SQLite schema, transactions                (stores opaque blobs only)
  sv-core       vault logic, profiles, audit, .env parsing
  sv-agent      unlock agent (Unix socket, peer UID check)
  sv-platform   mlock, core dumps, clipboard, hidden input (the only crate with `unsafe`)
  sv-cli        the `sv` binary
fuzz/           cargo-fuzz targets (header, .env, recovery key, AEAD)
```

## Development

```sh
cargo test --workspace            # unit, property and end-to-end tests
cargo clippy --all-targets -- -D warnings
cargo deny check                  # licenses, advisories, banned network crates
cargo +nightly fuzz run dotenv_parse
```

Tests use `SV_INSECURE_FAST_KDF=1`, which makes key derivation trivially cheap. **Never set it for a real vault.**

## License

MIT. See [LICENSE](LICENSE).
