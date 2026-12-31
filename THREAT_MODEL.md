# Threat model

SecureVault protects secrets **at rest** against anyone who gets the vault file without the master password. It does **not** protect a session that is already compromised.

## Assets

- secret values;
- secret and profile names, and which secrets exist;
- the master password, the data key (DEK) and the recovery key.

## Attackers considered

| Attacker | Example |
| --- | --- |
| Opportunistic thief | stolen laptop, lost disk, discarded drive |
| Backup reader | someone with access to your cloud sync, backup bucket or a repo where the vault was committed by mistake |
| File tamperer | can modify the vault file while you are away, but cannot run code as you |
| Supply-chain attacker | tampers with a release download |

## Excluded

- Malware or any code running **as your user** while the vault is unlocked (keyloggers, debuggers, malicious dependencies in a project you `sv run`). It can read what you type, ask the agent for the key, or read a running program's environment. No local tool can stop it.
- An attacker with root or administrator access, or physical access to a running, unlocked machine.
- Hardware side channels and cold-boot attacks.

## Scenarios

| Scenario | Protected? | How, or why not |
| --- | --- | --- |
| Laptop or disk stolen while locked | Yes | AES-256-GCM. The key is behind Argon2id calibrated to ≥ 0.5 s and 64 MiB per guess. |
| Vault file leaks (backup, sync, commit) | Yes | Same. Names are encrypted too. |
| Offline password guessing | Mitigated | Argon2id cost plus a password policy (≥ 12 characters, variety or ≥ 16 characters). A weak password is still weak. |
| Ciphertexts swapped or moved between rows | Yes (detected) | AAD binds every ciphertext to vault, profile and row, and the state MAC covers every row. Exit code 6. |
| An old row, recovery key or wrapped key put back from a backup | Yes (detected) | State MAC over the whole vault. Exit code 6. |
| Trigger or view added to the SQLite file | Yes (refused) | The schema must match the expected one exactly. |
| KDF cost lowered in the file | Yes (detected) | The header is the AAD of the wrapped key. |
| Vault replaced by an older copy | Partial | MAC'd write counter checked against a local state file kept in a separate folder. `sv` refuses to work until the user accepts the rollback. Not detected if the state file is also reset (e.g. a whole-disk restore), or on a new machine. |
| Old vault copy + old password or old recovery key | Yes, after rotation | `sv passwd --rotate-key`, and `sv recovery remove` or replace, rotate the data key. A plain `sv passwd` does not. |
| Secret left on the clipboard | Mitigated | Cleared after 30 s if unchanged. Clipboard managers or history may keep a copy: disable them for `sv`. |
| Secret read from the environment of an `sv run` program | **No** | Any process of the same user can read `/proc/<pid>/environ` (Linux) or equivalent. This is inherent to environment variables. |
| Another local user reads the agent's key | Yes | Socket in a 0700 directory, peer UID checked on both sides. |
| Same-user process asks the agent for the key | **No** | Excluded attacker. Keep the timeout short and `sv lock` when you step away. |
| Key material written to swap | Mitigated | `mlock` on the agent's key (best effort). Use encrypted swap. |
| Key material in a crash dump | Mitigated | Core dumps disabled. On Linux, the process is also marked non-dumpable. |
| `SV_PASSWORD` set in a shell | **No** | Visible to same-user processes and possibly shell history. Use it only in CI. `sv run` removes it from the child's environment. |
| A planted `.sv.toml` selects another profile | Yes | Project files owned by another user are ignored, and the search stops at your home directory. |
| Untrusted `.env` sets `LD_PRELOAD`, `NODE_OPTIONS`, `PATH`… | Warned | `sv` warns when storing variables that change how programs load code. |
| Deleted `.env` recovered from disk | **No** | `import --delete` unlinks the file. SSDs and copy-on-write filesystems may keep the blocks. Use full-disk encryption. |
| Tampered release binary | Mitigated | minisign-signed checksums, Sigstore signature, SLSA provenance, verification in `install.sh`. |
| Forgotten password | Recoverable only with a recovery key | Without one, the data is gone. That is the point. |

## Recommendations

1. Use full-disk encryption: it covers the leftover `.env` files, swap and temporary files that no application can.
2. Create a recovery key, print it, and store it offline.
3. Keep `sv unlock` timeouts short. Run `sv lock` when you leave your desk. (The agent never lives longer than 8 hours.)
4. If an old password or recovery key may be compromised, run `sv passwd --rotate-key`.
5. Prefer `sv run` over `sv export`. If you must export, delete the file afterwards.
6. Verify release signatures.
