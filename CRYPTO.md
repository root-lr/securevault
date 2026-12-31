# Cryptographic design

This document describes exactly what SecureVault does to your data, so it can be reviewed. If the code and this document disagree, that is a bug: please report it (see [SECURITY.md](SECURITY.md)).

## Primitives

| Purpose | Algorithm | Implementation |
| --- | --- | --- |
| Password → key | Argon2id v1.3 (RFC 9106) | `argon2` 0.5 |
| Authenticated encryption | AES-256-GCM, 96-bit random nonce, 128-bit tag | `aes-gcm` 0.10 |
| Key separation | HKDF-SHA256 (RFC 5869) | `hkdf` 0.12 |
| Name index, metadata MAC | HMAC-SHA256 | `hmac` 0.12 |
| Randomness | OS CSPRNG (`getrandom`) | `getrandom` 0.2 |
| Tag comparison | constant time | `subtle` |
| Memory hygiene | zero-on-drop | `zeroize` |

No primitive is implemented here. The tests check the wrapped crates against published vectors: RFC 9106 §5.3 for Argon2id, McGrew–Viega test cases 13–14 for AES-256-GCM, and RFC 5869 case 1 for HKDF.

## Key hierarchy

```
master password
   │  Argon2id(salt, m, t, p)                     salt and costs stored in the header
   ▼
 KEK (32 B, never stored)
   │  AES-256-GCM, AAD = "securevault/v1/dek-wrap" ‖ header (52 B)
   ▼
 DEK (32 B random) ──── stored wrapped in meta.wrapped_dek
   │  HKDF-SHA256(salt = vault_id, ikm = DEK, info = "securevault/v1/<purpose>")
   ├── enc    encrypts entries and profile names
   ├── idx    HMAC index of names
   ├── audit  encrypts the audit log
   └── meta   MAC over the write counter
```

Changing the password draws a new salt, derives a new KEK and re-wraps the DEK. Entries are untouched, and an unlock agent that holds the DEK keeps working.

### Recovery key

`sv recovery create` draws a 256-bit secret `R` and shows it once as `SVRK-` followed by 52 base32 characters.

- Recovery KEK = HKDF-SHA256(salt = vault_id, ikm = R, info = `securevault/v1/recovery-kek`). `R` already has full entropy, so no slow KDF is needed.
- DEK wrapped with AES-256-GCM, AAD = `securevault/v1/recovery-wrap` ‖ magic ‖ version ‖ vault_id ‖ aead_id.

The recovery AAD excludes the salt and KDF costs on purpose: they change with every password change, and the recovery key must keep working after one.

## Header (52 bytes, `meta.header`)

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `SVLT` |
| 4 | 2 | format version, u16 BE = 1 |
| 6 | 16 | vault_id (random) |
| 22 | 1 | KDF id: 1 = Argon2id v1.3 |
| 23 | 4 | m (KiB), u32 BE |
| 27 | 4 | t (passes), u32 BE |
| 31 | 4 | p (lanes), u32 BE |
| 35 | 16 | salt (random, renewed on password change) |
| 51 | 1 | AEAD id: 1 = AES-256-GCM |

The whole header is associated data of the wrapped DEK. Lowering the KDF cost or swapping the salt in the file makes unlocking fail.

When **reading** a header, the parser refuses unknown versions and algorithms, and costs outside m ∈ [8·p KiB, 4 GiB], t ∈ [1, 64], p ∈ [1, 16]. This prevents denial of service through a crafted file. When **creating** a key (`init`, `passwd`, `upgrade`, `recover`), the CLI enforces at least m = 19 MiB and t = 2, the OWASP minimums. By default it uses m = 64 MiB and p = 4, then raises t until one derivation takes at least 0.5 s on the machine (capped at t = 12).

## Ciphertexts

Every blob is `nonce (12) ‖ ciphertext ‖ tag (16)`. Each `seal` draws a fresh random nonce, and updating a secret re-encrypts it with a new nonce. A local vault performs a negligible number of encryptions compared with the ~2^32 bound for random 96-bit GCM nonces under one key.

| Object | Key | Associated data | Plaintext |
| --- | --- | --- | --- |
| Entry | enc | `securevault/v1/entry` 0x00 ‖ version ‖ vault_id ‖ profile_id ‖ entry_id | JSON `{"n": name, "v": value, "c": created, "u": updated}` |
| Profile name | enc | `securevault/v1/profile` 0x00 ‖ version ‖ vault_id ‖ profile_id ‖ 0¹⁶ | UTF-8 name |
| Audit event | audit | `securevault/v1/audit` 0x00 ‖ version ‖ vault_id ‖ 0¹⁶ ‖ event_id | JSON event (action, profile, names, time; never values) |

Binding the vault, profile and row ids means a ciphertext moved to another row, profile or vault fails authentication. After decrypting, the CLI also checks that the decrypted name equals the name requested, so a row reached through a forged index is rejected.

## Name index

Rows are looked up without storing names in clear:

- entries: `name_idx = HMAC-SHA256(idx, [profile_id, 0x00, name])`
- profiles: `name_idx = HMAC-SHA256(idx, ["profiles", 0x00, name])`

Each part is prefixed with its 64-bit length before hashing, so concatenations are unambiguous.

## State MAC

`meta.generation_mac` is an HMAC-SHA256, under the `meta` subkey, over the **whole vault state**. Each part is length-prefixed, in this order:

```
"state-v1" ‖ vault_id ‖ generation (u64 BE) ‖ header ‖ wrapped_dek ‖ has_recovery (1 B) ‖ wrapped_dek_recovery
‖ for each profile, by id: 0x01 ‖ id ‖ name_idx ‖ name_ct
‖ for each entry, by id:   0x02 ‖ id ‖ profile_id ‖ name_idx ‖ ct
‖ for each audit event, by id: 0x03 ‖ id ‖ seq ‖ ct
```

The MAC is verified on every open and at the start of every write, which runs as one `BEGIN IMMEDIATE` transaction. After the write, the counter is incremented and the MAC is recomputed. Any change made outside `sv` makes the vault refuse to open, with exit code 6. That includes:

- putting back an old ciphertext from a backup;
- restoring a deleted entry or a removed recovery key;
- restoring the old header and wrapped key so the old password works again;
- deleting audit rows.

A vault of a few thousand entries is MACed in milliseconds.

## Rollback detection

The state MAC cannot detect a vault replaced **as a whole** by an older, internally consistent copy. For that, the highest `generation` seen is kept outside the vault, in `<state dir>/<vault_id>.generation`. This file is only ever increased. If the vault's counter is lower, `sv` refuses every command that reads or writes secrets (exit code 6). `sv status --accept-rollback` lifts the refusal after the user confirms the restore was deliberate.

The state directory is kept apart from the vault: `~/.local/state/securevault` on Linux, `<local data dir>/securevault-state` elsewhere. Restoring the vault's folder alone therefore does not reset the counter. A rollback goes unnoticed if the attacker also resets this file, or on a machine that never saw the newer version. Restoring a whole-disk backup does both.

## Key rotation

`sv passwd` re-wraps the existing DEK by default. An attacker who holds an **old copy** of the vault **and** the old password can still unwrap that copy's DEK, and that DEK also decrypts anything written later. So:

- `sv passwd --rotate-key` draws a new DEK and re-encrypts and re-indexes every profile, entry and audit event in one transaction. It also removes the recovery key, which wraps the old DEK.
- `sv recovery remove`, and `sv recovery create` when it replaces an existing key, always rotate. Revoking a recovery key is meaningless otherwise.
- After a rotation, `sv` stops the unlock agent, which still holds the old key.

## Storage

SQLite with `secure_delete = ON` (freed pages are overwritten), `journal_mode = DELETE`, `synchronous = FULL`, foreign keys on, `trusted_schema = OFF` and `SQLITE_DBCONFIG_DEFENSIVE`. On open, the schema must match the expected one exactly. A vault with an added trigger or view, which could silently alter later writes, is refused. The file is created 0600 inside a 0700 directory. Backups are written inside a private temporary directory and then hard-linked into place. Every write runs in a single transaction, so an interrupted write leaves the previous state intact.

## What an attacker with the file learns

Nothing about names or values. Still visible: the number of profiles, entries and audit events; the approximate length of each value (ciphertext length); the KDF costs; and the vault id. Padding values to hide their lengths is a possible future format version.

## Process hardening

- Core dumps are disabled: the soft `RLIMIT_CORE` is set to 0, and the original value is restored before `sv run` executes the user's program. On Linux, `PR_SET_DUMPABLE = 0` also blocks `ptrace` and `/proc/<pid>/mem` access from other processes of the same user.
- Keys live in heap buffers that are zeroed on drop. The agent `mlock`s the DEK. Secrets read from stdin bypass std's process-wide stdin buffer on Unix and are read into zeroizing buffers.
- `sv run` removes `SV_PASSWORD`, `SV_NEW_PASSWORD` and `SV_RECOVERY_KEY` from the child's environment.
- Passwords are normalized to Unicode NFC before key derivation.
- `SV_INSECURE_FAST_KDF`, a test switch, is compiled out of release builds.
- The agent exits after its idle timeout, after 8 hours whatever its activity, or as soon as its socket is removed or replaced.
- Values are never placed in argv. Passwords are read without echo.
- Release builds use `panic = "abort"`: a panic ends the process without running destructors, so buffers are freed but not explicitly zeroed. Core dumps are off.

## Format agility

The format version, KDF id and AEAD id are explicit. A future XChaCha20-Poly1305 or padded-value format gets new ids, and `sv upgrade` migrates the vault in place.
