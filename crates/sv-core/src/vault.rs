//! The vault: profiles, entries, keys, audit log.

use crate::error::{CoreError, Result};
use crate::names::{check_profile_name, check_secret_name, check_value};
use crate::now;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use sv_crypto::{
    derive_kek, open, random_array, recovery, seal, unwrap_dek, wrap_dek, CryptoError, Header, KdfParams, SecretKey,
    Subkeys,
};
use sv_store::{MetaRow, Store};
use zeroize::Zeroizing;

/// Profile created with every vault.
pub const DEFAULT_PROFILE: &str = "default";
/// Number of audit events kept.
pub const AUDIT_KEEP: u32 = 1000;

/// Namespace of the profile-name HMAC index.
const PROFILE_NS: &[u8] = b"profiles";

/// A decrypted secret.
pub struct Entry {
    /// Secret name.
    pub name: String,
    /// Secret value, zeroed on drop.
    pub value: Zeroizing<String>,
    /// Creation time (Unix seconds).
    pub created: i64,
    /// Last update time (Unix seconds).
    pub updated: i64,
}

/// Name and dates of a secret, without its value.
#[derive(Debug, Clone, Serialize)]
pub struct EntryInfo {
    /// Secret name.
    pub name: String,
    /// Creation time (Unix seconds).
    pub created: i64,
    /// Last update time (Unix seconds).
    pub updated: i64,
}

/// Result of [`Vault::set`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOutcome {
    /// A new secret was created.
    Created,
    /// An existing secret was replaced.
    Updated,
}

/// A decrypted audit event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Unix time.
    pub ts: i64,
    /// What happened (`get`, `set`, `run`, `export`, …).
    pub action: String,
    /// Profile concerned, if any.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub profile: Option<String>,
    /// Secret names concerned (never values).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub names: Vec<String>,
    /// Free-form detail (e.g. the program run by `sv run`).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub detail: Option<String>,
}

/// Non-fatal conditions detected when opening a vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenWarning {
    /// The vault's write counter is lower than one seen before on this
    /// machine: the file may have been replaced by an older copy.
    Rollback {
        /// Counter in the file.
        found: u64,
        /// Highest counter seen locally.
        seen: u64,
    },
}

#[derive(Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct EntryPlain {
    n: String,
    v: String,
    c: i64,
    u: i64,
}

/// An unlocked vault.
pub struct Vault {
    store: Store,
    header: Header,
    dek: SecretKey,
    keys: Subkeys,
    warnings: Vec<OpenWarning>,
    track_rollback: bool,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault").field("path", &self.store.path()).finish_non_exhaustive()
    }
}

type StateRows = Vec<(u8, Vec<Vec<u8>>)>;

/// MAC over the whole vault state: header, wrapped keys, write counter and
/// every row of every table. Any change made outside `sv` (including putting
/// back an old row from a backup) breaks it. See CRYPTO.md, "State MAC".
fn state_mac_of(keys: &Subkeys, meta: &MetaRow, vault_id: &[u8; 16], generation: u64, rows: &StateRows) -> [u8; 32] {
    let gen = generation.to_be_bytes();
    let rec_flag = [u8::from(meta.wrapped_dek_recovery.is_some())];
    let rec = meta.wrapped_dek_recovery.as_deref().unwrap_or(&[]);
    let tags: Vec<[u8; 1]> = rows.iter().map(|r| [r.0]).collect();
    let mut parts: Vec<&[u8]> = vec![b"state-v1", vault_id, &gen, &meta.header, &meta.wrapped_dek, &rec_flag, rec];
    for (tag, (_, fields)) in tags.iter().zip(rows) {
        parts.push(tag);
        parts.extend(fields.iter().map(Vec::as_slice));
    }
    keys.meta_mac(&parts)
}

fn state_mac(keys: &Subkeys, store: &Store, meta: &MetaRow, vault_id: &[u8; 16], generation: u64) -> Result<[u8; 32]> {
    Ok(state_mac_of(keys, meta, vault_id, generation, &store.state_rows()?))
}

fn verify_state(keys: &Subkeys, store: &Store, vault_id: &[u8; 16]) -> Result<MetaRow> {
    let meta = store.meta()?;
    let rows = store.state_rows()?;
    let expected = state_mac_of(keys, &meta, vault_id, meta.generation, &rows);
    if !ct_eq(&expected, &meta.generation_mac) {
        return Err(CoreError::Integrity("vault state MAC mismatch (wrong key, or file modified outside sv)"));
    }
    Ok(meta)
}

/// Constant-time comparison (no early exit on the first differing byte).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn to_id(bytes: &[u8]) -> Result<[u8; 16]> {
    bytes.try_into().map_err(|_| CoreError::Integrity("malformed row id"))
}

fn encrypt_entry(
    keys: &Subkeys,
    header: &Header,
    profile_id: &[u8; 16],
    id: &[u8; 16],
    e: &EntryPlain,
) -> Result<Vec<u8>> {
    let json = Zeroizing::new(serde_json::to_vec(e).map_err(|_| CoreError::Invalid("serialization".into()))?);
    Ok(seal(header.aead_id, &keys.enc, &header.entry_aad(profile_id, id), &json)?)
}

impl Vault {
    // ---- lifecycle --------------------------------------------------------

    /// Create a new vault protected by `password`, with a `default` profile.
    pub fn create(path: &Path, password: &[u8], kdf: KdfParams) -> Result<Vault> {
        let header = Header::new(kdf);
        let kek = derive_kek(password, &header.salt, &header.kdf)?;
        let dek = SecretKey::random();
        let keys = Subkeys::derive(&dek, &header.vault_id);
        let mut meta = MetaRow {
            header: header.to_bytes().to_vec(),
            wrapped_dek: wrap_dek(&kek, &header, &dek)?,
            wrapped_dek_recovery: None,
            generation: 0,
            generation_mac: vec![],
        };
        meta.generation_mac = state_mac_of(&keys, &meta, &header.vault_id, 0, &vec![]).to_vec();
        let store = Store::create(path, &meta)?;
        let mut v = Vault { store, header, dek, keys, warnings: vec![], track_rollback: true };
        v.create_profile(DEFAULT_PROFILE)?;
        Ok(v)
    }

    /// Read the header of a vault without unlocking it (e.g. to find the
    /// vault id and ask the agent for its key).
    pub fn peek_header(path: &Path) -> Result<Header> {
        let store = Store::open(path)?;
        Ok(Header::parse(&store.meta()?.header)?)
    }

    /// Unwrap the DEK with the master password. Returns
    /// [`CoreError::WrongPassword`] on failure.
    pub fn unlock_dek(path: &Path, password: &[u8]) -> Result<(SecretKey, Header)> {
        let store = Store::open(path)?;
        let meta = store.meta()?;
        let header = Header::parse(&meta.header)?;
        let kek = derive_kek(password, &header.salt, &header.kdf)?;
        let dek = unwrap_dek(&kek, &header, &meta.wrapped_dek).map_err(|e| match e {
            CryptoError::Decrypt => CoreError::WrongPassword,
            other => other.into(),
        })?;
        Ok((dek, header))
    }

    /// Open with the master password.
    pub fn open_with_password(path: &Path, password: &[u8]) -> Result<Vault> {
        let (dek, _) = Self::unlock_dek(path, password)?;
        Self::open_with_dek(path, dek)
    }

    /// Open with an already-unwrapped DEK (from the agent). The DEK is
    /// checked against the authenticated generation counter, so a wrong or
    /// stale key is rejected before any data is read.
    pub fn open_with_dek(path: &Path, dek: SecretKey) -> Result<Vault> {
        let store = Store::open(path)?;
        let meta = store.meta()?;
        let header = Header::parse(&meta.header)?;
        let keys = Subkeys::derive(&dek, &header.vault_id);
        verify_state(&keys, &store, &header.vault_id)?;
        let mut v = Vault { store, header, dek, keys, warnings: vec![], track_rollback: true };
        v.check_rollback(meta.generation);
        Ok(v)
    }

    /// Disable the local rollback tracking file (used by tests and `--no-state`).
    pub fn without_rollback_tracking(mut self) -> Self {
        self.track_rollback = false;
        self.warnings.clear();
        self
    }

    /// Warnings raised while opening.
    pub fn warnings(&self) -> &[OpenWarning] {
        &self.warnings
    }

    /// The vault header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The unwrapped data-encryption key (handed to the agent).
    pub fn dek(&self) -> &SecretKey {
        &self.dek
    }

    /// Path of the vault file.
    pub fn path(&self) -> PathBuf {
        self.store.path().to_path_buf()
    }

    /// Current write counter.
    pub fn generation(&self) -> Result<u64> {
        Ok(self.store.meta()?.generation)
    }

    // ---- rollback detection -------------------------------------------------

    fn state_file(&self) -> PathBuf {
        crate::paths::state_dir().join(format!("{}.generation", crate::paths::id_hex(&self.header.vault_id)))
    }

    fn seen_generation(&self) -> Option<u64> {
        std::fs::read_to_string(self.state_file()).ok().and_then(|s| s.trim().parse::<u64>().ok())
    }

    fn check_rollback(&mut self, found: u64) {
        if !self.track_rollback {
            return;
        }
        match self.seen_generation() {
            Some(seen) if found < seen => self.warnings.push(OpenWarning::Rollback { found, seen }),
            _ => self.record_generation(found),
        }
    }

    /// Remember the highest counter seen. Never lowers it, and does nothing
    /// while a rollback is pending: only [`Vault::accept_current_generation`]
    /// may accept an older vault.
    fn record_generation(&self, generation: u64) {
        if !self.track_rollback || self.rollback_pending() {
            return;
        }
        if self.seen_generation().is_some_and(|seen| seen >= generation) {
            return;
        }
        self.write_seen(generation);
    }

    fn write_seen(&self, generation: u64) {
        if crate::paths::ensure_state_dir().is_ok() {
            let _ = std::fs::write(self.state_file(), generation.to_string());
        }
    }

    /// Whether this vault is older than one seen before on this machine.
    pub fn rollback_pending(&self) -> bool {
        self.warnings.iter().any(|w| matches!(w, OpenWarning::Rollback { .. }))
    }

    /// Accept the current (older) state of the vault after a rollback warning.
    pub fn accept_current_generation(&mut self) -> Result<()> {
        let g = self.generation()?;
        self.warnings.clear();
        if self.track_rollback {
            self.write_seen(g);
        }
        Ok(())
    }

    /// Run a write inside one `BEGIN IMMEDIATE` transaction: verify the
    /// state MAC, apply `f`, bump the counter and re-MAC the new state.
    fn write<T>(&self, f: impl FnOnce(&Store) -> Result<T>) -> Result<T> {
        if self.rollback_pending() {
            return Err(CoreError::Rollback);
        }
        let vault_id = self.header.vault_id;
        let (out, generation) = self.store.tx(|s| -> Result<(T, u64)> {
            let before = verify_state(&self.keys, s, &vault_id)?;
            let out = f(s)?;
            let next = before.generation + 1;
            let after = s.meta()?;
            let mac = state_mac(&self.keys, s, &after, &vault_id, next)?;
            s.set_generation(next, &mac)?;
            Ok((out, next))
        })?;
        self.record_generation(generation);
        Ok(out)
    }

    // ---- profiles ---------------------------------------------------------

    fn profile_ct(&self, id: &[u8; 16], name: &str) -> Result<Vec<u8>> {
        Ok(seal(self.header.aead_id, &self.keys.enc, &self.header.profile_aad(id), name.as_bytes())?)
    }

    fn decrypt_profile_name(&self, id: &[u8], ct: &[u8]) -> Result<String> {
        let id = to_id(id)?;
        let plain = open(self.header.aead_id, &self.keys.enc, &self.header.profile_aad(&id), ct)?;
        String::from_utf8(plain.to_vec()).map_err(|_| CoreError::Integrity("profile name is not UTF-8"))
    }

    /// Create a profile.
    pub fn create_profile(&mut self, name: &str) -> Result<()> {
        check_profile_name(name)?;
        let idx = self.keys.name_index(PROFILE_NS, name);
        let id: [u8; 16] = random_array();
        let ct = self.profile_ct(&id, name)?;
        self.write(|s| match s.insert_profile(&id, &idx, &ct) {
            Err(sv_store::StoreError::Duplicate) => Err(CoreError::ProfileExists(name.to_string())),
            other => Ok(other?),
        })
    }

    /// Id of a profile, or [`CoreError::ProfileNotFound`].
    pub fn profile_id(&self, name: &str) -> Result<[u8; 16]> {
        check_profile_name(name)?;
        let idx = self.keys.name_index(PROFILE_NS, name);
        let row = self.store.find_profile(&idx)?.ok_or_else(|| CoreError::ProfileNotFound(name.to_string()))?;
        // Decrypting the name authenticates the row: a row copied from
        // another index would fail here.
        if self.decrypt_profile_name(&row.id, &row.ct)? != name {
            return Err(CoreError::Integrity("profile index does not match its name"));
        }
        to_id(&row.id)
    }

    /// All profile names, sorted.
    pub fn list_profiles(&self) -> Result<Vec<String>> {
        let mut names = self
            .store
            .list_profiles()?
            .iter()
            .map(|r| self.decrypt_profile_name(&r.id, &r.ct))
            .collect::<Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    /// Delete a profile and all its secrets. The `default` profile cannot be deleted.
    pub fn delete_profile(&mut self, name: &str) -> Result<usize> {
        if name == DEFAULT_PROFILE {
            return Err(CoreError::Invalid("the default profile cannot be deleted".into()));
        }
        let id = self.profile_id(name)?;
        let count = self.store.list_entries(&id)?.len();
        self.write(|s| Ok(s.delete_profile(&id)?))?;
        Ok(count)
    }

    // ---- entries ----------------------------------------------------------

    fn entry_index(&self, profile_id: &[u8; 16], name: &str) -> [u8; 32] {
        self.keys.name_index(profile_id, name)
    }

    fn decrypt_entry(&self, profile_id: &[u8; 16], id: &[u8], ct: &[u8]) -> Result<Entry> {
        let id = to_id(id)?;
        let plain = open(self.header.aead_id, &self.keys.enc, &self.header.entry_aad(profile_id, &id), ct)?;
        let mut p: EntryPlain =
            serde_json::from_slice(&plain).map_err(|_| CoreError::Integrity("entry payload is malformed"))?;
        Ok(Entry {
            name: std::mem::take(&mut p.n),
            value: Zeroizing::new(std::mem::take(&mut p.v)),
            created: p.c,
            updated: p.u,
        })
    }

    /// Create or replace a secret. Lookup, encryption and write happen in
    /// one transaction, so a concurrent `rm` cannot make an update vanish.
    pub fn set(&mut self, profile: &str, name: &str, value: &str) -> Result<SetOutcome> {
        check_secret_name(name)?;
        check_value(value)?;
        let pid = self.profile_id(profile)?;
        let idx = self.entry_index(&pid, name);
        self.write(|s| {
            let t = now();
            match s.find_entry(&idx)? {
                Some(row) => {
                    let old = self.decrypt_entry(&pid, &row.id, &row.ct)?;
                    if old.name != name {
                        return Err(CoreError::Integrity("entry index does not match its name"));
                    }
                    let id = to_id(&row.id)?;
                    let plain = EntryPlain { n: name.to_string(), v: value.to_string(), c: old.created, u: t };
                    let ct = encrypt_entry(&self.keys, &self.header, &pid, &id, &plain)?;
                    if s.update_entry(&id, &ct)? != 1 {
                        return Err(CoreError::Integrity("entry disappeared during update"));
                    }
                    Ok(SetOutcome::Updated)
                }
                None => {
                    let id: [u8; 16] = random_array();
                    let plain = EntryPlain { n: name.to_string(), v: value.to_string(), c: t, u: t };
                    let ct = encrypt_entry(&self.keys, &self.header, &pid, &id, &plain)?;
                    s.insert_entry(&id, &pid, &idx, &ct)?;
                    Ok(SetOutcome::Created)
                }
            }
        })
    }

    /// Read one secret.
    pub fn get(&self, profile: &str, name: &str) -> Result<Entry> {
        check_secret_name(name)?;
        let pid = self.profile_id(profile)?;
        let row = self
            .store
            .find_entry(&self.entry_index(&pid, name))?
            .ok_or_else(|| CoreError::SecretNotFound(name.to_string(), profile.to_string()))?;
        let e = self.decrypt_entry(&pid, &row.id, &row.ct)?;
        if e.name != name {
            return Err(CoreError::Integrity("entry index does not match its name"));
        }
        Ok(e)
    }

    /// All secrets of a profile, sorted by name.
    pub fn entries(&self, profile: &str) -> Result<Vec<Entry>> {
        let pid = self.profile_id(profile)?;
        let mut out = self
            .store
            .list_entries(&pid)?
            .iter()
            .map(|r| self.decrypt_entry(&pid, &r.id, &r.ct))
            .collect::<Result<Vec<_>>>()?;
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Names and dates of the secrets of a profile, sorted by name.
    pub fn list(&self, profile: &str) -> Result<Vec<EntryInfo>> {
        Ok(self
            .entries(profile)?
            .into_iter()
            .map(|e| EntryInfo { name: e.name.clone(), created: e.created, updated: e.updated })
            .collect())
    }

    /// Delete a secret.
    pub fn remove(&mut self, profile: &str, name: &str) -> Result<()> {
        check_secret_name(name)?;
        let pid = self.profile_id(profile)?;
        let idx = self.entry_index(&pid, name);
        let removed = self.write(|s| Ok(s.delete_entry(&idx)?))?;
        if !removed {
            return Err(CoreError::SecretNotFound(name.to_string(), profile.to_string()));
        }
        Ok(())
    }

    // ---- keys -------------------------------------------------------------

    /// Change the master password (and optionally the KDF cost). Only the
    /// 32-byte DEK is re-encrypted; entries are untouched.
    ///
    /// The caller chooses `kdf`; the CLI enforces the creation floor
    /// ([`KdfParams::validate_for_creation`]).
    pub fn change_password(&mut self, new_password: &[u8], kdf: KdfParams) -> Result<()> {
        kdf.validate_stored()?;
        let header = self.header.rekeyed(kdf);
        let kek = derive_kek(new_password, &header.salt, &header.kdf)?;
        let wrapped = wrap_dek(&kek, &header, &self.dek)?;
        let bytes = header.to_bytes();
        self.write(|s| Ok(s.set_keys(&bytes, &wrapped)?))?;
        self.header = header;
        Ok(())
    }

    /// Rotate the data key: draw a new DEK, re-encrypt and re-index every
    /// profile, entry and audit event, and wrap the new DEK under
    /// `password`. Afterwards, old copies of the vault together with old
    /// passwords or recovery keys can no longer decrypt anything written
    /// from now on. The recovery key is removed (create a new one).
    pub fn rotate_data_key(&mut self, password: &[u8], kdf: KdfParams) -> Result<()> {
        if self.rollback_pending() {
            return Err(CoreError::Rollback);
        }
        kdf.validate_stored()?;
        let new_dek = SecretKey::random();
        let new_header = self.header.rekeyed(kdf);
        let new_keys = Subkeys::derive(&new_dek, &new_header.vault_id);
        let kek = derive_kek(password, &new_header.salt, &new_header.kdf)?;
        let wrapped = wrap_dek(&kek, &new_header, &new_dek)?;
        let vault_id = self.header.vault_id;
        let generation = self.store.tx(|s| -> Result<u64> {
            let before = verify_state(&self.keys, s, &vault_id)?;
            for p in s.list_profiles()? {
                let pid = to_id(&p.id)?;
                let pname = self.decrypt_profile_name(&p.id, &p.ct)?;
                let pct = seal(new_header.aead_id, &new_keys.enc, &new_header.profile_aad(&pid), pname.as_bytes())?;
                s.rekey_profile(&pid, &new_keys.name_index(PROFILE_NS, &pname), &pct)?;
                for e in s.list_entries(&pid)? {
                    let eid = to_id(&e.id)?;
                    let old = self.decrypt_entry(&pid, &e.id, &e.ct)?;
                    let plain =
                        EntryPlain { n: old.name.clone(), v: old.value.to_string(), c: old.created, u: old.updated };
                    let ct = encrypt_entry(&new_keys, &new_header, &pid, &eid, &plain)?;
                    s.rekey_entry(&eid, &new_keys.name_index(&pid, &old.name), &ct)?;
                }
            }
            for a in s.list_audit_all()? {
                let aid = to_id(&a.id)?;
                let plain = open(self.header.aead_id, &self.keys.audit, &self.header.audit_aad(&aid), &a.ct)?;
                let ct = seal(new_header.aead_id, &new_keys.audit, &new_header.audit_aad(&aid), &plain)?;
                s.rekey_audit(&aid, &ct)?;
            }
            s.set_keys(&new_header.to_bytes(), &wrapped)?;
            s.set_recovery(None)?;
            let next = before.generation + 1;
            let after = s.meta()?;
            let mac = state_mac(&new_keys, s, &after, &vault_id, next)?;
            s.set_generation(next, &mac)?;
            Ok(next)
        })?;
        self.dek = new_dek;
        self.keys = new_keys;
        self.header = new_header;
        self.record_generation(generation);
        Ok(())
    }

    /// Create (or replace) the recovery key. Returns its printable form,
    /// shown once to the user.
    pub fn create_recovery(&mut self) -> Result<Zeroizing<String>> {
        let secret = SecretKey::random();
        let wrapped = recovery::wrap(&secret, &self.header, &self.dek)?;
        self.write(|s| Ok(s.set_recovery(Some(&wrapped))?))?;
        Ok(recovery::encode(&secret))
    }

    /// Remove the recovery key.
    pub fn remove_recovery(&mut self) -> Result<()> {
        self.write(|s| Ok(s.set_recovery(None)?))
    }

    /// Whether a recovery key is configured.
    pub fn has_recovery(&self) -> Result<bool> {
        Ok(self.store.meta()?.wrapped_dek_recovery.is_some())
    }

    /// Unlock with the recovery key and set a new master password.
    pub fn recover(path: &Path, recovery_key: &str, new_password: &[u8], kdf: KdfParams) -> Result<Vault> {
        let store = Store::open(path)?;
        let meta = store.meta()?;
        let header = Header::parse(&meta.header)?;
        let wrapped = meta.wrapped_dek_recovery.ok_or(CoreError::NoRecovery)?;
        let secret = recovery::decode(recovery_key).map_err(|_| CoreError::WrongPassword)?;
        let dek = recovery::unwrap(&secret, &header, &wrapped).map_err(|_| CoreError::WrongPassword)?;
        drop(store);
        let mut v = Self::open_with_dek(path, dek)?;
        v.change_password(new_password, kdf)?;
        Ok(v)
    }

    // ---- audit ------------------------------------------------------------

    /// Record an audit event (names only, never values).
    pub fn audit(&self, action: &str, profile: Option<&str>, names: &[&str], detail: Option<&str>) -> Result<()> {
        let ev = AuditEvent {
            ts: now(),
            action: action.to_string(),
            profile: profile.map(str::to_string),
            names: names.iter().map(|s| s.to_string()).collect(),
            detail: detail.map(str::to_string),
        };
        let id: [u8; 16] = random_array();
        let json = serde_json::to_vec(&ev).map_err(|_| CoreError::Invalid("serialization".into()))?;
        let ct = seal(self.header.aead_id, &self.keys.audit, &self.header.audit_aad(&id), &json)?;
        self.write(|s| Ok(s.append_audit(&id, &ct, AUDIT_KEEP)?))
    }

    /// Most recent audit events, newest first.
    pub fn audit_log(&self, limit: u32) -> Result<Vec<AuditEvent>> {
        self.store
            .list_audit(limit)?
            .iter()
            .map(|r| {
                let id = to_id(&r.id)?;
                let plain = open(self.header.aead_id, &self.keys.audit, &self.header.audit_aad(&id), &r.ct)?;
                serde_json::from_slice(&plain).map_err(|_| CoreError::Integrity("audit event is malformed"))
            })
            .collect()
    }

    // ---- maintenance ------------------------------------------------------

    /// Copy a vault file without unlocking it (the copy stays encrypted).
    pub fn backup_file(path: &Path, dest: &Path) -> Result<()> {
        Ok(Store::open(path)?.backup_to(dest)?)
    }

    /// Write an encrypted copy of the vault to `dest`.
    pub fn backup(&self, dest: &Path) -> Result<()> {
        Ok(self.store.backup_to(dest)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> KdfParams {
        KdfParams { m_kib: 64, t: 1, p: 1 }
    }

    /// Tests run in parallel threads of one process: set the state dir once
    /// (files inside are keyed by vault id, so tests do not collide).
    fn setup() -> (tempfile::TempDir, PathBuf) {
        static STATE: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
        let state = STATE.get_or_init(|| tempfile::tempdir().unwrap());
        if std::env::var_os("SV_STATE_DIR").as_deref() != Some(state.path().as_os_str()) {
            std::env::set_var("SV_STATE_DIR", state.path());
        }
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("vault.db");
        (dir, p)
    }

    fn new_vault(p: &Path) -> Vault {
        Vault::create(p, b"pw", fast()).unwrap()
    }

    #[test]
    fn full_cycle() {
        let (_d, p) = setup();
        let mut v = new_vault(&p);
        assert_eq!(v.set("default", "API_KEY", "s3cr3t").unwrap(), SetOutcome::Created);
        assert_eq!(v.set("default", "API_KEY", "n3w").unwrap(), SetOutcome::Updated);
        v.set("default", "DB_URL", "postgres://x").unwrap();
        drop(v);

        let v = Vault::open_with_password(&p, b"pw").unwrap();
        let e = v.get("default", "API_KEY").unwrap();
        assert_eq!(&*e.value, "n3w");
        assert!(e.created <= e.updated);
        let names: Vec<_> = v.list("default").unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, vec!["API_KEY", "DB_URL"]);
        assert!(matches!(v.get("default", "NOPE"), Err(CoreError::SecretNotFound(..))));
    }

    #[test]
    fn wrong_password() {
        let (_d, p) = setup();
        new_vault(&p);
        assert!(matches!(Vault::open_with_password(&p, b"nope"), Err(CoreError::WrongPassword)));
    }

    #[test]
    fn wrong_dek_rejected() {
        let (_d, p) = setup();
        new_vault(&p);
        assert!(matches!(Vault::open_with_dek(&p, SecretKey::random()), Err(CoreError::Integrity(_))));
    }

    #[test]
    fn profiles_are_isolated() {
        let (_d, p) = setup();
        let mut v = new_vault(&p);
        v.create_profile("app-prod").unwrap();
        assert!(matches!(v.create_profile("app-prod"), Err(CoreError::ProfileExists(_))));
        v.set("default", "K", "dev").unwrap();
        v.set("app-prod", "K", "prod").unwrap();
        assert_eq!(&*v.get("default", "K").unwrap().value, "dev");
        assert_eq!(&*v.get("app-prod", "K").unwrap().value, "prod");
        assert_eq!(v.list_profiles().unwrap(), vec!["app-prod", "default"]);
        assert_eq!(v.delete_profile("app-prod").unwrap(), 1);
        assert!(v.delete_profile("default").is_err());
        assert!(matches!(v.get("app-prod", "K"), Err(CoreError::ProfileNotFound(_))));
    }

    #[test]
    fn remove() {
        let (_d, p) = setup();
        let mut v = new_vault(&p);
        v.set("default", "K", "v").unwrap();
        v.remove("default", "K").unwrap();
        assert!(matches!(v.remove("default", "K"), Err(CoreError::SecretNotFound(..))));
    }

    #[test]
    fn password_change_keeps_data_and_recovery() {
        let (_d, p) = setup();
        let mut v = new_vault(&p);
        v.set("default", "K", "v").unwrap();
        let rk = v.create_recovery().unwrap();
        let strong = KdfParams { m_kib: sv_crypto::kdf::MIN_CREATE_M_KIB, t: 2, p: 1 };
        v.change_password(b"new-pw", strong).unwrap();
        drop(v);
        assert!(Vault::open_with_password(&p, b"pw").is_err());
        let v = Vault::open_with_password(&p, b"new-pw").unwrap();
        assert_eq!(&*v.get("default", "K").unwrap().value, "v");
        drop(v);

        let v = Vault::recover(&p, &rk, b"third-pw", strong).unwrap();
        assert_eq!(&*v.get("default", "K").unwrap().value, "v");
        drop(v);
        assert!(Vault::open_with_password(&p, b"third-pw").is_ok());
        assert!(matches!(Vault::recover(&p, "SVRK-AAAA", b"x", strong), Err(CoreError::WrongPassword)));
    }

    #[test]
    fn audit_log_records_names_not_values() {
        let (_d, p) = setup();
        let v = new_vault(&p);
        v.audit("get", Some("default"), &["API_KEY"], None).unwrap();
        let log = v.audit_log(10).unwrap();
        assert_eq!(log[0].action, "get");
        assert_eq!(log[0].names, vec!["API_KEY"]);
    }

    #[test]
    fn generation_increments_and_rollback_is_detected() {
        let (d, p) = setup();
        let mut v = new_vault(&p);
        let g0 = v.generation().unwrap();
        v.set("default", "A", "1").unwrap();
        let old = d.path().join("old.db");
        v.backup(&old).unwrap();
        v.set("default", "B", "2").unwrap();
        assert!(v.generation().unwrap() >= g0 + 2);
        drop(v);
        // Replace the vault with the older copy.
        std::fs::copy(&old, &p).unwrap();
        let v = Vault::open_with_password(&p, b"pw").unwrap();
        assert!(matches!(v.warnings(), [OpenWarning::Rollback { .. }]));
    }

    #[test]
    fn secret_names_are_not_stored_in_clear() {
        let (_d, p) = setup();
        let mut v = new_vault(&p);
        v.create_profile("acme-prod").unwrap();
        v.set("acme-prod", "STRIPE_LIVE_KEY", "sk_live_abcdef123456").unwrap();
        drop(v);
        let raw = std::fs::read(&p).unwrap();
        for needle in [&b"STRIPE_LIVE_KEY"[..], b"sk_live_abcdef123456", b"acme-prod"] {
            assert!(!raw.windows(needle.len()).any(|w| w == needle), "{:?} leaked", String::from_utf8_lossy(needle));
        }
    }

    #[test]
    fn swapped_ciphertexts_are_rejected() {
        let (_d, p) = setup();
        let mut v = new_vault(&p);
        v.set("default", "A", "value-a").unwrap();
        v.set("default", "B", "value-b").unwrap();
        drop(v);
        // An attacker with write access swaps the two ciphertexts, hoping a
        // program asking for A receives B's value.
        let c = rusqlite::Connection::open(&p).unwrap();
        let cts: Vec<(Vec<u8>, Vec<u8>)> = c
            .prepare("SELECT id, ct FROM entries")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        c.execute("UPDATE entries SET ct = ?1 WHERE id = ?2", rusqlite::params![cts[1].1, cts[0].0]).unwrap();
        c.execute("UPDATE entries SET ct = ?1 WHERE id = ?2", rusqlite::params![cts[0].1, cts[1].0]).unwrap();
        drop(c);
        // Caught at open by the state MAC; the per-entry AAD would catch it too.
        assert!(matches!(Vault::open_with_password(&p, b"pw"), Err(CoreError::Integrity(_))));
    }

    #[test]
    fn weakened_header_is_rejected() {
        let (_d, p) = setup();
        new_vault(&p);
        let c = rusqlite::Connection::open(&p).unwrap();
        let mut h: Vec<u8> = c.query_row("SELECT header FROM meta", [], |r| r.get(0)).unwrap();
        h[30] ^= 1; // flip a bit of the pass count
        c.execute("UPDATE meta SET header = ?1", [h]).unwrap();
        drop(c);
        assert!(Vault::open_with_password(&p, b"pw").is_err());
    }

    #[test]
    fn tampered_generation_is_rejected() {
        let (_d, p) = setup();
        new_vault(&p);
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute("UPDATE meta SET generation = generation + 5", []).unwrap();
        drop(c);
        assert!(matches!(Vault::open_with_password(&p, b"pw"), Err(CoreError::Integrity(_))));
    }

    fn raw(p: &Path) -> rusqlite::Connection {
        rusqlite::Connection::open(p).unwrap()
    }

    #[test]
    fn restoring_an_old_row_is_detected() {
        let (d, p) = setup();
        let mut v = new_vault(&p);
        v.set("default", "TOKEN", "old").unwrap();
        let old = d.path().join("old.db");
        v.backup(&old).unwrap();
        v.set("default", "TOKEN", "new").unwrap();
        drop(v);
        let old_ct: Vec<u8> = raw(&old).query_row("SELECT ct FROM entries", [], |r| r.get(0)).unwrap();
        raw(&p).execute("UPDATE entries SET ct = ?1", [old_ct]).unwrap();
        assert!(matches!(Vault::open_with_password(&p, b"pw"), Err(CoreError::Integrity(_))));
    }

    #[test]
    fn restoring_a_removed_recovery_key_is_detected() {
        let (d, p) = setup();
        let mut v = new_vault(&p);
        v.create_recovery().unwrap();
        let old = d.path().join("old.db");
        v.backup(&old).unwrap();
        v.remove_recovery().unwrap();
        drop(v);
        let w: Vec<u8> = raw(&old).query_row("SELECT wrapped_dek_recovery FROM meta", [], |r| r.get(0)).unwrap();
        raw(&p).execute("UPDATE meta SET wrapped_dek_recovery = ?1", [w]).unwrap();
        assert!(matches!(Vault::open_with_password(&p, b"pw"), Err(CoreError::Integrity(_))));
    }

    #[test]
    fn deleting_an_audit_row_is_detected() {
        let (_d, p) = setup();
        let v = new_vault(&p);
        v.audit("get", None, &["A"], None).unwrap();
        drop(v);
        raw(&p).execute("DELETE FROM audit", []).unwrap();
        assert!(Vault::open_with_password(&p, b"pw").is_err());
    }

    #[test]
    fn rollback_stays_flagged_and_blocks_writes() {
        let (d, p) = setup();
        let mut v = new_vault(&p);
        v.set("default", "A", "1").unwrap();
        let old = d.path().join("old.db");
        v.backup(&old).unwrap();
        v.set("default", "A", "2").unwrap();
        drop(v);
        std::fs::copy(&old, &p).unwrap();
        for _ in 0..2 {
            let mut v = Vault::open_with_password(&p, b"pw").unwrap();
            assert!(v.rollback_pending());
            assert!(matches!(v.set("default", "B", "x"), Err(CoreError::Rollback)));
        }
        let mut v = Vault::open_with_password(&p, b"pw").unwrap();
        v.accept_current_generation().unwrap();
        v.set("default", "B", "x").unwrap();
        drop(v);
        assert!(!Vault::open_with_password(&p, b"pw").unwrap().rollback_pending());
    }

    #[test]
    fn rotation_reencrypts_everything_and_drops_old_keys() {
        let (_d, p) = setup();
        let mut v = new_vault(&p);
        v.create_profile("prod").unwrap();
        v.set("default", "A", "1").unwrap();
        v.set("prod", "B", "2").unwrap();
        v.audit("get", Some("default"), &["A"], None).unwrap();
        v.create_recovery().unwrap();
        let old_dek = v.dek().clone();
        v.rotate_data_key(b"pw2", fast()).unwrap();
        assert!(!v.has_recovery().unwrap());
        assert_ne!(v.dek().expose(), old_dek.expose());
        drop(v);
        assert!(Vault::open_with_dek(&p, old_dek).is_err());
        let v = Vault::open_with_password(&p, b"pw2").unwrap();
        assert_eq!(&*v.get("default", "A").unwrap().value, "1");
        assert_eq!(&*v.get("prod", "B").unwrap().value, "2");
        assert_eq!(v.audit_log(10).unwrap()[0].action, "get");
        assert_eq!(v.list_profiles().unwrap(), vec!["default", "prod"]);
    }
}
