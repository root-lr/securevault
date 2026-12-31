//! SQLite storage for SecureVault.
//!
//! This layer never sees a plaintext name or value: it stores opaque blobs
//! (ciphertexts, HMAC indexes, random ids) handed to it by `sv-core`.

#![forbid(unsafe_code)]

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::path::{Path, PathBuf};

/// Storage errors.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// A vault already exists at this path.
    #[error("a vault already exists at {0}")]
    AlreadyExists(PathBuf),
    /// No vault at this path.
    #[error("no vault found at {0}")]
    NotFound(PathBuf),
    /// The file is not a SecureVault database or its schema is unknown.
    #[error("not a SecureVault database, or unsupported schema version {0}")]
    BadSchema(i64),
    /// The metadata row is missing.
    #[error("vault metadata missing or corrupted")]
    MissingMeta,
    /// A unique index collided (the name already exists).
    #[error("an item with this name already exists")]
    Duplicate,
    /// Underlying SQLite error.
    #[error("storage error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Filesystem error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, StoreError>;

/// Current schema version, stored in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = r#"
CREATE TABLE meta (
    id                    INTEGER PRIMARY KEY CHECK (id = 1),
    header                BLOB NOT NULL,
    wrapped_dek           BLOB NOT NULL,
    wrapped_dek_recovery  BLOB,
    generation            INTEGER NOT NULL,
    generation_mac        BLOB NOT NULL
);
CREATE TABLE profiles (
    id        BLOB PRIMARY KEY,
    name_idx  BLOB NOT NULL UNIQUE,
    name_ct   BLOB NOT NULL
);
CREATE TABLE entries (
    id          BLOB PRIMARY KEY,
    profile_id  BLOB NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    name_idx    BLOB NOT NULL UNIQUE,
    ct          BLOB NOT NULL
);
CREATE INDEX entries_profile ON entries(profile_id);
CREATE TABLE audit (
    id   BLOB PRIMARY KEY,
    seq  INTEGER NOT NULL,
    ct   BLOB NOT NULL
);
CREATE INDEX audit_seq ON audit(seq);
"#;

/// The metadata row.
#[derive(Debug, Clone)]
pub struct MetaRow {
    /// Serialized `sv_crypto::Header`.
    pub header: Vec<u8>,
    /// DEK wrapped under the password-derived KEK.
    pub wrapped_dek: Vec<u8>,
    /// DEK wrapped under the recovery key, if one was created.
    pub wrapped_dek_recovery: Option<Vec<u8>>,
    /// Write counter (rollback detection).
    pub generation: u64,
    /// MAC over the generation counter.
    pub generation_mac: Vec<u8>,
}

/// A stored row holding an id and a ciphertext.
#[derive(Debug, Clone)]
pub struct Row {
    /// Random 16-byte id.
    pub id: Vec<u8>,
    /// Ciphertext blob.
    pub ct: Vec<u8>,
}

/// An open vault database.
pub struct Store {
    conn: Connection,
    path: PathBuf,
}

fn configure(conn: &Connection) -> Result<()> {
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    // Overwrite deleted content instead of leaving it in free pages.
    conn.pragma_update(None, "secure_delete", "ON")?;
    // Rollback journal (deleted after each commit) rather than a WAL that
    // keeps old pages around.
    conn.pragma_update(None, "journal_mode", "DELETE")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    // Treat the schema as untrusted input: no functions with side effects
    // from views/triggers, and SQLite's defensive mode (no writable_schema).
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    Ok(())
}

type SchemaObject = (String, String, Option<String>);

fn schema_objects(conn: &Connection) -> Result<Vec<SchemaObject>> {
    let mut st = conn.prepare("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Refuse a database whose schema differs from ours in any way: an added
/// trigger or view could silently alter or undo writes.
fn check_schema(conn: &Connection) -> Result<()> {
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(SCHEMA)?;
    if schema_objects(conn)? != schema_objects(&reference)? {
        return Err(StoreError::BadSchema(SCHEMA_VERSION));
    }
    Ok(())
}

#[cfg(unix)]
fn create_private_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() && !dir.exists() {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
    }
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn create_private_file(path: &Path) -> Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    Ok(())
}

impl Store {
    /// Create a new, empty vault database and write its metadata row.
    pub fn create(path: &Path, meta: &MetaRow) -> Result<Store> {
        if path.exists() {
            return Err(StoreError::AlreadyExists(path.to_path_buf()));
        }
        create_private_file(path)?;
        let result = (|| {
            let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            configure(&conn)?;
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.execute(
                "INSERT INTO meta (id, header, wrapped_dek, wrapped_dek_recovery, generation, generation_mac)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5)",
                params![
                    meta.header,
                    meta.wrapped_dek,
                    meta.wrapped_dek_recovery,
                    meta.generation as i64,
                    meta.generation_mac
                ],
            )?;
            tx.commit()?;
            Ok(Store { conn, path: path.to_path_buf() })
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(path);
        }
        result
    }

    /// Open an existing vault database.
    pub fn open(path: &Path) -> Result<Store> {
        if !path.exists() {
            return Err(StoreError::NotFound(path.to_path_buf()));
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&conn)?;
        let v: i64 =
            conn.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(|_| StoreError::BadSchema(-1))?;
        if v != SCHEMA_VERSION {
            return Err(StoreError::BadSchema(v));
        }
        check_schema(&conn)?;
        Ok(Store { conn, path: path.to_path_buf() })
    }

    /// Path of the database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Run `f` inside one `BEGIN IMMEDIATE` transaction: the write lock is
    /// taken up front, so two `sv` processes cannot interleave a
    /// read-modify-write of the generation counter. Either everything
    /// commits or nothing does.
    pub fn tx<T, E: From<StoreError>>(
        &self,
        f: impl FnOnce(&Store) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        self.conn.execute_batch("BEGIN IMMEDIATE").map_err(StoreError::from)?;
        match f(self) {
            Ok(v) => {
                if let Err(e) = self.conn.execute_batch("COMMIT") {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    return Err(StoreError::from(e).into());
                }
                Ok(v)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    // ---- meta -------------------------------------------------------------

    /// Read the metadata row.
    pub fn meta(&self) -> Result<MetaRow> {
        self.conn
            .query_row(
                "SELECT header, wrapped_dek, wrapped_dek_recovery, generation, generation_mac FROM meta WHERE id = 1",
                [],
                |r| {
                    Ok(MetaRow {
                        header: r.get(0)?,
                        wrapped_dek: r.get(1)?,
                        wrapped_dek_recovery: r.get(2)?,
                        generation: r.get::<_, i64>(3)? as u64,
                        generation_mac: r.get(4)?,
                    })
                },
            )
            .optional()?
            .ok_or(StoreError::MissingMeta)
    }

    /// Replace header and password-wrapped DEK (password change, KDF upgrade).
    pub fn set_keys(&self, header: &[u8], wrapped_dek: &[u8]) -> Result<()> {
        self.conn
            .execute("UPDATE meta SET header = ?1, wrapped_dek = ?2 WHERE id = 1", params![header, wrapped_dek])?;
        Ok(())
    }

    /// Set or clear the recovery-wrapped DEK.
    pub fn set_recovery(&self, wrapped: Option<&[u8]>) -> Result<()> {
        self.conn.execute("UPDATE meta SET wrapped_dek_recovery = ?1 WHERE id = 1", params![wrapped])?;
        Ok(())
    }

    /// Store a new generation counter and its MAC.
    pub fn set_generation(&self, generation: u64, mac: &[u8]) -> Result<()> {
        self.conn.execute(
            "UPDATE meta SET generation = ?1, generation_mac = ?2 WHERE id = 1",
            params![generation as i64, mac],
        )?;
        Ok(())
    }

    // ---- profiles ---------------------------------------------------------

    /// Insert a profile.
    pub fn insert_profile(&self, id: &[u8], name_idx: &[u8], name_ct: &[u8]) -> Result<()> {
        self.conn
            .execute("INSERT INTO profiles (id, name_idx, name_ct) VALUES (?1, ?2, ?3)", params![id, name_idx, name_ct])
            .map_err(map_unique)?;
        Ok(())
    }

    /// Find a profile id by name index.
    pub fn find_profile(&self, name_idx: &[u8]) -> Result<Option<Row>> {
        Ok(self
            .conn
            .query_row("SELECT id, name_ct FROM profiles WHERE name_idx = ?1", params![name_idx], |r| {
                Ok(Row { id: r.get(0)?, ct: r.get(1)? })
            })
            .optional()?)
    }

    /// All profiles (id, encrypted name).
    pub fn list_profiles(&self) -> Result<Vec<Row>> {
        let mut st = self.conn.prepare("SELECT id, name_ct FROM profiles")?;
        let rows = st.query_map([], |r| Ok(Row { id: r.get(0)?, ct: r.get(1)? }))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Delete a profile and, by cascade, its entries.
    pub fn delete_profile(&self, id: &[u8]) -> Result<bool> {
        Ok(self.conn.execute("DELETE FROM profiles WHERE id = ?1", params![id])? > 0)
    }

    // ---- entries ----------------------------------------------------------

    /// Find an entry by its name index.
    pub fn find_entry(&self, name_idx: &[u8]) -> Result<Option<Row>> {
        Ok(self
            .conn
            .query_row("SELECT id, ct FROM entries WHERE name_idx = ?1", params![name_idx], |r| {
                Ok(Row { id: r.get(0)?, ct: r.get(1)? })
            })
            .optional()?)
    }

    /// Insert a new entry.
    pub fn insert_entry(&self, id: &[u8], profile_id: &[u8], name_idx: &[u8], ct: &[u8]) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO entries (id, profile_id, name_idx, ct) VALUES (?1, ?2, ?3, ?4)",
                params![id, profile_id, name_idx, ct],
            )
            .map_err(map_unique)?;
        Ok(())
    }

    /// Replace the ciphertext of an existing entry. Returns rows changed.
    pub fn update_entry(&self, id: &[u8], ct: &[u8]) -> Result<usize> {
        Ok(self.conn.execute("UPDATE entries SET ct = ?1 WHERE id = ?2", params![ct, id])?)
    }

    /// Replace index and ciphertext of an entry (key rotation).
    pub fn rekey_entry(&self, id: &[u8], name_idx: &[u8], ct: &[u8]) -> Result<()> {
        self.conn.execute("UPDATE entries SET name_idx = ?1, ct = ?2 WHERE id = ?3", params![name_idx, ct, id])?;
        Ok(())
    }

    /// Replace index and ciphertext of a profile (key rotation).
    pub fn rekey_profile(&self, id: &[u8], name_idx: &[u8], name_ct: &[u8]) -> Result<()> {
        self.conn
            .execute("UPDATE profiles SET name_idx = ?1, name_ct = ?2 WHERE id = ?3", params![name_idx, name_ct, id])?;
        Ok(())
    }

    /// Replace the ciphertext of an audit event (key rotation).
    pub fn rekey_audit(&self, id: &[u8], ct: &[u8]) -> Result<()> {
        self.conn.execute("UPDATE audit SET ct = ?1 WHERE id = ?2", params![ct, id])?;
        Ok(())
    }

    /// Every row of every table except `meta`, in a canonical order, for
    /// the whole-state MAC. Each row is `(table tag, fields)`.
    pub fn state_rows(&self) -> Result<Vec<(u8, Vec<Vec<u8>>)>> {
        let mut out = Vec::new();
        let mut st = self.conn.prepare("SELECT id, name_idx, name_ct FROM profiles ORDER BY id")?;
        for r in st.query_map([], |r| Ok(vec![r.get(0)?, r.get(1)?, r.get(2)?]))? {
            out.push((1u8, r?));
        }
        let mut st = self.conn.prepare("SELECT id, profile_id, name_idx, ct FROM entries ORDER BY id")?;
        for r in st.query_map([], |r| Ok(vec![r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]))? {
            out.push((2u8, r?));
        }
        let mut st = self.conn.prepare("SELECT id, seq, ct FROM audit ORDER BY id")?;
        for r in st.query_map([], |r| {
            let seq: i64 = r.get(1)?;
            Ok(vec![r.get(0)?, seq.to_be_bytes().to_vec(), r.get(2)?])
        })? {
            out.push((3u8, r?));
        }
        Ok(out)
    }

    /// All entries of a profile.
    pub fn list_entries(&self, profile_id: &[u8]) -> Result<Vec<Row>> {
        let mut st = self.conn.prepare("SELECT id, ct FROM entries WHERE profile_id = ?1")?;
        let rows = st.query_map(params![profile_id], |r| Ok(Row { id: r.get(0)?, ct: r.get(1)? }))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Delete an entry by name index. Returns whether a row was removed.
    pub fn delete_entry(&self, name_idx: &[u8]) -> Result<bool> {
        Ok(self.conn.execute("DELETE FROM entries WHERE name_idx = ?1", params![name_idx])? > 0)
    }

    // ---- audit ------------------------------------------------------------

    /// Append an audit event and keep at most `keep` events.
    pub fn append_audit(&self, id: &[u8], ct: &[u8], keep: u32) -> Result<()> {
        let next: i64 = self.conn.query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM audit", [], |r| r.get(0))?;
        self.conn.execute("INSERT INTO audit (id, seq, ct) VALUES (?1, ?2, ?3)", params![id, next, ct])?;
        self.conn.execute("DELETE FROM audit WHERE seq <= (SELECT MAX(seq) FROM audit) - ?1", params![keep as i64])?;
        Ok(())
    }

    /// All audit events (key rotation).
    pub fn list_audit_all(&self) -> Result<Vec<Row>> {
        self.list_audit(u32::MAX)
    }

    /// The most recent audit events, newest first.
    pub fn list_audit(&self, limit: u32) -> Result<Vec<Row>> {
        let mut st = self.conn.prepare("SELECT id, ct FROM audit ORDER BY seq DESC LIMIT ?1")?;
        let rows = st.query_map(params![i64::from(limit)], |r| Ok(Row { id: r.get(0)?, ct: r.get(1)? }))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    // ---- maintenance ------------------------------------------------------

    /// Write a consistent copy of the (still encrypted) database to `dest`.
    ///
    /// The copy is made inside a fresh private (0700) directory next to
    /// `dest`, then hard-linked into place: it is never readable by others,
    /// and an existing `dest` is never overwritten.
    pub fn backup_to(&self, dest: &Path) -> Result<()> {
        if dest.exists() {
            return Err(StoreError::AlreadyExists(dest.to_path_buf()));
        }
        let parent = match dest.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let nonce: u64 = self.conn.query_row("SELECT random()", [], |r| r.get::<_, i64>(0))? as u64;
        let tmp_dir = parent.join(format!(".sv-backup-{nonce:016x}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&tmp_dir)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&tmp_dir)?;
        let tmp = tmp_dir.join("vault.db");
        let result = (|| {
            let tmp_str =
                tmp.to_str().ok_or_else(|| StoreError::Io(std::io::Error::other("backup path must be valid UTF-8")))?;
            self.conn.execute("VACUUM INTO ?1", params![tmp_str])?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
            }
            std::fs::hard_link(&tmp, dest).map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    StoreError::AlreadyExists(dest.to_path_buf())
                } else {
                    StoreError::Io(e)
                }
            })
        })();
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_dir(&tmp_dir);
        result
    }
}

fn map_unique(e: rusqlite::Error) -> StoreError {
    if let rusqlite::Error::SqliteFailure(f, _) = &e {
        if f.code == rusqlite::ErrorCode::ConstraintViolation {
            return StoreError::Duplicate;
        }
    }
    StoreError::Sqlite(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> MetaRow {
        MetaRow {
            header: vec![1; 52],
            wrapped_dek: vec![2; 60],
            wrapped_dek_recovery: None,
            generation: 0,
            generation_mac: vec![3; 32],
        }
    }

    #[test]
    fn create_open_and_crud() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/vault.db");
        let s = Store::create(&path, &meta()).unwrap();
        assert!(matches!(Store::create(&path, &meta()), Err(StoreError::AlreadyExists(_))));
        s.insert_profile(b"p1", b"i1", b"c1").unwrap();
        assert!(matches!(s.insert_profile(b"p2", b"i1", b"c2"), Err(StoreError::Duplicate)));
        s.insert_entry(b"e1", b"p1", b"n1", b"ct1").unwrap();
        assert_eq!(s.update_entry(b"e1", b"ct2").unwrap(), 1);
        assert_eq!(s.update_entry(b"nope", b"ct2").unwrap(), 0);
        assert_eq!(s.find_entry(b"n1").unwrap().unwrap().ct, b"ct2");
        assert_eq!(s.list_entries(b"p1").unwrap().len(), 1);
        drop(s);

        let s = Store::open(&path).unwrap();
        assert_eq!(s.meta().unwrap().generation, 0);
        assert!(s.delete_profile(b"p1").unwrap());
        assert!(s.find_entry(b"n1").unwrap().is_none(), "cascade delete");
    }

    #[cfg(unix)]
    #[test]
    fn file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let s = Store::create(&path, &meta()).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let b = dir.path().join("backup.db");
        s.backup_to(&b).unwrap();
        assert_eq!(std::fs::metadata(&b).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(Store::open(&b).is_ok());
    }

    #[test]
    fn audit_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(&dir.path().join("v.db"), &meta()).unwrap();
        for i in 0u8..10 {
            s.append_audit(&[i], &[i], 3).unwrap();
        }
        let rows = s.list_audit(100).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].id, vec![9]);
    }

    #[test]
    fn rejects_foreign_db() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.db");
        Connection::open(&p).unwrap().execute_batch("CREATE TABLE t(x)").unwrap();
        assert!(matches!(Store::open(&p), Err(StoreError::BadSchema(0))));
    }

    #[test]
    fn tx_rolls_back_on_error() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(&dir.path().join("v.db"), &meta()).unwrap();
        s.insert_profile(b"p1", b"i1", b"c1").unwrap();
        let r: Result<()> = s.tx(|s| -> Result<()> {
            s.insert_entry(b"e1", b"p1", b"n1", b"x")?;
            s.insert_entry(b"e2", b"p1", b"n1", b"y")?; // duplicate -> error
            Ok(())
        });
        assert!(r.is_err());
        assert!(s.find_entry(b"n1").unwrap().is_none());
    }

    #[test]
    fn rejects_added_trigger() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.db");
        drop(Store::create(&p, &meta()).unwrap());
        Connection::open(&p)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER t AFTER UPDATE ON meta BEGIN UPDATE meta SET wrapped_dek_recovery = x'00'; END;",
            )
            .unwrap();
        assert!(matches!(Store::open(&p), Err(StoreError::BadSchema(_))));
    }

    #[test]
    fn state_rows_cover_all_tables() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(&dir.path().join("v.db"), &meta()).unwrap();
        s.insert_profile(b"p", b"i", b"c").unwrap();
        s.insert_entry(b"e", b"p", b"n", b"x").unwrap();
        s.append_audit(b"a", b"y", 10).unwrap();
        let tags: Vec<u8> = s.state_rows().unwrap().iter().map(|r| r.0).collect();
        assert_eq!(tags, vec![1, 2, 3]);
    }
}
