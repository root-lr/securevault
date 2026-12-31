//! Fixed-size, versioned vault header.
//!
//! ```text
//! offset size field
//!      0    4 magic            "SVLT"
//!      4    2 format_version   u16 big-endian (= 1)
//!      6   16 vault_id         random
//!     22    1 kdf_id           1 = Argon2id v1.3
//!     23    4 m_kib            u32 BE
//!     27    4 t                u32 BE
//!     31    4 p                u32 BE
//!     35   16 salt             random, regenerated on password change
//!     51    1 aead_id          1 = AES-256-GCM
//! total 52 bytes
//! ```
//!
//! The whole header is the associated data of the wrapped DEK, so none of
//! these fields can be changed without the password.

use crate::aead::AeadId;
use crate::error::CryptoError;
use crate::kdf::KdfParams;
use crate::keys::random_array;
use crate::FORMAT_VERSION;

/// File magic.
pub const MAGIC: [u8; 4] = *b"SVLT";
/// Serialized header length.
pub const HEADER_LEN: usize = 52;

const KDF_ARGON2ID: u8 = 1;

/// Parsed vault header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// On-disk format version.
    pub format_version: u16,
    /// Random identifier of this vault.
    pub vault_id: [u8; 16],
    /// Argon2id parameters.
    pub kdf: KdfParams,
    /// Argon2id salt.
    pub salt: [u8; 16],
    /// AEAD algorithm for every ciphertext in the vault.
    pub aead_id: AeadId,
}

impl Header {
    /// A header for a brand-new vault with fresh random id and salt.
    pub fn new(kdf: KdfParams) -> Self {
        Header {
            format_version: FORMAT_VERSION,
            vault_id: random_array(),
            kdf,
            salt: random_array(),
            aead_id: AeadId::Aes256Gcm,
        }
    }

    /// Same vault, new password: fresh salt and possibly new KDF cost.
    pub fn rekeyed(&self, kdf: KdfParams) -> Self {
        Header { salt: random_array(), kdf, ..self.clone() }
    }

    /// Serialize to the fixed 52-byte layout.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(&MAGIC);
        b[4..6].copy_from_slice(&self.format_version.to_be_bytes());
        b[6..22].copy_from_slice(&self.vault_id);
        b[22] = KDF_ARGON2ID;
        b[23..27].copy_from_slice(&self.kdf.m_kib.to_be_bytes());
        b[27..31].copy_from_slice(&self.kdf.t.to_be_bytes());
        b[31..35].copy_from_slice(&self.kdf.p.to_be_bytes());
        b[35..51].copy_from_slice(&self.salt);
        b[51] = self.aead_id as u8;
        b
    }

    /// Parse and validate. Rejects unknown versions and algorithms, and KDF
    /// parameters outside the structural bounds.
    pub fn parse(b: &[u8]) -> Result<Self, CryptoError> {
        if b.len() != HEADER_LEN {
            return Err(CryptoError::InvalidHeader("wrong length"));
        }
        if b[0..4] != MAGIC {
            return Err(CryptoError::InvalidHeader("not a SecureVault file"));
        }
        let format_version = u16::from_be_bytes([b[4], b[5]]);
        if format_version != FORMAT_VERSION {
            return Err(CryptoError::InvalidHeader("unsupported format version"));
        }
        if b[22] != KDF_ARGON2ID {
            return Err(CryptoError::InvalidHeader("unsupported KDF"));
        }
        let u32_at = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let kdf = KdfParams { m_kib: u32_at(23), t: u32_at(27), p: u32_at(31) };
        kdf.validate_stored()?;
        let mut vault_id = [0u8; 16];
        vault_id.copy_from_slice(&b[6..22]);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&b[35..51]);
        let aead_id = AeadId::from_u8(b[51])?;
        Ok(Header { format_version, vault_id, kdf, salt, aead_id })
    }

    /// Associated data for the password-wrapped DEK: the full header.
    pub fn dek_wrap_aad(&self) -> Vec<u8> {
        let mut aad = b"securevault/v1/dek-wrap".to_vec();
        aad.extend_from_slice(&self.to_bytes());
        aad
    }

    /// Associated data for the recovery-wrapped DEK. Excludes salt and KDF
    /// parameters, which change with every password change, so the recovery
    /// key keeps working after `sv passwd`.
    pub fn recovery_wrap_aad(&self) -> Vec<u8> {
        let mut aad = b"securevault/v1/recovery-wrap".to_vec();
        aad.extend_from_slice(&MAGIC);
        aad.extend_from_slice(&self.format_version.to_be_bytes());
        aad.extend_from_slice(&self.vault_id);
        aad.push(self.aead_id as u8);
        aad
    }

    /// Associated data binding an entry ciphertext to its vault, profile and row.
    pub fn entry_aad(&self, profile_id: &[u8; 16], entry_id: &[u8; 16]) -> Vec<u8> {
        self.scoped_aad(b"entry", profile_id, entry_id)
    }

    /// Associated data binding a profile name ciphertext to its vault and row.
    pub fn profile_aad(&self, profile_id: &[u8; 16]) -> Vec<u8> {
        self.scoped_aad(b"profile", profile_id, &[0u8; 16])
    }

    /// Associated data binding an audit event to its vault and row.
    pub fn audit_aad(&self, event_id: &[u8; 16]) -> Vec<u8> {
        self.scoped_aad(b"audit", &[0u8; 16], event_id)
    }

    fn scoped_aad(&self, kind: &[u8], a: &[u8; 16], b: &[u8; 16]) -> Vec<u8> {
        let mut aad = b"securevault/v1/".to_vec();
        aad.extend_from_slice(kind);
        aad.push(0);
        aad.extend_from_slice(&self.format_version.to_be_bytes());
        aad.extend_from_slice(&self.vault_id);
        aad.extend_from_slice(a);
        aad.extend_from_slice(b);
        aad
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn roundtrip() {
        let h = Header::new(KdfParams::default());
        assert_eq!(Header::parse(&h.to_bytes()).unwrap(), h);
    }

    #[test]
    fn rejects_bad_magic_version_alg() {
        let h = Header::new(KdfParams::default()).to_bytes();
        let mut b = h;
        b[0] = b'X';
        assert!(Header::parse(&b).is_err());
        let mut b = h;
        b[5] = 2;
        assert!(Header::parse(&b).is_err());
        let mut b = h;
        b[22] = 9;
        assert!(Header::parse(&b).is_err());
        let mut b = h;
        b[51] = 9;
        assert!(Header::parse(&b).is_err());
        assert!(Header::parse(&h[..51]).is_err());
    }

    #[test]
    fn rejects_absurd_kdf_cost() {
        let mut b = Header::new(KdfParams::default()).to_bytes();
        b[23..27].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(Header::parse(&b).is_err());
    }

    #[test]
    fn rekey_keeps_identity() {
        let h = Header::new(KdfParams::default());
        let r = h.rekeyed(KdfParams { m_kib: 128 * 1024, t: 4, p: 4 });
        assert_eq!(h.vault_id, r.vault_id);
        assert_ne!(h.salt, r.salt);
        assert_eq!(h.recovery_wrap_aad(), r.recovery_wrap_aad());
        assert_ne!(h.dek_wrap_aad(), r.dek_wrap_aad());
    }

    #[test]
    fn aad_scopes_differ() {
        let h = Header::new(KdfParams::default());
        let p = [1u8; 16];
        let e = [2u8; 16];
        assert_ne!(h.entry_aad(&p, &e), h.entry_aad(&e, &p));
        assert_ne!(h.entry_aad(&p, &[0; 16]), h.profile_aad(&p));
    }

    proptest! {
        /// The parser must never panic, whatever the input.
        #[test]
        fn parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..80)) {
            let _ = Header::parse(&bytes);
        }
    }
}
