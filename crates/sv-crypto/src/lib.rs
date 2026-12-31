//! Cryptographic core of SecureVault.
//!
//! This crate performs no I/O. Everything here is deterministic given its
//! inputs (plus the OS CSPRNG), which keeps it easy to test and to audit.
//!
//! Key hierarchy (see `CRYPTO.md` at the repository root):
//!
//! ```text
//! master password ──Argon2id(salt, m, t, p)──▶ KEK            (never stored)
//! KEK ──AES-256-GCM(AAD = header)──▶ wrapped DEK              (stored)
//! DEK ──HKDF-SHA256(salt = vault_id)──▶ enc | idx | audit | meta subkeys
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod aead;
pub mod error;
pub mod header;
pub mod kdf;
pub mod keys;
pub mod recovery;

pub use aead::{open, seal, AeadId, NONCE_LEN, TAG_LEN};
pub use error::CryptoError;
pub use header::{Header, HEADER_LEN, MAGIC};
pub use kdf::{derive_kek, KdfParams};
pub use keys::{random_array, SecretKey, Subkeys, KEY_LEN};

/// Current on-disk format version.
pub const FORMAT_VERSION: u16 = 1;

/// Wrap (encrypt) the data-encryption key with the key-encryption key.
///
/// The full header is bound as associated data: altering any KDF parameter,
/// the salt, the vault id or the algorithm id makes unwrapping fail.
pub fn wrap_dek(kek: &SecretKey, header: &Header, dek: &SecretKey) -> Result<Vec<u8>, CryptoError> {
    let aad = header.dek_wrap_aad();
    seal(header.aead_id, kek, &aad, dek.expose())
}

/// Unwrap the data-encryption key. Fails with [`CryptoError::Decrypt`] when the
/// password is wrong or the header / wrapped key was tampered with.
pub fn unwrap_dek(kek: &SecretKey, header: &Header, wrapped: &[u8]) -> Result<SecretKey, CryptoError> {
    let aad = header.dek_wrap_aad();
    let plain = open(header.aead_id, kek, &aad, wrapped)?;
    SecretKey::from_slice(&plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_params() -> KdfParams {
        KdfParams { m_kib: 64, t: 1, p: 1 }
    }

    #[test]
    fn wrap_unwrap_roundtrip() {
        let header = Header::new(fast_params());
        let kek = derive_kek(b"correct horse", &header.salt, &header.kdf).unwrap();
        let dek = SecretKey::random();
        let wrapped = wrap_dek(&kek, &header, &dek).unwrap();
        let back = unwrap_dek(&kek, &header, &wrapped).unwrap();
        assert_eq!(dek.expose(), back.expose());
    }

    #[test]
    fn wrong_password_fails() {
        let header = Header::new(fast_params());
        let kek = derive_kek(b"correct horse", &header.salt, &header.kdf).unwrap();
        let bad = derive_kek(b"correct h0rse", &header.salt, &header.kdf).unwrap();
        let dek = SecretKey::random();
        let wrapped = wrap_dek(&kek, &header, &dek).unwrap();
        assert!(matches!(unwrap_dek(&bad, &header, &wrapped), Err(CryptoError::Decrypt)));
    }

    #[test]
    fn header_tamper_fails() {
        let header = Header::new(fast_params());
        let kek = derive_kek(b"pw", &header.salt, &header.kdf).unwrap();
        let dek = SecretKey::random();
        let wrapped = wrap_dek(&kek, &header, &dek).unwrap();
        // An attacker lowers the KDF cost in the stored header: the KEK the
        // victim derives is the same (we reuse it here) but the AAD differs.
        let mut weakened = header.clone();
        weakened.kdf.t = 2;
        assert!(unwrap_dek(&kek, &weakened, &wrapped).is_err());
    }
}
