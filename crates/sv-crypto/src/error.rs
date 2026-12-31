//! Error type for the cryptographic core.

/// Errors returned by `sv-crypto`. Messages never contain key material.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    /// Authentication failed: wrong key, or ciphertext / associated data altered.
    #[error("decryption failed: wrong password or tampered data")]
    Decrypt,
    /// Encryption failed (should not happen with valid inputs).
    #[error("encryption failed")]
    Encrypt,
    /// The vault header is malformed or uses an unsupported version / algorithm.
    #[error("invalid vault header: {0}")]
    InvalidHeader(&'static str),
    /// KDF parameters are out of the accepted range.
    #[error("invalid key-derivation parameters: {0}")]
    InvalidKdfParams(&'static str),
    /// Key derivation failed.
    #[error("key derivation failed")]
    Kdf,
    /// A key or buffer has the wrong length.
    #[error("invalid length")]
    InvalidLength,
    /// The OS random number generator failed.
    #[error("OS random number generator unavailable")]
    Rng,
    /// A recovery key could not be parsed.
    #[error("invalid recovery key format")]
    InvalidRecoveryKey,
}
