//! Authenticated encryption with associated data.
//!
//! Blob layout: `nonce (12) || ciphertext || tag (16)`.
//! A fresh random nonce is drawn for every call to [`seal`]. A local vault
//! performs at most a few hundred thousand encryptions under one key, far
//! below the ~2^32 bound recommended for random 96-bit GCM nonces.

use crate::error::CryptoError;
use crate::keys::{random_array, SecretKey};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

/// Nonce length for AES-256-GCM.
pub const NONCE_LEN: usize = 12;
/// Authentication tag length.
pub const TAG_LEN: usize = 16;

/// AEAD algorithm identifier stored in the vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AeadId {
    /// AES-256 in Galois/Counter Mode, 96-bit random nonces.
    Aes256Gcm = 1,
}

impl AeadId {
    /// Parse a stored identifier.
    pub fn from_u8(v: u8) -> Result<Self, CryptoError> {
        match v {
            1 => Ok(AeadId::Aes256Gcm),
            _ => Err(CryptoError::InvalidHeader("unsupported AEAD algorithm")),
        }
    }
}

/// Encrypt and authenticate `plaintext`, binding `aad`.
pub fn seal(alg: AeadId, key: &SecretKey, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    match alg {
        AeadId::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key.expose()).map_err(|_| CryptoError::InvalidLength)?;
            let nonce: [u8; NONCE_LEN] = random_array();
            let ct = cipher
                .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
                .map_err(|_| CryptoError::Encrypt)?;
            let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
            Ok(out)
        }
    }
}

/// Verify and decrypt a blob produced by [`seal`]. The plaintext is returned
/// in a buffer that is zeroed when dropped.
pub fn open(alg: AeadId, key: &SecretKey, aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    match alg {
        AeadId::Aes256Gcm => {
            if blob.len() < NONCE_LEN + TAG_LEN {
                return Err(CryptoError::Decrypt);
            }
            let cipher = Aes256Gcm::new_from_slice(key.expose()).map_err(|_| CryptoError::InvalidLength)?;
            let (nonce, ct) = blob.split_at(NONCE_LEN);
            cipher
                .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
                .map(Zeroizing::new)
                .map_err(|_| CryptoError::Decrypt)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;
    use proptest::prelude::*;

    /// McGrew & Viega, "The Galois/Counter Mode of Operation", test cases 13
    /// and 14 (AES-256, all-zero key and IV). Checks the primitive we wrap.
    #[test]
    fn aes256gcm_known_answers() {
        let cipher = Aes256Gcm::new_from_slice(&[0u8; 32]).unwrap();
        let nonce = Nonce::from_slice(&[0u8; 12]);
        let tc13 = cipher.encrypt(nonce, Payload { msg: &[], aad: &[] }).unwrap();
        assert_eq!(tc13, hex!("530f8afbc74536b9a963b4f1c4cb738b"));
        let tc14 = cipher.encrypt(nonce, Payload { msg: &[0u8; 16], aad: &[] }).unwrap();
        assert_eq!(tc14, hex!("cea7403d4d606b6e074ec5d3baf39d18 d0d1c8a799996bf0265b98b5d48ab919"));
    }

    #[test]
    fn nonces_differ() {
        let k = SecretKey::random();
        let a = seal(AeadId::Aes256Gcm, &k, b"", b"x").unwrap();
        let b = seal(AeadId::Aes256Gcm, &k, b"", b"x").unwrap();
        assert_ne!(a[..NONCE_LEN], b[..NONCE_LEN]);
        assert_ne!(a, b);
    }

    #[test]
    fn short_blob_rejected() {
        let k = SecretKey::random();
        assert_eq!(open(AeadId::Aes256Gcm, &k, b"", &[0u8; 27]).unwrap_err(), CryptoError::Decrypt);
    }

    #[test]
    fn unknown_alg_rejected() {
        assert!(AeadId::from_u8(2).is_err());
        assert!(AeadId::from_u8(0).is_err());
    }

    proptest! {
        #[test]
        fn roundtrip(msg in proptest::collection::vec(any::<u8>(), 0..512),
                     aad in proptest::collection::vec(any::<u8>(), 0..64)) {
            let k = SecretKey::random();
            let blob = seal(AeadId::Aes256Gcm, &k, &aad, &msg).unwrap();
            prop_assert_eq!(blob.len(), NONCE_LEN + msg.len() + TAG_LEN);
            let back = open(AeadId::Aes256Gcm, &k, &aad, &blob).unwrap();
            prop_assert_eq!(&back[..], &msg[..]);
        }

        #[test]
        fn any_bit_flip_in_blob_is_rejected(msg in proptest::collection::vec(any::<u8>(), 0..128),
                                            pos in any::<prop::sample::Index>(),
                                            bit in 0u8..8) {
            let k = SecretKey::random();
            let mut blob = seal(AeadId::Aes256Gcm, &k, b"aad", &msg).unwrap();
            let i = pos.index(blob.len());
            blob[i] ^= 1 << bit;
            prop_assert_eq!(open(AeadId::Aes256Gcm, &k, b"aad", &blob).unwrap_err(), CryptoError::Decrypt);
        }

        #[test]
        fn any_aad_change_is_rejected(msg in proptest::collection::vec(any::<u8>(), 0..64),
                                      aad in proptest::collection::vec(any::<u8>(), 1..64),
                                      pos in any::<prop::sample::Index>()) {
            let k = SecretKey::random();
            let blob = seal(AeadId::Aes256Gcm, &k, &aad, &msg).unwrap();
            let mut other = aad.clone();
            let i = pos.index(other.len());
            other[i] ^= 0x01;
            prop_assert!(open(AeadId::Aes256Gcm, &k, &other, &blob).is_err());
        }

        #[test]
        fn wrong_key_is_rejected(msg in proptest::collection::vec(any::<u8>(), 0..64)) {
            let blob = seal(AeadId::Aes256Gcm, &SecretKey::random(), b"", &msg).unwrap();
            prop_assert!(open(AeadId::Aes256Gcm, &SecretKey::random(), b"", &blob).is_err());
        }
    }
}
