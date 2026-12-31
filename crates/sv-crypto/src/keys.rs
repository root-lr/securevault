//! Secret key type and the DEK → subkey derivation.

use crate::error::CryptoError;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length of every symmetric key in the vault, in bytes.
pub const KEY_LEN: usize = 32;

/// A 256-bit secret key.
///
/// Heap-allocated so that moves do not leave stray copies on the stack,
/// zeroed on drop, and never printed by `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(Box<[u8; KEY_LEN]>);

impl SecretKey {
    /// A fresh key from the OS CSPRNG.
    ///
    /// # Panics
    /// Panics if the OS random number generator is unavailable; continuing
    /// without randomness would be unsafe.
    pub fn random() -> Self {
        let mut k = Box::new([0u8; KEY_LEN]);
        getrandom::getrandom(k.as_mut()).expect("OS RNG unavailable");
        SecretKey(k)
    }

    /// Build a key from exactly [`KEY_LEN`] bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KEY_LEN {
            return Err(CryptoError::InvalidLength);
        }
        let mut k = Box::new([0u8; KEY_LEN]);
        k.copy_from_slice(bytes);
        Ok(SecretKey(k))
    }

    /// Borrow the raw key bytes. Keep the borrow as short as possible.
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Mutable access to the key buffer, used to `mlock` its page.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(***)")
    }
}

/// Fill an array with OS randomness.
pub fn random_array<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).expect("OS RNG unavailable");
    out
}

/// Purpose-specific keys derived from the DEK with HKDF-SHA256.
///
/// Using one key per purpose means a weakness in how one is used (say, the
/// HMAC index) never touches the key that encrypts values.
#[derive(Debug, Clone)]
pub struct Subkeys {
    /// Encrypts entry names and values, and profile names.
    pub enc: SecretKey,
    /// Keys the HMAC that indexes entry and profile names.
    pub idx: SecretKey,
    /// Encrypts the local audit log.
    pub audit: SecretKey,
    /// Authenticates mutable metadata (the write generation counter).
    pub meta: SecretKey,
}

const INFO_ENC: &[u8] = b"securevault/v1/enc";
const INFO_IDX: &[u8] = b"securevault/v1/idx";
const INFO_AUDIT: &[u8] = b"securevault/v1/audit";
const INFO_META: &[u8] = b"securevault/v1/meta";

impl Subkeys {
    /// Derive all subkeys. `vault_id` is used as the HKDF salt so that two
    /// vaults sharing a DEK (they never should) still get distinct subkeys.
    pub fn derive(dek: &SecretKey, vault_id: &[u8; 16]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(vault_id), dek.expose());
        let expand = |info: &[u8]| {
            let mut out = [0u8; KEY_LEN];
            hk.expand(info, &mut out).expect("32 bytes is a valid HKDF output length");
            let k = SecretKey::from_slice(&out).expect("length is KEY_LEN");
            out.zeroize();
            k
        };
        Subkeys { enc: expand(INFO_ENC), idx: expand(INFO_IDX), audit: expand(INFO_AUDIT), meta: expand(INFO_META) }
    }

    /// Deterministic, keyed index of a name inside a namespace (profile id,
    /// or the literal namespace for profiles). Lets the store look up a name
    /// without storing it in clear.
    pub fn name_index(&self, namespace: &[u8], name: &str) -> [u8; 32] {
        hmac_sha256(&self.idx, &[namespace, &[0u8], name.as_bytes()])
    }

    /// MAC over mutable metadata.
    pub fn meta_mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        hmac_sha256(&self.meta, parts)
    }

    /// Constant-time verification of a [`Subkeys::meta_mac`] tag.
    pub fn verify_meta_mac(&self, parts: &[&[u8]], tag: &[u8]) -> bool {
        let expected = self.meta_mac(parts);
        expected.ct_eq(tag).into()
    }
}

/// HMAC-SHA256 over the concatenation of length-prefixed parts.
///
/// Length prefixes remove any ambiguity between `("ab","c")` and `("a","bc")`.
pub fn hmac_sha256(key: &SecretKey, parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.expose()).expect("HMAC accepts any key length");
    for p in parts {
        mac.update(&(p.len() as u64).to_be_bytes());
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    /// RFC 5869, test case 1.
    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt = hex!("000102030405060708090a0b0c");
        let info = hex!("f0f1f2f3f4f5f6f7f8f9");
        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hk.expand(&info, &mut okm).unwrap();
        assert_eq!(okm, hex!("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
    }

    #[test]
    fn subkeys_are_distinct_and_deterministic() {
        let dek = SecretKey::random();
        let id = [7u8; 16];
        let a = Subkeys::derive(&dek, &id);
        let b = Subkeys::derive(&dek, &id);
        assert_eq!(a.enc.expose(), b.enc.expose());
        let all = [a.enc.expose(), a.idx.expose(), a.audit.expose(), a.meta.expose()];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j]);
            }
        }
        let other = Subkeys::derive(&dek, &[8u8; 16]);
        assert_ne!(a.enc.expose(), other.enc.expose());
    }

    #[test]
    fn name_index_is_namespaced() {
        let k = Subkeys::derive(&SecretKey::random(), &[0u8; 16]);
        assert_ne!(k.name_index(b"p1", "API_KEY"), k.name_index(b"p2", "API_KEY"));
        assert_ne!(k.name_index(b"p1", "A"), k.name_index(b"p1", "B"));
        assert_eq!(k.name_index(b"p1", "A"), k.name_index(b"p1", "A"));
    }

    #[test]
    fn hmac_parts_are_unambiguous() {
        let k = SecretKey::random();
        assert_ne!(hmac_sha256(&k, &[b"ab", b"c"]), hmac_sha256(&k, &[b"a", b"bc"]));
    }

    #[test]
    fn debug_hides_key() {
        assert_eq!(format!("{:?}", SecretKey::random()), "SecretKey(***)");
    }
}
