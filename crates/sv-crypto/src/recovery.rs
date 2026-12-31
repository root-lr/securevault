//! Recovery key: a printable 256-bit secret that can unwrap the DEK if the
//! master password is lost.
//!
//! Format: 52 base32 characters (RFC 4648, no padding) in groups of four,
//! prefixed with `SVRK-`. Example: `SVRK-ABCD-EFGH-…`.

use crate::error::CryptoError;
use crate::keys::{SecretKey, KEY_LEN};
use crate::{open, seal, Header};
use data_encoding::BASE32_NOPAD;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

const PREFIX: &str = "SVRK-";

/// Encode a recovery secret for display.
pub fn encode(secret: &SecretKey) -> Zeroizing<String> {
    let raw = Zeroizing::new(BASE32_NOPAD.encode(secret.expose()));
    let mut out = Zeroizing::new(String::with_capacity(PREFIX.len() + raw.len() + raw.len() / 4));
    out.push_str(PREFIX);
    for (i, c) in raw.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(c);
    }
    out
}

/// Parse a recovery key typed by the user. Case, spaces and dashes are ignored.
pub fn decode(text: &str) -> Result<SecretKey, CryptoError> {
    let upper = Zeroizing::new(text.trim().to_ascii_uppercase());
    // Accept "SVRK-…", "SVRK …" or no prefix at all.
    let body = upper.strip_prefix("SVRK-").or_else(|| upper.strip_prefix("SVRK ")).unwrap_or(&upper);
    let cleaned: Zeroizing<String> = Zeroizing::new(body.chars().filter(|c| !matches!(c, '-' | ' ' | '\t')).collect());
    let bytes = Zeroizing::new(BASE32_NOPAD.decode(cleaned.as_bytes()).map_err(|_| CryptoError::InvalidRecoveryKey)?);
    if bytes.len() != KEY_LEN {
        return Err(CryptoError::InvalidRecoveryKey);
    }
    SecretKey::from_slice(&bytes)
}

fn recovery_kek(secret: &SecretKey, header: &Header) -> SecretKey {
    let hk = Hkdf::<Sha256>::new(Some(&header.vault_id), secret.expose());
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(b"securevault/v1/recovery-kek", out.as_mut()).expect("valid length");
    SecretKey::from_slice(out.as_ref()).expect("valid length")
}

/// Wrap the DEK under a recovery secret. The secret already has 256 bits of
/// entropy, so a fast KDF (HKDF) is enough.
pub fn wrap(secret: &SecretKey, header: &Header, dek: &SecretKey) -> Result<Vec<u8>, CryptoError> {
    seal(header.aead_id, &recovery_kek(secret, header), &header.recovery_wrap_aad(), dek.expose())
}

/// Unwrap the DEK with a recovery secret.
pub fn unwrap(secret: &SecretKey, header: &Header, wrapped: &[u8]) -> Result<SecretKey, CryptoError> {
    let plain = open(header.aead_id, &recovery_kek(secret, header), &header.recovery_wrap_aad(), wrapped)?;
    SecretKey::from_slice(&plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KdfParams;

    #[test]
    fn encode_decode_roundtrip() {
        let s = SecretKey::random();
        let text = encode(&s);
        assert!(text.starts_with("SVRK-"));
        assert_eq!(decode(&text).unwrap().expose(), s.expose());
        let messy = text.to_lowercase().replace('-', " ");
        assert_eq!(decode(&messy).unwrap().expose(), s.expose());
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(decode("SVRK-1234").is_err());
        assert!(decode("").is_err());
        assert!(decode("SVRK-AAAA").is_err());
    }

    #[test]
    fn wrap_survives_password_change() {
        let h = Header::new(KdfParams { m_kib: 64, t: 1, p: 1 });
        let dek = SecretKey::random();
        let s = SecretKey::random();
        let w = wrap(&s, &h, &dek).unwrap();
        let after = h.rekeyed(KdfParams { m_kib: 128, t: 2, p: 1 });
        assert_eq!(unwrap(&s, &after, &w).unwrap().expose(), dek.expose());
        assert!(unwrap(&SecretKey::random(), &after, &w).is_err());
    }
}
