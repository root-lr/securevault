//! Password-based key derivation (Argon2id, RFC 9106).

use crate::error::CryptoError;
use crate::keys::{SecretKey, KEY_LEN};
use argon2::{Algorithm, Argon2, Params, Version};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Argon2id cost parameters, stored in the vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Number of passes.
    pub t: u32,
    /// Degree of parallelism (lanes).
    pub p: u32,
}

impl Default for KdfParams {
    /// 64 MiB, 3 passes, 4 lanes: the second recommended option of RFC 9106
    /// §4, before calibration.
    fn default() -> Self {
        KdfParams { m_kib: 64 * 1024, t: 3, p: 4 }
    }
}

/// Hard upper bounds accepted when *reading* a header. They stop a crafted
/// vault file from making the CLI allocate unbounded memory or spin forever.
pub const MAX_M_KIB: u32 = 4 * 1024 * 1024; // 4 GiB
/// Maximum number of passes accepted from a header.
pub const MAX_T: u32 = 64;
/// Maximum parallelism accepted from a header.
pub const MAX_P: u32 = 16;

/// Lower bound enforced when *creating* or *re-keying* a vault, from the
/// OWASP minimum for Argon2id (19 MiB, t=2).
pub const MIN_CREATE_M_KIB: u32 = 19 * 1024;

impl KdfParams {
    /// Validate values read from disk (structural limits only).
    pub fn validate_stored(&self) -> Result<(), CryptoError> {
        if self.p == 0 || self.p > MAX_P {
            return Err(CryptoError::InvalidKdfParams("parallelism out of range"));
        }
        if self.t == 0 || self.t > MAX_T {
            return Err(CryptoError::InvalidKdfParams("pass count out of range"));
        }
        if self.m_kib < 8 * self.p || self.m_kib > MAX_M_KIB {
            return Err(CryptoError::InvalidKdfParams("memory cost out of range"));
        }
        Ok(())
    }

    /// Validate values chosen for a new key (security floor).
    pub fn validate_for_creation(&self) -> Result<(), CryptoError> {
        self.validate_stored()?;
        if self.m_kib < MIN_CREATE_M_KIB {
            return Err(CryptoError::InvalidKdfParams("memory cost below the 19 MiB minimum"));
        }
        if self.t < 2 {
            return Err(CryptoError::InvalidKdfParams("at least 2 passes required"));
        }
        Ok(())
    }

    fn argon2(&self) -> Result<Argon2<'static>, CryptoError> {
        self.validate_stored()?;
        let params = Params::new(self.m_kib, self.t, self.p, Some(KEY_LEN)).map_err(|_| CryptoError::Kdf)?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    /// Increase the pass count until one derivation takes at least `target`
    /// on this machine (at most 12 passes), at the given memory cost.
    pub fn calibrate(target: Duration, m_kib: u32) -> Self {
        let mut params = KdfParams { m_kib, ..KdfParams::default() };
        let salt = [0u8; 16];
        loop {
            let start = Instant::now();
            if derive_kek(b"calibration", &salt, &params).is_err() {
                return KdfParams { m_kib, ..KdfParams::default() };
            }
            let took = start.elapsed();
            if took >= target || params.t >= 12 {
                return params;
            }
            // Scale passes proportionally, at least +1.
            let ratio = target.as_secs_f64() / took.as_secs_f64().max(1e-3);
            let next = ((params.t as f64) * ratio).ceil() as u32;
            params.t = next.clamp(params.t + 1, 12);
        }
    }
}

/// Derive the key-encryption key from the master password.
pub fn derive_kek(password: &[u8], salt: &[u8; 16], params: &KdfParams) -> Result<SecretKey, CryptoError> {
    let argon = params.argon2()?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon.hash_password_into(password, salt, out.as_mut()).map_err(|_| CryptoError::Kdf)?;
    SecretKey::from_slice(out.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    /// RFC 9106 §5.3 Argon2id test vector, checking that the crate is
    /// configured as Argon2id v1.3.
    #[test]
    fn argon2id_rfc9106_vector() {
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(argon2::AssociatedData::new(&[0x04; 12]).unwrap())
            .output_len(32)
            .build()
            .unwrap();
        let argon = Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut out = [0u8; 32];
        argon.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out).unwrap();
        assert_eq!(out, hex!("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"));
    }

    #[test]
    fn deterministic_and_salted() {
        let p = KdfParams { m_kib: 64, t: 1, p: 1 };
        let a = derive_kek(b"pw", &[1; 16], &p).unwrap();
        let b = derive_kek(b"pw", &[1; 16], &p).unwrap();
        let c = derive_kek(b"pw", &[2; 16], &p).unwrap();
        assert_eq!(a.expose(), b.expose());
        assert_ne!(a.expose(), c.expose());
    }

    #[test]
    fn stored_bounds() {
        assert!(KdfParams { m_kib: MAX_M_KIB + 1, t: 1, p: 1 }.validate_stored().is_err());
        assert!(KdfParams { m_kib: 64, t: 0, p: 1 }.validate_stored().is_err());
        assert!(KdfParams { m_kib: 64, t: MAX_T + 1, p: 1 }.validate_stored().is_err());
        assert!(KdfParams { m_kib: 64, t: 1, p: 0 }.validate_stored().is_err());
        assert!(KdfParams { m_kib: 64, t: 1, p: 17 }.validate_stored().is_err());
        assert!(KdfParams { m_kib: 16, t: 1, p: 4 }.validate_stored().is_err());
        assert!(KdfParams::default().validate_stored().is_ok());
    }

    #[test]
    fn creation_floor() {
        assert!(KdfParams { m_kib: 64, t: 3, p: 1 }.validate_for_creation().is_err());
        assert!(KdfParams { m_kib: MIN_CREATE_M_KIB, t: 1, p: 1 }.validate_for_creation().is_err());
        assert!(KdfParams::default().validate_for_creation().is_ok());
    }
}
