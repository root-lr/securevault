//! Business logic of SecureVault.

#![forbid(unsafe_code)]

pub mod dotenv;
pub mod error;
pub mod names;
pub mod password;
pub mod paths;
pub mod project;
pub mod vault;

pub use error::{CoreError, Result};
pub use vault::{AuditEvent, Entry, EntryInfo, OpenWarning, SetOutcome, Vault, DEFAULT_PROFILE};

/// Current Unix time in seconds.
pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}
