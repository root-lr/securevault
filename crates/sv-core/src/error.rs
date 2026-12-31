//! Error type and stable exit codes.

use sv_crypto::CryptoError;
use sv_store::StoreError;

/// Errors of the business layer. Messages never include secret values.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// Wrong master password or recovery key.
    #[error("wrong password")]
    WrongPassword,
    /// Ciphertext or metadata failed authentication.
    #[error("integrity check failed: {0}. The vault file may have been modified outside of sv")]
    Integrity(&'static str),
    /// No such secret.
    #[error("secret '{0}' not found in profile '{1}'")]
    SecretNotFound(String, String),
    /// No such profile.
    #[error("profile '{0}' not found (create it with `sv profile create {0}`)")]
    ProfileNotFound(String),
    /// Profile already exists.
    #[error("profile '{0}' already exists")]
    ProfileExists(String),
    /// Invalid user input.
    #[error("{0}")]
    Invalid(String),
    /// No vault at the path.
    #[error("no vault at {0} (create one with `sv init`)")]
    NoVault(String),
    /// Vault already exists.
    #[error("a vault already exists at {0}")]
    VaultExists(String),
    /// The vault is older than one seen before on this machine.
    #[error(
        "this vault is OLDER than one seen before on this machine: it may have been replaced by an old copy. \
         If you restored a backup on purpose, run `sv status --accept-rollback`"
    )]
    Rollback,
    /// No recovery key configured.
    #[error("this vault has no recovery key")]
    NoRecovery,
    /// Storage error.
    #[error(transparent)]
    Store(StoreError),
    /// Crypto error not covered above.
    #[error(transparent)]
    Crypto(CryptoError),
    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, CoreError>;

impl From<StoreError> for CoreError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound(p) => CoreError::NoVault(p.display().to_string()),
            StoreError::AlreadyExists(p) => CoreError::VaultExists(p.display().to_string()),
            other => CoreError::Store(other),
        }
    }
}

impl From<CryptoError> for CoreError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::Decrypt => CoreError::Integrity("authentication tag mismatch"),
            CryptoError::InvalidHeader(m) => CoreError::Integrity(m),
            other => CoreError::Crypto(other),
        }
    }
}

/// Exit codes documented in the README. Stable across releases.
pub mod exit {
    /// Success.
    pub const OK: i32 = 0;
    /// Unexpected error.
    pub const GENERIC: i32 = 1;
    /// Bad command-line usage (clap uses 2 as well).
    pub const USAGE: i32 = 2;
    /// Authentication failed (wrong password / recovery key).
    pub const AUTH: i32 = 3;
    /// Secret or profile not found.
    pub const NOT_FOUND: i32 = 4;
    /// Vault missing or already present.
    pub const VAULT: i32 = 5;
    /// Integrity check failed.
    pub const INTEGRITY: i32 = 6;
}

impl CoreError {
    /// Exit code for this error.
    pub fn exit_code(&self) -> i32 {
        match self {
            CoreError::WrongPassword => exit::AUTH,
            CoreError::Integrity(_) | CoreError::Rollback => exit::INTEGRITY,
            CoreError::SecretNotFound(..) | CoreError::ProfileNotFound(_) | CoreError::NoRecovery => exit::NOT_FOUND,
            CoreError::NoVault(_) | CoreError::VaultExists(_) => exit::VAULT,
            CoreError::Invalid(_) | CoreError::ProfileExists(_) => exit::USAGE,
            CoreError::Store(StoreError::BadSchema(_)) | CoreError::Store(StoreError::MissingMeta) => exit::INTEGRITY,
            _ => exit::GENERIC,
        }
    }
}
