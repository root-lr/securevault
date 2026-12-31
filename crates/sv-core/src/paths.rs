//! Default locations.
//!
//! - Vault: `$SV_VAULT`, else `<local data dir>/securevault/vault.db`
//!   (`~/.local/share` on Linux, `~/Library/Application Support` on macOS,
//!   `%LOCALAPPDATA%` on Windows).
//! - Local state (rollback counter, agent socket): `~/.local/state/securevault/`
//!   on Linux, `<local data dir>/securevault-state/` elsewhere.

use std::path::PathBuf;

/// Environment variable overriding the vault path.
pub const ENV_VAULT: &str = "SV_VAULT";

/// Path of the vault to use.
pub fn vault_path() -> PathBuf {
    if let Some(p) = std::env::var_os(ENV_VAULT).filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    // Local (not roaming) data dir: on Windows, %LOCALAPPDATA% rather than
    // %APPDATA%, which may sync with roaming profiles.
    dirs::data_local_dir().unwrap_or_else(|| PathBuf::from(".")).join("securevault").join("vault.db")
}

/// Directory for local, non-secret state.
pub fn state_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("SV_STATE_DIR").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    // Linux: ~/.local/state/securevault. Elsewhere there is no state dir:
    // use a folder distinct from the vault's, so restoring the vault folder
    // does not also restore the rollback counter.
    match dirs::state_dir() {
        Some(d) => d.join("securevault"),
        None => dirs::data_local_dir().unwrap_or_else(|| PathBuf::from(".")).join("securevault-state"),
    }
}

/// Create the state directory with private permissions (0700 on Unix,
/// tightened if it already exists with looser ones).
pub fn ensure_state_dir() -> std::io::Result<PathBuf> {
    let dir = state_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        }
        let meta = std::fs::symlink_metadata(&dir)?;
        if !meta.is_dir() {
            return Err(std::io::Error::other(format!("{} is not a directory", dir.display())));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Hex encoding of a vault id, used in state file names.
pub fn id_hex(id: &[u8; 16]) -> String {
    data_encoding::HEXLOWER.encode(id)
}
