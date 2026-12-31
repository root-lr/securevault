//! Per-project configuration: a `.sv.toml` file at the root of a project.
//!
//! ```toml
//! # .sv.toml — safe to commit, contains no secret
//! profile = "myapp-dev"
//! ```

use crate::{CoreError, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// File name searched for, from the current directory upwards.
pub const FILE_NAME: &str = ".sv.toml";

/// Parsed project configuration.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    /// Profile to use inside this project.
    pub profile: String,
}

/// Find the nearest `.sv.toml` from `start` upwards.
pub fn find(start: &Path) -> Option<PathBuf> {
    start.ancestors().map(|d| d.join(FILE_NAME)).find(|p| p.is_file())
}

/// Load and validate a project file.
pub fn load(path: &Path) -> Result<ProjectConfig> {
    let text = std::fs::read_to_string(path)?;
    let cfg: ProjectConfig =
        toml::from_str(&text).map_err(|e| CoreError::Invalid(format!("{}: {}", path.display(), e.message())))?;
    crate::names::check_profile_name(&cfg.profile)?;
    Ok(cfg)
}

/// Write a project file pointing at `profile`.
pub fn write(dir: &Path, profile: &str) -> Result<PathBuf> {
    crate::names::check_profile_name(profile)?;
    let path = dir.join(FILE_NAME);
    std::fs::write(
        &path,
        format!("# SecureVault project settings. Contains no secret: safe to commit.\nprofile = \"{profile}\"\n"),
    )?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_walks_up() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "app-dev").unwrap();
        let nested = dir.path().join("a/b");
        std::fs::create_dir_all(&nested).unwrap();
        let found = find(&nested).unwrap();
        assert_eq!(load(&found).unwrap().profile, "app-dev");
    }

    #[test]
    fn rejects_bad_content() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(FILE_NAME);
        std::fs::write(&p, "profile = \"../etc\"").unwrap();
        assert!(load(&p).is_err());
        std::fs::write(&p, "profile = \"ok\"\nextra = 1").unwrap();
        assert!(load(&p).is_err());
    }
}
