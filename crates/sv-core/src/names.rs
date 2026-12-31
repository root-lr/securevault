//! Validation of secret and profile names.

use crate::{CoreError, Result};

/// Maximum length of a secret name.
pub const MAX_SECRET_NAME: usize = 256;
/// Maximum length of a profile name.
pub const MAX_PROFILE_NAME: usize = 64;
/// Maximum size of a secret value (1 MiB). Larger blobs belong elsewhere.
pub const MAX_VALUE: usize = 1024 * 1024;

/// Secret names must be valid environment variable names: `[A-Za-z_][A-Za-z0-9_]*`.
pub fn check_secret_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let ok = match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => chars.all(|c| c.is_ascii_alphanumeric() || c == '_'),
        _ => false,
    };
    if !ok || name.len() > MAX_SECRET_NAME {
        return Err(CoreError::Invalid(format!(
            "invalid secret name '{}': use letters, digits and '_', not starting with a digit (max {MAX_SECRET_NAME})",
            name.escape_debug()
        )));
    }
    Ok(())
}

/// Profile names: `[A-Za-z0-9][A-Za-z0-9._-]*`, at most 64 characters.
pub fn check_profile_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let ok = match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {
            chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        }
        _ => false,
    };
    if !ok || name.len() > MAX_PROFILE_NAME {
        return Err(CoreError::Invalid(format!(
            "invalid profile name '{}': use letters, digits, '.', '_' or '-' (max {MAX_PROFILE_NAME})",
            name.escape_debug()
        )));
    }
    Ok(())
}

/// Variables that change how programs load code or find executables.
/// Storing them is allowed, but `sv` warns: an imported `.env` from an
/// untrusted source could use them to run code through `sv run`.
pub const SENSITIVE_ENV: &[&str] = &[
    "PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "SHELL",
    "HOME",
    "IFS",
    "PROMPT_COMMAND",
];

/// Whether a secret name is one of [`SENSITIVE_ENV`].
pub fn is_sensitive_env(name: &str) -> bool {
    SENSITIVE_ENV.contains(&name)
}

/// Values must fit in [`MAX_VALUE`] and contain no NUL byte (they end up in
/// environment variables, which cannot hold NUL).
pub fn check_value(value: &str) -> Result<()> {
    if value.len() > MAX_VALUE {
        return Err(CoreError::Invalid(format!("value too large (max {} KiB)", MAX_VALUE / 1024)));
    }
    if value.contains('\0') {
        return Err(CoreError::Invalid("value contains a NUL byte".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_names() {
        for ok in ["A", "_X", "DATABASE_URL", "a1_b2"] {
            assert!(check_secret_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "1A", "A-B", "A B", "É", "A=B", &"A".repeat(257)] {
            assert!(check_secret_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn profile_names() {
        for ok in ["default", "myapp-dev", "client.prod", "a_1"] {
            assert!(check_profile_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-x", ".x", "a b", "a/b", &"a".repeat(65)] {
            assert!(check_profile_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn values() {
        assert!(check_value("ok").is_ok());
        assert!(check_value("a\0b").is_err());
        assert!(check_value(&"x".repeat(MAX_VALUE + 1)).is_err());
    }
}
