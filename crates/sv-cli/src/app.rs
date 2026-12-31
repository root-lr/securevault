//! Shared helpers: errors, vault opening, profile resolution, prompts.

use crate::cli::{Global, KdfArgs};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::time::Duration;
use sv_core::error::exit;
use sv_core::{paths, project, CoreError, OpenWarning, Vault, DEFAULT_PROFILE};
use sv_crypto::KdfParams;
use zeroize::Zeroizing;

/// Error printed by `main` with its exit code.
#[derive(Debug)]
pub struct CliError {
    pub code: i32,
    pub msg: String,
}

pub type CliResult<T = ()> = Result<T, CliError>;

impl CliError {
    pub fn usage(msg: impl Into<String>) -> Self {
        CliError { code: exit::USAGE, msg: msg.into() }
    }
    pub fn generic(msg: impl Into<String>) -> Self {
        CliError { code: exit::GENERIC, msg: msg.into() }
    }
}

impl From<CoreError> for CliError {
    fn from(e: CoreError) -> Self {
        CliError { code: e.exit_code(), msg: e.to_string() }
    }
}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        CliError::generic(format!("I/O error: {e}"))
    }
}

impl From<sv_crypto::CryptoError> for CliError {
    fn from(e: sv_crypto::CryptoError) -> Self {
        CoreError::from(e).into()
    }
}

/// Environment variable with the master password, for CI and scripts only.
pub const ENV_PASSWORD: &str = "SV_PASSWORD";
/// Test-only switch allowing tiny KDF parameters. Never use with real secrets.
pub const ENV_INSECURE_FAST_KDF: &str = "SV_INSECURE_FAST_KDF";

/// Where the active profile came from.
#[derive(Debug, Clone)]
pub enum ProfileSource {
    Flag,
    Project(PathBuf),
    Default,
}

pub struct Ctx {
    pub global: Global,
}

impl Ctx {
    pub fn vault_path(&self) -> PathBuf {
        self.global.vault.clone().unwrap_or_else(paths::vault_path)
    }

    /// Active profile: `--profile` / `SV_PROFILE`, then `.sv.toml`, then `default`.
    pub fn profile(&self) -> CliResult<(String, ProfileSource)> {
        if let Some(p) = &self.global.profile {
            sv_core::names::check_profile_name(p)?;
            return Ok((p.clone(), ProfileSource::Flag));
        }
        let cwd = std::env::current_dir()?;
        if let Some(file) = find_project_file(&cwd) {
            let cfg = project::load(&file)?;
            return Ok((cfg.profile, ProfileSource::Project(file)));
        }
        Ok((DEFAULT_PROFILE.to_string(), ProfileSource::Default))
    }

    pub fn profile_name(&self) -> CliResult<String> {
        Ok(self.profile()?.0)
    }

    /// Open the vault: agent first (unless `--no-agent`), then password.
    /// Refuses a vault older than one seen before (rollback), exit code 6.
    pub fn open(&self) -> CliResult<Vault> {
        let v = self.open_allow_rollback()?;
        if v.rollback_pending() {
            return Err(CoreError::Rollback.into());
        }
        Ok(v)
    }

    /// Open even if a rollback is detected (only `status --accept-rollback`).
    pub fn open_allow_rollback(&self) -> CliResult<Vault> {
        let path = self.vault_path();
        if !path.exists() {
            return Err(CoreError::NoVault(path.display().to_string()).into());
        }
        if !self.global.no_agent {
            let header = Vault::peek_header(&path)?;
            if let Some(dek) = sv_agent::request_key(&header.vault_id) {
                if let Ok(v) = Vault::open_with_dek(&path, dek) {
                    return Ok(v);
                }
            }
        }
        let pw = read_password("Master password: ")?;
        Ok(Vault::open_with_password(&path, pw.as_bytes())?)
    }
}

/// Explain a pending rollback (used by `status`).
pub fn describe_rollback(v: &Vault) -> Option<String> {
    v.warnings()
        .iter()
        .map(|w| match w {
            OpenWarning::Rollback { found, seen } => format!(
                "this vault is OLDER than one seen before on this machine (write #{found} < #{seen}): \
                 it may have been replaced by an old copy"
            ),
        })
        .next()
}

/// Audit a read. Best effort: a read-only vault or a busy database must not
/// stop the user from reading a secret, but the failure is reported.
pub fn audit_read(v: &Vault, action: &str, profile: &str, names: &[&str], detail: Option<&str>) {
    if let Err(e) = v.audit(action, Some(profile), names, detail) {
        eprintln!("sv: warning: could not write the audit log: {e}");
    }
}

/// Warn when a secret would override a variable that controls code loading.
pub fn warn_sensitive(names: &[&str]) {
    for n in names.iter().filter(|n| sv_core::names::is_sensitive_env(n)) {
        eprintln!(
            "sv: warning: {n} changes how programs load code; `sv run` will inject it. Make sure you trust its value."
        );
    }
}

/// Nearest `.sv.toml` from `start` upwards, stopping after the home
/// directory. Files owned by another user are ignored (with a warning): a
/// `/tmp/.sv.toml` planted by someone else must not pick your profile.
fn find_project_file(start: &std::path::Path) -> Option<PathBuf> {
    let home = dirs_home();
    for dir in start.ancestors() {
        let f = dir.join(project::FILE_NAME);
        if f.is_file() {
            if sv_platform::owned_by_current_user(&f) {
                return Some(f);
            }
            eprintln!("sv: warning: ignoring {} (owned by another user)", f.display());
        }
        if home.as_deref() == Some(dir) {
            break;
        }
    }
    None
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from)
}

/// Read the master password from `SV_PASSWORD` or a hidden prompt.
pub fn read_password(prompt: &str) -> CliResult<Zeroizing<String>> {
    if let Some(pw) = env_secret(ENV_PASSWORD)? {
        return Ok(nfc(pw));
    }
    let pw = sv_platform::prompt_tty(prompt).map_err(|_| {
        CliError::usage(format!(
            "no terminal to ask for the password: set {ENV_PASSWORD} (scripts/CI) or run interactively"
        ))
    })?;
    if pw.is_empty() {
        return Err(CliError::usage("empty password"));
    }
    Ok(nfc(pw))
}

/// Read a secret from an environment variable; refuse non-UTF-8 content
/// rather than silently replacing bytes.
pub fn env_secret(name: &str) -> CliResult<Option<Zeroizing<String>>> {
    match std::env::var_os(name) {
        None => Ok(None),
        Some(v) => v
            .into_string()
            .map(|s| Some(Zeroizing::new(s)))
            .map_err(|_| CliError::usage(format!("{name} is not valid UTF-8"))),
    }
}

/// Unicode NFC normalization: "é" typed as one code point or as "e" + accent
/// gives the same password on every OS and keyboard.
fn nfc(pw: Zeroizing<String>) -> Zeroizing<String> {
    use unicode_normalization::UnicodeNormalization;
    Zeroizing::new(pw.nfc().collect())
}

/// Ask for a new password twice (interactive) and check its strength.
/// `env` names the variable that may provide it non-interactively.
pub fn read_new_password(kdf: &KdfArgs, env: &str) -> CliResult<Zeroizing<String>> {
    let pw = if let Some(pw) = env_secret(env)? {
        pw
    } else {
        let no_tty = |_| CliError::usage(format!("no terminal: set {env} to provide the new password"));
        let a = sv_platform::prompt_tty("New master password: ").map_err(no_tty)?;
        let b = sv_platform::prompt_tty("Repeat: ").map_err(no_tty)?;
        if *a != *b {
            return Err(CliError::usage("passwords do not match"));
        }
        a
    };
    let pw = nfc(pw);
    if let Err(reason) = sv_core::password::check(&pw) {
        if kdf.allow_weak_password {
            eprintln!("sv: warning: weak password accepted ({reason})");
        } else {
            return Err(CliError::usage(format!(
                "password too weak: {reason}.\nTip: a passphrase of 4+ random words is strong and easy to remember. \
                 (--allow-weak-password to override)"
            )));
        }
    }
    Ok(pw)
}

/// KDF parameters from flags, else calibrated.
pub fn kdf_params(args: &KdfArgs) -> CliResult<KdfParams> {
    // Test builds only: release binaries ignore this variable entirely.
    if cfg!(debug_assertions) && std::env::var_os(ENV_INSECURE_FAST_KDF).is_some() {
        eprintln!("sv: warning: {ENV_INSECURE_FAST_KDF} is set: using test-only KDF parameters");
        return Ok(KdfParams { m_kib: 64, t: 1, p: 1 });
    }
    let m_kib = match args.kdf_memory {
        Some(m) => m.checked_mul(1024).ok_or_else(|| CliError::usage("--kdf-memory too large"))?,
        None => KdfParams::default().m_kib,
    };
    let mut p = if args.kdf_passes.is_none() {
        eprintln!("sv: calibrating key derivation for this machine…");
        KdfParams::calibrate(Duration::from_millis(500), m_kib)
    } else {
        KdfParams { m_kib, ..KdfParams::default() }
    };
    if let Some(t) = args.kdf_passes {
        p.t = t;
    }
    p.validate_for_creation()?;
    Ok(p)
}

/// Ask a yes/no question; `--yes` skips it, no terminal means "no".
pub fn confirm(question: &str, yes: bool) -> CliResult<()> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(CliError::usage(format!("{question} — confirmation needed: pass --yes")));
    }
    eprint!("{question} [y/N] ");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    if matches!(line.trim(), "y" | "Y" | "yes" | "o" | "oui") {
        Ok(())
    } else {
        Err(CliError::generic("aborted"))
    }
}

/// RFC 3339 UTC timestamp.
pub fn fmt_time(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_else(|| ts.to_string())
}

pub fn print_json(v: &impl serde::Serialize) -> CliResult {
    println!("{}", serde_json::to_string_pretty(v).map_err(|e| CliError::generic(e.to_string()))?);
    Ok(())
}

/// Human-readable Argon2 memory cost.
pub fn fmt_mem(m_kib: u32) -> String {
    if m_kib >= 1024 && m_kib.is_multiple_of(1024) {
        format!("{} MiB", m_kib / 1024)
    } else {
        format!("{m_kib} KiB")
    }
}
