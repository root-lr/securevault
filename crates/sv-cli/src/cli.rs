//! Command-line definition.

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// SecureVault: local-first encrypted secrets for developers.
///
/// Secrets live in an encrypted file on this machine (Argon2id + AES-256-GCM)
/// and are injected straight into your programs with `sv run`.
#[derive(Debug, Parser)]
#[command(name = "sv", version, about, long_about, propagate_version = true, max_term_width = 100)]
#[command(after_help = "Quick start:\n  sv init\n  sv import .env --delete\n  sv run -- npm run dev\n\n\
Exit codes: 0 ok, 1 error, 2 usage, 3 wrong password, 4 not found, 5 vault missing/exists, 6 integrity failure.")]
pub struct Cli {
    #[command(flatten)]
    pub global: Global,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Args)]
pub struct Global {
    /// Vault file [default: platform data dir/securevault/vault.db]
    #[arg(long, global = true, env = "SV_VAULT", value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Profile to use [default: from .sv.toml, else "default"]
    #[arg(short, long, global = true, env = "SV_PROFILE", value_name = "NAME")]
    pub profile: Option<String>,

    /// Machine-readable JSON output
    #[arg(long, global = true)]
    pub json: bool,

    /// Do not use the unlock agent; always ask for the password
    #[arg(long, global = true)]
    pub no_agent: bool,
}

#[derive(Debug, Args, Clone, Default)]
pub struct KdfArgs {
    /// Argon2id memory cost in MiB [default: 64]
    #[arg(long, value_name = "MiB")]
    pub kdf_memory: Option<u32>,
    /// Argon2id passes [default: calibrated to ~0.5 s]
    #[arg(long, value_name = "N")]
    pub kdf_passes: Option<u32>,
    /// Accept a password that fails the strength check
    #[arg(long)]
    pub allow_weak_password: bool,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create a new vault
    Init {
        #[command(flatten)]
        kdf: KdfArgs,
        /// Also create a recovery key (recommended)
        #[arg(long)]
        recovery: bool,
    },
    /// Add or update a secret (value read from a hidden prompt or stdin, never from arguments)
    Set {
        /// Secret name, e.g. DATABASE_URL
        name: String,
        /// Read the value from this file instead of stdin
        #[arg(long, value_name = "PATH")]
        from_file: Option<PathBuf>,
    },
    /// Print a secret
    Get {
        name: String,
        /// Copy to the clipboard instead of printing; cleared after the timeout
        #[arg(short, long)]
        clip: bool,
        /// Clipboard timeout in seconds
        #[arg(long, default_value_t = 30, value_name = "SECS")]
        clip_timeout: u64,
        /// Do not print a trailing newline
        #[arg(short = 'n', long)]
        no_newline: bool,
    },
    /// List secret names of the profile (never values)
    #[command(visible_alias = "ls")]
    List,
    /// Delete a secret
    Rm {
        name: String,
        /// Do not ask for confirmation
        #[arg(short, long)]
        yes: bool,
    },
    /// Run a command with the profile's secrets as environment variables
    Run {
        /// Only inject these secrets (comma-separated)
        #[arg(long, value_delimiter = ',', value_name = "NAMES")]
        only: Vec<String>,
        /// Start from an empty environment (keeps PATH, HOME, USER, TERM, LANG)
        #[arg(long)]
        clean_env: bool,
        /// Command and arguments
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// Unlock the vault for a while, so later commands do not ask for the password
    Unlock {
        /// Lock automatically after this many idle minutes
        #[arg(long, default_value_t = 15, value_name = "MIN")]
        timeout: u64,
    },
    /// Lock the vault now (stop the unlock agent)
    Lock,
    /// Show vault, profile and agent status
    Status {
        /// Accept the current vault after a rollback warning
        #[arg(long)]
        accept_rollback: bool,
        /// Do not ask for confirmation
        #[arg(short, long, requires = "accept_rollback")]
        yes: bool,
    },
    /// Change the master password (new one from the prompt or SV_NEW_PASSWORD)
    Passwd {
        #[command(flatten)]
        kdf: KdfArgs,
        /// Also rotate the data key: re-encrypt everything, so old vault copies plus the
        /// old password reveal nothing written afterwards (removes the recovery key)
        #[arg(long)]
        rotate_key: bool,
    },
    /// Re-encrypt the data key with stronger (or recalibrated) KDF settings
    Upgrade {
        #[command(flatten)]
        kdf: KdfArgs,
    },
    /// Import a .env file ("-" for stdin)
    Import {
        file: PathBuf,
        /// Overwrite secrets that already exist
        #[arg(long)]
        overwrite: bool,
        /// Delete the file after a successful import
        #[arg(long)]
        delete: bool,
    },
    /// Export the profile's secrets IN CLEAR (dotenv, json or shell)
    Export {
        #[arg(long, value_enum, default_value_t = ExportFormat::Dotenv)]
        format: ExportFormat,
        /// Write to this file (created with 0600 permissions) instead of stdout
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Do not ask for confirmation
        #[arg(short, long)]
        yes: bool,
    },
    /// Write an encrypted copy of the vault
    Backup { dest: PathBuf },
    /// Manage profiles
    #[command(subcommand)]
    Profile(ProfileCmd),
    /// Generate a random secret (and store it if NAME is given)
    Gen {
        name: Option<String>,
        #[arg(short, long, default_value_t = 32)]
        length: usize,
        #[arg(long, value_enum, default_value_t = Charset::Alnum)]
        charset: Charset,
        /// Replace NAME if it already exists
        #[arg(long)]
        force: bool,
    },
    /// Show the local audit log (who read or changed what, and when)
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Manage the recovery key
    #[command(subcommand)]
    Recovery(RecoveryCmd),
    /// Regain access with the recovery key and set a new master password
    Recover {
        #[command(flatten)]
        kdf: KdfArgs,
    },
    /// Print shell completions
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Internal: run the unlock agent
    #[command(name = "__agent", hide = true)]
    Agent {
        #[arg(long)]
        timeout: u64,
    },
    /// Internal: hold a value on the clipboard
    #[command(name = "__clip", hide = true)]
    Clip {
        #[arg(long)]
        timeout: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProfileCmd {
    /// List profiles
    #[command(visible_alias = "ls")]
    List,
    /// Create a profile
    Create { name: String },
    /// Delete a profile and all its secrets
    Delete {
        name: String,
        #[arg(short, long)]
        yes: bool,
    },
    /// Use a profile in the current directory (writes .sv.toml, safe to commit)
    Use {
        name: String,
        /// Create the profile if it does not exist
        #[arg(long)]
        create: bool,
    },
    /// Print the active profile and where it comes from
    Current,
}

#[derive(Debug, Subcommand)]
pub enum RecoveryCmd {
    /// Create (or replace) the recovery key and print it once
    Create,
    /// Remove the recovery key
    Remove {
        #[arg(short, long)]
        yes: bool,
    },
    /// Show whether a recovery key exists
    Status,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum ExportFormat {
    Dotenv,
    Json,
    Shell,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum Charset {
    /// A-Z a-z 0-9
    Alnum,
    /// 0-9 a-f
    Hex,
    /// URL-safe base64 alphabet
    Base64url,
    /// Alphanumeric plus symbols
    Symbols,
}
