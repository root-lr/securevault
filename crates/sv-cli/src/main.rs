//! `sv` — SecureVault command-line interface.

#![forbid(unsafe_code)]

mod app;
mod cli;
mod cmd;

use app::{CliResult, Ctx};
use clap::Parser;
use cli::{Cli, Command};
use std::process::ExitCode;

fn dispatch(cli: Cli) -> CliResult {
    let ctx = Ctx { global: cli.global };
    match &cli.command {
        Command::Init { kdf, recovery } => cmd::init(&ctx, kdf, *recovery),
        Command::Set { name, from_file } => cmd::set(&ctx, name, from_file.as_deref()),
        Command::Get { name, clip, clip_timeout, no_newline } => {
            cmd::get(&ctx, name, *clip, *clip_timeout, *no_newline)
        }
        Command::List => cmd::list(&ctx),
        Command::Rm { name, yes } => cmd::rm(&ctx, name, *yes),
        Command::Run { only, clean_env, command } => cmd::run(&ctx, only, *clean_env, command),
        Command::Unlock { timeout } => cmd::unlock(&ctx, *timeout),
        Command::Lock => cmd::lock(&ctx),
        Command::Status { accept_rollback, yes } => cmd::status(&ctx, *accept_rollback, *yes),
        Command::Passwd { kdf, rotate_key } => cmd::passwd(&ctx, kdf, *rotate_key),
        Command::Upgrade { kdf } => cmd::upgrade(&ctx, kdf),
        Command::Import { file, overwrite, delete } => cmd::import(&ctx, file, *overwrite, *delete),
        Command::Export { format, output, yes } => cmd::export(&ctx, *format, output.as_deref(), *yes),
        Command::Backup { dest } => cmd::backup(&ctx, dest),
        Command::Profile(p) => cmd::profile(&ctx, p),
        Command::Gen { name, length, charset, force } => cmd::gen(&ctx, name.as_deref(), *length, *charset, *force),
        Command::Audit { limit } => cmd::audit(&ctx, *limit),
        Command::Recovery(r) => cmd::recovery(&ctx, r),
        Command::Recover { kdf } => cmd::recover(&ctx, kdf),
        Command::Completions { shell } => cmd::completions(*shell),
        Command::Agent { timeout } => cmd::agent_main(*timeout),
        Command::Clip { timeout } => cmd::clip_main(*timeout),
    }
}

fn main() -> ExitCode {
    sv_platform::harden_process();
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sv: error: {}", e.msg);
            ExitCode::from(u8::try_from(e.code).unwrap_or(1))
        }
    }
}
