//! Command implementations.

use crate::app::{
    audit_read, confirm, describe_rollback, fmt_mem, fmt_time, kdf_params, print_json, read_new_password,
    read_password, warn_sensitive, CliError, CliResult, Ctx, ProfileSource,
};
use crate::cli::{Charset, ExportFormat, KdfArgs, ProfileCmd, RecoveryCmd};
use serde_json::json;
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use sv_core::{dotenv, project, CoreError, SetOutcome, Vault};
use zeroize::Zeroizing;

// ---- init ------------------------------------------------------------------

pub fn init(ctx: &Ctx, kdf: &KdfArgs, recovery: bool) -> CliResult {
    let path = ctx.vault_path();
    if path.exists() {
        return Err(CoreError::VaultExists(path.display().to_string()).into());
    }
    let pw = read_new_password(kdf, crate::app::ENV_PASSWORD)?;
    let params = kdf_params(kdf)?;
    let mut v = Vault::create(&path, pw.as_bytes(), params)?;
    v.audit("init", None, &[], None)?;
    if ctx.global.json {
        let rk = if recovery { Some(v.create_recovery()?) } else { None };
        return print_json(&json!({
            "vault": path,
            "kdf": {"m_kib": params.m_kib, "t": params.t, "p": params.p},
            "recovery_key": rk.as_deref(),
        }));
    }
    eprintln!("Created vault at {}", path.display());
    eprintln!("Key derivation: Argon2id, {}, {} passes, {} lanes", fmt_mem(params.m_kib), params.t, params.p);
    if recovery {
        print_recovery(&v.create_recovery()?);
    } else {
        eprintln!("Tip: run `sv recovery create` to get a recovery key in case you forget the password.");
    }
    eprintln!("Next: `sv import .env --delete`, then `sv run -- <your command>`.");
    Ok(())
}

fn print_recovery(key: &str) {
    eprintln!();
    eprintln!("RECOVERY KEY — write it down or store it offline. It is shown only once.");
    eprintln!("Anyone with this key can open the vault. Without it, a forgotten password means lost secrets.");
    eprintln!();
    println!("{key}");
    eprintln!();
}

// ---- set / get / list / rm ---------------------------------------------------

fn read_value(name: &str, from_file: Option<&Path>) -> CliResult<Zeroizing<String>> {
    if let Some(p) = from_file {
        let bytes = Zeroizing::new(std::fs::read(p)?);
        return String::from_utf8(bytes.to_vec())
            .map(Zeroizing::new)
            .map_err(|_| CliError::usage("file is not valid UTF-8"));
    }
    if std::io::stdin().is_terminal() {
        return Ok(sv_platform::read_hidden(&format!("Value for {name}: "))?);
    }
    let bytes = sv_platform::read_stdin_secret(sv_core::names::MAX_VALUE + 2)?;
    let mut buf =
        Zeroizing::new(String::from_utf8(bytes.to_vec()).map_err(|_| CliError::usage("the value is not valid UTF-8"))?);
    // `echo value | sv set NAME` adds one newline: drop exactly one.
    let cut = if buf.ends_with("\r\n") { 2 } else { usize::from(buf.ends_with('\n')) };
    let keep = buf.len() - cut;
    buf.truncate(keep);
    Ok(buf)
}

pub fn set(ctx: &Ctx, name: &str, from_file: Option<&Path>) -> CliResult {
    sv_core::names::check_secret_name(name)?;
    let profile = ctx.profile_name()?;
    let mut v = ctx.open()?;
    let value = read_value(name, from_file)?;
    warn_sensitive(&[name]);
    let outcome = v.set(&profile, name, &value)?;
    v.audit("set", Some(&profile), &[name], None)?;
    let verb = if outcome == SetOutcome::Created { "created" } else { "updated" };
    if ctx.global.json {
        return print_json(&json!({"name": name, "profile": profile, "result": verb}));
    }
    eprintln!("{name} {verb} in profile '{profile}'");
    Ok(())
}

pub fn get(ctx: &Ctx, name: &str, clip: bool, clip_timeout: u64, no_newline: bool) -> CliResult {
    let profile = ctx.profile_name()?;
    let v = ctx.open()?;
    let e = v.get(&profile, name)?;
    audit_read(&v, if clip { "get-clip" } else { "get" }, &profile, &[name], None);
    if clip {
        copy_to_clipboard(&e.value, clip_timeout)?;
        eprintln!("Copied {name} to the clipboard. It will be cleared in {clip_timeout}s.");
        return Ok(());
    }
    if ctx.global.json {
        let out = Zeroizing::new(
            serde_json::to_string_pretty(&json!({
                "name": e.name, "value": &*e.value, "profile": profile,
                "created": fmt_time(e.created), "updated": fmt_time(e.updated),
            }))
            .map_err(|err| CliError::generic(err.to_string()))?,
        );
        println!("{}", *out);
        return Ok(());
    }
    let mut out = std::io::stdout().lock();
    out.write_all(e.value.as_bytes())?;
    if !no_newline {
        out.write_all(b"\n")?;
    }
    Ok(())
}

pub fn list(ctx: &Ctx) -> CliResult {
    let profile = ctx.profile_name()?;
    let v = ctx.open()?;
    let items = v.list(&profile)?;
    if ctx.global.json {
        let rows: Vec<_> = items
            .iter()
            .map(|e| json!({"name": e.name, "created": fmt_time(e.created), "updated": fmt_time(e.updated)}))
            .collect();
        return print_json(&rows);
    }
    if items.is_empty() {
        eprintln!("No secrets in profile '{profile}'. Add one with `sv set NAME` or `sv import .env`.");
        return Ok(());
    }
    let w = items.iter().map(|e| e.name.len()).max().unwrap_or(4).max(4);
    println!("{:<w$}  UPDATED", "NAME");
    for e in &items {
        println!("{:<w$}  {}", e.name, fmt_time(e.updated));
    }
    eprintln!("{} secret(s) in profile '{profile}'", items.len());
    Ok(())
}

pub fn rm(ctx: &Ctx, name: &str, yes: bool) -> CliResult {
    let profile = ctx.profile_name()?;
    let mut v = ctx.open()?;
    v.get(&profile, name)?; // fail with "not found" before asking
    confirm(&format!("Delete {name} from profile '{profile}'?"), yes)?;
    v.remove(&profile, name)?;
    v.audit("rm", Some(&profile), &[name], None)?;
    eprintln!("{name} deleted");
    Ok(())
}

// ---- run ---------------------------------------------------------------------

/// Variables holding sv credentials: removed from every child environment.
const ENV_NEVER_INHERITED: &[&str] = &["SV_PASSWORD", "SV_NEW_PASSWORD", "SV_RECOVERY_KEY", "SV_INSECURE_FAST_KDF"];

const CLEAN_ENV_KEEP: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TZ", // Unix
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "COMSPEC",
    "PATHEXT", // Windows
];

pub fn run(ctx: &Ctx, only: &[String], clean_env: bool, command: &[String]) -> CliResult {
    let profile = ctx.profile_name()?;
    let v = ctx.open()?;
    let mut entries = v.entries(&profile)?;
    if !only.is_empty() {
        for n in only {
            if !entries.iter().any(|e| &e.name == n) {
                return Err(CoreError::SecretNotFound(n.clone(), profile.clone()).into());
            }
        }
        entries.retain(|e| only.contains(&e.name));
    }
    let program = &command[0];
    let program_name = Path::new(program).file_name().map(|s| s.to_string_lossy().into_owned());
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    audit_read(&v, "run", &profile, &names, program_name.as_deref());
    drop(v);
    if std::io::stderr().is_terminal() {
        eprintln!("sv: running {program} with {} secret(s) from profile '{profile}'", names.len());
    }

    let mut cmd = Command::new(program);
    cmd.args(&command[1..]);
    if clean_env {
        cmd.env_clear();
        for k in CLEAN_ENV_KEEP {
            if let Some(val) = std::env::var_os(k) {
                cmd.env(k, val);
            }
        }
    }
    // Never pass sv's own credentials or test switches to the child.
    for k in ENV_NEVER_INHERITED {
        cmd.env_remove(k);
    }
    for e in &entries {
        cmd.env(&e.name, &*e.value);
    }
    drop(entries);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Give the child the user's own core-dump setting back.
        sv_platform::restore_core_limit();
        // Replace this process: no parent keeps a copy of the secrets.
        let err = cmd.exec();
        Err(CliError { code: 127, msg: format!("cannot run '{program}': {err}") })
    }
    #[cfg(not(unix))]
    {
        let status = cmd.status().map_err(|e| CliError { code: 127, msg: format!("cannot run '{program}': {e}") })?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

// ---- unlock / lock / status -----------------------------------------------------

pub fn unlock(ctx: &Ctx, minutes: u64) -> CliResult {
    if !sv_agent::SUPPORTED {
        return Err(CliError::usage(
            "the unlock agent is not available on this OS yet; commands will ask for the password",
        ));
    }
    let path = ctx.vault_path();
    let header = Vault::peek_header(&path)?;
    if let Some(st) = sv_agent::status(&header.vault_id) {
        eprintln!("Already unlocked (locks after {} min of inactivity).", st.expires_in / 60 + 1);
        return Ok(());
    }
    let pw = read_password("Master password: ")?;
    let (dek, header) = Vault::unlock_dek(&path, pw.as_bytes())?;
    drop(pw);
    // Validate the key against the vault before handing it to the agent.
    let v = Vault::open_with_dek(&path, dek.clone())?;
    v.audit("unlock", None, &[], Some(&format!("{minutes} min")))?;
    drop(v);

    let exe = std::env::current_exe()?;
    let mut child = Command::new(exe)
        .args(["__agent", "--timeout", &(minutes.max(1) * 60).to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    {
        let mut stdin = child.stdin.take().ok_or_else(|| CliError::generic("agent stdin unavailable"))?;
        let line = Zeroizing::new(format!(
            "{}:{}\n",
            sv_core::paths::id_hex(&header.vault_id),
            data_encoding::HEXLOWER.encode(dek.expose())
        ));
        stdin.write_all(line.as_bytes())?;
    }
    for _ in 0..60 {
        if sv_agent::status(&header.vault_id).is_some() {
            if ctx.global.json {
                return print_json(&json!({"unlocked": true, "timeout_minutes": minutes}));
            }
            eprintln!("Unlocked. Locks after {minutes} min of inactivity, or now with `sv lock`.");
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    Err(CliError::generic("the unlock agent did not start"))
}

pub fn agent_main(timeout_secs: u64) -> CliResult {
    sv_platform::detach_session();
    let raw = sv_platform::read_stdin_secret(256)?;
    let line = std::str::from_utf8(&raw).map_err(|_| CliError::usage("bad agent input"))?;
    let (id_hex, key_hex) = line.trim().split_once(':').ok_or_else(|| CliError::usage("bad agent input"))?;
    let id_bytes = data_encoding::HEXLOWER.decode(id_hex.as_bytes()).map_err(|_| CliError::usage("bad vault id"))?;
    let id: [u8; 16] = id_bytes.try_into().map_err(|_| CliError::usage("bad vault id"))?;
    let key =
        Zeroizing::new(data_encoding::HEXLOWER.decode(key_hex.as_bytes()).map_err(|_| CliError::usage("bad key"))?);
    let dek = sv_crypto::SecretKey::from_slice(&key)?;
    drop(key);
    drop(raw);
    sv_agent::serve(id, dek, Duration::from_secs(timeout_secs))?;
    Ok(())
}

pub fn lock(ctx: &Ctx) -> CliResult {
    let header = Vault::peek_header(&ctx.vault_path())?;
    let was = sv_agent::lock(&header.vault_id).map_err(|e| CliError::generic(e.to_string()))?;
    if ctx.global.json {
        return print_json(&json!({"locked": true, "agent_was_running": was}));
    }
    eprintln!("{}", if was { "Locked." } else { "Already locked." });
    Ok(())
}

pub fn status(ctx: &Ctx, accept_rollback: bool, yes: bool) -> CliResult {
    let path = ctx.vault_path();
    let (profile, source) = ctx.profile()?;
    let source_txt = match &source {
        ProfileSource::Flag => "--profile / SV_PROFILE".to_string(),
        ProfileSource::Project(p) => p.display().to_string(),
        ProfileSource::Default => "default".to_string(),
    };
    if !path.exists() {
        if ctx.global.json {
            return print_json(&json!({"vault": path, "exists": false, "profile": profile}));
        }
        println!("Vault:    {} (not created yet — run `sv init`)", path.display());
        return Ok(());
    }
    let header = Vault::peek_header(&path)?;
    let agent = sv_agent::status(&header.vault_id);
    if accept_rollback {
        let mut v = ctx.open_allow_rollback()?;
        match describe_rollback(&v) {
            Some(why) => {
                confirm(&format!("{why}. Accept this vault as the current one?"), yes)?;
                v.accept_current_generation()?;
                eprintln!("Current vault state accepted.");
            }
            None => eprintln!("No rollback detected: nothing to accept."),
        }
    }
    if ctx.global.json {
        return print_json(&json!({
            "vault": path, "exists": true,
            "vault_id": sv_core::paths::id_hex(&header.vault_id),
            "format_version": header.format_version,
            "kdf": {"algorithm": "argon2id", "m_kib": header.kdf.m_kib, "t": header.kdf.t, "p": header.kdf.p},
            "aead": "aes-256-gcm",
            "profile": profile, "profile_source": source_txt,
            "unlocked": agent.is_some(),
            "locks_in_seconds": agent.map(|a| a.expires_in),
        }));
    }
    println!("Vault:    {}", path.display());
    println!("Id:       {}", sv_core::paths::id_hex(&header.vault_id));
    println!(
        "Format:   v{} · Argon2id {}, t={}, p={} · AES-256-GCM",
        header.format_version,
        fmt_mem(header.kdf.m_kib),
        header.kdf.t,
        header.kdf.p
    );
    println!("Profile:  {profile} (from {source_txt})");
    match agent {
        Some(a) => println!("State:    unlocked, locks in {} min", a.expires_in / 60 + 1),
        None => println!("State:    locked"),
    }
    Ok(())
}

// ---- passwords and keys ------------------------------------------------------

fn open_with_current_password(ctx: &Ctx) -> CliResult<(Vault, Zeroizing<String>)> {
    let path = ctx.vault_path();
    let pw = read_password("Current master password: ")?;
    let v = Vault::open_with_password(&path, pw.as_bytes())?;
    Ok((v, pw))
}

pub fn passwd(ctx: &Ctx, kdf: &KdfArgs, rotate_key: bool) -> CliResult {
    let (mut v, old) = open_with_current_password(ctx)?;
    // SV_PASSWORD holds the *current* password in scripts; the new one comes
    // from SV_NEW_PASSWORD or the terminal, never from SV_PASSWORD.
    let new_pw = read_new_password(kdf, "SV_NEW_PASSWORD")?;
    if *new_pw == *old {
        return Err(CliError::usage("the new password is the same as the current one"));
    }
    let params = kdf_params(kdf)?;
    if rotate_key {
        v.rotate_data_key(new_pw.as_bytes(), params)?;
        v.audit("passwd+rotate", None, &[], None)?;
        lock_agent(&v);
        eprintln!("Master password changed and data key rotated: old copies of the vault no longer");
        eprintln!("help to read anything written from now on. The recovery key was removed:");
        eprintln!("run `sv recovery create` for a new one.");
    } else {
        v.change_password(new_pw.as_bytes(), params)?;
        v.audit("passwd", None, &[], None)?;
        eprintln!("Master password changed (the data key was re-wrapped, not rotated).");
        eprintln!("Someone holding an old copy of the vault AND the old password could still read");
        eprintln!("that copy. If the old password may be compromised, run `sv passwd --rotate-key`.");
    }
    Ok(())
}

/// Stop the unlock agent after a key rotation: it holds the old key.
fn lock_agent(v: &Vault) {
    let _ = sv_agent::lock(&v.header().vault_id);
}

pub fn upgrade(ctx: &Ctx, kdf: &KdfArgs) -> CliResult {
    let (mut v, pw) = open_with_current_password(ctx)?;
    let before = v.header().kdf;
    let params = kdf_params(kdf)?;
    v.change_password(pw.as_bytes(), params)?;
    v.audit("upgrade", None, &[], None)?;
    if ctx.global.json {
        return print_json(&json!({
            "before": {"m_kib": before.m_kib, "t": before.t, "p": before.p},
            "after": {"m_kib": params.m_kib, "t": params.t, "p": params.p},
        }));
    }
    eprintln!(
        "Key derivation updated: {}/t={}/p={} → {}/t={}/p={}",
        fmt_mem(before.m_kib),
        before.t,
        before.p,
        fmt_mem(params.m_kib),
        params.t,
        params.p
    );
    Ok(())
}

pub fn recovery(ctx: &Ctx, cmd: &RecoveryCmd) -> CliResult {
    match cmd {
        RecoveryCmd::Create => {
            let (mut v, pw) = open_with_current_password(ctx)?;
            if v.has_recovery()? {
                confirm(
                    "A recovery key exists. Replace it (the data key is rotated so the old one stops working)?",
                    false,
                )?;
                // Re-wrapping alone would leave the old key able to open old
                // copies of the vault and everything written later: rotate.
                let kdf = v.header().kdf;
                v.rotate_data_key(pw.as_bytes(), kdf)?;
                lock_agent(&v);
            }
            let key = v.create_recovery()?;
            v.audit("recovery-create", None, &[], None)?;
            if ctx.global.json {
                return print_json(&json!({"recovery_key": &*key}));
            }
            print_recovery(&key);
        }
        RecoveryCmd::Remove { yes } => {
            let (mut v, pw) = open_with_current_password(ctx)?;
            if !v.has_recovery()? {
                return Err(CoreError::NoRecovery.into());
            }
            confirm("Remove the recovery key? A forgotten password will then mean lost secrets.", *yes)?;
            let kdf = v.header().kdf;
            v.rotate_data_key(pw.as_bytes(), kdf)?;
            lock_agent(&v);
            v.audit("recovery-remove", None, &[], None)?;
            eprintln!("Recovery key removed, and the data key rotated so it no longer opens anything new.");
        }
        RecoveryCmd::Status => {
            let v = ctx.open()?;
            let has = v.has_recovery()?;
            if ctx.global.json {
                return print_json(&json!({"recovery_key": has}));
            }
            println!(
                "{}",
                if has {
                    "A recovery key is configured."
                } else {
                    "No recovery key. Create one with `sv recovery create`."
                }
            );
        }
    }
    Ok(())
}

pub fn recover(ctx: &Ctx, kdf: &KdfArgs) -> CliResult {
    let path = ctx.vault_path();
    let key = match crate::app::env_secret("SV_RECOVERY_KEY")? {
        Some(k) => k,
        None => sv_platform::read_hidden("Recovery key: ")?,
    };
    let new_pw = read_new_password(kdf, crate::app::ENV_PASSWORD)?;
    let params = kdf_params(kdf)?;
    let v = Vault::recover(&path, &key, new_pw.as_bytes(), params)?;
    v.audit("recover", None, &[], None)?;
    eprintln!("Access restored with the recovery key; new master password set.");
    eprintln!("The recovery key still works. If it may be exposed, run `sv recovery create` to replace it");
    eprintln!("(this also rotates the data key).");
    Ok(())
}

// ---- import / export / backup --------------------------------------------------

pub fn import(ctx: &Ctx, file: &Path, overwrite: bool, delete: bool) -> CliResult {
    let profile = ctx.profile_name()?;
    let stdin = file.as_os_str() == "-";
    if stdin
        && ctx.global.no_agent
        && std::env::var_os(crate::app::ENV_PASSWORD).is_none()
        && !std::io::stderr().is_terminal()
    {
        return Err(CliError::usage("reading .env from stdin needs SV_PASSWORD or a terminal for the password"));
    }
    let mut v = ctx.open()?;
    let text = Zeroizing::new(if stdin {
        let raw = sv_platform::read_stdin_secret(64 * 1024 * 1024)?;
        String::from_utf8(raw.to_vec()).map_err(|_| CliError::usage("stdin is not valid UTF-8"))?
    } else {
        std::fs::read_to_string(file).map_err(|e| CliError::generic(format!("{}: {e}", file.display())))?
    });
    let pairs = dotenv::parse(&text)?;
    warn_sensitive(&pairs.iter().map(|p| p.key.as_str()).collect::<Vec<_>>());
    let existing: Vec<String> = v.list(&profile)?.into_iter().map(|e| e.name).collect();
    let (mut created, mut updated, mut skipped) = (Vec::new(), Vec::new(), Vec::new());
    for p in &pairs {
        if existing.contains(&p.key) && !overwrite {
            skipped.push(p.key.as_str());
            continue;
        }
        match v.set(&profile, &p.key, &p.value)? {
            SetOutcome::Created => created.push(p.key.as_str()),
            SetOutcome::Updated => updated.push(p.key.as_str()),
        }
    }
    let imported: Vec<&str> = created.iter().chain(updated.iter()).copied().collect();
    v.audit("import", Some(&profile), &imported, None)?;
    if delete && !stdin {
        if skipped.is_empty() {
            std::fs::remove_file(file)?;
        } else {
            eprintln!("sv: not deleting {}: some entries were skipped (use --overwrite)", file.display());
        }
    }
    if ctx.global.json {
        return print_json(&json!({"profile": profile, "created": created, "updated": updated, "skipped": skipped}));
    }
    eprintln!(
        "Imported into '{profile}': {} created, {} updated, {} skipped{}",
        created.len(),
        updated.len(),
        skipped.len(),
        if skipped.is_empty() { String::new() } else { format!(" ({}; use --overwrite)", skipped.join(", ")) }
    );
    if delete && !stdin && skipped.is_empty() {
        eprintln!("Deleted {}. Note: on SSDs and copy-on-write filesystems old blocks may persist.", file.display());
    } else if !delete && !stdin {
        eprintln!("The file {} is still in clear on disk. Delete it once you have checked the import.", file.display());
    }
    Ok(())
}

pub fn export(ctx: &Ctx, format: ExportFormat, output: Option<&Path>, yes: bool) -> CliResult {
    let profile = ctx.profile_name()?;
    let v = ctx.open()?;
    let entries = v.entries(&profile)?;
    confirm(&format!("Export {} secret(s) of '{profile}' IN CLEAR?", entries.len()), yes)?;
    let pairs = entries.iter().map(|e| (e.name.as_str(), e.value.as_str()));
    let text: Zeroizing<String> = match format {
        ExportFormat::Dotenv => dotenv::to_dotenv(pairs),
        ExportFormat::Shell => dotenv::to_shell(pairs),
        ExportFormat::Json => {
            let map: serde_json::Map<String, serde_json::Value> =
                pairs.map(|(k, v)| (k.to_string(), serde_json::Value::String(v.to_string()))).collect();
            let s = serde_json::to_string_pretty(&map).map_err(|e| CliError::generic(e.to_string()))?;
            Zeroizing::new(s + "\n")
        }
    };
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    v.audit("export", Some(&profile), &names, output.map(|p| p.display().to_string()).as_deref())?;
    match output {
        Some(path) => {
            write_private_new(path, text.as_bytes())?;
            eprintln!(
                "Wrote {} secret(s) in clear to {} (mode 0600). Delete it when done.",
                entries.len(),
                path.display()
            );
        }
        None => std::io::stdout().write_all(text.as_bytes())?,
    }
    Ok(())
}

fn write_private_new(path: &Path, data: &[u8]) -> CliResult {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| CliError::generic(format!("{}: {e}", path.display())))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

pub fn backup(ctx: &Ctx, dest: &Path) -> CliResult {
    let path = ctx.vault_path();
    Vault::backup_file(&path, dest)?;
    if ctx.global.json {
        return print_json(&json!({"backup": dest}));
    }
    eprintln!("Encrypted backup written to {}. It opens with the same password.", dest.display());
    Ok(())
}

// ---- profiles ------------------------------------------------------------------

pub fn profile(ctx: &Ctx, cmd: &ProfileCmd) -> CliResult {
    match cmd {
        ProfileCmd::List => {
            let active = ctx.profile_name()?;
            let v = ctx.open()?;
            let names = v.list_profiles()?;
            if ctx.global.json {
                return print_json(&json!({"active": active, "profiles": names}));
            }
            for n in names {
                println!("{} {n}", if n == active { "*" } else { " " });
            }
        }
        ProfileCmd::Create { name } => {
            let mut v = ctx.open()?;
            v.create_profile(name)?;
            v.audit("profile-create", Some(name), &[], None)?;
            eprintln!("Profile '{name}' created. Use it here with `sv profile use {name}`.");
        }
        ProfileCmd::Delete { name, yes } => {
            let mut v = ctx.open()?;
            let count = v.entries(name)?.len();
            confirm(&format!("Delete profile '{name}' and its {count} secret(s)?"), *yes)?;
            v.delete_profile(name)?;
            v.audit("profile-delete", Some(name), &[], None)?;
            eprintln!("Profile '{name}' deleted ({count} secret(s)).");
        }
        ProfileCmd::Use { name, create } => {
            sv_core::names::check_profile_name(name)?;
            let mut v = ctx.open()?;
            match v.profile_id(name) {
                Ok(_) => {}
                Err(CoreError::ProfileNotFound(_)) if *create => v.create_profile(name)?,
                Err(e) => return Err(e.into()),
            }
            let file = project::write(&std::env::current_dir()?, name)?;
            eprintln!(
                "This directory now uses profile '{name}' ({}). The file holds no secret: commit it.",
                file.display()
            );
        }
        ProfileCmd::Current => {
            let (name, source) = ctx.profile()?;
            let src = match source {
                ProfileSource::Flag => "--profile / SV_PROFILE".to_string(),
                ProfileSource::Project(p) => p.display().to_string(),
                ProfileSource::Default => "default".to_string(),
            };
            if ctx.global.json {
                return print_json(&json!({"profile": name, "source": src}));
            }
            println!("{name}");
            eprintln!("(from {src})");
        }
    }
    Ok(())
}

// ---- gen -----------------------------------------------------------------------

fn alphabet(c: Charset) -> &'static [u8] {
    match c {
        Charset::Alnum => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        Charset::Hex => b"0123456789abcdef",
        Charset::Base64url => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        Charset::Symbols => {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#%&()*+,-./:;<=>?@[]^_{|}~"
        }
    }
}

/// Uniform random string: rejection sampling avoids modulo bias.
pub fn generate(len: usize, charset: Charset) -> Zeroizing<String> {
    let a = alphabet(charset);
    let n = a.len();
    let limit = 256 - (256 % n);
    let mut out = Zeroizing::new(String::with_capacity(len));
    while out.len() < len {
        let mut buf: [u8; 64] = sv_crypto::random_array();
        for &b in &buf {
            if (b as usize) < limit {
                out.push(a[b as usize % n] as char);
                if out.len() == len {
                    break;
                }
            }
        }
        zeroize::Zeroize::zeroize(&mut buf);
    }
    out
}

pub fn gen(ctx: &Ctx, name: Option<&str>, length: usize, charset: Charset, force: bool) -> CliResult {
    if !(8..=4096).contains(&length) {
        return Err(CliError::usage("--length must be between 8 and 4096"));
    }
    let value = generate(length, charset);
    let Some(name) = name else {
        println!("{}", *value);
        return Ok(());
    };
    sv_core::names::check_secret_name(name)?;
    let profile = ctx.profile_name()?;
    let mut v = ctx.open()?;
    if !force {
        match v.get(&profile, name) {
            Ok(_) => {
                return Err(CliError::usage(format!(
                    "{name} already exists in '{profile}' (use --force to replace it)"
                )))
            }
            Err(CoreError::SecretNotFound(..)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    v.set(&profile, name, &value)?;
    v.audit("gen", Some(&profile), &[name], None)?;
    eprintln!("Generated {name} ({length} characters) in profile '{profile}'. Read it with `sv get {name}`.");
    Ok(())
}

// ---- audit ---------------------------------------------------------------------

pub fn audit(ctx: &Ctx, limit: u32) -> CliResult {
    let v = ctx.open()?;
    let log = v.audit_log(limit)?;
    if ctx.global.json {
        return print_json(&log);
    }
    for e in &log {
        let mut line = format!("{}  {:<15}", fmt_time(e.ts), e.action);
        if let Some(p) = &e.profile {
            line.push_str(&format!(" [{p}]"));
        }
        if !e.names.is_empty() {
            line.push_str(&format!(" {}", e.names.join(", ")));
        }
        if let Some(d) = &e.detail {
            line.push_str(&format!(" ({d})"));
        }
        println!("{line}");
    }
    Ok(())
}

// ---- clipboard -----------------------------------------------------------------

fn copy_to_clipboard(value: &str, timeout: u64) -> CliResult {
    let exe = std::env::current_exe()?;
    let mut command = Command::new(exe);
    command
        .args(["__clip", "--timeout", &timeout.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        // Survive the console window being closed, so the clipboard is
        // always cleared: DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP.
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0000_0008 | 0x0000_0200);
    }
    let mut child = command.spawn()?;
    {
        let mut stdin = child.stdin.take().ok_or_else(|| CliError::generic("clipboard helper unavailable"))?;
        stdin.write_all(value.as_bytes())?;
    }
    let mut status = String::new();
    if let Some(out) = child.stdout.take() {
        let _ = std::io::BufRead::read_line(&mut std::io::BufReader::new(out), &mut status);
    }
    match status.trim() {
        "ok" => Ok(()),
        other => {
            let _ = child.kill();
            Err(CliError::generic(format!(
                "clipboard unavailable{}",
                other.strip_prefix("err ").map(|m| format!(": {m}")).unwrap_or_default()
            )))
        }
    }
}

pub fn clip_main(timeout: u64) -> CliResult {
    sv_platform::detach_session();
    let raw = sv_platform::read_stdin_secret(sv_core::names::MAX_VALUE)?;
    let value = Zeroizing::new(String::from_utf8_lossy(&raw).into_owned());
    drop(raw);
    sv_platform::clipboard::hold(&value, Duration::from_secs(timeout), |r| {
        let mut out = std::io::stdout();
        let _ = match r {
            Ok(()) => writeln!(out, "ok"),
            Err(e) => writeln!(out, "err {e}"),
        };
        let _ = out.flush();
    });
    Ok(())
}

pub fn completions(shell: clap_complete::Shell) -> CliResult {
    use clap::CommandFactory;
    let mut cmd = crate::cli::Cli::command();
    clap_complete::generate(shell, &mut cmd, "sv", &mut std::io::stdout());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_length_and_alphabet() {
        for cs in [Charset::Alnum, Charset::Hex, Charset::Base64url, Charset::Symbols] {
            let s = generate(100, cs);
            assert_eq!(s.len(), 100);
            assert!(s.bytes().all(|b| alphabet(cs).contains(&b)));
        }
        assert_ne!(*generate(32, Charset::Alnum), *generate(32, Charset::Alnum));
    }

    #[test]
    fn generate_is_roughly_uniform() {
        let s = generate(64_000, Charset::Hex);
        let mut counts = [0usize; 16];
        for b in s.bytes() {
            counts[alphabet(Charset::Hex).iter().position(|&c| c == b).unwrap()] += 1;
        }
        // Expected 4000 each; allow a wide margin.
        assert!(counts.iter().all(|&c| (3500..4500).contains(&c)), "{counts:?}");
    }
}
