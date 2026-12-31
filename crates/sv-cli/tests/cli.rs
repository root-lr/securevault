//! End-to-end tests of the `sv` binary.

use assert_cmd::Command;
use predicates::prelude::*;
use std::path::{Path, PathBuf};

const PW: &str = "Tr0mbone-Lagune-42";

/// A command with an empty environment except what `sv` needs (and what
/// Windows needs to start any process).
fn bare_sv(dir: &Path) -> Command {
    let mut c = Command::cargo_bin("sv").unwrap();
    c.current_dir(dir).env_clear();
    for k in ["PATH", "SYSTEMROOT", "WINDIR"] {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    c.env("HOME", dir);
    c
}

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        Env { dir: tempfile::tempdir().unwrap() }
    }
    fn vault(&self) -> PathBuf {
        self.dir.path().join("vault/vault.db")
    }
    fn path(&self) -> &Path {
        self.dir.path()
    }
    fn sv(&self) -> Command {
        let mut c = bare_sv(self.dir.path());
        c.env("SV_VAULT", self.vault())
            .env("SV_STATE_DIR", self.dir.path().join("state"))
            .env("SV_PASSWORD", PW)
            .env("SV_INSECURE_FAST_KDF", "1")
            .arg("--no-agent");
        c
    }
    fn init(&self) -> &Self {
        self.sv().arg("init").assert().success();
        self
    }
    fn set(&self, name: &str, value: &str) -> &Self {
        self.sv().args(["set", name]).write_stdin(value).assert().success();
        self
    }
}

#[test]
fn init_twice_fails_with_vault_code() {
    let e = Env::new();
    e.init();
    e.sv().arg("init").assert().code(5).stderr(predicate::str::contains("already exists"));
}

#[test]
fn missing_vault_has_vault_code() {
    let e = Env::new();
    e.sv().arg("list").assert().code(5).stderr(predicate::str::contains("sv init"));
}

#[test]
fn set_get_list_rm() {
    let e = Env::new();
    e.init().set("API_KEY", "abc\n").set("DB_URL", "postgres://x");
    e.sv().args(["get", "API_KEY"]).assert().success().stdout("abc\n");
    e.sv().args(["get", "-n", "API_KEY"]).assert().success().stdout("abc");
    e.sv()
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("API_KEY").and(predicate::str::contains("DB_URL")))
        .stdout(predicate::str::contains("abc").not());
    e.sv().args(["rm", "API_KEY"]).assert().code(2).stderr(predicate::str::contains("--yes"));
    e.sv().args(["rm", "API_KEY", "--yes"]).assert().success();
    e.sv().args(["get", "API_KEY"]).assert().code(4);
}

#[test]
fn json_outputs() {
    let e = Env::new();
    e.init().set("K", "v");
    let out = e.sv().args(["--json", "list"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[0]["name"], "K");
    let out = e.sv().args(["--json", "get", "K"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["value"], "v");
}

#[test]
fn invalid_names_are_rejected() {
    let e = Env::new();
    e.init();
    e.sv().args(["set", "1BAD"]).write_stdin("x").assert().code(2);
    e.sv().args(["--profile", "../x", "list"]).assert().code(2);
}

#[test]
fn wrong_password_has_auth_code() {
    let e = Env::new();
    e.init();
    e.sv().env("SV_PASSWORD", "nope-nope-nope").arg("list").assert().code(3);
}

#[test]
fn weak_password_rejected_at_init() {
    let e = Env::new();
    e.sv().env("SV_PASSWORD", "short").arg("init").assert().code(2).stderr(predicate::str::contains("too weak"));
    assert!(!e.vault().exists());
    e.sv().env("SV_PASSWORD", "short").args(["init", "--allow-weak-password"]).assert().success();
}

#[cfg(unix)]
#[test]
fn run_injects_secrets_and_hides_sv_password() {
    let e = Env::new();
    e.init().set("DB_URL", "postgres://u:p@h/db").set("OTHER", "o");
    e.sv()
        .args(["run", "--", "sh", "-c", "echo \"$DB_URL|${OTHER}|${SV_PASSWORD:-none}\""])
        .assert()
        .success()
        .stdout("postgres://u:p@h/db|o|none\n");
    e.sv()
        .env("SV_NEW_PASSWORD", "x")
        .env("SV_RECOVERY_KEY", "y")
        .args(["run", "--", "sh", "-c", "echo \"${SV_NEW_PASSWORD:-none}|${SV_RECOVERY_KEY:-none}\""])
        .assert()
        .success()
        .stdout("none|none\n");
    e.sv()
        .args(["run", "--only", "OTHER", "--", "sh", "-c", "echo \"${DB_URL:-absent}|$OTHER\""])
        .assert()
        .success()
        .stdout("absent|o\n");
    e.sv().args(["run", "--only", "NOPE", "--", "true"]).assert().code(4);
    e.sv().args(["run", "--", "sh", "-c", "exit 7"]).assert().code(7);
    e.sv().args(["run", "--", "/nonexistent/program"]).assert().code(127);
}

#[test]
fn import_export_roundtrip() {
    let e = Env::new();
    e.init();
    let env_file = e.path().join(".env");
    std::fs::write(&env_file, "A=1\nexport B=\"two\\nlines\"\nC='a # b'\n# c\nD=x # comment\n").unwrap();
    e.sv().args(["import", ".env"]).assert().success().stderr(predicate::str::contains("still in clear"));
    e.sv().args(["import", ".env", "--delete"]).assert().success().stderr(predicate::str::contains("4 skipped"));
    assert!(env_file.exists(), "not deleted when entries were skipped");
    e.sv().args(["import", ".env", "--overwrite", "--delete"]).assert().success();
    assert!(!env_file.exists());

    e.sv().args(["export"]).assert().code(2);
    let out = e.sv().args(["export", "--yes", "--format", "json"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["B"], "two\nlines");
    assert_eq!(v["D"], "x");

    // Re-import the dotenv export into another profile: identical values.
    e.sv().args(["export", "--yes", "-o", "out.env"]).assert().success();
    e.sv().args(["profile", "create", "copy"]).assert().success();
    e.sv().args(["--profile", "copy", "import", "out.env"]).assert().success();
    for k in ["A", "B", "C", "D"] {
        let a = e.sv().args(["get", k]).output().unwrap().stdout;
        let b = e.sv().args(["--profile", "copy", "get", k]).output().unwrap().stdout;
        assert_eq!(a, b, "{k}");
    }
    // Export never overwrites an existing file.
    e.sv().args(["export", "--yes", "-o", "out.env"]).assert().failure();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(e.path().join("out.env")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn project_file_selects_profile() {
    let e = Env::new();
    e.init().set("K", "default-value");
    e.sv().args(["profile", "use", "app-dev"]).assert().code(4);
    e.sv().args(["profile", "use", "app-dev", "--create"]).assert().success();
    assert!(e.path().join(".sv.toml").exists());
    e.set("K", "dev-value");
    e.sv().args(["get", "K"]).assert().stdout("dev-value\n");
    e.sv().args(["--profile", "default", "get", "K"]).assert().stdout("default-value\n");
    let sub = e.path().join("src/deep");
    std::fs::create_dir_all(&sub).unwrap();
    e.sv().current_dir(&sub).args(["get", "K"]).assert().stdout("dev-value\n");
    e.sv().args(["profile", "current"]).assert().stdout("app-dev\n");
    e.sv().args(["profile", "delete", "app-dev", "--yes"]).assert().success();
    e.sv().args(["profile", "delete", "default", "--yes"]).assert().failure();
}

#[test]
fn gen_stores_without_printing() {
    let e = Env::new();
    e.init();
    e.sv().args(["gen", "TOKEN", "--length", "48"]).assert().success().stdout("");
    let out = e.sv().args(["get", "-n", "TOKEN"]).output().unwrap().stdout;
    assert_eq!(out.len(), 48);
    e.sv().args(["gen", "TOKEN"]).assert().code(2);
    e.sv().args(["gen", "TOKEN", "--force"]).assert().success();
    e.sv().args(["gen", "--length", "4"]).assert().code(2);
    e.sv()
        .args(["gen", "--charset", "hex"])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9a-f]{32}\n$").unwrap());
}

#[test]
fn audit_records_reads_without_values() {
    let e = Env::new();
    e.init().set("K", "super-secret-value");
    e.sv().args(["get", "K"]).assert().success();
    e.sv()
        .args(["audit"])
        .assert()
        .success()
        .stdout(predicate::str::contains("get").and(predicate::str::contains("K")))
        .stdout(predicate::str::contains("super-secret-value").not());
}

#[test]
fn passwd_and_recovery() {
    let e = Env::new();
    e.sv().args(["init", "--recovery"]).assert().success();
    e.set("K", "v");
    // init printed the key on stdout; create a fresh one we can capture.
    let out = e.sv().args(["recovery", "create"]).write_stdin("y\n").output().unwrap();
    // No TTY: replacing an existing key requires confirmation, which fails.
    assert_eq!(out.status.code(), Some(2));
    e.sv().args(["recovery", "remove", "--yes"]).assert().success();
    let out = e.sv().args(["recovery", "create"]).output().unwrap();
    assert!(out.status.success());
    let key = String::from_utf8(out.stdout).unwrap().trim().to_string();
    assert!(key.starts_with("SVRK-"));

    e.sv().env("SV_NEW_PASSWORD", PW).arg("passwd").assert().code(2).stderr(predicate::str::contains("same"));
    e.sv().env("SV_NEW_PASSWORD", "Nouvelle-Phrase-2026").arg("passwd").assert().success();
    e.sv().arg("list").assert().code(3);
    e.sv().env("SV_PASSWORD", "Nouvelle-Phrase-2026").args(["get", "K"]).assert().stdout("v\n");

    e.sv().env("SV_RECOVERY_KEY", &key).env("SV_PASSWORD", "Encore-Une-Phrase-99").arg("recover").assert().success();
    e.sv().env("SV_PASSWORD", "Encore-Une-Phrase-99").args(["get", "K"]).assert().stdout("v\n");
    // Rotating the key on password change invalidates the recovery key.
    e.sv()
        .env("SV_PASSWORD", "Encore-Une-Phrase-99")
        .env("SV_NEW_PASSWORD", "Cinquieme-Phrase-55")
        .args(["passwd", "--rotate-key"])
        .assert()
        .success();
    e.sv().env("SV_RECOVERY_KEY", &key).env("SV_PASSWORD", "Sixieme-Phrase-66").arg("recover").assert().code(4);
    e.sv().env("SV_PASSWORD", "Cinquieme-Phrase-55").args(["get", "K"]).assert().stdout("v\n");
    // A malformed key against a vault that has one: wrong-key code.
    e.sv().env("SV_PASSWORD", "Cinquieme-Phrase-55").args(["recovery", "create"]).assert().success();
    e.sv()
        .env("SV_RECOVERY_KEY", "SVRK-AAAA-BBBB")
        .env("SV_PASSWORD", "Encore-Une-Phrase-99")
        .arg("recover")
        .assert()
        .code(3);
}

#[test]
fn backup_is_encrypted_and_opens() {
    let e = Env::new();
    e.init().set("K", "plain-value-123");
    e.sv().args(["backup", "b.db"]).assert().success();
    let raw = std::fs::read(e.path().join("b.db")).unwrap();
    assert!(!raw.windows(15).any(|w| w == b"plain-value-123"));
    e.sv().env("SV_VAULT", e.path().join("b.db")).args(["get", "K"]).assert().stdout("plain-value-123\n");
    e.sv().args(["backup", "b.db"]).assert().failure();
}

#[test]
fn tampering_is_detected() {
    let e = Env::new();
    e.init().set("A", "1").set("B", "2");
    let c = rusqlite::Connection::open(e.vault()).unwrap();
    let rows: Vec<(Vec<u8>, Vec<u8>)> = c
        .prepare("SELECT id, ct FROM entries")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    c.execute("UPDATE entries SET ct = ?1 WHERE id = ?2", rusqlite::params![rows[1].1, rows[0].0]).unwrap();
    drop(c);
    let out = e.sv().args(["list"]).output().unwrap();
    assert_eq!(out.status.code(), Some(6), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn status_without_unlocking() {
    let e = Env::new();
    e.sv().arg("status").env_remove("SV_PASSWORD").assert().success().stdout(predicate::str::contains("not created"));
    e.init();
    e.sv()
        .arg("status")
        .env_remove("SV_PASSWORD")
        .assert()
        .success()
        .stdout(predicate::str::contains("AES-256-GCM").and(predicate::str::contains("locked")));
}

#[test]
fn completions_render() {
    let e = Env::new();
    e.sv().args(["completions", "bash"]).assert().success().stdout(predicate::str::contains("_sv"));
}

#[cfg(unix)]
#[test]
fn agent_unlock_and_lock() {
    let e = Env::new();
    e.init().set("K", "v");
    // Same environment as `e.sv()` but without `--no-agent` and without a password.
    let sv = || {
        let mut c = bare_sv(e.path());
        c.env("SV_VAULT", e.vault()).env("SV_STATE_DIR", e.path().join("state"));
        c
    };
    sv().env("SV_PASSWORD", PW).args(["unlock", "--timeout", "1"]).assert().success();
    // No password available now: only the agent can serve the key.
    sv().args(["get", "K"]).assert().success().stdout("v\n");
    sv().arg("status").assert().stdout(predicate::str::contains("unlocked"));
    sv().arg("lock").assert().success();
    sv().args(["get", "K"]).assert().code(2);
}

#[test]
fn rollback_blocks_reads_until_accepted() {
    let e = Env::new();
    e.init().set("TOKEN", "old");
    e.sv().args(["backup", "old.db"]).assert().success();
    e.set("TOKEN", "new");
    std::fs::copy(e.path().join("old.db"), e.vault()).unwrap();
    for _ in 0..2 {
        e.sv().args(["get", "TOKEN"]).assert().code(6).stderr(predicate::str::contains("OLDER"));
    }
    e.sv().args(["status", "--accept-rollback"]).assert().code(2);
    e.sv().args(["status", "--accept-rollback", "--yes"]).assert().success();
    e.sv().args(["get", "TOKEN"]).assert().success().stdout("old\n");
}

#[test]
fn restored_row_from_backup_is_rejected() {
    let e = Env::new();
    e.init().set("TOKEN", "old");
    e.sv().args(["backup", "old.db"]).assert().success();
    e.set("TOKEN", "new");
    let old_ct: Vec<u8> = rusqlite::Connection::open(e.path().join("old.db"))
        .unwrap()
        .query_row("SELECT ct FROM entries", [], |r| r.get(0))
        .unwrap();
    rusqlite::Connection::open(e.vault()).unwrap().execute("UPDATE entries SET ct = ?1", [old_ct]).unwrap();
    e.sv().args(["get", "TOKEN"]).assert().code(6);
}

#[test]
fn env_parse_errors_do_not_echo_secrets() {
    let e = Env::new();
    e.init();
    std::fs::write(e.path().join(".env"), "KEY=-----BEGIN-----\nMIIEv+QIB/ADAN=Bgkq\n").unwrap();
    e.sv().args(["import", ".env"]).assert().code(2).stderr(predicate::str::contains("MIIE").not());
}

#[test]
fn sensitive_names_warn() {
    let e = Env::new();
    e.init();
    e.sv()
        .args(["set", "LD_PRELOAD"])
        .write_stdin("/tmp/x.so")
        .assert()
        .success()
        .stderr(predicate::str::contains("warning"));
}
