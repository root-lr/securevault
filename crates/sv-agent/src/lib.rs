//! Unlock agent.
//!
//! `sv unlock` starts a background process holding the vault's data key
//! (DEK) in `mlock`ed memory. Later `sv` commands ask it for the key over a
//! Unix socket instead of prompting for the password again.
//!
//! Protections:
//! - the socket lives in a `0700` directory and is created under umask 077;
//! - every connection's peer UID is checked against the agent's UID;
//! - the agent exits (and zeroes the key) after an idle timeout or on `lock`;
//! - the agent disables core dumps and, on Linux, `ptrace` attach.
//!
//! Non-goal: protecting against code already running as the same user,
//! which could equally read the vault while the user types the password.
//! See `THREAT_MODEL.md`.
//!
//! Protocol: one JSON request line, one JSON response line, then close.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use sv_crypto::SecretKey;

/// Default idle timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Absolute lifetime of an agent, whatever its activity: a prompt hook
/// calling `sv` every minute cannot keep the key in memory forever.
pub const MAX_LIFETIME: Duration = Duration::from_secs(8 * 3600);

/// Request sent to the agent.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Liveness and status.
    Status,
    /// Ask for the DEK of `vault_id` (hex).
    GetKey {
        /// Expected vault id, hex.
        vault_id: String,
    },
    /// Zero the key and exit.
    Lock,
}

/// Response from the agent.
#[derive(Default, Serialize, Deserialize)]
pub struct Response {
    /// Whether the request succeeded.
    pub ok: bool,
    /// Error message when `ok` is false.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error: Option<String>,
    /// Vault id served by this agent.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub vault_id: Option<String>,
    /// Seconds before the agent locks itself if unused.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub expires_in: Option<u64>,
    /// DEK, hex (only for `get_key`).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub key: Option<String>,
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("ok", &self.ok)
            .field("error", &self.error)
            .field("vault_id", &self.vault_id)
            .field("expires_in", &self.expires_in)
            .field("key", &self.key.as_ref().map(|_| "***"))
            .finish()
    }
}

/// Socket path for a vault id.
pub fn socket_path(vault_id: &[u8; 16]) -> PathBuf {
    let hex = sv_core::paths::id_hex(vault_id);
    sv_core::paths::state_dir().join(format!("agent-{}.sock", &hex[..16]))
}

/// Error talking to an agent that exists but did not answer properly.
#[derive(Debug)]
pub struct AgentError(pub String);

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AgentError {}

/// Status reported by a running agent.
#[derive(Debug, Clone)]
pub struct Status {
    /// Seconds before automatic lock.
    pub expires_in: u64,
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use zeroize::Zeroizing;

    const MAX_MSG: usize = 4096;

    enum Conn {
        /// No agent: nothing listens on the socket path.
        Absent {
            stale_socket: bool,
        },
        Up(UnixStream),
    }

    fn connect(vault_id: &[u8; 16]) -> Result<Conn, AgentError> {
        let path = socket_path(vault_id);
        match UnixStream::connect(&path) {
            Ok(s) => Ok(Conn::Up(s)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Conn::Absent { stale_socket: false }),
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => Ok(Conn::Absent { stale_socket: true }),
            Err(e) => Err(AgentError(format!("cannot reach the unlock agent: {e}"))),
        }
    }

    /// Read one line (up to MAX_MSG bytes) straight from the socket into a
    /// zeroizing buffer: no intermediate `BufReader` keeps a copy.
    fn read_line_secret(mut stream: &UnixStream) -> std::io::Result<Zeroizing<Vec<u8>>> {
        let mut buf = Zeroizing::new(vec![0u8; MAX_MSG]);
        let mut len = 0;
        while len < MAX_MSG {
            let n = stream.read(&mut buf[len..])?;
            if n == 0 {
                break;
            }
            len += n;
            if buf[..len].contains(&b'\n') {
                break;
            }
        }
        buf.truncate(len);
        Ok(buf)
    }

    fn call(vault_id: &[u8; 16], req: &Request) -> Result<Option<Response>, AgentError> {
        let stream = match connect(vault_id)? {
            Conn::Absent { .. } => return Ok(None),
            Conn::Up(s) => s,
        };
        let io = |e: std::io::Error| AgentError(format!("unlock agent did not answer: {e}"));
        stream.set_read_timeout(Some(Duration::from_secs(3))).map_err(io)?;
        stream.set_write_timeout(Some(Duration::from_secs(3))).map_err(io)?;
        // Mutual check: the socket must belong to us, not to another user.
        if !sv_platform::peer_is_same_user(stream.as_raw_fd()) {
            return Err(AgentError("the agent socket belongs to another user".into()));
        }
        let mut line = serde_json::to_string(req).map_err(|e| AgentError(e.to_string()))?;
        line.push('\n');
        (&stream).write_all(line.as_bytes()).map_err(io)?;
        let resp = read_line_secret(&stream).map_err(io)?;
        serde_json::from_slice(&resp).map(Some).map_err(|_| AgentError("malformed agent response".into()))
    }

    /// Ask a running agent for the DEK of this vault. `None` when no agent
    /// runs or it cannot help; callers then fall back to the password.
    pub fn request_key(vault_id: &[u8; 16]) -> Option<SecretKey> {
        let hex = sv_core::paths::id_hex(vault_id);
        let mut resp = call(vault_id, &Request::GetKey { vault_id: hex }).ok()??;
        if !resp.ok {
            return None;
        }
        let key_hex = Zeroizing::new(resp.key.take()?);
        let bytes = Zeroizing::new(data_encoding::HEXLOWER.decode(key_hex.as_bytes()).ok()?);
        SecretKey::from_slice(&bytes).ok()
    }

    /// Status of the agent for this vault, if one is running.
    pub fn status(vault_id: &[u8; 16]) -> Option<Status> {
        let resp = call(vault_id, &Request::Status).ok()??;
        resp.ok.then(|| Status { expires_in: resp.expires_in.unwrap_or(0) })
    }

    /// Ask the agent to lock. `Ok(true)` if an agent was running and locked,
    /// `Ok(false)` if none was running, `Err` if one may be running but did
    /// not confirm (its socket is then left alone).
    pub fn lock(vault_id: &[u8; 16]) -> Result<bool, AgentError> {
        if let Conn::Absent { stale_socket } = connect(vault_id)? {
            if stale_socket {
                // Nothing listens: a crashed agent left its socket behind.
                let _ = std::fs::remove_file(socket_path(vault_id));
            }
            return Ok(false);
        }
        match call(vault_id, &Request::Lock)? {
            Some(r) if r.ok => Ok(true),
            Some(_) => Err(AgentError("the agent refused to lock".into())),
            None => Ok(false),
        }
    }

    struct State {
        key: Option<SecretKey>,
        vault_hex: String,
        started: Instant,
        last_used: Instant,
        timeout: Duration,
    }

    impl State {
        fn remaining(&self) -> u64 {
            let idle = self.timeout.saturating_sub(self.last_used.elapsed());
            let life = MAX_LIFETIME.saturating_sub(self.started.elapsed());
            idle.min(life).as_secs()
        }
        fn expired(&self) -> bool {
            self.last_used.elapsed() >= self.timeout || self.started.elapsed() >= MAX_LIFETIME
        }
        fn wipe(&mut self) {
            self.key = None; // SecretKey zeroizes on drop
        }
    }

    fn bind(path: &std::path::Path) -> std::io::Result<Option<UnixListener>> {
        match UnixListener::bind(path) {
            Ok(l) => Ok(Some(l)),
            Err(e) if e.kind() == ErrorKind::AddrInUse => match UnixStream::connect(path) {
                // A live agent already serves this vault.
                Ok(_) => Ok(None),
                Err(_) => {
                    std::fs::remove_file(path)?;
                    UnixListener::bind(path).map(Some)
                }
            },
            Err(e) => Err(e),
        }
    }

    /// Run the agent in the current process until timeout or `lock`.
    /// The caller passes the DEK; it is locked in memory here.
    pub fn serve(vault_id: [u8; 16], mut dek: SecretKey, timeout: Duration) -> std::io::Result<()> {
        sv_platform::harden_process();
        sv_platform::private_umask();
        sv_platform::lock_slice(dek.bytes_mut());

        sv_core::paths::ensure_state_dir()?;
        let path = socket_path(&vault_id);
        let Some(listener) = bind(&path)? else {
            return Ok(());
        };
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        let my_inode = std::fs::metadata(&path)?.ino();

        let now = Instant::now();
        let state = Arc::new(Mutex::new(State {
            key: Some(dek),
            vault_hex: sv_core::paths::id_hex(&vault_id),
            started: now,
            last_used: now,
            timeout,
        }));

        // Watchdog: exit (wiping the key) on idle timeout, on maximum
        // lifetime, or when our socket was removed or replaced, in which
        // case nobody could reach us to lock us any more.
        {
            let state = Arc::clone(&state);
            let path = path.clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_millis(500));
                let orphaned = std::fs::metadata(&path).map(|m| m.ino() != my_inode).unwrap_or(true);
                let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                if s.expired() || orphaned {
                    s.wipe();
                    if !orphaned {
                        let _ = std::fs::remove_file(&path);
                    }
                    std::process::exit(0);
                }
            });
        }

        for conn in listener.incoming() {
            let Ok(stream) = conn else { continue };
            if !sv_platform::peer_is_same_user(stream.as_raw_fd()) {
                continue;
            }
            // Short timeout: a silent client must not block others for long.
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let mut line = String::new();
            if BufReader::new(Read::take(&stream, MAX_MSG as u64)).read_line(&mut line).is_err() {
                continue;
            }
            let req: Request = match serde_json::from_str(&line) {
                Ok(r) => r,
                Err(_) => {
                    let _ = reply(&stream, &Response { error: Some("bad request".into()), ..Default::default() });
                    continue;
                }
            };
            let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
            if s.expired() {
                continue; // the watchdog is about to exit
            }
            match req {
                Request::Status => {
                    let r = Response {
                        ok: true,
                        vault_id: Some(s.vault_hex.clone()),
                        expires_in: Some(s.remaining()),
                        ..Default::default()
                    };
                    let _ = reply(&stream, &r);
                }
                Request::GetKey { vault_id } => {
                    if vault_id != s.vault_hex {
                        let _ =
                            reply(&stream, &Response { error: Some("different vault".into()), ..Default::default() });
                        continue;
                    }
                    let Some(k) = &s.key else { continue };
                    let key_hex = Zeroizing::new(data_encoding::HEXLOWER.encode(k.expose()));
                    s.last_used = Instant::now();
                    let mut r = Response { ok: true, key: Some(key_hex.to_string()), ..Default::default() };
                    let _ = reply(&stream, &r);
                    drop(r.key.take().map(Zeroizing::new));
                }
                Request::Lock => {
                    s.wipe();
                    let _ = reply(&stream, &Response { ok: true, ..Default::default() });
                    let _ = std::fs::remove_file(&path);
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn reply(mut stream: &UnixStream, r: &Response) -> std::io::Result<()> {
        let mut line = Zeroizing::new(serde_json::to_string(r).map_err(std::io::Error::other)?);
        line.push('\n');
        stream.write_all(line.as_bytes())
    }
}

#[cfg(unix)]
pub use unix::{lock, request_key, serve, status};

/// Whether this platform supports the agent.
pub const SUPPORTED: bool = cfg!(unix);

#[cfg(not(unix))]
mod fallback {
    use super::*;
    /// Not supported on this platform.
    pub fn request_key(_vault_id: &[u8; 16]) -> Option<SecretKey> {
        None
    }
    /// Not supported on this platform.
    pub fn status(_vault_id: &[u8; 16]) -> Option<Status> {
        None
    }
    /// Not supported on this platform.
    pub fn lock(_vault_id: &[u8; 16]) -> Result<bool, AgentError> {
        Ok(false)
    }
    /// Not supported on this platform.
    pub fn serve(_vault_id: [u8; 16], _dek: SecretKey, _timeout: Duration) -> std::io::Result<()> {
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "the unlock agent is not supported on this OS yet"))
    }
}
#[cfg(not(unix))]
pub use fallback::{lock, request_key, serve, status};

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn serve_get_lock() {
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("SV_STATE_DIR", dir.path());
        let id = [9u8; 16];
        let dek = SecretKey::random();
        let expected = *dek.expose();
        let h = std::thread::spawn(move || serve(id, dek, Duration::from_secs(30)).unwrap());
        for _ in 0..50 {
            if socket_path(&id).exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(status(&id).unwrap().expires_in > 0);
        assert_eq!(request_key(&id).unwrap().expose(), &expected);
        assert!(request_key(&[1u8; 16]).is_none(), "other vault id");
        assert!(lock(&id).unwrap());
        assert!(!lock(&id).unwrap(), "second lock: nothing running");
        h.join().unwrap();
        assert!(!socket_path(&id).exists());
        assert!(request_key(&id).is_none());
    }
}
