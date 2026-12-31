//! OS-specific hardening.
//!
//! This is the only crate in the workspace allowed to contain `unsafe`.
//! Every `unsafe` block is a direct, documented libc / Win32 call.

#![deny(unsafe_op_in_unsafe_fn)]

use zeroize::Zeroizing;

#[cfg(unix)]
static ORIGINAL_CORE_SOFT: std::sync::OnceLock<libc::rlim_t> = std::sync::OnceLock::new();

/// Make the current process harder to inspect:
/// - no core dumps (soft `RLIMIT_CORE = 0`) so a crash cannot write keys to
///   disk. Only the soft limit is lowered, and [`restore_core_limit`] puts it
///   back before `sv run` executes another program;
/// - on Linux, `PR_SET_DUMPABLE = 0`, which also blocks `ptrace` attach and
///   `/proc/<pid>/mem` reads by other processes of the same user. It is reset
///   by the kernel on `exec`.
///
/// Best effort: failures are ignored, because refusing to run would not make
/// the user safer.
pub fn harden_process() {
    #[cfg(unix)]
    {
        let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: getrlimit/setrlimit read and write a valid struct.
        unsafe {
            if libc::getrlimit(libc::RLIMIT_CORE, &mut rl) == 0 {
                let _ = ORIGINAL_CORE_SOFT.set(rl.rlim_cur);
                rl.rlim_cur = 0;
                libc::setrlimit(libc::RLIMIT_CORE, &rl);
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl with PR_SET_DUMPABLE takes integer arguments only.
        unsafe {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
    }
}

/// Restore the core-dump soft limit saved by [`harden_process`], so programs
/// started by `sv run` keep the user's own setting.
pub fn restore_core_limit() {
    #[cfg(unix)]
    if let Some(&soft) = ORIGINAL_CORE_SOFT.get() {
        let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: valid struct pointers.
        unsafe {
            if libc::getrlimit(libc::RLIMIT_CORE, &mut rl) == 0 {
                rl.rlim_cur = soft.min(rl.rlim_max);
                libc::setrlimit(libc::RLIMIT_CORE, &rl);
            }
        }
    }
}

/// Read all of stdin into a buffer that is zeroed on drop, bypassing std's
/// process-wide `Stdin` buffer (which would keep a copy for the process
/// lifetime). Each time the buffer grows, the old one is wiped first.
pub fn read_stdin_secret(limit: usize) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(4096));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    loop {
        let n = read_stdin_raw(chunk.as_mut())?;
        if n == 0 {
            return Ok(buf);
        }
        if buf.len() + n > limit {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "input too large"));
        }
        if buf.len() + n > buf.capacity() {
            let mut bigger = Zeroizing::new(Vec::with_capacity((buf.len() + n).max(buf.capacity() * 2)));
            bigger.extend_from_slice(&buf);
            buf = bigger; // the old buffer is zeroized as it drops
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(unix)]
fn read_stdin_raw(chunk: &mut [u8]) -> std::io::Result<usize> {
    loop {
        // SAFETY: chunk is a valid writable buffer of chunk.len() bytes.
        let n = unsafe { libc::read(libc::STDIN_FILENO, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

#[cfg(not(unix))]
fn read_stdin_raw(chunk: &mut [u8]) -> std::io::Result<usize> {
    // Off Unix this goes through std's buffered stdin, which may keep a copy
    // in its internal buffer. Only the clipboard helper and `set` use it there.
    use std::io::Read;
    std::io::stdin().lock().read(chunk)
}

/// Whether `path` is owned by the current user (always true off Unix).
pub fn owned_by_current_user(path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        std::fs::metadata(path).map(|m| m.uid() == me).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        true
    }
}

/// Detach from the controlling terminal (new session), so a background
/// agent survives the terminal being closed. Unix only; no-op elsewhere.
pub fn detach_session() {
    #[cfg(unix)]
    // SAFETY: setsid has no memory-safety preconditions.
    unsafe {
        libc::setsid();
    }
}

/// Restrict permissions of files created from now on to the owner (umask 077).
pub fn private_umask() {
    #[cfg(unix)]
    // SAFETY: umask has no memory-safety preconditions.
    unsafe {
        libc::umask(0o077);
    }
}

/// Ask the OS to keep `len` bytes at `ptr` out of swap. Returns whether it
/// worked. The memory is never unlocked explicitly: pages are released at
/// exit, and unlocking could unlock unrelated data sharing the page.
///
/// # Safety
/// `ptr..ptr+len` must be a valid allocation for the lifetime of the lock.
pub unsafe fn lock_memory(ptr: *mut u8, len: usize) -> bool {
    #[cfg(unix)]
    {
        // SAFETY: caller guarantees the range is valid.
        unsafe { libc::mlock(ptr as *const libc::c_void, len) == 0 }
    }
    #[cfg(windows)]
    {
        // SAFETY: caller guarantees the range is valid.
        unsafe { windows_sys::Win32::System::Memory::VirtualLock(ptr as *const core::ffi::c_void, len) != 0 }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (ptr, len);
        false
    }
}

/// Safe wrapper over [`lock_memory`] for a live buffer.
pub fn lock_slice(buf: &mut [u8]) -> bool {
    // SAFETY: the slice is a valid allocation; the lock outliving it is harmless.
    unsafe { lock_memory(buf.as_mut_ptr(), buf.len()) }
}

/// Check that the process on the other end of a Unix socket runs as the same
/// user as us.
#[cfg(unix)]
pub fn peer_is_same_user(fd: std::os::unix::io::RawFd) -> bool {
    // SAFETY: getuid has no preconditions.
    let me = unsafe { libc::getuid() };
    match peer_uid(fd) {
        Some(uid) => uid == me,
        None => false,
    }
}

#[cfg(target_os = "linux")]
fn peer_uid(fd: std::os::unix::io::RawFd) -> Option<u32> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and len point to valid, correctly sized storage.
    let rc = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len)
    };
    (rc == 0).then_some(cred.uid)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn peer_uid(fd: std::os::unix::io::RawFd) -> Option<u32> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: uid and gid are valid out-pointers.
    let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
    (rc == 0).then_some(uid)
}

/// Fingerprint of a clipboard value, so a delayed clearer can check the
/// clipboard still holds *our* secret before wiping it.
pub fn fingerprint(text: &str) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(text.as_bytes());
    d.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// Clipboard support.
///
/// On Linux (X11/Wayland) clipboard content is owned by a process and
/// disappears when that process exits, so the value is held by a small
/// helper process for the timeout and then cleared. On macOS and Windows the
/// content persists, and the helper clears it after the timeout if it still
/// holds our value.
#[cfg(feature = "clipboard")]
pub mod clipboard {
    use super::*;
    use std::time::Duration;

    /// Put `text` on the clipboard, call `ready` once it is there (or with
    /// the error), keep it for `hold`, then clear it if unchanged.
    pub fn hold(text: &str, hold: Duration, ready: impl FnOnce(Result<(), String>)) {
        let mut cb = match arboard::Clipboard::new() {
            Ok(cb) => cb,
            Err(e) => return ready(Err(e.to_string())),
        };
        if let Err(e) = cb.set_text(text.to_owned()) {
            return ready(Err(e.to_string()));
        }
        let fp = super::fingerprint(text);
        ready(Ok(()));
        std::thread::sleep(hold);
        let current = Zeroizing::new(cb.get_text().unwrap_or_default());
        if super::fingerprint(&current) == fp {
            let _ = cb.clear();
        }
    }
}

/// Stub used when built without clipboard support.
#[cfg(not(feature = "clipboard"))]
pub mod clipboard {
    /// Always fails: built without clipboard support.
    pub fn hold(_text: &str, _hold: std::time::Duration, ready: impl FnOnce(Result<(), String>)) {
        ready(Err("built without clipboard support".into()))
    }
}

/// Prompt for a password on the controlling terminal (`/dev/tty` on Unix,
/// the console on Windows), even when stdin is redirected. Input is not echoed.
pub fn prompt_tty(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

/// Read a secret line. On a terminal the input is not echoed (via
/// `rpassword`, which uses termios on Unix and the console API on Windows).
/// Without a terminal (pipes, CI) the line is read from stdin.
pub fn read_hidden(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    use std::io::{BufRead, IsTerminal};
    if std::io::stdin().is_terminal() {
        Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
    } else {
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().lock().read_line(&mut line)?;
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        Ok(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable() {
        assert_eq!(fingerprint("a"), fingerprint("a"));
        assert_ne!(fingerprint("a"), fingerprint("b"));
        assert_eq!(fingerprint("a").len(), 32);
    }

    #[test]
    fn harden_does_not_panic() {
        harden_process();
    }

    #[test]
    fn lock_small_buffer() {
        let mut b = Box::new([0u8; 32]);
        // May fail under strict RLIMIT_MEMLOCK; must not crash.
        let _ = unsafe { lock_memory(b.as_mut_ptr(), 32) };
    }
}
