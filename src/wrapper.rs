//! Shared utilities for the wrapper execution path.
//!
//! Used by both the standalone `bin/arapuca` wrapper binary and the
//! selfexec trampoline (`selfexec.rs`). Extracted to avoid
//! duplication between the two paths.

use std::path::PathBuf;

/// Exact standalone-wrapper enforcement contract, independent of serde.
pub const UNIX_SOCKET_CAPABILITY: &str = "arapuca unix-socket-denial-v1\n";

/// Parse the trusted wrapper policy transport, rejecting malformed values.
pub fn deny_unix_sockets_from_env() -> crate::Result<bool> {
    match std::env::var("ARAPUCA_DENY_UNIX_SOCKETS") {
        Ok(v) if v == "1" => Ok(true),
        Ok(v) if v == "0" => Ok(false),
        Err(std::env::VarError::NotPresent) => Ok(false),
        _ => Err(crate::Error::Validation(
            "invalid ARAPUCA_DENY_UNIX_SOCKETS".into(),
        )),
    }
}

/// Validate retained resources before any internal helper socketpairs exist.
pub fn validate_unix_socket_policy(
    profile: &crate::Profile,
    direct_apply: bool,
) -> crate::Result<()> {
    profile.validate_unix_socket_policy()?;
    // The connect policy needs the unotify supervisor, which only
    // the launch topology spawns. Direct apply (arapuca_apply) has
    // no broker: an explicitly requested deny policy must fail
    // closed here instead of installing a policy that silently
    // does nothing — the C header documents unsupported requests
    // as errors. A defaulted policy degrades loudly instead: it is
    // not load-bearing for any other layer.
    if direct_apply {
        let policy_active = matches!(
            profile.effective_unix_socket_connect_policy(),
            crate::UnixSocketConnectPolicy::DenySession
                | crate::UnixSocketConnectPolicy::DenyPrivileged
        );
        if policy_active && profile.unix_socket_connect_policy_explicit() {
            return Err(crate::Error::Validation(
                "unix socket connect policy requires the unotify supervisor and cannot be \
                 enforced by direct apply; opt out with \
                 unix_socket_connect_policy = AllowAll"
                    .into(),
            ));
        }
        if policy_active {
            log::warn!(
                "unix socket connect policy: direct apply has no unotify \
                 supervisor; the platform default is left unenforced"
            );
        }
    }
    #[cfg(seccomp_supported)]
    if profile.deny_unix_sockets {
        if direct_apply {
            crate::seccomp::validate_single_threaded()?;
        }
        crate::seccomp::validate_no_retained_unix_resources()?;
    }
    let _ = direct_apply;
    Ok(())
}

/// Release the pinned wrapper descriptor at the top of the wrapper
/// path.
///
/// Every launcher pins the executable it execs and hands the
/// descriptor here, so the variable is required: a missing value is
/// a launcher/wrapper version mismatch and fails closed exactly like
/// a missing `ARAPUCA_TARGET_FDS` — treating it as absent would leave
/// the descriptor open into the target. Validation is the shared
/// descriptor surface (parses, names an open descriptor, is a
/// regular file) plus the launcher's reservation bound: the pin is
/// dup'ed to 64 or above, outside the extra-FD/internal-pipe
/// remapping range, and a value below that did not come from this
/// launcher.
#[cfg(target_os = "linux")]
pub fn close_wrapper_exec_fd() -> crate::Result<()> {
    const NAME: &str = "ARAPUCA_WRAPPER_EXEC_FD";
    match std::env::var_os(NAME) {
        None => Err(unset_wrapper_exec_fd_error()),
        Some(raw) => close_pinned_wrapper_fd(raw.to_str().unwrap_or_default()),
    }
}

/// The unset-case error, pinned verbatim because it is the
/// co-version contract's diagnostic: it names the variable and the
/// mismatch so a stale launcher pairing is diagnosable from the
/// child's stderr alone.
#[cfg(target_os = "linux")]
fn unset_wrapper_exec_fd_error() -> crate::Error {
    crate::Error::Validation("ARAPUCA_WRAPPER_EXEC_FD not set — launcher/wrapper mismatch".into())
}

#[cfg(target_os = "linux")]
fn close_pinned_wrapper_fd(raw: &str) -> crate::Result<()> {
    const NAME: &str = "ARAPUCA_WRAPPER_EXEC_FD";
    let fd = validate_fd_value(NAME, raw, EnvFdRole::RegularFile)?;
    if fd < 64 {
        return Err(crate::Error::Validation(format!(
            "{NAME} must be the launcher's reserved descriptor (>= 64), got {fd}"
        )));
    }
    // SAFETY: the launcher reserves this descriptor for the executable.
    if unsafe { libc::close(fd) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Whether `fd` is one end of a `socketpair(2)`: a connected
/// AF_UNIX SOCK_STREAM socket whose peer address is unnamed. Used to
/// validate the single descriptor the supervisor topology legitimately
/// hands the wrapper, so a forged env var cannot exempt an arbitrary
/// inherited socket from the deny-unix-sockets scan.
#[cfg(unix)]
pub fn is_socketpair_end(fd: i32) -> bool {
    let mut ty: libc::c_int = 0;
    let mut tlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: getsockopt with live, correctly sized outputs. SO_TYPE
    // reports the type the socket was created with. SO_DOMAIN is not
    // used: it is absent from some libc bindings, and the peer
    // address check below already proves the family.
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            &mut ty as *mut _ as *mut libc::c_void,
            &mut tlen,
        )
    };
    if ret != 0 || ty != libc::SOCK_STREAM {
        return false;
    }
    // A socketpair end has an EMPTY peer address: addrlen is exactly
    // the family field, and the family is AF_UNIX. `sun_path[0] == 0`
    // alone would also match a peer bound to an abstract name, which
    // a socketpair end never has.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let mut alen = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    // SAFETY: getpeername with a live, correctly sized sockaddr.
    let ret =
        unsafe { libc::getpeername(fd, &mut addr as *mut _ as *mut libc::sockaddr, &mut alen) };
    ret == 0
        && addr.sun_family == libc::AF_UNIX as libc::sa_family_t
        && alen as usize == std::mem::size_of::<libc::sa_family_t>()
}

/// The object type a descriptor passed through the environment must
/// have.
///
/// The launcher hands descriptor numbers to its fork children via
/// `ARAPUCA_*_FD` variables. On the library path those are set by the
/// launcher itself, but the variables are visible to any process that
/// can execute the binary, and an unvalidated number aims `close`,
/// `read`, `write` or `execve` at a descriptor of the caller's
/// choosing. Validation is by object type, since that is the only
/// property the kernel exposes without cooperation from whoever
/// opened the descriptor.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvFdRole {
    /// One end of an anonymous pipe: the launcher's audit, sync and
    /// report channels.
    Pipe,
    /// One end of a `socketpair(2)`: the supervisor socket.
    SocketPair,
    /// A regular file pinned for `execve`: the wrapper binary.
    RegularFile,
}

/// Read and validate a descriptor number from the environment.
///
/// Returns `Ok(None)` when the variable is unset — the feature behind
/// it is optional. A variable that is set but does not parse, is not
/// valid UTF-8, does not name an open descriptor, or names a
/// descriptor whose type does not match `role` is a caller/launcher
/// mismatch and fails closed: the alternative is acting on a
/// descriptor chosen by whoever controlled the environment.
#[cfg(unix)]
pub fn env_fd(name: &str, role: EnvFdRole) -> crate::Result<Option<i32>> {
    match std::env::var(name) {
        Ok(v) => validate_fd_value(name, &v, role).map(Some),
        Err(std::env::VarError::NotPresent) => Ok(None),
        // A value the wrapper cannot even read is a mismatch like any
        // other set-but-invalid one, not an unset variable.
        Err(_) => Err(crate::Error::Validation(format!(
            "{name} is not valid UTF-8"
        ))),
    }
}

/// The value-level half of [`env_fd`]: validate a raw variable value
/// as a descriptor number of the expected role. Split out so the
/// required-variable consumers (which own their unset-case message)
/// share the parse/fstat/role validation.
#[cfg(unix)]
fn validate_fd_value(name: &str, raw: &str, role: EnvFdRole) -> crate::Result<i32> {
    let fd: i32 = raw
        .trim()
        .parse()
        .map_err(|_| crate::Error::Validation(format!("invalid {name}: {raw:?}")))?;
    if fd < 0 {
        return Err(crate::Error::Validation(format!(
            "{name} must name a descriptor, got {fd}"
        )));
    }
    // SAFETY: fstat writing into a zeroed, correctly sized struct.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat with a valid pointer to the struct.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(crate::Error::Validation(format!(
            "{name} ({fd}) is not an open descriptor"
        )));
    }
    let matches = match role {
        EnvFdRole::Pipe => (st.st_mode & libc::S_IFMT) == libc::S_IFIFO,
        EnvFdRole::RegularFile => (st.st_mode & libc::S_IFMT) == libc::S_IFREG,
        EnvFdRole::SocketPair => is_socketpair_end(fd),
    };
    if !matches {
        return Err(crate::Error::Validation(format!(
            "{name} ({fd}) does not hold the expected descriptor type"
        )));
    }
    Ok(fd)
}

/// Simple PATH lookup for a command name.
pub fn which(cmd: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let path_str = path_var.to_str()?;
    for dir in path_str.split(':') {
        let candidate = PathBuf::from(dir).join(cmd);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Write an audit status line to the audit FD (if set).
///
/// Writes newline-delimited JSON. Errors are silently ignored — audit
/// is observability, not a security gate.
#[cfg(unix)]
pub fn audit_layer(fd: Option<i32>, layer: &str, ok: bool, error: Option<&str>) {
    audit_layer_status(fd, layer, if ok { "applied" } else { "failed" }, error);
}

/// Emit a layer record with an explicit status string — for layers
/// whose outcome is not binary (e.g. a partially applied override).
/// Both `layer` and `status` are caller-controlled literals; detail
/// is JSON-escaped here.
#[cfg(unix)]
pub fn audit_layer_status(fd: Option<i32>, layer: &str, status: &str, detail: Option<&str>) {
    let Some(fd) = fd else { return };
    let json = if let Some(err) = detail {
        let escaped = json_escape(err);
        format!(r#"{{"layer":"{layer}","status":"{status}","error":"{escaped}"}}"#)
    } else {
        format!(r#"{{"layer":"{layer}","status":"{status}"}}"#)
    };
    let line = format!("{json}\n");
    // SAFETY: fd is a valid descriptor from ARAPUCA_AUDIT_FD, buf/len valid.
    let _ = unsafe { libc::write(fd, line.as_ptr().cast::<libc::c_void>(), line.len()) };
}

/// Escape a string for JSON (RFC 8259): backslash, double-quote,
/// and all control characters below U+0020.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < '\u{0020}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Write a message to stderr using raw libc (async-signal-safe).
#[cfg(unix)]
pub fn write_stderr(msg: &str) {
    let _ = unsafe { libc::write(2, msg.as_ptr().cast::<libc::c_void>(), msg.len()) };
}

/// Outcome of the resolv.conf override, distinguishing the two
/// halves of the operation so the audit record can be truthful
/// about each: the bind mount is what makes DNS capture work; the
/// read-only remount only hardens the file against the target.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvOutcome {
    /// Bind mount and read-only remount both applied: DNS capture is
    /// active and the target cannot rewrite the file.
    Applied,
    /// Bind mount applied (DNS capture works) but the read-only
    /// remount failed: the bind-mounted resolv.conf stays writable by
    /// the target, which can rewrite or empty it to degrade DNS
    /// observability. Egress stays confined by the network namespace.
    Degraded(i32),
    /// Bind mount failed: no override, the target keeps the host
    /// resolv.conf view and DNS capture sees nothing.
    Failed(i32),
}

/// Bind-mount a custom resolv.conf with `nameserver 127.0.0.1` over
/// `/etc/resolv.conf` for DNS capture. Called inside the mount
/// namespace before Landlock.
///
/// Uses PID in the temp filename to avoid races under concurrent
/// launches. Remounts read-only after the bind mount.
#[cfg(target_os = "linux")]
pub fn override_resolv_conf() -> ResolvOutcome {
    // Fail closed: the private per-task temp dir arrives via TMPDIR
    // (minimal_env always sets it on both wrapper paths), and writing
    // the override into host-shared /tmp would contradict the default
    // sandbox paths, which never grant it. A missing value is a
    // launcher/wrapper mismatch, not a fallback case.
    let tmpdir = match std::env::var("TMPDIR") {
        Ok(d) => d,
        Err(_) => {
            write_stderr("arapuca: TMPDIR not set, cannot create resolv.conf override\n");
            return ResolvOutcome::Failed(libc::ENOENT);
        }
    };
    let pid = std::process::id();
    let mut rand_buf = [0u8; 8];
    let rand_hex = if unsafe {
        libc::syscall(
            libc::SYS_getrandom,
            rand_buf.as_mut_ptr(),
            rand_buf.len(),
            0u32,
        )
    } == 8
    {
        rand_buf.iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
    } else {
        String::from("00000000")
    };
    let path = format!("{tmpdir}/.arapuca-resolv-{pid}-{rand_hex}.conf");

    // O_EXCL prevents symlink-following attacks on the temp file.
    use std::io::Write;
    let mut f = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(f) => f,
        Err(_) => {
            // Capture errno before any libc call can clobber it.
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            write_stderr("arapuca: failed to create resolv.conf override\n");
            return ResolvOutcome::Failed(errno);
        }
    };
    if f.write_all(b"nameserver 127.0.0.1\n").is_err() {
        // Same ordering: errno first, then the stderr write and the
        // cleanup unlink (both of which can overwrite errno).
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        write_stderr("arapuca: failed to write resolv.conf override\n");
        let _ = std::fs::remove_file(&path);
        return ResolvOutcome::Failed(errno);
    }
    drop(f);

    let src = match std::ffi::CString::new(path.as_str()) {
        Ok(s) => s,
        Err(_) => return ResolvOutcome::Failed(0),
    };
    let dst = match std::ffi::CString::new("/etc/resolv.conf") {
        Ok(s) => s,
        Err(_) => return ResolvOutcome::Failed(0),
    };

    let ret = unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        write_stderr(&format!(
            "arapuca: resolv.conf bind mount failed: {}\n",
            std::io::Error::last_os_error()
        ));
        let _ = std::fs::remove_file(&path);
        return ResolvOutcome::Failed(errno);
    }

    let ret = unsafe {
        libc::mount(
            std::ptr::null(),
            dst.as_ptr(),
            std::ptr::null(),
            // In a user namespace the nosuid/nodev/noexec flags are
            // LOCKED on the mount: a remount that omits them tries to
            // clear them and the kernel refuses with EPERM. Passing
            // them explicitly preserves them (and is correct for a
            // config file regardless of namespace).
            libc::MS_BIND
                | libc::MS_REMOUNT
                | libc::MS_RDONLY
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOEXEC,
            std::ptr::null(),
        )
    };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        write_stderr(&format!(
            "arapuca: resolv.conf remount-ro failed (errno {errno}): \
             resolv.conf stays writable by the target\n"
        ));
        let _ = std::fs::remove_file(&path);
        return ResolvOutcome::Degraded(errno);
    }

    let _ = std::fs::remove_file(&path);
    ResolvOutcome::Applied
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn wrapper_exec_fd_unset_message_names_the_mismatch() {
        let err = unset_wrapper_exec_fd_error().to_string();
        assert!(
            err.contains("ARAPUCA_WRAPPER_EXEC_FD not set")
                && err.contains("launcher/wrapper mismatch"),
            "the unset case must name the variable and the mismatch: {err}"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn wrapper_exec_fd_garbage_value_names_the_variable() {
        let err = close_pinned_wrapper_fd("not-a-number")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("invalid ARAPUCA_WRAPPER_EXEC_FD"),
            "garbage must get the variable-naming message: {err}"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn wrapper_exec_fd_wrong_type_names_the_variable() {
        let mut fds = [0i32; 2];
        // SAFETY: fds is a valid 2-element array.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let raw = fds[0].to_string();
        let err = close_pinned_wrapper_fd(&raw).unwrap_err().to_string();
        assert!(
            err.contains("ARAPUCA_WRAPPER_EXEC_FD") && err.contains("expected descriptor type"),
            "a non-regular descriptor must fail with the role message: {err}"
        );
        // SAFETY: both pipe ends are ours to close.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn wrapper_exec_fd_below_reservation_bound_is_rejected() {
        // A regular file opened by the test sits below 64: it cannot
        // be the launcher's reserved pin, so it must be rejected
        // before the close ever happens.
        let file = std::fs::File::create(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/target/wrapper-exec-fd-bound-test"
        ))
        .unwrap();
        use std::os::fd::AsRawFd;
        let raw = file.as_raw_fd().to_string();
        let err = close_pinned_wrapper_fd(&raw).unwrap_err().to_string();
        assert!(
            err.contains(">= 64"),
            "a below-reservation descriptor must be rejected: {err}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn env_fd_rejects_missing_and_wrong_role() {
        // A pipe read end must pass the Pipe role, fail RegularFile,
        // and a variable pointing at a non-descriptor must fail closed.
        let mut fds = [0i32; 2];
        // SAFETY: fds is a valid 2-element array.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: close the write end so the read end's role is stable.
        unsafe { libc::close(fds[1]) };
        unsafe { std::env::set_var("ARAPUCA_TEST_ENV_FD", fds[0].to_string()) };
        assert_eq!(
            env_fd("ARAPUCA_TEST_ENV_FD", EnvFdRole::Pipe).unwrap(),
            Some(fds[0])
        );
        assert!(env_fd("ARAPUCA_TEST_ENV_FD", EnvFdRole::RegularFile).is_err());
        assert_eq!(
            env_fd("ARAPUCA_TEST_ENV_FD_UNSET", EnvFdRole::Pipe).unwrap(),
            None
        );
        unsafe { std::env::set_var("ARAPUCA_TEST_ENV_FD", "not-a-number") };
        assert!(env_fd("ARAPUCA_TEST_ENV_FD", EnvFdRole::Pipe).is_err());
        // A negative value names no descriptor and must fail closed.
        unsafe { std::env::set_var("ARAPUCA_TEST_ENV_FD", "-1") };
        assert!(env_fd("ARAPUCA_TEST_ENV_FD", EnvFdRole::Pipe).is_err());
        // The descriptor is real but not open: closing it first makes
        // the role check fail.
        // SAFETY: fd from pipe above.
        unsafe { libc::close(fds[0]) };
        unsafe { std::env::set_var("ARAPUCA_TEST_ENV_FD", fds[0].to_string()) };
        assert!(env_fd("ARAPUCA_TEST_ENV_FD", EnvFdRole::Pipe).is_err());
        unsafe { std::env::remove_var("ARAPUCA_TEST_ENV_FD") };
        unsafe { std::env::remove_var("ARAPUCA_TEST_ENV_FD_UNSET") };
    }

    #[test]
    fn json_escape_plain() {
        assert_eq!(json_escape("hello world"), "hello world");
    }

    /// The degraded resolv.conf record: a partial application must
    /// serialize with its own status, not as an "applied" line with
    /// an error bolted on (that shape would be indistinguishable
    /// from a clean apply downstream).
    #[cfg(unix)]
    #[test]
    fn audit_layer_status_writes_partial_application_records() {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        audit_layer_status(
            Some(fds[1]),
            "ResolvConfOverride",
            "degraded",
            Some("read-only remount failed (errno 1)"),
        );
        unsafe { libc::close(fds[1]) };
        let mut buf = [0u8; 512];
        // SAFETY: read end of the pipe we just wrote to.
        let n = unsafe { libc::read(fds[0], buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        unsafe { libc::close(fds[0]) };
        let line = String::from_utf8_lossy(&buf[..n.max(0) as usize]);
        let expected = "{\"layer\":\"ResolvConfOverride\",\"status\":\"degraded\",\"error\":\"read-only remount failed (errno 1)\"}";
        assert_eq!(line.trim(), expected);
    }

    #[test]
    fn json_escape_quotes_and_backslash() {
        assert_eq!(json_escape(r#"say "hi""#), r#"say \"hi\""#);
        assert_eq!(json_escape(r"back\slash"), r"back\\slash");
    }

    #[test]
    fn json_escape_control_characters() {
        assert_eq!(json_escape("tab\there"), "tab\\u0009here");
        assert_eq!(json_escape("new\nline"), "new\\u000aline");
        assert_eq!(json_escape("\x00null"), "\\u0000null");
        assert_eq!(json_escape("\x1f"), "\\u001f");
    }

    #[test]
    fn json_escape_mixed() {
        assert_eq!(
            json_escape("err: \"bad\\path\"\n"),
            "err: \\\"bad\\\\path\\\"\\u000a"
        );
    }

    #[test]
    fn json_escape_unicode_passthrough() {
        assert_eq!(json_escape("café ☕ 日本語"), "café ☕ 日本語");
    }

    #[test]
    fn json_escape_empty() {
        assert_eq!(json_escape(""), "");
    }

    #[cfg(unix)]
    #[test]
    fn which_finds_known_command() {
        assert!(which("sh").is_some());
    }

    #[test]
    fn which_returns_none_for_missing() {
        assert!(which("__nonexistent_binary_42__").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn which_result_is_file() {
        if let Some(path) = which("sh") {
            assert!(path.is_file());
        }
    }
}

/// Scrub root-derived capabilities for the process about to be
/// exec'd as the sandboxed target.
///
/// `SECBIT_NOROOT` suppresses the full-capability grant the kernel
/// applies at exec for uid 0 in a user namespace; `SECBIT_NOROOT_-
/// LOCKED` makes it irrevocable. Without this, a target running as
/// root inside `unshare --user --map-root-user` retains
/// `CAP_SYS_PTRACE` in the shared namespace, which bypasses both
/// `PR_SET_DUMPABLE=0` and Yama on every same-namespace process —
/// including the unotify supervisor whose seccomp allowlist permits
/// `connect()`, i.e. a memory-corrupted supervisor is a policy
/// bypass. The scrub makes the target capless at the exec boundary.
///
/// The prctl can fail with `EPERM` for a process that holds no
/// capabilities and is not uid 0 in its user namespace — exactly the
/// processes for which the suppressed grant does not exist. That
/// case is a no-op; every other failure is fatal (fail-closed).
// Securebits prctl numbers per the kernel's prctl.h. 27 is
// PR_GET_SECUREBITS — not 29, which is PR_SET_TIMERSLACK: reading
// that instead made the scrub OR the process's timerslack value
// into the securebits it set.
#[cfg(target_os = "linux")]
const PR_SET_SECUREBITS: libc::c_int = 28;
#[cfg(target_os = "linux")]
const PR_GET_SECUREBITS: libc::c_int = 27;

#[cfg(target_os = "linux")]
pub fn scrub_capabilities_for_exec() -> Result<(), String> {
    const SECBIT_NOROOT: libc::c_ulong = 1 << 0;
    const SECBIT_NOROOT_LOCKED: libc::c_ulong = 1 << 1;
    // PR_CAP_AMBIENT_CLEAR_ALL needs no privilege and must run FIRST:
    // SECBIT_NOROOT does not touch the ambient set, so an ambient
    // CAP_SETPCAP would let the prctl below succeed while every other
    // ambient capability (CAP_SYS_PTRACE included) survives into the
    // target — the opposite of "capless at exec".
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
    // SAFETY: prctl with scalar arguments; no pointers involved.
    let ret = unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        // EINVAL is the kernel's answer when ambient capabilities are
        // unsupported (pre-4.3): nothing to clear there.
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(format!("PR_CAP_AMBIENT_CLEAR_ALL: {err}"));
        }
    }

    // OR the bits in instead of replacing the whole set: overwriting
    // would silently clear unlocked bits the parent set (e.g.
    // SECBIT_NO_CAP_AMBIENT_RAISE under systemd) and EPERM when the
    // parent locked any other bit.
    // SAFETY: prctl with scalar arguments; no pointers involved.
    let current = unsafe { libc::prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) };
    let wanted = SECBIT_NOROOT | SECBIT_NOROOT_LOCKED;
    if current >= 0 && (current as libc::c_ulong & wanted) == wanted {
        // Securebits already set (a re-scrub): the capability sets
        // still need the drop below — an early caller may have kept
        // its sets.
        return drop_capability_sets();
    }
    // SAFETY: prctl with scalar arguments; no pointers involved.
    let ret = unsafe {
        libc::prctl(
            PR_SET_SECUREBITS,
            (current.max(0) as libc::c_ulong | wanted) as libc::c_ulong,
            0,
            0,
            0,
        )
    };
    if ret == 0 {
        return drop_capability_sets();
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EPERM) && root_grant_absent() {
        // No root grant can apply — drop the sets anyway so the
        // exec boundary is uniformly capless.
        return drop_capability_sets();
    }
    Err(format!("PR_SET_SECUREBITS: {err}"))
}

/// Empty this process's permitted, effective, and inheritable
/// capability sets, so the payload's execve starts from a truly
/// empty permitted set.
///
/// The securebits and ambient clear above stop the ROOT grant and
/// ambient inheritance, but a capability-launching caller (root, or
/// a service with capabilities) still holds its own sets at the
/// exec boundary — and under no-new-privs the kernel intersects
/// the file-capability grant with that old permitted set
/// (`cap_bprm_creds_from_file`). Live-measured: a root caller whose
/// permitted set survives to the exec re-gains CAP_NET_RAW from a
/// setcap'd binary despite NNP + securebits; with the set emptied
/// first, the same binary execs capless. Dropping is unprivileged
/// (only raising needs CAP_SETPCAP), so it cannot fail closed on
/// permission.
#[cfg(target_os = "linux")]
fn drop_capability_sets() -> Result<(), String> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let hdr = CapHeader {
        version: 0x2008_0522, // _LINUX_CAPABILITY_VERSION_3
        pid: 0,
    };
    let data = [CapData::default(); 2];
    // SAFETY: syscall with valid pointers to const stack structs;
    // pid 0 means "this process", and the drop is always permitted.
    let ret = unsafe { libc::syscall(libc::SYS_capset, &hdr as *const CapHeader, data.as_ptr()) };
    if ret == 0 {
        Ok(())
    } else {
        Err(format!("capset: {}", std::io::Error::last_os_error()))
    }
}

/// True when the exec-time root capability grant cannot apply to
/// this process: not uid 0 in the current user namespace and no
/// permitted capabilities. Uses `capget` rather than
/// `/proc/self/status` because the scrub runs after Landlock, which
/// does not grant /proc.
#[cfg(target_os = "linux")]
fn root_grant_absent() -> bool {
    // The exec-time root grant only exists for a root uid, and only
    // if the bounding set still carries anything that could be
    // re-gained. The permitted set is the wrong signal: it is empty
    // for a root container with cap-drop ALL (which still has the
    // grant masked, but nothing to gain) and non-empty for a non-root
    // service with AmbientCapabilities (which can never gain the
    // root grant at all). Both of those must count as "grant absent"
    // or every launch in them fails.
    // SAFETY: geteuid/getuid take no arguments.
    if unsafe { libc::geteuid() } == 0 || unsafe { libc::getuid() } == 0 {
        // Root uid with an empty permitted set under
        // no-new-privs: nothing can be gained at exec — the kernel
        // intersects file-derived capabilities with the OLD
        // permitted set (cap_bprm_creds_from_file), and NNP is set
        // before this runs. Observed in the wild: root containers
        // and the viveiro agent harness run exactly this shape
        // (uid 0, CapPrm=0, CapBnd full) and every launch failed.
        // SAFETY: prctl with scalar arguments.
        let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } == 1;
        #[cfg(target_os = "linux")]
        if nnp && permitted_set_empty() {
            return true;
        }
        // Otherwise the grant exists unless the bounding set is
        // empty — then no capability can ever be regained.
        // CAP_LAST_CAP is not in libc. 40 (CAP_CHECKPOINT_RESTORE)
        // is the last capability on current kernels; read one past
        // it so the loop covers everything — PR_CAPBSET_READ answers
        // EINVAL above the last capability, treated as "not
        // present".
        for cap in 0..=41 {
            // SAFETY: prctl PR_CAPBSET_READ with a plain capability
            // number.
            let r = unsafe { libc::prctl(libc::PR_CAPBSET_READ, cap, 0, 0, 0) };
            if r > 0 {
                return false;
            }
        }
        return true;
    }
    // Non-root uid: no root grant can ever apply — a setuid-root
    // exec would need a root uid. Under no-new-privs the exec-time
    // gain is intersected with the old permitted set, so a
    // capability held in the permitted set can survive a
    // file-capabilities exec; that is a narrower residual than the
    // old permitted==0 test, which refused every launch for
    // non-root services with AmbientCapabilities.
    // Testing the ambient path itself needs a capability in the
    // permitted set, which the unprivileged test runner does not
    // have; the uid logic is what the unprivileged tests pin.
    true
}

/// Whether this process's permitted capability set is empty.
#[cfg(target_os = "linux")]
fn permitted_set_empty() -> bool {
    // SAFETY: capget with stack structs of the ABI shapes from
    // include/uapi/linux/capability.h; pid 0 means "this process".
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut hdr = CapHeader {
        version: 0x2008_0522, // _LINUX_CAPABILITY_VERSION_3
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    // SAFETY: syscall with valid pointers to live stack structs.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_capget,
            &mut hdr as *mut CapHeader,
            data.as_mut_ptr(),
        )
    };
    ret == 0 && data.iter().all(|d| d.permitted == 0)
}

#[cfg(all(test, target_os = "linux"))]
mod securebits_tests {
    use super::*;

    #[test]
    fn pr_get_securebits_matches_the_kernel_value() {
        // 27 per the kernel's prctl.h; 29 is PR_SET_TIMERSLACK —
        // reading that instead made the scrub OR the process's
        // timerslack into the securebits it set.
        assert_eq!(PR_GET_SECUREBITS, 27);
        assert_eq!(PR_SET_SECUREBITS, 28);
    }

    #[test]
    fn scrub_succeeds_or_noops_for_unprivileged_caller() {
        // As the unprivileged test user the prctl either succeeds
        // (setting the bits is permitted) or returns EPERM with the
        // root grant absent — both acceptable; anything else fails.
        scrub_capabilities_for_exec().expect("scrub must succeed or no-op");
    }

    #[test]
    fn root_grant_absent_for_unprivileged_test_user() {
        // The test runner is unprivileged: euid != 0 and CapPrm is
        // empty, so the grant is absent. (Skipped implicitly when run
        // as root, where euid == 0 makes the predicate false.)
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        assert!(root_grant_absent());
    }
}

/// Drop all capabilities (permitted, effective, inheritable) for the
/// calling process.
///
/// Used by internal helper children (pidns relay, bridge, DNS,
/// connect proxy) forked from a capability-bearing wrapper in
/// `--map-root-user` modes: a capful, `/proc`-reachable helper is a
/// memory-corruption pivot for anything that can open its
/// `/proc/<pid>/mem` — capabilities bypass `PR_SET_DUMPABLE=0` and
/// Yama. These helpers never exec and never need capabilities.
///
/// Dropping is unprivileged (only raising requires CAP_SETPCAP);
/// for an already-capless process this is a no-op.
#[cfg(target_os = "linux")]
pub fn drop_capabilities() -> Result<(), String> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut hdr = CapHeader {
        version: 0x2008_0522, // _LINUX_CAPABILITY_VERSION_3
        pid: 0,
    };
    // All-zero sets: drop everything.
    let data = [CapData::default(); 2];
    // SAFETY: capset with stack structs of the ABI shapes from
    // include/uapi/linux/capability.h; pid 0 means "this process".
    let ret = unsafe { libc::syscall(libc::SYS_capset, &mut hdr as *mut CapHeader, data.as_ptr()) };
    if ret != 0 {
        return Err(format!("capset: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod capdrop_tests {
    use super::*;

    #[test]
    fn drop_capabilities_succeeds_unprivileged() {
        drop_capabilities().expect("capset drop must succeed");
    }
}

/// Descriptor window the target may inherit, as conveyed by the
/// launcher through `ARAPUCA_TARGET_FDS`.
///
/// The launcher remaps the caller's `extra_fds` to `[3, 3+E)`. The
/// wrapper path is only reachable with `ARAPUCA_WRAPPER=1`, so a
/// missing or malformed value is a launcher/wrapper mismatch and must
/// fail closed — treating it as `E = 0` would silently close
/// descriptors the caller explicitly asked to hand over.
#[cfg(target_os = "linux")]
pub fn target_fds_from_env() -> crate::Result<i32> {
    let max = crate::platform::fd::MAX_TARGET_FDS;
    let raw = std::env::var(crate::platform::fd::TARGET_FDS_ENV).map_err(|_| {
        crate::Error::Validation(format!(
            "{} not set — launcher/wrapper mismatch",
            crate::platform::fd::TARGET_FDS_ENV
        ))
    })?;
    let n: i32 = raw.trim().parse().map_err(|_| {
        crate::Error::Validation(format!(
            "invalid {}: {raw:?}",
            crate::platform::fd::TARGET_FDS_ENV
        ))
    })?;
    if !(0..=max).contains(&n) {
        return Err(crate::Error::Validation(format!(
            "{} out of range: {n} (0..={max})",
            crate::platform::fd::TARGET_FDS_ENV
        )));
    }
    Ok(n)
}

/// Descriptor limit as it stands *now*.
///
/// The blind fallback in [`sweep_inherited_fds`] needs a bound, and the
/// caller must capture it before `rlimit::apply_from_env` lowers
/// `RLIMIT_NOFILE`; descriptors above a lowered bound would otherwise
/// escape the sweep.
#[cfg(target_os = "linux")]
pub fn nofile_bound() -> i32 {
    let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: getrlimit with a valid rlimit pointer.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
    if rc == 0 {
        rl.rlim_cur.min(65_536) as i32
    } else {
        4_096
    }
}

/// Sweep descriptors outside `[3, keep_end)`.
///
/// `hard_close` selects between closing them (immediately before
/// `execve`) and marking them close-on-exec (where the surviving set is
/// still being assembled). See [`crate::platform::fd::sweep_inherited`].
#[cfg(target_os = "linux")]
pub fn sweep_inherited_fds(
    keep_end: i32,
    hard_close: bool,
    nofile_bound: i32,
) -> std::io::Result<()> {
    use crate::platform::fd::{SweepMode, sweep_inherited};
    let mode = if hard_close {
        SweepMode::HardClose
    } else {
        SweepMode::MarkCloexec
    };
    sweep_inherited(keep_end, mode, nofile_bound)
}

/// First descriptor the target may inherit.
#[cfg(target_os = "linux")]
pub const TARGET_FD_BASE: i32 = crate::platform::fd::TARGET_FD_BASE;
