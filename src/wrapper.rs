//! Shared utilities for the wrapper execution path.
//!
//! Used by both the standalone `bin/arapuca` wrapper binary and the
//! selfexec trampoline (`selfexec.rs`). Extracted to avoid
//! duplication between the two paths.

use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::path::PathBuf;

/// Exact standalone-wrapper enforcement contract, independent of serde.
pub const UNIX_SOCKET_CAPABILITY: &str = "arapuca unix-socket-denial-v1\n";

/// The NO_PROXY value for the target's proxy environment: the
/// launcher-set override when allowed-hosts grants carve loopback
/// endpoints out of the default exclusions, validated here because
/// the wrapper env is the trust boundary for what the target sees.
/// An unset or malformed value falls back to the default -- the
/// fail-closed direction keeps loopback direct, which can only cost
/// reachability the launcher never granted.
#[cfg(target_os = "linux")]
fn proxy_no_proxy_from_env() -> String {
    const DEFAULT: &str = crate::env::LOOPBACK_NO_PROXY;
    let value = match std::env::var("ARAPUCA_PROXY_NO_PROXY") {
        Ok(v) => v,
        Err(_) => return DEFAULT.to_string(),
    };
    let valid = value.is_empty()
        || value.split(',').all(|token| {
            !token.is_empty()
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b':' || b == b'-')
        });
    if valid {
        value
    } else {
        // An empty value is valid (nothing is excluded); garbage is
        // not. Say so and keep the default rather than forwarding
        // attacker-shaped env text into the target.
        write_stderr("arapuca: invalid ARAPUCA_PROXY_NO_PROXY, keeping default\n");
        DEFAULT.to_string()
    }
}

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
    {
        // An inherited io_uring ring is rejected under every profile:
        // the seccomp filters block the io_uring syscall entry points,
        // but a live SQPOLL worker keeps consuming memory-published
        // queue entries without a syscall, so the default tiers must
        // refuse the ring rather than rely on syscall denial.
        //
        // The scan is a descriptor-table snapshot, and a concurrent
        // mutation is the one way a ring can cross it silently -- so
        // the single-threaded check runs before it for EVERY direct
        // apply, not only under the socket policy (launch shapes are
        // single-threaded here by construction).
        if direct_apply {
            crate::seccomp::validate_single_threaded()?;
        }
        crate::seccomp::validate_no_retained_io_uring()?;
        if profile.deny_unix_sockets {
            crate::seccomp::validate_no_retained_unix_resources()?;
        }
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
    /// A pre-bound stream socket: the bridge's TCP listener or the
    /// connect proxy's Unix listener, bound by the parent and handed
    /// across the exec by number.
    StreamSocket,
    /// A pre-bound datagram socket: the bridge's DNS-capture UDP
    /// socket.
    DatagramSocket,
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

/// Read a MANDATORY descriptor variable: unset fails closed too.
///
/// For the exec'd internal roles the descriptor IS the feature -- a
/// missing variable is not "feature not configured" but a broken
/// launcher/child contract, and the only safe response is to refuse.
#[cfg(unix)]
pub fn env_fd_required(name: &str, role: EnvFdRole) -> crate::Result<i32> {
    match env_fd(name, role)? {
        Some(fd) => Ok(fd),
        None => Err(crate::Error::Validation(format!("{name} not set"))),
    }
}

/// The socket type a descriptor was created with, via `SO_TYPE`.
/// Used by the socket-role validation -- `S_ISSOCK` alone cannot tell
/// a stream listener from a datagram socket, and confusing the two
/// surfaces much later as accept()/recvfrom() failures.
#[cfg(unix)]
fn sock_type(fd: i32) -> Option<libc::c_int> {
    let mut ty: libc::c_int = 0;
    let mut tlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: getsockopt with live, correctly sized outputs.
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            &mut ty as *mut _ as *mut libc::c_void,
            &mut tlen,
        )
    };
    if ret == 0 { Some(ty) } else { None }
}

/// Build an `execve` envp for an internal-role child from the current
/// environment plus injected entries.
///
/// Replacement, never append: the `strip` keys are dropped first and
/// the injected entries follow, because env readers resolve the FIRST
/// entry of a duplicated key -- appending would leave an inherited
/// value shadowing the injection. Byte-preserving (no UTF-8
/// assumption, no lossy mangling -- the execve ABI transports bytes);
/// an interior NUL fails closed.
#[cfg(target_os = "linux")]
pub(crate) fn build_exec_envp(strip: &[&str], inject: &[String]) -> crate::Result<Vec<CString>> {
    let mut envp: Vec<CString> = std::env::vars_os()
        .filter(|(k, _)| {
            let k = k.as_encoded_bytes();
            !strip.iter().any(|s| k == s.as_bytes())
        })
        .map(|(k, v)| {
            let mut kv = k.into_encoded_bytes();
            kv.push(b'=');
            kv.extend_from_slice(&v.into_encoded_bytes());
            CString::new(kv).map_err(|_| {
                crate::Error::Validation("interior NUL byte in an environment entry".into())
            })
        })
        .collect::<crate::Result<_>>()?;
    for entry in inject {
        envp.push(CString::new(entry.as_str()).map_err(|_| {
            crate::Error::Validation(format!("interior NUL byte in injected entry: {entry}"))
        })?);
    }
    Ok(envp)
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
        EnvFdRole::StreamSocket => {
            (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK
                && sock_type(fd) == Some(libc::SOCK_STREAM)
        }
        EnvFdRole::DatagramSocket => {
            (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK && sock_type(fd) == Some(libc::SOCK_DGRAM)
        }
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

/// Write a message to stderr without buffered io (async-signal-safe:
/// no locks, no runtime buffering, safe in constructor context on
/// Unix, which is the only platform with a constructor-context
/// caller). Off Unix the only caller is the standalone binary.
pub fn write_stderr(msg: &str) {
    #[cfg(unix)]
    {
        // SAFETY: raw write(2) to the standard error descriptor.
        let _ = unsafe { libc::write(2, msg.as_ptr().cast(), msg.len()) };
    }
    #[cfg(not(unix))]
    eprint!("{msg}");
}

/// Terminal exit for the wrapper path: no atexit handlers, no
/// destructors, no stdio flushing. On Unix this is `_exit(2)`
/// (constructor-safe for the selfexec trampoline, which runs before
/// the consumer's runtime starts); off Unix there is no trampoline
/// caller, and the same semantics keep the wrapper path uniform.
fn exit_now(code: i32) -> ! {
    #[cfg(unix)]
    {
        // SAFETY: terminal exit.
        unsafe { libc::_exit(code) }
    }
    #[cfg(not(unix))]
    {
        std::process::exit(code)
    }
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

// ─── Unified wrapper path ────────────────────────────────────────────

/// The single sandbox setup sequence.
///
/// Both entry points converge here: the `arapuca` binary's internal
/// wrapper path (`arapuca -- cmd ...`) and the selfexec trampoline
/// (`arapuca_handle_selfexec_if_wrapper`) delegate to this function
/// after their own entry checks, so the two shapes cannot diverge in
/// what they enforce.
///
/// Entry contract, identical for both entry points: `args` is the
/// full argv with `args[1] == "--"` and the command at `args[2..]`,
/// `ARAPUCA_WRAPPER=1` is set, and the launcher's fd/env contract
/// (`ARAPUCA_TARGET_FDS`, and on Linux `ARAPUCA_WRAPPER_EXEC_FD`) is
/// present. The function never returns: it execs the target or exits
/// non-zero, fail-closed at every step.
///
/// Constructor context constraints (selfexec shape): this runs before
/// Go's runtime starts, so every error exit bypasses `std::process::exit`
/// ([`exit_now`]: raw `_exit`, no atexit handlers against an
/// uninitialized runtime) and stderr goes through [`write_stderr`]
/// (no Rust-buffered io). Allocating Rust stdlib calls
/// (canonicalize, PathBuf) are acceptable because glibc initializes
/// the allocator before `.init_array` processing. A panic here does
/// not unwind out of the consumer binary: under the edition-2024
/// nounwind ABI the unwind aborts at the `extern "C"` boundary of
/// `arapuca_handle_selfexec_if_wrapper`.
pub fn run_wrapper_path(args: &[String]) -> ! {
    // Audit FD: if set, write JSON status lines as each layer is applied.
    // The library creates a pipe and passes the write end via this env var.
    // Closed before execve so the target command cannot write to it.
    #[cfg(unix)]
    let audit_fd: Option<i32> = env_fd("ARAPUCA_AUDIT_FD", EnvFdRole::Pipe).unwrap_or_else(|e| {
        write_stderr(&format!("arapuca: {e}\n"));
        exit_now(1);
    });

    // Find -- separator (scan from index 1 to prevent argv[0]
    // manipulation). Both entry points guarantee args[1] == "--";
    // the scan is defense-in-depth.
    let sep_idx = args[1..].iter().position(|a| a == "--").map(|i| i + 1);
    debug_assert!(
        sep_idx == Some(1),
        "entry contract ensures args[1] == \"--\""
    );
    let cmd_idx = match sep_idx {
        Some(i) if i + 1 < args.len() => i + 1,
        _ => {
            write_stderr("arapuca: missing command after --\n");
            exit_now(1);
        }
    };

    let cmd = &args[cmd_idx];
    let cmd_args = &args[cmd_idx..];

    // Apply sandbox restrictions. Fail-closed: exit non-zero if any
    // step fails. The subprocess never runs unsandboxed.

    // 0. Sentinel check: the wrapper path must only be invoked by the
    // library, which sets ARAPUCA_WRAPPER=1. Without it, refuse to
    // run — prevents direct CLI invocations from bypassing the `run`
    // subcommand's sandbox configuration. Checked before command
    // resolution so invalid invocations fail early on all platforms.
    //
    // This is a dispatch gate, not an authenticator. ARAPUCA_WRAPPER
    // is a forgeable environment variable, and under the same-uid
    // threat model (no setuid/cap install) nothing the wrapper can
    // inspect at exec time can prove "launched by the library": every
    // proof artifact was placed there by a process with the
    // attacker's powers. The actual wrapper-trust boundary is the
    // launcher-side pinned-inode exec: the launcher verifies and pins
    // the executable it execs. The sentinel earns its keep as
    // defense-in-depth against accidental invocation, and the layers
    // themselves tighten monotonically across exec (inherited
    // Landlock domains, stacked seccomp filters, NNP stickiness,
    // rlimits), so this path can only intersect, never widen, the
    // caller's rights.
    if std::env::var("ARAPUCA_WRAPPER").as_deref() != Ok("1") {
        write_stderr(
            "arapuca: wrapper path requires library invocation (ARAPUCA_WRAPPER not set)\n",
        );
        write_stderr("hint: use `arapuca run -- command` instead\n");
        exit_now(1);
    }

    // Descriptor hygiene. `target_fds` delimits the window the launcher
    // remapped the caller's extra_fds into; `nofile_bound` must be read
    // before rlimit::apply_from_env lowers RLIMIT_NOFILE, or the sweep's
    // blind fallback cannot reach descriptors above the new bound.
    #[cfg(target_os = "linux")]
    let (target_fds, fd_nofile_bound) = {
        let n = target_fds_from_env().unwrap_or_else(|e| {
            write_stderr(&format!("arapuca: {e}\n"));
            exit_now(1);
        });
        (n, nofile_bound())
    };

    // Release the pinned executable descriptor. The launcher pins
    // every wrapper exec and hands the descriptor here; nothing past
    // this point uses it. Releasing it at the top keeps the pinned
    // descriptor out of the target — the pre-execve hard-close sweep
    // would catch it too, but only after the whole setup sequence ran
    // with it exposed through /proc/<pid>/fd. A missing or invalid
    // value is a launcher/wrapper mismatch and fails closed like
    // every other contract variable.
    #[cfg(target_os = "linux")]
    if let Err(e) = close_wrapper_exec_fd() {
        write_stderr(&format!("arapuca: {e}\n"));
        exit_now(1);
    }
    // Mark everything the launcher did not hand over close-on-exec.
    // FD_CLOEXEC is consumed only at execve (the kernel closes marked
    // descriptors there); it does not gate /proc/<pid>/fd access, so it
    // hides nothing from a same-uid process during the setup sequence
    // below. Its value is exec-boundary hygiene: every descriptor
    // marked here is closed at the final execve, keeping the
    // launcher-internal pipes and caller-stray descriptors out of the
    // target image, and bounding any exec reached without the
    // pre-execve hard-close sweep.
    // Marking (rather than closing) leaves the internal pipes usable for
    // the rest of the run. The caller's own window stays unmarked:
    // nothing after this point re-enables it, so marking it would close
    // it at the final execve.
    #[cfg(target_os = "linux")]
    if let Err(e) = sweep_inherited_fds(TARGET_FD_BASE + target_fds, false, fd_nofile_bound) {
        write_stderr(&format!("arapuca: fd sweep: {e}\n"));
        exit_now(1);
    }

    let deny_unix_sockets = deny_unix_sockets_from_env().unwrap_or_else(|e| {
        write_stderr(&format!("arapuca: {e}\n"));
        exit_now(1);
    });
    if let Err(e) = validate_unix_socket_policy(
        &crate::Profile {
            deny_unix_sockets,
            ..Default::default()
        },
        false,
    ) {
        #[cfg(unix)]
        audit_layer(audit_fd, "UnixSocketPolicy", false, Some(&e.to_string()));
        write_stderr(&format!("arapuca: {e}\n"));
        exit_now(1);
    }

    // Resolve the command to an absolute path before applying sandbox
    // restrictions (Landlock would block the stat after apply). This
    // also fixes execve() which, unlike execvp(), does NOT search PATH.
    let cmd = if std::fs::metadata(cmd).is_ok() {
        // Already an absolute or relative path that exists — use it.
        // Canonicalize to handle relative paths.
        std::fs::canonicalize(cmd)
            .unwrap_or_else(|_| PathBuf::from(cmd))
            .to_string_lossy()
            .into_owned()
    } else {
        // Bare command name — resolve via PATH lookup.
        match which(cmd) {
            Some(path) => path.to_string_lossy().into_owned(),
            None => {
                write_stderr(&format!("arapuca: command not found: {cmd}\n"));
                exit_now(1);
            }
        }
    };

    // 0a. Pre-flight executability: the resolved target must be an
    // executable regular file. execve would surface an unusable target
    // only after every layer was applied and audited, with the
    // launcher holding a live handle to a child that dies at exec.
    // Failing here keeps "launch succeeded" and "the target runs"
    // from diverging. access(X_OK) also denies regular files on
    // noexec mounts, so those targets are caught here too. Residuals:
    // access(X_OK) → execve is inherently TOCTOU, and denials the
    // target's own execs hit after launch (Landlock traversal, for
    // example) still surface only as the reaped child's exit status.
    #[cfg(unix)]
    {
        let executable = match CString::new(cmd.as_str()) {
            // SAFETY: access(2) on a NUL-terminated path, no side effects.
            Ok(c) => (unsafe { libc::access(c.as_ptr(), libc::X_OK) }) == 0,
            // A path with an interior NUL cannot name a real file.
            Err(_) => false,
        };
        let regular = std::fs::metadata(&cmd)
            .map(|m| m.is_file())
            .unwrap_or(false);
        if !executable || !regular {
            write_stderr(&format!(
                "arapuca: command is not an executable file: {cmd}\n"
            ));
            exit_now(1);
        }
    }

    // 0b. Wait for cgroup readiness signal from parent.
    // The parent adds this process to the cgroup and then writes a
    // byte to the sync pipe. If the pipe closes without data (parent
    // failed to add PID), exit immediately.
    #[cfg(target_os = "linux")]
    if let Some(fd) = env_fd("ARAPUCA_CGROUP_SYNC_FD", EnvFdRole::Pipe).unwrap_or_else(|e| {
        write_stderr(&format!("arapuca: {e}\n"));
        exit_now(1);
    }) {
        let mut buf = [0u8; 1];
        // SAFETY: fd came from env_fd validation; buf is valid memory.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), 1) };
        // SAFETY: fd is a validated descriptor.
        unsafe { libc::close(fd) };
        if n != 1 {
            exit_now(1);
        }
    }

    // 0c. setsid — detach from parent's session. Tolerate EPERM
    // (already a session leader: the library's pre_exec or the
    // supervisor's fork child setsid'd before exec'ing us).
    // Supervisor-mode launches SKIP it: "succeeding" would drop the
    // controlling terminal the target's foreground-group signal
    // routing depends on.
    //
    // PR_SET_PDEATHSIG is NOT cleared by setsid (it is cleared only
    // by fork and by privilege-dropping exec), so arming pdeathsig
    // after the setsid attempt below is sequencing, not repair: the
    // two stay adjacent because both are session/lifecycle setup,
    // not because one undoes the other.
    #[cfg(target_os = "linux")]
    let parent_pid = unsafe { libc::getppid() };
    #[cfg(unix)]
    if std::env::var("ARAPUCA_UNOTIFY_SP_FD").is_err() {
        // SAFETY: setsid is async-signal-safe, no arguments.
        let ret = unsafe { libc::setsid() };
        if ret == -1 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EPERM) {
                write_stderr(&format!("arapuca: setsid: {err}\n"));
                exit_now(1);
            }
        }
    }

    // 0d. Pdeathsig — immediately after the setsid attempt, before any
    // other setup. The getppid() race check catches a parent that died
    // between fork and here.
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl with PR_SET_PDEATHSIG is a simple setter.
        let ret = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
        if ret != 0 {
            write_stderr(&format!(
                "arapuca: pdeathsig: {}\n",
                std::io::Error::last_os_error()
            ));
            exit_now(1);
        }
        if unsafe { libc::getppid() } != parent_pid {
            exit_now(1);
        }
        audit_layer(audit_fd, "Pdeathsig", true, None);
    }

    // 0e. Unconditional PR_SET_NO_NEW_PRIVS — prevent privilege
    // escalation via setuid binaries. Idempotent (no-op if already set
    // by landlock::restrict_self). Called unconditionally so this
    // invariant holds even when Landlock paths are empty.
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl with PR_SET_NO_NEW_PRIVS is a simple setter.
        let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1i64, 0i64, 0i64, 0i64) };
        if ret != 0 {
            write_stderr(&format!(
                "arapuca: PR_SET_NO_NEW_PRIVS: {}\n",
                std::io::Error::last_os_error()
            ));
            exit_now(1);
        }
    }

    // 1. Landlock filesystem restrictions (Linux only).
    // 2. Seccomp BPF syscall filter (Linux only).
    // Proxy env overrides from the bridge block below: passed
    // through the target envp at the collection site, replacing any
    // caller value. Byte-level keys/values so the collection stays
    // byte-preserving.
    #[cfg(target_os = "linux")]
    let mut proxy_env_overrides: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    #[cfg(not(target_os = "linux"))]
    let proxy_env_overrides: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

    #[cfg(target_os = "linux")]
    {
        let read_paths = env_paths_strict("ARAPUCA_READ_PATHS");
        let write_paths = env_paths_strict("ARAPUCA_WRITE_PATHS");
        let allow_exec = std::env::var("ARAPUCA_ALLOW_EXEC").as_deref() != Ok("0");

        let profile = crate::Profile {
            read_paths,
            write_paths,
            allow_exec,
            deny_unix_sockets,
            ..Default::default()
        };

        // Bind-mount resolv.conf when DNS capture is active (before
        // Landlock, since we need to write a temp file).
        if std::env::var("ARAPUCA_DNS_AUDIT_FD").is_ok() {
            match override_resolv_conf() {
                ResolvOutcome::Applied => {
                    audit_layer(audit_fd, "ResolvConfOverride", true, None);
                }
                ResolvOutcome::Degraded(errno) => {
                    audit_layer_status(
                        audit_fd,
                        "ResolvConfOverride",
                        "degraded",
                        Some(&format!(
                            "read-only remount failed (errno {errno}): DNS capture is active \
                             but the target can rewrite resolv.conf"
                        )),
                    );
                }
                ResolvOutcome::Failed(errno) => {
                    audit_layer(
                        audit_fd,
                        "ResolvConfOverride",
                        false,
                        Some(&format!("bind mount failed (errno {errno})")),
                    );
                }
            }
        }

        // ── Unotify supervisor ─────────────────────────────────
        // Config first (strict parse — a malformed value never
        // degrades the policy), then the parent-topology handover.
        #[cfg(seccomp_supported)]
        let unotify_config = match crate::env::parse_unotify_config() {
            Ok(config) => config,
            Err(e) => {
                write_stderr(&format!("arapuca: {e}\n"));
                // 125 marks a policy-shape failure the launcher
                // reports distinctly.
                exit_now(125);
            }
        };
        // Parent topology: the launcher spawned this wrapper's
        // supervisor (arapuca --supervisor), which forked us and
        // passed its socketpair end via ARAPUCA_UNOTIFY_SP_FD. The
        // supervisor is up by construction — it forked us — so there
        // is no readiness protocol; the ack after the listener
        // handover is the synchronization point.
        #[cfg(seccomp_supported)]
        let unotify_sp_fd: Option<i32> = {
            let sp: Option<i32> = env_fd("ARAPUCA_UNOTIFY_SP_FD", EnvFdRole::SocketPair)
                .unwrap_or_else(|e| {
                    write_stderr(&format!("arapuca: {e}\n"));
                    exit_now(1);
                });
            match (sp, unotify_config.as_ref()) {
                (Some(fd), _) => Some(fd),
                (None, Some(config)) if config.enforce_unix_connect || config.deny_loopback => {
                    // Fail-closed: an enforced connect policy is
                    // active but the launcher did not provide a
                    // supervisor.
                    write_stderr(
                        "arapuca: connect broker policies (unix socket \
                         connect policy, loopback egress denial) require the \
                         unotify supervisor (ARAPUCA_UNOTIFY_SP_FD not set)\n",
                    );
                    write_stderr(
                        "arapuca: opt out with --allow-unix-socket-connect \
                         (CLI) or unix_socket_connect_policy = AllowAll \
                         (library/FFI) for the socket policy; the loopback \
                         egress denial has no opt-out — a namespace-isolated \
                         shape (--proxy-socket, --deny-network) sidesteps it \
                         entirely\n",
                    );
                    // 125 marks a policy-shape failure the launcher
                    // reports distinctly.
                    exit_now(125);
                }
                // Audit-only features tolerate the missing supervisor
                // (the launcher skips it when unavailable).
                (None, _) => None,
            }
        };

        // Bridge: fork a TCP-to-UDS relay, exec'ing it into the
        // --internal-bridge role. This runs BEFORE Landlock is applied:
        // the exec'd image could not resolve under the target's ruleset
        // (it grants execute only on the target's paths), so the child
        // applies its own deny-all ruleset in the role instead of
        // inheriting this one. The exec target is this running image;
        // /proc/self/exe cannot be swapped for another inode, so no
        // pinning walk is needed. Activated when
        // ARAPUCA_PROXY_BRIDGE=<port>:<uds_path> is set.
        match crate::bridge::parse_bridge_env() {
            Ok(Some((port, uds_path))) => {
                let dns_audit_fd =
                    env_fd("ARAPUCA_DNS_AUDIT_FD", EnvFdRole::Pipe).unwrap_or_else(|e| {
                        write_stderr(&format!("arapuca: {e}\n"));
                        exit_now(1);
                    });
                let bridge_exec = std::fs::File::open("/proc/self/exe").unwrap_or_else(|e| {
                    audit_layer(audit_fd, "ProxyBridge", false, Some(&e.to_string()));
                    write_stderr(&format!("arapuca: bridge: open /proc/self/exe: {e}\n"));
                    exit_now(1);
                });
                // bridge_exec stays in scope for the whole arm, so the
                // descriptor is open across the fork and the child can
                // exec /proc/self/fd/<fd>.
                let bridge_port = match crate::bridge::fork_bridge(
                    port,
                    Some(&uds_path),
                    dns_audit_fd,
                    bridge_exec.as_raw_fd(),
                    args.first().map(String::as_str).unwrap_or("arapuca"),
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        audit_layer(audit_fd, "ProxyBridge", false, Some(&e.to_string()));
                        write_stderr(&format!("arapuca: bridge: {e}\n"));
                        exit_now(1);
                    }
                };
                let proxy = format!("http://127.0.0.1:{bridge_port}");
                // Loopback stays direct by default: the bridge is
                // the only listener on the namespace's loopback, so
                // proxying a loopback destination through it loops
                // back into the bridge. Env-honoring clients that
                // CONNECT-tunnel http origins (undici's
                // EnvHttpProxyAgent with proxyTunnel) would
                // otherwise wrap their bridge-directed traffic in a
                // CONNECT the far end of the relay cannot answer.
                // The exception: allowed-hosts entries that grant a
                // loopback endpoint reach the host's local services
                // THROUGH the proxy (inside the namespace, direct
                // loopback connects reach nothing), so the launcher
                // computes the exclusions with those grants removed
                // and passes them here.
                let loopback_no_proxy = proxy_no_proxy_from_env();
                // The proxy vars ride the execve envp below, replacing
                // any caller value (env readers resolve the first entry
                // of a duplicated key, so the collection drops the
                // caller's first). Mutating the process environment
                // instead would be wrong twice: the wrapper image may
                // be constructor-threaded under selfexec, and a
                // duplicated envp entry would silently hand the target
                // the caller's stale proxy value.
                proxy_env_overrides = vec![
                    (b"HTTP_PROXY".to_vec(), proxy.clone().into_bytes()),
                    (b"HTTPS_PROXY".to_vec(), proxy.clone().into_bytes()),
                    (b"http_proxy".to_vec(), proxy.clone().into_bytes()),
                    (b"https_proxy".to_vec(), proxy.into_bytes()),
                    (b"NO_PROXY".to_vec(), loopback_no_proxy.clone().into_bytes()),
                    (b"no_proxy".to_vec(), loopback_no_proxy.into_bytes()),
                ];
                audit_layer(audit_fd, "ProxyBridge", true, None);
            }
            Ok(None) => {
                // DNS-only bridge: fork bridge for DNS capture without
                // TCP relay when ARAPUCA_DNS_AUDIT_FD is set.
                let dns_audit_fd =
                    env_fd("ARAPUCA_DNS_AUDIT_FD", EnvFdRole::Pipe).unwrap_or_else(|e| {
                        write_stderr(&format!("arapuca: {e}\n"));
                        exit_now(1);
                    });
                if let Some(dns_fd) = dns_audit_fd {
                    let bridge_exec = std::fs::File::open("/proc/self/exe").unwrap_or_else(|e| {
                        audit_layer(audit_fd, "DnsCapture", false, Some(&e.to_string()));
                        write_stderr(&format!("arapuca: dns bridge: open /proc/self/exe: {e}\n"));
                        exit_now(1);
                    });
                    match crate::bridge::fork_bridge(
                        0,
                        None,
                        Some(dns_fd),
                        bridge_exec.as_raw_fd(),
                        args.first().map(String::as_str).unwrap_or("arapuca"),
                    ) {
                        Ok(_) => {
                            audit_layer(audit_fd, "DnsCapture", true, None);
                        }
                        Err(e) => {
                            audit_layer(audit_fd, "DnsCapture", false, Some(&e.to_string()));
                            write_stderr(&format!("arapuca: dns bridge: {e}\n"));
                            exit_now(1);
                        }
                    }
                }
            }
            Err(e) => {
                write_stderr(&format!("arapuca: bridge: {e}\n"));
                exit_now(1);
            }
        }
        let target = std::path::Path::new(&cmd);
        // Derived and ABI-gated launcher-side; the env var carries
        // the effective bool.
        let scope_signals = std::env::var("ARAPUCA_SCOPE_SIGNALS").as_deref() == Ok("1");
        match crate::landlock::apply(&profile, Some(target), scope_signals) {
            Err(e) => {
                audit_layer(audit_fd, "Landlock", false, Some(&e.to_string()));
                write_stderr(&format!("arapuca: landlock: {e}\n"));
                exit_now(1);
            }
            Ok(crate::landlock::RulesetStatus::FullyEnforced) => {
                audit_layer(audit_fd, "Landlock", true, None);
            }
            Ok(_) => {
                // Partial enforcement is weaker than the profile asked
                // for (old kernel ABI): record it as degraded so audit
                // consumers cannot read a partially applied ruleset as
                // fully enforced.
                audit_layer_status(
                    audit_fd,
                    "Landlock",
                    "degraded",
                    Some("partially enforced (kernel ABI below requested rights)"),
                );
            }
        }

        // A fresh network namespace starts with loopback down. Bring it up
        // before seccomp so the explicitly enabled listener capability is
        // usable without exposing the host network interfaces.
        if std::env::var("ARAPUCA_ALLOW_NETWORK_LISTENERS").as_deref() == Ok("1") {
            if let Err(e) = crate::bridge::loopback_up() {
                audit_layer(audit_fd, "Loopback", false, Some(&e.to_string()));
                write_stderr(&format!("arapuca: loopback: {e}\n"));
                exit_now(1);
            }
            audit_layer(audit_fd, "Loopback", true, None);
        }

        // PID namespace: unshare + fork between bridge and seccomp.
        // The parent (in host PID ns) stays as a signal relay; the
        // child (PID 1 in new ns) continues to seccomp + exec.
        #[cfg(seccomp_supported)]
        let mut pidns_host_pid: Option<i32> = None;
        if std::env::var("ARAPUCA_PID_NS").as_deref() == Ok("1") {
            let pid_report_fd: Option<i32> = env_fd("ARAPUCA_PID_REPORT_FD", EnvFdRole::Pipe)
                .unwrap_or_else(|e| {
                    write_stderr(&format!("arapuca: {e}\n"));
                    exit_now(1);
                });
            let dns_audit_fd: Option<i32> = env_fd("ARAPUCA_DNS_AUDIT_FD", EnvFdRole::Pipe)
                .unwrap_or_else(|e| {
                    write_stderr(&format!("arapuca: {e}\n"));
                    exit_now(1);
                });
            let unotify_audit_fd: Option<i32> = env_fd("ARAPUCA_UNOTIFY_AUDIT_FD", EnvFdRole::Pipe)
                .unwrap_or_else(|e| {
                    write_stderr(&format!("arapuca: {e}\n"));
                    exit_now(1);
                });

            if let Err(e) = crate::pidns::unshare_pidns() {
                audit_layer(audit_fd, "PidNamespace", false, Some(&e.to_string()));
                write_stderr(&format!("arapuca: pidns: {e}\n"));
                exit_now(1);
            }
            audit_layer(audit_fd, "PidNamespace", true, None);

            // Parent never returns; child continues to seccomp.
            let (liveness_fd, _host_pid) = crate::pidns::fork_into_pidns(
                audit_fd,
                dns_audit_fd,
                unotify_audit_fd,
                pid_report_fd,
            );
            #[cfg(seccomp_supported)]
            {
                pidns_host_pid = Some(_host_pid);
            }

            // Child: re-set pdeathsig (fork clears it). The
            // getppid() race check is skipped inside the PID
            // namespace (getppid() returns 0 for cross-ns parent).
            // SAFETY: prctl with PR_SET_PDEATHSIG is a simple setter.
            let ret = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
            if ret != 0 {
                write_stderr(&format!(
                    "arapuca: pidns child pdeathsig: {}\n",
                    std::io::Error::last_os_error()
                ));
                exit_now(1);
            }
            if let Some(fd) = liveness_fd {
                crate::pidns::check_parent_liveness(fd);
            }
        }

        #[cfg(seccomp_supported)]
        {
            let seccomp_profile = match std::env::var_os("ARAPUCA_SECCOMP_PROFILE").as_deref() {
                Some(v) if v == std::ffi::OsStr::new("baseline") => crate::SeccompProfile::Baseline,
                _ => crate::SeccompProfile::Strict,
            };
            // Block PR_SET_DUMPABLE(0) whenever ANY unotify feature is
            // active, not only the connect policy: a non-dumpable
            // target is invisible to the audit supervisor (silent
            // skip, no record), and the policy case additionally
            // turns it into an EACCES.
            let block_dumpable_zero = unotify_config.is_some();
            let deny_fs_metadata = std::env::var("ARAPUCA_DENY_FS_METADATA").as_deref() == Ok("1");
            let restrict_socket_domains =
                std::env::var("ARAPUCA_RESTRICT_SOCKET_DOMAINS").as_deref() == Ok("1");
            // Cross-process resource control is blocked in BOTH
            // tiers whenever the target shares the host PID
            // namespace: the kernel-sent-signal vectors
            // (prlimit64/setpriority/sched/ioprio) are seccomp-only
            // and need neither Landlock nor its ABI. Inside a PID
            // namespace host pids are unnameable, and the block would
            // only stop in-sandbox child management.
            let block_cross_process_rc = std::env::var("ARAPUCA_PID_NS").as_deref() != Ok("1");
            // SysV IPC is blocked under Strict whenever the target
            // shares the host IPC namespace; a namespace launch
            // shape sets ARAPUCA_IPC_NS and the block is skipped so
            // in-sandbox SysV keeps working there.
            let block_sysvipc = std::env::var("ARAPUCA_IPC_NS").as_deref() != Ok("1");
            if let Err(e) = crate::seccomp::apply(
                &seccomp_profile,
                deny_unix_sockets,
                block_dumpable_zero,
                deny_fs_metadata,
                restrict_socket_domains,
                block_cross_process_rc,
                block_sysvipc,
                // Launch shapes isolate the target's session/pgrp
                // (setsid), so the PGRP selectors are safe there.
                false,
                // Raw/packet sockets are denied in the loopback-egress
                // shape: they bypass connect()-mediation entirely.
                unotify_config.as_ref().is_some_and(|c| c.deny_loopback),
            ) {
                audit_layer(audit_fd, "Seccomp", false, Some(&e.to_string()));
                write_stderr(&format!("arapuca: seccomp: {e}\n"));
                exit_now(1);
            }
            audit_layer(audit_fd, "Seccomp", true, None);
        }
        #[cfg(not(seccomp_supported))]
        {
            log::warn!("seccomp not available on this architecture — skipping");
            // "skipped", not "applied": nothing was installed, and an
            // audit consumer must not read this record as enforcement.
            audit_layer_status(audit_fd, "Seccomp", "skipped", None);
        }

        // ── Install USER_NOTIF filter LAST + send listener FD ─────
        // Must be after normal seccomp filters so USER_NOTIF is the
        // most recently installed filter (required for CONTINUE flag).
        // The supervisor (our parent) is up by construction — it
        // forked us — so the handover starts here with no readiness
        // poll: write [host_pid, listener_fd], wait for the ack,
        // exec only after the supervisor holds the listener.
        #[cfg(seccomp_supported)]
        if let Some(sp_fd) = unotify_sp_fd {
            if unotify_config.is_none() {
                // The reverse of the fail-closed gate above: the
                // launcher spawned a supervisor and handed us its
                // socketpair end, but no unotify feature is
                // configured — a launcher/wrapper mismatch. The
                // supervisor is waiting on a handover this path
                // would never send, and would kill the run at its
                // deadline; fail now instead, like every other
                // contract mismatch.
                write_stderr(
                    "arapuca: ARAPUCA_UNOTIFY_SP_FD is set but no unotify \
                     feature is configured — launcher/wrapper mismatch\n",
                );
                // SAFETY: sp_fd is a validated descriptor.
                unsafe {
                    libc::close(sp_fd);
                }
                // 125 marks a policy-shape failure the launcher
                // reports distinctly.
                exit_now(125);
            }
            // Both enforced connect policies (UDS policy, loopback
            // egress denial) carry the same weight below:
            // arch-mismatched entries must die instead of bypassing
            // the broker, and a filter that failed to install must
            // refuse the launch rather than leave the deny silently
            // off.
            let policy_active = unotify_config
                .as_ref()
                .is_some_and(|c| c.enforce_unix_connect || c.deny_loopback);
            if let Some(ref config) = unotify_config {
                let syscalls = crate::unotify::target_syscalls(
                    config.audit_file_access,
                    config.audit_network,
                    config.enforce_unix_connect,
                    config.deny_loopback,
                );
                // The host PID is needed by the supervisor for
                // pidfd_open(). In a PID namespace, getpid() returns
                // the namespace-local PID (1), so we use the host PID
                // piped from fork_into_pidns(). Outside a PID namespace,
                // read_host_pid() reads /proc/self/stat — must happen
                // BEFORE install_unotify_filter() because the filter
                // intercepts openat and would deadlock.
                let host_pid = pidns_host_pid.unwrap_or_else(crate::unotify::read_host_pid);
                // Under an enforced connect policy, arch-mismatched
                // entries (int 0x80 compat) must die instead of
                // bypassing the broker.
                let build = if config.enforce_unix_connect || config.deny_loopback {
                    crate::unotify::build_unotify_bpf_kill_arch
                } else {
                    crate::unotify::build_unotify_bpf
                };
                match build(&syscalls).and_then(|bpf| crate::unotify::install_unotify_filter(&bpf))
                {
                    Ok(listener_fd) => {
                        // One write carries the tag and the payload: the
                        // supervisor frames on the tag byte, and a
                        // reader that sees all nine bytes at once can
                        // never observe a split handover.
                        let mut msg = [0u8; 9];
                        msg[0] = crate::unotify::HANDOVER_TAG;
                        msg[1..5].copy_from_slice(&host_pid.to_ne_bytes());
                        msg[5..].copy_from_slice(&listener_fd.to_ne_bytes());
                        if !crate::unotify::write_all_raw(sp_fd, &msg) {
                            write_stderr(&format!(
                                "arapuca: send unotify fd: {}\n",
                                std::io::Error::last_os_error()
                            ));
                            exit_now(1);
                        }
                        // Wait for the supervisor to duplicate the
                        // listener fd BEFORE exec: the fd is CLOEXEC,
                        // so an exec that wins the race against the
                        // dup orphans the filter (every intercepted
                        // syscall would return ENOSYS).
                        // A supervisor that exited and one that is merely
                        // slow both mean "no ack", but only the first is
                        // hopeless; report them apart.
                        match crate::unotify::wait_fd_ack_outcome(sp_fd, 5000) {
                            crate::unotify::AckOutcome::Acked => {}
                            outcome => {
                                let why = match outcome {
                                    crate::unotify::AckOutcome::SupervisorGone => {
                                        "exited before taking over the listener fd"
                                    }
                                    _ => "did not take over the listener fd within 5s",
                                };
                                // A supervisor that never took over
                                // leaves the just-installed USER_NOTIF
                                // filter orphaned: the wrapper's own
                                // execve would then block forever in
                                // seccomp_do_user_notification with no
                                // listener to answer — a silent hang of
                                // the whole launch. Fail closed in every
                                // mode: the audit features are lost
                                // either way, and a hang is strictly
                                // worse than a diagnosable exit.
                                write_stderr(&format!("arapuca: unotify supervisor {why}\n"));
                                write_stderr(
                                    "arapuca: refusing to continue with an \
                                     orphaned syscall filter\n",
                                );
                                // 125 marks a policy-shape failure the
                                // launcher reports distinctly.
                                // SAFETY: sp_fd is a validated descriptor.
                                unsafe {
                                    libc::close(sp_fd);
                                }
                                exit_now(125);
                            }
                        }
                        // Keep listener_fd open — supervisor duplicated
                        // it above. CLOEXEC ensures it closes on exec.
                        // SAFETY: sp_fd is a validated descriptor.
                        unsafe { libc::close(sp_fd) };
                    }
                    Err(e) => {
                        if policy_active {
                            write_stderr(&format!("arapuca: unotify filter: {e}\n"));
                            write_stderr(
                                "arapuca: refusing to run without the enforced \
                                 connect policies (unix socket connect policy, \
                                 loopback egress denial)\n",
                            );
                            // 125 marks a policy-shape failure the
                            // launcher reports distinctly.
                            // SAFETY: sp_fd is a validated descriptor.
                            unsafe {
                                libc::close(sp_fd);
                            }
                            exit_now(125);
                        }
                        write_stderr(&format!("arapuca: unotify filter: {e}\n"));
                        // The audit stream must not read the run as
                        // fully supervised: the interception layer is
                        // absent, and the record says so like every
                        // other skipped-or-degraded layer.
                        audit_layer_status(audit_fd, "Unotify", "skipped", Some(&e.to_string()));
                        // Tell the supervisor this close is a deliberate
                        // skip, not death: it stays as the caller's
                        // anchor, forwards signals, and reports the
                        // run's real outcome instead of a fabricated
                        // launch failure. A failed write only means the
                        // supervisor is gone — no filter was installed,
                        // so nothing can hang, and the re-armed
                        // parent-death signal already ends this process.
                        if !crate::unotify::write_all_raw(sp_fd, &[crate::unotify::SKIP_TAG]) {
                            write_stderr(
                                "arapuca: unotify supervisor gone before the skip notice\n",
                            );
                        }
                        // SAFETY: sp_fd is a validated descriptor.
                        unsafe { libc::close(sp_fd) };
                    }
                }
            }
        }
    }

    // 3. Resource limits from env vars (Unix only).
    #[cfg(unix)]
    if let Err(e) = crate::rlimit::apply_from_env() {
        audit_layer(audit_fd, "Rlimit", false, Some(&e.to_string()));
        write_stderr(&format!("arapuca: rlimit: {e}\n"));
        exit_now(1);
    }
    #[cfg(unix)]
    audit_layer(audit_fd, "Rlimit", true, None);

    // Close audit FDs before exec — the target command must not inherit
    // them, and the parent's pipe readers block on read() until all
    // write-end holders close the FD. The DNS and unotify audit
    // descriptors are re-read through env_fd rather than raw-parsed: a
    // set-but-invalid value is a launcher/wrapper contract break and
    // must fail the launch instead of aiming close() at an arbitrary
    // descriptor (including stdio).
    #[cfg(unix)]
    {
        if let Some(fd) = audit_fd {
            // SAFETY: fd came from env_fd validation.
            unsafe { libc::close(fd) };
        }
        for name in ["ARAPUCA_DNS_AUDIT_FD", "ARAPUCA_UNOTIFY_AUDIT_FD"] {
            let fd = env_fd(name, EnvFdRole::Pipe).unwrap_or_else(|e| {
                write_stderr(&format!("arapuca: {e}\n"));
                exit_now(1);
            });
            if let Some(fd) = fd {
                // SAFETY: fd came from env_fd validation.
                unsafe { libc::close(fd) };
            }
        }
    }

    // Strip ARAPUCA_* env vars so the agent can't inspect its own
    // sandbox configuration. Non-ARAPUCA env vars (e.g., agent-facing
    // proxy socket config) are preserved. Collection is
    // BYTE-PRESERVING: vars_os() + raw bytes, no UTF-8 assumption --
    // the supervisor's exec surgery passes env bytes through
    // unmodified, and vars() here would panic mid-launch on any
    // non-UTF-8 entry instead of transporting it (the direct,
    // non-supervisor launch path already passes such bytes through,
    // so the two boundaries must agree). Environment strings cannot
    // contain interior NUL bytes, so the CString conversions below
    // only fail for a hand-rolled launcher; fail closed there too.
    let mut env: Vec<(CString, CString)> = std::env::vars_os()
        .filter(|(k, _)| {
            let k = k.as_encoded_bytes();
            !k.starts_with(b"ARAPUCA_")
                && !proxy_env_overrides.iter().any(|(ok, _)| ok.as_slice() == k)
        })
        .map(|(k, v)| {
            let k = CString::new(k.into_encoded_bytes()).unwrap_or_else(|_| {
                write_stderr("arapuca: null byte in env key\n");
                exit_now(1);
            });
            let v = CString::new(v.into_encoded_bytes()).unwrap_or_else(|_| {
                write_stderr("arapuca: null byte in env value\n");
                exit_now(1);
            });
            (k, v)
        })
        .collect();
    for (k, v) in &proxy_env_overrides {
        let k = CString::new(k.as_slice()).unwrap_or_else(|_| {
            write_stderr("arapuca: null byte in proxy env key\n");
            exit_now(1);
        });
        let v = CString::new(v.as_slice()).unwrap_or_else(|_| {
            write_stderr("arapuca: null byte in proxy env value\n");
            exit_now(1);
        });
        env.push((k, v));
    }

    // Build the exec arguments.
    let c_cmd = CString::new(cmd.as_str()).unwrap_or_else(|_| {
        write_stderr(&format!("arapuca: invalid command: {cmd}\n"));
        exit_now(1);
    });

    let c_args: Vec<CString> = cmd_args
        .iter()
        .map(|a| {
            CString::new(a.as_str()).unwrap_or_else(|_| {
                write_stderr(&format!(
                    "arapuca: invalid argument (contains null byte): {a}\n"
                ));
                exit_now(1);
            })
        })
        .collect();

    // Exec the target command (Unix: replaces process, Windows: spawn-and-wait).
    #[cfg(unix)]
    {
        // SAFETY: All CStrings are valid, null-terminated, and live until
        // execve replaces the process image.
        unsafe {
            let argv: Vec<*const libc::c_char> = c_args
                .iter()
                .map(|a| a.as_ptr())
                .chain(std::iter::once(std::ptr::null()))
                .collect();

            let envp: Vec<*const libc::c_char> = env
                .iter()
                .map(|(k, v)| {
                    // Leak a "key=value" CString for the envp array.
                    // This is fine because execve replaces the process.
                    // Byte concatenation, not a lossy format!: the env
                    // is byte-preserving from the launcher onward, and
                    // to_string_lossy() here would re-mangle non-UTF-8
                    // bytes the supervisor just passed through intact.
                    let mut kv = k.as_bytes().to_vec();
                    kv.push(b'=');
                    kv.extend_from_slice(v.as_bytes());
                    // k and v are NUL-free CStrings, so this cannot
                    // fail; the guard stays for the hand-rolled caller.
                    CString::new(kv)
                        .unwrap_or_else(|_| {
                            write_stderr("arapuca: null byte in env entry\n");
                            exit_now(1);
                        })
                        .into_raw() as *const libc::c_char
                })
                .chain(std::iter::once(std::ptr::null()))
                .collect();

            // Scrub root-derived capabilities (SECBIT_NOROOT): the
            // target must be capless in the user namespace, or a
            // cap-bearing target can bypass PR_SET_DUMPABLE and Yama
            // on every same-namespace process — including the
            // unotify supervisor.
            #[cfg(target_os = "linux")]
            if let Err(e) = scrub_capabilities_for_exec() {
                write_stderr(&format!("arapuca: {e}\n"));
                exit_now(1);
            }

            // Nothing but the caller's extra_fds may cross into the
            // target. Hard-close everything else; the internal pipes were
            // closed above and the audit/pid-report/pinned descriptors are
            // deliberate exceptions handled before this point.
            #[cfg(target_os = "linux")]
            {
                let keep_end = TARGET_FD_BASE + target_fds;
                if let Err(e) = sweep_inherited_fds(keep_end, true, fd_nofile_bound) {
                    write_stderr(&format!("arapuca: fd sweep before exec: {e}\n"));
                    exit_now(1);
                }
            }

            // Restore the default SIGPIPE disposition before the
            // target exec: every Rust image in the launch chain sets
            // it to SIG_IGN at startup (std init), ignored
            // dispositions survive execve, and nothing else restores
            // it — so without this the binary-shape target runs with
            // SIGPIPE ignored, `yes | head` shapes see EPIPE errors
            // instead of the conventional signal death, and the two
            // entry shapes differ (a Go selfexec wrapper delivers
            // the default here). The wrapper's own writes are done
            // by now: the audit pipes and the socketpair end are
            // closed above.
            //
            // SAFETY (enclosing block): signal disposition change on
            // self; execve with valid argv/envp arrays.
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);

            libc::execve(c_cmd.as_ptr(), argv.as_ptr(), envp.as_ptr());
            write_stderr(&format!(
                "arapuca: exec {}: {}\n",
                cmd,
                std::io::Error::last_os_error()
            ));
            exit_now(1);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (c_cmd, c_args, env);
        write_stderr("arapuca: binary not yet supported on this platform\n");
        exit_now(1);
    }
}

/// Read colon-separated paths from an env var, failing closed on a
/// value that is not valid UTF-8: a policy transport the path layer
/// cannot parse must not silently degrade to an empty grant list.
#[cfg(target_os = "linux")]
fn env_paths_strict(name: &str) -> Vec<PathBuf> {
    match std::env::var_os(name) {
        Some(v) => match v.to_str() {
            Some(s) => crate::env::parse_paths(s),
            None => {
                write_stderr(&format!("arapuca: {name} is not valid UTF-8\n"));
                exit_now(1);
            }
        },
        None => Vec::new(),
    }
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
