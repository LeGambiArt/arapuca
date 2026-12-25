//! Network namespace proxy bridge.
//!
//! Provides loopback bring-up via raw netlink and TCP-to-UDS relay
//! for bridging network access inside an isolated network namespace.
//! Linux-only.

use std::io::{self, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Bring up the loopback interface via raw netlink.
///
/// Opens an `AF_NETLINK`/`NETLINK_ROUTE` socket, sends an
/// `RTM_SETLINK` message to set `IFF_UP` on interface index 1 (lo).
///
/// # Preconditions
///
/// Assumes the loopback interface has index 1, which holds in a
/// freshly created network namespace.
///
/// # Errors
///
/// Returns an `io::Error` if the netlink socket cannot be created,
/// the message cannot be sent, or the kernel rejects the request
/// (e.g., insufficient privileges).
pub fn loopback_up() -> io::Result<()> {
    #[repr(C)]
    struct Ifinfomsg {
        ifi_family: u8,
        _pad: u8,
        ifi_type: libc::c_ushort,
        ifi_index: libc::c_int,
        ifi_flags: libc::c_uint,
        ifi_change: libc::c_uint,
    }

    #[repr(C)]
    struct Request {
        nlh: libc::nlmsghdr,
        ifi: Ifinfomsg,
    }

    // Response buffer with guaranteed alignment for nlmsghdr (4 bytes).
    #[repr(C)]
    struct Response {
        nlh: libc::nlmsghdr,
        errno: i32,
    }

    // SAFETY: socket() with constant arguments. The returned fd is
    // checked for errors before use.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw_fd is a valid, open file descriptor (checked above).
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let msg_len = std::mem::size_of::<Request>() as u32;
    let req = Request {
        nlh: libc::nlmsghdr {
            nlmsg_len: msg_len,
            nlmsg_type: libc::RTM_SETLINK,
            nlmsg_flags: (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        },
        ifi: Ifinfomsg {
            ifi_family: libc::AF_UNSPEC as u8,
            _pad: 0,
            ifi_type: 0,
            ifi_index: 1,
            ifi_flags: libc::IFF_UP as u32,
            ifi_change: libc::IFF_UP as u32,
        },
    };

    // SAFETY: fd is valid (owned), req is a stack-local #[repr(C)]
    // struct, msg_len matches its size.
    let ret = unsafe {
        libc::send(
            fd.as_raw_fd(),
            &raw const req as *const libc::c_void,
            msg_len as usize,
            0,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }

    // Timeout prevents hanging in doubly-nested user namespaces
    // (e.g., rootless containers) where the kernel may not deliver
    // the RTM_SETLINK ACK.
    let tv = libc::timeval {
        tv_sec: 3,
        tv_usec: 0,
    };
    // Without the receive timeout the recv() below can block
    // indefinitely in exactly the nested-namespace cases the
    // timeout exists for, so a failed setsockopt must surface now
    // rather than as a hang.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut resp = std::mem::MaybeUninit::<Response>::uninit();

    // SAFETY: fd is valid, resp is a stack-local buffer with correct
    // size and alignment for receiving a netlink error/ack response.
    let n = unsafe {
        libc::recv(
            fd.as_raw_fd(),
            resp.as_mut_ptr() as *mut libc::c_void,
            std::mem::size_of::<Response>(),
            0,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    let n = n as usize;
    if n < std::mem::size_of::<libc::nlmsghdr>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "netlink response too short",
        ));
    }

    // SAFETY: n >= size_of::<nlmsghdr>(), and resp is properly
    // aligned (guaranteed by #[repr(C)] struct layout). The nlh
    // field is at offset 0.
    let resp = unsafe { resp.assume_init() };

    // With NLM_F_ACK, the kernel always replies with NLMSG_ERROR
    // (errno=0 for success). Any other type is unexpected.
    if resp.nlh.nlmsg_type != libc::NLMSG_ERROR as u16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected netlink response type: {}", resp.nlh.nlmsg_type),
        ));
    }

    if n < std::mem::size_of::<Response>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "netlink error response too short",
        ));
    }

    // errno == 0 means ACK (success). The kernel returns negative
    // errno values in the error payload.
    if resp.errno != 0 {
        return Err(io::Error::from_raw_os_error(-resp.errno));
    }

    Ok(())
}

const MAX_CONNECTIONS: usize = 64;
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Parse the `ARAPUCA_PROXY_BRIDGE` environment variable.
///
/// Expected format: `<port>:<uds_path>` (e.g., `18080:/tmp/proxy.sock`).
/// Returns `Ok(None)` if the variable is not set.
///
/// # Errors
///
/// Returns an error if the variable is set but malformed (bad format,
/// zero port, non-numeric port, colon in path).
pub fn parse_bridge_env() -> crate::Result<Option<(u16, std::path::PathBuf)>> {
    let val = match std::env::var("ARAPUCA_PROXY_BRIDGE") {
        Ok(v) => v,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(crate::Error::Validation(
                "ARAPUCA_PROXY_BRIDGE is not valid UTF-8".into(),
            ));
        }
    };

    let (port_str, uds_path) = match val.split_once(':') {
        Some((p, u)) if !u.is_empty() => (p, u),
        _ => {
            return Err(crate::Error::Validation(
                "invalid ARAPUCA_PROXY_BRIDGE format (expected port:path)".into(),
            ));
        }
    };

    let port: u16 = match port_str.parse() {
        Ok(0) => {
            return Err(crate::Error::Validation(
                "bridge port must be non-zero".into(),
            ));
        }
        Ok(p) => p,
        Err(_) => {
            return Err(crate::Error::Validation(format!(
                "invalid bridge port: {port_str}"
            )));
        }
    };

    Ok(Some((port, std::path::PathBuf::from(uds_path))))
}

/// Fork a bridge child process for TCP-to-UDS relay and/or DNS capture.
///
/// When `uds_path` is `Some`, binds a TCP listener on `127.0.0.1:port`
/// and relays connections to the UDS. When `None`, runs in DNS-only
/// mode (no TCP listener, no relay). Returns the actual bound port,
/// or `0` in DNS-only mode.
///
/// The bridge child applies its own seccomp filter and runs until
/// killed by `PR_SET_PDEATHSIG`. It never returns.
///
/// # Preconditions
///
/// - Must be called before seccomp is applied (checked via prctl).
/// - Must be inside a network namespace (loopback_up assumes fresh netns).
///
/// Close all FDs >= 3 except those in `keep`.
///
/// Returns `Ok(())` only when the sweep is provably complete:
///
/// - every `close_range(2)` segment returned 0, or
/// - `/proc/self/fd` enumeration completed with no entry errors and no
///   unparseable names (enumeration is authoritative: any open fd appears),
///   or
/// - the blind loop reached the RLIMIT_NOFILE hard limit (the kernel
///   refuses opens above it, so the loop is total by construction).
///
/// Otherwise returns the gap so the caller can fail closed. Never-exec
/// children (bridge, proxies, pid-1 init, relay, supervisor) have no
/// downstream re-check of their descriptor tables, so an incomplete sweep
/// must abort them; pre-exec sweeps may tolerate close_range failure
/// because execve clears CLOEXEC marks as the re-check.
///
/// Uses `close_range(2)` when available (Linux 5.9+). On older kernels,
/// falls back to enumerating `/proc/self/fd`, then to a blind close loop
/// bounded by the RLIMIT_NOFILE hard limit and capped at 65536 (an
/// unbounded loop stalls under `LimitNOFILE=infinity`, which is ~1e9
/// close() calls).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepGap {
    /// The blind tier stopped below the RLIMIT_NOFILE hard limit; fds in
    /// `[swept_to, fd_limit)` may still be open.
    Capped { swept_to: u32, fd_limit: u32 },
    /// `/proc/self/fd` enumeration lost entries mid-iteration; the fds that
    /// were enumerated before the loss have been closed.
    ProcTruncated,
}

/// # Safety
///
/// Caller must ensure no other threads hold or depend on the FDs
/// being closed. Intended for use in a post-fork, pre-exec context.
pub unsafe fn close_fds_except(keep: &[i32]) -> Result<(), SweepGap> {
    let mut sorted: Vec<u32> = keep
        .iter()
        .filter(|&&fd| fd >= 3)
        .map(|&fd| fd as u32)
        .collect();
    sorted.sort();
    sorted.dedup();

    let mut start = 3u32;
    let mut all_ok = true;
    for &fd in &sorted {
        if fd > start {
            // SAFETY: close_range is a simple syscall; no invariants beyond valid FD range.
            let ret = unsafe { libc::syscall(libc::SYS_close_range, start, fd - 1, 0u32) };
            if ret != 0 {
                all_ok = false;
                break;
            }
        }
        start = fd + 1;
    }
    if all_ok {
        // SAFETY: same as above — close remaining range above the last kept FD.
        let ret = unsafe { libc::syscall(libc::SYS_close_range, start, u32::MAX, 0u32) };
        if ret == 0 {
            return Ok(());
        }
    }

    // Fallback: enumerate /proc/self/fd (works on all Linux versions).
    // Collect FD numbers first — closing the ReadDir's directory FD
    // mid-iteration would silently stop enumeration. Enumeration is
    // authoritative only when it completes without errors: a lost entry
    // means an open fd may have been missed, which the caller must treat
    // as a gap rather than a completed sweep.
    if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
        let mut fds_to_close: Vec<i32> = Vec::new();
        let mut truncated = false;
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    truncated = true;
                    continue;
                }
            };
            match entry.file_name().to_string_lossy().parse::<i32>() {
                Ok(fd) => {
                    if fd >= 3 && !keep.contains(&fd) {
                        fds_to_close.push(fd);
                    }
                }
                Err(_) => {
                    truncated = true;
                }
            }
        }
        for fd in fds_to_close {
            // SAFETY: FD was valid at enumeration time; double-close is harmless.
            unsafe { libc::close(fd) };
        }
        if truncated {
            return Err(SweepGap::ProcTruncated);
        }
        return Ok(());
    }

    // Last resort: brute-force close from 3 up to the RLIMIT_NOFILE hard
    // limit, capped at 65536. The hard limit (not the soft one) bounds the
    // descriptor table the kernel will serve: inherited fds may sit above
    // the soft limit, but nothing can sit above the hard limit. `sysconf`
    // is avoided here because it reports the soft limit as i32 and wraps
    // negative when that value exceeds i32::MAX, silently degrading the
    // sweep to 3..4096.
    // SAFETY: getrlimit writes into a valid rlimit struct.
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let (hard_limit, probe_ok) = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0
    {
        (
            if rlim.rlim_max == libc::RLIM_INFINITY {
                u64::MAX
            } else {
                rlim.rlim_max
            },
            true,
        )
    } else {
        (0, false)
    };
    let swept_to = if probe_ok {
        hard_limit.min(65536) as u32
    } else {
        4096
    };
    for fd in 3..swept_to as i32 {
        if !keep.contains(&fd) {
            // SAFETY: closing an already-closed FD is harmless.
            unsafe { libc::close(fd) };
        }
    }
    if !probe_ok {
        // getrlimit failed: the bound is a guess, so completeness is
        // unprovable in both directions.
        return Err(SweepGap::Capped {
            swept_to,
            fd_limit: 0,
        });
    }
    if (swept_to as u64) < hard_limit {
        return Err(SweepGap::Capped {
            swept_to,
            fd_limit: hard_limit.min(u32::MAX as u64) as u32,
        });
    }
    Ok(())
}

/// Fork a bridge child that is immediately exec'd into the
/// `--internal-bridge` role and never runs relay code in this
/// process.
///
/// `exec_fd` names this process's own executable (the wrapper opens
/// `/proc/self/exe`; tests open the `arapuca` binary), kept open by
/// the caller across this call so the fork child can exec
/// `/proc/self/fd/<exec_fd>`. `argv0` becomes the exec'd image's
/// argv[0] (cosmetic only -- dispatch keys on argv[1] and argv[2]).
///
/// The fork child performs only async-signal-safe work (close,
/// fcntl, prctl, execve): the parent may be constructor-threaded
/// under selfexec, and the pre-fork section builds every argv/envp
/// array the child needs.
///
/// The parent-side protocol is unchanged from the pre-exec era:
/// readiness pipe with a bounded poll, the pre-bound listener handed
/// across by number, and the bridge port reported on success.
///
/// Returns an error if loopback cannot be brought up, the listener
/// cannot be bound, fork fails, or the bridge child fails to signal
/// readiness within the timeout.
pub fn fork_bridge(
    port: u16,
    uds_path: Option<&Path>,
    dns_audit_fd: Option<RawFd>,
    exec_fd: RawFd,
    argv0: &str,
) -> crate::Result<u16> {
    #[cfg(seccomp_supported)]
    {
        // SAFETY: PR_GET_SECCOMP is a simple query, no pointer args.
        let seccomp_mode = unsafe { libc::prctl(libc::PR_GET_SECCOMP) };
        if seccomp_mode != 0 {
            return Err(crate::Error::Process(
                "bridge: seccomp already applied (invariant violation)".into(),
            ));
        }
    }

    loopback_up().map_err(|e| crate::Error::Process(format!("bridge: loopback: {e}")))?;

    let listener = if uds_path.is_some() {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        Some(
            TcpListener::bind(addr)
                .map_err(|e| crate::Error::Process(format!("bridge: bind {addr}: {e}")))?,
        )
    } else {
        None
    };

    // Pre-bind DNS capture UDP socket before fork (before seccomp).
    let dns_udp = if dns_audit_fd.is_some() {
        let udp_addr = std::net::SocketAddr::from(([0, 0, 0, 0], 53));
        let udp = std::net::UdpSocket::bind(udp_addr)
            .map_err(|e| crate::Error::Process(format!("bridge: dns bind {udp_addr}: {e}")))?;
        Some(udp)
    } else {
        None
    };

    // Create readiness pipe.
    let mut pipe_fds = [0i32; 2];
    // SAFETY: pipe2 with valid array and O_CLOEXEC flag.
    if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(crate::Error::Syscall {
            name: "pipe2",
            source: io::Error::last_os_error(),
        });
    }
    let pipe_read = pipe_fds[0];
    let pipe_write = pipe_fds[1];

    // SAFETY: getpid is always safe.
    let parent_pid = unsafe { libc::getpid() };

    // Readiness budget: the exec adds loader and (under selfexec)
    // consumer-constructor latency in front of the child's setup.
    // Default 5s; overridable for slow-consumer images, floored at
    // 5s so a caller cannot shrink the wedge-detection window to
    // nothing. A set-but-invalid value falls back to the default:
    // this is a tuning knob, not a security contract.
    let readiness_timeout_ms: i32 = std::env::var("ARAPUCA_READINESS_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<i32>().ok())
        .map(|v| v.max(5000))
        .unwrap_or(5000);

    // ── Pre-fork construction ─────────────────────────────────
    // Everything the child's execve consumes is built here, on the
    // parent side of the fork (see the function doc). The payload
    // element names the UDS path to relay to, or "-" for DNS-only
    // mode; the contract descriptors cross the exec by number.
    let argv_payload = match uds_path {
        Some(p) => p.to_string_lossy().into_owned(),
        None => "-".to_string(),
    };
    let cstr = |s: &str| -> crate::Result<std::ffi::CString> {
        std::ffi::CString::new(s).map_err(|_| {
            crate::Error::Validation(format!("interior NUL byte in bridge argv: {s:?}"))
        })
    };
    // The pre-fork construction below can fail; every one of those
    // paths releases the readiness pipe before returning, matching
    // the fork-failure path (the owned listener and udp socket drop
    // on return by themselves).
    let close_pipe = |e: crate::Error| -> crate::Error {
        // SAFETY: both descriptors are open and owned by this scope.
        unsafe {
            libc::close(pipe_read);
            libc::close(pipe_write);
        }
        e
    };
    let argv: Vec<std::ffi::CString> = vec![
        cstr(argv0).map_err(close_pipe)?,
        cstr("--").map_err(close_pipe)?,
        cstr("--internal-bridge").map_err(close_pipe)?,
        cstr(&argv_payload).map_err(close_pipe)?,
    ];
    let mut inject: Vec<String> = vec![
        "ARAPUCA_INTERNAL_BRIDGE=1".to_string(),
        format!("ARAPUCA_INTERNAL_PARENT_PID={parent_pid}"),
        format!("ARAPUCA_INTERNAL_READY_FD={pipe_write}"),
    ];
    if let Some(l) = listener.as_ref() {
        inject.push(format!("ARAPUCA_INTERNAL_LISTENER_FD={}", l.as_raw_fd()));
    }
    if let Some(udp) = dns_udp.as_ref() {
        inject.push(format!("ARAPUCA_INTERNAL_DNS_UDP_FD={}", udp.as_raw_fd()));
    }
    // The audit pipe is a parameter, not an env var the wrapper
    // happens to carry: inject it so both call shapes (the wrapper,
    // whose env already names it, and direct library/test callers)
    // hand the same descriptor number to the role.
    if let Some(fd) = dns_audit_fd {
        inject.push(format!("ARAPUCA_DNS_AUDIT_FD={fd}"));
    }
    let envp = crate::wrapper::build_exec_envp(
        &[
            "ARAPUCA_INTERNAL_BRIDGE",
            "ARAPUCA_INTERNAL_PARENT_PID",
            "ARAPUCA_INTERNAL_READY_FD",
            "ARAPUCA_INTERNAL_LISTENER_FD",
            "ARAPUCA_INTERNAL_DNS_UDP_FD",
            "ARAPUCA_DNS_AUDIT_FD",
        ],
        &inject,
    )
    .map_err(close_pipe)?;
    let argv_ptrs: Vec<*const libc::c_char> = argv
        .iter()
        .map(|a| a.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let envp_ptrs: Vec<*const libc::c_char> = envp
        .iter()
        .map(|e| e.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let exec_path = std::ffi::CString::new(format!("/proc/self/fd/{exec_fd}"))
        .map_err(|_| crate::Error::Validation("interior NUL byte in exec path".into()))
        .map_err(close_pipe)?;

    // SAFETY: fork -- the child branch below runs only
    // async-signal-safe operations until its execve.
    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        let err = close_pipe(crate::Error::Syscall {
            name: "fork",
            source: io::Error::last_os_error(),
        });
        return Err(err);
    }

    if child_pid == 0 {
        // ── Bridge child: exec into the internal role ──────
        // All error exits use _exit (the child never returns).

        // SAFETY: the read end belongs to the parent.
        unsafe { libc::close(pipe_read) };

        // Clear CLOEXEC on the contract descriptors: execve of
        // /proc/self/fd/N succeeds with the flag set, but losing
        // the readiness write end would make a HEALTHY child look
        // like a readiness failure (the role writes to a closed
        // descriptor, the parent sees EOF and kills it). The exec
        // target fd KEEPS its CLOEXEC: the kernel closes it when
        // the exec completes, which is the one-hop hygiene the pin
        // relies on. fcntl failures are not checked here: the role
        // re-validates every descriptor by role and fails closed
        // with the variable named.
        // SAFETY: fcntl on descriptors the parent validated.
        unsafe {
            libc::fcntl(pipe_write, libc::F_SETFD, 0);
            if let Some(l) = listener.as_ref() {
                libc::fcntl(l.as_raw_fd(), libc::F_SETFD, 0);
            }
            if let Some(udp) = dns_udp.as_ref() {
                libc::fcntl(udp.as_raw_fd(), libc::F_SETFD, 0);
            }
            if let Some(fd) = dns_audit_fd {
                libc::fcntl(fd, libc::F_SETFD, 0);
            }
        }

        // Arm the death signal before the exec: the role re-arms
        // post-exec and race-checks against the expected parent, so
        // this covers only the fork-to-exec window.
        // SAFETY: prctl with scalar arguments.
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0 {
            // SAFETY: terminal exit before the exec.
            unsafe { libc::_exit(1) };
        }

        // SAFETY: execve with pre-built argv/envp arrays; does not
        // return on success.
        unsafe {
            libc::execve(exec_path.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
        }
        // Failure: static message plus stack-buffer errno digits:
        // no allocation (the child may hold inherited locks).
        child_stderr("bridge: exec into role failed, errno ");
        write_errno_digits();
        child_stderr("\n");
        // SAFETY: terminal exit.
        unsafe { libc::_exit(1) };
    }

    // ── Parent ────────────────────────────────────────────────

    let actual_port = listener
        .as_ref()
        .map(|l| l.local_addr().expect("bound listener").port())
        .unwrap_or(0);
    drop(listener);

    // SAFETY: pipe_write is a valid fd from pipe2.
    unsafe { libc::close(pipe_write) };

    // Wait for bridge readiness, retrying on EINTR.
    let mut pfd = libc::pollfd {
        fd: pipe_read,
        events: libc::POLLIN,
        revents: 0,
    };
    let poll_ret = loop {
        // SAFETY: pfd is a valid stack-local pollfd, timeout in ms.
        let ret = unsafe { libc::poll(&mut pfd, 1, readiness_timeout_ms) };
        if ret >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break ret;
        }
    };

    if poll_ret == 0 {
        unsafe { libc::kill(child_pid, libc::SIGKILL) };
        return Err(crate::Error::Process(format!(
            "bridge: readiness timeout ({readiness_timeout_ms}ms)"
        )));
    }
    if poll_ret < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::kill(child_pid, libc::SIGKILL) };
        return Err(crate::Error::Syscall {
            name: "poll",
            source: err,
        });
    }

    // Read the readiness byte, retrying on EINTR.
    let mut buf = [0u8; 1];
    let n = loop {
        let ret =
            unsafe { libc::read(pipe_read, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if ret >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break ret;
        }
    };
    unsafe { libc::close(pipe_read) };

    if n != 1 {
        unsafe { libc::kill(child_pid, libc::SIGKILL) };
        return Err(crate::Error::Process(
            "bridge: readiness signal failed".into(),
        ));
    }

    Ok(actual_port)
}

/// Write to stderr from the bridge child (raw libc, async-signal-safe).
fn child_stderr(msg: &str) {
    let _ = unsafe { libc::write(2, msg.as_ptr().cast::<libc::c_void>(), msg.len()) };
}

/// Render the current errno as decimal digits to stderr via raw
/// `write(2)`: allocation-free, for fork children that may still hold
/// inherited locks from a threaded parent.
fn write_errno_digits() {
    let mut digits = [0u8; 12];
    let mut errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if errno < 0 {
        errno = 0;
    }
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (errno % 10) as u8;
        errno /= 10;
        if errno == 0 || i == 0 {
            break;
        }
    }
    // SAFETY: raw write of a stack buffer to stderr.
    let _ = unsafe { libc::write(2, digits[i..].as_ptr().cast(), digits.len() - i) };
}

#[cfg(seccomp_supported)]
pub(crate) const CLONE_THREAD_FLAGS: u64 = (libc::CLONE_VM
    | libc::CLONE_FS
    | libc::CLONE_FILES
    | libc::CLONE_SIGHAND
    | libc::CLONE_THREAD) as u64;

#[cfg(seccomp_supported)]
pub(crate) const CLONE_NS_FLAGS: u64 = libc::CLONE_NEWNS as u64
    | libc::CLONE_NEWCGROUP as u64
    | libc::CLONE_NEWUTS as u64
    | libc::CLONE_NEWIPC as u64
    | libc::CLONE_NEWUSER as u64
    | libc::CLONE_NEWPID as u64
    | libc::CLONE_NEWNET as u64
    | 0x0000_0080; // CLONE_NEWTIME (not yet in libc crate)

/// Apply a minimal default-deny seccomp filter for the bridge process.
///
/// Only syscalls needed for TCP accept, UDS connect, bidirectional
/// relay, and thread management are allowed. Everything else kills
/// the process. This prevents a compromised bridge from being used
/// as a seccomp-free pivot.
///
/// `clone` is restricted to require thread-creation flags (the flags
/// must be present, though BPF cannot prevent additional flags from
/// also being set — defense-in-depth, not a hard guarantee).
/// `clone3` returns `ENOSYS` to force glibc fallback to `clone`
/// (where the flag filter applies). `socket` is restricted to
/// `AF_UNIX` only — the TCP listener is already bound pre-seccomp.
/// `mprotect` denies `PROT_EXEC` to block code injection.
///
/// # Preconditions
///
/// The TCP listener must already be bound before calling this
/// function, since `bind` and `listen` are not in the allowlist.
///
/// # Errors
///
/// Returns an error if the filter cannot be built or installed.
#[cfg(seccomp_supported)]
pub fn apply_bridge_seccomp(debug: bool) -> crate::Result<()> {
    if debug {
        crate::seccomp::install_seccomp_debug_handler();
    }
    let (clone3_prog, main_prog) = build_bridge_filters(debug)?;

    // Both filters go in with TSYNC: under selfexec the exec'd role
    // image re-runs the consumer's ELF constructors before this
    // code, and a constructor may have spawned threads — a
    // per-thread apply would leave those threads unfiltered for the
    // bridge's whole lifetime, and they would run outside the
    // default-deny allowlist this filter exists to enforce.
    seccompiler::apply_filter_all_threads(&clone3_prog)
        .map_err(|e| crate::Error::Seccomp(format!("install clone3 filter: {e}")))?;

    seccompiler::apply_filter_all_threads(&main_prog)
        .map_err(|e| crate::Error::Seccomp(format!("install bridge filter: {e}")))?;

    log::info!("bridge seccomp: filter applied (all threads)");
    Ok(())
}

#[cfg(seccomp_supported)]
fn build_bridge_filters(
    debug: bool,
) -> crate::Result<(seccompiler::BpfProgram, seccompiler::BpfProgram)> {
    use seccompiler::{
        SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    };
    use std::collections::HashMap;

    let arch = crate::seccomp::target_arch()?;

    let mut allow: HashMap<i64, Vec<SeccompRule>> = HashMap::new();

    // I/O: accept, connect, relay, shutdown.
    for nr in [
        libc::SYS_accept4,
        libc::SYS_connect,
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_recvfrom,
        libc::SYS_sendto,
        libc::SYS_close,
        libc::SYS_shutdown,
        libc::SYS_ppoll,
        libc::SYS_epoll_pwait,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_create1,
    ] {
        allow.insert(nr, vec![]);
    }
    #[cfg(target_arch = "x86_64")]
    for nr in [libc::SYS_poll, libc::SYS_epoll_wait] {
        allow.insert(nr, vec![]);
    }

    // Thread management.
    for nr in [
        libc::SYS_futex,
        libc::SYS_set_robust_list,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_gettid,
        libc::SYS_getpid,
        libc::SYS_tgkill,
    ] {
        allow.insert(nr, vec![]);
    }

    // clone: require thread-creation flags AND deny namespace flags.
    let clone_rule = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(CLONE_THREAD_FLAGS),
            CLONE_THREAD_FLAGS,
        )
        .map_err(|e| crate::Error::Seccomp(format!("clone condition: {e}")))?,
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(CLONE_NS_FLAGS),
            0,
        )
        .map_err(|e| crate::Error::Seccomp(format!("clone ns deny condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("clone rule: {e}")))?;
    allow.insert(libc::SYS_clone, vec![clone_rule]);

    // clone3: must be in the main allowlist (→ Allow) so the
    // stacked clone3 filter's Errno(ENOSYS) wins via seccomp's
    // most-restrictive-action rule. Without this, the main
    // filter's KillProcess mismatch would override the ENOSYS.
    allow.insert(libc::SYS_clone3, vec![]);

    // Memory management.
    for nr in [
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_brk,
        libc::SYS_mremap,
        libc::SYS_madvise,
    ] {
        allow.insert(nr, vec![]);
    }

    // mprotect: deny PROT_EXEC (arg2 must NOT have bit 0x4 set).
    let mprotect_rule = SeccompRule::new(vec![
        SeccompCondition::new(
            2,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64),
            0,
        )
        .map_err(|e| crate::Error::Seccomp(format!("mprotect condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("mprotect rule: {e}")))?;
    allow.insert(libc::SYS_mprotect, vec![mprotect_rule]);

    // Signals.
    for nr in [
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
    ] {
        allow.insert(nr, vec![]);
    }

    // Process lifecycle.
    for nr in [libc::SYS_exit, libc::SYS_exit_group] {
        allow.insert(nr, vec![]);
    }

    // socket: only AF_UNIX. The TCP listener is already bound
    // pre-seccomp; the bridge only needs AF_UNIX for connecting
    // to the UDS proxy. Blocking AF_INET/AF_INET6 prevents the
    // bridge from being used as a network pivot.
    let socket_unix_rule = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AF_UNIX as u64,
        )
        .map_err(|e| crate::Error::Seccomp(format!("socket condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("socket rule: {e}")))?;
    allow.insert(libc::SYS_socket, vec![socket_unix_rule]);

    // File I/O (glibc NSS, /etc/resolv.conf, UDS path resolution).
    for nr in [
        libc::SYS_openat,
        libc::SYS_newfstatat,
        libc::SYS_fstat,
        libc::SYS_lseek,
        libc::SYS_pread64,
    ] {
        allow.insert(nr, vec![]);
    }

    // Misc (needed by glibc/Rust runtime).
    for nr in [
        libc::SYS_getrandom,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_fcntl,
        libc::SYS_prlimit64,
        libc::SYS_rseq,
    ] {
        allow.insert(nr, vec![]);
    }

    // prctl: allow VMA naming and thread naming only.
    // glibc >= 2.35 calls prctl(PR_SET_VMA) to label malloc arenas.
    // Under concurrent thread load, new arenas are created, and the
    // missing prctl kills the bridge via SECCOMP_RET_KILL_PROCESS.
    const PR_SET_VMA: u64 = 0x53564d41;
    let prctl_set_vma = SeccompRule::new(vec![
        SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, PR_SET_VMA)
            .map_err(|e| crate::Error::Seccomp(format!("prctl PR_SET_VMA condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("prctl PR_SET_VMA rule: {e}")))?;
    let prctl_set_name = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::PR_SET_NAME as u64,
        )
        .map_err(|e| crate::Error::Seccomp(format!("prctl PR_SET_NAME condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("prctl PR_SET_NAME rule: {e}")))?;
    allow.insert(libc::SYS_prctl, vec![prctl_set_vma, prctl_set_name]);

    // clone3: return ENOSYS to force glibc fallback to clone
    // (where our flag filter applies). Allowing clone3 would let
    // the bridge create processes with arbitrary namespace flags,
    // since BPF cannot inspect the clone_args struct pointer.
    // glibc handles ENOSYS gracefully — it retries with clone.
    //
    // This is a separate filter because seccompiler only supports
    // one match action per filter. Seccomp filter stacking applies
    // the most restrictive action, so:
    //   - clone3 → ENOSYS (from this filter)
    //   - allowlisted syscalls → Allow (from the main filter)
    //   - everything else → KillProcess (from the main filter)
    let mut clone3_deny: HashMap<i64, Vec<SeccompRule>> = HashMap::new();
    clone3_deny.insert(libc::SYS_clone3, vec![]);

    let clone3_filter = SeccompFilter::new(
        clone3_deny.into_iter().collect(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .map_err(|e| crate::Error::Seccomp(format!("build clone3 filter: {e}")))?;

    let clone3_prog: seccompiler::BpfProgram =
        clone3_filter
            .try_into()
            .map_err(|e: seccompiler::BackendError| {
                crate::Error::Seccomp(format!("compile clone3 filter: {e}"))
            })?;

    // Main allowlist filter.
    let mismatch = if debug {
        SeccompAction::Trap
    } else {
        SeccompAction::KillProcess
    };
    let filter = SeccompFilter::new(
        allow.into_iter().collect(),
        mismatch,
        SeccompAction::Allow,
        arch,
    )
    .map_err(|e| crate::Error::Seccomp(format!("build bridge filter: {e}")))?;

    let main_prog = filter.try_into().map_err(|e: seccompiler::BackendError| {
        crate::Error::Seccomp(format!("compile bridge filter: {e}"))
    })?;

    Ok((clone3_prog, main_prog))
}

/// Relay bytes bidirectionally between a TCP stream and a Unix
/// domain stream socket.
///
/// Connects to the UDS at `uds_path`, then delegates to
/// [`relay_connected`] for the bidirectional copy.
///
/// # Errors
///
/// Returns an error if the UDS connection fails or relay setup fails.
pub fn relay(tcp: TcpStream, uds_path: &Path) -> io::Result<()> {
    let uds = UnixStream::connect(uds_path)?;
    relay_connected(uds, tcp, IDLE_TIMEOUT)
}

/// Relay bytes bidirectionally between already-connected UDS and TCP
/// streams.
///
/// Sets `TCP_NODELAY` on the TCP stream and read timeouts on both
/// streams. Spawns two threads (one per direction). When `io::copy`
/// returns on one direction, shuts down the opposite stream's write
/// half so the peer sees EOF. Blocks until both directions complete.
pub(crate) fn relay_connected(
    uds: UnixStream,
    tcp: TcpStream,
    timeout: Duration,
) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(timeout))?;
    uds.set_read_timeout(Some(timeout))?;

    let tcp_read = tcp;
    let uds_read = uds;
    let tcp_write = tcp_read.try_clone()?;
    let uds_write = uds_read.try_clone()?;

    let t1 = std::thread::Builder::new()
        .spawn(move || {
            let mut src = &tcp_read;
            let mut dst = &uds_write;
            if let Err(e) = io::copy(&mut src, &mut dst) {
                log::debug!("relay tcp→uds: {e}");
            }
            let _ = uds_write.shutdown(Shutdown::Write);
        })
        .map_err(io::Error::other)?;

    let t2 = std::thread::Builder::new()
        .spawn(move || {
            let mut src = &uds_read;
            let mut dst = &tcp_write;
            if let Err(e) = io::copy(&mut src, &mut dst) {
                log::debug!("relay uds→tcp: {e}");
            }
            let _ = tcp_write.shutdown(Shutdown::Write);
        })
        .map_err(io::Error::other)?;

    let _ = t1.join();
    let _ = t2.join();

    Ok(())
}

/// Accept connections on a pre-bound TCP listener and relay each
/// to a UDS.
///
/// Enforces [`MAX_CONNECTIONS`] concurrent connection limit. Sends
/// a single readiness byte on `ready_fd` once the accept loop is
/// ready. Runs until the process is killed (via pdeathsig).
///
/// The listener must already be bound — this function only accepts,
/// it does not bind. This allows the caller to bind before applying
/// seccomp (which does not allow `bind`/`listen`).
///
/// # Safety
///
/// `ready_fd` must be a valid, open file descriptor for a pipe write
/// end that the caller owns. It will be closed after the readiness
/// byte is sent.
///
/// # Errors
///
/// Returns an error if the readiness signal cannot be sent.
pub fn listen_and_relay(listener: TcpListener, uds_path: &Path, ready_fd: RawFd) -> io::Result<()> {
    // SAFETY: caller guarantees ready_fd is a valid, owned pipe write end.
    let ready = unsafe { OwnedFd::from_raw_fd(ready_fd) };

    // Signal readiness to the parent.
    // SAFETY: ready is valid (owned), writing a single byte to a pipe.
    let written =
        unsafe { libc::write(ready.as_raw_fd(), [1u8].as_ptr() as *const libc::c_void, 1) };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    drop(ready);

    let active = Arc::new(AtomicUsize::new(0));

    for stream in listener.incoming() {
        let tcp = match stream {
            Ok(s) => s,
            Err(e) => {
                log::debug!("bridge accept: {e}");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };

        let prev = active.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::Release);
            drop(tcp);
            continue;
        }

        let thread_active = Arc::clone(&active);
        let path = uds_path.to_path_buf();

        if std::thread::Builder::new()
            .spawn(move || {
                if let Err(e) = relay(tcp, &path) {
                    log::debug!("bridge: relay: {e}");
                }
                thread_active.fetch_sub(1, Ordering::Release);
            })
            .is_err()
        {
            active.fetch_sub(1, Ordering::Release);
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    Ok(())
}

// ─── DNS capture ─────────────────────────────────────────────

/// Serve DNS queries on a pre-bound UDP socket, logging each
/// query domain to the audit pipe and responding with NXDOMAIN.
///
/// Runs in a dedicated thread inside the bridge child process.
/// Killed by SIGKILL (pdeathsig) when the parent exits.
fn dns_serve(udp: std::net::UdpSocket, audit_fd: RawFd) {
    let mut buf = [0u8; 4096];
    let mut dropped: u64 = 0;
    loop {
        let (n, src) = match udp.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) => {
                if e.kind() != io::ErrorKind::Interrupted && e.kind() != io::ErrorKind::WouldBlock {
                    std::thread::sleep(Duration::from_millis(100));
                }
                continue;
            }
        };

        if n < 12 || buf[2] & 0x80 != 0 {
            continue;
        }

        let id = u16::from_be_bytes([buf[0], buf[1]]);

        let line: Vec<u8> = if let Some(query) = crate::dns::parse_query(&buf[..n]) {
            let escaped = crate::wrapper::json_escape(&query.domain);
            let qtype = crate::dns::qtype_name(query.qtype);
            format!("{{\"domain\":\"{escaped}\",\"qtype\":\"{qtype}\"}}\n").into_bytes()
        } else {
            b"{\"domain\":\"<unparseable>\",\"qtype\":\"UNKNOWN\"}\n".to_vec()
        };

        let ret = unsafe { libc::write(audit_fd, line.as_ptr().cast(), line.len()) };
        if ret < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
            dropped += 1;
        } else if dropped > 0 {
            let summary = format!("{{\"dropped\":{dropped}}}\n");
            let _ = unsafe { libc::write(audit_fd, summary.as_ptr().cast(), summary.len()) };
            dropped = 0;
        }

        let resp = crate::dns::build_nxdomain(&buf[..n], id);
        if !resp.is_empty() {
            let _ = udp.send_to(&resp, src);
        }
    }
}

// ─── CONNECT proxy ───────────────────────────────────────────

/// An allowed CONNECT target: exact or suffix-match host + port.
///
/// When `host` starts with `.` (e.g., `.googleapis.com`), the
/// domain itself and any subdomain match (e.g., both
/// `googleapis.com` and `us-east5-aiplatform.googleapis.com`).
/// The leading `.` is stored internally — CLI `*.googleapis.com:443`
/// is converted to `.googleapis.com` + port 443.
///
/// [`AllowedHost::new`] normalizes the host to ASCII-lowercase;
/// nothing else. Entry points that accept caller text (the CLI's
/// --allow-host parser and the FFI config setter) validate through
/// [`validate_hostname`] first, so a rule that reaches the bridge
/// either matches or does not by its shape alone — a malformed host
/// can never silently no-op.
#[derive(Debug, Clone)]
pub struct AllowedHost {
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl AllowedHost {
    /// Create a new allowed host rule.
    ///
    /// The host is normalized to ASCII-lowercase here, so direct Rust
    /// callers cannot construct a rule that silently fails to match
    /// (`parse_connect_request` lowercases the request host before
    /// matching). Use a leading `.` for suffix matching (e.g.,
    /// `.googleapis.com`). `port` must be 1-65535; validation of
    /// caller-supplied text is the entry point's job — see
    /// [`validate_hostname`].
    pub fn new(host: String, port: u16) -> Self {
        Self {
            host: host.to_ascii_lowercase(),
            port,
        }
    }

    /// Check whether this rule matches a given host:port.
    ///
    /// Both `self.host` and `host` must be ASCII-lowercased before
    /// comparison — this method does not normalize case.
    pub fn matches(&self, host: &str, port: u16) -> bool {
        if self.port != port {
            return false;
        }
        if self.host.starts_with('.') {
            host.ends_with(&self.host) || host == &self.host[1..]
        } else {
            self.host == host
        }
    }

    /// Whether this rule grants a connection to `ip` on `port` by
    /// naming the loopback endpoint itself: a loopback IPv4 literal
    /// equal to the resolved address, or the name `localhost`
    /// (which can only resolve to loopback).
    ///
    /// The CONNECT proxy's range filter uses this as its only
    /// loopback exception: the allowlist is the trust boundary, and
    /// an operator naming `127.0.0.1:8081` grants exactly that
    /// endpoint. Every other shape — a public hostname that happens
    /// to resolve into a denied range, a suffix domain — grants
    /// nothing here, so the anti-pivot filter keeps rejecting those
    /// resolutions.
    pub fn grants_loopback_ip(&self, ip: &std::net::IpAddr, port: u16) -> bool {
        if self.port != port {
            return false;
        }
        // Canonicalize IPv4-mapped IPv6 to its inner IPv4 so a
        // `::ffff:127.0.0.1` resolution compares equal to a granted
        // `127.0.0.1`. Only the mapped form converts: the broader
        // `to_ipv4()` would also collapse the deprecated
        // IPv4-compatible form, turning `::1` into `0.0.0.1` before
        // the loopback check runs.
        let canonical = match ip {
            std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(*v4),
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => std::net::IpAddr::V4(v4),
                None => std::net::IpAddr::V6(*v6),
            },
        };
        match canonical {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback()
                    && (self.host == "localhost"
                        || self.host.parse::<std::net::Ipv4Addr>() == Ok(v4))
            }
            // `::1` is reachable only through a `localhost` grant:
            // the hostname validators accept no IPv6 literals.
            std::net::IpAddr::V6(v6) => v6.is_loopback() && self.host == "localhost",
        }
    }
}

/// Validate a caller-supplied allowed-host name.
///
/// Shared by the CLI parser and the FFI config setter so both accept
/// exactly the same shapes: 1-253 bytes of ASCII letters, digits,
/// hyphens, and dots, with no leading/trailing dot and no empty
/// label. A leading `.` (suffix-match form) or a wildcard already
/// stripped to it is accepted as a whole.
pub fn validate_hostname(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 {
        return Err(format!("invalid allowed-host name: {host:?}"));
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return Err(format!("invalid characters in allowed-host name: {host:?}"));
    }
    // A leading dot is the suffix-match form; an interior empty label
    // ("..") or a trailing dot is malformed.
    let body = host.strip_prefix('.').unwrap_or(host);
    if body.starts_with('.') || body.ends_with('.') || body.contains("..") {
        return Err(format!("invalid allowed-host name: {host:?}"));
    }
    Ok(())
}

const MAX_CONNECT_REQUEST: usize = 2048;
/// One budget for a proxy request's whole handshake phase (the
/// request line, and for CONNECT the head after it). A per-read
/// timeout lets a client that trickles one byte per timeout hold
/// its thread for hours, so the byte readers run on a short tick
/// against this deadline instead.
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(30);
/// Socket read timeout during the handshake phase; the byte readers
/// retry on timeout until the budget above is spent.
const HANDSHAKE_READ_TICK: Duration = Duration::from_secs(1);
/// Bound on a proxy request line. CONNECT lines are host:port and
/// stay tiny, but a forward-GET target carries the full URL, and
/// signed download links run to several kilobytes.
const MAX_REQUEST_LINE: usize = 16 * 1024;
/// Bound on a CONNECT request head (everything after the line).
const MAX_REQUEST_HEAD: usize = 16 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Parse an HTTP CONNECT request from a stream.
///
/// Reads byte-by-byte until `\r\n\r\n` (max [`MAX_CONNECT_REQUEST`]
/// bytes). Parses the first line as `CONNECT host:port HTTP/1.x`.
/// Returns the target `(host, port)`. Only the request line is used;
/// additional headers are consumed but ignored (prevents Host header
/// smuggling).
///
/// Byte-by-byte reading prevents over-reading into the TLS handshake
/// data that follows the CONNECT request.
pub fn parse_connect_request(stream: &mut impl io::Read) -> io::Result<(String, u16)> {
    let mut buf = Vec::with_capacity(256);
    let mut found_end = false;

    for _ in 0..MAX_CONNECT_REQUEST {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        buf.push(byte[0]);
        if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
            found_end = true;
            break;
        }
    }

    if !found_end {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "CONNECT request too large or missing terminator",
        ));
    }

    let header = std::str::from_utf8(&buf).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "CONNECT request not valid UTF-8",
        )
    })?;

    let first_line = header.lines().next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();

    if parts.len() != 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed CONNECT request line: {first_line}"),
        ));
    }

    if !parts[0].eq_ignore_ascii_case("CONNECT") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected CONNECT method, got: {}", parts[0]),
        ));
    }

    if parts[2] != "HTTP/1.0" && parts[2] != "HTTP/1.1" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported HTTP version: {}", parts[2]),
        ));
    }

    let (host, port) = parse_connect_target(parts[1])?;
    Ok((host, port))
}

/// Validate a CONNECT-style `host:port` target (both CONNECT
/// requests and forward-GET authorities funnel through here):
/// ASCII host of alphanumerics, `-` and `.` only, port 1-65535.
/// Returns the lowercased host.
pub fn parse_connect_target(target: &str) -> io::Result<(String, u16)> {
    let target = target.strip_suffix('.').unwrap_or(target);
    let (host, port_str) = target.rsplit_once(':').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("proxy target missing port: {target}"),
        )
    })?;

    if host.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy target has empty host",
        ));
    }

    let port: u16 = port_str.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid proxy port: {port_str}"),
        )
    })?;

    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy port must be 1-65535",
        ));
    }

    // Validate hostname: ASCII alphanumeric, `-`, `.` only.
    // Rejects IPv6 bracket notation `[::1]`.
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid hostname characters: {host}"),
        ));
    }

    // Strip trailing dot (FQDN normalization).
    let host = host.strip_suffix('.').unwrap_or(host);

    // Reject malformed hostnames (matches CLI parse_allow_host validation).
    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid hostname: {host}"),
        ));
    }

    Ok((host.to_ascii_lowercase(), port))
}

/// The `(host, port)` of an absolute-form `http` request target
/// (`GET http://host:port/path HTTP/1.1`), or None for every other
/// shape: origin-form paths (a client speaking directly to the
/// proxy port), `https` schemes (clients must CONNECT for those),
/// authority-form, userinfo, and garbage. Port defaults to 80 when
/// the authority carries none.
fn absolute_uri_target(target: &str) -> Option<(String, u16)> {
    // Schemes are case-insensitive; only plain http can be
    // forwarded -- https over a blind relay is a broken TLS
    // interception, and clients send CONNECT for it anyway.
    let bytes = target.as_bytes();
    if bytes.len() < 7 || !bytes[..7].eq_ignore_ascii_case(b"http://") {
        return None;
    }
    let rest = &target[7..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    // Userinfo has no meaning for a proxy target and can only be an
    // attempt to confuse the host parsing.
    if authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        // A bracketed IPv6 authority cannot match any allowlist
        // entry (the validators accept no colons), so it falls
        // through to the 403 gate rather than special parsing here.
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (authority, 80),
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

/// Check whether a resolved IP address is safe for outbound connection.
///
/// Rejects loopback, RFC 1918, link-local, cloud metadata, IPv6
/// unique-local, and unspecified addresses. Also canonicalizes
/// IPv4-mapped IPv6 addresses (`::ffff:X.X.X.X`) to their inner
/// IPv4 before checking — without this, `::ffff:127.0.0.1` would
/// bypass `is_loopback()`.
pub fn is_safe_resolved_ip(addr: &std::net::IpAddr) -> bool {
    use std::net::IpAddr;

    match addr {
        IpAddr::V4(ip) => is_safe_ipv4(ip),
        IpAddr::V6(ip) => {
            // Canonicalize IPv4-mapped (::ffff:X.X.X.X) and deprecated
            // IPv4-compatible (::X.X.X.X, RFC 4291 §2.5.5.1) addresses.
            if let Some(v4) = ip.to_ipv4() {
                return is_safe_ipv4(&v4);
            }
            // Block NAT64 well-known prefix 64:ff9b::/96 (RFC 6052).
            // These embed IPv4 in the low 32 bits — a NAT64 gateway
            // translates TCP connections to the embedded IPv4 address,
            // bypassing the IPv4 blocklist. Common on IPv6-only cloud
            // networks (AWS, GCP, K8s).
            if let Some(embedded) = nat64_embedded_ipv4(ip) {
                return is_safe_ipv4(&embedded);
            }
            // Block local-use NAT64 prefix 64:ff9b:1::/48 (RFC 8215).
            // Operator-specific, used in cloud dual-stack VPCs.
            if is_nat64_local(ip) {
                return false;
            }
            // Block 6to4 (2002::/16, RFC 3056): IPv4 embedded in
            // bits 16-47. Deprecated but still routed in some clouds.
            if let Some(embedded) = sixto4_embedded_ipv4(ip) {
                return is_safe_ipv4(&embedded);
            }
            // Block Teredo (2001:0000::/32, RFC 4380): IPv4 XOR'd
            // with 0xffff in the last 32 bits.
            if let Some(embedded) = teredo_embedded_ipv4(ip) {
                return is_safe_ipv4(&embedded);
            }
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !is_ipv6_link_local(ip)
                && !is_ipv6_unique_local(ip)
        }
    }
}

fn nat64_embedded_ipv4(ip: &std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = ip.segments();
    // 64:ff9b::/96 — well-known NAT64 prefix (RFC 6052 §2.1).
    // IPv4 address is in the last 32 bits (segments 6-7).
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        Some(std::net::Ipv4Addr::new(
            (s[6] >> 8) as u8,
            s[6] as u8,
            (s[7] >> 8) as u8,
            s[7] as u8,
        ))
    } else {
        None
    }
}

fn is_nat64_local(ip: &std::net::Ipv6Addr) -> bool {
    let s = ip.segments();
    // 64:ff9b:1::/48 — local-use NAT64 (RFC 8215).
    s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001
}

fn sixto4_embedded_ipv4(ip: &std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = ip.segments();
    if s[0] == 0x2002 {
        Some(std::net::Ipv4Addr::new(
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
        ))
    } else {
        None
    }
}

fn teredo_embedded_ipv4(ip: &std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = ip.segments();
    if s[0] == 0x2001 && s[1] == 0x0000 {
        Some(std::net::Ipv4Addr::new(
            (s[6] >> 8) as u8 ^ 0xff,
            s[6] as u8 ^ 0xff,
            (s[7] >> 8) as u8 ^ 0xff,
            s[7] as u8 ^ 0xff,
        ))
    } else {
        None
    }
}

fn is_safe_ipv4(ip: &std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_unspecified()
        // "This network" 0.0.0.0/8 — only 0.0.0.0 is caught by
        // is_unspecified(); 0.0.0.1+ reaches localhost on Linux.
        && o[0] != 0
        // Carrier-Grade NAT (RFC 6598): 100.64.0.0/10 — used by
        // AWS VPC, GCP, Tailscale, Kubernetes for internal infra.
        && !(o[0] == 100 && (64..=127).contains(&o[1]))
        // Benchmarking (RFC 2544): 198.18.0.0/15
        && !(o[0] == 198 && (18..=19).contains(&o[1]))
        // Reserved (RFC 1112): 240.0.0.0/4
        && o[0] < 240
}

fn is_ipv6_link_local(ip: &std::net::Ipv6Addr) -> bool {
    // fe80::/10
    let seg = ip.segments();
    (seg[0] & 0xffc0) == 0xfe80
}

fn is_ipv6_unique_local(ip: &std::net::Ipv6Addr) -> bool {
    // fc00::/7
    let seg = ip.segments();
    (seg[0] & 0xfe00) == 0xfc00
}

/// Whether `addr` may be connected for a request to `host:port`:
/// the range filter's anti-pivot check, with the allowlist's
/// loopback grants carved out. Only the rule that matched the
/// requested host can grant a loopback address -- an unrelated
/// `localhost` entry must not turn a granted public name's loopback
/// resolution into a pivot, so a suffix rule whose DNS the workload
/// author controls cannot borrow a co-occurring loopback grant on
/// the same port. The allowlist STRING gate must have passed before
/// this is called.
fn addr_allowed_for_request(
    host: &str,
    port: u16,
    addr: &std::net::SocketAddr,
    allowlist: &[AllowedHost],
) -> bool {
    is_safe_resolved_ip(&addr.ip())
        || allowlist
            .iter()
            .any(|h| h.matches(host, port) && h.grants_loopback_ip(&addr.ip(), port))
}

/// RAII guard for the connection counter.
struct ConnectionGuard {
    active: Arc<AtomicUsize>,
}

impl ConnectionGuard {
    fn new(active: &Arc<AtomicUsize>) -> Option<Self> {
        let prev = active.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::Release);
            return None;
        }
        Some(Self {
            active: Arc::clone(active),
        })
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Release);
    }
}

/// Accept connections on a UDS listener and handle CONNECT requests.
///
/// For each connection: parse the CONNECT request, check the target
/// against the allowlist, resolve DNS, validate the resolved IP,
/// then tunnel bytes to the target.
///
/// # Preconditions
///
/// The `UnixListener` must be bound and listening before this function
/// is called. The seccomp filter blocks `listen`, so the listener must
/// be set up pre-seccomp.
///
/// # Safety
///
/// `ready_fd` must be a valid, open file descriptor for a pipe write
/// end that the caller owns. It will be closed after the readiness
/// byte is sent.
pub fn connect_proxy_listen(
    listener: std::os::unix::net::UnixListener,
    allowlist: &[AllowedHost],
    ready_fd: RawFd,
) -> io::Result<()> {
    // SAFETY: caller guarantees ready_fd is a valid, owned pipe write end.
    let ready = unsafe { OwnedFd::from_raw_fd(ready_fd) };

    let written =
        unsafe { libc::write(ready.as_raw_fd(), [1u8].as_ptr() as *const libc::c_void, 1) };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    drop(ready);

    let active = Arc::new(AtomicUsize::new(0));
    let allowed = Arc::new(allowlist.to_vec());

    for stream in listener.incoming() {
        let uds = match stream {
            Ok(s) => s,
            Err(e) => {
                log::debug!("connect proxy accept: {e}");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };

        let Some(guard) = ConnectionGuard::new(&active) else {
            drop(uds);
            continue;
        };

        let hosts = Arc::clone(&allowed);

        if std::thread::Builder::new()
            .spawn(move || {
                let _guard = guard;
                if let Err(e) = handle_proxy_request(uds, &hosts) {
                    log::debug!("connect proxy: {e}");
                }
            })
            .is_err()
        {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    Ok(())
}

/// Read the first line of an HTTP request (up to LF, bounded,
/// terminator included). Byte-by-byte so nothing beyond the line is
/// consumed: the forward-GET path must leave the rest of the
/// request in the socket for the relay.
fn read_request_line(
    stream: &mut impl io::Read,
    deadline: std::time::Instant,
) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(128);
    for _ in 0..MAX_REQUEST_LINE {
        let byte = read_handshake_byte(stream, deadline)?;
        buf.push(byte);
        if byte == b'\n' {
            return Ok(buf);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "proxy request line too large or missing terminator",
    ))
}

/// Consume the remainder of a request head (everything after the
/// already-read request line, up to and including the blank line).
/// CONNECT requests carry no body, so over-reading past the head
/// would eat TLS handshake bytes.
fn consume_request_head_rest(
    stream: &mut impl io::Read,
    deadline: std::time::Instant,
) -> io::Result<()> {
    // The request line (with its CRLF) is already consumed, so the
    // head ends at the first empty line -- not at a raw \r\n\r\n
    // window, which would never match the remainder.
    let mut line: Vec<u8> = Vec::with_capacity(4);
    for _ in 0..MAX_REQUEST_HEAD {
        let byte = read_handshake_byte(stream, deadline)?;
        line.push(byte);
        if byte == b'\n' {
            if line.as_slice() == b"\r\n" || line.as_slice() == b"\n" {
                return Ok(());
            }
            line.clear();
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "proxy request head too large or missing terminator",
    ))
}

/// Read one byte of a handshake phase, retrying while the socket
/// read times out and failing once the phase deadline passes. The
/// caller sets the socket timeout to a short tick so a stalled
/// client cannot spend the whole budget inside a single read.
fn read_handshake_byte(stream: &mut impl io::Read, deadline: std::time::Instant) -> io::Result<u8> {
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "proxy handshake exceeded its budget",
            ));
        }
        let mut byte = [0u8; 1];
        match stream.read_exact(&mut byte) {
            Ok(()) => return Ok(byte[0]),
            // A read that timed out mid-wait is just a tick; the
            // deadline check at the top of the loop is the budget.
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Resolve `host:port` and pick the first address the proxy may
/// connect to: the range filter's anti-pivot check, with the
/// allowlist's loopback grants carved out. The allowlist STRING
/// gate must have passed before this is called.
fn resolve_allowed_addr(
    host: &str,
    port: u16,
    allowlist: &[AllowedHost],
) -> io::Result<Option<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<std::net::SocketAddr> = (host, port).to_socket_addrs()?.collect();
    Ok(addrs
        .into_iter()
        .find(|a| addr_allowed_for_request(host, port, a, allowlist)))
}

/// One proxied client connection: a CONNECT tunnel or a
/// forward-GET, dispatched on the request line.
///
/// CONNECT is the tunneling shape (https clients, curl
/// --proxytunnel). The forward-GET shape is what every standard
/// HTTP client sends for plain `http://` URLs through a proxy: the
/// request line carries an absolute URI, and the proxy connects to
/// the named target, forwards the request as received, and relays
/// the response -- a blind pipe after the checks, same as CONNECT.
/// Anything else (origin-form paths, other schemes, garbage) is a
/// client speaking past its proxy: 400.
fn handle_proxy_request(mut uds: UnixStream, allowlist: &[AllowedHost]) -> io::Result<()> {
    // The whole handshake phase (line, and for CONNECT the head)
    // runs under one deadline: a per-read timeout lets a client
    // that trickles one byte per timeout hold its thread for hours.
    uds.set_read_timeout(Some(HANDSHAKE_READ_TICK))?;
    let deadline = std::time::Instant::now() + HANDSHAKE_BUDGET;

    let line_bytes = match read_request_line(&mut uds, deadline) {
        Ok(bytes) => bytes,
        Err(_) => {
            // A readable answer beats a silent drop: oversized and
            // unterminated lines, bad UTF-8, and stalled clients all
            // get a status instead of an unexplained EOF.
            let _ = uds.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            return Ok(());
        }
    };
    let line = match std::str::from_utf8(&line_bytes) {
        Ok(line) => line.trim_end_matches(['\r', '\n']),
        Err(_) => {
            let _ = uds.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            return Ok(());
        }
    };
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() != 3
        || (parts[2] != "HTTP/1.0" && parts[2] != "HTTP/1.1")
        || parts[0].is_empty()
        || !parts[0].bytes().all(|b| b.is_ascii_alphanumeric())
    {
        let _ = uds.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    }

    if parts[0].eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match parse_connect_target(parts[1]) {
            Ok(v) => v,
            Err(_) => {
                let _ = uds.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
                return Ok(());
            }
        };
        // The head's remainder: headers are consumed and ignored so
        // the tunnel starts at the TLS handshake, not mid-header.
        if consume_request_head_rest(&mut uds, deadline).is_err() {
            let _ = uds.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            return Ok(());
        }
        connect_and_relay(uds, &host, port, None, allowlist)
    } else if let Some((host, port)) = absolute_uri_target(parts[1]) {
        // Validate the host like a CONNECT target so the same
        // character rules apply at the gate.
        let host = match parse_connect_target(&format!("{host}:{port}")) {
            Ok((h, p)) => {
                debug_assert_eq!(p, port);
                h
            }
            Err(_) => {
                let _ = uds.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
                return Ok(());
            }
        };
        connect_and_relay(uds, &host, port, Some(&line_bytes), allowlist)
    } else {
        let _ = uds.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        Ok(())
    }
}

/// The shared back half of both proxy shapes: allowlist gate,
/// resolve + range filter, connect, then either the tunnel
/// handshake (CONNECT) or forwarding the request line (forward-GET)
/// and the blind relay. `forward_line` is the already-buffered
/// request line for the forward shape; None tunnels.
fn connect_and_relay(
    mut uds: UnixStream,
    host: &str,
    port: u16,
    forward_line: Option<&[u8]>,
    allowlist: &[AllowedHost],
) -> io::Result<()> {
    if !allowlist.iter().any(|a| a.matches(host, port)) {
        let _ = uds.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        return Ok(());
    }

    let target_addr = match resolve_allowed_addr(host, port, allowlist) {
        Ok(Some(addr)) => addr,
        Ok(None) => {
            let _ = uds.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("all resolved IPs for {host}:{port} are in denied ranges"),
            ));
        }
        Err(_) => {
            let _ = uds.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return Ok(());
        }
    };

    let mut tcp = match TcpStream::connect_timeout(&target_addr, CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => {
            let _ = uds.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return Err(e);
        }
    };

    match forward_line {
        // Forward-GET: the origin's response IS the client's
        // response -- no tunnel handshake line. The rest of the
        // request is still buffered in the client socket and flows
        // through the relay.
        Some(line) => tcp.write_all(line)?,
        None => uds.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?,
    }

    uds.set_read_timeout(None)?;
    relay_connected(uds, tcp, IDLE_TIMEOUT)
}

/// Apply a minimal seccomp filter for the CONNECT proxy process.
///
/// Broader than the bridge relay filter because the proxy must make
/// outbound TCP connections and resolve DNS (glibc getaddrinfo → NSS
/// → dlopen). Runs outside the sandbox on the host network.
///
/// # Preconditions
///
/// The `UnixListener` must already be bound and listening before this
/// function is called (`listen` is not in the allowlist). NSS must be
/// pre-initialized via a dummy DNS resolution before this function is
/// called (`mprotect(PROT_EXEC)` is denied).
#[cfg(seccomp_supported)]
pub fn apply_connect_proxy_seccomp(debug: bool) -> crate::Result<()> {
    if debug {
        crate::seccomp::install_seccomp_debug_handler();
    }
    let (clone3_prog, main_prog) = build_connect_proxy_filters(debug)?;

    // TSYNC, same reasoning as the bridge filter: constructor-
    // spawned threads under selfexec must not outlive the filter
    // installation unconfined.
    seccompiler::apply_filter_all_threads(&clone3_prog)
        .map_err(|e| crate::Error::Seccomp(format!("install clone3 filter: {e}")))?;

    seccompiler::apply_filter_all_threads(&main_prog)
        .map_err(|e| crate::Error::Seccomp(format!("install connect proxy filter: {e}")))?;

    log::info!("connect proxy seccomp: filter applied (all threads)");
    Ok(())
}

#[cfg(seccomp_supported)]
fn build_connect_proxy_filters(
    debug: bool,
) -> crate::Result<(seccompiler::BpfProgram, seccompiler::BpfProgram)> {
    use seccompiler::{
        SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    };
    use std::collections::HashMap;

    let arch = crate::seccomp::target_arch()?;

    let mut allow: HashMap<i64, Vec<SeccompRule>> = HashMap::new();

    // I/O: accept, connect, relay, shutdown.
    for nr in [
        libc::SYS_accept4,
        libc::SYS_connect,
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_recvfrom,
        libc::SYS_sendto,
        libc::SYS_close,
        libc::SYS_shutdown,
        libc::SYS_ppoll,
        libc::SYS_epoll_pwait,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_create1,
    ] {
        allow.insert(nr, vec![]);
    }
    #[cfg(target_arch = "x86_64")]
    for nr in [libc::SYS_poll, libc::SYS_epoll_wait] {
        allow.insert(nr, vec![]);
    }

    // DNS resolution (glibc getaddrinfo uses ioctl(FIONREAD),
    // sendmmsg, and recvmmsg internally for UDP DNS queries).
    for nr in [
        libc::SYS_sendmmsg,
        libc::SYS_recvmmsg,
        libc::SYS_recvmsg,
        libc::SYS_bind,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
    ] {
        allow.insert(nr, vec![]);
    }

    // ioctl: restrict to FIONREAD (DNS) and FIONBIO (non-blocking).
    const IOCTL_FIONREAD: u64 = 0x541B;
    const IOCTL_FIONBIO: u64 = 0x5421;
    let ioctl_fionread = SeccompRule::new(vec![
        SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, IOCTL_FIONREAD)
            .map_err(|e| crate::Error::Seccomp(format!("ioctl FIONREAD condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("ioctl FIONREAD rule: {e}")))?;
    let ioctl_fionbio = SeccompRule::new(vec![
        SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, IOCTL_FIONBIO)
            .map_err(|e| crate::Error::Seccomp(format!("ioctl FIONBIO condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("ioctl FIONBIO rule: {e}")))?;
    allow.insert(libc::SYS_ioctl, vec![ioctl_fionread, ioctl_fionbio]);

    // NSS file I/O.
    for nr in [
        libc::SYS_openat,
        libc::SYS_newfstatat,
        libc::SYS_fstat,
        libc::SYS_lseek,
        libc::SYS_pread64,
    ] {
        allow.insert(nr, vec![]);
    }

    // Thread management.
    for nr in [
        libc::SYS_futex,
        libc::SYS_set_robust_list,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_gettid,
        libc::SYS_getpid,
        libc::SYS_tgkill,
    ] {
        allow.insert(nr, vec![]);
    }

    // clone: require thread-creation flags AND deny namespace flags.
    let clone_rule = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(CLONE_THREAD_FLAGS),
            CLONE_THREAD_FLAGS,
        )
        .map_err(|e| crate::Error::Seccomp(format!("clone condition: {e}")))?,
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(CLONE_NS_FLAGS),
            0,
        )
        .map_err(|e| crate::Error::Seccomp(format!("clone ns deny condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("clone rule: {e}")))?;
    allow.insert(libc::SYS_clone, vec![clone_rule]);

    // clone3: must be in main filter for stacked ENOSYS to win.
    allow.insert(libc::SYS_clone3, vec![]);

    // Memory management.
    for nr in [
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_brk,
        libc::SYS_mremap,
        libc::SYS_madvise,
    ] {
        allow.insert(nr, vec![]);
    }

    // mprotect: deny PROT_EXEC (NSS must be pre-initialized).
    let mprotect_rule = SeccompRule::new(vec![
        SeccompCondition::new(
            2,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64),
            0,
        )
        .map_err(|e| crate::Error::Seccomp(format!("mprotect condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("mprotect rule: {e}")))?;
    allow.insert(libc::SYS_mprotect, vec![mprotect_rule]);

    // Signals.
    for nr in [
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
    ] {
        allow.insert(nr, vec![]);
    }

    // Process lifecycle.
    for nr in [libc::SYS_exit, libc::SYS_exit_group] {
        allow.insert(nr, vec![]);
    }

    // Socket: restrict to AF_UNIX + AF_INET + AF_INET6 only.
    // Blocks AF_NETLINK (routing manipulation) and AF_PACKET
    // (packet capture) if the proxy process is compromised.
    let socket_unix = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AF_UNIX as u64,
        )
        .map_err(|e| crate::Error::Seccomp(format!("socket AF_UNIX condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("socket AF_UNIX rule: {e}")))?;
    let socket_inet = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AF_INET as u64,
        )
        .map_err(|e| crate::Error::Seccomp(format!("socket AF_INET condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("socket AF_INET rule: {e}")))?;
    let socket_inet6 = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AF_INET6 as u64,
        )
        .map_err(|e| crate::Error::Seccomp(format!("socket AF_INET6 condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("socket AF_INET6 rule: {e}")))?;
    allow.insert(
        libc::SYS_socket,
        vec![socket_unix, socket_inet, socket_inet6],
    );

    // Misc (glibc/Rust runtime + NSS).
    for nr in [
        libc::SYS_getrandom,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_fcntl,
        libc::SYS_prlimit64,
        libc::SYS_rseq,
        libc::SYS_getuid,
        libc::SYS_getgid,
        libc::SYS_geteuid,
        libc::SYS_getegid,
        libc::SYS_uname,
    ] {
        allow.insert(nr, vec![]);
    }

    // fgetxattr/fsetxattr: nss-resolve's varlink client negotiates
    // the protocol with a user.varlink getxattr on its socket at every
    // resolution, not only at dlopen time. The pre-init lookup hides
    // this at startup (it runs before the filter), but the first
    // per-connection resolution after the filter would die with SIGSYS
    // on hosts whose hosts chain reaches nss-resolve (any
    // systemd-resolved system with "resolve" in nsswitch.conf). The
    // set side is the same negotiation on a socket the process owns;
    // both act only on that descriptor.
    allow.insert(libc::SYS_fgetxattr, vec![]);
    allow.insert(libc::SYS_fsetxattr, vec![]);

    // prctl: allow VMA naming and thread naming (same as bridge).
    const PR_SET_VMA: u64 = 0x53564d41;
    let prctl_set_vma = SeccompRule::new(vec![
        SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, PR_SET_VMA)
            .map_err(|e| crate::Error::Seccomp(format!("prctl PR_SET_VMA condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("prctl PR_SET_VMA rule: {e}")))?;
    let prctl_set_name = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::PR_SET_NAME as u64,
        )
        .map_err(|e| crate::Error::Seccomp(format!("prctl PR_SET_NAME condition: {e}")))?,
    ])
    .map_err(|e| crate::Error::Seccomp(format!("prctl PR_SET_NAME rule: {e}")))?;
    allow.insert(libc::SYS_prctl, vec![prctl_set_vma, prctl_set_name]);

    // clone3 ENOSYS filter (same pattern as bridge).
    let mut clone3_deny: HashMap<i64, Vec<SeccompRule>> = HashMap::new();
    clone3_deny.insert(libc::SYS_clone3, vec![]);

    let clone3_filter = SeccompFilter::new(
        clone3_deny.into_iter().collect(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .map_err(|e| crate::Error::Seccomp(format!("build clone3 filter: {e}")))?;

    let clone3_prog: seccompiler::BpfProgram =
        clone3_filter
            .try_into()
            .map_err(|e: seccompiler::BackendError| {
                crate::Error::Seccomp(format!("compile clone3 filter: {e}"))
            })?;

    let mismatch = if debug {
        SeccompAction::Trap
    } else {
        SeccompAction::KillProcess
    };
    let filter = SeccompFilter::new(
        allow.into_iter().collect(),
        mismatch,
        SeccompAction::Allow,
        arch,
    )
    .map_err(|e| crate::Error::Seccomp(format!("build connect proxy filter: {e}")))?;

    let main_prog = filter.try_into().map_err(|e: seccompiler::BackendError| {
        crate::Error::Seccomp(format!("compile connect proxy filter: {e}"))
    })?;

    Ok((clone3_prog, main_prog))
}

/// Fork a CONNECT proxy process that forwards connections to the given
/// allowed hosts.
///
/// Creates a Unix domain socket in a temporary directory, forks a child
/// process that runs the proxy, and waits up to 5 seconds for a readiness
/// signal. Returns `(socket_path, child_pid, child_pidfd)`.
///
/// The caller is responsible for killing the child and cleaning up the
/// socket directory when the parent process exits. Use
/// [`cleanup_connect_proxy`] for this.
///
/// # Errors
///
/// Returns an error if the socket cannot be created, the fork fails, or
/// the child does not signal readiness within the timeout. All resources
/// (child process, socket directory) are cleaned up before returning the
/// error.
#[cfg(target_os = "linux")]
pub fn fork_connect_proxy(
    allowed_hosts: &[AllowedHost],
    seccomp_debug: bool,
    exec_fd: RawFd,
    argv0: &str,
) -> crate::Result<(std::path::PathBuf, i32, Option<std::os::fd::OwnedFd>)> {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixListener;

    let proxy_dir = tempfile::Builder::new()
        .prefix("arapuca-connect-proxy-")
        .tempdir_in(std::env::temp_dir())
        .map_err(|e| crate::Error::Process(format!("connect proxy: tmpdir: {e}")))?;
    let uds_path = proxy_dir.keep().join("connect.sock");

    let listener = UnixListener::bind(&uds_path).map_err(|e| {
        let _ = std::fs::remove_dir_all(uds_path.parent().unwrap());
        crate::Error::Process(format!("connect proxy: bind {}: {e}", uds_path.display()))
    })?;

    let mut pipe_fds = [0i32; 2];
    // SAFETY: pipe2 with valid array and O_CLOEXEC.
    let ret = unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        drop(listener);
        let _ = std::fs::remove_dir_all(uds_path.parent().unwrap());
        return Err(crate::Error::Process(format!("connect proxy: pipe: {err}")));
    }
    let pipe_read = pipe_fds[0];
    let pipe_write = pipe_fds[1];

    // SAFETY: getpid is always safe.
    let parent_pid = unsafe { libc::getpid() };

    let listener_fd = listener.as_raw_fd();

    // Readiness budget: same override contract as the bridge child.
    let readiness_timeout_ms: i32 = std::env::var("ARAPUCA_READINESS_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<i32>().ok())
        .map(|v| v.max(5000))
        .unwrap_or(5000);

    // ── Pre-fork construction ─────────────────────────────────
    // The launcher may be a threaded embedder process, so the fork
    // child runs only async-signal-safe operations (close, fcntl,
    // prctl, execve) until it execs into the --internal-connect-proxy
    // role; everything the execve consumes is built here. The hosts
    // ride argv (same-uid forgeable; the role re-validates every
    // entry strict).
    let cstr = |s: &str| -> crate::Result<std::ffi::CString> {
        std::ffi::CString::new(s).map_err(|_| {
            crate::Error::Validation(format!("interior NUL byte in proxy argv: {s:?}"))
        })
    };
    // Every pre-fork failure below releases the readiness pipe and
    // the socket directory before returning -- the function's
    // documented cleanup contract (the owned listener drops on
    // return by itself).
    let fail_cleanup = |e: crate::Error| -> crate::Error {
        // SAFETY: both descriptors are open and owned by this scope.
        unsafe {
            libc::close(pipe_read);
            libc::close(pipe_write);
        }
        let _ = std::fs::remove_dir_all(uds_path.parent().unwrap());
        e
    };
    let mut argv: Vec<std::ffi::CString> = vec![
        cstr(argv0).map_err(fail_cleanup)?,
        cstr("--").map_err(fail_cleanup)?,
        cstr("--internal-connect-proxy").map_err(fail_cleanup)?,
    ];
    for h in allowed_hosts {
        argv.push(cstr(&format!("{}:{}", h.host, h.port)).map_err(fail_cleanup)?);
    }
    let mut inject: Vec<String> = vec![
        "ARAPUCA_INTERNAL_CONNECT_PROXY=1".to_string(),
        format!("ARAPUCA_INTERNAL_PARENT_PID={parent_pid}"),
        format!("ARAPUCA_INTERNAL_READY_FD={pipe_write}"),
        format!("ARAPUCA_INTERNAL_LISTENER_FD={listener_fd}"),
        // The selfexec trampoline's C guard requires the wrapper
        // sentinel; harmless in the CLI shape, where the role never
        // returns to the wrapper path.
        "ARAPUCA_WRAPPER=1".to_string(),
        // The resolver reads RES_OPTIONS at its first initialization
        // (the role's pre-init lookup triggers it): bounds slow DNS
        // so it cannot hold every relay slot for the system default
        // timeout. Carried in the environment instead of the child's
        // old set_var, which was an allocation-free-zone violation.
        "RES_OPTIONS=timeout:5 attempts:1".to_string(),
    ];
    if seccomp_debug {
        inject.push("ARAPUCA_SECCOMP_DEBUG=1".to_string());
    }
    let envp = crate::wrapper::build_exec_envp(
        &[
            "ARAPUCA_INTERNAL_CONNECT_PROXY",
            "ARAPUCA_INTERNAL_PARENT_PID",
            "ARAPUCA_INTERNAL_READY_FD",
            "ARAPUCA_INTERNAL_LISTENER_FD",
            "ARAPUCA_WRAPPER",
            "RES_OPTIONS",
            "ARAPUCA_SECCOMP_DEBUG",
        ],
        &inject,
    )
    .map_err(fail_cleanup)?;
    // Byte budget: an oversized payload would otherwise surface as
    // execve E2BIG collapsing into an opaque readiness timeout.
    // Refuse loudly instead, naming the size. 1 MiB sits well below
    // the kernel's ~2 MiB argv+envp limit on default stacks (the
    // exact limit scales with RLIMIT_STACK, so this is a heuristic
    // for the common case, not a bound).
    let serialized: usize = argv.iter().map(|a| a.as_bytes().len() + 1).sum::<usize>()
        + envp.iter().map(|e| e.as_bytes().len() + 1).sum::<usize>();
    if serialized > 1024 * 1024 {
        let e = crate::Error::Validation(format!(
            "connect proxy: exec payload too large ({serialized} bytes for argv+envp); \
             pass fewer hosts or shrink the launcher environment"
        ));
        return Err(fail_cleanup(e));
    }
    let argv_ptrs: Vec<*const libc::c_char> = argv
        .iter()
        .map(|a| a.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let envp_ptrs: Vec<*const libc::c_char> = envp
        .iter()
        .map(|e| e.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let exec_path = std::ffi::CString::new(format!("/proc/self/fd/{exec_fd}"))
        .map_err(|_| crate::Error::Validation("interior NUL byte in exec path".into()))
        .map_err(fail_cleanup)?;

    // SAFETY: fork -- the child branch below runs only
    // async-signal-safe operations until its execve.
    let child_pid = unsafe { libc::fork() };

    if child_pid < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(pipe_read);
            libc::close(pipe_write);
        }
        drop(listener);
        let _ = std::fs::remove_dir_all(uds_path.parent().unwrap());
        return Err(crate::Error::Process(format!("connect proxy: fork: {err}")));
    }

    if child_pid == 0 {
        // ── CONNECT proxy child: exec into the internal role ──
        // SAFETY: the read end belongs to the parent.
        unsafe { libc::close(pipe_read) };

        // Clear CLOEXEC on the contract descriptors (see fork_bridge:
        // losing the readiness write end would make a healthy child
        // look like a readiness failure). The exec target fd KEEPS
        // its CLOEXEC: the kernel closes it when the exec completes.
        // SAFETY: fcntl on descriptors the parent validated.
        unsafe {
            libc::fcntl(pipe_write, libc::F_SETFD, 0);
            libc::fcntl(listener_fd, libc::F_SETFD, 0);
        }

        // Arm the death signal for the fork-to-exec window; the role
        // re-arms and race-checks against the expected parent.
        // SAFETY: prctl with scalar arguments.
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0 {
            // SAFETY: terminal exit before the exec.
            unsafe { libc::_exit(1) };
        }

        // SAFETY: execve with pre-built argv/envp arrays; does not
        // return on success.
        unsafe {
            libc::execve(exec_path.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
        }
        // Failure: static message plus stack-buffer errno digits:
        // no allocation (the child may hold inherited locks).
        crate::wrapper::write_stderr("connect proxy: exec into role failed, errno ");
        write_errno_digits();
        crate::wrapper::write_stderr("\n");
        // SAFETY: terminal exit.
        unsafe { libc::_exit(1) };
    }

    // ── Parent ────────────────────────────────────────────────

    drop(listener);
    // SAFETY: pipe_write is no longer needed in parent.
    unsafe { libc::close(pipe_write) };

    // Open pidfd immediately — child PID is guaranteed valid.
    // SAFETY: pidfd_open with valid pid and flags=0.
    let pidfd_raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child_pid, 0) } as i32;
    // A failed pidfd_open (kernels < 5.3, EMFILE, ...) must not
    // silently become fd -1: cleanup treats the pidfd as optional and
    // falls back to kill() plus a blocking waitpid, so keep the failure
    // visible instead of storing an invalid descriptor.
    let mut proxy_pidfd = if pidfd_raw >= 0 {
        // SAFETY: pidfd_raw is a freshly opened, owned pidfd.
        Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(pidfd_raw) })
    } else {
        log::warn!(
            "connect proxy: pidfd_open failed: {}",
            std::io::Error::last_os_error()
        );
        None
    };

    // Helper: clean up the child process and socket directory, then
    // return an error. Used on all parent-side failure paths.
    let mut fail_proxy = |msg: String| -> crate::Error {
        // SAFETY: child_pid is valid.
        unsafe { libc::kill(child_pid, libc::SIGKILL) };
        // SAFETY: blocking waitpid with valid pid. Retry on EINTR.
        loop {
            let ret = unsafe { libc::waitpid(child_pid, std::ptr::null_mut(), 0) };
            if ret != -1 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
        }
        if proxy_pidfd.is_some() {
            // SAFETY: proxy_pidfd holds a valid pidfd.
            drop(proxy_pidfd.take());
        }
        let _ = std::fs::remove_dir_all(uds_path.parent().unwrap());
        crate::Error::Process(format!("connect proxy: {msg}"))
    };

    // Wait for readiness signal, retrying on EINTR.
    let mut pfd = libc::pollfd {
        fd: pipe_read,
        events: libc::POLLIN,
        revents: 0,
    };
    let poll_ret = loop {
        // SAFETY: pfd is valid, timeout in ms.
        let ret = unsafe { libc::poll(&mut pfd, 1, readiness_timeout_ms) };
        if ret >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break ret;
        }
    };

    if poll_ret == 0 {
        // SAFETY: done with pipe_read.
        unsafe { libc::close(pipe_read) };
        return Err(fail_proxy(format!(
            "readiness timeout ({readiness_timeout_ms}ms)"
        )));
    }
    if poll_ret < 0 {
        // SAFETY: done with pipe_read.
        unsafe { libc::close(pipe_read) };
        return Err(fail_proxy(format!(
            "poll: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut buf = [0u8; 1];
    let n = loop {
        // SAFETY: pipe_read is valid.
        let ret =
            unsafe { libc::read(pipe_read, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if ret >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break ret;
        }
    };
    // SAFETY: done with pipe_read.
    unsafe { libc::close(pipe_read) };

    if n != 1 {
        return Err(fail_proxy("readiness signal failed".into()));
    }

    Ok((uds_path, child_pid, proxy_pidfd))
}

// ─── Internal roles ─────────────────────────────────────────────
//
// The bridge and connect-proxy children used to fork and run their
// whole relay bodies inside the launcher or wrapper process,
// allocating and spawning threads in a fork child -- unsafe when the
// parent is multithreaded (an FFI embedder's runtime threads, or the
// consumer constructors that re-run under selfexec), because a lock
// held at the fork instant deadlocks the child into the readiness
// timeout. They now exec a fresh image in an internal role and do
// all heavy work post-exec, where the heap is fresh and no inherited
// locks exist. The pre-exec fork child shrinks to close, fcntl and
// execve.
//
// Invocation contract (identical argv shape for the CLI and the
// selfexec trampoline, so the parent builds one argv for both):
//
//   argv:  [exe, --, --internal-bridge, <uds_path> | -]
//          [exe, --, --internal-connect-proxy, <host:port>...]
//   env:   ARAPUCA_INTERNAL_BRIDGE=1 | ARAPUCA_INTERNAL_CONNECT_PROXY=1
//          ARAPUCA_INTERNAL_PARENT_PID=<pid>   mandatory
//          ARAPUCA_INTERNAL_READY_FD=<fd>      mandatory, pipe
//          ARAPUCA_INTERNAL_LISTENER_FD=<fd>   stream socket, relay and
//                                              proxy modes
//          ARAPUCA_INTERNAL_DNS_UDP_FD=<fd>    datagram socket, DNS
//                                              capture
//          ARAPUCA_DNS_AUDIT_FD=<fd>           pipe, optional
//          ARAPUCA_SECCOMP_DEBUG=1             optional
//
// The gate is CONJUNCTIVE everywhere the marker can appear at a
// caller-chosen position (right after "--"): argv marker AND env
// sentinel. A target literally named "--internal-bridge" (marker
// without sentinel) must still run as an ordinary target, and the
// launcher never sets the sentinels for a target launch, so the
// conjunction cannot misfire in either direction.
//
// Forged invocations gain nothing over the forger: the roles drop
// capabilities, set NO_NEW_PRIVS and PR_SET_DUMPABLE=0, and operate
// only on descriptors their spawner chose. The prctl(PDEATHSIG)
// gate also fails under a sandbox's seccomp (EPERM), killing
// in-sandbox forgeries. The parent-pid check is an orphan detector,
// not an authenticator.

/// Dispatch an internal-role invocation, if this argv and environment
/// form one. Returns normally otherwise, so the call sites fall
/// through to the wrapper path.
#[cfg(target_os = "linux")]
pub fn run_internal_role_if_requested(args: &[String]) {
    if args.len() < 3 || args[1] != "--" {
        return;
    }
    let sentinel = |name: &str| std::env::var(name).as_deref() == Ok("1");
    match args[2].as_str() {
        "--internal-bridge" if sentinel("ARAPUCA_INTERNAL_BRIDGE") => {
            run_internal_bridge_role(&args[3..]);
        }
        "--internal-connect-proxy" if sentinel("ARAPUCA_INTERNAL_CONNECT_PROXY") => {
            run_internal_connect_proxy_role(&args[3..]);
        }
        _ => {}
    }
}

/// Read the mandatory expected-parent pid for a role runner.
#[cfg(target_os = "linux")]
fn internal_parent_pid() -> i32 {
    match std::env::var("ARAPUCA_INTERNAL_PARENT_PID") {
        Ok(v) => v.trim().parse().unwrap_or(-1),
        Err(_) => -1,
    }
}

/// The exec'd bridge child: TCP-to-UDS relay or DNS capture. Never
/// returns.
#[cfg(target_os = "linux")]
fn run_internal_bridge_role(payload: &[String]) -> ! {
    use std::os::fd::FromRawFd;

    // SIGPIPE first, before anything else can write: the exec'd image
    // inherits SIG_DFL for SIGPIPE under selfexec (a caught handler
    // resets across execve; only SIG_IGN survives), and the first
    // broken-pipe write on the audit pipe or a disconnecting client
    // would kill the bridge. A Rust image re-ignores it in std init;
    // this re-arm covers every image.
    // SAFETY: signal disposition change on self.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };

    let fail = |msg: String| -> ! {
        child_stderr(&format!("bridge role: {msg}\n"));
        // SAFETY: terminal exit of a role runner.
        unsafe { libc::_exit(1) };
    };

    // Bind to the parent and catch the orphan race in one adjacent
    // pair: the arm fails under a sandbox's seccomp (EPERM), killing
    // forged in-sandbox invocations, and the ppid check catches a
    // parent that died between the fork and this arm.
    let parent_pid = internal_parent_pid();
    // SAFETY: prctl with scalar arguments.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0 {
        fail("PR_SET_PDEATHSIG failed".into());
    }
    // SAFETY: getppid is always safe.
    if parent_pid <= 0 || unsafe { libc::getppid() } != parent_pid {
        // SAFETY: terminal exit of an orphaned role runner.
        unsafe { libc::_exit(1) };
    }
    // execve recomputes dumpability from the credentials; re-arm.
    // SAFETY: prctl with scalar arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } != 0 {
        fail("PR_SET_DUMPABLE failed".into());
    }
    // SAFETY: prctl with scalar arguments.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1i64, 0i64, 0i64, 0i64) } != 0 {
        fail("PR_SET_NO_NEW_PRIVS failed".into());
    }

    // Contract descriptors. Roles are reached only through the
    // launcher-built environment; a missing or mistyped variable is
    // a broken contract and fails closed.
    let ready_fd = crate::wrapper::env_fd_required(
        "ARAPUCA_INTERNAL_READY_FD",
        crate::wrapper::EnvFdRole::Pipe,
    )
    .unwrap_or_else(|e| fail(e.to_string()));
    let dns_audit_fd =
        crate::wrapper::env_fd("ARAPUCA_DNS_AUDIT_FD", crate::wrapper::EnvFdRole::Pipe)
            .unwrap_or_else(|e| fail(e.to_string()));
    let dns_udp = crate::wrapper::env_fd(
        "ARAPUCA_INTERNAL_DNS_UDP_FD",
        crate::wrapper::EnvFdRole::DatagramSocket,
    )
    .unwrap_or_else(|e| fail(e.to_string()));

    // Payload: the UDS path to relay to, or "-" for DNS-only mode.
    let Some(target) = payload.first() else {
        fail("missing uds-path payload".into());
    };
    let (uds_path, listener_fd) = if target == "-" {
        // DNS-only: the pair is the feature, and a stray listener
        // variable is a mismatch.
        if crate::wrapper::env_fd(
            "ARAPUCA_INTERNAL_LISTENER_FD",
            crate::wrapper::EnvFdRole::StreamSocket,
        )
        .unwrap_or_else(|e| fail(e.to_string()))
        .is_some()
        {
            fail("listener set in dns-only mode".into());
        }
        let (Some(udp), Some(audit)) = (dns_udp, dns_audit_fd) else {
            fail("dns-only mode requires the udp and audit pair".into());
        };
        let _ = (udp, audit);
        (None, -1)
    } else {
        // Relay: a listener is mandatory; the DNS pair runs only as a
        // pair, mirroring the parent's construction.
        let listener = crate::wrapper::env_fd_required(
            "ARAPUCA_INTERNAL_LISTENER_FD",
            crate::wrapper::EnvFdRole::StreamSocket,
        )
        .unwrap_or_else(|e| fail(e.to_string()));
        match (dns_udp, dns_audit_fd) {
            (Some(_), None) | (None, Some(_)) => {
                fail("dns capture requires the udp and audit pair".into());
            }
            _ => {}
        }
        (Some(target.as_str()), listener)
    };

    // Sweep the inherited table down to the contract. The bridge
    // never execs again, so an incomplete sweep aborts: the parent
    // observes it through the readiness timeout and cleanup guard.
    let mut keep = vec![ready_fd];
    if listener_fd >= 0 {
        keep.push(listener_fd);
    }
    if let Some(fd) = dns_udp {
        keep.push(fd);
    }
    if let Some(fd) = dns_audit_fd {
        keep.push(fd);
    }
    // SAFETY: keep holds validated descriptors; inside an unsafe
    // block because close_fds_except is unsafe.
    if unsafe { close_fds_except(&keep) }.is_err() {
        // SAFETY: terminal exit of a role runner whose sweep failed.
        unsafe { libc::_exit(1) };
    }

    // The audit pipe is non-blocking: a full pipe drops events
    // instead of stalling the bridge.
    if let Some(fd) = dns_audit_fd {
        // SAFETY: fcntl on a validated descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 {
            // SAFETY: fcntl on a validated descriptor.
            unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        }
    }

    // The bridge never execs and needs no capabilities; drop them so
    // a cap-bearing helper cannot be pivoted through /proc/<pid>/mem
    // (capabilities bypass dumpability).
    if let Err(e) = crate::wrapper::drop_capabilities() {
        fail(format!("cap drop: {e}"));
    }

    // Landlock: the wrapper forks the bridge BEFORE applying its own
    // ruleset (the exec would fail under the target's rules, which
    // grant execute only on the target's paths), so the role confines
    // itself. Deny-all: every descriptor the relay uses was pre-bound
    // by the parent, so it needs no filesystem access at all. The
    // scopes restore what the inherited ruleset used to provide:
    // signal scoping blocks kill/tgkill against same-uid processes
    // outside this domain, abstract-socket scoping closes the abstract
    // UDS namespace. Both are requested only on kernels whose ABI
    // carries them; older kernels skip loudly, exactly like the
    // wrapper's own apply.
    //
    // RESIDUAL (kernel limitation): landlock_restrict_self() binds
    // the ruleset to the CALLING thread only. Under selfexec this
    // image re-runs the consumer's ELF constructors, and a
    // constructor-spawned thread is alive here -- it stays OUTSIDE
    // this ruleset for the bridge's whole lifetime (the seccomp
    // filter below covers it through TSYNC; Landlock has no
    // thread-synchronization mechanism, so nothing here can, until
    // the kernel grows one). Embedders whose constructors spawn
    // threads accept this residual for the filesystem layer.
    {
        let scope_signals = crate::landlock::signal_scope_supported();
        let scope_abstract = crate::landlock::abi_version() >= 6;
        if !scope_signals || !scope_abstract {
            child_stderr("bridge role: landlock scopes partially unavailable\n");
        }
        let bridge_profile = crate::Profile {
            deny_unix_sockets: scope_abstract,
            ..Default::default()
        };
        match crate::landlock::apply(&bridge_profile, None, scope_signals) {
            Err(e) => fail(format!("landlock: {e}")),
            Ok(crate::landlock::RulesetStatus::PartiallyEnforced) => {
                // Weaker than intended (old kernel ABI) but still
                // confining; say so instead of reading as fully
                // enforced.
                child_stderr("bridge role: landlock partially enforced\n");
            }
            Ok(_) => {}
        }
    }

    #[cfg(seccomp_supported)]
    let seccomp_debug = std::env::var("ARAPUCA_SECCOMP_DEBUG").as_deref() == Ok("1");
    #[cfg(seccomp_supported)]
    if let Err(e) = apply_bridge_seccomp(seccomp_debug) {
        fail(format!("seccomp: {e}"));
    }
    #[cfg(not(seccomp_supported))]
    child_stderr("bridge role: seccomp not available\n");

    // DNS capture thread.
    if let (Some(udp), Some(audit_fd)) = (dns_udp, dns_audit_fd) {
        // SAFETY: the fd was validated as a datagram socket and the
        // sweep kept it open; ownership moves into the UdpSocket.
        let udp = unsafe { std::net::UdpSocket::from_raw_fd(udp) };
        std::thread::spawn(move || dns_serve(udp, audit_fd));
    }

    match (uds_path, listener_fd) {
        (Some(path), fd) => {
            // SAFETY: the fd was validated as a stream socket and the
            // sweep kept it open; ownership moves into the listener.
            let listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
            if let Err(e) = listen_and_relay(listener, std::path::Path::new(path), ready_fd) {
                child_stderr(&format!("bridge role: relay: {e}\n"));
            }
        }
        (None, _) => {
            // DNS-only: signal readiness and block. A failed readiness
            // write must not degrade into an opaque parent-side
            // timeout -- report and exit so the parent sees the cause.
            // SAFETY: one-byte write on the contract pipe.
            let written = unsafe { libc::write(ready_fd, [1u8].as_ptr().cast(), 1) };
            if written < 0 {
                fail("dns-only readiness write failed".into());
            }
            // SAFETY: the readiness pipe is spent.
            unsafe { libc::close(ready_fd) };
            loop {
                std::thread::park();
            }
        }
    }
    // SAFETY: terminal exit of a role runner.
    unsafe { libc::_exit(0) };
}

/// The exec'd connect-proxy child: a CONNECT-tunneling proxy for the
/// allowed hosts. Never returns.
#[cfg(target_os = "linux")]
fn run_internal_connect_proxy_role(payload: &[String]) -> ! {
    use std::net::ToSocketAddrs;
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixListener;

    // See the bridge role for the SIGPIPE/PDEATHSIG reasoning.
    // SAFETY: signal disposition change on self.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };

    let fail = |msg: String| -> ! {
        crate::wrapper::write_stderr(&format!("connect proxy role: {msg}\n"));
        // SAFETY: terminal exit of a role runner.
        unsafe { libc::_exit(1) };
    };

    let parent_pid = internal_parent_pid();
    // SAFETY: prctl with scalar arguments.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0 {
        fail("PR_SET_PDEATHSIG failed".into());
    }
    // SAFETY: getppid is always safe.
    if parent_pid <= 0 || unsafe { libc::getppid() } != parent_pid {
        // SAFETY: terminal exit of an orphaned role runner.
        unsafe { libc::_exit(1) };
    }
    // SAFETY: prctl with scalar arguments.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1i64, 0i64, 0i64, 0i64) } != 0 {
        fail("PR_SET_NO_NEW_PRIVS failed".into());
    }
    // SAFETY: prctl with scalar arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } != 0 {
        fail("PR_SET_DUMPABLE failed".into());
    }
    // Detach from the terminal session. setsid does NOT clear the
    // parent-death signal (only fork and a secure exec do), so this
    // position after the arm/check pair is a pinned style choice,
    // not a semantic requirement. Tolerate EPERM (already a session
    // leader).
    // SAFETY: setsid on self.
    if unsafe { libc::setsid() } == -1
        && std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
    {
        fail("setsid failed".into());
    }

    // Hosts are re-validated here, strict: the argv payload is
    // same-uid forgeable, and every rule the entry points apply
    // applies again at this boundary. Port 0 is rejected per the
    // AllowedHost contract (1..=65535). Parsed before the descriptor
    // contract so a malformed payload is named before any fd
    // plumbing is touched.
    if payload.is_empty() {
        fail("no allowed hosts in payload".into());
    }
    let mut hosts: Vec<AllowedHost> = Vec::with_capacity(payload.len());
    for spec in payload {
        let Some((host, port_raw)) = spec.rsplit_once(':') else {
            fail(format!("invalid allowed-host entry {spec:?}"));
        };
        let port: u16 = match port_raw.parse() {
            Ok(p) if p != 0 => p,
            _ => fail(format!("invalid allowed-host port in {spec:?}")),
        };
        if let Err(e) = validate_hostname(host) {
            fail(e);
        }
        hosts.push(AllowedHost::new(host.to_string(), port));
    }

    let ready_fd = crate::wrapper::env_fd_required(
        "ARAPUCA_INTERNAL_READY_FD",
        crate::wrapper::EnvFdRole::Pipe,
    )
    .unwrap_or_else(|e| fail(e.to_string()));
    let listener_fd = crate::wrapper::env_fd_required(
        "ARAPUCA_INTERNAL_LISTENER_FD",
        crate::wrapper::EnvFdRole::StreamSocket,
    )
    .unwrap_or_else(|e| fail(e.to_string()));

    // The proxy never execs again; an incomplete sweep aborts.
    // SAFETY: keep holds validated descriptors; close_fds_except is
    // unsafe.
    if unsafe { close_fds_except(&[ready_fd, listener_fd]) }.is_err() {
        // SAFETY: terminal exit of a role runner whose sweep failed.
        unsafe { libc::_exit(1) };
    }

    // The proxy never execs and needs no capabilities; drop them so
    // a cap-bearing helper cannot be pivoted through /proc/<pid>/mem
    // (capabilities bypass dumpability).
    if let Err(e) = crate::wrapper::drop_capabilities() {
        fail(format!("cap drop: {e}"));
    }

    // Apply Landlock with minimal NSS paths. The proxy needs to read
    // resolver config and load NSS modules, but nothing else.
    //
    // RESIDUAL (kernel limitation), same as the bridge role:
    // landlock_restrict_self() binds the ruleset to the calling
    // thread, and constructor-spawned threads under selfexec stay
    // outside it for the proxy's lifetime. The seccomp filter covers
    // them through TSYNC; Landlock has no thread-synchronization
    // mechanism.
    {
        let proxy_read_paths: Vec<std::path::PathBuf> = [
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/resolv.conf",
            "/etc/gai.conf",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/services",
            "/etc/ssl",
            "/etc/pki",
            "/etc/ca-certificates",
            "/run/systemd/resolve",
            "/run/nscd",
            "/lib",
            "/lib64",
            "/usr/lib",
            "/usr/lib64",
        ]
        .iter()
        .map(std::path::PathBuf::from)
        .filter(|p| p.exists())
        .collect();

        if !proxy_read_paths.is_empty() {
            let proxy_profile = crate::Profile {
                read_paths: proxy_read_paths,
                ..Default::default()
            };
            match crate::landlock::apply(&proxy_profile, None, false) {
                // No signal scoping for the proxy: it is a trusted
                // helper, and scoping it buys nothing.
                Err(e) => {
                    fail(format!("landlock: {e}"));
                }
                Ok(crate::landlock::RulesetStatus::PartiallyEnforced) => {
                    // Weaker than intended (old kernel ABI) but still
                    // confining; say so instead of reading as fully
                    // enforced.
                    crate::wrapper::write_stderr(
                        "connect proxy role: landlock partially enforced\n",
                    );
                }
                Ok(_) => {}
            }
        } else {
            fail("no system paths found for landlock".into());
        }
    }

    // RES_OPTIONS travels in the environment the parent built (no
    // set_var needed): the resolver reads it once at its first
    // initialization, which the pre-init lookup below triggers, so a
    // slow lookup cannot hold every relay slot for the system default
    // timeout.

    // Pre-initialize NSS before seccomp -- forces dlopen of all NSS
    // modules. Using an unresolvable FQDN traverses the entire
    // nsswitch hosts chain. Must happen before seccomp because
    // mprotect(PROT_EXEC) for dlopen is denied after.
    let _ = ("_arapuca-nss-init.invalid.", 0u16).to_socket_addrs();

    #[cfg(seccomp_supported)]
    let seccomp_debug = std::env::var("ARAPUCA_SECCOMP_DEBUG").as_deref() == Ok("1");
    #[cfg(seccomp_supported)]
    if let Err(e) = apply_connect_proxy_seccomp(seccomp_debug) {
        fail(format!("seccomp: {e}"));
    }

    // SAFETY: the fd was validated as a stream socket and the sweep
    // kept it open; ownership moves into the listener.
    let listener = unsafe { UnixListener::from_raw_fd(listener_fd) };
    if let Err(e) = connect_proxy_listen(listener, &hosts, ready_fd) {
        crate::wrapper::write_stderr(&format!("connect proxy role: {e}\n"));
    }
    // SAFETY: terminal exit of a role runner.
    unsafe { libc::_exit(0) };
}

/// Reap a killed child with a deadline instead of an unbounded
/// blocking wait. A SIGKILLed child normally dies within milliseconds,
/// but a child stuck in a non-killable (uninterruptible) sleep — a hung
/// FUSE-style mount under /etc or /lib, exactly the paths the proxy
/// startup touches — defers delivery indefinitely; a blocking waitpid
/// would then hang library teardown forever. On deadline, leave the
/// zombie to init (it reparents at parent exit) and say so.
#[cfg(target_os = "linux")]
fn reap_with_deadline(pid: i32) {
    const REAP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
    let start = std::time::Instant::now();
    loop {
        // SAFETY: waitpid with a valid child pid and WNOHANG.
        let ret = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        if ret == pid {
            return;
        }
        if ret == -1 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            // ECHILD (not our child / already reaped) and any other
            // error: nothing more a wait can do.
            return;
        }
        // ret == 0: child still running. Poll until the deadline;
        // SIGKILL is already sent, so this window only covers the
        // pathological non-killable sleep.
        if start.elapsed() >= REAP_DEADLINE {
            log::warn!(
                "connect proxy: child {pid} did not die within {REAP_DEADLINE:?} of SIGKILL; \
                 leaving the zombie to init"
            );
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Kill a CONNECT proxy child and remove its socket directory.
///
/// Safe to call with `None` values (no-op). Intended to be called on
/// parent exit / error paths alongside the socket directory cleanup.
#[cfg(target_os = "linux")]
pub fn cleanup_connect_proxy(
    pid: Option<i32>,
    pidfd: Option<std::os::fd::OwnedFd>,
    socket: &Option<std::path::PathBuf>,
) {
    use std::os::fd::AsRawFd;

    // Send SIGKILL via pidfd (race-free) or fall back to kill().
    // Without this fallback, waitpid blocks forever if pidfd_open
    // failed (kernel < 5.3, EMFILE, etc.) — and a failed
    // pidfd_send_signal must fall back too, or nothing is killed.
    let mut sent_via_pidfd = false;
    if let Some(ref fd) = pidfd {
        // SAFETY: pidfd_send_signal with valid pidfd.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        sent_via_pidfd = ret >= 0;
    }
    if !sent_via_pidfd {
        if let Some(pid) = pid {
            // SAFETY: kill with valid pid.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    // Reap the zombie outside the pidfd branch: a missing pidfd must
    // not leave the zombie unreaped. Bounded by a deadline so a child
    // stuck in a non-killable sleep cannot hang teardown.
    if let Some(pid) = pid {
        reap_with_deadline(pid);
    }
    // Drop the pidfd only after the reap: the fd is the child's
    // identity guarantee, and dropping it first throws that away.
    drop(pidfd);
    if let Some(path) = socket {
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::validate_hostname;

    #[test]
    fn validate_hostname_accepts_plain_and_suffix_forms() {
        assert!(validate_hostname("example.com").is_ok());
        assert!(validate_hostname("sub.example.com").is_ok());
        assert!(validate_hostname("localhost").is_ok());
        assert!(validate_hostname(".example.com").is_ok());
        assert!(validate_hostname("a-b.io").is_ok());
    }

    #[test]
    fn validate_hostname_rejects_malformed() {
        assert!(validate_hostname("").is_err());
        assert!(validate_hostname("ex ample.com").is_err());
        assert!(validate_hostname("example.com.").is_err());
        assert!(validate_hostname("..example.com").is_err());
        assert!(validate_hostname("example..com").is_err());
        assert!(validate_hostname(&"x".repeat(254)).is_err());
    }

    use super::*;

    #[cfg(seccomp_supported)]
    #[test]
    fn bridge_seccomp_filters_build() {
        let (clone3_prog, main_prog) = build_bridge_filters(false).unwrap();
        assert!(!clone3_prog.is_empty());
        assert!(!main_prog.is_empty());
    }

    #[test]
    fn loopback_up_smoke_test() {
        // Outside a netns, lo is already up. The call should
        // succeed (idempotent) or fail with EPERM if we lack
        // CAP_NET_ADMIN. Either outcome is valid — we verify
        // no panic or undefined behavior.
        let result = loopback_up();
        match &result {
            Ok(()) => eprintln!("loopback_up: ok (already up)"),
            Err(e) => eprintln!("loopback_up: {e} (expected in unprivileged context)"),
        }
    }

    #[test]
    fn relay_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("echo.sock");

        let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();

        let echo_handle = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 256];
            loop {
                let n = match io::Read::read(&mut conn, &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if io::Write::write_all(&mut conn, &buf[..n]).is_err() {
                    break;
                }
            }
        });

        let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp_listener.local_addr().unwrap();

        let relay_path = sock_path.clone();
        let relay_handle = std::thread::spawn(move || {
            let (stream, _) = tcp_listener.accept().unwrap();
            relay(stream, &relay_path).unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        io::Write::write_all(&mut client, b"hello bridge").unwrap();
        client.shutdown(Shutdown::Write).unwrap();

        let mut response = Vec::new();
        io::Read::read_to_end(&mut client, &mut response).unwrap();

        assert_eq!(response, b"hello bridge");

        relay_handle.join().unwrap();
        echo_handle.join().unwrap();
    }

    #[test]
    fn connection_limit_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("slow.sock");

        let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();

        // UDS server that accepts connections but never sends data
        // (holds connections open until dropped).
        let _server_handle = std::thread::spawn(move || {
            let mut conns = Vec::new();
            for stream in listener.incoming() {
                match stream {
                    Ok(s) => conns.push(s),
                    Err(_) => break,
                }
            }
        });

        let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let bound_addr = tcp_listener.local_addr().unwrap();

        let active = Arc::new(AtomicUsize::new(0));
        let active_clone = Arc::clone(&active);
        let path = sock_path.clone();

        let accept_handle = std::thread::spawn(move || {
            for stream in tcp_listener.incoming() {
                let tcp = match stream {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let prev = active_clone.fetch_add(1, Ordering::AcqRel);
                if prev >= 4 {
                    active_clone.fetch_sub(1, Ordering::Release);
                    drop(tcp);
                    continue;
                }
                let active = Arc::clone(&active_clone);
                let p = path.clone();
                std::thread::spawn(move || {
                    let _ = relay(tcp, &p);
                    active.fetch_sub(1, Ordering::Release);
                });
            }
        });

        // Open 4 connections (should all succeed).
        let mut clients: Vec<TcpStream> = (0..4)
            .map(|_| TcpStream::connect(bound_addr).unwrap())
            .collect();

        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(active.load(Ordering::Acquire), 4);

        // 5th connection: accepted by TCP but dropped immediately
        // (RST sent to client).
        let extra = TcpStream::connect(bound_addr).unwrap();
        extra
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut buf = [0u8; 1];
        let result = io::Read::read(&mut &extra, &mut buf);
        assert!(
            result.is_err() || result.unwrap() == 0,
            "5th connection should be rejected"
        );

        // Clean up: close all clients to unblock relay threads.
        for c in clients.drain(..) {
            drop(c);
        }
        drop(extra);

        // Give threads time to wind down, then drop the listener
        // to break the accept loop.
        std::thread::sleep(Duration::from_millis(100));
        drop(accept_handle);
    }

    // ─── CONNECT proxy tests ─────────────────────────────────

    fn make_connect_request(target: &str, version: &str) -> Vec<u8> {
        format!("CONNECT {target} {version}\r\n\r\n").into_bytes()
    }

    fn make_connect_with_headers(target: &str, headers: &str) -> Vec<u8> {
        format!("CONNECT {target} HTTP/1.1\r\n{headers}\r\n").into_bytes()
    }

    #[test]
    fn parse_connect_valid() {
        let data = make_connect_request("api.example.com:443", "HTTP/1.1");
        let mut cursor = io::Cursor::new(data);
        let (host, port) = parse_connect_request(&mut cursor).unwrap();
        assert_eq!(host, "api.example.com");
        assert_eq!(port, 443);
    }

    #[test]
    fn parse_connect_lowercase_host() {
        let data = make_connect_request("API.EXAMPLE.COM:443", "HTTP/1.1");
        let mut cursor = io::Cursor::new(data);
        let (host, _) = parse_connect_request(&mut cursor).unwrap();
        assert_eq!(host, "api.example.com");
    }

    #[test]
    fn parse_connect_minimal() {
        let data = b"CONNECT host:8080 HTTP/1.0\r\n\r\n";
        let mut cursor = io::Cursor::new(&data[..]);
        let (host, port) = parse_connect_request(&mut cursor).unwrap();
        assert_eq!(host, "host");
        assert_eq!(port, 8080);
    }

    #[test]
    fn parse_connect_with_headers_ignores_host() {
        let data = make_connect_with_headers(
            "allowed.com:443",
            "Host: evil.com:443\r\nProxy-Authorization: Basic abc\r\n",
        );
        let mut cursor = io::Cursor::new(data);
        let (host, port) = parse_connect_request(&mut cursor).unwrap();
        assert_eq!(host, "allowed.com");
        assert_eq!(port, 443);
    }

    #[test]
    fn parse_connect_wrong_method() {
        let data = b"GET / HTTP/1.1\r\n\r\n";
        let mut cursor = io::Cursor::new(&data[..]);
        assert!(parse_connect_request(&mut cursor).is_err());
    }

    #[test]
    fn parse_connect_bad_http_version() {
        let data = make_connect_request("host:443", "HTTP/9.9");
        let mut cursor = io::Cursor::new(data);
        assert!(parse_connect_request(&mut cursor).is_err());
    }

    #[test]
    fn parse_connect_missing_port() {
        let data = make_connect_request("host", "HTTP/1.1");
        let mut cursor = io::Cursor::new(data);
        assert!(parse_connect_request(&mut cursor).is_err());
    }

    #[test]
    fn parse_connect_port_zero() {
        let data = make_connect_request("host:0", "HTTP/1.1");
        let mut cursor = io::Cursor::new(data);
        assert!(parse_connect_request(&mut cursor).is_err());
    }

    #[test]
    fn parse_connect_port_overflow() {
        let data = make_connect_request("host:65536", "HTTP/1.1");
        let mut cursor = io::Cursor::new(data);
        assert!(parse_connect_request(&mut cursor).is_err());
    }

    #[test]
    fn parse_connect_port_nonnumeric() {
        let data = make_connect_request("host:abc", "HTTP/1.1");
        let mut cursor = io::Cursor::new(data);
        assert!(parse_connect_request(&mut cursor).is_err());
    }

    #[test]
    fn parse_connect_oversized() {
        let mut data = b"CONNECT host:443 HTTP/1.1\r\n".to_vec();
        data.extend(vec![b'X'; MAX_CONNECT_REQUEST + 100]);
        data.extend(b"\r\n\r\n");
        let mut cursor = io::Cursor::new(data);
        assert!(parse_connect_request(&mut cursor).is_err());
    }

    #[test]
    fn parse_connect_ipv6_brackets_rejected() {
        let data = make_connect_request("[::1]:443", "HTTP/1.1");
        let mut cursor = io::Cursor::new(data);
        assert!(parse_connect_request(&mut cursor).is_err());
    }

    #[test]
    fn parse_connect_trailing_dot_stripped() {
        let data = make_connect_request("api.example.com.:443", "HTTP/1.1");
        let mut cursor = io::Cursor::new(data);
        let (host, port) = parse_connect_request(&mut cursor).unwrap();
        assert_eq!(host, "api.example.com");
        assert_eq!(port, 443);
    }

    #[test]
    fn validate_ip_rejects_loopback() {
        assert!(!is_safe_resolved_ip(&"127.0.0.1".parse().unwrap()));
        assert!(!is_safe_resolved_ip(&"127.255.255.255".parse().unwrap()));
        assert!(!is_safe_resolved_ip(&"::1".parse().unwrap()));
    }

    #[test]
    fn validate_ip_rejects_rfc1918() {
        assert!(!is_safe_resolved_ip(&"10.0.0.1".parse().unwrap()));
        assert!(!is_safe_resolved_ip(&"172.16.0.1".parse().unwrap()));
        assert!(!is_safe_resolved_ip(&"192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn validate_ip_rejects_link_local() {
        assert!(!is_safe_resolved_ip(&"169.254.169.254".parse().unwrap()));
        assert!(!is_safe_resolved_ip(&"169.254.1.1".parse().unwrap()));
    }

    #[test]
    fn validate_ip_rejects_ipv4_mapped_loopback() {
        assert!(!is_safe_resolved_ip(&"::ffff:127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn validate_ip_rejects_ipv4_mapped_rfc1918() {
        assert!(!is_safe_resolved_ip(&"::ffff:10.0.0.1".parse().unwrap()));
        assert!(!is_safe_resolved_ip(&"::ffff:192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn validate_ip_rejects_unique_local() {
        assert!(!is_safe_resolved_ip(&"fc00::1".parse().unwrap()));
        assert!(!is_safe_resolved_ip(&"fd12:3456::1".parse().unwrap()));
    }

    #[test]
    fn validate_ip_rejects_nat64_loopback() {
        // 64:ff9b::7f00:1 = NAT64 of 127.0.0.1
        assert!(!is_safe_resolved_ip(&"64:ff9b::7f00:1".parse().unwrap()));
    }

    #[test]
    fn validate_ip_rejects_nat64_rfc1918() {
        // 64:ff9b::a00:1 = NAT64 of 10.0.0.1
        assert!(!is_safe_resolved_ip(&"64:ff9b::a00:1".parse().unwrap()));
        // 64:ff9b::c0a8:101 = NAT64 of 192.168.1.1
        assert!(!is_safe_resolved_ip(&"64:ff9b::c0a8:101".parse().unwrap()));
    }

    #[test]
    fn validate_ip_rejects_nat64_metadata() {
        // 64:ff9b::a9fe:a9fe = NAT64 of 169.254.169.254 (cloud metadata)
        assert!(!is_safe_resolved_ip(&"64:ff9b::a9fe:a9fe".parse().unwrap()));
    }

    #[test]
    fn validate_ip_rejects_nat64_local_use() {
        // 64:ff9b:1::1 = local-use NAT64 prefix (RFC 8215)
        assert!(!is_safe_resolved_ip(&"64:ff9b:1::1".parse().unwrap()));
    }

    #[test]
    fn validate_ip_allows_nat64_public() {
        // 64:ff9b::808:808 = NAT64 of 8.8.8.8 (public DNS — should be allowed)
        assert!(is_safe_resolved_ip(&"64:ff9b::808:808".parse().unwrap()));
    }

    #[test]
    fn validate_ip_allows_public() {
        assert!(is_safe_resolved_ip(&"1.1.1.1".parse().unwrap()));
        assert!(is_safe_resolved_ip(&"8.8.8.8".parse().unwrap()));
        assert!(is_safe_resolved_ip(
            &"2607:f8b0:4004:800::200e".parse().unwrap()
        ));
    }

    #[test]
    fn parse_connect_empty_host_rejected() {
        let data = make_connect_request(":443", "HTTP/1.1");
        let mut cursor = io::Cursor::new(data);
        assert!(parse_connect_request(&mut cursor).is_err());
    }

    #[test]
    fn parse_connect_consecutive_dots_rejected() {
        let data = make_connect_request("host..com:443", "HTTP/1.1");
        let mut cursor = io::Cursor::new(data);
        assert!(parse_connect_request(&mut cursor).is_err());
    }

    #[test]
    fn parse_connect_port_max_accepted() {
        let data = make_connect_request("host:65535", "HTTP/1.1");
        let mut cursor = io::Cursor::new(data);
        let (_, port) = parse_connect_request(&mut cursor).unwrap();
        assert_eq!(port, 65535);
    }

    #[test]
    fn parse_connect_negative_port_rejected() {
        let data = make_connect_request("host:-1", "HTTP/1.1");
        let mut cursor = io::Cursor::new(data);
        assert!(parse_connect_request(&mut cursor).is_err());
    }

    #[test]
    fn validate_ip_rejects_unspecified() {
        assert!(!is_safe_resolved_ip(&"0.0.0.0".parse().unwrap()));
        assert!(!is_safe_resolved_ip(&"::".parse().unwrap()));
    }

    #[test]
    fn validate_ip_rejects_this_network() {
        assert!(!is_safe_resolved_ip(&"0.0.0.1".parse().unwrap()));
        assert!(!is_safe_resolved_ip(&"0.255.255.255".parse().unwrap()));
    }

    #[test]
    fn validate_ip_rejects_cgnat() {
        assert!(!is_safe_resolved_ip(&"100.64.0.1".parse().unwrap()));
        assert!(!is_safe_resolved_ip(&"100.127.255.254".parse().unwrap()));
        // Just outside CGNAT range — should pass.
        assert!(is_safe_resolved_ip(&"100.63.255.255".parse().unwrap()));
        assert!(is_safe_resolved_ip(&"100.128.0.0".parse().unwrap()));
    }

    #[test]
    fn validate_ip_rejects_benchmarking() {
        assert!(!is_safe_resolved_ip(&"198.18.0.1".parse().unwrap()));
        assert!(!is_safe_resolved_ip(&"198.19.255.255".parse().unwrap()));
    }

    // ─── AllowedHost matching tests ─────────────────────────────

    #[test]
    fn allowed_host_constructor_lowercases() {
        let rule = AllowedHost::new("API.Example.COM".into(), 443);
        assert_eq!(rule.host, "api.example.com");
        assert!(rule.matches("api.example.com", 443));
    }

    #[test]
    fn allowed_host_exact_match() {
        let rule = AllowedHost {
            host: "api.example.com".into(),
            port: 443,
        };
        assert!(rule.matches("api.example.com", 443));
        assert!(!rule.matches("api.example.com", 8443));
        assert!(!rule.matches("other.example.com", 443));
        assert!(!rule.matches("evil-api.example.com", 443));
    }

    #[test]
    fn absolute_uri_target_parses_forward_forms() {
        assert_eq!(
            absolute_uri_target("http://127.0.0.1:8081/path?q=1"),
            Some(("127.0.0.1".into(), 8081))
        );
        // No port: the http default.
        assert_eq!(
            absolute_uri_target("http://api.example.com/"),
            Some(("api.example.com".into(), 80))
        );
        // Scheme is case-insensitive.
        assert_eq!(
            absolute_uri_target("HTTP://api.example.com:443"),
            Some(("api.example.com".into(), 443))
        );
        // Query-only target: the authority ends at '?'.
        assert_eq!(
            absolute_uri_target("http://api.example.com?a=1"),
            Some(("api.example.com".into(), 80))
        );
        // Lowercased host.
        assert_eq!(
            absolute_uri_target("http://API.example.com:80"),
            Some(("api.example.com".into(), 80))
        );
        // The scheme is case-insensitive in every spelling.
        assert_eq!(
            absolute_uri_target("hTtP://api.example.com:80"),
            Some(("api.example.com".into(), 80))
        );
    }

    #[test]
    fn absolute_uri_target_rejects_non_forward_forms() {
        // Origin-form: a client speaking directly at the proxy port.
        assert_eq!(absolute_uri_target("/path"), None);
        // https must arrive as CONNECT, never as a forward target.
        assert_eq!(absolute_uri_target("https://api.example.com/"), None);
        // Authority form.
        assert_eq!(absolute_uri_target("api.example.com:443"), None);
        // Userinfo can only be an attempt to confuse host parsing.
        assert_eq!(absolute_uri_target("http://u:p@host/"), None);
        // Degenerate authorities.
        assert_eq!(absolute_uri_target("http:///path"), None);
        assert_eq!(absolute_uri_target("http://host:0/"), None);
        assert_eq!(absolute_uri_target("http://host:99999/"), None);
        // Fragment terminates the authority too.
        assert_eq!(absolute_uri_target("api.example.com#x"), None);
    }

    #[test]
    fn allowed_host_grants_loopback_ip() {
        use std::net::IpAddr;
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        // An IP-literal rule grants exactly that address.
        let rule = AllowedHost::new("127.0.0.1".into(), 8081);
        assert!(rule.grants_loopback_ip(&ip("127.0.0.1"), 8081));
        // Mapped spelling canonicalizes to the inner IPv4.
        assert!(rule.grants_loopback_ip(&ip("::ffff:127.0.0.1"), 8081));
        // Port must match the grant.
        assert!(!rule.grants_loopback_ip(&ip("127.0.0.1"), 8082));
        // Other loopback addresses are not granted by this rule.
        assert!(!rule.grants_loopback_ip(&ip("127.0.0.2"), 8081));
        // Non-loopback addresses are never granted here.
        assert!(!rule.grants_loopback_ip(&ip("10.0.0.1"), 8081));

        // `localhost` grants the loopback family the name resolves
        // to, on the granted port only.
        let localhost = AllowedHost::new("localhost".into(), 8081);
        assert!(localhost.grants_loopback_ip(&ip("127.0.0.1"), 8081));
        assert!(localhost.grants_loopback_ip(&ip("::1"), 8081));
        assert!(!localhost.grants_loopback_ip(&ip("127.0.0.1"), 8082));

        // A public hostname grants nothing: an allowlisted name that
        // resolves into a denied range is a pivot, not a grant.
        let public = AllowedHost::new("api.example.com".into(), 443);
        assert!(!public.grants_loopback_ip(&ip("127.0.0.1"), 443));
        assert!(!public.grants_loopback_ip(&ip("169.254.169.254"), 443));
        // Suffix domains never grant loopback either.
        let suffix = AllowedHost::new(".googleapis.com".into(), 443);
        assert!(!suffix.grants_loopback_ip(&ip("127.0.0.1"), 443));
    }

    #[test]
    fn loopback_carve_out_requires_the_matching_rule() {
        use std::net::SocketAddr;
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();

        // A suffix rule plus an unrelated localhost grant on the same
        // port: a public name resolving into loopback must NOT borrow
        // the unrelated grant -- its own rule grants nothing there.
        let allowlist = vec![
            AllowedHost::new(".example.dev".into(), 8081),
            AllowedHost::new("localhost".into(), 8081),
        ];
        assert!(!addr_allowed_for_request(
            "attacker.example.dev",
            8081,
            &addr("127.0.0.5:8081"),
            &allowlist,
        ));
        // The same request resolving publicly is fine -- the range
        // filter passes it on its own.
        assert!(addr_allowed_for_request(
            "attacker.example.dev",
            8081,
            &addr("93.184.216.34:8081"),
            &allowlist,
        ));
        // A loopback request uses the grant that matched it.
        assert!(addr_allowed_for_request(
            "localhost",
            8081,
            &addr("127.0.0.1:8081"),
            &allowlist,
        ));

        // An IP-literal grant carves out exactly that address, and
        // only for the request it matches.
        let literals = vec![AllowedHost::new("127.0.0.1".into(), 8081)];
        assert!(addr_allowed_for_request(
            "127.0.0.1",
            8081,
            &addr("127.0.0.1:8081"),
            &literals,
        ));
        assert!(!addr_allowed_for_request(
            "127.0.0.1",
            8081,
            &addr("127.0.0.2:8081"),
            &literals,
        ));
        // A denied range stays denied even when the rule matches.
        assert!(!addr_allowed_for_request(
            "localhost",
            8081,
            &addr("169.254.169.254:8081"),
            &[AllowedHost::new("localhost".into(), 8081)],
        ));
    }

    #[test]
    fn allowed_host_suffix_match() {
        let rule = AllowedHost {
            host: ".googleapis.com".into(),
            port: 443,
        };
        assert!(rule.matches("us-east5-aiplatform.googleapis.com", 443));
        assert!(rule.matches("oauth2.googleapis.com", 443));
        assert!(rule.matches("googleapis.com", 443));
        assert!(!rule.matches("us-east5-aiplatform.googleapis.com", 80));
        assert!(!rule.matches("evilgoogleapis.com", 443));
        assert!(!rule.matches("evil.com.googleapis.com.evil.com", 443));
    }

    #[test]
    fn allowed_host_suffix_does_not_match_partial_label() {
        let rule = AllowedHost {
            host: ".example.com".into(),
            port: 443,
        };
        assert!(rule.matches("sub.example.com", 443));
        assert!(!rule.matches("notexample.com", 443));
        assert!(!rule.matches("badexample.com", 443));
    }

    #[test]
    fn allowed_host_wrong_port() {
        let rule = AllowedHost {
            host: "api.example.com".into(),
            port: 443,
        };
        assert!(!rule.matches("api.example.com", 80));
    }

    #[test]
    fn allowed_host_empty_input_never_matches() {
        let exact = AllowedHost::new("api.example.com".into(), 443);
        let suffix = AllowedHost::new(".example.com".into(), 443);
        assert!(!exact.matches("", 443));
        assert!(!suffix.matches("", 443));
    }

    #[test]
    fn allowed_host_suffix_match_deep_subdomain() {
        let rule = AllowedHost::new(".example.com".into(), 443);
        assert!(rule.matches("a.b.c.d.example.com", 443));
    }

    #[test]
    fn allowed_host_exact_rule_rejects_subdomain() {
        let rule = AllowedHost::new("api.example.com".into(), 443);
        assert!(!rule.matches("sub.api.example.com", 443));
    }

    #[test]
    fn allowed_host_case_sensitive_requires_lowercase() {
        let rule = AllowedHost::new(".example.com".into(), 443);
        assert!(!rule.matches("SUB.EXAMPLE.COM", 443));
    }

    #[test]
    fn allowed_host_tld_wildcard_is_broad() {
        let rule = AllowedHost::new(".com".into(), 443);
        assert!(rule.matches("anything.com", 443));
        assert!(rule.matches("a.b.c.com", 443));
        assert!(rule.matches("com", 443));
    }

    #[cfg(seccomp_supported)]
    #[test]
    fn connect_proxy_seccomp_filters_build() {
        let (clone3_prog, main_prog) = build_connect_proxy_filters(false).unwrap();
        assert!(!clone3_prog.is_empty());
        assert!(!main_prog.is_empty());
    }

    // ─── parse_bridge_env tests ───────────────────────────────

    // Serialized: parse_bridge_env reads a process-global env var.
    static BRIDGE_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn with_bridge_env<F: FnOnce()>(val: Option<&str>, f: F) {
        let _guard = BRIDGE_ENV_LOCK.lock().unwrap();
        match val {
            Some(v) => unsafe { std::env::set_var("ARAPUCA_PROXY_BRIDGE", v) },
            None => unsafe { std::env::remove_var("ARAPUCA_PROXY_BRIDGE") },
        }
        f();
        unsafe { std::env::remove_var("ARAPUCA_PROXY_BRIDGE") };
    }

    #[test]
    fn parse_bridge_env_not_set() {
        with_bridge_env(None, || {
            assert!(matches!(parse_bridge_env(), Ok(None)));
        });
    }

    #[test]
    fn parse_bridge_env_valid() {
        with_bridge_env(Some("18080:/tmp/proxy.sock"), || {
            let result = parse_bridge_env().unwrap().unwrap();
            assert_eq!(result.0, 18080);
            assert_eq!(result.1, std::path::PathBuf::from("/tmp/proxy.sock"));
        });
    }

    #[test]
    fn parse_bridge_env_port_one() {
        with_bridge_env(Some("1:/sock"), || {
            assert_eq!(parse_bridge_env().unwrap().unwrap().0, 1);
        });
    }

    #[test]
    fn parse_bridge_env_port_max() {
        with_bridge_env(Some("65535:/sock"), || {
            assert_eq!(parse_bridge_env().unwrap().unwrap().0, 65535);
        });
    }

    #[test]
    fn parse_bridge_env_port_zero() {
        with_bridge_env(Some("0:/sock"), || {
            assert!(parse_bridge_env().is_err());
        });
    }

    #[test]
    fn parse_bridge_env_port_overflow() {
        with_bridge_env(Some("65536:/sock"), || {
            assert!(parse_bridge_env().is_err());
        });
    }

    #[test]
    fn parse_bridge_env_port_negative() {
        with_bridge_env(Some("-1:/sock"), || {
            assert!(parse_bridge_env().is_err());
        });
    }

    #[test]
    fn parse_bridge_env_port_non_numeric() {
        with_bridge_env(Some("abc:/sock"), || {
            assert!(parse_bridge_env().is_err());
        });
    }

    #[test]
    fn parse_bridge_env_no_colon() {
        with_bridge_env(Some("18080"), || {
            assert!(parse_bridge_env().is_err());
        });
    }

    #[test]
    fn parse_bridge_env_empty_path() {
        with_bridge_env(Some("18080:"), || {
            assert!(parse_bridge_env().is_err());
        });
    }

    #[test]
    fn parse_bridge_env_empty_string() {
        with_bridge_env(Some(""), || {
            assert!(parse_bridge_env().is_err());
        });
    }

    #[test]
    fn parse_bridge_env_colon_only() {
        with_bridge_env(Some(":"), || {
            assert!(parse_bridge_env().is_err());
        });
    }

    #[test]
    fn parse_bridge_env_path_with_colons() {
        // split_once means the first colon separates port from path;
        // subsequent colons are part of the path.
        with_bridge_env(Some("18080:/run/user:1000/proxy.sock"), || {
            let result = parse_bridge_env().unwrap().unwrap();
            assert_eq!(result.0, 18080);
            assert_eq!(
                result.1,
                std::path::PathBuf::from("/run/user:1000/proxy.sock")
            );
        });
    }
}
