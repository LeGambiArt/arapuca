//! Unix socket denial's executable, descriptor and direct-apply boundaries.
#![cfg(all(target_os = "linux", seccomp_supported))]

use arapuca::platform::Sandbox;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_arapuca"))
}

fn config() -> arapuca::Config {
    let (read_paths, write_paths) = arapuca::env::default_sandbox_paths();
    arapuca::Config {
        profile: arapuca::Profile {
            read_paths,
            write_paths,
            allow_exec: true,
            deny_unix_sockets: true,
            ..Default::default()
        },
        socket_dir: PathBuf::new(),
        task_id: format!("unix-policy-{}", std::process::id()),
        phase: "test".into(),
        work_dir: None,
        stdin: None,
        stdout: None,
        stderr: None,
        extra_fds: vec![],
        tty: false,
        network_proxy_socket: None,
        allowed_hosts: vec![],
        env: vec![],
        audit_sink: None,
        audit_verbosity: Default::default(),
        audit_principal: None,
        audit_correlation_id: None,
    }
}

fn wait_bounded(process: &mut arapuca::Process) -> std::process::ExitStatus {
    let pid = process.pid();
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watch = done.clone();
    let watchdog = std::thread::spawn(move || {
        for _ in 0..1000 {
            if watch.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    });
    let status = process.wait().unwrap();
    done.store(true, std::sync::atomic::Ordering::Release);
    watchdog.join().unwrap();
    status
}

const SOCKET_PROBE: &str = "import socket,errno,fcntl\nfor ty in (socket.SOCK_STREAM,socket.SOCK_DGRAM):\n for op in (lambda:socket.socket(socket.AF_UNIX,ty),lambda:socket.socketpair(socket.AF_UNIX,ty)):\n  try: op()\n  except OSError as e: assert e.errno==errno.EPERM,e\n  else: raise AssertionError('Unix socket unexpectedly allowed')\nfor fd in range(3,128):\n try: fcntl.fcntl(fd,fcntl.F_GETFD)\n except OSError as e: assert e.errno==errno.EBADF,e\n else: raise AssertionError('Bootstrap fd retained: '+str(fd))\nprint('UNIX_DENIED')";

#[test]
fn cli_denial_is_enforced_in_both_profiles() {
    for mode in ["strict", "baseline"] {
        let out = Command::new(binary())
            .args([
                "run",
                "--no-unix-sockets",
                "--seccomp",
                mode,
                "--",
                "/usr/bin/python3",
                "-c",
                SOCKET_PROBE,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("UNIX_DENIED"));
    }
}

// ─── Supervisor-role dispatch (parent topology) ───────────────

/// Drive the selfexec trampoline in its SUPERVISOR role directly:
/// both sentinels, argv[1] == "--", and a pinned executable. The
/// dispatch must enter run_supervisor_mode, which forks the
/// wrapper-role child, execs the pinned executable, applies the
/// sandbox, and re-raises the target's exit status. A regression in
/// the ARAPUCA_SUPERVISOR env strip would re-dispatch every wrapper
/// child into supervisor mode — an exec chain that never reaches
/// the target; the bounded wait below catches it as a hang.
#[test]
#[cfg(all(target_os = "linux", target_env = "gnu", seccomp_supported))]
fn selfexec_supervisor_role_runs_the_target_single_hop() {
    if !arapuca::unotify::unotify_available() || !arapuca::unotify::addfd_available() {
        eprintln!("skipping: unotify/NOTIF_ADDFD unavailable");
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let mut command = Command::new(&exe);
    command
        .args(["--", "/bin/sh", "-c", "echo SINGLE_HOP_OK"])
        .env("ARAPUCA_WRAPPER", "1")
        .env("ARAPUCA_SUPERVISOR", "1")
        // Direct wrapper invocation: declare that no caller extra_fds cross.
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_READ_PATHS", "/usr:/lib:/lib64:/bin:/etc:/proc")
        .env("ARAPUCA_ALLOW_EXEC", "1")
        // Audit-only, policy-only: the supervisor runs without an
        // audit pipe (unset means -1 to it).
        .env("ARAPUCA_UNOTIFY_CONFIG", "file");
    let _pin = pin_wrapper(&mut command, &exe);
    let (status, stdout, stderr) = run_bounded(command, std::time::Duration::from_secs(30));
    assert!(
        status.map(|c| c == 0).unwrap_or(false),
        "supervisor-shape launch must re-raise the target's clean exit: \
         stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("SINGLE_HOP_OK"),
        "the target must run exactly once: {stdout}"
    );
}

/// The full parent-topology chain under the UDS connect policy:
/// the supervisor-role dispatch forks the wrapper-role trampoline,
/// which sandboxes the target and hands the listener over; the
/// supervisor brokers the connect against the deny roots. This is
/// the shape every library-level selfexec launch now takes.
#[test]
#[cfg(all(target_os = "linux", target_env = "gnu", seccomp_supported))]
fn selfexec_supervisor_role_brokers_connects() {
    if !arapuca::unotify::unotify_available() || !arapuca::unotify::addfd_available() {
        eprintln!("skipping: unotify/NOTIF_ADDFD unavailable");
        return;
    }
    if !Command::new("python3")
        .arg("-c")
        .arg("pass")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("skipping: requires python3");
        return;
    }
    let yama: u32 = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    if yama > 1 {
        // The plain supervisor inspects its child, which Yama
        // denies at scopes 2-3 without a user namespace.
        eprintln!("skipping: yama ptrace_scope={yama} denies the plain supervisor");
        return;
    }
    // The denied root must not sit under a group/world-writable
    // ancestor (and the system temp dir is 1777 on Linux), so the
    // socket lives under the build directory.
    let root = tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target"))
        .expect("deny root under target");
    let sock = root.path().join("denied.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let probe = format!(
        "import socket, errno\ns = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\nrc = s.connect_ex({:?})\nassert rc == errno.EACCES, rc\nprint('BROKER_EACCES_OK')\n",
        sock.display().to_string()
    );
    let config = format!("uds,uds_deny_roots={}", root.path().display());
    let exe = std::env::current_exe().unwrap();
    let mut command = Command::new(&exe);
    command
        .args(["--", "/usr/bin/python3", "-c", &probe])
        .env("ARAPUCA_WRAPPER", "1")
        .env("ARAPUCA_SUPERVISOR", "1")
        // Direct wrapper invocation: declare that no caller extra_fds cross.
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_READ_PATHS", "/usr:/lib:/lib64:/bin:/etc:/proc")
        .env("ARAPUCA_ALLOW_EXEC", "1")
        .env("ARAPUCA_UNOTIFY_CONFIG", &config);
    let _pin = pin_wrapper(&mut command, &exe);
    let (status, stdout, stderr) = run_bounded(command, std::time::Duration::from_secs(30));
    assert!(
        status.map(|c| c == 0).unwrap_or(false),
        "the brokered launch must re-raise the probe's clean exit: \
         stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("BROKER_EACCES_OK"),
        "the broker must deny the connect with EACCES: {stdout}"
    );
}

/// A set ARAPUCA_SUPERVISOR wins over the wrapper path: without the
/// pinned-exec fd the dispatch fails closed inside
/// run_supervisor_mode (exit 125), never reaching the wrapper path
/// that would sandbox and run the target.
#[test]
#[cfg(all(target_os = "linux", target_env = "gnu", seccomp_supported))]
fn supervisor_sentinel_wins_over_wrapper_path() {
    let exe = std::env::current_exe().unwrap();
    let mut command = Command::new(&exe);
    command
        .args(["--", "/bin/sh", "-c", "echo WRAPPER_PATH_RAN"])
        .env("ARAPUCA_WRAPPER", "1")
        .env("ARAPUCA_SUPERVISOR", "1")
        .env("ARAPUCA_TARGET_FDS", "0");
    let (status, stdout, stderr) = run_bounded(command, std::time::Duration::from_secs(30));
    assert_eq!(
        status,
        Some(125),
        "the supervisor dispatch must fail closed without the pin: {stderr}"
    );
    assert!(
        stderr.contains("ARAPUCA_WRAPPER_EXEC_FD"),
        "the failure must name the missing pin: {stderr}"
    );
    assert!(
        !stdout.contains("WRAPPER_PATH_RAN"),
        "the wrapper path must never run: {stdout}"
    );
}

/// Spawn and reap with a deadline: a dispatch-loop regression (the
/// supervisor sentinel not stripped from the wrapper child) would
/// chain execs forever; a plain wait would hang the harness.
fn run_bounded(
    mut command: Command,
    timeout: std::time::Duration,
) -> (Option<i32>, String, String) {
    use std::io::Read;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let stdout_handle = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = String::new();
            let _ = out.read_to_string(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = String::new();
            let _ = err.read_to_string(&mut buf);
            buf
        })
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait().expect("wait") {
            Some(status) => break Some(status),
            None => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    };
    let stdout = stdout_handle
        .map(|h| h.join().unwrap_or_default())
        .unwrap_or_default();
    let stderr = stderr_handle
        .map(|h| h.join().unwrap_or_default())
        .unwrap_or_default();
    (status.and_then(|s| s.code()), stdout, stderr)
}

#[test]
fn default_off_retains_unix_socket_compatibility() {
    let out = Command::new(binary())
        .args([
            "run",
            "--",
            "/usr/bin/python3",
            "-c",
            "import socket; s=socket.socket(socket.AF_UNIX); print('UNIX_ALLOWED')",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("UNIX_ALLOWED"));
}

/// Pin `path` the way the launcher does — dup'ed to the reserved
/// range at 64 or above — and hand the descriptor to a direct
/// wrapper/trampoline invocation. The returned OwnedFd must stay
/// alive until the command finishes.
fn pin_wrapper(cmd: &mut Command, path: &std::path::Path) -> std::os::fd::OwnedFd {
    let file = File::open(path).unwrap();
    // SAFETY: fcntl on a valid fd returns the new descriptor or -1.
    let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 64) };
    assert!(fd >= 64, "dup to the reserved range failed");
    // SAFETY: successful duplication returns a descriptor we own.
    let pinned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    cmd.env("ARAPUCA_WRAPPER_EXEC_FD", fd.to_string());
    // SAFETY: child-side setter only touches the descriptor.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    pinned
}

#[test]
fn malformed_policy_transport_prevents_execution() {
    let mut command = Command::new(binary());
    command
        .args(["--", "/bin/echo", "TARGET_EXECUTED"])
        .env("ARAPUCA_WRAPPER", "1")
        // Direct wrapper invocation: declare that no caller extra_fds cross.
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_DENY_UNIX_SOCKETS", "bad");
    let _pin = pin_wrapper(&mut command, &binary());
    let out = command.output().unwrap();
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains("TARGET_EXECUTED"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid ARAPUCA_DENY_UNIX_SOCKETS"));
}

#[test]
fn pipe_io_survives_enabled_policy() {
    let mut child = Command::new(binary())
        .args(["run", "--no-unix-sockets", "--", "/bin/cat"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(b"PIPE_OK\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"PIPE_OK\n");
}

#[test]
fn pty_io_survives_enabled_policy() {
    let mut cfg = config();
    cfg.tty = true;
    let mut process = arapuca::platform::new()
        .unwrap()
        .launch(&cfg, "/bin/echo", &["PTY_OK"])
        .unwrap();
    let master = process.pty_master().unwrap().as_raw_fd();
    assert!(wait_bounded(&mut process).success());
    let mut buf = [0u8; 64];
    let n = unsafe { libc::read(master, buf.as_mut_ptr().cast(), buf.len()) };
    assert!(n > 0, "{}", std::io::Error::last_os_error());
    assert!(String::from_utf8_lossy(&buf[..n as usize]).contains("PTY_OK"));
    process.cleanup();
}

#[test]
fn retained_connected_extra_fd_prevents_target_execution() {
    let dir = tempfile::tempdir().unwrap();
    let stdout = File::create(dir.path().join("stdout")).unwrap();
    let stderr = File::create(dir.path().join("stderr")).unwrap();
    let (socket, _peer) = UnixStream::pair().unwrap();
    let mut cfg = config();
    cfg.stdout = Some(stdout.as_raw_fd());
    cfg.stderr = Some(stderr.as_raw_fd());
    cfg.extra_fds = vec![socket.as_raw_fd()];
    let mut process = arapuca::platform::new()
        .unwrap()
        .launch(&cfg, "/bin/echo", &["TARGET_EXECUTED"])
        .unwrap();
    let status = wait_bounded(&mut process);
    assert!(!status.success());
    assert!(
        !std::fs::read_to_string(dir.path().join("stdout"))
            .unwrap()
            .contains("TARGET_EXECUTED")
    );
    assert!(
        std::fs::read_to_string(dir.path().join("stderr"))
            .unwrap()
            .contains("AF_UNIX")
    );
}

// A glibc init-array fixture exercises the same pre-runtime argc/argv entry
// contract as the C constructor used by selfexec consumers.
#[cfg(target_env = "gnu")]
unsafe extern "C" fn constructor(
    argc: libc::c_int,
    argv: *const *const libc::c_char,
    _env: *const *const libc::c_char,
) {
    if argc >= 2 {
        // Model a consumer whose runtime never disarms SIGPIPE: the
        // cargo test runner inherits Rust std's SIG_IGN into this
        // process, and the constructor must run with the same
        // default disposition a Go consumer presents (a caught or
        // default handler resets across the launcher's execve; only
        // SIG_IGN survives, and no real embedder is required to set
        // it).
        // SAFETY: signal disposition change on self.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        // The bridge-role TSYNC oracle: when the launch asks for it
        // (the env var survives build_exec_envp into the role image),
        // the exec'd bridge image spawns a probe thread here, before
        // the trampoline dispatch -- exactly the constructor-thread
        // shape the role filters must cover. The thread hammers a
        // syscall the bridge filter denies; with TSYNC the first
        // post-install probe kills the bridge (KillProcess) before
        // readiness, without it the thread runs unfiltered forever
        // and the relay works.
        let probe = unsafe { libc::getenv(c"BRIDGE_ROLE_TSYNC_PROBE".as_ptr()) };
        if !probe.is_null() && unsafe { libc::strcmp(probe, c"1".as_ptr()) } == 0 {
            for i in 1..argc {
                let p = unsafe { *argv.add(i as usize) };
                if p.is_null() {
                    break;
                }
                if unsafe { libc::strcmp(p, c"--internal-bridge".as_ptr()) } == 0 {
                    std::thread::spawn(|| {
                        loop {
                            // unshare(0) is a no-op unfiltered; the bridge
                            // allowlist denies the syscall itself.
                            // SAFETY: scalar-argument syscall.
                            unsafe { libc::syscall(libc::SYS_unshare, 0u64) };
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                    });
                    break;
                }
            }
        }
        let wrapper = unsafe { libc::getenv(c"ARAPUCA_WRAPPER".as_ptr()) };
        if !wrapper.is_null()
            && unsafe { libc::strcmp(wrapper, c"1".as_ptr()) } == 0
            && unsafe { libc::strcmp(*argv.add(1), c"--".as_ptr()) } == 0
        {
            arapuca::selfexec::arapuca_handle_selfexec_if_wrapper(argc, argv);
        }
    }
}

#[cfg(target_env = "gnu")]
#[used]
#[unsafe(link_section = ".init_array")]
static SELFEXEC_CONSTRUCTOR: unsafe extern "C" fn(
    libc::c_int,
    *const *const libc::c_char,
    *const *const libc::c_char,
) = constructor;

#[test]
#[cfg(target_env = "gnu")]
fn selfexec_constructor_enforces_policy() {
    let exe = std::env::current_exe().unwrap();
    let mut command = Command::new(&exe);
    command
        .args(["--", "/usr/bin/python3", "-c", SOCKET_PROBE])
        .env("ARAPUCA_WRAPPER", "1")
        // Direct wrapper invocation: declare that no caller extra_fds cross.
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_DENY_UNIX_SOCKETS", "1")
        .env("ARAPUCA_ALLOW_EXEC", "1")
        .env("ARAPUCA_READ_PATHS", "/usr:/lib:/lib64:/bin:/etc");
    let _pin = pin_wrapper(&mut command, &exe);
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("UNIX_DENIED"));
}

#[test]
#[cfg(target_env = "gnu")]
fn selfexec_trampoline_survives_a_broken_audit_pipe() {
    // The launcher owns the audit pipe's read end and may drop it at
    // any time. The trampoline's audit-layer writes during setup
    // must then degrade to dropped events (the writer already
    // ignores the error return), not kill the image: in constructor
    // context nothing has disarmed SIGPIPE, so without the
    // trampoline-level ignore the first write to a readerless pipe
    // takes down the whole run through the pdeathsig chain.
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: pipe(2) returned two valid descriptors.
    let writer = unsafe { File::from_raw_fd(fds[1]) };
    // SAFETY: pipe(2) returned two valid descriptors.
    drop(unsafe { File::from_raw_fd(fds[0]) }); // The reader is gone before the launch.
    let fd = writer.as_raw_fd();
    let exe = std::env::current_exe().unwrap();
    let mut command = Command::new(&exe);
    command
        .args(["--", "/usr/bin/python3", "-c", SOCKET_PROBE])
        .env("ARAPUCA_WRAPPER", "1")
        // Direct wrapper invocation: declare that no caller extra_fds cross.
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_DENY_UNIX_SOCKETS", "1")
        .env("ARAPUCA_ALLOW_EXEC", "1")
        .env("ARAPUCA_READ_PATHS", "/usr:/lib:/lib64:/bin:/etc")
        .env("ARAPUCA_AUDIT_FD", fd.to_string());
    let _pin = pin_wrapper(&mut command, &exe);
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "run must survive the closed audit reader: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("UNIX_DENIED"));
}

#[test]
fn direct_apply_fixture() {
    if std::env::var("UNIX_POLICY_FFI_FIXTURE").as_deref() != Ok("1") {
        return;
    }
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let (_socket, _peer) = UnixStream::pair().unwrap();
        let profile = arapuca::ffi::arapuca_profile_new();
        unsafe {
            arapuca::ffi::arapuca_profile_set_deny_unix_sockets(profile, true);
        }
        let before = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
        let result = unsafe { arapuca::ffi::arapuca_apply(profile) };
        let error_ptr = arapuca::ffi::arapuca_last_error();
        if result != -1 || error_ptr.is_null() {
            unsafe { libc::_exit(1) };
        }
        let error = unsafe { std::ffi::CStr::from_ptr(error_ptr) };
        if result == -1
            && error.to_bytes().windows(7).any(|v| v == b"AF_UNIX")
            && unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } == before
        {
            unsafe { libc::_exit(42) };
        }
        unsafe { libc::_exit(1) };
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 42);
    println!("FFI_REJECTED_BEFORE_RESTRICTIONS");
}

#[test]
fn direct_apply_rejection_precedes_irreversible_restrictions() {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "direct_apply_fixture", "--nocapture"])
        .env("UNIX_POLICY_FFI_FIXTURE", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("FFI_REJECTED_BEFORE_RESTRICTIONS"));
}

#[cfg(feature = "serde")]
struct Events(std::sync::Mutex<Vec<arapuca::audit::AuditEvent>>);
#[cfg(feature = "serde")]
impl arapuca::audit::AuditSink for Events {
    fn emit(&self, event: arapuca::audit::AuditEvent) {
        self.0.lock().unwrap().push(event);
    }
}

#[test]
#[cfg(feature = "serde")]
fn enabled_policy_keeps_unotify_and_pid_namespace_functional() {
    if !Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--pid",
            "--fork",
            "--",
            "/bin/true",
        ])
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!(
            "skipping: user/PID namespaces unavailable; enabled-policy unotify remains unverified"
        );
        return;
    }
    let sink = std::sync::Arc::new(Events(std::sync::Mutex::new(vec![])));
    let mut cfg = config();
    cfg.profile.use_pidns = true;
    cfg.profile.audit_file_access = true;
    cfg.audit_sink = Some(sink.clone());
    let mut process = arapuca::platform::new()
        .unwrap()
        .launch(&cfg, "/usr/bin/python3", &["-c", SOCKET_PROBE])
        .unwrap();
    assert!(wait_bounded(&mut process).success());
    process.cleanup();
    let events = sink.0.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, arapuca::audit::AuditEvent::FileAccess { .. })),
        "no observed FileAccess event"
    );
    assert!(events.iter().any(|e| matches!(
        e,
        arapuca::audit::AuditEvent::SeccompPolicy {
            deny_unix_sockets: true,
            ..
        }
    )));
}

#[test]
#[cfg(all(feature = "serde", target_env = "gnu"))]
fn selfexec_constructor_keeps_unotify_and_pid_namespace_functional() {
    use std::os::unix::process::CommandExt;
    if !Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--pid",
            "--fork",
            "--",
            "/bin/true",
        ])
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("skipping: user/PID namespaces unavailable; selfexec unotify remains unverified");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let audit = File::create(dir.path().join("audit")).unwrap();
    let fd = audit.as_raw_fd();
    let exe = std::env::current_exe().unwrap();
    let mut command = Command::new("unshare");
    command
        .args(["--user", "--map-root-user", "--"])
        .arg(&exe)
        .args(["--", "/usr/bin/python3", "-c", SOCKET_PROBE])
        .env("ARAPUCA_WRAPPER", "1")
        // Direct wrapper invocation: declare that no caller extra_fds cross.
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_DENY_UNIX_SOCKETS", "1")
        .env("ARAPUCA_ALLOW_EXEC", "1")
        .env("ARAPUCA_READ_PATHS", "/usr:/lib:/lib64:/bin:/etc:/proc")
        .env("ARAPUCA_PID_NS", "1")
        .env("ARAPUCA_UNOTIFY_CONFIG", "file")
        .env("ARAPUCA_UNOTIFY_AUDIT_FD", fd.to_string());
    let _pin = pin_wrapper(&mut command, &exe);
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("UNIX_DENIED"));
    let events = std::fs::read_to_string(dir.path().join("audit")).unwrap();
    assert!(
        events.lines().any(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["type"] == "file_access"
        }),
        "no observed file-access notification: {events}"
    );
}

#[test]
fn enabled_policy_keeps_the_delegated_tcp_to_unix_bridge_functional() {
    if !Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--", "/bin/true"])
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!(
            "skipping: network namespace unavailable; enabled-policy bridge remains unverified"
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("echo.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let echo = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                        .unwrap();
                    let mut buf = [0; 7];
                    stream.read_exact(&mut buf).unwrap();
                    stream.write_all(&buf).unwrap();
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("{e}"),
            }
            assert!(
                std::time::Instant::now() < deadline,
                "bridge never connected"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    });
    let mut cfg = config();
    cfg.profile.use_netns = true;
    cfg.profile.seccomp_profile = arapuca::SeccompProfile::Baseline;
    cfg.profile.write_paths.push(dir.path().to_path_buf());
    cfg.network_proxy_socket = Some(path);
    let script = format!(
        "{SOCKET_PROBE}\ns=socket.create_connection(('127.0.0.1',18080),timeout=5); s.sendall(b'RELAYOK'); assert s.recv(7)==b'RELAYOK'"
    );
    let mut process = arapuca::platform::new()
        .unwrap()
        .launch(&cfg, "/usr/bin/python3", &["-c", &script])
        .unwrap();
    assert!(wait_bounded(&mut process).success());
    process.cleanup();
    echo.join().unwrap();
}

#[test]
#[cfg(target_env = "gnu")]
fn selfexec_constructor_keeps_the_delegated_bridge_functional() {
    use std::io::{Read, Write};
    if !Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--", "/bin/true"])
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("skipping: network namespace unavailable; selfexec bridge remains unverified");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("echo.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let echo = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                        .unwrap();
                    let mut buf = [0; 7];
                    stream.read_exact(&mut buf).unwrap();
                    stream.write_all(&buf).unwrap();
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("{e}"),
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    });
    let script = format!(
        "{SOCKET_PROBE}\ns=socket.create_connection(('127.0.0.1',18080),timeout=5); s.sendall(b'RELAYOK'); assert s.recv(7)==b'RELAYOK'"
    );
    let exe = std::env::current_exe().unwrap();
    let mut command = Command::new("unshare");
    command
        .args(["--user", "--map-root-user", "--net", "--"])
        .arg(&exe)
        .args(["--", "/usr/bin/python3", "-c", &script])
        .env("ARAPUCA_WRAPPER", "1")
        // Direct wrapper invocation: declare that no caller extra_fds cross.
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_DENY_UNIX_SOCKETS", "1")
        .env("ARAPUCA_ALLOW_EXEC", "1")
        .env("ARAPUCA_READ_PATHS", "/usr:/lib:/lib64:/bin:/etc")
        .env("ARAPUCA_WRITE_PATHS", dir.path())
        .env("ARAPUCA_SECCOMP_PROFILE", "baseline")
        .env("ARAPUCA_PROXY_BRIDGE", format!("18080:{}", path.display()));
    let _pin = pin_wrapper(&mut command, &exe);
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("UNIX_DENIED"));
    echo.join().unwrap();
}

#[test]
#[cfg(target_env = "gnu")]
fn bridge_role_filter_covers_constructor_threads() {
    // The selfexec twin of the functional bridge test, with a probe
    // thread spawned by the bridge image's own constructor: the
    // constructor-thread shape the role filters must cover. The
    // thread hammers unshare(0), which the bridge allowlist denies.
    // With TSYNC the first post-install probe kills the bridge
    // (KillProcess), and the relay never serves the target's
    // connection -- the run fails whether the kill lands before the
    // readiness handshake or after it. Without TSYNC the thread
    // runs unfiltered, the relay works, and the run succeeds -- so
    // this test fails on such a mutant, and the functional twin
    // above is the control.
    if !Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--", "/bin/true"])
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!(
            "skipping: network namespace unavailable; bridge TSYNC oracle remains unverified"
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("echo.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    // Detached on purpose: with TSYNC the bridge dies before the
    // target can connect, so this may echo nothing -- exit at the
    // deadline instead of panicking.
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                        .unwrap();
                    let mut buf = [0; 7];
                    if stream.read_exact(&mut buf).is_ok() {
                        let _ = stream.write_all(&buf);
                    }
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return,
            }
            if std::time::Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    });
    // The target relays through the bridge, so a bridge that died to
    // its probe thread (before or after the readiness handshake)
    // fails the target's connection: the kill cannot hide behind a
    // successful handshake.
    let script = format!(
        "{SOCKET_PROBE}\ns=socket.create_connection(('127.0.0.1',18080),timeout=5); s.sendall(b'RELAYOK'); assert s.recv(7)==b'RELAYOK'"
    );
    let exe = std::env::current_exe().unwrap();
    let mut command = Command::new("unshare");
    command
        .args(["--user", "--map-root-user", "--net", "--"])
        .arg(&exe)
        .args(["--", "/usr/bin/python3", "-c", &script])
        .env("ARAPUCA_WRAPPER", "1")
        // Direct wrapper invocation: declare that no caller extra_fds cross.
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_DENY_UNIX_SOCKETS", "1")
        .env("ARAPUCA_ALLOW_EXEC", "1")
        .env("ARAPUCA_READ_PATHS", "/usr:/lib:/lib64:/bin:/etc")
        .env("ARAPUCA_WRITE_PATHS", dir.path())
        .env("ARAPUCA_SECCOMP_PROFILE", "baseline")
        .env("ARAPUCA_PROXY_BRIDGE", format!("18080:{}", path.display()))
        .env("BRIDGE_ROLE_TSYNC_PROBE", "1");
    let _pin = pin_wrapper(&mut command, &exe);
    let out = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "the bridge must die to its probe thread's denied syscall: {stderr}"
    );
    assert!(
        stderr.contains("readiness signal failed") || stderr.contains("ConnectionRefusedError"),
        "the failure must be the dead bridge, not some other exit: {stderr}"
    );
}

#[test]
fn retained_sqpoll_ring_with_hidden_unix_socket_is_rejected() {
    use std::io::Read;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicU32, Ordering};
    // Stable io_uring_params UAPI: ten u32 fields then two 40-byte offsets.
    let mut params = [0u32; 30];
    params[2] = 2; // IORING_SETUP_SQPOLL
    params[4] = 30_000; // Keep the polling worker awake through the control.
    let raw = unsafe { libc::syscall(libc::SYS_io_uring_setup, 2u32, params.as_mut_ptr()) };
    if raw < 0 {
        let e = std::io::Error::last_os_error();
        assert!(
            matches!(
                e.raw_os_error(),
                Some(libc::EPERM | libc::ENOSYS | libc::EOPNOTSUPP)
            ),
            "{e}"
        );
        eprintln!(
            "skipping: SQPOLL setup unavailable ({e}); inherited-ring runtime control remains unverified"
        );
        return;
    }
    let ring = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    let (socket, mut peer) = UnixStream::pair().unwrap();
    let fixed_fd = socket.as_raw_fd();
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_io_uring_register,
                ring.as_raw_fd(),
                2u32,
                &fixed_fd,
                1u32,
            )
        },
        0
    );
    let message = b"RING_OK".to_vec();
    let buffer = libc::iovec {
        iov_base: message.as_ptr().cast_mut().cast(),
        iov_len: message.len(),
    };
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_io_uring_register,
                ring.as_raw_fd(),
                0u32,
                &buffer,
                1u32,
            )
        },
        0
    );
    drop(socket); // The registered endpoint is now invisible in /proc/self/fd.

    struct Mapping(*mut u8, usize);
    impl Drop for Mapping {
        fn drop(&mut self) {
            unsafe {
                libc::munmap(self.0.cast(), self.1);
            }
        }
    }
    fn map(fd: i32, len: usize, offset: libc::off_t) -> Mapping {
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                offset,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED);
        Mapping(ptr.cast(), len)
    }
    let sq_len = params[16] as usize + params[0] as usize * 4;
    let cq_len = params[25] as usize + params[1] as usize * 16;
    let sq = map(
        ring.as_raw_fd(),
        if params[5] & 1 != 0 {
            sq_len.max(cq_len)
        } else {
            sq_len
        },
        0,
    );
    let sqes = map(ring.as_raw_fd(), params[0] as usize * 64, 0x1000_0000);
    let cq = map(ring.as_raw_fd(), cq_len, 0x0800_0000);
    let flags = unsafe { &*sq.0.add(params[14] as usize).cast::<AtomicU32>() };
    if flags.load(Ordering::Acquire) & 1 != 0 {
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_io_uring_enter,
                    ring.as_raw_fd(),
                    0u32,
                    0u32,
                    2u32,
                    std::ptr::null::<u8>(),
                    0usize,
                )
            },
            0
        );
    }
    // WRITE_FIXED (opcode 5), IOSQE_FIXED_FILE (flag 1), fixed file index 0,
    // registered buffer index 0. Publish only after all SQE fields are ready.
    unsafe {
        std::ptr::write_bytes(sqes.0, 0, 64);
        *sqes.0 = 5;
        *sqes.0.add(1) = 1;
        std::ptr::write_unaligned(sqes.0.add(8).cast::<u64>(), u64::MAX);
        std::ptr::write_unaligned(sqes.0.add(16).cast::<u64>(), message.as_ptr() as u64);
        std::ptr::write_unaligned(sqes.0.add(24).cast::<u32>(), message.len() as u32);
        let tail = &*sq.0.add(params[11] as usize).cast::<AtomicU32>();
        let index = tail.load(Ordering::Relaxed);
        let mask = std::ptr::read_volatile(sq.0.add(params[12] as usize).cast::<u32>());
        std::ptr::write_volatile(
            sq.0.add(params[16] as usize)
                .cast::<u32>()
                .add((index & mask) as usize),
            0,
        );
        tail.store(index.wrapping_add(1), Ordering::Release);
    }
    peer.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut received = [0; 7];
    peer.read_exact(&mut received).unwrap_or_else(|e| {
        let tail = unsafe { &*cq.0.add(params[21] as usize).cast::<AtomicU32>() }.load(Ordering::Acquire);
        let result = unsafe { std::ptr::read_volatile(cq.0.add(params[25] as usize + 8).cast::<i32>()) };
        let sq_head = unsafe { &*sq.0.add(params[10] as usize).cast::<AtomicU32>() }.load(Ordering::Acquire);
        let sq_tail = unsafe { &*sq.0.add(params[11] as usize).cast::<AtomicU32>() }.load(Ordering::Acquire);
        panic!("SQPOLL control: {e}; CQ tail={tail}, result={result}, SQ head={sq_head}, tail={sq_tail}, flags={}, params={params:?}", flags.load(Ordering::Acquire));
    });
    assert_eq!(
        &received[..],
        message.as_slice(),
        "SQPOLL off-policy control did not perform socket I/O"
    );

    let dir = tempfile::tempdir().unwrap();
    let stdout = File::create(dir.path().join("stdout")).unwrap();
    let stderr = File::create(dir.path().join("stderr")).unwrap();
    let mut cfg = config();
    cfg.stdout = Some(stdout.as_raw_fd());
    cfg.stderr = Some(stderr.as_raw_fd());
    cfg.extra_fds = vec![ring.as_raw_fd()];
    for profile in [
        arapuca::SeccompProfile::Strict,
        arapuca::SeccompProfile::Baseline,
    ] {
        cfg.profile.seccomp_profile = profile;
        let mut process = arapuca::platform::new()
            .unwrap()
            .launch(&cfg, "/bin/echo", &["TARGET_EXECUTED"])
            .unwrap();
        assert!(!wait_bounded(&mut process).success());
        process.cleanup();
    }
    assert!(
        !std::fs::read_to_string(dir.path().join("stdout"))
            .unwrap()
            .contains("TARGET_EXECUTED")
    );
    assert!(
        std::fs::read_to_string(dir.path().join("stderr"))
            .unwrap()
            .contains("io_uring ring")
    );
}

#[test]
fn inherited_io_uring_ring_is_rejected_under_the_default_policy() {
    // The deny_unix_sockets gate is not what makes an inherited ring
    // dangerous: a live SQPOLL worker keeps consuming memory-published
    // queue entries with no syscall, so the blocked io_uring entry
    // points never engage, and the ring's registered files and buffers
    // retain launcher-side capabilities outside the descriptor
    // inventory. Without deny_unix_sockets the default tiers must
    // refuse the ring too. A payload that legitimately needs io_uring
    // under Baseline creates its own ring after confinement.
    // Stable io_uring_params UAPI: ten u32 fields then two 40-byte offsets.
    let mut params = [0u32; 30];
    let raw = unsafe { libc::syscall(libc::SYS_io_uring_setup, 2u32, params.as_mut_ptr()) };
    if raw < 0 {
        let e = std::io::Error::last_os_error();
        assert!(
            matches!(
                e.raw_os_error(),
                Some(libc::EPERM | libc::ENOSYS | libc::EOPNOTSUPP)
            ),
            "{e}"
        );
        eprintln!(
            "skipping: io_uring setup unavailable ({e}); default-policy gate remains unverified"
        );
        return;
    }
    let ring = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as i32) };

    let dir = tempfile::tempdir().unwrap();
    let stdout = File::create(dir.path().join("stdout")).unwrap();
    let stderr = File::create(dir.path().join("stderr")).unwrap();
    let mut cfg = config();
    // The DEFAULT policy shape: no deny_unix_sockets, both tiers.
    cfg.profile.deny_unix_sockets = false;
    cfg.stdout = Some(stdout.as_raw_fd());
    cfg.stderr = Some(stderr.as_raw_fd());
    cfg.extra_fds = vec![ring.as_raw_fd()];
    for profile in [
        arapuca::SeccompProfile::Strict,
        arapuca::SeccompProfile::Baseline,
    ] {
        cfg.profile.seccomp_profile = profile;
        let mut process = arapuca::platform::new()
            .unwrap()
            .launch(&cfg, "/bin/echo", &["TARGET_EXECUTED"])
            .unwrap();
        assert!(!wait_bounded(&mut process).success());
        process.cleanup();
    }
    assert!(
        !std::fs::read_to_string(dir.path().join("stdout"))
            .unwrap()
            .contains("TARGET_EXECUTED")
    );
    assert!(
        std::fs::read_to_string(dir.path().join("stderr"))
            .unwrap()
            .contains("io_uring ring"),
        "the refusal must name the retained ring"
    );
}

struct DiscardEvents;
impl arapuca::audit::AuditSink for DiscardEvents {
    fn emit(&self, _event: arapuca::audit::AuditEvent) {}
}

#[test]
fn wrapper_compatibility_fixture() {
    let Ok(kind) = std::env::var("UNIX_POLICY_WRAPPER_FIXTURE") else {
        return;
    };
    let dir = PathBuf::from(std::env::var_os("UNIX_POLICY_WRAPPER_DIR").unwrap());
    for audit in [false, true] {
        if kind == "advertises_without_enforcing" && audit {
            continue;
        }
        let stdout = File::create(dir.join("stdout")).unwrap();
        let stderr = File::create(dir.join("stderr")).unwrap();
        let mut cfg = config();
        cfg.stdout = Some(stdout.as_raw_fd());
        cfg.stderr = Some(stderr.as_raw_fd());
        if audit {
            cfg.audit_sink = Some(std::sync::Arc::new(DiscardEvents));
        }
        let result = arapuca::platform::new().unwrap().launch(
            &cfg,
            "/usr/bin/python3",
            &["-c", SOCKET_PROBE],
        );
        if kind == "legacy" {
            assert!(result.is_err());
            assert!(std::fs::read(dir.join("stdout")).unwrap().is_empty());
        } else {
            // A trusted wrapper that lies about enforcement defeats the
            // contract oracle: advertisement itself does not sandbox a task.
            let mut process = result.unwrap();
            assert!(!wait_bounded(&mut process).success());
            assert!(
                std::fs::read_to_string(dir.join("stderr"))
                    .unwrap()
                    .contains("Unix socket unexpectedly allowed")
            );
        }
    }
    println!("WRAPPER_CONTRACT_CHECKED");
}

#[test]
fn compatibility_gate_and_enforcement_oracle_cover_version_skew() {
    use std::os::unix::fs::PermissionsExt;
    for kind in ["legacy", "advertises_without_enforcing"] {
        // The wrapper-trust rules reject candidates under a
        // group/world-writable directory, and on Linux the system
        // temp dir is 1777: stage under the build directory.
        let dir = tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target"))
            .expect("fixture dir under target");
        let consumer = dir.path().join("consumer");
        std::fs::copy(std::env::current_exe().unwrap(), &consumer).unwrap();
        let wrapper = dir.path().join("arapuca");
        let response = if kind == "legacy" {
            "exit 1"
        } else {
            "printf 'arapuca unix-socket-denial-v1\\n'; exit 0"
        };
        std::fs::write(&wrapper, format!("#!/bin/sh\nif [ \"$1\" = --wrapper-capabilities ]; then {response}; fi\nshift\nexec \"$@\"\n")).unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut cmd = Command::new(&consumer);
        cmd.args(["--exact", "wrapper_compatibility_fixture", "--nocapture"])
            .env("UNIX_POLICY_WRAPPER_FIXTURE", kind)
            .env("UNIX_POLICY_WRAPPER_DIR", dir.path());
        // ETXTBSY: the exec can race the copy that just wrote
        // `consumer` -- same class as the supervisor binary-swap
        // race, which retries instead of panicking.
        let out = loop {
            match cmd.output() {
                Ok(out) => break out,
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) => panic!("run consumer: {e}"),
            }
        };
        assert!(
            out.status.success(),
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("WRAPPER_CONTRACT_CHECKED"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn no_unix_sockets_combines_with_connect_policy() {
    // The supervisor topology hands the wrapper one AF_UNIX
    // socketpair end (ARAPUCA_UNOTIFY_SP_FD) before the wrapper's
    // deny-unix-sockets validation runs; without the exemption for
    // that one descriptor, every launch with both flags failed. This
    // is the non-serde CLI form of the combination (the library-side
    // variant is the serde-gated test above).
    if !Command::new("unshare")
        .args(["--user", "--net", "--map-root-user", "--", "/bin/true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("skipping: user/PID namespaces unavailable");
        return;
    }
    let out = Command::new(binary())
        .args([
            "run",
            "--no-unix-sockets",
            "--deny-privileged-unix-sockets",
            "--seccomp",
            "baseline",
            "--",
        ])
        .arg("/bin/echo")
        .arg("COMBINATION_OK")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("COMBINATION_OK"),
        "--no-unix-sockets with the connect policy must launch: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn microvm_isolation_refused_by_process_backend() {
    // A profile tagged for the MicroVm backend must not silently run
    // as a host process through the generic platform launch path: the
    // effective UDS policy resolves MicroVm to the inert backend, so
    // allowing the process launch would drop the default policy.
    let mut cfg = config();
    cfg.profile.isolation = arapuca::Isolation::MicroVm(arapuca::MicroVmConfig {
        image: arapuca::ImageSource::Path(PathBuf::from("/unused")),
        cpus: 1,
        mem_mb: 128,
        write_files: vec![],
    });
    let sb = arapuca::platform::new().unwrap();
    let err = match sb.launch(&cfg, "/bin/true", &[]) {
        Ok(_) => panic!("MicroVm-tagged profile must not launch as a process"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("Isolation::Process"),
        "unexpected error: {err}"
    );
}

#[test]
fn direct_apply_rejects_explicit_deny_roots() {
    // Direct apply has no unotify supervisor, so an explicit deny
    // root cannot be enforced there. It must fail closed at
    // validation instead of being accepted and ignored.
    use std::ffi::CString;
    let p = arapuca::ffi::arapuca_profile_new();
    assert!(!p.is_null());
    unsafe {
        let root = CString::new("/tmp/must-not-connect").unwrap();
        arapuca::ffi::arapuca_profile_add_unix_socket_deny_root(p, root.as_ptr());
        assert_eq!(
            arapuca::ffi::arapuca_apply(p),
            -1,
            "direct apply must reject an explicit deny root it cannot enforce"
        );
        arapuca::ffi::arapuca_profile_free(p);
    }
}

#[test]
fn direct_apply_listener_flag_keeps_requested_tier() {
    // allow_network_listeners is a launch-topology downgrade: the
    // launcher creates the netns that makes Baseline safe. Direct
    // apply creates no namespace, so it must keep the requested
    // Strict tier rather than opening AF_INET.
    use std::ffi::CString;
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        unsafe {
            let p = arapuca::ffi::arapuca_profile_new();
            let strict = CString::new("strict").unwrap();
            assert_eq!(
                arapuca::ffi::arapuca_profile_set_seccomp(p, strict.as_ptr()),
                0
            );
            arapuca::ffi::arapuca_profile_set_network_listeners(p, true);
            assert_eq!(arapuca::ffi::arapuca_apply(p), 0);
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            libc::_exit(if fd < 0 && errno == libc::EPERM {
                42
            } else {
                1
            });
        }
    }
    let mut status = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status), "child did not exit normally");
    assert_eq!(
        libc::WEXITSTATUS(status),
        42,
        "direct apply with allow_network_listeners must keep Strict's AF_INET block"
    );
}

// ─── Loopback convergence (unified setup sequence) ────────────

/// A selfexec-shape launch with the listener capability granted must
/// bring the namespace's loopback up. The unified setup sequence runs
/// the same ARAPUCA_ALLOW_NETWORK_LISTENERS → loopback_up() step the
/// binary path runs; the trampoline used to leave loopback down
/// unless a bridge shape happened to raise it, so a listener grant
/// was unusable in exactly the launches that asked for it.
#[test]
#[cfg(all(target_os = "linux", target_env = "gnu", seccomp_supported))]
fn selfexec_listener_grant_brings_loopback_up() {
    if !Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--", "/bin/true"])
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("skipping: user/network namespaces unavailable");
        return;
    }
    if !Command::new("python3")
        .arg("-c")
        .arg("pass")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("skipping: requires python3");
        return;
    }
    // Note: /sys/class/net reflects the sysfs mount's (outer)
    // namespace, not the new one, so the probe measures usability
    // directly — a connect to 127.0.0.1 fails with ENETUNREACH while
    // loopback is down, bind alone would not.
    let probe = "import socket\n\
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n\
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
s.bind(('127.0.0.1', 0))\n\
s.listen(1)\n\
port = s.getsockname()[1]\n\
socket.create_connection(('127.0.0.1', port), timeout=5)\n\
print('LOOPBACK_UP_OK')\n";
    let exe = std::env::current_exe().unwrap();
    let mut command = Command::new("unshare");
    command
        .args(["--user", "--map-root-user", "--net", "--"])
        .arg(&exe)
        .args(["--", "/usr/bin/python3", "-c", probe])
        .env("ARAPUCA_WRAPPER", "1")
        // Direct wrapper invocation: declare that no caller extra_fds cross.
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_ALLOW_EXEC", "1")
        .env("ARAPUCA_READ_PATHS", "/usr:/lib:/lib64:/bin:/etc")
        .env("ARAPUCA_SECCOMP_PROFILE", "baseline")
        .env("ARAPUCA_ALLOW_NETWORK_LISTENERS", "1");
    let _pin = pin_wrapper(&mut command, &exe);
    let (status, stdout, stderr) = run_bounded(command, std::time::Duration::from_secs(30));
    assert!(
        status.map(|c| c == 0).unwrap_or(false),
        "listener-grant selfexec launch must raise loopback: \
         stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("LOOPBACK_UP_OK"), "{stdout}");
}

/// Negative control: without the listener grant, loopback stays down.
/// The bring-up is tied to the capability, not to the namespace.
#[test]
#[cfg(all(target_os = "linux", target_env = "gnu", seccomp_supported))]
fn selfexec_launch_without_listener_grant_keeps_loopback_down() {
    if !Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--", "/bin/true"])
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("skipping: user/network namespaces unavailable");
        return;
    }
    if !Command::new("python3")
        .arg("-c")
        .arg("pass")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("skipping: requires python3");
        return;
    }
    // Single-statement try/except arms: the Rust string line
    // continuation strips the next line's indentation, so the probe
    // cannot carry indented blocks.
    let probe = "import socket, errno\n\
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n\
s.bind(('127.0.0.1', 0)); s.listen(1)\n\
port = s.getsockname()[1]\n\
try: socket.create_connection(('127.0.0.1', port), timeout=5)\n\
except OSError as e: assert e.errno in (errno.ENETUNREACH, errno.ENETDOWN), e\n\
else: raise SystemExit('loopback unexpectedly usable')\n\
print('LOOPBACK_DOWN_OK')\n";
    let exe = std::env::current_exe().unwrap();
    let mut command = Command::new("unshare");
    command
        .args(["--user", "--map-root-user", "--net", "--"])
        .arg(&exe)
        .args(["--", "/usr/bin/python3", "-c", probe])
        .env("ARAPUCA_WRAPPER", "1")
        // Direct wrapper invocation: declare that no caller extra_fds cross.
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_ALLOW_EXEC", "1")
        .env("ARAPUCA_READ_PATHS", "/usr:/lib:/lib64:/bin:/etc")
        .env("ARAPUCA_SECCOMP_PROFILE", "baseline");
    let _pin = pin_wrapper(&mut command, &exe);
    let (status, stdout, stderr) = run_bounded(command, std::time::Duration::from_secs(30));
    assert!(
        status.map(|c| c == 0).unwrap_or(false),
        "no-grant selfexec launch must succeed: \
         stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("LOOPBACK_DOWN_OK"), "{stdout}");
}
