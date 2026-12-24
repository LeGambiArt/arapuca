//! CLI dispatch hardening tests.
//!
//! Verifies that unrecognized arguments at args[1] are rejected
//! before reaching the internal wrapper path. These tests are
//! platform-independent — the dispatch guard runs before any
//! OS-specific sandbox code.

#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

fn arapuca_bin() -> PathBuf {
    // Compile-time location of the binary built by this package:
    // robust to cargo's test-binary layout (deps/ vs build/out/),
    // which differs across cargo versions.
    PathBuf::from(env!("CARGO_BIN_EXE_arapuca"))
}

/// Pin `path` the way the launcher does — dup'ed to the reserved
/// range at 64 or above — and hand the descriptor to a direct
/// wrapper invocation. The returned OwnedFd must stay alive until
/// the command finishes; dropping it would close the descriptor
/// before the child inherits it.
#[cfg(target_os = "linux")]
fn pin_wrapper(cmd: &mut Command, path: &Path) -> std::os::fd::OwnedFd {
    let file = std::fs::File::open(path).unwrap();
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

// ─── Security property tests ──────────────────────────────────
//
// These verify the command did NOT execute — not just the exit code.

#[test]
fn reported_bypass_does_not_execute() {
    let dir = tempfile::Builder::new()
        .prefix("arapuca-bypass-")
        .tempdir()
        .unwrap();
    let victim = dir.path().join("victim-file");
    std::fs::write(&victim, "must survive").unwrap();

    let _status = Command::new(arapuca_bin())
        .args(["-h", "run", "--", "/bin/rm"])
        .arg(&victim)
        .output()
        .unwrap();

    assert!(
        victim.exists(),
        "file must not be deleted — the reported bypass vector must be blocked"
    );
}

#[test]
fn unknown_flag_does_not_execute() {
    let dir = tempfile::Builder::new()
        .prefix("arapuca-bypass-")
        .tempdir()
        .unwrap();
    let marker = dir.path().join("should-not-exist");

    let _status = Command::new(arapuca_bin())
        .args(["--bogus", "run", "--", "/bin/touch"])
        .arg(&marker)
        .output()
        .unwrap();

    assert!(
        !marker.exists(),
        "command must not execute with unknown flag at args[1]"
    );
}

// ─── Dispatch rejection tests ─────────────────────────────────

#[test]
fn flag_h_before_subcommand_rejected() {
    let output = Command::new(arapuca_bin())
        .args(["-h", "run", "--", "/bin/true"])
        .output()
        .unwrap();
    // -h shows help (exit 0) but does NOT execute the command.
    // The security property test above verifies no execution.
    assert!(output.status.success(), "-h should show help and exit 0");
}

#[test]
fn bogus_flag_rejected() {
    let output = Command::new(arapuca_bin())
        .args(["--bogus", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown flag"),
        "should say unknown flag: {stderr}"
    );
}

#[test]
fn deny_network_with_allow_network_listeners_rejected() {
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--deny-network",
            "--allow-network-listeners",
            "--",
            "/bin/true",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(125));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--deny-network and --allow-network-listeners are mutually exclusive"),
        "should reject combination, got: {stderr}"
    );
}

#[test]
fn allow_xpc_cannot_swallow_a_flag_as_service_name() {
    // Regression: `--allow-xpc --deny-network ...` used to consume
    // `--deny-network` as the service name, skipping the mutual-exclusion
    // check and running with network denial off.
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--allow-xpc",
            "--deny-network",
            "--allow-network-listeners",
            "--",
            "/bin/true",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(125));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("looks like a flag"),
        "should reject flag-as-service-name: {stderr}"
    );
}

#[test]
fn unknown_subcommand_rejected() {
    let output = Command::new(arapuca_bin())
        .args(["foo", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown subcommand"),
        "should say unknown subcommand: {stderr}"
    );
}

#[test]
fn empty_string_arg1_rejected() {
    let output = Command::new(arapuca_bin())
        .args(["", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn flag_before_subcommand_rejected() {
    let output = Command::new(arapuca_bin())
        .args(["-v", "/tmp", "run", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

// ─── Help and version ─────────────────────────────────────────

#[test]
fn help_short_flag() {
    let output = Command::new(arapuca_bin()).args(["-h"]).output().unwrap();
    assert!(output.status.success(), "-h should exit 0");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("usage:"), "should print usage: {stderr}");
}

#[test]
fn help_long_flag() {
    let output = Command::new(arapuca_bin())
        .args(["--help"])
        .output()
        .unwrap();
    assert!(output.status.success(), "--help should exit 0");
}

#[test]
fn run_help_lists_xpc_service_flag() {
    let output = Command::new(arapuca_bin()).args(["run"]).output().unwrap();
    let help = String::from_utf8_lossy(&output.stderr);
    assert!(
        help.contains("--allow-xpc"),
        "missing XPC service flag: {help}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn xpc_service_flag_launches_with_seatbelt() {
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--allow-xpc",
            "mul-xpc (Apple)_OpenStep",
            "--",
            "/usr/bin/true",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "XPC service capability should launch successfully: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn version_short_flag() {
    let output = Command::new(arapuca_bin()).args(["-V"]).output().unwrap();
    assert!(output.status.success(), "-V should exit 0");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("arapuca"), "should print version: {stderr}");
}

#[test]
fn version_long_flag() {
    let output = Command::new(arapuca_bin())
        .args(["--version"])
        .output()
        .unwrap();
    assert!(output.status.success(), "--version should exit 0");
}

// ─── Edge cases ───────────────────────────────────────────────

#[test]
fn no_args_shows_usage() {
    let output = Command::new(arapuca_bin()).output().unwrap();
    assert!(!output.status.success(), "no args should exit non-zero");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("usage:"), "should print usage: {stderr}");
}

#[test]
fn separator_only_no_command() {
    let output = Command::new(arapuca_bin()).args(["--"]).output().unwrap();
    assert!(
        !output.status.success(),
        "-- with no command should exit non-zero"
    );
}

// ─── Wrapper sentinel tests ──────────────────────────────────

#[test]
fn wrapper_without_sentinel_does_not_execute() {
    let dir = tempfile::Builder::new()
        .prefix("arapuca-wrapper-")
        .tempdir()
        .unwrap();
    let marker = dir.path().join("should-not-exist");

    let _status = Command::new(arapuca_bin())
        .args(["--", "/bin/touch"])
        .arg(&marker)
        .output()
        .unwrap();

    assert!(
        !marker.exists(),
        "wrapper path without ARAPUCA_WRAPPER must not execute"
    );
}

#[test]
fn wrapper_without_sentinel_exits_nonzero() {
    let output = Command::new(arapuca_bin())
        .args(["--", "/bin/true"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "wrapper without sentinel should exit non-zero"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ARAPUCA_WRAPPER"),
        "should mention ARAPUCA_WRAPPER: {stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn wrapper_with_sentinel_and_paths_succeeds() {
    let mut command = Command::new(arapuca_bin());
    command
        .args(["--", "/bin/true"])
        .env("ARAPUCA_WRAPPER", "1")
        // Direct wrapper invocation: declare that no caller extra_fds cross.
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_READ_PATHS", "/usr:/lib:/lib64:/bin")
        .env("ARAPUCA_WRITE_PATHS", "/tmp");
    let _pin = pin_wrapper(&mut command, &arapuca_bin());
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "wrapper with sentinel + paths should succeed"
    );
}

#[cfg(all(unix, seccomp_supported))]
#[test]
fn wrapper_with_sp_fd_but_no_config_fails_closed() {
    // The reverse of the missing-supervisor gate: a socketpair end
    // with no unotify feature configured is a launcher/wrapper
    // mismatch and must fail at startup with the policy-shape code,
    // not run under a supervisor that would kill it at the deadline.
    let mut sv = [0i32; 2];
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) },
        0
    );
    let sp_fd = sv[1];
    let mut command = Command::new(arapuca_bin());
    command
        .args(["--", "/bin/true"])
        .env("ARAPUCA_WRAPPER", "1")
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_READ_PATHS", "/usr:/lib:/lib64:/bin")
        .env("ARAPUCA_WRITE_PATHS", "/tmp")
        .env("ARAPUCA_UNOTIFY_SP_FD", sp_fd.to_string());
    let _pin = pin_wrapper(&mut command, &arapuca_bin());
    // The wrapper validates the fd as a socketpair end, so the
    // descriptor must reach it (the socketpair was created without
    // CLOEXEC).
    let output = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(125),
        "sp-without-config must fail with the policy-shape code: {stderr}"
    );
    assert!(
        stderr.contains("ARAPUCA_UNOTIFY_SP_FD") && stderr.contains("launcher/wrapper mismatch"),
        "the rejection must name the variable and the mismatch: {stderr}"
    );
    // SAFETY: both ends belong to this test.
    unsafe {
        libc::close(sv[0]);
        libc::close(sv[1]);
    }
}

// ─── Supervisor mode sentinel ────────────────────────────────────

#[test]
fn supervisor_mode_without_sentinel_rejected() {
    let output = Command::new(arapuca_bin())
        .args(["--supervisor", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "supervisor mode without the sentinel must not run"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ARAPUCA_SUPERVISOR"),
        "error must name the sentinel: {stderr}"
    );
}

#[test]
fn supervisor_mode_with_sentinel_missing_command_rejected() {
    let output = Command::new(arapuca_bin())
        .env("ARAPUCA_SUPERVISOR", "1")
        .arg("--supervisor")
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "supervisor mode without a command must fail closed"
    );
}

#[test]
fn supervisor_mode_with_sentinel_missing_wrapper_fd_rejected() {
    // A forged/incorrect invocation passes the sentinel but lacks
    // the launcher's fd plumbing: it must fail closed, not fall
    // through to anything.
    let output = Command::new(arapuca_bin())
        .env("ARAPUCA_SUPERVISOR", "1")
        .args(["--supervisor", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "supervisor mode without ARAPUCA_WRAPPER_EXEC_FD must fail closed"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ARAPUCA_WRAPPER_EXEC_FD") || stderr.contains("supervisor"),
        "error must name the failure: {stderr}"
    );
}

#[test]
fn supervisor_marker_is_not_a_user_subcommand() {
    // "supervisor" without the internal marker must be rejected by
    // the dispatch guard like any unknown subcommand — the mode is
    // not user-facing.
    let output = Command::new(arapuca_bin())
        .arg("supervisor")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown subcommand"),
        "must read as an unknown subcommand: {stderr}"
    );
}

// ─── Internal roles (bridge / connect proxy) ─────────────────────
//
// The internal-role markers sit at a CALLER-CHOSEN argv position
// (right after "--"), so the gate is conjunctive: marker AND env
// sentinel. These tests pin both directions of the conjunction plus
// the fail-closed fd contract.

#[cfg(target_os = "linux")]
fn pass_fd(cmd: &mut Command, fd: std::os::fd::RawFd, name: &str) {
    // The descriptor must survive the exec with its number intact.
    cmd.env(name, fd.to_string());
    // SAFETY: pre_exec runs between fork and exec; fcntl on a valid
    // descriptor is async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(target_os = "linux")]
#[test]
fn internal_bridge_marker_without_sentinel_runs_the_wrapper_path() {
    // The marker without the sentinel is a TARGET named
    // "--internal-bridge": the wrapper path owns it. The observable
    // discriminator is which contract error appears -- the wrapper's
    // launcher-contract error, never the role's.
    let output = Command::new(arapuca_bin())
        .args(["--", "--internal-bridge"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("bridge role:"),
        "the role must not run without the sentinel: {stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn internal_bridge_sentinel_without_marker_is_inert() {
    // The launcher never sets the sentinels for a target launch, but
    // an embedder's environment might carry one: the sentinel alone
    // must not change a normal wrapper invocation's behavior.
    let plain = Command::new(arapuca_bin())
        .args(["--", "/nonexistent-target-xyz"])
        .output()
        .unwrap();
    let with_sentinel = Command::new(arapuca_bin())
        .env("ARAPUCA_INTERNAL_BRIDGE", "1")
        .env("ARAPUCA_INTERNAL_CONNECT_PROXY", "1")
        .args(["--", "/nonexistent-target-xyz"])
        .output()
        .unwrap();
    assert_eq!(plain.status.code(), with_sentinel.status.code());
    assert_eq!(
        String::from_utf8_lossy(&plain.stderr),
        String::from_utf8_lossy(&with_sentinel.stderr),
        "the sentinel must be inert without the marker"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn internal_bridge_with_sentinel_missing_contract_fails_closed() {
    // Sentinel + marker dispatches the role; a missing descriptor
    // contract must fail closed with the variable named, never fall
    // through to running a target.
    let output = Command::new(arapuca_bin())
        .env("ARAPUCA_INTERNAL_BRIDGE", "1")
        .env(
            "ARAPUCA_INTERNAL_PARENT_PID",
            std::process::id().to_string(),
        )
        .args(["--", "--internal-bridge", "/nonexistent-uds"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ARAPUCA_INTERNAL_READY_FD"),
        "the missing contract variable must be named: {stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn internal_bridge_without_parent_pid_fails_closed() {
    // The parent-pid variable is mandatory: without it the role
    // cannot even express the orphan check.
    let output = Command::new(arapuca_bin())
        .env("ARAPUCA_INTERNAL_BRIDGE", "1")
        .args(["--", "--internal-bridge", "/nonexistent-uds"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[cfg(target_os = "linux")]
#[test]
fn internal_connect_proxy_with_sentinel_rejects_bad_host_payload() {
    // The host payload is same-uid forgeable; the strict re-parse
    // must reject what the entry points would have rejected.
    let output = Command::new(arapuca_bin())
        .env("ARAPUCA_INTERNAL_CONNECT_PROXY", "1")
        .env(
            "ARAPUCA_INTERNAL_PARENT_PID",
            std::process::id().to_string(),
        )
        .args(["--", "--internal-connect-proxy", "bad host name:443"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("allowed-host") || stderr.contains("invalid"),
        "the bad host must be named: {stderr}"
    );
}

#[cfg(all(target_os = "linux", seccomp_supported))]
#[test]
fn internal_bridge_role_relays_end_to_end() {
    // Full-contract smoke: a real bound TCP listener and UDS echo
    // server handed through the dispatch must produce a working
    // relay -- the same body the exec'ing fork children will use.
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let uds_path = dir.path().join("echo.sock");
    let uds = UnixListener::bind(&uds_path).unwrap();
    let echo = std::thread::spawn(move || {
        for conn in uds.incoming() {
            let Ok(mut conn) = conn else { break };
            let mut buf = [0u8; 512];
            loop {
                match conn.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if conn.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut ready_fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(ready_fds.as_mut_ptr()) }, 0);

    let mut cmd = Command::new(arapuca_bin());
    cmd.env("ARAPUCA_INTERNAL_BRIDGE", "1")
        .env(
            "ARAPUCA_INTERNAL_PARENT_PID",
            std::process::id().to_string(),
        )
        .args(["--", "--internal-bridge"])
        .arg(&uds_path);
    pass_fd(&mut cmd, ready_fds[1], "ARAPUCA_INTERNAL_READY_FD");
    pass_fd(
        &mut cmd,
        listener.as_raw_fd(),
        "ARAPUCA_INTERNAL_LISTENER_FD",
    );
    let mut child = cmd.spawn().unwrap();

    // Close the parent's write end BEFORE reading: the child holds
    // its own copy, so this end is dead weight, and keeping it open
    // would defeat EOF -- a child that dies or wedges before writing
    // readiness would block read_exact forever (a multi-hour CI
    // stall instead of a failure).
    // SAFETY: the descriptor is the parent's own pipe end.
    unsafe { libc::close(ready_fds[1]) };

    // Readiness byte first, then the relay round-trip. A pre-
    // readiness child exit surfaces here as an EOF error from
    // read_exact, failing the test.
    let mut byte = [0u8; 1];
    {
        use std::io::Read as _;
        let mut ready = unsafe { std::fs::File::from_raw_fd(ready_fds[0]) };
        ready.read_exact(&mut byte).expect("readiness byte");
        if byte[0] != 1 {
            let _ = child.kill();
            let _ = child.wait();
            panic!("unexpected readiness byte: {}", byte[0]);
        }
    }

    let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    client.write_all(b"hello internal role").unwrap();
    let mut echoed = [0u8; 32];
    let n = client.read(&mut echoed).unwrap_or(0);
    let _ = child.kill();
    let _ = child.wait();
    drop(listener);
    // The echo thread loops on incoming() until the process exits;
    // tests/bridge.rs leaks its helper the same way.
    drop(echo);
    assert_eq!(&echoed[..n], b"hello internal role");
}
