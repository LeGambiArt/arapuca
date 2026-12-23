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
