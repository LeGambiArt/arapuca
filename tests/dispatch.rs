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
