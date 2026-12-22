//! Integration tests for Landlock signal scoping (`Scope::Signal`):
//! with the scope active, a signal from inside the sandbox to a
//! process outside its Landlock domain must fail with EPERM.

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;

fn arapuca_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_arapuca"))
}

fn python3_available() -> bool {
    Command::new("python3")
        .arg("-c")
        .arg("pass")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn netns_available() -> bool {
    Command::new("unshare")
        .args(["--user", "--net", "--map-root-user", "--", "/bin/true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn run_target(extra_args: &[&str], script: &str, target_pid: u32) -> std::process::Output {
    let mut cmd = Command::new(arapuca_bin());
    cmd.args(["run"])
        .args(extra_args)
        .arg("--")
        .arg("/usr/bin/python3")
        .arg("-c")
        .arg(script)
        .arg(target_pid.to_string());
    cmd.output().unwrap()
}

/// The strict tier kills `memfd_create`, which libffi >= 3.5's
/// dlopen path issues when python imports ctypes: the probe dies
/// with SIGSYS before printing anything, and the test would fail
/// on hosts that are otherwise perfectly capable. Probe the exact
/// launch shape instead and skip the arm with a reason; Baseline
/// does not kill memfd_create, so its arm stays runnable there.
fn ctypes_import_survives(extra_args: &[&str]) -> bool {
    run_target(extra_args, "import ctypes", 0).status.success()
}

/// Strict (the default) locks signal scoping on; Baseline leaves it
/// off. The Baseline run is the discriminating control: without it,
/// a scope that never engaged would also "pass" the EPERM assertion.
#[test]
fn signal_scope_blocks_cross_domain_signal() {
    if !arapuca::landlock::signal_scope_supported() {
        eprintln!("skipping: Landlock ABI < 6 (no Scope::Signal)");
        return;
    }
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    let script = r#"
import os, sys
target = int(sys.argv[1])
try:
    os.kill(target, 0)
    print("KILL_OK")
except PermissionError:
    print("KILL_EPERM")
"#;
    // The test process is outside the sandbox's Landlock domain.
    let scoped = run_target(&[], script, std::process::id());
    let stdout = String::from_utf8_lossy(&scoped.stdout);
    assert!(
        scoped.status.success() && stdout.contains("KILL_EPERM"),
        "scoped run must deny the cross-domain signal: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&scoped.stderr)
    );

    let unscoped = run_target(&["--seccomp", "baseline"], script, std::process::id());
    let stdout = String::from_utf8_lossy(&unscoped.stdout);
    assert!(
        unscoped.status.success() && stdout.contains("KILL_OK"),
        "baseline control must allow the signal: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&unscoped.stderr)
    );
}

/// prlimit64 is the signal scope's blind side: Landlock hooks
/// kill/tgkill, not prlimit, and the kernel sends the signal itself.
/// The cross-process resource tier blocks it in BOTH seccomp tiers
/// (seccomp-only vectors, no Landlock dependency) whenever the
/// target shares the host PID namespace. The Baseline run is the
/// discriminating control: without it, a tier that never installed
/// the block would also "pass" the EPERM assertion.
#[test]
fn cross_process_prlimit_blocked_in_both_tiers() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    let script = r#"
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.prlimit64.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
target = int(sys.argv[1])
# RLIMIT_CPU = 0; read-only query (new = NULL) — the permission check
# is what is being probed, no limit is changed.
rc = libc.prlimit64(target, 0, None, None)
if rc == 0:
    print("PRLIMIT_OK")
else:
    e = ctypes.get_errno()
    print("PRLIMIT_EPERM" if e == 1 else f"PRLIMIT_ERR_{e}")
"#;
    if ctypes_import_survives(&[]) {
        let scoped = run_target(&[], script, std::process::id());
        let stdout = String::from_utf8_lossy(&scoped.stdout);
        assert!(
            scoped.status.success() && stdout.contains("PRLIMIT_EPERM"),
            "strict run must deny cross-process prlimit64: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&scoped.stderr)
        );
    } else {
        eprintln!(
            "skipping strict arm: python3's ctypes import dies under the \
             strict tier (libffi >= 3.5 memfd_create)"
        );
    }

    // Baseline (scope off) still installs the resource tier: the
    // kernel-sent-signal vector must be closed there too. Baseline
    // does not kill memfd_create, so this arm runs even where the
    // strict probe above skipped.
    if ctypes_import_survives(&["--seccomp", "baseline"]) {
        let baseline = run_target(&["--seccomp", "baseline"], script, std::process::id());
        let stdout = String::from_utf8_lossy(&baseline.stdout);
        assert!(
            baseline.status.success() && stdout.contains("PRLIMIT_EPERM"),
            "baseline run must deny cross-process prlimit64: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&baseline.stderr)
        );
    } else {
        eprintln!("skipping baseline arm: python3's ctypes import dies under the baseline tier");
    }

    // Inside a PID namespace the block is skipped, and both the
    // self-targeted form (pid 0) and child management (a forked
    // child's nonzero pid) must keep working — the child probe is
    // what discriminates the gate states: with the block wrongly
    // installed it would EPERM.
    let pidns_probe = netns_available() && ctypes_import_survives(&["--deny-network"]);
    if pidns_probe {
        let self_script = r#"
import ctypes, resource, os
libc = ctypes.CDLL(None, use_errno=True)
libc.prlimit64.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
rl = (ctypes.c_ulong * 2)(resource.RLIM_INFINITY, resource.RLIM_INFINITY)
# pid 0 = self-targeted setrlimit path: must stay legal everywhere.
rc = libc.prlimit64(0, 0, ctypes.cast(rl, ctypes.c_void_p), None)
print("SELF_PRLIMIT_OK" if rc == 0 else f"SELF_PRLIMIT_ERR_{ctypes.get_errno()}")
# Child management: fork a child and prlimit its (nonzero) pid.
pid = os.fork()
if pid == 0:
    import time
    time.sleep(30)
    os._exit(0)
rc = libc.prlimit64(pid, 0, ctypes.cast(rl, ctypes.c_void_p), None)
ok = rc == 0
errno = ctypes.get_errno()
os.kill(pid, 9)
os.waitpid(pid, 0)
print("CHILD_PRLIMIT_OK" if ok else f"CHILD_PRLIMIT_EPERM_{errno}")
"#;
        let pidns = run_target(&["--deny-network"], self_script, 0);
        let stdout = String::from_utf8_lossy(&pidns.stdout);
        assert!(
            pidns.status.success()
                && stdout.contains("SELF_PRLIMIT_OK")
                && stdout.contains("CHILD_PRLIMIT_OK"),
            "pidns run must keep self and child prlimit64 legal: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&pidns.stderr)
        );
    } else if netns_available() {
        eprintln!(
            "skipping pidns arm: python3's ctypes import dies under the \
             strict tier (libffi >= 3.5 memfd_create)"
        );
    } else {
        eprintln!("skipping pidns arm: requires user/net namespaces");
    }
}
