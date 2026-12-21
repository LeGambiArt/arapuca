//! Integration tests for SysV IPC isolation (`use_ipcns`): without
//! an IPC namespace, a sandboxed process can `shmat` by ID onto any
//! segment owned by the same uid — X11 MIT-SHM buffers included.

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

/// The probe: shmat onto a host-created segment by ID. Inside a new
/// IPC namespace the ID does not resolve, so the attach fails.
const PROBE: &str = r#"
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
libc.shmat.restype = ctypes.c_void_p
shmid = int(sys.argv[1])
ctypes.set_errno(0)
addr = libc.shmat(shmid, None, 0)
if addr == ctypes.c_void_p(-1).value:
    print("SHMAT_FAIL", ctypes.get_errno())
else:
    print("SHMAT_OK")
"#;

fn run(args: &[&str], shmid: i32) -> std::process::Output {
    let mut cmd = Command::new(arapuca_bin());
    cmd.args(["run"])
        .args(args)
        .arg("--")
        .args(["/usr/bin/python3", "-c", PROBE])
        .arg(shmid.to_string());
    cmd.output().unwrap()
}

/// The strict tier kills `memfd_create`, which libffi >= 3.5's
/// dlopen path issues when python imports ctypes: the probe dies
/// with SIGSYS before printing anything, and the test would fail
/// on hosts that are otherwise perfectly capable. Probe the exact
/// launch shape instead and skip the arm with a reason; the
/// baseline tier does not kill memfd_create, so its arm stays
/// runnable there.
fn ctypes_import_survives(args: &[&str]) -> bool {
    let mut cmd = Command::new(arapuca_bin());
    cmd.args(["run"])
        .args(args)
        .arg("--")
        .args(["/usr/bin/python3", "-c", "import ctypes"]);
    cmd.output().unwrap().status.success()
}

#[test]
fn sysv_shm_isolated_in_namespace_launch() {
    if !python3_available() || !netns_available() {
        eprintln!("skipping: requires python3 and user/net namespaces");
        return;
    }

    // Host segment created by the test process (same uid as the
    // sandbox target — exactly the scenario being closed).
    let shmid = unsafe { libc::shmget(libc::IPC_PRIVATE, 4096, libc::IPC_CREAT | 0o600) };
    assert!(shmid >= 0, "shmget in the test process failed");

    let out = run(&["--deny-network", "--seccomp", "baseline"], shmid);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("SHMAT_FAIL"),
        "shmat onto a host segment must fail inside the IPC namespace: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Control: a plain launch (no namespace machinery active) keeps
    // host SysV IPC, proving the failure is the namespace and not
    // the probe.
    let out = run(&["--seccomp", "baseline"], shmid);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("SHMAT_OK"),
        "plain-launch control must reach the host segment: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    unsafe { libc::shmctl(shmid, libc::IPC_RMID, std::ptr::null_mut()) };
}

/// In-sandbox SysV probe: create a segment INSIDE the sandbox and
/// attach it — the legitimate in-namespace use that must keep
/// working when the launch shape isolates the IPC namespace.
const IN_SANDBOX_PROBE: &str = r#"
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
libc.shmat.restype = ctypes.c_void_p
libc.shmctl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
shmid = libc.shmget(0, 4096, 512 | 0o600)  # IPC_PRIVATE=0, IPC_CREAT=512
if shmid < 0:
    print("IN_SANDBOX_SHMGET_FAIL", ctypes.get_errno())
else:
    addr = libc.shmat(shmid, None, 0)
    if addr == ctypes.c_void_p(-1).value:
        print("IN_SANDBOX_SHMAT_FAIL", ctypes.get_errno())
    else:
        libc.shmctl(shmid, 0, None)  # IPC_RMID=0
        print("IN_SANDBOX_OK")
"#;

#[test]
fn sysv_shm_blocked_in_plain_strict_launches() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }

    let shmid = unsafe { libc::shmget(libc::IPC_PRIVATE, 4096, libc::IPC_CREAT | 0o600) };
    assert!(shmid >= 0, "shmget in the test process failed");

    // Plain strict launch (default flags): the seccomp tier EPERMs
    // shmat onto the host segment — the cross-boundary read/write
    // channel is closed without any namespace machinery.
    if ctypes_import_survives(&[]) {
        let out = run(&[], shmid);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("SHMAT_FAIL 1"),
            "strict plain launch must EPERM cross-boundary shmat: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    } else {
        eprintln!(
            "skipping strict arm: python3's ctypes import dies under the \
             strict tier (libffi >= 3.5 memfd_create)"
        );
    }

    // Baseline keeps SysV IPC (trusted-but-isolated tier).
    if ctypes_import_survives(&["--seccomp", "baseline"]) {
        let out = run(&["--seccomp", "baseline"], shmid);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("SHMAT_OK"),
            "baseline plain launch must keep host SysV IPC: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    } else {
        eprintln!("skipping baseline arm: python3's ctypes import dies under the baseline tier");
    }

    // Namespace launch under strict: the block is skipped there, so
    // in-sandbox SysV (own segment, own attach) keeps working. Only
    // this arm needs the user/net namespace machinery.
    let pidns_probe = netns_available() && ctypes_import_survives(&["--deny-network"]);
    if pidns_probe {
        let mut cmd = Command::new(arapuca_bin());
        let out = cmd
            .args(["run", "--deny-network"])
            .arg("--")
            .args(["/usr/bin/python3", "-c", IN_SANDBOX_PROBE])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("IN_SANDBOX_OK"),
            "in-namespace strict launch must keep in-sandbox SysV: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    } else if netns_available() {
        eprintln!(
            "skipping in-namespace arm: python3's ctypes import dies under \
             the strict tier (libffi >= 3.5 memfd_create)"
        );
    } else {
        eprintln!("skipping in-namespace arm: requires user/net namespaces");
    }

    unsafe { libc::shmctl(shmid, libc::IPC_RMID, std::ptr::null_mut()) };
}
