//! Integration tests for the supervisor-as-parent topology.
//!
//! The unotify supervisor is spawned by the launcher as the target's
//! parent (instead of the legacy child topology). These tests cover
//! the topology's acceptance criteria: terminal signal routing, the
//! supervisor death chain (PDEATHSIG), the setsid semantics of the
//! group-leader design, the pidns handover, signaling through the
//! pid-report, fd hygiene, executable pinning across both execs, and
//! the cgroup sync byte consumed by the supervisor before its fork.
//!
//! Tests that need the supervisor force it with
//! `--deny-privileged-unix-sockets`: the policy fails closed without
//! one, so a successful run proves the supervisor was present. This
//! is independent of the optional serde feature, which gates only
//! the audit-driven spawn path.
//!
//! The supervisor needs Yama ptrace: plain runs at scope 0/1, netns
//! runs at scopes 0-2. Scope 3 denies everything unconditionally —
//! those tests skip until the host reboots (Yama's sysctl latches
//! one-way upward).

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn arapuca_bin() -> PathBuf {
    // Compile-time location of the binary built by this package:
    // robust to cargo's test-binary layout (deps/ vs build/out/),
    // which differs across cargo versions.
    PathBuf::from(env!("CARGO_BIN_EXE_arapuca"))
}

fn yama_scope() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// The plain-run supervisor inspects its child, which Yama permits at
/// scopes 0/1. At scope 2 the capless prober is denied; at 3 so is
/// everything else.
fn plain_supervisor_available() -> bool {
    yama_scope() <= 1
}

fn netns_root_available() -> bool {
    Command::new("unshare")
        .args(["--user", "--net", "--map-root-user", "--", "/bin/true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Inside a user namespace the supervisor holds capabilities, so it
/// can inspect its child at Yama scopes 0-2. Only scope 3 denies.
fn netns_supervisor_available() -> bool {
    netns_root_available() && yama_scope() < 3
}

fn python3_available() -> bool {
    Command::new("python3")
        .arg("-c")
        .arg("pass")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn cgroup_available() -> bool {
    Command::new(arapuca_bin())
        .args(["run", "--memory", "256", "--", "/bin/true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// A launched run whose stdout and stderr are captured by reader
/// threads, so the test can react to markers while it runs.
struct SpawnedRun {
    child: std::process::Child,
    output: Arc<Mutex<String>>,
}

impl SpawnedRun {
    fn spawn(mut cmd: Command) -> Self {
        cmd.stdin(Stdio::null());
        let mut child = loop {
            match cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
                Ok(c) => break c,
                // ETXTBSY: the binary-swap race replaced the binary
                // under this exec — same class as the decoy "run"
                // log-line case, retry instead of panicking.
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("spawn arapuca: {e}"),
            }
        };
        let output = Arc::new(Mutex::new(String::new()));
        let mut streams: Vec<Box<dyn Read + Send>> = Vec::new();
        if let Some(s) = child.stdout.take() {
            streams.push(Box::new(s));
        }
        if let Some(s) = child.stderr.take() {
            streams.push(Box::new(s));
        }
        for mut stream in streams {
            let output = Arc::clone(&output);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => output
                            .lock()
                            .unwrap()
                            .push_str(&String::from_utf8_lossy(&buf[..n])),
                    }
                }
            });
        }
        Self { child, output }
    }

    /// Wait until the combined output contains `marker`.
    fn wait_for(&mut self, marker: &str, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.output.lock().unwrap().contains(marker) {
                return true;
            }
            if let Ok(Some(_)) = self.child.try_wait() {
                return self.output.lock().unwrap().contains(marker);
            }
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Wait for exit with a deadline: a regression that hangs must
    /// fail the test, not block the suite.
    fn wait(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Some(status);
            }
            if Instant::now() > deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn output(&self) -> String {
        self.output.lock().unwrap().clone()
    }
}

/// PIDs whose parent is `pid`, by scanning /proc (the optional
/// /proc/<pid>/task/*/children file is not universal).
fn children_of(pid: u32) -> Vec<i32> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(status) = std::fs::read_to_string(format!("/proc/{name}/status")) else {
            continue;
        };
        let in_cgroup = status.lines().any(|l| {
            l.strip_prefix("PPid:")
                .and_then(|v| v.trim().parse::<u32>().ok())
                .is_some_and(|ppid| ppid == pid)
        });
        if in_cgroup {
            if let Ok(n) = name.parse::<i32>() {
                out.push(n);
            }
        }
    }
    out
}

/// Whether `pid` is a live (running or sleeping) process.
///
/// A zombie still has a /proc entry: it has exited but nothing has
/// reaped it yet. That is the state a killed target sits in when its
/// parent died before it (the supervisor is gone, and a container's
/// PID 1 may not reap orphans), so a plain /proc existence check
/// counts a dead process as alive and the test times out on slow
/// reapers.
fn pid_alive(pid: i32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    // Field 3 (state) follows the parenthesised comm, which may itself
    // contain spaces or parentheses: split after the last ')'.
    let Some(after) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
        return false;
    };
    !matches!(after.split_whitespace().next(), Some("Z") | Some("X"))
}

fn open_ptty() -> (std::fs::File, std::fs::File) {
    let mut master: i32 = 0;
    let mut slave: i32 = 0;
    // SAFETY: openpty with valid out-pointers; null name/termios.
    let ret = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(ret, 0, "openpty");
    // SAFETY: on success both descriptors are valid and owned.
    unsafe {
        (
            std::fs::File::from_raw_fd(master),
            std::fs::File::from_raw_fd(slave),
        )
    }
}

// ─── Terminal signals (tty Ctrl-C) ────────────────────────────

/// Read the master side into `output` until EOF, and return a writer
/// handle to it.
fn spawn_master_reader(master: std::fs::File) -> (std::fs::File, Arc<Mutex<String>>) {
    let writer = master.try_clone().expect("clone pty master");
    let output = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&output);
    std::thread::spawn(move || {
        let mut master = master;
        let mut buf = [0u8; 4096];
        loop {
            match master.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => sink
                    .lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&buf[..n])),
            }
        }
    });
    (writer, output)
}

fn run_tty_target(script: &str) -> (std::process::Child, Arc<Mutex<String>>, std::fs::File) {
    let (master, slave) = open_ptty();
    let mut cmd = Command::new(arapuca_bin());
    cmd.args([
        "run",
        "-t",
        "--seccomp",
        "baseline",
        "--deny-privileged-unix-sockets",
        "--",
    ])
    .arg("/bin/sh")
    .arg("-c")
    .arg(script);
    cmd.stdin(Stdio::from(slave.try_clone().expect("clone slave")));
    cmd.stdout(Stdio::from(slave.try_clone().expect("clone slave")));
    cmd.stderr(Stdio::from(slave));
    let child = cmd.spawn().expect("spawn arapuca -t");
    let (writer, output) = spawn_master_reader(master);
    (child, output, writer)
}

#[test]
fn tty_ctrl_c_default_disposition_kills_target() {
    // The wrapper's process group is the terminal's foreground group:
    // Ctrl-C must kill a default-disposition target with SIGINT. The
    // supervisor sits outside that group — if the signal leaked to it,
    // the wrapper would die by PDEATHSIG (exit 137) instead.
    if !plain_supervisor_available() {
        eprintln!(
            "skipping: yama ptrace_scope={} denies the plain-run supervisor",
            yama_scope()
        );
        return;
    }
    let (mut child, output, mut writer) = run_tty_target("echo READY; sleep 30");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !output.lock().unwrap().contains("READY") && Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => {
                panic!(
                    "target exited before Ctrl-C: {status}\n{}",
                    output.lock().unwrap()
                )
            }
            _ => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    assert!(
        output.lock().unwrap().contains("READY"),
        "target never became ready: {}",
        output.lock().unwrap()
    );

    writer.write_all(b"\x03").expect("send Ctrl-C");

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            _ => {
                assert!(
                    Instant::now() < deadline,
                    "target did not die on terminal SIGINT: {}",
                    output.lock().unwrap()
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };
    let code = status.code().unwrap_or(0);
    assert_eq!(
        code,
        130,
        "default-disposition target must die from SIGINT (130), got {code}\n{}",
        output.lock().unwrap()
    );
    let _ = child.wait();
}

#[test]
fn tty_ctrl_c_catching_target_supervisor_survives() {
    // A SIGINT-catching target handles the signal and exits with its
    // own code; the run must propagate that code. A supervisor hit by
    // the terminal signal would cascade a PDEATHSIG SIGKILL (137) and
    // swallow the target's exit path.
    if !plain_supervisor_available() {
        eprintln!(
            "skipping: yama ptrace_scope={} denies the plain-run supervisor",
            yama_scope()
        );
        return;
    }
    let (mut child, output, mut writer) =
        run_tty_target(r#"echo READY; trap 'echo HANDLED; exit 42' INT; sleep 30"#);

    let deadline = Instant::now() + Duration::from_secs(30);
    while !output.lock().unwrap().contains("READY") && Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => {
                panic!(
                    "target exited before Ctrl-C: {status}\n{}",
                    output.lock().unwrap()
                )
            }
            _ => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    assert!(
        output.lock().unwrap().contains("READY"),
        "target never became ready: {}",
        output.lock().unwrap()
    );

    writer.write_all(b"\x03").expect("send Ctrl-C");

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            _ => {
                assert!(
                    Instant::now() < deadline,
                    "target did not handle terminal SIGINT: {}",
                    output.lock().unwrap()
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };
    let out = output.lock().unwrap().clone();
    let _ = child.wait();
    assert_eq!(
        status.code(),
        Some(42),
        "target exit code must propagate: {out}"
    );
    assert!(out.contains("HANDLED"), "trap must have run: {out}");
}

// ─── Supervisor death chain ────────────────────────────────────

#[test]
fn supervisor_death_sigkills_target() {
    // The wrapper re-arms PR_SET_PDEATHSIG(SIGKILL) against its
    // parent — the supervisor. Killing the supervisor must take the
    // wrapper/target down with SIGKILL, promptly, with the run
    // reporting the supervisor's death (137).
    if !plain_supervisor_available() || !python3_available() {
        eprintln!("skipping: requires plain-run supervisor and python3");
        return;
    }
    let script = r#"
import time
status = open("/proc/self/status").read()
ppid = int(status.split("PPid:")[1].split()[0])
import os
print("TGT", os.getpid(), flush=True)
print("SUP", ppid, flush=True)
time.sleep(120)
"#;
    let mut cmd = Command::new(arapuca_bin());
    cmd.args([
        "run",
        "--seccomp",
        "baseline",
        "--deny-privileged-unix-sockets",
        "--",
    ])
    .arg("python3")
    .arg("-c")
    .arg(script);
    let mut run = SpawnedRun::spawn(cmd);
    assert!(
        run.wait_for("SUP ", Duration::from_secs(30)),
        "target never reported its supervisor: {}",
        run.output()
    );
    let out = run.output();
    let tgt_pid: i32 = out
        .lines()
        .find_map(|l| l.strip_prefix("TGT ").and_then(|v| v.parse().ok()))
        .expect("target pid");
    let sup_pid: i32 = out
        .lines()
        .find_map(|l| l.strip_prefix("SUP ").and_then(|v| v.parse().ok()))
        .expect("supervisor pid");

    // Kill the supervisor like an external failure would.
    // SAFETY: kill with a positive pid only signals that process.
    let ret = unsafe { libc::kill(sup_pid, libc::SIGKILL) };
    assert_eq!(ret, 0, "kill supervisor");

    // The target must die (PDEATHSIG) and the run must terminate.
    let deadline = Instant::now() + Duration::from_secs(15);
    while pid_alive(tgt_pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!pid_alive(tgt_pid), "target must die with the supervisor");

    let status = run
        .wait(Duration::from_secs(15))
        .expect("run must terminate after supervisor death");
    let code = status.code().unwrap_or(0);
    assert_eq!(
        code, 137,
        "supervisor death must surface as SIGKILL (137), got {code}"
    );
}

/// The supervisor-mode child execs with "--supervisor" as its first
/// argument (the pinned path's argv[0] is /proc/self/fd/N).
fn is_supervisor_child(pid: i32) -> bool {
    let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let mut args = cmdline.split(|&b| b == 0);
    args.next(); // argv[0]
    args.any(|a| a == b"--supervisor")
}

#[test]
fn early_supervisor_death_terminates_run() {
    // Supervisor death at any point of startup — before the wrapper
    // fork, in the ack window, or after — must never hang the run:
    // pre-ack deaths fail closed on socketpair EOF, post-ack deaths
    // cascade through PDEATHSIG. The regression this guards is the
    // orphaned-filter hang class.
    if !plain_supervisor_available() {
        eprintln!(
            "skipping: yama ptrace_scope={} denies the plain-run supervisor",
            yama_scope()
        );
        return;
    }
    let mut saw_supervisor_death = false;
    for _ in 0..5 {
        let mut cmd = Command::new(arapuca_bin());
        cmd.args([
            "run",
            "--seccomp",
            "baseline",
            "--deny-privileged-unix-sockets",
            "--",
        ])
        .arg("/bin/sh")
        .arg("-c")
        .arg("sleep 5");
        let mut run = SpawnedRun::spawn(cmd);
        let cli_pid = run.child.id();

        // Kill the supervisor the moment it appears. A blanket wave
        // over the CLI's children also kills the launcher's internal
        // helpers (the wrapper-capability probe, the namespace
        // availability probes): each is a short-lived child of the
        // CLI, and killing one makes the launch fail closed (exit
        // 125) before any supervisor exists. Under suite load the
        // helpers' lifetimes grow into a blanket wave's reach and
        // every attempt dies that way. Targeting the "--supervisor"
        // child keeps the oracle on the earliest supervisor death —
        // the pre-ack window this regression is about.
        let wave_deadline = Instant::now() + Duration::from_secs(10);
        let mut killed_supervisor = false;
        while Instant::now() < wave_deadline {
            for pid in children_of(cli_pid) {
                if is_supervisor_child(pid) {
                    // SAFETY: kill with a positive pid only signals that
                    // process.
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                    }
                    killed_supervisor = true;
                }
            }
            if killed_supervisor {
                break;
            }
            if let Ok(Some(_)) = run.child.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }

        let status = run
            .wait(Duration::from_secs(20))
            .expect("run must terminate after early supervisor death");
        if status.code() == Some(137) {
            saw_supervisor_death = true;
        }
    }
    assert!(
        saw_supervisor_death,
        "kill wave must have reached the supervisor at least once"
    );
}

// ─── setsid semantics (group-leader design) ────────────────────

#[test]
fn target_setsid_fails_but_child_daemonizes() {
    // The wrapper is its own process-group leader, so the target
    // (same pid, exec'd in place) cannot setsid() — EPERM, the same
    // errno as the legacy session-leader topology. The escape would
    // let the target clear PDEATHSIG by daemonizing. Forked children
    // are not group leaders and must still setsid() successfully —
    // daemonization inside the sandbox keeps working.
    if !plain_supervisor_available() || !python3_available() {
        eprintln!("skipping: requires plain-run supervisor and python3");
        return;
    }
    let script = r#"
import errno, os
try:
    os.setsid()
    print("TARGET_SETSID_UNEXPECTED_OK")
except OSError as e:
    print("TARGET_SETSID_EPERM", e.errno == errno.EPERM)
pid = os.fork()
if pid == 0:
    try:
        os.setsid()
        # os.write, not print: the child exits via os._exit, which
        # skips buffer flushes — a buffered print would be lost on
        # the piped stdout and the oracle could never pass.
        os.write(1, b"CHILD_SETSID_OK\n")
    except OSError as e:
        os.write(1, b"CHILD_SETSID_EPERM %d\n" % e.errno)
    os._exit(0)
_, status = os.waitpid(pid, 0)
print("CHILD_STATUS", status)
"#;
    let out = Command::new(arapuca_bin())
        .args([
            "run",
            "--seccomp",
            "baseline",
            "--deny-privileged-unix-sockets",
            "--",
        ])
        .arg("python3")
        .arg("-c")
        .arg(script)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("TARGET_SETSID_EPERM True"),
        "target setsid() must fail EPERM: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("CHILD_SETSID_OK"),
        "target child must daemonize: {stdout}"
    );
    assert!(
        stdout.contains("CHILD_STATUS 0"),
        "daemonized child must exit cleanly: {stdout}"
    );
}

// ─── pidns handover ────────────────────────────────────────────

#[test]
fn pidns_handover_through_supervisor() {
    // Netns launches imply a pid namespace: the wrapper's pidns child
    // installs the filter and the relay writes the pid-report. The
    // 8-byte pid+fd handover must reach the supervisor across that
    // topology, and the target must be pid 2 (after the PID-1 init)
    // in its namespace.
    if !netns_supervisor_available() {
        eprintln!("skipping: requires userns/netns and yama scope < 3");
        return;
    }
    let out = Command::new(arapuca_bin())
        .args([
            "run",
            "--deny-network",
            "--seccomp",
            "baseline",
            "--deny-privileged-unix-sockets",
            "--",
        ])
        .arg("/bin/sh")
        .arg("-c")
        .arg("echo PIDNS_PID=$$; test $$ -eq 2")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "pidns run through the supervisor must succeed: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("PIDNS_PID=2"),
        "target must be pid 2 (after the PID-1 init) in its namespace: {stdout}"
    );
}

// ─── Signaling through the pid-report ──────────────────────────

#[test]
fn timeout_sigterm_reaches_target_gracefully() {
    // Every supervisor-mode launch has a pid-report: the launcher's
    // pidfd targets the wrapper pid, not the supervisor. The graceful
    // timeout path must SIGTERM the target itself — a cascade
    // (supervisor death) would SIGKILL and the trap would never run.
    if !plain_supervisor_available() {
        eprintln!(
            "skipping: yama ptrace_scope={} denies the plain-run supervisor",
            yama_scope()
        );
        return;
    }
    let start = Instant::now();
    let out = Command::new(arapuca_bin())
        .args([
            "run",
            "--seccomp",
            "baseline",
            "--deny-privileged-unix-sockets",
            "--timeout",
            "2",
            "--",
        ])
        .arg("/bin/sh")
        .arg("-c")
        // `sleep & wait`: the trap must fire PROMPTLY. A foreground
        // `sleep 30` would defer the trap until the sleep exits
        // (bash runs traps between commands) — the grace-period
        // SIGKILL would always win and the oracle could never pass.
        // `wait` is interruptible by trapped signals.
        .arg(r#"trap 'echo TERM_HANDLED; exit 7' TERM; sleep 30 & wait"#)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("TERM_HANDLED"),
        "SIGTERM must reach the target's trap: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.status.code(),
        Some(7),
        "graceful shutdown exit code must propagate"
    );
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "timeout must fire promptly, took {:?}",
        start.elapsed()
    );
}

// ─── Concurrent sandboxes ──────────────────────────────────────

#[test]
fn concurrent_launches_do_not_interfere() {
    // Plain concurrent launches: fd accounting, pidfds, and — after
    // the rebase onto main's cleanup_stale fix — bystander safety:
    // no launch may disturb its siblings.
    const N: usize = 8;
    let mut handles = Vec::new();
    for i in 0..N {
        let bin = arapuca_bin();
        handles.push(std::thread::spawn(move || {
            Command::new(bin)
                .args([
                    "run",
                    "--seccomp",
                    "baseline",
                    "--task-id",
                    &format!("conc-plain-{i}"),
                    "--",
                ])
                .arg("/bin/sh")
                .arg("-c")
                .arg(format!("echo plain-{i}"))
                .output()
                .unwrap()
        }));
    }
    for (i, handle) in handles.into_iter().enumerate() {
        let out = handle.join().expect("join");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains(&format!("plain-{i}")),
            "concurrent plain launch {i} failed: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Supervisor-mode concurrency: N unotify supervisors at once.
    if !plain_supervisor_available() {
        eprintln!(
            "skipping supervisor half: yama ptrace_scope={}",
            yama_scope()
        );
        return;
    }
    let mut handles = Vec::new();
    for i in 0..N {
        let bin = arapuca_bin();
        handles.push(std::thread::spawn(move || {
            Command::new(bin)
                .args([
                    "run",
                    "--seccomp",
                    "baseline",
                    "--deny-privileged-unix-sockets",
                    "--task-id",
                    &format!("conc-sup-{i}"),
                    "--",
                ])
                .arg("/bin/sh")
                .arg("-c")
                .arg(format!("echo sup-{i}"))
                .output()
                .unwrap()
        }));
    }
    for (i, handle) in handles.into_iter().enumerate() {
        let out = handle.join().expect("join");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains(&format!("sup-{i}")),
            "concurrent supervisor launch {i} failed: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// ─── fd hygiene ────────────────────────────────────────────────

fn assert_target_fds_bounded(extra_args: &[&str]) {
    let mut cmd = Command::new(arapuca_bin());
    cmd.args(["run", "--seccomp", "baseline"])
        .args(extra_args)
        .arg("--")
        .arg("python3")
        .arg("-c")
        .arg(r#"import os; print("FDS", sorted(int(f) for f in os.listdir("/proc/self/fd")))"#);
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "fd probe must succeed: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let fds: Vec<i32> = stdout
        .lines()
        .find_map(|l| l.strip_prefix("FDS ").map(|v| v.to_string()))
        .and_then(|v| {
            v.trim_matches(|c| c == '[' || c == ']')
                .replace(',', " ")
                .split_whitespace()
                .map(|n| n.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    // 0-2 = stdio; 3 may appear as the readdir artifact while
    // listdir(2) holds the directory open. Nothing else may leak.
    assert!(
        fds.iter().all(|fd| (0..=3).contains(fd)),
        "target must inherit only stdio (+ listing artifact), got {fds:?}: {stdout}"
    );
}

#[test]
fn inherited_target_fds_are_bounded_plain() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    assert_target_fds_bounded(&[]);
}

#[test]
fn inherited_target_fds_are_bounded_supervisor() {
    if !python3_available() || !plain_supervisor_available() {
        eprintln!("skipping: requires python3 and plain-run supervisor");
        return;
    }
    assert_target_fds_bounded(&["--deny-privileged-unix-sockets"]);
}

// ─── Supervisor audit-fd contract ─────────────────────────────

/// Drive `run_supervisor_mode` directly with the given audit-fd
/// value: the pinned wrapper fd and a minimal unotify config are
/// supplied so the run reaches the audit-pipe read before the
/// handover. Returns (exit status, stderr).
fn supervisor_with_audit_fd(audit_fd_value: &std::ffi::OsStr) -> (Option<i32>, String) {
    let wrapper = std::fs::File::open(arapuca_bin()).unwrap();
    let fd = wrapper.as_raw_fd();
    let mut command = Command::new(arapuca_bin());
    command
        .env("ARAPUCA_SUPERVISOR", "1")
        .env("ARAPUCA_WRAPPER_EXEC_FD", fd.to_string())
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_UNOTIFY_CONFIG", "file")
        .env("ARAPUCA_UNOTIFY_AUDIT_FD", audit_fd_value)
        .args(["--supervisor", "--", "/bin/true"]);
    // The launcher pins the wrapper with CLOEXEC cleared only for
    // the hop into the supervisor; do the same for the exec.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = command.output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[cfg(seccomp_supported)]
#[test]
fn supervisor_rejects_garbage_audit_fd() {
    // The audit pipe validates like every other descriptor the
    // supervisor consumes: a set-but-invalid value is a
    // launcher/supervisor mismatch and fails closed, instead of
    // the parse-only read silently treating it as "no pipe".
    let (code, stderr) = supervisor_with_audit_fd(std::ffi::OsStr::new("not-a-descriptor"));
    assert_eq!(code, Some(1), "garbage audit fd must exit 1: {stderr}");
    assert!(
        stderr.contains("ARAPUCA_UNOTIFY_AUDIT_FD"),
        "error must name the audit fd: {stderr}"
    );
}

#[cfg(seccomp_supported)]
#[test]
fn supervisor_rejects_non_utf8_audit_fd() {
    // A value the supervisor cannot even read is a mismatch like
    // every other set-but-invalid one, not the unset "policy-only"
    // shape: it must fail closed instead of silently meaning "no
    // audit pipe".
    use std::os::unix::ffi::OsStringExt;
    let (code, stderr) =
        supervisor_with_audit_fd(std::ffi::OsString::from_vec(vec![0xff, 0xfe]).as_os_str());
    assert_eq!(code, Some(1), "non-UTF-8 audit fd must exit 1: {stderr}");
    assert!(
        stderr.contains("ARAPUCA_UNOTIFY_AUDIT_FD") && stderr.contains("not valid UTF-8"),
        "error must name the variable and the encoding failure: {stderr}"
    );
}

#[cfg(seccomp_supported)]
#[test]
fn supervisor_rejects_wrong_type_audit_fd() {
    // A descriptor that is open but not a pipe fails closed too —
    // the supervisor would otherwise fcntl and write audit records
    // into an arbitrary file the environment pointed at.
    let dir = tempfile::tempdir().unwrap();
    let file = std::fs::File::create(dir.path().join("not-a-pipe")).unwrap();
    let fd = file.as_raw_fd();
    let mut command = Command::new(arapuca_bin());
    command
        .env("ARAPUCA_SUPERVISOR", "1")
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_UNOTIFY_CONFIG", "file")
        .env("ARAPUCA_UNOTIFY_AUDIT_FD", fd.to_string())
        .args(["--supervisor", "--", "/bin/true"]);
    // The supervisor fails at the audit fd before consuming the
    // wrapper fd, so an unset ARAPUCA_WRAPPER_EXEC_FD would exit
    // 125 first — supply a real one to get past that check.
    let wrapper = std::fs::File::open(arapuca_bin()).unwrap();
    let wrapper_fd = wrapper.as_raw_fd();
    command.env("ARAPUCA_WRAPPER_EXEC_FD", wrapper_fd.to_string());
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(wrapper_fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "non-pipe audit fd must exit 1: {stderr}"
    );
    assert!(
        stderr.contains("ARAPUCA_UNOTIFY_AUDIT_FD"),
        "error must name the audit fd: {stderr}"
    );
}

// ─── Inherited audit-fd closes (the supervisor is not the writer) ───

#[cfg(seccomp_supported)]
#[test]
fn supervisor_rejects_garbage_inherited_audit_fd() {
    // The supervisor drops the wrapper's audit-pipe write ends it
    // inherited so the launcher's read side reaches EOF at the right
    // time; the read validates like every other descriptor consumer,
    // so a set-but-invalid value fails closed instead of a parse-only
    // close aiming at an arbitrary descriptor.
    let wrapper = std::fs::File::open(arapuca_bin()).unwrap();
    let wrapper_fd = wrapper.as_raw_fd();
    let mut command = Command::new(arapuca_bin());
    command
        .env("ARAPUCA_SUPERVISOR", "1")
        .env("ARAPUCA_WRAPPER_EXEC_FD", wrapper_fd.to_string())
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_UNOTIFY_CONFIG", "file")
        .env("ARAPUCA_AUDIT_FD", "not-a-descriptor")
        .args(["--supervisor", "--", "/bin/true"]);
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(wrapper_fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "garbage inherited audit fd must exit 1: {stderr}"
    );
    assert!(
        stderr.contains("ARAPUCA_AUDIT_FD"),
        "error must name the audit fd: {stderr}"
    );
}

#[cfg(seccomp_supported)]
#[test]
fn supervisor_rejects_wrong_type_inherited_dns_audit_fd() {
    // An open descriptor that is not a pipe fails the same way: the
    // supervisor would otherwise close() an arbitrary open file the
    // environment pointed at.
    let dir = tempfile::tempdir().unwrap();
    let file = std::fs::File::create(dir.path().join("not-a-pipe")).unwrap();
    let fd = file.as_raw_fd();
    let wrapper = std::fs::File::open(arapuca_bin()).unwrap();
    let wrapper_fd = wrapper.as_raw_fd();
    let mut command = Command::new(arapuca_bin());
    command
        .env("ARAPUCA_SUPERVISOR", "1")
        .env("ARAPUCA_WRAPPER_EXEC_FD", wrapper_fd.to_string())
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_UNOTIFY_CONFIG", "file")
        .env("ARAPUCA_DNS_AUDIT_FD", fd.to_string())
        .args(["--supervisor", "--", "/bin/true"]);
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(wrapper_fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "non-pipe inherited audit fd must exit 1: {stderr}"
    );
    assert!(
        stderr.contains("ARAPUCA_DNS_AUDIT_FD"),
        "error must name the audit fd: {stderr}"
    );
}

// ─── No-handover shapes: the wrapper's real outcome must survive ───

/// Drive the supervisor directly with a script pinned as the wrapper:
/// the fork child execs /proc/self/fd/N (the script), which plays the
/// wrapper role however the test needs — dying before the handover, or
/// announcing a deliberate skip — without needing a real filter-install
/// failure to trigger the branch.
#[cfg(seccomp_supported)]
fn supervisor_with_script_wrapper(script: &str) -> (std::process::ExitStatus, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wrapper-script");
    std::fs::write(&path, script).unwrap();
    make_executable(&path);
    let wrapper = std::fs::File::open(&path).unwrap();
    let fd = wrapper.as_raw_fd();
    let mut command = Command::new(arapuca_bin());
    command
        .env("ARAPUCA_SUPERVISOR", "1")
        .env("ARAPUCA_WRAPPER_EXEC_FD", fd.to_string())
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_UNOTIFY_CONFIG", "file")
        .args(["--supervisor", "--", "/bin/true"]);
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = command.output().unwrap();
    (
        out.status,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[cfg(seccomp_supported)]
#[test]
fn supervisor_raises_wrappers_real_status_when_it_dies_before_handover() {
    // A wrapper that exits before delivering the listener used to be
    // reaped as an unconditional 125 with a "died before handover"
    // message that printed before any death. The supervisor must
    // propagate the wrapper's real status instead: a wrapper exiting 7
    // is reported as 7, never masked to the policy-shape failure code.
    let (status, stderr) = supervisor_with_script_wrapper("#!/bin/sh\nexit 7\n");
    assert_eq!(
        status.code(),
        Some(7),
        "wrapper's real status must propagate: {stderr}"
    );
    assert!(
        stderr.contains("no listener handover"),
        "the no-handover message must be accurate: {stderr}"
    );
    assert!(
        !stderr.contains("died before handover"),
        "the message must not claim death that has not been observed: {stderr}"
    );
}

#[cfg(seccomp_supported)]
#[test]
fn supervisor_dies_with_the_wrappers_signal() {
    // A wrapper killed by a signal before the handover keeps the
    // signal as its status: the supervisor re-raises it, so the
    // caller's wait sees the same signal death, not a fabricated
    // exit code. (Blocked-signal callers get 128+sig instead — the
    // fidelity goal is that the death is never masked to 125.)
    // Both a terminating default (TERM) and a second signal (USR1)
    // are driven, so a hard-coded re-raise of one specific signal
    // cannot pass.
    use std::os::unix::process::ExitStatusExt;
    for (name, sig) in [("TERM", libc::SIGTERM), ("USR1", libc::SIGUSR1)] {
        let script = format!("#!/bin/sh\nkill -{name} $$\n");
        let (status, stderr) = supervisor_with_script_wrapper(&script);
        assert_eq!(
            status.signal(),
            Some(sig),
            "the wrapper's {name} death must be re-raised as {name}: {stderr}"
        );
        assert!(
            stderr.contains("no listener handover"),
            "the no-handover message must be accurate: {stderr}"
        );
    }
}

#[cfg(seccomp_supported)]
#[test]
fn supervisor_raises_true_outcome_when_wrapper_skips_the_filter() {
    // The deliberate-skip shape: the filter install failed with no
    // policy to enforce, and the wrapper continues without it, closing
    // its socketpair end on purpose. The supervision itself fails
    // closed (no listener, no notification loop), but the run's true
    // outcome must reach the caller: a wrapper that skips and exits 42
    // is reported as 42, not as a fabricated launch failure.
    let (status, stderr) =
        supervisor_with_script_wrapper("#!/bin/sh\nprintf S >&$ARAPUCA_UNOTIFY_SP_FD\nexit 42\n");
    assert_eq!(
        status.code(),
        Some(42),
        "skip shape must keep the real outcome: {stderr}"
    );
    assert!(
        stderr.contains("without the syscall filter"),
        "the skip must be announced as a skip, not as death: {stderr}"
    );
    assert!(
        !stderr.contains("no listener handover"),
        "a tagged skip is not a lost handover: {stderr}"
    );
}

#[cfg(seccomp_supported)]
#[test]
fn skip_anchor_reaps_adopted_descendants() {
    // The skip-path supervisor stays as the run's anchor, and it is
    // a child subreaper: orphans of the wrapper's subtree re-parent
    // to it. An anchor wait that only names the wrapper would leave
    // every adopted descendant that dies as a zombie — counting
    // against pids.max and RLIMIT_NPROC for the run's lifetime. The
    // wrapper script orphans a grandchild that dies mid-run and
    // leaves a marker, so the test can tell "drained" from "never
    // orphaned".
    use std::os::unix::process::ExitStatusExt;
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("grandchild-died");
    let script = format!(
        "#!/bin/sh\nprintf S >&$ARAPUCA_UNOTIFY_SP_FD\nsh -c 'sh -c \"sleep 2; touch {}\" & exit' &\nsleep 6\n",
        marker.display()
    );
    let path = dir.path().join("wrapper-script");
    std::fs::write(&path, script).unwrap();
    make_executable(&path);
    let wrapper = std::fs::File::open(&path).unwrap();
    let fd = wrapper.as_raw_fd();
    let mut command = Command::new(arapuca_bin());
    command
        .env("ARAPUCA_SUPERVISOR", "1")
        .env("ARAPUCA_WRAPPER_EXEC_FD", fd.to_string())
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_UNOTIFY_CONFIG", "file")
        .args(["--supervisor", "--", "/bin/true"]);
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().expect("spawn supervisor");
    let supervisor_pid = child.id() as i32;

    // Wait for the orphaned grandchild to die (marker appears), then
    // verify no zombie is parked against the supervisor while the
    // anchor still lives (the wrapper sleeps past this point).
    let deadline = Instant::now() + Duration::from_secs(6);
    while !marker.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        marker.exists(),
        "the orphaned grandchild must run and die: the anchor wait must not block it"
    );
    for _ in 0..8 {
        let zombies = zombie_ppids(supervisor_pid);
        assert!(
            zombies == 0,
            "adopted descendants must be reaped by the anchor wait, found {zombies} zombies"
        );
        std::thread::sleep(Duration::from_millis(150));
    }

    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the run's outcome must still propagate: {stderr}"
    );
    assert_eq!(output.status.signal(), None);
}

/// Count zombie processes whose parent is `ppid` (children of the
/// supervisor that died without being reaped).
#[cfg(seccomp_supported)]
fn zombie_ppids(ppid: i32) -> usize {
    let mut count = 0;
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        // The comm field may contain spaces and parens; everything
        // after the last ')' is: state ppid ...
        let Some((_, rest)) = stat.rsplit_once(')') else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let state = fields.next().unwrap_or("");
        let parent: i32 = fields.next().unwrap_or("").parse().unwrap_or(-1);
        if state == "Z" && parent == ppid {
            count += 1;
        }
    }
    count
}

// ─── Executable pinning (TOCTOU on the wrapper binary) ─────────

struct SwapRace {
    dir: tempfile::TempDir,
    bin: PathBuf,
    decoy: PathBuf,
    log: PathBuf,
}

impl SwapRace {
    fn new() -> Self {
        // The wrapper-trust rules reject any candidate under a
        // group/world-writable directory, and the system temp dir is
        // 1777: build the race fixture under the build directory.
        let dir = tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target"))
            .expect("race fixture dir under target");
        let bin = dir.path().join("arapuca");
        let orig = dir.path().join("orig-arapuca");
        let decoy = dir.path().join("decoy");
        let log = dir.path().join("decoy.log");
        std::fs::copy(arapuca_bin(), &orig).expect("copy binary");
        make_executable(&orig);
        // The decoy logs its first argument so the test can tell how
        // far it got: "--wrapper-capabilities" (pinned for the
        // capability check — harmless, retry), "run" (the test's own
        // spawn raced the swap — harmless, retry), "--supervisor" or
        // "--" (exec'd as supervisor/wrapper — the pin failed).
        std::fs::write(
            &decoy,
            format!("#!/bin/sh\necho \"$1\" >> {}\nexit 1\n", log.display()),
        )
        .expect("write decoy");
        make_executable(&decoy);
        // Place the real binary at the exec path.
        std::fs::hard_link(&orig, dir.path().join(".place")).unwrap();
        std::fs::rename(dir.path().join(".place"), &bin).unwrap();
        Self {
            dir,
            bin,
            decoy,
            log,
        }
    }

    /// Continuously swap the on-disk binary between the real one and
    /// the decoy until stopped. The pinned fd keeps the original
    /// inode alive regardless of the path's state, so every exec must
    /// keep hitting the real binary.
    fn start_swapper(&self) -> Arc<AtomicBool> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let decoy = self.decoy.clone();
        let bin = self.bin.clone();
        let orig_master = self.dir.path().join("orig-arapuca");
        std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                let staging = bin.parent().unwrap().join(".place");
                let _ = std::fs::remove_file(&staging);
                if std::fs::hard_link(&decoy, &staging).is_ok() {
                    let _ = std::fs::rename(&staging, &bin);
                }
                let staging = bin.parent().unwrap().join(".place");
                let _ = std::fs::remove_file(&staging);
                if std::fs::hard_link(&orig_master, &staging).is_ok() {
                    let _ = std::fs::rename(&staging, &bin);
                }
            }
        });
        stop
    }

    fn decoy_log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn clear_log(&self) {
        let _ = std::fs::remove_file(&self.log);
    }
}

fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms).unwrap();
}

/// Run `race` under a continuous binary swap. Requires
/// `required_clean` successful runs whose output came from the real
/// binary, with zero decoy executions of the supervisor/wrapper argv
/// shapes. Retries iterations where the decoy was pinned for the
/// capability check (a launch failure, not a policy failure).
fn swap_race_launch(args: &[&str], required_clean: usize, deadline: Duration) {
    // Both swap tests hammer their own decoy in a hot swapper loop;
    // running them concurrently doubles the machine noise the
    // deadline budget below has to absorb, for no extra oracle value.
    static SWAP_RACES: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = SWAP_RACES.lock().unwrap();

    let race = SwapRace::new();
    let start = std::time::Instant::now();
    let mut clean = 0;
    let mut attempt = 0;
    // A fixed attempt budget flakes under suite load: the swapper's
    // check-phase collisions are harmless by design (the test's own
    // log parsing retries them), but a loaded machine turns most of
    // the budget into retries. Bound the test by time instead — the
    // oracle (a decoy exec'd as supervisor/wrapper) panics
    // immediately either way.
    while clean < required_clean && start.elapsed() < deadline {
        attempt += 1;
        race.clear_log();
        let mut cmd = Command::new(&race.bin);
        cmd.args(["run", "--seccomp", "baseline"])
            .args(args)
            .arg("--")
            .arg("/bin/sh")
            .arg("-c")
            .arg("echo swap-ok");
        let mut run = SpawnedRun::spawn(cmd);
        // Give the test's own execve time to land before swapping.
        std::thread::sleep(Duration::from_millis(5));
        let stop = race.start_swapper();
        let status = run.wait(Duration::from_secs(30)).expect("run terminates");
        stop.store(true, Ordering::Relaxed);
        let out = run.output();
        let log = race.decoy_log();

        for line in log.lines() {
            match line.trim() {
                // The decoy was pinned for the capability check, or
                // the test's own spawn raced a swap: launch failed
                // before any sandbox code ran. Retry.
                "--wrapper-capabilities" | "run" => {}
                // The decoy was exec'd as supervisor or wrapper: the
                // exec used the on-disk path instead of the pinned fd.
                "--supervisor" | "--" => {
                    panic!(
                        "decoy executed as {line:?} (attempt {attempt}): exec must use the pinned fd\noutput: {out}"
                    );
                }
                other => {
                    panic!("unexpected decoy invocation {other:?} (attempt {attempt})");
                }
            }
        }

        if status.success() && out.contains("swap-ok") {
            clean += 1;
            if clean >= required_clean {
                return;
            }
        }
        // A failed launch with an EMPTY decoy log is the swapper
        // overwriting the file while an exec was in flight: the
        // kernel read a half-written ELF and answered ENOEXEC before
        // any sandbox code ran — the same race class as the decoy
        // being pinned for the capability check, so retry it. The
        // final clean-run count is the backstop: a launch that never
        // succeeds still fails the test.
        if log.is_empty() && !status.success() {
            continue;
        }
    }
    panic!(
        "only {clean}/{required_clean} clean runs in {attempt} attempts over \
         {deadline:?} (check-phase collisions dominate — investigate)"
    );
}

#[test]
fn binary_swap_pinned_wrapper_exec_wins() {
    // The launcher pins the wrapper binary (fd 64+) and execs through
    // /proc/self/fd/N: a binary swapped on disk between the
    // capability check and the exec must never run. Works without a
    // supervisor (--no-unix-sockets pins the wrapper too).
    swap_race_launch(&["--no-unix-sockets"], 10, Duration::from_secs(120));
}

#[test]
fn binary_swap_plain_launch_execs_the_pin() {
    // Plain launches (no UDS policy, no supervisor features) exec
    // the pinned inode too: the wrapper swap must never reach a
    // plain run's exec. This is the end-to-end plant oracle for the
    // shapes that used to exec the resolved path directly.
    swap_race_launch(&[], 10, Duration::from_secs(120));
}

#[test]
fn binary_swap_pinned_supervisor_exec_wins() {
    // The supervisor-mode chain has two pinned execs: launcher →
    // supervisor and supervisor → wrapper (the inherited fd). Both
    // must survive the on-disk swap.
    if !plain_supervisor_available() {
        eprintln!(
            "skipping: yama ptrace_scope={} denies the plain-run supervisor",
            yama_scope()
        );
        return;
    }
    swap_race_launch(
        &["--deny-privileged-unix-sockets"],
        5,
        Duration::from_secs(90),
    );
}

// ─── Cgroup sync through the supervisor hop ────────────────────

#[test]
fn cgroup_limits_apply_through_supervisor() {
    // The supervisor consumes the cgroup-sync byte before forking the
    // wrapper, so the fork inherits membership: limits must bound the
    // wrapper tree, and the run must not hang on the sync byte.
    if !plain_supervisor_available() || !python3_available() || !cgroup_available() {
        eprintln!("skipping: requires supervisor, python3, and cgroup delegation");
        return;
    }
    let script = r#"
import os
cg = open("/proc/self/cgroup").read().strip()
print("CG", cg)
forks = 0
while forks < 40:
    try:
        pid = os.fork()
    except OSError:
        break
    if pid == 0:
        import time
        time.sleep(30)
        os._exit(0)
    forks += 1
print("FORKS", forks)
"#;
    let out = Command::new(arapuca_bin())
        .args([
            "run",
            "--seccomp",
            "baseline",
            "--deny-privileged-unix-sockets",
            "--memory",
            "256",
            "--pids",
            "8",
            "--task-id",
            "supcg",
            "--",
        ])
        .arg("python3")
        .arg("-c")
        .arg(script)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "cgroup run through the supervisor must succeed: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("arapuca-supcg"),
        "wrapper tree must be inside the task cgroup: {stdout}"
    );
    let forks: usize = stdout
        .lines()
        .find_map(|l| l.strip_prefix("FORKS ").and_then(|v| v.parse().ok()))
        .unwrap_or(usize::MAX);
    // supervisor + wrapper + forks <= pids.max (8): at most 6 forks,
    // and at least one — the limit must bite, not merely exist.
    assert!(
        (1..=6).contains(&forks),
        "pids limit must bound the wrapper tree: {forks} forks\n{stdout}"
    );
}
#[test]
fn tty_ctrl_z_is_discarded_not_wedging_the_run() {
    // The wrapper's group is orphaned (its session leader's parent —
    // the supervisor — lives in another session), so the kernel
    // discards terminal stop signals for it. Before the session
    // shape was restored, the group was NOT orphaned: SIGTSTP from
    // Ctrl-Z stopped the target, nobody sent SIGCONT, and the run
    // hung until --timeout.
    if !plain_supervisor_available() {
        eprintln!("skipping: requires plain-run supervisor (Yama)");
        return;
    }
    let script = "echo READY; sleep 4; echo DONE";
    let (mut child, output, mut writer) = run_tty_target(script);
    let output_c = Arc::clone(&output);
    std::thread::spawn(move || {
        // Wait for READY, then send Ctrl-Z (VSTOP) into the pty.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if output_c.lock().unwrap().contains("READY") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // SAFETY-free: plain write of the stop character.
        use std::io::Write;
        let _ = writer.write_all(&[0x1a]);
        let _ = writer.flush();
    });
    // Bounded wait: a regression wedges the run, and the test must
    // fail on it, not hang the suite.
    let status = {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            match child.try_wait().expect("try_wait") {
                Some(status) => break status,
                None if std::time::Instant::now() > deadline => {
                    let _ = child.kill();
                    panic!("run wedged on Ctrl-Z (SIGTSTP stopped the target)");
                }
                None => std::thread::sleep(std::time::Duration::from_millis(50)),
            }
        }
    };
    let out = output.lock().unwrap().clone();
    assert!(
        status.success() && out.contains("DONE"),
        "Ctrl-Z must be discarded (orphaned group), not stop the run: \
         status={status:?} output={out:?}"
    );
}

#[test]
fn pid_alive_does_not_count_zombies() {
    // A killed target whose parent is already gone sits as a zombie
    // until something reaps it. The death oracles must not read that
    // as "still alive", or they time out on hosts with a slow reaper
    // (a container whose PID 1 does not reap orphans, for instance).
    // SAFETY: fork with no arguments; the child exits immediately.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        // SAFETY: _exit never returns.
        unsafe { libc::_exit(0) };
    }
    // Wait for the child to exit WITHOUT reaping it, leaving a zombie.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let state = stat
            .rsplit_once(')')
            .and_then(|(_, r)| r.split_whitespace().next().map(str::to_owned));
        if state.as_deref() == Some("Z") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "child never reached the zombie state: {stat:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "a zombie must still have a /proc entry (the case being guarded)"
    );
    assert!(!pid_alive(pid), "a zombie is not alive");
    // SAFETY: reap the zombie we created.
    let mut status = 0i32;
    unsafe { libc::waitpid(pid, &mut status, 0) };
}

#[test]
fn stalled_handover_fails_closed_without_hanging() {
    // Wrapper-level oracle for the audit-only degraded shape. The
    // wrapper installs a USER_NOTIF filter for file-access auditing
    // and hands the listener fd to the supervisor socket; a peer that
    // never acks used to leave it warning and continuing — its own
    // execve then blocked forever in seccomp_do_user_notification,
    // hanging the whole launch. Invoking the wrapper directly with a
    // socketpair nobody services reproduces that window
    // deterministically: it must exit 125 after the ack timeout
    // instead of wedging.
    if !arapuca::unotify::unotify_available() || !arapuca::unotify::addfd_available() {
        eprintln!("skipping: unotify/NOTIF_ADDFD unavailable");
        return;
    }
    let mut fds = [0i32; 2];
    // SAFETY: socketpair with a zeroed sockaddr_un and length.
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr(),) },
        0
    );
    let (held_end, wrapper_end) = (fds[0], fds[1]);

    let mut cmd = Command::new(arapuca_bin());
    cmd.env_clear()
        .env("ARAPUCA_WRAPPER", "1")
        .env("ARAPUCA_TARGET_FDS", "0")
        .env("ARAPUCA_SECCOMP_PROFILE", "baseline")
        .env("ARAPUCA_UNOTIFY_CONFIG", "file")
        .env("ARAPUCA_UNOTIFY_SP_FD", wrapper_end.to_string())
        .args(["--", "/bin/true"]);
    // The pinned-exec contract, as the launcher sets it.
    let exe_file = std::fs::File::open(arapuca_bin()).unwrap();
    // SAFETY: fcntl on a valid fd returns the new descriptor or -1.
    let pinned = unsafe { libc::fcntl(exe_file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 64) };
    assert!(pinned >= 64, "dup to the reserved range failed");
    cmd.env("ARAPUCA_WRAPPER_EXEC_FD", pinned.to_string());
    // SAFETY: child-side setter only touches the descriptor.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(pinned, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    std::mem::forget(exe_file); // keep the original open; the dup crosses the exec

    let start = Instant::now();
    let mut child = cmd.spawn().expect("spawn wrapper");
    let status = loop {
        match child.try_wait().expect("wait wrapper") {
            Some(s) => break s,
            None => {
                if Instant::now() - start > Duration::from_secs(20) {
                    // SAFETY: positive pid, our child only.
                    unsafe {
                        libc::kill(child.id() as i32, libc::SIGKILL);
                    }
                    panic!("wrapper wedged on an unacked handover");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    // SAFETY: descriptors created above; the wrapper's end leaks into
    // it and dies with it, the held end is ours to close.
    unsafe {
        libc::close(held_end);
    }
    assert_eq!(
        status.code(),
        Some(125),
        "unacked handover must fail closed, not continue"
    );
}
