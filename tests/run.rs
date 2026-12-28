//! Integration tests for `arapuca run` subcommand.
//!
//! Tests exercise the binary via std::process::Command. Requires
//! Linux with Landlock (5.13+) for sandbox enforcement.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;

fn arapuca_bin() -> PathBuf {
    // Compile-time location of the binary built by this package:
    // robust to cargo's test-binary layout (deps/ vs build/out/),
    // which differs across cargo versions.
    PathBuf::from(env!("CARGO_BIN_EXE_arapuca"))
}

// ─── Security property tests ─────────────────────────────────

#[test]
fn path_confinement_blocks_unallowed_reads() {
    // Create the file outside the granted paths (/tmp is not granted
    // by default at all). Use the current directory (repo root),
    // which is NOT in defaults.
    let dir = tempfile::Builder::new()
        .prefix("arapuca-confinement-")
        .tempdir_in(std::env::current_dir().unwrap())
        .unwrap();
    let secret = dir.path().join("secret.txt");
    std::fs::write(&secret, "classified").unwrap();

    let output = Command::new(arapuca_bin())
        .args(["run", "--", "/bin/cat"])
        .arg(&secret)
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "cat should fail on path outside allow list"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Permission denied") || stderr.contains("denied"),
        "expected permission denied, got: {stderr}"
    );
}

#[test]
fn read_only_enforcement() {
    // Use a directory outside defaults so the :ro flag is the only
    // access grant. /tmp is not granted by default, so it can't be used.
    let dir = tempfile::Builder::new()
        .prefix("arapuca-ro-")
        .tempdir_in(std::env::current_dir().unwrap())
        .unwrap();
    let dir_str = dir.path().to_str().unwrap();
    let vol = format!("{dir_str}:ro");

    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "-v",
            &vol,
            "--",
            "/bin/sh",
            "-c",
            &format!("touch {dir_str}/test-write"),
        ])
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "write to read-only path should fail"
    );
}

#[test]
fn default_paths_sufficient_for_basic_commands() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--", "/bin/true"])
        .status()
        .unwrap();

    assert!(status.success(), "/bin/true should succeed with defaults");
}

#[test]
fn devnull_opendrdwr_succeeds() {
    // Opening /dev/null O_RDWR is the standard POSIX discard-sink
    // pattern; libuv-based tools (BIND 9.20 nslookup/dig) require it
    // at init and die otherwise. The default policy must grant it.
    let status = Command::new(arapuca_bin())
        .args(["run", "--", "/bin/sh", "-c", "exec 3<>/dev/null"])
        .status()
        .unwrap();

    assert!(
        status.success(),
        "open(/dev/null, O_RDWR) must succeed with default paths"
    );
}

#[test]
fn devurandom_opendrdwr_denied() {
    // The read-only boundary on entropy device nodes must hold:
    // only /dev/null gets a default write grant.
    let output = Command::new(arapuca_bin())
        .args(["run", "--", "/bin/sh", "-c", "exec 3<>/dev/urandom"])
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "open(/dev/urandom, O_RDWR) must be denied by default"
    );
}

#[test]
fn devnull_unlink_denied() {
    // The /dev/null write grant is file-scoped: Landlock rules on
    // the node cannot confer directory-manipulation rights, which
    // are checked against the (ungranted) parent /dev hierarchy.
    let output = Command::new(arapuca_bin())
        .args(["run", "--", "/bin/sh", "-c", "rm -f /dev/null"])
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "unlink of /dev/null must be denied (no parent-dir rights)"
    );
    assert!(
        PathBuf::from("/dev/null").exists(),
        "/dev/null must still exist after the attempt"
    );
}

#[test]
fn concurrent_same_task_id_both_succeed() {
    // Two arapuca runs with the same --task-id inside one delegated
    // scope must both succeed: per-pid cgroup names make same-task-id
    // collisions between distinct processes impossible. Requires a
    // systemd user session with cgroup delegation; skips otherwise.
    let probe = Command::new("systemd-run")
        .args(["--user", "--scope", "-p", "Delegate=yes", "--", "/bin/true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if !matches!(&probe, Ok(s) if s.success()) {
        eprintln!("skipping: systemd-run --user --scope with Delegate=yes unavailable");
        return;
    }

    let bin = arapuca_bin().display().to_string();
    let inner = format!(
        "{bin} run --task-id dup-test --memory 64 -- /bin/true & p1=$!; \
         {bin} run --task-id dup-test --memory 64 -- /bin/true & p2=$!; \
         wait $p1 && wait $p2"
    );
    let status = Command::new("systemd-run")
        .args([
            "--user",
            "--scope",
            "-p",
            "Delegate=yes",
            "--",
            "/bin/sh",
            "-c",
            &inner,
        ])
        .status()
        .unwrap();
    assert!(
        status.success(),
        "two concurrent runs with the same --task-id must both succeed"
    );
}

#[test]
fn allow_network_listeners_confines_tcp_to_netns_loopback() {
    if !arapuca::netns::available() {
        eprintln!("skipping listener namespace test: unprivileged netns unavailable");
        return;
    }

    let test_binary = std::env::current_exe().unwrap();
    let test_binary_dir = test_binary.parent().unwrap();
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--allow-network-listeners",
            "-v",
            &format!("{}:ro", test_binary_dir.display()),
            "--env",
            "ARKAI_ARAPUCA_TEST_LISTENER_HELPER=1",
            "--",
        ])
        .arg(&test_binary)
        .args(["--exact", "network_listener_helper", "--nocapture"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "listener helper failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn network_listener_helper() {
    if std::env::var_os("ARKAI_ARAPUCA_TEST_LISTENER_HELPER").is_none() {
        return;
    }

    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("namespace loopback should work");
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .expect("namespace loopback connect should work");
    let (accepted, _) = listener
        .accept()
        .expect("namespace loopback accept should work");
    drop((client, accepted));

    let external = TcpStream::connect_timeout(
        &"203.0.113.1:443".parse().unwrap(),
        Duration::from_millis(250),
    );
    assert!(external.is_err(), "external egress must remain isolated");
}

// ─── Functional tests ────────────────────────────────────────

#[test]
fn exit_code_nonzero() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--", "/bin/false"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
}

#[test]
fn path_access_with_volume() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.txt");
    std::fs::write(&file, "hello from volume").unwrap();

    let dir_str = dir.path().to_str().unwrap();
    let vol = format!("{dir_str}:ro");

    let output = Command::new(arapuca_bin())
        .args(["run", "-v", &vol, "--", "/bin/cat"])
        .arg(&file)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "cat should succeed on allowed path"
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "hello from volume"
    );
}

#[test]
fn combined_env_filtering() {
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--env",
            "MY_SAFE_VAR=present",
            "--env",
            "CUSTOM_TOKEN=secret123",
            "--",
            "/bin/sh",
            "-c",
            "echo safe=$MY_SAFE_VAR token=$CUSTOM_TOKEN ld=${LD_PRELOAD:-unset}",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("safe=present"),
        "safe var should be passed: {stdout}"
    );
    assert!(
        stdout.contains("token=secret123"),
        "custom token should be passed: {stdout}"
    );
    assert!(
        stdout.contains("ld=unset"),
        "LD_PRELOAD should not leak from host: {stdout}"
    );
}

#[test]
fn exec_chain_through_seccomp() {
    let output = Command::new(arapuca_bin())
        .args(["run", "--", "/bin/sh", "-c", "/bin/echo exec-ok"])
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "exec-ok");
}

#[test]
fn timeout_kills_process() {
    let start = std::time::Instant::now();
    let status = Command::new(arapuca_bin())
        .args(["run", "--timeout", "2", "--", "/bin/sleep", "60"])
        .status()
        .unwrap();
    let elapsed = start.elapsed();

    assert!(!status.success(), "sleep should have been killed");

    // Exit code should be 128 + signal (SIGTERM=15 → 143, SIGKILL=9 → 137).
    let code = status.code().unwrap_or(0);
    assert!(
        code == 137 || code == 143,
        "expected exit code 137 or 143, got {code}"
    );

    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "timeout should have fired within ~7s, took {elapsed:?}"
    );
}

#[test]
fn timeout_fast_exit_no_delay() {
    let start = std::time::Instant::now();
    let status = Command::new(arapuca_bin())
        .args(["run", "--timeout", "30", "--", "/bin/true"])
        .status()
        .unwrap();
    let elapsed = start.elapsed();

    assert!(status.success());
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "fast exit should not wait for timeout, took {elapsed:?}"
    );
}

fn cgroup_available() -> bool {
    // Probe the exact controller set the test below needs. cgroups
    // v2 can be present while the cpu/memory/pids controllers are
    // not delegated to this cgroup (containers, non-delegated user
    // sessions) — the launch then fails for an environment reason
    // the assertion cannot influence, so the probe must use the
    // same flags or the test fails instead of skipping.
    Command::new(arapuca_bin())
        .args([
            "run",
            "--memory",
            "256",
            "--cpus",
            "200",
            "--pids",
            "100",
            "--",
            "/bin/true",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn resource_limits_flag_accepted() {
    if !cgroup_available() {
        eprintln!("skipping: cgroups not available or controllers not delegated");
        return;
    }
    let status = Command::new(arapuca_bin())
        .args([
            "run",
            "--memory",
            "256",
            "--cpus",
            "200",
            "--pids",
            "100",
            "--",
            "/bin/true",
        ])
        .status()
        .unwrap();
    assert!(status.success());
}

// ─── Error handling tests ────────────────────────────────────

/// The zero-confinement escape hatch parses everywhere and is inert
/// on platforms with a real sandbox backend (and load-bearing only
/// where the launch would otherwise be refused).
#[test]
fn unsupported_platform_flag_accepted() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--i-know-its-unsupported", "--", "/bin/true"])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn unknown_flag_exits_125() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--bogus", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn no_command_exits_125() {
    let status = Command::new(arapuca_bin()).args(["run"]).status().unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn missing_separator_shows_hint() {
    let output = Command::new(arapuca_bin())
        .args(["run", "/bin/ls"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(125));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("did you forget"),
        "should show hint about missing '--': {stderr}"
    );
}

#[test]
fn env_override_sandbox_managed_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--env", "HOME=/evil", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(125),
        "overriding HOME should be rejected"
    );
}

// ─── Env injection tests ─────────────────────────────────────

#[test]
fn env_dangerous_var_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--env", "LD_PRELOAD=/evil.so", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(125),
        "LD_PRELOAD should be rejected at CLI layer"
    );
}

#[test]
fn env_arapuca_prefix_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--env", "ARAPUCA_READ_PATHS=/", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(125),
        "ARAPUCA_* vars should be rejected at CLI layer"
    );
}

#[test]
fn env_interpreter_injection_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--env", "BASH_ENV=/evil", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(125),
        "BASH_ENV should be rejected at CLI layer"
    );
}

// ─── Validation edge case tests ──────────────────────────────

#[test]
fn volume_relative_path_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "-v", "relative/path", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn volume_empty_path_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "-v", ":ro", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn task_id_traversal_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--task-id", "../../etc", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn timeout_zero_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--timeout", "0", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn env_without_value_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--env", "NOVALUE", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

// ─── --env-file tests ─────────────────────────────────────

/// Write `contents` (one entry per element) to temp files and build a
/// command with those descriptors inherited into the child. `fds`
/// holds the descriptor numbers to pass to `--env-file`; the files
/// are kept alive by the returned value.
struct EnvFileSetup {
    cmd: Command,
    fds: Vec<String>,
    _files: Vec<std::fs::File>,
}

fn env_file_setup(contents: &[&[u8]]) -> EnvFileSetup {
    use std::io::{Seek, Write};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;

    let mut cmd = Command::new(arapuca_bin());
    cmd.arg("run");
    let mut files = Vec::new();
    let mut fds = Vec::new();
    let mut raw_fds = Vec::new();
    for c in contents {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(c).unwrap();
        f.seek(std::io::SeekFrom::Start(0)).unwrap();
        raw_fds.push(f.as_raw_fd());
        fds.push(f.as_raw_fd().to_string());
        files.push(f);
    }
    // SAFETY: the closure only touches the child's descriptor table.
    unsafe {
        cmd.pre_exec(move || {
            for fd in &raw_fds {
                if libc::fcntl(*fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    EnvFileSetup {
        cmd,
        fds,
        _files: files,
    }
}

#[test]
fn env_file_passes_values() {
    let mut setup = env_file_setup(&[b"FOO=bar\nTERM=xterm\n"]);
    let out = setup
        .cmd
        .args(["--env-file", &setup.fds[0], "--", "/usr/bin/env"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "env-file launch should succeed: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("FOO=bar\n"), "FOO missing: {stdout}");
    assert!(stdout.contains("TERM=xterm\n"), "TERM missing: {stdout}");
}

#[test]
fn env_file_repeated_later_wins() {
    let mut setup = env_file_setup(&[b"FOO=first\n", b"FOO=second\n"]);
    let out = setup
        .cmd
        .args([
            "--env-file",
            &setup.fds[0],
            "--env-file",
            &setup.fds[1],
            "--",
            "/usr/bin/env",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("FOO=second"), "later file wins: {stdout}");
    assert_eq!(stdout.matches("FOO=").count(), 1, "no duplicates: {stdout}");
}

#[test]
fn env_file_duplicate_keys_within_file_later_wins() {
    let mut setup = env_file_setup(&[b"K=first\nK=second\n"]);
    let out = setup
        .cmd
        .args(["--env-file", &setup.fds[0], "--", "/usr/bin/env"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("K=second"), "{stdout}");
    assert_eq!(stdout.matches("K=").count(), 1);
}

#[test]
fn env_file_and_env_flag_interleave_left_to_right() {
    // env-file before --env: --env wins.
    let mut setup = env_file_setup(&[b"FOO=fromfile\n"]);
    let out = setup
        .cmd
        .args([
            "--env-file",
            &setup.fds[0],
            "--env",
            "FOO=fromflag",
            "--",
            "/usr/bin/env",
        ])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("FOO=fromflag"));
    // --env before env-file: env-file wins.
    let mut setup = env_file_setup(&[b"FOO=fromfile\n"]);
    let out = setup
        .cmd
        .args([
            "--env",
            "FOO=fromflag",
            "--env-file",
            &setup.fds[0],
            "--",
            "/usr/bin/env",
        ])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("FOO=fromfile"));
}

#[test]
fn env_file_value_may_contain_equals() {
    let mut setup = env_file_setup(&[b"FOO=a=b=c\n"]);
    let out = setup
        .cmd
        .args(["--env-file", &setup.fds[0], "--", "/usr/bin/env"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("FOO=a=b=c\n"));
}

#[test]
fn env_file_empty_file_is_noop() {
    let mut setup = env_file_setup(&[b""]);
    let out = setup
        .cmd
        .args(["--env-file", &setup.fds[0], "--", "/usr/bin/env"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "empty env file should be a no-op: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn env_file_malformed_fails_closed_target_not_run() {
    let dir = tempfile::tempdir().unwrap();
    let dir_str = dir.path().to_str().unwrap().to_string();
    let marker = dir.path().join("target-ran");
    let marker_str = marker.to_str().unwrap().to_string();
    let mut setup = env_file_setup(&[b"FOO=bar\nNOT_A_PAIR\n"]);
    // -v grants the marker directory; without it the target could
    // not create the marker anyway and the assertion would be
    // vacuous.
    let out = setup
        .cmd
        .args([
            "-v",
            &dir_str,
            "--env-file",
            &setup.fds[0],
            "--",
            "/usr/bin/touch",
            &marker_str,
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125));
    assert!(!marker.exists(), "target must not run on malformed input");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("line 2"), "error names the line: {stderr}");
}

#[test]
fn env_file_valid_input_target_runs() {
    // Positive control for the malformed case: same setup, valid
    // file, the target runs and creates the marker.
    let dir = tempfile::tempdir().unwrap();
    let dir_str = dir.path().to_str().unwrap().to_string();
    let marker = dir.path().join("target-ran");
    let marker_str = marker.to_str().unwrap().to_string();
    let mut setup = env_file_setup(&[b"FOO=bar\n"]);
    let out = setup
        .cmd
        .args([
            "-v",
            &dir_str,
            "--env-file",
            &setup.fds[0],
            "--",
            "/usr/bin/touch",
            &marker_str,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "target should run on valid input: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(marker.exists(), "marker proves the target executed");
}

#[test]
fn env_file_blocked_var_rejected() {
    let mut setup = env_file_setup(&[b"LD_PRELOAD=/evil.so\n"]);
    let out = setup
        .cmd
        .args(["--env-file", &setup.fds[0], "--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&out.stderr).contains("LD_PRELOAD"));
}

#[test]
fn env_file_sandbox_managed_key_rejected() {
    let mut setup = env_file_setup(&[b"HOME=/evil\n"]);
    let out = setup
        .cmd
        .args(["--env-file", &setup.fds[0], "--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125));
}

#[test]
fn env_file_non_utf8_rejected() {
    let mut setup = env_file_setup(&[b"K=\xff\xfe\n"]);
    let out = setup
        .cmd
        .args(["--env-file", &setup.fds[0], "--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125));
}

#[test]
fn env_file_oversize_value_rejected() {
    let big = format!("BIG={}\n", "x".repeat(5000));
    let mut setup = env_file_setup(&[big.as_bytes()]);
    let out = setup
        .cmd
        .args(["--env-file", &setup.fds[0], "--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125));
}

#[test]
fn env_file_bad_fd_rejected() {
    let out = Command::new(arapuca_bin())
        .args(["run", "--env-file", "1048576", "--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125));
}

#[test]
fn env_file_invalid_fd_string_rejected() {
    let out = Command::new(arapuca_bin())
        .args(["run", "--env-file", "abc", "--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125));
}

#[test]
fn env_file_merged_over_limit_rejected() {
    // 600 + 600 unique entries across two files exceed the merged cap.
    let big1: String = (0..600).map(|i| format!("A{i}=1\n")).collect();
    let big2: String = (0..600).map(|i| format!("B{i}=1\n")).collect();
    let mut setup = env_file_setup(&[big1.as_bytes(), big2.as_bytes()]);
    let out = setup
        .cmd
        .args([
            "--env-file",
            &setup.fds[0],
            "--env-file",
            &setup.fds[1],
            "--",
            "/bin/true",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&out.stderr).contains("1024"));
}

#[test]
fn env_file_merged_overlap_deduplicated_before_cap() {
    // 600 + 600 overlapping keys = 600 unique entries: within the cap.
    let big1: String = (0..600).map(|i| format!("K{i}=1\n")).collect();
    let big2: String = (0..600).map(|i| format!("K{i}=2\n")).collect();
    let mut setup = env_file_setup(&[big1.as_bytes(), big2.as_bytes()]);
    let out = setup
        .cmd
        .args([
            "--env-file",
            &setup.fds[0],
            "--env-file",
            &setup.fds[1],
            "--",
            "/bin/true",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "overlap must be deduplicated before the cap: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn env_file_exactly_1024_merged_accepted() {
    // 512 + 512 unique entries = exactly 1024: within the cap.
    let big1: String = (0..512).map(|i| format!("A{i}=1\n")).collect();
    let big2: String = (0..512).map(|i| format!("B{i}=1\n")).collect();
    let mut setup = env_file_setup(&[big1.as_bytes(), big2.as_bytes()]);
    let out = setup
        .cmd
        .args([
            "--env-file",
            &setup.fds[0],
            "--env-file",
            &setup.fds[1],
            "--",
            "/bin/true",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "exactly 1024 entries must be accepted: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn env_over_1024_entries_without_env_file_accepted() {
    // Legacy --env-only callers are NOT capped: the 1024-entry limit
    // is part of the env-file contract, not a new restriction on
    // the old flag.
    let mut args: Vec<String> = vec!["run".to_string()];
    for i in 0..1025 {
        args.push("--env".to_string());
        args.push(format!("K{i}=v"));
    }
    args.extend(["--".to_string(), "/bin/true".to_string()]);
    let output = Command::new(arapuca_bin()).args(&args).output().unwrap();
    assert!(
        output.status.success(),
        "--env-only launcher forwarding >1024 vars must not regress: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
}

// ─── --allow-host tests ──────────────────────────────────────

#[test]
fn allow_host_invalid_format_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--allow-host", "noport", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn allow_host_port_zero_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--allow-host", "host:0", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn allow_host_invalid_hostname_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--allow-host", "bad host:443", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn allow_host_consecutive_dots_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--allow-host", "host..com:443", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn allow_host_port_overflow_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--allow-host", "host:65536", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn allow_host_wildcard_accepted() {
    // *.domain:port should be accepted as a valid wildcard.
    // We can't test the actual proxy tunnel without netns, but
    // we can verify the flag parses without error by checking
    // that it doesn't exit 125 (validation errors).
    // If netns is unavailable, the sandbox launch may fail, but
    // the flag parsing itself should succeed.
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--allow-host",
            "*.googleapis.com:443",
            "--",
            "/bin/true",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("invalid"),
        "wildcard --allow-host should be accepted: {stderr}"
    );
}

#[test]
fn allow_host_wildcard_empty_domain_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--allow-host", "*.:443", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn allow_host_bare_star_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--allow-host", "*:443", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn allow_host_double_star_rejected() {
    let status = Command::new(arapuca_bin())
        .args([
            "run",
            "--allow-host",
            "**.example.com:443",
            "--",
            "/bin/true",
        ])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn no_allow_host_does_not_set_proxy() {
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--",
            "/bin/sh",
            "-c",
            "echo proxy=${HTTPS_PROXY:-unset}",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("proxy=unset"),
        "HTTPS_PROXY should not be set without --allow-host: {stdout}"
    );
}

fn netns_available() -> bool {
    Command::new("unshare")
        .args(["--user", "--net", "--map-current-user", "--", "/bin/true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn allow_host_sets_https_proxy() {
    if !netns_available() {
        eprintln!("skipping: netns not available");
        return;
    }
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--allow-host",
            "example.com:443",
            "--",
            "/bin/sh",
            "-c",
            "echo proxy=${HTTPS_PROXY:-unset}",
        ])
        .output()
        .unwrap();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("loopback") || stderr.contains("Operation not permitted") {
            eprintln!("skipping: netns not functional: {stderr}");
            return;
        }
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("http://127.0.0.1:"),
        "HTTPS_PROXY should be set with --allow-host: {stdout}"
    );
}

#[test]
fn bridge_proxy_vars_replace_caller_values() {
    // The bridge's proxy env must REPLACE a caller-set value, not
    // append: env readers resolve the first entry of a duplicated
    // key, so an appended injection would leave the caller's stale
    // value winning inside the namespace, silently breaking egress
    // for env-honoring targets.
    if !netns_available() {
        eprintln!("skipping: netns not available");
        return;
    }
    let output = Command::new(arapuca_bin())
        .env("HTTP_PROXY", "http://caller-stale.example:1")
        .env("http_proxy", "http://caller-stale.example:1")
        .env("NO_PROXY", "caller.example")
        .args([
            "run",
            "--allow-host",
            "example.com:443",
            "--",
            "/bin/sh",
            "-c",
            "echo http=${HTTP_PROXY:-unset} no=${NO_PROXY:-unset}",
        ])
        .output()
        .unwrap();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("loopback") || stderr.contains("Operation not permitted") {
            eprintln!("skipping: netns not functional: {stderr}");
            return;
        }
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("http=http://127.0.0.1:"),
        "the bridge's proxy value must win over the caller's: {stdout}"
    );
    assert!(
        stdout.contains("no=127.0.0.1,localhost,::1"),
        "the bridge's NO_PROXY must win over the caller's: {stdout}"
    );
    assert!(
        !stdout.contains("caller-stale"),
        "no caller proxy value may survive: {stdout}"
    );
}

// ─── Seccomp profile tests ───────────────────────────────────

#[test]
fn seccomp_baseline_runs_successfully() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--seccomp", "baseline", "--", "/bin/true"])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn seccomp_strict_runs_successfully() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--seccomp", "strict", "--", "/bin/true"])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn seccomp_invalid_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--seccomp", "bogus", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
}

#[test]
fn seccomp_baseline_includes_proc_sys() {
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--seccomp",
            "baseline",
            "--",
            "/bin/sh",
            "-c",
            "test -r /proc/self/cgroup && echo proc_ok || echo proc_fail",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("proc_ok"),
        "baseline should grant /proc access: {stdout}"
    );
}

#[test]
fn seccomp_strict_blocks_network_socket() {
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--seccomp",
            "strict",
            "--",
            "/bin/sh",
            "-c",
            "python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_STREAM)' 2>&1; echo exit=$?",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("Operation not permitted")
            || combined.contains("EPERM")
            || combined.contains("exit=1"),
        "strict should block AF_INET: {combined}"
    );
}

#[test]
fn seccomp_baseline_allows_network_socket() {
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--seccomp",
            "baseline",
            "--",
            "/bin/sh",
            "-c",
            "python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_STREAM); print(\"INET_OK\")' 2>&1",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("INET_OK"),
        "baseline should allow AF_INET: {stdout}"
    );
}

#[test]
fn seccomp_baseline_blocks_ptrace() {
    if !Command::new("strace")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("skipping: requires strace");
        return;
    }
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--seccomp",
            "baseline",
            "--",
            "/bin/sh",
            "-c",
            "strace -e trace=none /bin/true 2>&1; echo exit=$?",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("exit=159") || stdout.contains("exit=137"),
        "baseline should block ptrace (strace): {stdout}"
    );
}

#[test]
fn seccomp_strict_blocks_proc_read() {
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--seccomp",
            "strict",
            "--",
            "/bin/sh",
            "-c",
            "cat /proc/self/cgroup 2>&1 && echo proc_ok || echo proc_fail",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("proc_fail") || stdout.contains("Permission denied"),
        "strict should block /proc reads: {stdout}"
    );
}

// ─── PTY mode tests ──────────────────────────────────────────

#[test]
fn tty_flag_requires_terminal_stdin() {
    let output = Command::new(arapuca_bin())
        .args(["run", "-t", "--", "/bin/true"])
        .stdin(std::process::Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(125),
        "-t with piped stdin should exit 125"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("terminal"),
        "should mention terminal requirement: {stderr}"
    );
}

#[test]
fn tty_long_flag_works() {
    let output = Command::new(arapuca_bin())
        .args(["run", "--tty", "--", "/bin/true"])
        .stdin(std::process::Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(125),
        "--tty with piped stdin should exit 125"
    );
}

// ─── PTY I/O loop tests ───────────────────────────────────────
//
// These require a real PTY via script(1). Skipped if script is
// not available or cannot allocate a PTY.

fn pty_available() -> bool {
    script_command("/bin/true")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Build a `script(1)` command that works on both GNU (Linux) and
/// BSD (macOS). GNU: `script -q -c 'cmd' /dev/null`. BSD: `script
/// -q /dev/null cmd`.
fn script_command(inner_cmd: &str) -> Command {
    let mut cmd = Command::new("script");
    if cfg!(target_os = "linux") {
        cmd.args(["-q", "-c", inner_cmd, "/dev/null"]);
    } else {
        // BSD/macOS: script -q /dev/null <shell> -c <cmd>
        cmd.args(["-q", "/dev/null", "/bin/sh", "-c", inner_cmd]);
    }
    cmd
}

#[test]
fn pty_bidirectional_io_no_deadlock() {
    if !pty_available() {
        eprintln!("skipping: script(1) not available for PTY allocation");
        return;
    }

    let arapuca = arapuca_bin();
    let inner = format!(
        "{} run --seccomp baseline -t -- /bin/sh -c \
         'dd if=/dev/zero bs=4096 count=16 2>/dev/null; echo PTY_IO_OK'",
        arapuca.display()
    );
    let mut child = script_command(&inner)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    // Drain output concurrently: the inner dd pushes 64 KiB through
    // the PTY, which exceeds the pipe capacity — reading only after
    // wait() would deadlock the harness itself and mask what the
    // test actually verifies (arapuca's PTY passthrough draining).
    let stdout_handle = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = String::new();
            use std::io::Read;
            let _ = out.read_to_string(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = String::new();
            use std::io::Read;
            let _ = err.read_to_string(&mut buf);
            buf
        })
    });

    let result = wait_with_timeout(&mut child, std::time::Duration::from_secs(15));
    match result {
        Some(status) => {
            let stdout = stdout_handle
                .map(|h| h.join().unwrap_or_default())
                .unwrap_or_default();
            let _stderr = stderr_handle
                .map(|h| h.join().unwrap_or_default())
                .unwrap_or_default();
            let clean = stdout.replace('\r', "");
            assert!(
                clean.contains("PTY_IO_OK"),
                "PTY I/O should complete without deadlock: {clean}"
            );
            assert!(status.success(), "should exit 0, got {:?}", status.code());
        }
        None => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("PTY I/O deadlock: timed out after 15 seconds");
        }
    }
}

/// Wait for a child process with a timeout. Returns None on timeout.
fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout: std::time::Duration,
) -> Option<std::process::ExitStatus> {
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if start.elapsed() > timeout {
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(_) => return None,
        }
    }
}

// ─── --cwd tests ─────────────────────────────────────────────

#[test]
fn cwd_sets_working_directory() {
    let dir = tempfile::tempdir().unwrap();
    let canonical = dir.path().canonicalize().unwrap();
    let canonical_str = canonical.to_str().unwrap();
    let vol = format!("{canonical_str}:ro");

    let output = Command::new(arapuca_bin())
        .args(["run", "--cwd", canonical_str, "-v", &vol, "--", "/bin/pwd"])
        .output()
        .unwrap();

    assert!(output.status.success(), "pwd should succeed with --cwd");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        canonical_str,
        "working directory should match --cwd"
    );
}

#[test]
fn cwd_without_mount_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--cwd", "/opt", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(125),
        "--cwd without matching mount should exit 125"
    );
}

#[test]
fn cwd_relative_path_rejected() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--cwd", "./relative", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(125),
        "--cwd with relative path should exit 125"
    );
}

#[test]
fn cwd_nonexistent_path_rejected() {
    let status = Command::new(arapuca_bin())
        .args([
            "run",
            "--cwd",
            "/nonexistent-arapuca-test-path",
            "-v",
            "/nonexistent-arapuca-test-path:ro",
            "--",
            "/bin/true",
        ])
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(125),
        "--cwd with nonexistent path should exit 125"
    );
}

#[test]
fn cwd_symlink_outside_mount_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("escape");
    std::os::unix::fs::symlink("/etc", &link).unwrap();

    let canonical = dir.path().canonicalize().unwrap();
    let dir_str = canonical.to_str().unwrap();
    let vol = format!("{dir_str}:ro");
    let link_str = link.to_str().unwrap();

    let status = Command::new(arapuca_bin())
        .args(["run", "--cwd", link_str, "-v", &vol, "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(125),
        "--cwd symlink pointing outside mount should exit 125"
    );
}

#[test]
fn cwd_file_not_directory_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("not-a-dir.txt");
    std::fs::write(&file, "").unwrap();

    let canonical = dir.path().canonicalize().unwrap();
    let dir_str = canonical.to_str().unwrap();
    let vol = format!("{dir_str}:ro");
    let file_str = file.to_str().unwrap();

    let status = Command::new(arapuca_bin())
        .args(["run", "--cwd", file_str, "-v", &vol, "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(125),
        "--cwd pointing to a file should exit 125"
    );
}

#[test]
fn cwd_tmp_rejected_without_explicit_grant() {
    // /tmp is intentionally NOT a default read path (host-shared temp
    // dirs must not be visible unless explicitly granted via -v).
    let status = Command::new(arapuca_bin())
        .args(["run", "--cwd", "/tmp", "--", "/bin/pwd"])
        .status()
        .unwrap();
    assert!(
        !status.success(),
        "--cwd /tmp should be rejected without an explicit -v grant"
    );
}

#[test]
fn cwd_tmp_with_explicit_grant() {
    let expected = std::path::PathBuf::from("/tmp").canonicalize().unwrap();
    let expected_str = expected.to_str().unwrap();

    let output = Command::new(arapuca_bin())
        .args(["run", "--cwd", "/tmp", "-v", "/tmp:ro", "--", "/bin/pwd"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "--cwd /tmp should work once /tmp is explicitly granted via -v"
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        expected_str,
        "working directory should be /tmp (canonicalized)"
    );
}

#[test]
fn tmp_read_blocked_by_default() {
    // Landlock-level read denial: /tmp is in no default path list,
    // so an ungranted read must fail inside the sandbox, not only a
    // write. The unit tests pin path-list membership; this pins the
    // enforcement end-to-end, against the real /tmp of the host.
    let file = tempfile::NamedTempFile::new_in("/tmp").unwrap();
    let path = file.path().display().to_string();

    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--",
            "/bin/sh",
            "-c",
            &format!("cat {path} >/dev/null 2>&1 && echo READ_OK || echo READ_BLOCKED"),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("READ_BLOCKED"),
        "reading from /tmp should be denied by default: {stdout}"
    );
}

#[test]
fn cwd_subdirectory_of_mount_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("child");
    std::fs::create_dir(&sub).unwrap();

    let canonical_dir = dir.path().canonicalize().unwrap();
    let canonical_sub = sub.canonicalize().unwrap();
    let dir_str = canonical_dir.to_str().unwrap();
    let sub_str = canonical_sub.to_str().unwrap();
    let vol = format!("{dir_str}:ro");

    let output = Command::new(arapuca_bin())
        .args(["run", "--cwd", sub_str, "-v", &vol, "--", "/bin/pwd"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "--cwd subdirectory of mount should succeed"
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        sub_str,
        "working directory should match --cwd subdirectory"
    );
}

#[test]
fn cwd_path_traversal_resolved() {
    let status = Command::new(arapuca_bin())
        .args(["run", "--cwd", "/tmp/../etc", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(125),
        "--cwd with path traversal should resolve and be rejected"
    );
}

#[test]
fn cwd_with_write_mount_allows_writing() {
    let dir = tempfile::tempdir().unwrap();
    let canonical = dir.path().canonicalize().unwrap();
    let dir_str = canonical.to_str().unwrap();

    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--cwd",
            dir_str,
            "-v",
            dir_str,
            "--",
            "/bin/sh",
            "-c",
            "echo ok > testfile && cat testfile",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "--cwd with rw mount should allow writes"
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "ok",
        "write to cwd should succeed with rw mount"
    );
}

// ─── /tmp access restriction tests ─────────────────────────────

#[test]
fn private_tmpdir_writable_but_slash_tmp_blocked() {
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--",
            "/bin/sh",
            "-c",
            "touch \"$TMPDIR/ok\" && echo TMPDIR_OK; \
             touch /tmp/arapuca-tmp-test-fail 2>/dev/null && echo TMP_WRITABLE || echo TMP_BLOCKED",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("TMPDIR_OK"),
        "private temp dir should be writable: {stdout}"
    );
    assert!(
        stdout.contains("TMP_BLOCKED"),
        "/tmp should not be accessible by default: {stdout}"
    );
}

#[test]
fn etc_containers_enumerable_by_default() {
    // Regression: container tooling (podman, buildah) enumerates
    // /etc/containers during configuration parsing. Individual file
    // reads under granted files worked, but directory enumeration
    // needs the directory itself in the read paths.
    if !std::path::Path::new("/etc/containers").is_dir() {
        // Minimal container images ship no /etc/containers; the
        // default-read-paths oracle needs the directory to exist on
        // the host.
        eprintln!("skipping: /etc/containers does not exist on this host");
        return;
    }
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--",
            "/bin/sh",
            "-c",
            "ls /etc/containers >/dev/null && echo LS_OK",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("LS_OK"),
        "ls /etc/containers should succeed by default: {stdout}"
    );
}

// ─── --deny-network tests ─────────────────────────────────────

fn netns_root_available() -> bool {
    Command::new("unshare")
        .args(["--user", "--net", "--map-root-user", "--", "/bin/true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn deny_network_resolv_conf_override() {
    if !netns_root_available() {
        eprintln!("skipping: unshare --user --net --map-root-user not available");
        return;
    }
    let output = Command::new("unshare")
        .args(["--user", "--net", "--mount", "--map-root-user", "--"])
        .arg(arapuca_bin())
        .args([
            "run",
            "--deny-network",
            "--seccomp",
            "baseline",
            "--",
            "/bin/sh",
            "-c",
            "cat /etc/resolv.conf",
        ])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "deny-network should succeed (exit {:?}):\nstdout: {stdout}\nstderr: {stderr}",
        output.status.code(),
    );
    assert!(
        stdout.contains("nameserver 127.0.0.1"),
        "resolv.conf should be overridden to 127.0.0.1, got: {stdout}"
    );
}

#[test]
fn deny_network_dns_nxdomain() {
    if !netns_root_available() {
        eprintln!("skipping: unshare --user --net --map-root-user not available");
        return;
    }
    if Command::new("nslookup")
        .arg("-version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_err()
    {
        eprintln!("skipping: nslookup not available");
        return;
    }
    let output = Command::new("unshare")
        .args(["--user", "--net", "--mount", "--map-root-user", "--"])
        .arg(arapuca_bin())
        .args([
            "run",
            "--deny-network",
            "--seccomp",
            "baseline",
            "--",
            "/bin/sh",
            "-c",
            "nslookup example.com 2>&1; true",
        ])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "deny-network should succeed (exit {:?}):\nstdout: {stdout}\nstderr: {stderr}",
        output.status.code(),
    );
    assert!(
        stdout.contains("NXDOMAIN") || stdout.contains("server can't find"),
        "DNS query should get NXDOMAIN, got: {stdout}"
    );
}

#[test]
fn deny_network_with_allow_host_rejected() {
    let output = Command::new(arapuca_bin())
        .args([
            "run",
            "--deny-network",
            "--allow-host",
            "example.com:443",
            "--",
            "/bin/true",
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(125));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("mutually exclusive"),
        "should reject combination, got: {stderr}"
    );
}

// ─── --proxy-socket tests ─────────────────────────────────────

#[test]
fn proxy_socket_flag_accepted_and_netns_active() {
    // A dummy UDS listener stands in for the caller's relay: the
    // bridge connects lazily, so accepting nothing is fine — the
    // run succeeding proves the flag is wired through to a netns
    // launch with the bridge pointed at the socket.
    if !netns_available() {
        // The launch shape needs unshare --user --net; container
        // runtimes without CAP_SYS_ADMIN deny it.
        eprintln!("skipping: user/network namespaces unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("relay.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();

    let out = Command::new(arapuca_bin())
        .args(["run", "--proxy-socket"])
        .arg(&sock)
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(
            // The loopback interface must be UP, not merely present:
            // `ip link show lo` succeeds on a down interface too, so
            // match the flag. `state UNKNOWN` is normal for lo, the
            // flags list is what reports the link state.
            "ip -o link show lo 2>/dev/null | grep -q '<LOOPBACK,UP' && echo LO_UP; \\
             cat /proc/self/uid_map | head -1 > /dev/null && echo UIDMAP_OK",
        )
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("LO_UP") && stdout.contains("UIDMAP_OK"),
        "proxy-socket run should launch in a user+network namespace: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn proxy_socket_flag_validation() {
    // Relative path rejected.
    let out = Command::new(arapuca_bin())
        .args(["run", "--proxy-socket", "relative/sock", "--", "/bin/true"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(125), "stderr: {stderr}");
    assert!(stderr.contains("must be absolute"), "{stderr}");

    // Colon in path rejected (bridge env encoding).
    let out = Command::new(arapuca_bin())
        .args(["run", "--proxy-socket", "/tmp/a:b.sock", "--", "/bin/true"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(125), "stderr: {stderr}");
    assert!(stderr.contains("':'"), "{stderr}");

    // Mutual exclusion with --allow-host.
    let out = Command::new(arapuca_bin())
        .args([
            "run",
            "--proxy-socket",
            "/tmp/x.sock",
            "--allow-host",
            "example.com:443",
            "--",
            "/bin/true",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(125), "stderr: {stderr}");
    assert!(stderr.contains("mutually exclusive"), "{stderr}");
}

#[test]
fn proxy_socket_exports_no_proxy_for_loopback() {
    // The bridge exports HTTP(S)_PROXY pointing at itself. Loopback
    // must be excluded from proxying: the bridge is the namespace's
    // only loopback listener, so routing a loopback destination
    // through it loops back into the bridge. Env-honoring clients
    // that CONNECT-tunnel http origins (undici's EnvHttpProxyAgent
    // with proxyTunnel, i.e. the pi agent runtime) would otherwise
    // wrap their bridge-directed API traffic in a CONNECT the far
    // end of the relay cannot answer.
    if !netns_available() {
        eprintln!("skipping: user/network namespaces unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("relay.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();

    let out = Command::new(arapuca_bin())
        .args(["run", "--proxy-socket"])
        .arg(&sock)
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg("env | grep -i proxy")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("HTTP_PROXY=http://127.0.0.1:18080"),
        "proxy var not exported: {stdout}"
    );
    for var in ["NO_PROXY", "no_proxy"] {
        assert!(
            stdout.contains(&format!("{var}=127.0.0.1,localhost,::1")),
            "{var} must exclude loopback: {stdout}"
        );
    }
}

#[test]
fn value_flag_rejects_swallowed_flag() {
    // --task-id must not consume a following flag as its value: the
    // charset allows hyphens, so the old parser silently dropped the
    // denial and launched with the wrong policy.
    let status = Command::new(arapuca_bin())
        .args(["run", "--task-id", "--deny-network", "--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));

    // Same shape for the other string-valued flags.
    for (flag, value) in [
        ("--allow-host", "--deny-network"),
        ("--allow-xpc", "--deny-network"),
    ] {
        let status = Command::new(arapuca_bin())
            .args(["run", flag, value, "--", "/bin/true"])
            .status()
            .unwrap();
        assert_eq!(
            status.code(),
            Some(125),
            "{flag} must reject a dash-prefixed value"
        );
    }
}

#[test]
fn allow_proxy_env_follows_the_egress_gate() {
    // Host-network launch under the baseline tier (INET sockets
    // permitted): proxy vars are re-injected from the launcher's own
    // environment.
    let out = Command::new(arapuca_bin())
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .args([
            "run",
            "--allow-proxy-env",
            "--seccomp",
            "baseline",
            "--",
            "/bin/sh",
            "-c",
            "test -n \"$HTTP_PROXY\"",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "host-network baseline launch should carry HTTP_PROXY: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Same topology under the DEFAULT strict tier: every AF_INET
    // socket() is EPERM'd, so the target has no egress even on the
    // host network. Injecting credentials would hand the untrusted
    // process a secret it can read but never legitimately use.
    let out = Command::new(arapuca_bin())
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .args([
            "run",
            "--allow-proxy-env",
            "--",
            "/bin/sh",
            "-c",
            "test -z \"$HTTP_PROXY\"",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "strict host-network launch must not carry HTTP_PROXY: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The remaining shapes need a network namespace; environments
    // without unprivileged userns (default CI containers) cannot
    // create one, so guard like the other netns-dependent oracles.
    if !netns_root_available() {
        eprintln!("skipping netns-dependent proxy-env shapes: unshare unavailable");
        return;
    }

    // Network namespace without the bridge proxy is loopback-only:
    // injecting proxy credentials there would leak a secret the
    // target can never legitimately use.
    let out = Command::new(arapuca_bin())
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .args([
            "run",
            "--allow-proxy-env",
            "--seccomp",
            "baseline",
            "--deny-network",
            "--",
            "/bin/sh",
            "-c",
            "test -z \"$HTTP_PROXY\"",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "netns launch must not carry HTTP_PROXY: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The CONNECT-proxy shape (namespace + allowed hosts) is the one
    // bridge launch with real egress; under the baseline tier its
    // target may carry the proxy env.
    let out = Command::new(arapuca_bin())
        .env("ALL_PROXY", "http://corp-proxy.example:8080")
        .args([
            "run",
            "--allow-proxy-env",
            "--seccomp",
            "baseline",
            "--allow-host",
            "corp-proxy.example:8080",
            "--",
            "/bin/sh",
            "-c",
            "test -n \"$ALL_PROXY\"",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "connect-proxy baseline launch should carry ALL_PROXY: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // ...and the same shape under the default strict tier has no
    // egress at all (the bridge at 127.0.0.1 is unreachable through
    // the INET socket block), so nothing is injected.
    let out = Command::new(arapuca_bin())
        .env("ALL_PROXY", "http://corp-proxy.example:8080")
        .args([
            "run",
            "--allow-proxy-env",
            "--allow-host",
            "corp-proxy.example:8080",
            "--",
            "/bin/sh",
            "-c",
            "test -z \"$ALL_PROXY\"",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "strict connect-proxy launch must not carry ALL_PROXY: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// ─── Bridge carve, IPv6-mapped spelling ──────────────────────
//
// A dual-stack client spells 127.0.0.1 as ::ffff:127.0.0.1 in an
// AF_INET6 sockaddr -- the JVM does this for every loopback
// connect, so every Java workload in the sandbox hits it. The
// broker must classify the bridge by its normalized address, or
// the bridge itself is refused under the network enforcement the
// audit shape arms.

#[cfg(seccomp_supported)]
fn unotify_available() -> bool {
    arapuca::unotify::unotify_available()
}

#[cfg(seccomp_supported)]
#[test]
fn bridge_carve_matches_the_mapped_spelling() {
    if !unotify_available() {
        eprintln!("skipping: unotify not supported on this kernel");
        return;
    }
    if !netns_available() {
        eprintln!("skipping: network namespace unavailable; bridge carve remains unverified");
        return;
    }
    if !curl_available() {
        eprintln!("skipping: python3 unavailable");
        return;
    }
    if !Command::new("python3")
        .arg("-c")
        .arg("pass")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("skipping: python3 unavailable");
        return;
    }

    // The caller-supplied relay: the bridge relays 127.0.0.1:18080
    // to this socket. Accept one connection and hold it; the probe
    // only needs the connect to succeed.
    let root = tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target"))
        .expect("relay dir under target");
    let relay_path = root.path().join("relay.sock");
    let relay = std::os::unix::net::UnixListener::bind(&relay_path).unwrap();
    let relay_thread = std::thread::spawn(move || {
        let (_stream, _addr) = match relay.accept() {
            Ok(v) => v,
            Err(_) => return,
        };
        // Hold the connection until the test ends.
        std::thread::sleep(std::time::Duration::from_secs(30));
    });

    // The Java shape: an AF_INET6 socket connecting to the mapped
    // spelling of the bridge address. Under --audit-network with a
    // netns the broker enforces the bridge carve, so a string-
    // prefix classification refuses this connect.
    let probe = r#"
import socket, errno, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
rc = s.connect_ex(("::ffff:127.0.0.1", 18080))
assert rc == 0, (rc, errno.errorcode.get(rc))
print("MAPPED_BRIDGE_OK")
"#;
    let output = Command::new(arapuca_bin())
        .args(["run", "--seccomp", "baseline", "--audit-network"])
        .arg("--proxy-socket")
        .arg(&relay_path)
        .args(["--"])
        .args(["python3", "-c", probe])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "the mapped spelling of the bridge address must connect; \
         stdout: {stdout} stderr: {stderr}"
    );
    assert!(
        stdout.contains("MAPPED_BRIDGE_OK"),
        "stdout: {stdout} stderr: {stderr}"
    );
    drop(relay_thread);
}

// ─── --allow-host loopback grants ────────────────────────────
//
// `--allow-host 127.0.0.1:<port>` grants the host's local service
// on that port. Two mechanisms must cooperate: the CONNECT proxy's
// range filter carves out exactly the loopback addresses the
// allowlist names (everything else stays rejected as a pivot), and
// the wrapper's proxy env no longer excludes granted loopback
// hosts from the proxy, so proxy-aware clients route them through
// the proxy instead of dialing the namespace's empty loopback.

#[cfg(seccomp_supported)]
fn curl_available() -> bool {
    Command::new("curl")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// A minimal HTTP server on the host's loopback: answers one
/// request with a fixed body and stops.
#[cfg(seccomp_supported)]
fn spawn_host_listener() -> (u16, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            match listener.accept() {
                Ok((mut s, _)) => {
                    s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                        .unwrap();
                    let mut buf = [0u8; 1024];
                    // Read the request head (the body is empty for
                    // GET); reply regardless of how much arrived.
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nGRANTED");
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return,
            }
            if std::time::Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });
    (port, handle)
}

#[test]
#[cfg(seccomp_supported)]
fn allow_host_loopback_grant_reaches_the_host_service() {
    if !netns_available() {
        eprintln!("skipping: network namespace unavailable; loopback grant remains unverified");
        return;
    }
    if !curl_available() {
        eprintln!("skipping: curl unavailable");
        return;
    }

    let (port, server) = spawn_host_listener();
    let granted = format!("127.0.0.1:{port}");

    // Positive: the granted endpoint is reachable through the proxy
    // chain. --proxytunnel because the proxy speaks CONNECT: plain
    // http-via-proxy (absolute-URI GET) is not a shape the proxy
    // answers, for any allowed host -- tunneling clients
    // (curl --proxytunnel, undici's proxyTunnel, https://) are the
    // supported shapes.
    let output = Command::new(arapuca_bin())
        .args(["run", "--seccomp", "baseline", "--allow-host"])
        .arg(&granted)
        .args(["--"])
        .args(["curl", "-s", "--max-time", "15", "--proxytunnel"])
        .arg(format!("http://{granted}/"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "the granted loopback endpoint must be reachable: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "GRANTED",
        "the relayed body must arrive, got: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    server.join().unwrap();

    // The forward-GET shape: what every standard HTTP client sends
    // for plain http:// URLs through a proxy -- no --proxytunnel, no
    // special client modes. The proxy forwards the absolute-URI
    // request and relays the response.
    let (port2, server3) = spawn_host_listener();
    let granted2 = format!("127.0.0.1:{port2}");
    let output = Command::new(arapuca_bin())
        .args(["run", "--seccomp", "baseline", "--allow-host"])
        .arg(&granted2)
        .args(["--"])
        .args(["curl", "-s", "--max-time", "15"])
        .arg(format!("http://{granted2}/"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "plain http through the proxy env must just work: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "GRANTED",
        "the forwarded response body must arrive, got: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    server3.join().unwrap();

    // Negative: the port next to the grant. Same address, no
    // grant -- the proxy's allowlist gate refuses the tunnel.
    // Nothing listens there: bind and drop the listener, so a
    // failure must come from the gate, not a connection refusal.
    let dark = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let output = Command::new(arapuca_bin())
        .args(["run", "--seccomp", "baseline", "--allow-host"])
        .arg(&granted)
        .args(["--"])
        .args(["curl", "-s", "--max-time", "15", "--proxytunnel"])
        .arg(format!("http://127.0.0.1:{dark}/"))
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "an un-granted port on a granted host must stay refused"
    );
}
