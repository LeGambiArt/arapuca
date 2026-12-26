//! macOS Seatbelt integration tests.
//!
//! Exercises the darwin sandbox-exec launch chain end-to-end:
//! profile generation, path canonicalization, pipe FD inheritance,
//! and Seatbelt enforcement of deny-default policy.
//!
//! Requires macOS with `sandbox-exec` available.
#![cfg(target_os = "macos")]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs as unix_fs;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::PathBuf;

use arapuca::platform::{Sandbox, new};
use arapuca::{Config, Profile};

fn pipe_pair() -> (File, File) {
    let mut fds = [0i32; 2];
    let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(ret, 0, "pipe() failed");
    for &fd in &fds {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(flags >= 0, "fcntl F_GETFD failed");
        let ret = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        assert!(ret >= 0, "fcntl F_SETFD CLOEXEC failed");
    }
    unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) }
}

fn base_config(task_id: &str) -> Config {
    Config {
        profile: Profile::default(),
        socket_dir: PathBuf::new(),
        task_id: task_id.into(),
        phase: "test".into(),
        work_dir: None,
        stdin: None,
        stdout: None,
        stderr: None,
        extra_fds: Vec::new(),
        tty: false,
        network_proxy_socket: None,
        env: Vec::new(),
        audit_sink: None,
        audit_verbosity: arapuca::audit::AuditVerbosity::Standard,
        audit_principal: None,
        audit_correlation_id: None,
    }
}

// ── Smoke tests ────────────────────────────────────────────────

/// Basic launch through sandbox-exec: capture stdout from /bin/echo.
///
/// Implicitly covers:
/// - Bug #2 (empty socket_dir): base_config uses PathBuf::new()
/// - Bug #3 (dyld bootstrap): without the (literal "/") fix, the
///   process would SIGABRT before producing output
#[test]
fn seatbelt_echo_stdout() {
    let (stdout_r, stdout_w) = pipe_pair();
    let (_stderr_r, stderr_w) = pipe_pair();

    let mut cfg = base_config("darwin-echo");
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/echo", &["hello"]).unwrap();

    drop(stdout_w);
    drop(stderr_w);

    let mut stdout = String::new();
    stdout_r.take(4096).read_to_string(&mut stdout).unwrap();

    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(status.success(), "echo should exit 0");
    assert_eq!(stdout.trim(), "hello");
}

/// An additional XPC service compiles into a valid Seatbelt profile.
#[test]
fn seatbelt_additional_xpc_service_launches() {
    let mut cfg = base_config("darwin-xpc-service");
    cfg.profile.mach_lookup_services = vec!["mul-xpc (Apple)_OpenStep".into()];

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/usr/bin/true", &[]).unwrap();
    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(
        status.success(),
        "XPC service profile should launch /usr/bin/true"
    );
}

/// The pcblist sysctl denials must bite end to end: netstat's
/// socket-table dump must fail with EPERM inside the sandbox.
/// Under the allowlist model the filterless (deny sysctl-read)
/// enforces this; the trailing net.inet* prefix denies are defense
/// in depth for a future allowlist widening (no allowlist entry
/// matches that family today, so the test pins the denial, not a
/// precedence matchup).
#[test]
fn seatbelt_pcblist_denials_still_bite() {
    // stderr is the asserted channel. stdout goes to /dev/null: a
    // regression that lets netstat succeed would fill the stdout
    // pipe and deadlock the child while the test drains stderr.
    let devnull = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let (stderr_r, stderr_w) = pipe_pair();

    let mut cfg = base_config("darwin-sysctl");
    cfg.stdout = Some(devnull.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/usr/sbin/netstat", &["-an"]).unwrap();

    drop(devnull);
    drop(stderr_w);

    let mut stderr = String::new();
    stderr_r.take(1 << 20).read_to_string(&mut stderr).unwrap();
    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(
        stderr.contains("Operation not permitted"),
        "pcblist sysctl reads must EPERM inside the sandbox; \
         a silent success means the sysctl denies stopped \
         biting: {stderr}"
    );
    assert!(
        stderr.contains("pcblist"),
        "the denial must be the pcblist sysctls, not something else: {stderr}"
    );
    let _ = status; // netstat's exit code is not load-bearing here
}

/// stdin→stdout relay via /bin/cat through sandbox-exec.
/// Proves bidirectional pipe FD inheritance survives the wrapper.
#[test]
fn seatbelt_stdin_stdout_relay() {
    let (stdin_r, mut stdin_w) = pipe_pair();
    let (stdout_r, stdout_w) = pipe_pair();
    let (_stderr_r, stderr_w) = pipe_pair();

    let mut cfg = base_config("darwin-relay");
    cfg.stdin = Some(stdin_r.as_raw_fd());
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/cat", &[]).unwrap();

    drop(stdin_r);
    drop(stdout_w);
    drop(stderr_w);

    stdin_w.write_all(b"relay-test\n").unwrap();
    drop(stdin_w);

    let mut stdout = String::new();
    stdout_r.take(4096).read_to_string(&mut stdout).unwrap();

    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(status.success(), "cat should exit 0");
    assert_eq!(stdout.trim(), "relay-test");
}

// ── Regression tests ───────────────────────────────────────────

/// Regression for bug #4: symlinked cmd path must be canonicalized.
///
/// Creates a shell script in one temp dir and a symlink to it in
/// another. The profile's exec_paths will contain the canonical
/// (real) dir. Without the cmd canonicalization fix, Seatbelt
/// denies exec because the symlink path doesn't match.
///
/// Uses a shell script instead of copying /bin/echo because macOS
/// code signing enforcement kills copied system binaries.
///
/// CRITICAL: must NOT use /bin/echo directly — /bin is a hardcoded
/// system exec path and would pass regardless of the fix.
#[test]
fn seatbelt_symlink_cmd_resolves() {
    let real_dir = tempfile::tempdir().unwrap();
    let link_dir = tempfile::tempdir().unwrap();

    let real_path = fs::canonicalize(real_dir.path()).unwrap();
    let link_path = fs::canonicalize(link_dir.path()).unwrap();

    let real_script = real_path.join("test-echo.sh");
    fs::write(&real_script, "#!/bin/sh\necho symlink-ok\n").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&real_script, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let link_script = link_path.join("test-echo-link");
    unix_fs::symlink(&real_script, &link_script).unwrap();

    let (stdout_r, stdout_w) = pipe_pair();
    let (stderr_r, stderr_w) = pipe_pair();

    let mut cfg = base_config("darwin-symlink");
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());
    cfg.profile.read_paths = vec![real_path.clone(), link_path.clone()];

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, link_script.to_str().unwrap(), &[]).unwrap();

    drop(stdout_w);
    drop(stderr_w);

    let mut stdout = String::new();
    stdout_r.take(4096).read_to_string(&mut stdout).unwrap();

    let mut stderr = String::new();
    stderr_r.take(4096).read_to_string(&mut stderr).unwrap();

    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(
        status.success(),
        "symlinked cmd should resolve and exec successfully, \
         exit={:?}, stdout={stdout:?}, stderr={stderr:?}",
        status.code()
    );
    assert_eq!(stdout.trim(), "symlink-ok");
}

/// Regression for bug #1: `@` in paths must be accepted.
///
/// Creates a temp dir with `@` in the name, places a file there,
/// and reads it through the sandbox. Proves `@` flows through
/// profile validation, generation, and sandbox-exec.
#[test]
fn seatbelt_at_sign_in_path() {
    let parent = tempfile::tempdir().unwrap();
    // Canonicalize so Seatbelt path matching works on macOS
    // where /var -> /private/var.
    let parent_canon = fs::canonicalize(parent.path()).unwrap();
    let at_dir = parent_canon.join("test-python@3.14");
    fs::create_dir(&at_dir).unwrap();

    let test_file = at_dir.join("marker.txt");
    fs::write(&test_file, "at-sign-ok\n").unwrap();

    let (stdout_r, stdout_w) = pipe_pair();
    let (stderr_r, stderr_w) = pipe_pair();

    let mut cfg = base_config("darwin-atsign");
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());
    cfg.profile.read_paths = vec![at_dir.clone()];

    let sb = new().unwrap();
    let mut proc = sb
        .launch(&cfg, "/bin/cat", &[test_file.to_str().unwrap()])
        .unwrap();

    drop(stdout_w);
    drop(stderr_w);

    let mut stdout = String::new();
    stdout_r.take(4096).read_to_string(&mut stdout).unwrap();

    let status = proc.wait().unwrap();
    proc.cleanup();

    let mut stderr = String::new();
    stderr_r.take(4096).read_to_string(&mut stderr).unwrap();

    assert!(
        status.success(),
        "cat should read file from @-path, stderr: {stderr}"
    );
    assert_eq!(stdout.trim(), "at-sign-ok");
}

/// Regression for bug #3: /tmp → /private/tmp canonicalization.
///
/// Writes to $TMPDIR inside the sandbox and reads it back. TMPDIR
/// is set to the canonicalized tmp_dir (/private/var/folders/...),
/// proving the symlink resolution works for write paths.
#[test]
fn seatbelt_write_to_tmpdir() {
    let (stdout_r, stdout_w) = pipe_pair();
    let (stderr_r, stderr_w) = pipe_pair();

    let mut cfg = base_config("darwin-tmpdir");
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());

    let sb = new().unwrap();
    let mut proc = sb
        .launch(
            &cfg,
            "/bin/sh",
            &[
                "-c",
                "echo ok > $TMPDIR/write-test && cat $TMPDIR/write-test",
            ],
        )
        .unwrap();

    drop(stdout_w);
    drop(stderr_w);

    let mut stdout = String::new();
    stdout_r.take(4096).read_to_string(&mut stdout).unwrap();

    let mut stderr = String::new();
    stderr_r.take(4096).read_to_string(&mut stderr).unwrap();

    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(
        status.success(),
        "write to TMPDIR should succeed, stderr: {stderr}"
    );
    assert_eq!(stdout.trim(), "ok");
}

// ── Adversarial tests ──────────────────────────────────────────

/// Seatbelt denies reads outside allowed paths.
///
/// Creates a temp file, does NOT add its directory to read_paths,
/// and verifies /bin/cat cannot read it.
#[test]
fn seatbelt_denies_read_outside_paths() {
    let secret_dir = tempfile::tempdir().unwrap();
    let secret_canon = fs::canonicalize(secret_dir.path()).unwrap();
    let secret_file = secret_canon.join("secret.txt");
    fs::write(&secret_file, "should-not-read").unwrap();

    let (_stdout_r, stdout_w) = pipe_pair();
    let (_stderr_r, stderr_w) = pipe_pair();

    let mut cfg = base_config("darwin-deny-read");
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());
    // Deliberately do NOT add secret_dir to read_paths.

    let sb = new().unwrap();
    let mut proc = sb
        .launch(&cfg, "/bin/cat", &[secret_file.to_str().unwrap()])
        .unwrap();

    drop(stdout_w);
    drop(stderr_w);

    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(
        !status.success(),
        "reading outside allowed paths should fail"
    );
}

/// Seatbelt denies directory listings outside explicitly allowed paths.
///
/// Non-root ancestors need metadata access for process startup and path
/// traversal, but must not expose directory contents when no volumes are
/// configured. The shell prints a marker and the command status so a launch
/// failure cannot be mistaken for a successful enforcement check. The root
/// directory is a documented Seatbelt bootstrap exception because dyld
/// requires data access.
#[test]
fn seatbelt_denies_unmounted_directory_listings() {
    for directory in [
        "/opt",
        "/etc",
        "/tmp",
        "/var",
        "/Users",
        "/private",
        "/private/var",
    ] {
        let (stdout_r, stdout_w) = pipe_pair();
        let (stderr_r, stderr_w) = pipe_pair();
        let mut cfg = base_config("darwin-deny-listing");
        cfg.stdout = Some(stdout_w.as_raw_fd());
        cfg.stderr = Some(stderr_w.as_raw_fd());

        let command = format!(
            "printf 'started\\n'; /bin/ls {directory}/ >/dev/null; printf 'ls-status=%s\\n' $?"
        );
        let sb = new().unwrap();
        let mut proc = sb.launch(&cfg, "/bin/sh", &["-c", &command]).unwrap();

        drop(stdout_w);
        drop(stderr_w);

        let mut stdout = String::new();
        stdout_r.take(4096).read_to_string(&mut stdout).unwrap();
        let mut stderr = String::new();
        stderr_r.take(4096).read_to_string(&mut stderr).unwrap();
        let status = proc.wait().unwrap();
        proc.cleanup();

        assert!(status.success(), "shell should execute for {directory}");
        assert!(
            stdout.contains("started\n"),
            "shell did not start: {stdout}"
        );
        assert!(
            stdout.contains("ls-status=1\n"),
            "ls should be denied for {directory}: {stdout}"
        );
        assert!(
            stderr.contains("Operation not permitted"),
            "ls should report Seatbelt denial for {directory}: {stderr}"
        );
    }
}

/// Metadata-only ancestor grants do not prevent listing an explicitly
/// configured nested path.
#[test]
fn seatbelt_allows_listing_inside_read_path() {
    let parent = tempfile::tempdir().unwrap();
    let nested = fs::canonicalize(parent.path()).unwrap().join("nested");
    fs::create_dir(&nested).unwrap();
    fs::write(nested.join("allowed.txt"), "allowed\n").unwrap();

    let (stdout_r, stdout_w) = pipe_pair();
    let (_stderr_r, stderr_w) = pipe_pair();
    let mut cfg = base_config("darwin-allow-listing");
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());
    cfg.profile.read_paths = vec![nested.clone()];

    let sb = new().unwrap();
    let mut proc = sb
        .launch(&cfg, "/bin/ls", &["-1", nested.to_str().unwrap()])
        .unwrap();

    drop(stdout_w);
    drop(stderr_w);

    let mut stdout = String::new();
    stdout_r.take(4096).read_to_string(&mut stdout).unwrap();
    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(status.success(), "allowed directory should be listable");
    assert_eq!(stdout.trim(), "allowed.txt");
}

/// Seatbelt denies writes to read-only paths.
///
/// Adds a temp dir to read_paths but NOT write_paths, then
/// verifies a write attempt fails.
#[test]
fn seatbelt_denies_write_to_read_path() {
    let readonly_dir = tempfile::tempdir().unwrap();
    let readonly_canon = fs::canonicalize(readonly_dir.path()).unwrap();

    let (stdout_r, stdout_w) = pipe_pair();
    let (stderr_r, stderr_w) = pipe_pair();

    let target = readonly_canon.join("blocked.txt");

    let mut cfg = base_config("darwin-deny-write");
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());
    cfg.profile.read_paths = vec![readonly_canon];
    // Deliberately do NOT add to write_paths.

    let write_cmd = format!("echo x > {} 2>&1; echo exit=$?", target.to_str().unwrap());

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/sh", &["-c", &write_cmd]).unwrap();

    drop(stdout_w);
    drop(stderr_w);

    let mut stdout = String::new();
    stdout_r.take(4096).read_to_string(&mut stdout).unwrap();

    let mut stderr = String::new();
    stderr_r.take(4096).read_to_string(&mut stderr).unwrap();

    let _status = proc.wait().unwrap();
    proc.cleanup();

    assert!(
        !stdout.contains("exit=0") || stdout.contains("Operation not permitted"),
        "write to read-only path should fail, stdout: {stdout}, stderr: {stderr}"
    );
}

/// Seatbelt denies TCP network access.
///
/// The profile uses (deny default) and never grants network-outbound
/// for TCP. This is the macOS equivalent of the Linux seccomp
/// network-blocking test.
#[test]
fn seatbelt_denies_network() {
    let (stdout_r, stdout_w) = pipe_pair();
    let (_stderr_r, stderr_w) = pipe_pair();

    let mut cfg = base_config("darwin-deny-net");
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());

    let sb = new().unwrap();
    let mut proc = sb
        .launch(
            &cfg,
            "/bin/sh",
            &[
                "-c",
                "/usr/bin/nc -w 1 1.1.1.1 80 </dev/null >/dev/null 2>&1 && echo CONNECTED || echo BLOCKED",
            ],
        )
        .unwrap();

    drop(stdout_w);
    drop(stderr_w);

    let mut stdout = String::new();
    stdout_r.take(4096).read_to_string(&mut stdout).unwrap();

    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(
        stdout.contains("BLOCKED") || !status.success(),
        "TCP connect should be blocked by Seatbelt, got: {stdout}"
    );
}

// ── Environment tests ──────────────────────────────────────────

/// Verify the sandbox provides a minimal environment.
///
/// env_clear() removes all parent env vars. minimal_env() adds
/// HOME, TMPDIR, PATH, LANG. Parent-specific vars like USER,
/// SHELL, TERM should be absent.
#[test]
fn seatbelt_env_minimal() {
    let (stdout_r, stdout_w) = pipe_pair();
    let (_stderr_r, stderr_w) = pipe_pair();

    let mut cfg = base_config("darwin-env-min");
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/sh", &["-c", "env"]).unwrap();

    drop(stdout_w);
    drop(stderr_w);

    let mut stdout = String::new();
    stdout_r.take(8192).read_to_string(&mut stdout).unwrap();

    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(status.success(), "env should exit 0");

    let has = |key: &str| stdout.lines().any(|l| l.starts_with(&format!("{key}=")));

    assert!(has("HOME"), "HOME should be set");
    assert!(has("TMPDIR"), "TMPDIR should be set");
    assert!(has("PATH"), "PATH should be set");
    assert!(has("LANG"), "LANG should be set");

    assert!(!has("USER"), "USER should not leak through env_clear");
    assert!(!has("SHELL"), "SHELL should not leak through env_clear");
}

/// Verify dangerous env vars passed via cfg.env are stripped.
///
/// filter_caller_env strips DYLD_*, ARAPUCA_*, LD_*, and other
/// dangerous prefixes before they reach the child.
#[test]
fn seatbelt_env_dangerous_vars_stripped() {
    let (stdout_r, stdout_w) = pipe_pair();
    let (_stderr_r, stderr_w) = pipe_pair();

    let mut cfg = base_config("darwin-env-strip");
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());
    cfg.env = vec![
        ("DYLD_INSERT_LIBRARIES".into(), "/evil.dylib".into()),
        ("ARAPUCA_SECRET".into(), "leak".into()),
        ("LD_PRELOAD".into(), "/evil.so".into()),
        ("SAFE_VAR".into(), "preserved".into()),
    ];

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/sh", &["-c", "env"]).unwrap();

    drop(stdout_w);
    drop(stderr_w);

    let mut stdout = String::new();
    stdout_r.take(8192).read_to_string(&mut stdout).unwrap();

    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(status.success(), "env should exit 0");

    let has = |key: &str| stdout.lines().any(|l| l.starts_with(&format!("{key}=")));

    assert!(!has("DYLD_INSERT_LIBRARIES"), "DYLD_* should be stripped");
    assert!(!has("ARAPUCA_SECRET"), "ARAPUCA_* should be stripped");
    assert!(!has("LD_PRELOAD"), "LD_* should be stripped");
    assert!(has("SAFE_VAR"), "safe vars should pass through");
}

// ── FD inheritance oracles ─────────────────────────────────────

/// The sweep must keep a caller-held descriptor without CLOEXEC out
/// of the target: the launch chain marks everything above the extra-fd
/// window and the first exec disposes of the marks.
#[test]
fn seatbelt_caller_fd_does_not_leak() {
    let (_stdout_r, stdout_w) = pipe_pair();
    let (_stderr_r, stderr_w) = pipe_pair();

    // A non-CLOEXEC pipe read end (libc::pipe does not set the flag):
    // exactly the shape the sweep exists to contain. The number is
    // whatever the table gave us and stays open here for the whole
    // test, so no concurrent test can take it.
    let (probe_fd, write_fd) = {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        (fds[0], fds[1])
    };
    // Stage a line so an inherited read end would return immediately
    // (a bare byte would make `read` block on the missing newline).
    assert_eq!(
        unsafe { libc::write(write_fd, b"X\n".as_ptr().cast(), 2) },
        2
    );

    let mut cfg = base_config("darwin-fd-leak");
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());
    cfg.profile.read_paths = vec!["/dev".into()];

    let sb = new().unwrap();
    let cmd = format!("if read x < /dev/fd/{probe_fd} 2>/dev/null; then exit 42; fi; exit 0");
    let mut proc = sb.launch(&cfg, "/bin/sh", &["-c", &cmd]).unwrap();

    drop(stdout_w);
    drop(stderr_w);
    // EOF on the probe pipe: had it leaked, `read` would return the
    // staged line and exit 42 instead of blocking forever.
    unsafe { libc::close(write_fd) };

    let status = proc.wait().unwrap();
    proc.cleanup();

    unsafe { libc::close(probe_fd) };

    assert!(status.success(), "caller fd must not reach the target");
}

/// The positive direction: a descriptor listed in extra_fds must
/// arrive (at fd 3, the base of the remap window) and be readable.
#[test]
fn seatbelt_extra_fd_arrives() {
    let (_stdout_r, stdout_w) = pipe_pair();
    let (_stderr_r, stderr_w) = pipe_pair();

    // The pipe read end as returned, outside the remap window for any
    // plausible table layout here (the harness holds the stdio pipes
    // open, so the numbers are above 4); remap_fds must move it into
    // place at fd 3 regardless of where it starts.
    let (source_fd, write_fd) = {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        (fds[0], fds[1])
    };
    assert_eq!(
        unsafe { libc::write(write_fd, b"Y\n".as_ptr().cast(), 2) },
        2
    );

    let mut cfg = base_config("darwin-fd-extra");
    cfg.stdout = Some(stdout_w.as_raw_fd());
    cfg.stderr = Some(stderr_w.as_raw_fd());
    cfg.extra_fds = vec![source_fd];
    cfg.profile.read_paths = vec!["/dev".into()];

    let sb = new().unwrap();
    let cmd = "if read x < /dev/fd/3; then exit 0; fi; exit 42";
    let mut proc = sb.launch(&cfg, "/bin/sh", &["-c", cmd]).unwrap();

    drop(stdout_w);
    drop(stderr_w);
    // EOF so `read` returns the staged line instead of blocking.
    unsafe { libc::close(write_fd) };

    let status = proc.wait().unwrap();
    proc.cleanup();

    unsafe { libc::close(source_fd) };

    assert!(status.success(), "extra fd should arrive at fd 3");
}

// ── Wrapper resolution oracles ─────────────────────────────────

struct VecSink(std::sync::Mutex<Vec<arapuca::audit::AuditEvent>>);

impl arapuca::audit::AuditSink for VecSink {
    fn emit(&self, event: arapuca::audit::AuditEvent) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(event);
    }
}

/// Exercises both wrapper-resolution outcomes end-to-end by
/// relocating this test binary (as the consumer) and the arapuca
/// binary (as the wrapper) into a scratch tree:
///
/// - PATH mode: the wrapper sits only in PATH, ownership-acceptable
///   — resolution must find it there and the launch must enforce the
///   configured rlimits (RLIMIT_CPU observable via ulimit).
/// - none mode: no wrapper anywhere — resolution must come up empty
///   and the launch must say so: the audit stream carries a
///   LayerSkipped(Rlimit) record and the target runs unlimited.
///
/// Stage 2 (inside the relocated copy) performs the launch and
/// asserts; stage 1 relocates, spawns, and propagates the exit code.
#[test]
fn wrapper_resolution_via_path_and_wrapperless_loudness() {
    if let Ok(mode) = std::env::var("ARAPUCA_TEST_MODE") {
        let sink = std::sync::Arc::new(VecSink(std::sync::Mutex::new(Vec::new())));
        let sink_shared =
            std::sync::Arc::clone(&sink) as std::sync::Arc<dyn arapuca::audit::AuditSink>;

        let mut cfg = base_config("darwin-wrapper-resolution");
        cfg.audit_sink = Some(sink_shared);
        cfg.profile.cpu_timeout_secs = 60;
        // The shell's startup does getcwd on the inherited working
        // directory, which the deny-default profile does not grant —
        // grant it explicitly so the probe measures the sandbox, not
        // the cwd denial.
        cfg.profile.read_paths = vec![std::env::current_dir().unwrap()];

        let (stdout_r, stdout_w) = pipe_pair();
        cfg.stdout = Some(stdout_w.as_raw_fd());
        cfg.stderr = Some(stdout_w.as_raw_fd());

        let sb = new().unwrap();
        let mut proc = sb.launch(&cfg, "/bin/sh", &["-c", "ulimit -t"]).unwrap();
        drop(stdout_w);
        let mut stdout = String::new();
        stdout_r.take(4096).read_to_string(&mut stdout).unwrap();
        let status = proc.wait().unwrap();
        proc.cleanup();
        assert!(status.success(), "launch failed: {stdout}");

        let events = sink.0.lock().unwrap_or_else(|e| e.into_inner());
        let rlimit_applied = events.iter().any(|e| {
            matches!(
                e,
                arapuca::audit::AuditEvent::LayerApplied {
                    layer: arapuca::audit::SandboxLayer::Rlimit,
                    ..
                }
            )
        });
        let rlimit_skipped = events.iter().any(|e| {
            matches!(
                e,
                arapuca::audit::AuditEvent::LayerSkipped {
                    layer: arapuca::audit::SandboxLayer::Rlimit,
                    ..
                }
            )
        });

        if mode == "path" {
            assert_eq!(stdout.trim(), "60", "cpu limit must be enforced: {stdout}");
            assert!(rlimit_applied, "PATH-resolved wrapper must apply rlimits");
            assert!(!rlimit_skipped, "rlimits are not skipped when applied");
        } else {
            assert_eq!(
                stdout.trim(),
                "unlimited",
                "wrapperless launch has no cpu limit: {stdout}"
            );
            assert!(
                rlimit_skipped,
                "wrapperless launch must record the skipped rlimits"
            );
            assert!(!rlimit_applied, "nothing applied the rlimits");
        }
        return;
    }

    // Stage 1: relocate and spawn both modes.
    let exe = std::env::current_exe().unwrap();
    let work = std::env::temp_dir().join("arapuca-wrapper-resolution-test");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(work.join("bin")).unwrap();
    std::fs::create_dir_all(work.join("empty")).unwrap();
    let relocated = work.join("consumer");
    std::fs::copy(&exe, &relocated).unwrap();
    let wrapper = work.join("bin").join("arapuca");
    std::fs::copy(
        std::env::var_os("CARGO_BIN_EXE_arapuca").expect("cargo provides the arapuca binary path"),
        &wrapper,
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&relocated, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

    for mode in ["path", "none"] {
        let path_dir = if mode == "path" {
            work.join("bin")
        } else {
            work.join("empty")
        };
        let out = std::process::Command::new(&relocated)
            .env_clear()
            .env("ARAPUCA_TEST_MODE", mode)
            .env("PATH", &path_dir)
            .env("HOME", &work)
            .env("TMPDIR", &work)
            .args([
                "--exact",
                "--test-threads=1",
                "wrapper_resolution_via_path_and_wrapperless_loudness",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{mode} mode failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(&work);
}

// ─── Loopback escape regression ────────────────────────────────

fn arapuca_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_arapuca"))
}

/// The host's first non-loopback IPv4 address, from getifaddrs —
/// needs no route and no DNS, so the matcher pin below cannot
/// silently skip on an offline machine.
fn host_interface_ipv4() -> Option<std::net::Ipv4Addr> {
    use std::net::Ipv4Addr;
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return None;
        }
        let mut cur = ifap;
        let mut found = None;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null()
                && found.is_none()
                && (*ifa.ifa_addr).sa_family == libc::AF_INET as libc::sa_family_t
            {
                let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if !ip.is_loopback() && ip != Ipv4Addr::UNSPECIFIED {
                    found = Some(ip);
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
        found
    }
}

/// The baseline network shape must not let a sandboxed payload reach
/// loopback services. On macOS there is no network namespace: loopback
/// inside the sandbox IS the host's loopback, so an allowed connection
/// to 127.0.0.1 exposes every local service — the host's sshd included
/// — to the payload, and an authenticated connection there is a full
/// unsandboxed shell. Strict mode already blocks all network via
/// deny-default; the baseline allow must not cover loopback.
#[test]
fn baseline_network_blocks_loopback() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();

    for (label, extra_args) in [
        ("strict", Vec::<&str>::new()),
        ("baseline", vec!["--seccomp", "baseline"]),
    ] {
        let output = std::process::Command::new(arapuca_bin_path())
            .arg("run")
            .args(&extra_args)
            .arg("--")
            .arg("/usr/bin/nc")
            .args(["-vz", "127.0.0.1", &port.to_string()])
            .output()
            .expect("spawn arapuca run");
        assert!(
            !output.status.success(),
            "{label}: a sandboxed payload must not connect to a loopback \
             listener (host services are behind it); stdout: {} stderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}

/// The same hole over IPv6 loopback (::1).
#[test]
fn baseline_network_blocks_loopback_v6() {
    let listener = std::net::TcpListener::bind("[::1]:0").expect("bind v6 loopback listener");
    let port = listener.local_addr().unwrap().port();
    let output = std::process::Command::new(arapuca_bin_path())
        .args(["run", "--seccomp", "baseline", "--"])
        .arg("/usr/bin/nc")
        .args(["-vz", "::1", &port.to_string()])
        .output()
        .expect("spawn arapuca run");
    assert!(
        !output.status.success(),
        "baseline: a sandboxed payload must not connect to the IPv6 \
         loopback listener; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

/// The `--allow-proxy-env` carve-out: the caller's proxy endpoint is
/// an explicit trust grant punched through the baseline loopback deny,
/// so a payload meant to egress through a local proxy can reach it.
/// The same endpoint WITHOUT the opt-in stays denied.
#[test]
fn baseline_network_proxy_env_carve_out() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();
    let proxy_url = format!("http://127.0.0.1:{port}");

    let run = |allow: bool| {
        std::process::Command::new(arapuca_bin_path())
            .arg("run")
            .args(["--seccomp", "baseline"])
            .args(if allow {
                vec!["--allow-proxy-env"]
            } else {
                Vec::new()
            })
            .arg("--")
            .arg("/usr/bin/nc")
            .args(["-vz", "127.0.0.1", &port.to_string()])
            .env("HTTP_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .output()
            .expect("spawn arapuca run")
    };

    let output = run(true);
    assert!(
        output.status.success(),
        "baseline + --allow-proxy-env: the configured proxy endpoint \
         must be reachable; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let output = run(false);
    assert!(
        !output.status.success(),
        "baseline without --allow-proxy-env: the loopback endpoint \
         must stay denied even with HTTP_PROXY set (the carve-out is \
         the caller's explicit trust grant); stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

/// Consumer-named loopback endpoints are the strict shape's only
/// outbound TCP allow. The caller names the exact port the payload
/// must reach; that connect succeeds while every other loopback port
/// stays denied — on macOS there is no network namespace, so
/// loopback inside the sandbox IS the host's loopback and an
/// unscoped allow would expose every local service.
#[test]
fn strict_loopback_endpoint_grant_scopes_to_the_named_port() {
    let allowed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the allowed listener");
    let allowed_port = allowed.local_addr().unwrap().port();
    let denied = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the denied listener");
    let denied_port = denied.local_addr().unwrap().port();
    assert_ne!(allowed_port, denied_port);

    let run_nc = |task: &str, port: u16| {
        let mut cfg = base_config(task);
        cfg.profile.allowed_loopback_endpoints = vec![("127.0.0.1".parse().unwrap(), allowed_port)];
        let sb = new().unwrap();
        let mut proc = sb
            .launch(
                &cfg,
                "/usr/bin/nc",
                &["-vz", "127.0.0.1", &port.to_string()],
            )
            .expect("launch sandboxed nc");
        let status = proc.wait().expect("wait for nc");
        proc.cleanup();
        status
    };

    let status = run_nc("darwin-loopback-allow", allowed_port);
    assert!(
        status.success(),
        "the named loopback endpoint must be reachable; status: {status:?}"
    );

    let status = run_nc("darwin-loopback-deny", denied_port);
    assert!(
        !status.success(),
        "a different loopback port must stay denied; status: {status:?}"
    );
}

/// PINNED MATCHER BEHAVIOR: on current macOS the Seatbelt "localhost"
/// matcher also matches the host's own interface addresses, so the
/// strict-shape endpoint grant lets the payload connect to the
/// granted port on the host's LAN address — not just loopback ones.
/// This is the trust-model caveat documented on
/// `allowed_loopback_endpoints`, pinned here so a future macOS
/// matcher change cannot silently widen or narrow the grant surface.
#[test]
fn strict_loopback_endpoint_grant_matches_host_interface_addresses() {
    let host_ip = host_interface_ipv4().unwrap_or_else(|| {
        panic!(
            "no non-loopback IPv4 interface address on this host; \
             cannot pin the localhost matcher's host-address coverage"
        )
    });

    let allowed =
        std::net::TcpListener::bind((host_ip, 0)).expect("bind the allowed host listener");
    let allowed_port = allowed.local_addr().unwrap().port();
    let denied = std::net::TcpListener::bind((host_ip, 0)).expect("bind the denied host listener");
    let denied_port = denied.local_addr().unwrap().port();
    assert_ne!(allowed_port, denied_port);

    let run_nc = |task: &str, port: u16| {
        let mut cfg = base_config(task);
        cfg.profile.allowed_loopback_endpoints = vec![("127.0.0.1".parse().unwrap(), allowed_port)];
        let sb = new().unwrap();
        let mut proc = sb
            .launch(
                &cfg,
                "/usr/bin/nc",
                &["-vz", &host_ip.to_string(), &port.to_string()],
            )
            .expect("launch sandboxed nc");
        let status = proc.wait().expect("wait for nc");
        proc.cleanup();
        status
    };

    // Current macOS: the localhost matcher matches the host's own
    // addresses, so the granted port IS reachable via the host
    // address. If this assertion ever fails the matcher narrowed —
    // revisit the trust-model docs, not just this test.
    let status = run_nc("darwin-loopback-host-allow", allowed_port);
    assert!(
        status.success(),
        "PINNED: the granted port must be reachable via the host's own \
         address (the localhost matcher covers it on current macOS); \
         status: {status:?}"
    );

    // The pin is not a blanket allow: an ungranted port on the same
    // host address stays denied.
    let status = run_nc("darwin-loopback-host-deny", denied_port);
    assert!(
        !status.success(),
        "an ungranted port must stay denied on the host address; status: {status:?}"
    );
}

/// The --allow-loopback-endpoint CLI flag round-trips into the strict
/// profile: the named port is reachable over both IPv4 and the
/// bracketed IPv6 spelling, and anything that is not a loopback IP
/// with a non-zero port is a configuration error — the launch must
/// not proceed on a mistyped grant.
#[test]
fn cli_allow_loopback_endpoint_grants_the_named_port() {
    let run = |endpoints: &[&str], target: &str, port: u16| {
        let mut cmd = std::process::Command::new(arapuca_bin_path());
        cmd.arg("run");
        for endpoint in endpoints {
            cmd.arg("--allow-loopback-endpoint").arg(endpoint);
        }
        cmd.arg("--")
            .arg("/usr/bin/nc")
            .args(["-vz", target, &port.to_string()]);
        cmd.output().expect("spawn arapuca run")
    };

    let v4 = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind v4 listener");
    let v4_port = v4.local_addr().unwrap().port();
    let output = run(&[&format!("127.0.0.1:{v4_port}")], "127.0.0.1", v4_port);
    assert!(
        output.status.success(),
        "the flagged v4 endpoint must be reachable; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let v6 = std::net::TcpListener::bind(("::1", 0)).expect("bind v6 listener");
    let v6_port = v6.local_addr().unwrap().port();
    let output = run(&[&format!("[::1]:{v6_port}")], "::1", v6_port);
    assert!(
        output.status.success(),
        "the flagged v6 endpoint must be reachable; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // The flag is repeatable: two occurrences grant two ports in one
    // run, and both are reachable.
    let output = run(
        &[&format!("127.0.0.1:{v4_port}"), &format!("[::1]:{v6_port}")],
        "127.0.0.1",
        v4_port,
    );
    assert!(
        output.status.success(),
        "the first of two granted ports must be reachable; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let output = run(
        &[&format!("127.0.0.1:{v4_port}"), &format!("[::1]:{v6_port}")],
        "::1",
        v6_port,
    );
    assert!(
        output.status.success(),
        "the second of two granted ports must be reachable; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // Bad values — and the --deny-network combination — are
    // configuration errors: exit 125, and the target is never
    // spawned. The marker target proves the spawn side, not just
    // the exit code.
    const SPAWN_MARKER: &str = "cli-oracle-spawned";
    let marker_target = format!("echo {SPAWN_MARKER}");
    let run_bad = |extra_args: &[&str], endpoint: Option<&str>| {
        let mut cmd = std::process::Command::new(arapuca_bin_path());
        cmd.arg("run");
        for arg in extra_args {
            cmd.arg(arg);
        }
        if let Some(endpoint) = endpoint {
            cmd.arg("--allow-loopback-endpoint").arg(endpoint);
        }
        cmd.arg("--").arg("/bin/sh").arg("-c").arg(&marker_target);
        cmd.output().expect("spawn arapuca run")
    };

    // Positive control: a valid flag value spawns the marker target.
    let output = run_bad(&[], Some(&format!("127.0.0.1:{v4_port}")));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(SPAWN_MARKER),
        "the marker mechanism must work: stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let bad_values = [
        "192.168.3.100:8118",
        "127.255.0.5:8118",
        "127.0.0.1:0",
        "127.0.0.1",
        "not-an-ip:80",
        "::1:8118",
        "[::1]:",
    ];
    for bad in bad_values {
        let output = run_bad(&[], Some(bad));
        assert_eq!(
            output.status.code(),
            Some(125),
            "invalid endpoint {bad:?} must exit 125; stdout: {} stderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains(SPAWN_MARKER),
            "invalid endpoint {bad:?} must not spawn the target",
        );
    }

    // --deny-network refuses to compose with an explicit endpoint
    // grant, like the other network allows.
    let output = run_bad(&["--deny-network"], Some(&format!("127.0.0.1:{v4_port}")));
    assert_eq!(
        output.status.code(),
        Some(125),
        "--deny-network + --allow-loopback-endpoint must exit 125; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains(SPAWN_MARKER),
        "--deny-network + --allow-loopback-endpoint must not spawn the target",
    );
}

/// In the baseline network shape the flag's entries join the proxy
/// carve-out of the loopback deny: the granted port is reachable
/// while every other loopback port stays denied.
#[test]
fn cli_allow_loopback_endpoint_baseline_carve_out() {
    let granted = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind granted listener");
    let granted_port = granted.local_addr().unwrap().port();
    let denied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind denied listener");
    let denied_port = denied.local_addr().unwrap().port();
    assert_ne!(granted_port, denied_port);

    let run_nc = |port: u16| {
        std::process::Command::new(arapuca_bin_path())
            .args([
                "run",
                "--seccomp",
                "baseline",
                "--allow-loopback-endpoint",
                &format!("127.0.0.1:{granted_port}"),
                "--",
            ])
            .arg("/usr/bin/nc")
            .args(["-vz", "127.0.0.1", &port.to_string()])
            .output()
            .expect("spawn arapuca run")
    };

    let output = run_nc(granted_port);
    assert!(
        output.status.success(),
        "baseline: the granted port must be reachable; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let output = run_nc(denied_port);
    assert!(
        !output.status.success(),
        "baseline: an ungranted loopback port must stay denied; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

/// The unspecified-address spelling of loopback on macOS: the kernel
/// maps a connect aimed at 0.0.0.0 to loopback, and Seatbelt's
/// "localhost" deny covers it — pinned here so a future matcher
/// change cannot silently reopen every loopback service.
#[test]
fn baseline_network_blocks_unspecified_address() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();

    let output = std::process::Command::new(arapuca_bin_path())
        .args(["run", "--seccomp", "baseline", "--"])
        .arg("/usr/bin/nc")
        .args(["-vz", "0.0.0.0", &port.to_string()])
        .output()
        .expect("spawn arapuca run");
    assert!(
        !output.status.success(),
        "baseline: a connect aimed at the unspecified address must not \
         reach a loopback listener; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

/// KNOWN RESIDUAL, pinned: the v4-mapped-unspecified spelling of
/// loopback bypasses the Seatbelt "localhost" matcher. A connect
/// aimed at `::ffff:0.0.0.0` reaches 127.0.0.1-bound and dual-stack
/// listeners from a baseline sandbox (verified live on macOS 27.3),
/// while `::ffff:127.0.0.1` and `0.0.0.0` stay denied. No SBPL form
/// closes it: the ip/tcp filters accept only "localhost" or "*" as
/// the host part, and neither matcher covers the mapped-unspecified
/// spelling. This test PINS the residual so it stays documented
/// rather than silent — when a future macOS/Seatbelt change closes
/// it, this test fails and the deny can be tightened.
#[test]
fn baseline_network_mapped_unspecified_residual_is_pinned() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();

    let output = std::process::Command::new(arapuca_bin_path())
        .args(["run", "--seccomp", "baseline", "--"])
        .arg("/usr/bin/nc")
        .args(["-vz", "-G", "3", "::ffff:0.0.0.0", &port.to_string()])
        .output()
        .expect("spawn arapuca run");
    assert!(
        output.status.success(),
        "the mapped-unspecified bypass is a PINNED residual: this \\
         failing means a macOS/Seatbelt change closed it — tighten \\
         the deny (and the README residual note) instead of \\
         updating this assertion; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

/// The Seatbelt "localhost" matcher NORMALIZES v4-mapped loopback
/// addresses: ::ffff:127.0.0.1 is denied like 127.0.0.1. That
/// normalization is undocumented Apple behavior and the fragile half
/// of the matcher contract — pinned here so a macOS change that
/// drops it fails loudly instead of silently reopening loopback.
/// (The mapped-UNSPECIFIED spelling ::ffff:0.0.0.0 is a different,
/// documented residual — see the pinned-residual test.)
#[test]
fn baseline_network_blocks_mapped_loopback() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();

    let output = std::process::Command::new(arapuca_bin_path())
        .args(["run", "--seccomp", "baseline", "--"])
        .arg("/usr/bin/nc")
        .args(["-vz", "-G", "3", "::ffff:127.0.0.1", &port.to_string()])
        .output()
        .expect("spawn arapuca run");
    assert!(
        !output.status.success(),
        "baseline: the mapped loopback spelling must stay denied by the \
         localhost matcher; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

/// Selfexec mode is Linux-only: enabling it here must be a no-op
/// that leaves the mode off, says so through the error channel, and
/// leaves wrapper resolution unchanged — the alternative is a
/// "selfexec launch" that execs the consumer's own main unsandboxed
/// (there is no trampoline on this platform).
#[test]
fn selfexec_enable_is_a_linux_only_noop() {
    arapuca::ffi::arapuca_enable_selfexec_mode();
    assert!(
        !arapuca::selfexec::selfexec_enabled(),
        "selfexec mode must not engage off Linux"
    );
    let err = arapuca::ffi::arapuca_last_error();
    assert!(
        !err.is_null(),
        "the refusal must be visible through the error channel"
    );
    let msg = unsafe { std::ffi::CStr::from_ptr(err) }.to_str().unwrap();
    assert!(
        msg.contains("Linux"),
        "the error must name the platform requirement: {msg}"
    );
    // Resolution keeps its normal shape: the wrapper is still the
    // arapuca binary, never this test binary.
    let wrapper = arapuca::env::wrapper_path().expect("wrapper must resolve");
    assert_ne!(
        wrapper,
        std::env::current_exe().unwrap(),
        "wrapper resolution must not switch to current_exe off Linux"
    );
}

// ── Seatbelt denial audit tests ────────────────────────────────

/// Guard for the denial-audit tests: they depend on live delivery
/// of sandbox violation records through the unified log, which
/// needs a machine where `log stream` receives them (macOS 27+
/// reports them under com.apple.sandbox.reporting; older versions
/// stream them under com.apple.sandbox). Set
/// ARAPUCA_TEST_SEATBELT_DENIALS=1 to run them.
fn seatbelt_denial_tests_enabled() -> bool {
    std::env::var_os("ARAPUCA_TEST_SEATBELT_DENIALS").is_some_and(|v| v == "1")
}

fn audit_config(
    task_id: &str,
    sink: std::sync::Arc<dyn arapuca::audit::AuditSink>,
    audit_files: bool,
) -> Config {
    let (read_paths, write_paths) = arapuca::env::default_sandbox_paths();
    Config {
        profile: Profile {
            read_paths,
            write_paths,
            audit_file_access: audit_files,
            ..Default::default()
        },
        audit_sink: Some(sink),
        ..base_config(task_id)
    }
}

/// A strict launch that reads a denied path emits a FileDenied
/// audit event carrying the kernel-resolved path.
///
/// The launched process itself is the offender here. Denials raised
/// by descendants are attributed through the live process-group
/// resolution and its own oracle below
/// (`seatbelt_descendant_file_denial_audited`).
#[test]
fn seatbelt_file_denial_audited() {
    if !seatbelt_denial_tests_enabled() {
        eprintln!("skipping: ARAPUCA_TEST_SEATBELT_DENIALS=1 not set");
        return;
    }

    let secret_dir = tempfile::tempdir().unwrap();
    let secret_file = fs::canonicalize(secret_dir.path())
        .unwrap()
        .join("secret.txt");
    fs::write(&secret_file, "should-not-read").unwrap();

    let vec_sink = std::sync::Arc::new(VecSink(std::sync::Mutex::new(Vec::new())));
    let sink: std::sync::Arc<dyn arapuca::audit::AuditSink> = std::sync::Arc::clone(&vec_sink) as _;
    let cfg = audit_config("darwin-deny-audit-file", sink, true);

    let sb = new().unwrap();
    let mut proc = sb
        .launch(&cfg, "/bin/cat", &[secret_file.to_str().unwrap()])
        .unwrap();
    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(
        !status.success(),
        "reading a denied path must fail: {status:?}"
    );

    let events = vec_sink.0.lock().unwrap();
    let denied: Vec<_> = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                arapuca::audit::AuditEvent::FileDenied { path, .. }
                    if path == secret_file.to_str().unwrap()
            )
        })
        .collect();
    assert_eq!(
        denied.len(),
        1,
        "one FileDenied for the denied path, got {denied:?}"
    );
    // The event must precede ProcessExited in the stream.
    let exited = events
        .iter()
        .position(|e| matches!(e, arapuca::audit::AuditEvent::ProcessExited { .. }))
        .expect("ProcessExited event");
    let denial_pos = events
        .iter()
        .position(|e| matches!(e, arapuca::audit::AuditEvent::FileDenied { .. }))
        .expect("FileDenied event");
    assert!(denial_pos < exited, "denial must precede the exit event");
}

/// A network-denied launch emits a NetworkBlocked audit event from
/// the Seatbelt violation record.
#[test]
fn seatbelt_network_denial_audited() {
    if !seatbelt_denial_tests_enabled() {
        eprintln!("skipping: ARAPUCA_TEST_SEATBELT_DENIALS=1 not set");
        return;
    }

    let vec_sink = std::sync::Arc::new(VecSink(std::sync::Mutex::new(Vec::new())));
    let sink: std::sync::Arc<dyn arapuca::audit::AuditSink> = std::sync::Arc::clone(&vec_sink) as _;
    let cfg = audit_config("darwin-deny-audit-net", sink, false);

    let sb = new().unwrap();
    // curl is the launched process, so the violation record's pid
    // is the pid this Process owns.
    let mut proc = sb
        .launch(
            &cfg,
            "/usr/bin/curl",
            &["-s", "-m", "2", "-o", "/dev/null", "https://1.1.1.1"],
        )
        .unwrap();
    let status = proc.wait().unwrap();
    proc.cleanup();

    assert_eq!(status.code(), Some(7), "curl must fail to connect");

    let events = vec_sink.0.lock().unwrap();
    let blocked: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, arapuca::audit::AuditEvent::NetworkBlocked { .. }))
        .collect();
    assert!(
        !blocked.is_empty(),
        "at least one NetworkBlocked event expected"
    );
    // The denial must precede the exit event in the stream.
    let exited = events
        .iter()
        .position(|e| matches!(e, arapuca::audit::AuditEvent::ProcessExited { .. }))
        .expect("ProcessExited event");
    let denial_pos = events
        .iter()
        .position(|e| matches!(e, arapuca::audit::AuditEvent::NetworkBlocked { .. }))
        .expect("NetworkBlocked event");
    assert!(denial_pos < exited, "denial must precede the exit event");
    if let arapuca::audit::AuditEvent::NetworkBlocked { detail, .. } = &blocked[0] {
        assert_eq!(detail.as_deref(), Some("seatbelt-deny"));
    } else {
        panic!("expected NetworkBlocked");
    }
}

/// A descendant offender (the npm-spawns-sh-spawns-node shape): the
/// violation record carries `processID: 0` and names the offender
/// only in the message text, so the launched-pid scoping alone never
/// fires. The launch `setsid()`s the target, making the launched pid
/// the process-group id of the whole tree; the reader resolves
/// membership live (`getpgid(offender) == launched pid`) while the
/// offender lives, and the event fires with the launched pid and the
/// kernel-resolved path.
///
/// The offender deliberately outlives the logd delivery tail
/// (~44ms) by sleeping: an offender whose entire denial-to-exit span
/// is shorter than the tail (e.g. a bare `cat`) is the documented
/// unresolvable residual -- macOS offers no pid lookup for a reaped
/// process, so those records are counted and warned at drain time.
#[test]
fn seatbelt_descendant_file_denial_audited() {
    if !seatbelt_denial_tests_enabled() {
        eprintln!("skipping: ARAPUCA_TEST_SEATBELT_DENIALS=1 not set");
        return;
    }

    let secret_dir = tempfile::tempdir().unwrap();
    let secret_file = fs::canonicalize(secret_dir.path())
        .unwrap()
        .join("secret.txt");
    fs::write(&secret_file, "should-not-read").unwrap();

    let vec_sink = std::sync::Arc::new(VecSink(std::sync::Mutex::new(Vec::new())));
    let sink: std::sync::Arc<dyn arapuca::audit::AuditSink> = std::sync::Arc::clone(&vec_sink) as _;
    let cfg = audit_config("darwin-deny-audit-descendant", sink, true);

    let sb = new().unwrap();
    // sh forks perl (the trailing `; true` keeps sh from
    // exec-replacing itself into a single command), so perl is a
    // real descendant of the launched sh, never the launched pid.
    // The open failure is a no-op and perl sleeps out the delivery
    // tail, so the reader resolves it live.
    let offender = format!(
        "/usr/bin/perl -e 'open(F, \"<\", {:?}); sleep(1)' ; true",
        secret_file
    );
    let mut proc = sb.launch(&cfg, "/bin/sh", &["-c", &offender]).unwrap();
    let launched_pid = proc.pid();
    let status = proc.wait().unwrap();
    proc.cleanup();

    // The offender survives its denial by design (the open failure
    // is a no-op and perl sleeps out the delivery tail), so the run
    // itself succeeds; the FileDenied event is the oracle.
    assert!(
        status.success(),
        "the tree must complete: the offender catches its denial: {status:?}"
    );

    let events = vec_sink.0.lock().unwrap();
    let denied: Vec<_> = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                arapuca::audit::AuditEvent::FileDenied { path, .. }
                    if path == secret_file.to_str().unwrap()
            )
        })
        .collect();
    assert_eq!(
        denied.len(),
        1,
        "one FileDenied for the descendant's denied path, got {denied:?}; all events: {:?}",
        events.len()
    );
    if let arapuca::audit::AuditEvent::FileDenied { pid, .. } = &denied[0] {
        assert_eq!(*pid, launched_pid, "the event carries the launched pid");
    } else {
        panic!("expected FileDenied");
    }
}

/// The Baseline + audit_network arming row: the capture is armed
/// with emit_network when the consumer asks for network auditing on
/// a profile that allows network, and a bind denial (the listener
/// capability is not granted) still reports as NetworkBlocked.
/// Historically the gate read only `!allow_network`, so this row
/// was unreachable; no test covered it after the widening.
#[test]
fn seatbelt_network_denial_audited_on_baseline() {
    if !seatbelt_denial_tests_enabled() {
        eprintln!("skipping: ARAPUCA_TEST_SEATBELT_DENIALS=1 not set");
        return;
    }

    let vec_sink = std::sync::Arc::new(VecSink(std::sync::Mutex::new(Vec::new())));
    let sink: std::sync::Arc<dyn arapuca::audit::AuditSink> = std::sync::Arc::clone(&vec_sink) as _;
    let mut cfg = audit_config("darwin-deny-audit-net-baseline", sink, false);
    cfg.profile.seccomp_profile = arapuca::SeccompProfile::Baseline;
    cfg.profile.audit_network = true;

    let sb = new().unwrap();
    // Baseline allows outbound; the bind is still denied because the
    // listener capability is opt-in.
    let mut proc = sb
        .launch(&cfg, "/usr/bin/nc", &["-l", "127.0.0.1", "18099"])
        .unwrap();
    let launched_pid = proc.pid();
    let status = proc.wait().unwrap();
    proc.cleanup();

    assert!(!status.success(), "the bind must be denied: {status:?}");

    let events = vec_sink.0.lock().unwrap();
    let blocked: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, arapuca::audit::AuditEvent::NetworkBlocked { .. }))
        .collect();
    assert!(
        !blocked.is_empty(),
        "NetworkBlocked expected on the Baseline+audit_network row; events: {:?}",
        events.len()
    );
    match &blocked[0] {
        arapuca::audit::AuditEvent::NetworkBlocked {
            pid,
            destination,
            detail,
            ..
        } => {
            assert_eq!(*pid, launched_pid);
            assert_eq!(detail.as_deref(), Some("seatbelt-deny"));
            // The denied bind names the local endpoint.
            assert!(
                destination.contains("18099"),
                "destination names the bind target: {destination}"
            );
        }
        _ => panic!("expected NetworkBlocked"),
    }
}

// ─── FSEvents mach lookup ──────────────────────────────────
//
// File watching goes through FSEvents, reached by a bootstrap
// global-name lookup the profile's base allowlist grants. Without
// the grant, node's fs.watch falls back to kqueue polling, which
// exhausts the descriptor table and dies with EMFILE; this oracle
// pins the grant end to end. ARAPUCA_TEST_REQUIRE_NODE turns the
// silent skip into a panic so CI cannot lose the oracle when the
// runner image stops shipping node.

fn node_available() -> Option<PathBuf> {
    let out = std::process::Command::new("/usr/bin/which")
        .arg("node")
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    path.is_file().then_some(path)
}

#[test]
fn fs_watch_fires_inside_the_sandbox() {
    let Some(node) = node_available() else {
        if std::env::var_os("ARAPUCA_TEST_REQUIRE_NODE").is_some() {
            panic!("node is required for the FSEvents oracle but was not found");
        }
        eprintln!("skipping: node unavailable");
        return;
    };
    // node's binary directory holds its dylibs.
    let node_dir = node.parent().unwrap().to_path_buf();

    let dir = tempfile::tempdir().unwrap();
    let watch_dir = dir.path().join("watched");
    std::fs::create_dir(&watch_dir).unwrap();
    std::fs::write(watch_dir.join("f"), "initial").unwrap();

    // Self-triggering: the watcher writes the file it watches from
    // inside the sandbox, so no external timing is needed.
    let script = r#"
const fs = require("fs");
const watcher = fs.watch(WATCH_DIR, (event, name) => {
  if (name === "f") {
    console.log("WATCH_EVENT", event, name);
    process.exit(0);
  }
});
setTimeout(() => { console.log("WATCH_TIMEOUT"); process.exit(1); }, 10000);
// The FSEvents stream is not live the moment fs.watch returns:
// under load the single write below can land before registration
// and the event is lost. Rewrite until it fires.
setInterval(() => fs.writeFile(WATCH_DIR + "/f", "changed", () => {}), 250);
"#
    .replace("WATCH_DIR", &format!("{:?}", watch_dir));

    let output = std::process::Command::new(arapuca_bin_path())
        .arg("run")
        .arg("-v")
        .arg(format!("{}:rw", watch_dir.display()))
        .arg("-v")
        .arg(format!("{}:ro", node_dir.display()))
        .arg("--")
        .arg(&node)
        .args(["-e", &script])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "fs.watch must fire inside the sandbox; stdout: {stdout} stderr: {stderr}"
    );
    assert!(
        stdout.contains("WATCH_EVENT"),
        "the watch event must arrive, got: {stdout} stderr: {stderr}"
    );
    // The denial shape is loud when mach-lookup is missing: the
    // EMFILE fallback error must not appear.
    assert!(
        !stderr.contains("EMFILE"),
        "the FSEvents fallback failure means mach-lookup was denied: {stderr}"
    );
}

// ─── Host process observation is closed ──────────────────────────
//
// The profile denies sysctl-read (filterless, name allowlist after
// it) and process-info* (self-scoped allows after it). Together
// these close the two host-observation channels that a same-uid
// process otherwise has on macOS: the argv/environ of any process
// (sysctl KERN_PROCARGS2, a two-gate call that passes if either
// sysctl-read or process-info is allowed) and the process table
// (proc_listallpids, not gated by deny-default, so the explicit
// deny is required). Self-inspection must keep working: git and
// the xcrun shims abort during startup without process-info on
// self. ARAPUCA_TEST_REQUIRE_PYTHON3 turns the silent skip into a
// panic so CI cannot lose the oracle.

fn python3_available() -> Option<PathBuf> {
    // The CLT python3 directly, not the /usr/bin/python3 xcrun stub:
    // the stub resolves through the selected developer dir
    // (xcode-select/DEVELOPER_DIR), which the sandbox does not mount,
    // so on an Xcode-selected runner it would die loading libxcrun.
    // The gated path is the mounted path.
    let clt = std::path::Path::new("/Library/Developer/CommandLineTools").join("usr/bin/python3");
    if !clt.is_file() {
        return None;
    }
    Some(clt)
}

#[test]
fn host_process_observation_is_closed_inside_the_sandbox() {
    let Some(python3) = python3_available() else {
        if std::env::var_os("ARAPUCA_TEST_REQUIRE_PYTHON3").is_some() {
            panic!("python3 is required for the process-observation oracle but was not found");
        }
        eprintln!("skipping: python3 unavailable");
        return;
    };

    // A host process whose argv the probe must NOT be able to read.
    // The guard kills it on every exit path, including panics in
    // the setup unwraps between spawn and the assertions.
    struct BaitGuard(std::process::Child);
    impl Drop for BaitGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let bait = std::process::Command::new("/bin/sleep")
        .arg("300")
        .spawn()
        .expect("spawn bait sleep");
    let bait_pid = bait.id().to_string();
    let _bait = BaitGuard(bait);

    let dir = tempfile::tempdir().unwrap();
    let probe = r#"
import ctypes, ctypes.util, os, sys
libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
libc.sysctlbyname.restype = ctypes.c_int
libc.sysctlbyname.argtypes = [ctypes.c_char_p, ctypes.c_void_p,
                             ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p,
                             ctypes.c_int]
libc.proc_pidpath.restype = ctypes.c_int
libc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]

def procargs(pid):
    mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2, pid
    buf = ctypes.create_string_buffer(65536)
    ln = ctypes.c_size_t(ctypes.sizeof(buf))
    ctypes.set_errno(0)
    rc = libc.sysctl(mib, 3, buf, ctypes.byref(ln), None, 0)
    return rc, ctypes.get_errno()

def sysctlbyname(name):
    buf = ctypes.create_string_buffer(256)
    ln = ctypes.c_size_t(ctypes.sizeof(buf))
    ctypes.set_errno(0)
    rc = libc.sysctlbyname(name, buf, ctypes.byref(ln), None, 0)
    return rc, ctypes.get_errno()

bait = int(sys.argv[1])
rc, err = procargs(bait)
print(f"HOST_PROCARGS2 rc={rc} errno={err}")

# proc_pidpath returns the path length on success, 0 on failure.
# errno distinguishes EPERM (denied) from ESRCH (dead bait): a
# dead bait must not satisfy the oracle.
path = ctypes.create_string_buffer(4096)
ctypes.set_errno(0)
rc = libc.proc_pidpath(bait, path, ctypes.sizeof(path))
print(f"HOST_PIDPATH rc={rc} errno={ctypes.get_errno()}")

buf = ctypes.create_string_buffer(4 * 2048)
n = libc.proc_listallpids(buf, ctypes.sizeof(buf))
print(f"LISTALLPIDS n={n}")

rc, err = procargs(os.getpid())
print(f"SELF_PROCARGS2 rc={rc} errno={err}")

# Allowlist liveness. kern.maxfiles is a real, unlisted name: it
# must fail with EPERM, not ENOENT (a nonexistent name would pass
# under any profile). Pins the rule order too: a reordered
# profile fails here.
rc, err = sysctlbyname(b"kern.version")
print(f"KERN_VERSION rc={rc} errno={err}")
rc, err = sysctlbyname(b"hw.ncpu")
print(f"HW_NCPU rc={rc} errno={err}")
rc, err = sysctlbyname(b"kern.maxfiles")
print(f"KERN_MAXFILES rc={rc} errno={err}")

# The name-addressed kern.proc deny must bite: this is the
# defense-in-depth path for a future allowlist widening.
rc, err = sysctlbyname(b"kern.procargs2")
print(f"KERN_PROCARGS2_NAME rc={rc} errno={err}")

# net.route allow liveness: interface enumeration (getifaddrs)
# must keep working.
import socket
n = len(socket.if_nameindex())
print(f"IF_NAMEINDEX {'OK' if n > 0 else 'EMPTY'}")

# gethostuuid(2): the generic syscall gate must deny it (no
# Seatbelt op class exists for the call; deny-default does not
# reach it). Fails loudly if the libSystem symbol ever moves.
ghu = libc.gethostuuid
ghu.restype = ctypes.c_int
ghu.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
gbuf = ctypes.create_string_buffer(16)
class TS(ctypes.Structure):
    _fields_ = [("sec", ctypes.c_long), ("nsec", ctypes.c_long)]
gts = TS(1, 0)
ctypes.set_errno(0)
rc = ghu(gbuf, ctypes.byref(gts))
print(f"GETHOSTUUID rc={rc} errno={ctypes.get_errno()}")
"#;
    let probe_path = dir.path().join("probe.py");
    std::fs::write(&probe_path, probe).unwrap();

    let output = std::process::Command::new(arapuca_bin_path())
        .arg("run")
        .arg("-v")
        .arg(format!("{}:rw", dir.path().display()))
        .arg("-v")
        .arg("/Library/Developer/CommandLineTools:ro")
        .arg("--")
        .arg(&python3)
        .arg(&probe_path)
        .arg(&bait_pid)
        .output()
        .expect("run arapuca");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "probe must run inside the sandbox; stdout: {stdout} stderr: {stderr}"
    );
    assert!(
        stdout.contains("HOST_PROCARGS2 rc=-1 errno=1"),
        "the argv of a host process must be unreadable (KERN_PROCARGS2 must get EPERM), got: {stdout}"
    );
    assert!(
        stdout.contains("HOST_PIDPATH rc=0 errno=1"),
        "the executable path of a host process must be unreadable (proc_pidpath must get EPERM, \
         and a dead bait must not satisfy this via ESRCH), got: {stdout}"
    );
    assert!(
        stdout.contains("LISTALLPIDS n=0"),
        "process enumeration must return nothing inside the sandbox, got: {stdout}"
    );
    assert!(
        stdout.contains("SELF_PROCARGS2 rc=0"),
        "self-inspection must keep working (git/xcrun depend on process-info self), got: {stdout}"
    );
    assert!(
        stdout.contains("KERN_VERSION rc=0"),
        "the sysctl allowlist must keep runtime reads working, got: {stdout}"
    );
    assert!(
        stdout.contains("HW_NCPU rc=0"),
        "the hw.* prefix allow must keep cpu introspection working, got: {stdout}"
    );
    assert!(
        stdout.contains("KERN_MAXFILES rc=-1 errno=1"),
        "a real sysctl outside the allowlist must fail with EPERM (not ENOENT, which would pass \
         under any profile), got: {stdout}"
    );
    assert!(
        stdout.contains("KERN_PROCARGS2_NAME rc=-1 errno=1"),
        "the name-addressed kern.proc deny must bite (defense in depth against allowlist widening), \
         got: {stdout}"
    );
    assert!(
        stdout.contains("IF_NAMEINDEX OK"),
        "interface enumeration (getifaddrs via net.route) must keep working inside the sandbox, \
         got: {stdout}"
    );
    assert!(
        stdout.contains("GETHOSTUUID rc=-1 errno=1"),
        "the host platform UUID must be unreadable (gethostuuid denied via the syscall gate), \
         got: {stdout}"
    );
}
