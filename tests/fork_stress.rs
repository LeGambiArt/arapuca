//! Fork-safety oracles: launch from a deliberately multithreaded parent.
//!
//! The launch chain used to run allocating, thread-spawning code in fork
//! children -- unsafe whenever the fork parent is multithreaded, because a
//! lock held at the fork instant wedges the child into the readiness
//! timeout. The children now exec before doing any of that work; these
//! tests hold the line under churn.
//!
//! # Where the churn lives
//!
//! Two places, one per fork-parent class:
//!
//! - The test process itself is the library launcher, and the launcher is
//!   the connect-proxy fork parent. Churn threads spawn here directly.
//! - Every selfexec image in the chain (the supervisor the launcher
//!   spawns, the wrapper child it forks, the internal-role children the
//!   wrapper forks) re-enters THIS test binary through its `.init_array`
//!   constructor below, which spawns the same churn BEFORE dispatching --
//!   a constructor-spawned thread is exactly the embedder shape the
//!   fork-safety work targets. A CLI-shaped harness cannot reach these
//!   forks: there the supervisor and wrapper are freshly exec'ed
//!   single-threaded images, and a stress test would pass vacuously.
//!
//! The churn variables deliberately avoid the ARAPUCA_ prefix so the
//! target-env strip cannot eat them, and they ride cfg.env into every
//! exec'd image: the launcher builds those environments with env_clear
//! plus a whitelist, so a process-global set_var would never reach
//! them. The launcher's env filter passes non-ARAPUCA cfg.env keys
//! through, which is the one channel that reaches the supervisor,
//! wrapper, and role images.
//!
//! # Determinism and the mutation check
//!
//! On fixed code these tests are deterministic: no pre-exec allocation
//! exists, so churn changes nothing but timing inside the readiness
//! budget. The hazard the series removed is probabilistic, so a single
//! CI run cannot certify its absence -- the mutation check is a
//! developer runbook, not a CI assertion. The CONNECT-PROXY shape is
//! the discriminating oracle, measured on a mutant that reintroduced
//! the old child's pre-exec work (an environment write plus an NSS
//! resolution): two of three runs at the sharpened settings fail with
//! the readiness timeout. To verify a mutant, re-run that shape up to
//! 20 times with `MALLOC_ARENA_MAX=1` and
//! `GLIBC_TUNABLES=glibc.malloc.tcache_count=0` and require at least
//! one readiness-timeout failure; a mutant that passes 20/20 means the
//! oracle went vacuous. The mechanism matters: a plain malloc in the
//! child does NOT wedge (glibc's atfork handler resets the arena
//! locks), so the mutation must reproduce the old work class --
//! an environment WRITE against the churn readers' lock, or NSS
//! resolution against dlopen-internal locks. The supervisor and
//! bridge shapes pin their topology -- the churn threads provably
//! reach the fork parents and the launches complete under them --
//! but their old children's work (allocation, env reads) is mostly
//! atfork-protected, so they are not standalone wedge oracles.
//!
//! # Target-dir guard
//!
//! The selfexec pin and the wrapper walk reject candidates under
//! world- or group-writable ancestors, so a CARGO_TARGET_DIR under /tmp
//! fails the launch for a reason unrelated to the defects under test.
//! The guard below skips loudly in that case.

#[cfg(target_os = "linux")]
mod linux {
    use std::time::{Duration, Instant};

    fn arapuca_bin() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_BIN_EXE_arapuca"))
    }

    fn netns_available() -> bool {
        std::process::Command::new("unshare")
            .args(["--user", "--net", "--map-current-user", "--", "/bin/true"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[cfg(all(target_env = "gnu", seccomp_supported, feature = "serde"))]
    fn yama_scope_is_absolute() -> bool {
        std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .is_some_and(|s| s == 3)
    }

    /// Skip when any ancestor of `path` is world- or group-writable:
    /// the wrapper pin rejects such candidates, and the failure has
    /// nothing to do with the defects under test.
    fn writable_ancestor(path: &std::path::Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        let mut cur = Some(path.to_path_buf());
        while let Some(p) = cur {
            if let Ok(md) = std::fs::metadata(&p) {
                if md.mode() & 0o022 != 0 {
                    return true;
                }
            }
            cur = p.parent().map(std::path::Path::to_path_buf);
        }
        false
    }

    fn target_dir_guard() -> bool {
        let exe = std::env::current_exe().unwrap_or_default();
        if writable_ancestor(&exe) || writable_ancestor(&arapuca_bin()) {
            eprintln!(
                "skipping: test binary or arapuca binary lives under a \
                 group/world-writable ancestor (CARGO_TARGET_DIR must live \
                 inside the repo tree; the wrapper pin rejects such \
                 candidates)"
            );
            return false;
        }
        true
    }

    /// Spawn allocator-churning threads: 64 KiB chunks (above the
    /// tcache threshold, so every iteration takes an arena lock) plus
    /// environment reads, for a bounded duty cycle.
    fn spawn_churn(threads: usize, duty_ms: u64) {
        for _ in 0..threads {
            std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_millis(duty_ms);
                while Instant::now() < deadline {
                    let v: Vec<u8> = vec![0u8; 64 * 1024];
                    std::hint::black_box(&v);
                    let _ = std::env::var("PATH");
                }
            });
        }
    }

    const CHURN_THREADS: usize = 8;
    const CHURN_DUTY_MS: u64 = 15_000;

    /// Serialize the suite: libtest runs the three cases as threads of
    /// one process, and the connect-proxy shape's fork parent is the
    /// test process itself, so another case's in-process churn threads
    /// would silently churn the 0-churn control. Holding this lock for
    /// the whole body makes each case's premise true.
    fn suite_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The churn configuration forwarded to the exec'd images through
    /// cfg.env. The launcher builds the supervisor, wrapper, and role
    /// environments with env_clear + a minimal whitelist, so a
    /// process-global set_var never reaches them -- the caller's
    /// filtered cfg.env is the one channel that does. The test
    /// process's own environment is never mutated.
    fn churn_env() -> Vec<(String, String)> {
        vec![
            ("FORK_STRESS_THREADS".to_string(), CHURN_THREADS.to_string()),
            ("FORK_STRESS_DUTY_MS".to_string(), CHURN_DUTY_MS.to_string()),
        ]
    }

    /// Wait for a process with a deadline. The deadline IS the oracle
    /// for the selfexec shapes: a mutant's fork child deadlocks before
    /// its execve, and without the deadline the harness would hang
    /// instead of failing. Process exposes no non-blocking wait, so the
    /// blocking wait runs on a parked thread; on timeout the hung chain
    /// is reaped by the parent-death binding at TEST THREAD exit (the
    /// binding is to the calling thread, which ends with the test
    /// function), and the parked waiter thread dies with the process.
    fn wait_with_deadline(
        proc: arapuca::Process,
        deadline: Duration,
    ) -> Option<std::process::ExitStatus> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut proc = proc;
            let _ = tx.send(proc.wait().ok());
        });
        rx.recv_timeout(deadline).ok().flatten()
    }

    // ─── .init_array constructor ─────────────────────────────────
    //
    // Mirrors the constructor go-arapuca installs (tests/uds_policy.rs
    // has the same twin): dispatch the selfexec trampoline when the
    // contract matches. The DELTA this fixture adds: allocator-churn
    // threads spawn BEFORE the dispatch, so the exec'ed images are
    // threaded at their fork points -- the constructor-thread shape an
    // FFI embedder presents.

    #[cfg(target_env = "gnu")]
    unsafe extern "C" fn constructor(
        argc: libc::c_int,
        argv: *const *const libc::c_char,
        _env: *const *const libc::c_char,
    ) {
        // Churn first (glibc's allocator is up before .init_array
        // runs), then dispatch -- the trampoline never returns.
        unsafe {
            let threads = libc::getenv(c"FORK_STRESS_THREADS".as_ptr());
            if !threads.is_null() {
                let count = std::ffi::CStr::from_ptr(threads)
                    .to_str()
                    .ok()
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if count > 0 {
                    let duty_ptr = libc::getenv(c"FORK_STRESS_DUTY_MS".as_ptr());
                    let duty = if duty_ptr.is_null() {
                        CHURN_DUTY_MS
                    } else {
                        std::ffi::CStr::from_ptr(duty_ptr)
                            .to_str()
                            .ok()
                            .and_then(|s| s.trim().parse::<u64>().ok())
                            .unwrap_or(CHURN_DUTY_MS)
                    };
                    spawn_churn(count, duty);
                }
            }
            if argc >= 2 {
                let wrapper = libc::getenv(c"ARAPUCA_WRAPPER".as_ptr());
                if !wrapper.is_null()
                    && libc::strcmp(wrapper, c"1".as_ptr()) == 0
                    && libc::strcmp(*argv.add(1), c"--".as_ptr()) == 0
                {
                    arapuca::selfexec::arapuca_handle_selfexec_if_wrapper(argc, argv);
                }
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

    fn launch_config(
        allowed_hosts: Vec<arapuca::bridge::AllowedHost>,
        work_dir: &std::path::Path,
    ) -> arapuca::Config {
        let (read_paths, write_paths) = arapuca::env::default_sandbox_paths();
        let mut write_paths = write_paths;
        write_paths.push(work_dir.to_path_buf());
        arapuca::Config {
            profile: arapuca::Profile {
                read_paths,
                write_paths,
                #[cfg(target_os = "linux")]
                audit_network: true,
                ..Default::default()
            },
            socket_dir: std::path::PathBuf::new(),
            task_id: "fork-stress".into(),
            phase: "test".into(),
            work_dir: Some(work_dir.to_path_buf()),
            stdin: None,
            stdout: None,
            stderr: None,
            extra_fds: Vec::new(),
            tty: false,
            network_proxy_socket: None,
            #[cfg(target_os = "linux")]
            allowed_hosts,
            env: Vec::new(),
            audit_sink: None,
            audit_verbosity: arapuca::audit::AuditVerbosity::Standard,
            audit_principal: None,
            audit_correlation_id: None,
        }
    }

    /// Run one launch and return (exit status, marker file contents).
    /// The target writes its marker to a file because the Process API
    /// does not expose the piped stdout reader. `churn` forwards the
    /// constructor-churn variables to every exec'd image in the chain
    /// (supervisor, wrapper, role children) through the launcher-built
    /// environment.
    fn run_launch(
        sb: &dyn arapuca::platform::Sandbox,
        allowed_hosts: Vec<arapuca::bridge::AllowedHost>,
        marker: &std::path::Path,
        target_cmd: &str,
        churn: bool,
    ) -> (Option<std::process::ExitStatus>, String) {
        let dir = marker.parent().unwrap().to_path_buf();
        let mut cfg = launch_config(allowed_hosts, &dir);
        if churn {
            cfg.env = churn_env();
        }
        cfg.task_id = format!(
            "fork-stress-{}-{}",
            std::process::id(),
            marker
                .file_name()
                .unwrap()
                .to_string_lossy()
                .replace('.', "-")
        );
        let proc = sb
            .launch(&cfg, "/bin/sh", &["-c", target_cmd])
            .expect("launch");
        let status = wait_with_deadline(proc, Duration::from_secs(60));
        let contents = std::fs::read_to_string(marker).unwrap_or_default();
        (status, contents)
    }

    // ─── Connect-proxy shape ─────────────────────────────────────
    //
    // The launcher process is the connect-proxy fork parent: churn
    // threads in the test process are in the fork parent, so this is
    // the one shape a plain CLI-shaped harness discriminates on.

    #[test]
    fn connect_proxy_launch_survives_thread_churn() {
        let _guard = suite_lock();
        if !netns_available() {
            eprintln!("skipping: netns not available");
            return;
        }
        if !target_dir_guard() {
            return;
        }
        // Selfexec is process-global under libtest's threaded runner;
        // the other two cases enable it, so this one claims it
        // explicitly instead of depending on execution order.
        arapuca::selfexec::enable_selfexec_mode();
        let sb = arapuca::platform::new_boxed().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let hosts = || vec![arapuca::bridge::AllowedHost::new("example.com".into(), 443)];

        // 0-churn control: doubles as the environment guard. Under the
        // mutation runbook the operator exports FORK_STRESS_THREADS,
        // which makes the constructor spawn workers before main in
        // this very process -- the control would not be churn-free, so
        // it refuses to run rather than lie.
        if std::env::var_os("FORK_STRESS_THREADS").is_some() {
            eprintln!(
                "skipping control: ambient FORK_STRESS_THREADS set \
                 (mutation runbook); the 0-churn control is not meaningful"
            );
            return;
        }
        let control = dir.path().join("control.txt");
        let (status, out) = run_launch(
            &*sb,
            hosts(),
            &control,
            "echo control=${HTTPS_PROXY:-unset} > control.txt",
            false,
        );
        assert!(status.is_some_and(|s| s.success()), "control launch failed");
        assert!(
            out.contains("http://127.0.0.1:"),
            "control must see the proxy env: {out}"
        );

        // The launcher process is the connect-proxy fork parent: churn
        // threads live here directly. The cfg.env forwarding also puts
        // the constructor churn into the exec'd proxy image.
        spawn_churn(CHURN_THREADS, CHURN_DUTY_MS);
        let churn = dir.path().join("churn.txt");
        let (status, out) = run_launch(
            &*sb,
            hosts(),
            &churn,
            "echo churn=${HTTPS_PROXY:-unset} > churn.txt",
            true,
        );
        assert!(
            status.is_some_and(|s| s.success()),
            "launch under churn failed"
        );
        assert!(
            out.contains("http://127.0.0.1:"),
            "the churn launch must see the proxy env: {out}"
        );
    }

    // ─── Selfexec shapes ─────────────────────────────────────────
    //
    // Under selfexec the supervisor, wrapper, and internal-role images
    // are THIS binary, re-entered through the constructor -- which
    // spawns the churn threads the fork parents carry. glibc-only:
    // .init_array argv passing is a glibc contract.

    // The launcher spawns the audit supervisor only under the serde
    // feature (it parses audit events); without it this shape would
    // pass vacuously, so it compiles out and the suite documents the
    // feature requirement.
    #[cfg(all(target_env = "gnu", seccomp_supported, feature = "serde"))]
    fn selfexec_common() -> bool {
        if !netns_available() {
            eprintln!("skipping: netns not available");
            return false;
        }
        if yama_scope_is_absolute() {
            eprintln!("skipping: yama ptrace_scope=3 denies all ptrace");
            return false;
        }
        if !target_dir_guard() {
            return false;
        }
        arapuca::selfexec::enable_selfexec_mode();
        true
    }

    /// The supervisor's wrapper fork (the pre-built-exec-arrays
    /// conversion): the supervisor image's constructor threads are
    /// alive at its fork.
    #[cfg(all(target_env = "gnu", seccomp_supported, feature = "serde"))]
    #[test]
    fn supervisor_wrapper_fork_survives_constructor_churn() {
        let _guard = suite_lock();
        if !selfexec_common() {
            return;
        }
        let sb = arapuca::platform::new_boxed().unwrap();
        let dir = tempfile::tempdir().unwrap();
        spawn_churn(CHURN_THREADS, CHURN_DUTY_MS);

        // Non-vacuity guard: the audit stream must record the
        // supervisor as applied, or this shape exercised no fork at
        // all and would pass on a broken build.
        struct VecSink(std::sync::Mutex<Vec<arapuca::audit::AuditEvent>>);
        impl arapuca::audit::AuditSink for VecSink {
            fn emit(&self, event: arapuca::audit::AuditEvent) {
                self.0.lock().unwrap().push(event);
            }
        }
        let concrete = std::sync::Arc::new(VecSink(std::sync::Mutex::new(Vec::new())));
        let sink: std::sync::Arc<dyn arapuca::audit::AuditSink> =
            std::sync::Arc::clone(&concrete) as std::sync::Arc<dyn arapuca::audit::AuditSink>;

        let marker = dir.path().join("supervisor.txt");
        let mut cfg = launch_config(Vec::new(), dir.path());
        cfg.task_id = format!("fork-stress-sup-{}", std::process::id());
        cfg.audit_sink = Some(sink);
        cfg.env = churn_env();
        let proc = sb
            .launch(
                &cfg,
                "/bin/sh",
                &["-c", "echo supervisor-ok > supervisor.txt"],
            )
            .expect("selfexec launch under churn");
        let status = wait_with_deadline(proc, Duration::from_secs(60))
            .expect("the supervisor fork child must not wedge the launch");
        assert!(status.success(), "selfexec launch under churn failed");
        let events = concrete.0.lock().unwrap().clone();
        let supervisor_applied = events.iter().any(|e| {
            matches!(
                e,
                arapuca::audit::AuditEvent::LayerApplied {
                    layer: arapuca::audit::SandboxLayer::UnotifySupervisor,
                    ..
                }
            )
        });
        assert!(
            supervisor_applied,
            "the supervisor must actually spawn, or this shape is vacuous; events: {:?}",
            events.len()
        );
        let out = std::fs::read_to_string(&marker).unwrap_or_default();
        assert!(out.contains("supervisor-ok"), "target marker: {out}");
    }

    /// The wrapper's bridge fork under selfexec: the wrapper image's
    /// constructor threads are alive at the fork, and the exec'd
    /// bridge role must still come up and relay.
    #[cfg(target_env = "gnu")]
    #[test]
    fn bridge_fork_survives_constructor_churn() {
        let _guard = suite_lock();
        if !netns_available() {
            eprintln!("skipping: netns not available");
            return;
        }
        if !target_dir_guard() {
            return;
        }
        arapuca::selfexec::enable_selfexec_mode();
        let sb = arapuca::platform::new_boxed().unwrap();
        let dir = tempfile::tempdir().unwrap();
        spawn_churn(CHURN_THREADS, CHURN_DUTY_MS);
        let marker = dir.path().join("bridge.txt");
        let (status, out) = run_launch(
            &*sb,
            vec![arapuca::bridge::AllowedHost::new("example.com".into(), 443)],
            &marker,
            "echo bridge=${HTTPS_PROXY:-unset} > bridge.txt",
            true,
        );
        assert!(
            status.is_some_and(|s| s.success()),
            "bridge launch under churn failed"
        );
        assert!(
            out.contains("http://127.0.0.1:"),
            "the bridge launch must see the proxy env: {out}"
        );
    }
}
