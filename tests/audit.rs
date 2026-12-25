//! Audit event lifecycle integration tests.
//!
//! Launches a sandboxed subprocess with an audit sink and verifies
//! the complete event sequence from SandboxInit through SandboxCleanup.
#![cfg(target_os = "linux")]

use std::sync::{Arc, Mutex};

use arapuca::audit::{AuditEvent, AuditSink, AuditVerbosity, SandboxLayer};
use arapuca::platform::{Sandbox, new};
use arapuca::{Config, Profile};

struct VecSink(Mutex<Vec<AuditEvent>>);

impl AuditSink for VecSink {
    fn emit(&self, event: AuditEvent) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(event);
    }
}

fn netns_available() -> bool {
    std::process::Command::new("unshare")
        .args(["--user", "--net", "--map-root-user", "--", "/bin/true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn event_names(events: &[AuditEvent]) -> Vec<&'static str> {
    events
        .iter()
        .map(|e| match e {
            AuditEvent::SandboxInit { .. } => "SandboxInit",
            AuditEvent::LayerApplied { .. } => "LayerApplied",
            AuditEvent::LayerSkipped { .. } => "LayerSkipped",
            AuditEvent::LayerFailed { .. } => "LayerFailed",
            AuditEvent::EnvPolicy { .. } => "EnvPolicy",
            AuditEvent::FilesystemPolicy { .. } => "FilesystemPolicy",
            AuditEvent::ResourceLimits { .. } => "ResourceLimits",
            AuditEvent::NetworkPolicy { .. } => "NetworkPolicy",
            AuditEvent::SeccompPolicy { .. } => "SeccompPolicy",
            AuditEvent::FdInheritance { .. } => "FdInheritance",
            AuditEvent::SandboxReady { .. } => "SandboxReady",
            AuditEvent::ProcessStarted { .. } => "ProcessStarted",
            AuditEvent::ProcessExited { .. } => "ProcessExited",
            AuditEvent::ResourceUsage { .. } => "ResourceUsage",
            AuditEvent::SandboxCleanup { .. } => "SandboxCleanup",
            _ => "Unknown",
        })
        .collect()
}

fn basic_config(sink: Arc<dyn AuditSink>) -> Config {
    let (read_paths, write_paths) = arapuca::env::default_sandbox_paths();
    Config {
        profile: Profile {
            read_paths,
            write_paths,
            ..Default::default()
        },
        socket_dir: std::path::PathBuf::new(),
        task_id: "audit-test".into(),
        phase: "test".into(),
        work_dir: None,
        stdin: None,
        stdout: None,
        stderr: None,
        extra_fds: Vec::new(),
        tty: false,
        network_proxy_socket: None,
        #[cfg(target_os = "linux")]
        allowed_hosts: Vec::new(),
        env: Vec::new(),
        audit_sink: Some(sink),
        audit_verbosity: AuditVerbosity::Standard,
        audit_principal: Some("test-user".into()),
        audit_correlation_id: Some("corr-123".into()),
    }
}

#[test]
fn full_lifecycle_event_sequence() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let cfg = basic_config(sink);

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/true", &[]).unwrap();
    let status = proc.wait().unwrap();
    assert!(status.success());
    proc.cleanup();

    let events = vec_sink.0.lock().unwrap();
    let names = event_names(&events);

    // First event must be SandboxInit.
    assert_eq!(names[0], "SandboxInit");

    // SandboxReady must appear before ProcessStarted.
    let ready_pos = names.iter().position(|n| *n == "SandboxReady").unwrap();
    let started_pos = names.iter().position(|n| *n == "ProcessStarted").unwrap();
    assert!(ready_pos < started_pos);

    // ProcessExited must appear after ProcessStarted.
    let exited_pos = names.iter().position(|n| *n == "ProcessExited").unwrap();
    assert!(exited_pos > started_pos);

    // ResourceUsage must appear after ProcessExited.
    let usage_pos = names.iter().position(|n| *n == "ResourceUsage").unwrap();
    assert!(usage_pos > exited_pos);

    // SandboxCleanup must be the last event.
    assert_eq!(*names.last().unwrap(), "SandboxCleanup");

    // No unknown event types (catches new variants silently absorbed by wildcard).
    assert!(
        !names.contains(&"Unknown"),
        "unknown event type in sequence: {names:?}"
    );

    // Policy events must appear between SandboxInit and SandboxReady.
    for policy in [
        "EnvPolicy",
        "FilesystemPolicy",
        "ResourceLimits",
        "NetworkPolicy",
    ] {
        let pos = names.iter().position(|n| *n == policy).unwrap();
        assert!(
            pos > 0 && pos < ready_pos,
            "{policy} not between init and ready"
        );
    }
}

#[test]
fn sandbox_init_fields() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let cfg = basic_config(sink);

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/true", &[]).unwrap();
    proc.wait().unwrap();
    proc.cleanup();

    let events = vec_sink.0.lock().unwrap();
    match &events[0] {
        AuditEvent::SandboxInit {
            wall_clock_epoch_ns,
            schema_version,
            task_id,
            phase,
            command,
            arg_count,
            args,
            principal,
            correlation_id,
            ..
        } => {
            assert!(*wall_clock_epoch_ns > 1_700_000_000_000_000_000);
            assert_eq!(*schema_version, 1);
            assert_eq!(task_id, "audit-test");
            assert_eq!(phase, "test");
            assert_eq!(command, "/bin/true");
            assert_eq!(*arg_count, 0);
            assert!(args.is_none());
            assert_eq!(principal.as_deref(), Some("test-user"));
            assert_eq!(correlation_id.as_deref(), Some("corr-123"));
        }
        _ => panic!("first event should be SandboxInit"),
    }
}

#[test]
fn verbose_mode_includes_args() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let mut cfg = basic_config(sink);
    cfg.audit_verbosity = AuditVerbosity::Verbose;

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/true", &["arg1", "arg2"]).unwrap();
    proc.wait().unwrap();
    proc.cleanup();

    let events = vec_sink.0.lock().unwrap();
    match &events[0] {
        AuditEvent::SandboxInit {
            arg_count, args, ..
        } => {
            assert_eq!(*arg_count, 2);
            let args = args.as_ref().unwrap();
            assert_eq!(args, &["arg1", "arg2"]);
        }
        _ => panic!("first event should be SandboxInit"),
    }
}

#[test]
fn standard_mode_omits_args() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let cfg = basic_config(sink);

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/true", &["redacted"]).unwrap();
    proc.wait().unwrap();
    proc.cleanup();

    let events = vec_sink.0.lock().unwrap();
    match &events[0] {
        AuditEvent::SandboxInit {
            arg_count, args, ..
        } => {
            assert_eq!(*arg_count, 1);
            assert!(args.is_none());
        }
        _ => panic!("first event should be SandboxInit"),
    }
}

#[test]
fn process_exited_captures_exit_code() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let cfg = basic_config(sink);

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/false", &[]).unwrap();
    let status = proc.wait().unwrap();
    assert!(!status.success());
    proc.cleanup();

    let events = vec_sink.0.lock().unwrap();
    let exited = events
        .iter()
        .find(|e| matches!(e, AuditEvent::ProcessExited { .. }));
    match exited.unwrap() {
        AuditEvent::ProcessExited {
            exit_code, signal, ..
        } => {
            assert_eq!(*exit_code, Some(1));
            assert_eq!(*signal, None);
        }
        _ => unreachable!(),
    }
}

#[test]
fn sandbox_ready_lists_layers() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let cfg = basic_config(sink);

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/true", &[]).unwrap();
    proc.wait().unwrap();
    proc.cleanup();

    let events = vec_sink.0.lock().unwrap();
    let ready = events
        .iter()
        .find(|e| matches!(e, AuditEvent::SandboxReady { .. }));
    match ready.unwrap() {
        AuditEvent::SandboxReady { applied_layers, .. } => {
            // EnvFilter and pre_exec layers are always applied.
            assert!(applied_layers.contains(&SandboxLayer::EnvFilter));
            assert!(applied_layers.contains(&SandboxLayer::Setsid));
            assert!(applied_layers.contains(&SandboxLayer::Pdeathsig));
            assert!(applied_layers.contains(&SandboxLayer::FdSanitization));
            // With default paths configured, wrapper layers are applied.
            assert!(applied_layers.contains(&SandboxLayer::Landlock));
        }
        _ => unreachable!(),
    }
}

/// The SeccompPolicy event must report the filter the wrapper will
/// actually install, not the requested one: allow_network_listeners
/// downgrades the wrapper tier Strict→Baseline (AF_INET sockets are
/// needed for loopback listeners). A record reporting strict-tier
/// counts for a baseline install is the exact misreport this closes.
#[test]
fn seccomp_policy_event_reports_the_effective_filter() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    if !netns_available() {
        eprintln!("skipping: requires user/net namespaces");
        return;
    }
    let mut cfg = basic_config(sink);
    // Strict is the default profile; listeners force the downgrade.
    assert_eq!(cfg.profile.seccomp_profile, arapuca::SeccompProfile::Strict);
    cfg.profile.allow_network_listeners = true;

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/true", &[]).unwrap();
    let status = proc.wait().unwrap();
    proc.cleanup();
    assert!(status.success());

    let events = vec_sink.0.lock().unwrap();
    let policy = events
        .iter()
        .find(|e| matches!(e, AuditEvent::SeccompPolicy { .. }))
        .expect("SeccompPolicy event must be emitted");
    match policy {
        AuditEvent::SeccompPolicy {
            socket_filter,
            cross_process_rc_blocked,
            sysvipc_blocked,
            ..
        } => {
            // Baseline-tier install: no AF_INET/AF_INET6 socket filter.
            assert!(
                !*socket_filter,
                "the event must report the downgraded baseline filter, \
                 not the requested strict one"
            );
            // The netns launch shape implies a PID namespace and an IPC
            // namespace: both seccomp block gates are skipped there.
            assert!(!*cross_process_rc_blocked);
            assert!(!*sysvipc_blocked);
        }
        _ => unreachable!(),
    }
}

/// The block gates must be visible in the record: a plain strict
/// launch (no namespaces) installs both blocks; a namespace launch
/// skips them so in-sandbox management keeps working.
#[test]
fn seccomp_policy_event_reports_the_block_gates() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let cfg = basic_config(sink);

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/true", &[]).unwrap();
    let status = proc.wait().unwrap();
    proc.cleanup();
    assert!(status.success());

    let events = vec_sink.0.lock().unwrap();
    match events
        .iter()
        .find(|e| matches!(e, AuditEvent::SeccompPolicy { .. }))
        .expect("SeccompPolicy event")
    {
        AuditEvent::SeccompPolicy {
            socket_filter,
            cross_process_rc_blocked,
            sysvipc_blocked,
            ..
        } => {
            assert!(*socket_filter, "plain launch installs the strict filter");
            assert!(
                *cross_process_rc_blocked,
                "plain launch shares the host PID namespace: the rc block installs"
            );
            assert!(
                *sysvipc_blocked,
                "plain launch shares the host IPC namespace: the SysV block installs"
            );
        }
        _ => unreachable!(),
    }

    // Namespace control: with the network namespace active (which
    // implies PID + IPC namespaces) both blocks are skipped.
    if !netns_available() {
        eprintln!("skipping netns arm: requires user/net namespaces");
        return;
    }
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let mut cfg = basic_config(sink);
    cfg.profile.use_netns = true;
    cfg.profile.dns_capture = true;

    let mut proc = sb.launch(&cfg, "/bin/true", &[]).unwrap();
    proc.wait().unwrap();
    proc.cleanup();

    let events = vec_sink.0.lock().unwrap();
    match events
        .iter()
        .find(|e| matches!(e, AuditEvent::SeccompPolicy { .. }))
        .expect("SeccompPolicy event")
    {
        AuditEvent::SeccompPolicy {
            cross_process_rc_blocked,
            sysvipc_blocked,
            ..
        } => {
            assert!(!*cross_process_rc_blocked);
            assert!(!*sysvipc_blocked);
        }
        _ => unreachable!(),
    }
}

#[test]
fn no_events_without_sink() {
    let cfg = Config {
        profile: Profile::default(),
        socket_dir: std::path::PathBuf::new(),
        task_id: "no-audit".into(),
        phase: "test".into(),
        work_dir: None,
        stdin: None,
        stdout: None,
        stderr: None,
        extra_fds: Vec::new(),
        tty: false,
        network_proxy_socket: None,
        #[cfg(target_os = "linux")]
        allowed_hosts: Vec::new(),
        env: Vec::new(),
        audit_sink: None,
        audit_verbosity: AuditVerbosity::Standard,
        audit_principal: None,
        audit_correlation_id: None,
    };

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/true", &[]).unwrap();
    proc.wait().unwrap();
    proc.cleanup();
    // No panic, no events — zero overhead path works.
}

#[test]
fn env_filtering_audited() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let mut cfg = basic_config(sink);
    cfg.env = vec![
        ("SAFE_VAR".into(), "ok".into()),
        ("LD_PRELOAD".into(), "/evil.so".into()),
    ];

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/true", &[]).unwrap();
    proc.wait().unwrap();
    proc.cleanup();

    let events = vec_sink.0.lock().unwrap();
    let env_event = events
        .iter()
        .find(|e| matches!(e, AuditEvent::EnvPolicy { .. }));
    match env_event.unwrap() {
        AuditEvent::EnvPolicy {
            passed_keys,
            injected_keys,
            dropped,
            ..
        } => {
            assert!(passed_keys.contains(&"SAFE_VAR".to_string()));
            assert!(!passed_keys.iter().any(|k| k == "LD_PRELOAD"));
            assert_eq!(dropped.len(), 1);
            assert_eq!(dropped[0].key, "LD_PRELOAD");
            // Without --allow-proxy-env the launcher injects nothing.
            assert!(injected_keys.is_empty());
        }
        _ => unreachable!(),
    }
}

#[test]
fn signal_killed_process() {
    use std::os::unix::process::ExitStatusExt;

    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let cfg = basic_config(sink);

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/sleep", &["60"]).unwrap();

    let pid = proc.pid();
    // SAFETY: pid is a valid child PID.
    unsafe { libc::kill(pid as i32, libc::SIGKILL) };

    let status = proc.wait().unwrap();
    assert_eq!(status.signal(), Some(9));
    proc.cleanup();

    let events = vec_sink.0.lock().unwrap();
    let exited = events
        .iter()
        .find(|e| matches!(e, AuditEvent::ProcessExited { .. }));
    match exited.unwrap() {
        AuditEvent::ProcessExited {
            exit_code, signal, ..
        } => {
            assert_eq!(*exit_code, None);
            assert_eq!(*signal, Some(9));
        }
        _ => unreachable!(),
    }
}

#[test]
fn spawn_failure_for_nonexistent_binary() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let cfg = basic_config(sink);

    let sb = new().unwrap();
    let result = sb.launch(&cfg, "/nonexistent-binary-xyz-12345", &[]);
    assert!(result.is_err());
}

#[test]
fn sandbox_ready_present_before_spawn_failure() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let cfg = basic_config(sink);

    let sb = new().unwrap();
    let result = sb.launch(&cfg, "/nonexistent-binary-xyz-12345", &[]);
    assert!(result.is_err());

    let events = vec_sink.0.lock().unwrap();
    let names = event_names(&events);
    assert!(names.contains(&"SandboxReady"));
    assert!(!names.contains(&"ProcessStarted"));
}

#[test]
fn mandatory_sink_abort() {
    struct PanickingSink;
    impl AuditSink for PanickingSink {
        fn emit(&self, _event: AuditEvent) {
            panic!("mandatory sink panics");
        }
        fn is_mandatory(&self) -> bool {
            true
        }
    }

    let sink: Arc<dyn AuditSink> = Arc::new(PanickingSink);
    let cfg = Config {
        profile: Profile::default(),
        socket_dir: std::path::PathBuf::new(),
        task_id: "mandatory-test".into(),
        phase: "test".into(),
        work_dir: None,
        stdin: None,
        stdout: None,
        stderr: None,
        extra_fds: Vec::new(),
        tty: false,
        network_proxy_socket: None,
        #[cfg(target_os = "linux")]
        allowed_hosts: Vec::new(),
        env: Vec::new(),
        audit_sink: Some(sink),
        audit_verbosity: AuditVerbosity::Standard,
        audit_principal: None,
        audit_correlation_id: None,
    };

    let sb = new().unwrap();
    let result = sb.launch(&cfg, "/bin/true", &[]);
    assert!(
        result.is_err(),
        "mandatory panicking sink should cause launch failure"
    );
}

#[test]
fn env_enforcement_end_to_end() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let mut cfg = basic_config(sink);

    let env_file = std::env::temp_dir().join(format!("arapuca-env-test-{}", std::process::id()));

    // Drop guard ensures cleanup even if assertions panic.
    struct FileGuard<'a>(&'a std::path::Path);
    impl Drop for FileGuard<'_> {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.0);
        }
    }
    let _guard = FileGuard(&env_file);

    let env_path = env_file.to_string_lossy().to_string();

    cfg.profile
        .write_paths
        .push(std::path::PathBuf::from("/tmp"));
    cfg.profile.allow_exec = true;
    cfg.env = vec![
        ("SAFE_VAR".into(), "hello".into()),
        ("LD_PRELOAD".into(), "/evil.so".into()),
        ("PYTHONPATH".into(), "/inject".into()),
    ];

    let sb = new().unwrap();
    let mut proc = sb
        .launch(
            &cfg,
            "/bin/sh",
            &["-c", &format!("/usr/bin/env > '{env_path}'")],
        )
        .unwrap();
    let status = proc.wait().unwrap();
    assert!(status.success());
    proc.cleanup();

    let env_output = std::fs::read_to_string(&env_file).unwrap();

    assert!(
        env_output.lines().any(|l| l.starts_with("SAFE_VAR=")),
        "SAFE_VAR should be in child environment"
    );
    assert!(
        !env_output.lines().any(|l| l.starts_with("LD_PRELOAD=")),
        "LD_PRELOAD should be filtered from child environment"
    );
    assert!(
        !env_output.lines().any(|l| l.starts_with("PYTHONPATH=")),
        "PYTHONPATH should be filtered from child environment"
    );
}

#[test]
fn audit_sanitization_end_to_end() {
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let mut cfg = basic_config(sink);
    cfg.audit_verbosity = AuditVerbosity::Verbose;

    // Pass args with bidi override and zero-width characters.
    let bidi_arg = "normal\u{202E}evil\u{202C}text";
    let zwsp_arg = "clean\u{200B}data";

    let sb = new().unwrap();
    let mut proc = sb.launch(&cfg, "/bin/true", &[bidi_arg, zwsp_arg]).unwrap();
    proc.wait().unwrap();
    proc.cleanup();

    let events = vec_sink.0.lock().unwrap();
    match &events[0] {
        AuditEvent::SandboxInit { args, .. } => {
            let args = args.as_ref().expect("Verbose mode should include args");
            // Bidi overrides and zero-width chars should be stripped.
            assert_ne!(
                args[0], bidi_arg,
                "unsanitized bidi string must not appear in audit"
            );
            assert_ne!(
                args[1], zwsp_arg,
                "unsanitized zero-width string must not appear in audit"
            );
            assert_eq!(args[0], "normaleviltext");
            assert_eq!(args[1], "cleandata");
        }
        _ => panic!("first event should be SandboxInit"),
    }
}

// ─── Pre-flight executability ────────────────────────────────

/// An existing-but-not-executable target must fail the launch when
/// an audit sink is attached: without the pre-flight check the
/// wrapper applies every layer, writes the applied records, and only
/// then dies at execve EACCES — the launcher returns Ok(Process)
/// holding a dead child, and audit consumers see a fully-applied
/// sandbox with no target running. The wrapper now rejects the
/// target before the first applied record, so the empty audit
/// stream reads as a wrapper failure and the launch returns Err.
#[test]
fn non_executable_target_fails_the_launch_with_an_audit_sink() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("not-an-executable");
    std::fs::write(&target, "#!/bin/sh\nexit 0\n").unwrap();
    // Deliberately left without any execute bit: existing, regular,
    // not executable.
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(target.metadata().unwrap().permissions().mode() & 0o111, 0);

    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let cfg = basic_config(sink);

    let sb = new().unwrap();
    let result = sb.launch(&cfg, target.to_str().unwrap(), &[]);
    assert!(
        result.is_err(),
        "non-executable target must fail the launch"
    );

    // No ProcessStarted: the sink never sees a running target.
    let events = vec_sink.0.lock().unwrap();
    let names = event_names(&events);
    assert!(!names.contains(&"ProcessStarted"), "{names:?}");
}

/// The same target without an audit sink still launches: the
/// launcher has no wrapper-failure channel, so the failure surfaces
/// only as the reaped child's exit status. This contrast is why the
/// oracle above requires the sink — without one it would pass
/// vacuously on Ok(Process).
#[test]
fn non_executable_target_without_a_sink_fails_only_at_reap() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("not-an-executable");
    std::fs::write(&target, "#!/bin/sh\nexit 0\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(target.metadata().unwrap().permissions().mode() & 0o111, 0);

    let (read_paths, write_paths) = arapuca::env::default_sandbox_paths();
    let cfg = Config {
        profile: Profile {
            read_paths,
            write_paths,
            ..Default::default()
        },
        socket_dir: std::path::PathBuf::new(),
        task_id: "audit-no-sink".into(),
        phase: "test".into(),
        work_dir: None,
        stdin: None,
        stdout: None,
        stderr: None,
        extra_fds: Vec::new(),
        tty: false,
        network_proxy_socket: None,
        #[cfg(target_os = "linux")]
        allowed_hosts: Vec::new(),
        env: Vec::new(),
        audit_sink: None,
        audit_verbosity: AuditVerbosity::Standard,
        audit_principal: None,
        audit_correlation_id: None,
    };

    let sb = new().unwrap();
    let mut proc = sb
        .launch(&cfg, target.to_str().unwrap(), &[])
        .expect("without an audit sink the launch itself succeeds");
    let status = proc.wait().unwrap();
    assert!(
        !status.success(),
        "the target cannot run; the wrapper must exit non-zero"
    );
    proc.cleanup();
}

/// A target with +x on a noexec-mounted tmpfs is rejected by the
/// pre-flight: access(X_OK) denies regular files on noexec mounts
/// (mainline behavior since 2.6.27), so the launch fails before any
/// layer is applied instead of returning a live handle to a child
/// that dies at execve. Pins that the noexec blind spot the design
/// once assumed does not exist: the remaining pre-flight residuals
/// are the access→execve TOCTOU and denials the target's own execs
/// hit after launch (Landlock traversal).
#[test]
fn noexec_mount_target_is_rejected_by_the_pre_flight() {
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir().unwrap();
    let dir_c = std::ffi::CString::new(dir.path().as_os_str().as_bytes()).unwrap();
    // SAFETY: standard mount(2); a failure is the skip condition
    // (the probe needs CAP_SYS_ADMIN over the mount namespace).
    let mounted = unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            dir_c.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOEXEC,
            std::ptr::null(),
        ) == 0
    };
    if !mounted {
        eprintln!("skipping: noexec tmpfs mount unavailable (needs root)");
        return;
    }

    // Executable bits on a noexec mount: the pre-flight's X_OK check
    // still denies it.
    let target = dir.path().join("true");
    std::fs::write(&target, std::fs::read("/bin/true").unwrap()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();

    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let mut cfg = basic_config(sink);
    cfg.profile.allow_exec = true;
    cfg.profile.read_paths.push(dir.path().to_path_buf());

    let sb = new().unwrap();
    let result = sb.launch(&cfg, target.to_str().unwrap(), &[]);

    // SAFETY: unmount the filesystem this test mounted above.
    unsafe { libc::umount(dir_c.as_ptr()) };

    assert!(result.is_err(), "noexec target must fail the launch");
    let events = vec_sink.0.lock().unwrap();
    let names = event_names(&events);
    assert!(!names.contains(&"ProcessStarted"), "{names:?}");
}

// ── Unotify audit pipe overflow ────────────────────────────────
//
// The supervisor writes every intercepted openat as an audit line to
// an O_NONBLOCK pipe. Drained only at wait(), the pipe overflows on
// any real workload (npm's loading phase alone produces ~50KB of
// events) and the tail -- the postinstall denials, the entire point
// of behavioral auditing -- is silently lost. The capture drains the
// pipe during the run; these oracles pin both halves: the tail
// survives a flood that exceeds the pipe capacity, and a drop
// beyond the capture's own bound is marked in the audit stream.

#[cfg(all(seccomp_supported, feature = "serde"))]
fn unotify_audit_ready() -> bool {
    if !arapuca::unotify::unotify_available() {
        eprintln!("skipping: unotify not supported on this kernel");
        return false;
    }
    if !netns_available() {
        eprintln!("skipping: user namespaces unavailable; unotify audit remains unverified");
        return false;
    }
    if !std::process::Command::new("python3")
        .arg("-c")
        .arg("pass")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("skipping: python3 unavailable");
        return false;
    }
    true
}

#[cfg(all(seccomp_supported, feature = "serde"))]
fn unotify_audit_config(sink: Arc<dyn AuditSink>) -> Config {
    let mut cfg = basic_config(sink);
    cfg.profile.audit_file_access = true;
    cfg.task_id = "audit-unotify-overflow".into();
    cfg
}

/// A workload whose event volume dwarfs the pipe: each openat is one
/// audit line (~90 bytes), so this produces ~450KB against a 64KB
/// pipe. The denied open at the end is the tail that must survive.
#[cfg(all(seccomp_supported, feature = "serde"))]
fn flood_script(flood_opens: usize, denied_path: &str) -> String {
    format!(
        "import os\n\
         for _ in range({flood_opens}):\n\
         \x20   fd = os.open('/etc/hosts', os.O_RDONLY)\n\
         \x20   os.close(fd)\n\
         try:\n\
         \x20   os.open({denied_path:?}, os.O_RDONLY)\n\
         except PermissionError:\n\
         \x20   pass\n"
    )
}

#[cfg(all(seccomp_supported, feature = "serde"))]
fn file_access_count(events: &[AuditEvent], needle: &str) -> usize {
    events
        .iter()
        .filter(|e| match e {
            AuditEvent::FileAccess { path, .. } => path.contains(needle),
            _ => false,
        })
        .count()
}

#[cfg(all(seccomp_supported, feature = "serde"))]
#[test]
fn unotify_audit_tail_survives_a_flooded_pipe() {
    if !unotify_audit_ready() {
        return;
    }
    let secret_dir = tempfile::tempdir().unwrap();
    let secret = secret_dir.path().join("secret.txt");
    std::fs::write(&secret, "should-not-read").unwrap();

    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let cfg = unotify_audit_config(sink);

    let sb = new().unwrap();
    let script = flood_script(5000, secret.to_str().unwrap());
    let mut proc = sb
        .launch(&cfg, "/usr/bin/python3", &["-c", &script])
        .unwrap();
    let status = proc.wait().unwrap();
    proc.cleanup();
    assert!(status.success(), "the workload itself must succeed");

    let events = vec_sink.0.lock().unwrap();
    // Non-vacuous flood: the events actually flowed through.
    let flood = file_access_count(&events, "/etc/hosts");
    assert!(
        flood >= 4000,
        "the flood events must arrive, got only {flood} of 5000"
    );
    // The oracle: the denied tail, written after the flood, arrives.
    let tail = file_access_count(&events, "secret.txt");
    assert_eq!(tail, 1, "the denied tail must survive the flood");
    // Nothing was lost on this path: no drop marker.
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AuditEvent::DenialsDropped { .. })),
        "a drain that keeps up must not report drops: {} events",
        events.len()
    );
}

#[cfg(all(seccomp_supported, feature = "serde"))]
#[test]
fn unotify_capture_overflow_is_visible() {
    if !unotify_audit_ready() {
        return;
    }
    let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
    let sink: Arc<dyn AuditSink> = Arc::clone(&vec_sink) as Arc<dyn AuditSink>;
    let cfg = unotify_audit_config(sink);

    let sb = new().unwrap();
    // Beyond the capture channel's capacity: the reader keeps the
    // pipe empty, but the channel bound is deliberate (bounded
    // memory), and the overflow must surface as a DenialsDropped
    // event instead of vanishing.
    let script = flood_script(30_000, "/etc/hosts");
    let mut proc = sb
        .launch(&cfg, "/usr/bin/python3", &["-c", &script])
        .unwrap();
    let status = proc.wait().unwrap();
    proc.cleanup();
    assert!(status.success(), "the workload itself must succeed");

    let events = vec_sink.0.lock().unwrap();
    let dropped: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::DenialsDropped { .. }))
        .collect();
    assert!(
        !dropped.is_empty(),
        "30k events against a bounded channel must report the loss; got {} events",
        events.len()
    );
    match &dropped[0] {
        AuditEvent::DenialsDropped { count, .. } => {
            assert!(*count > 0, "the marker carries the dropped count");
        }
        _ => panic!("expected DenialsDropped"),
    }
}
