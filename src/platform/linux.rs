//! Linux sandbox implementation.
//!
//! Coordinates Landlock, seccomp, cgroups v2, and network namespace
//! isolation to launch fully sandboxed subprocesses.
//!
//! The subprocess is spawned with:
//! - CLONE_NEWNET (if UseNetNS) for network namespace isolation
//! - Setsid to detach from the host's session
//! - Minimal environment (HOME, TMPDIR, PATH, LANG only)
//! - Only explicitly listed FDs inherited (via extra_fds)
//! - All other FDs have CLOEXEC set by the Rust runtime
//!
//! Landlock, seccomp, and rlimits are applied by the arapuca wrapper
//! binary at startup (before exec-ing the agent).

use std::os::unix::io::{FromRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

use crate::audit::{
    AuditContext, AuditEvent, AuditVerbosity, InjectReason, InjectedEnvVar, LayerDetail,
    SCHEMA_VERSION, SandboxLayer, SkipReason, sanitize_audit_string,
};
use crate::cgroup::{CgroupLimits, CgroupManager};
use crate::platform::Sandbox;
use crate::{CgroupPolicy, Config, Error, process::Process};

const CGROUP_DELEGATE_HINT: &str = "\
sudo mkdir -p /etc/systemd/system/user@.service.d && \
sudo sh -c 'printf \"[Service]\\nDelegate=cpu cpuset memory pids\\n\" \
> /etc/systemd/system/user@.service.d/delegate.conf' && \
sudo systemctl daemon-reload";

/// Linux sandbox implementation.
pub struct Linux {
    cgroup_mgr: Option<Arc<CgroupManager>>,
}

impl Linux {
    /// Create a new Linux sandbox, probing available features.
    pub fn new() -> crate::Result<Self> {
        let cgroup_mgr = CgroupManager::new()?.map(Arc::new);
        Ok(Self { cgroup_mgr })
    }

    /// Find the arapuca wrapper binary.
    fn wrapper_path() -> Option<PathBuf> {
        crate::env::wrapper_path()
    }
}

impl Sandbox for Linux {
    fn launch(&self, cfg: &Config, cmd: &str, args: &[&str]) -> crate::Result<Process> {
        // The Linux backend is the process sandbox. A profile tagged
        // for another isolation (e.g. MicroVm through the generic
        // platform/FFI launch path) must not silently run as a
        // process with the policy resolved for the requested
        // backend — that would drop the default UDS policy among
        // other things.
        if !matches!(cfg.profile.isolation, crate::Isolation::Process) {
            return Err(Error::Validation(
                "the Linux process backend requires Isolation::Process; \
                 launch MicroVm profiles through the MicroVm backend"
                    .into(),
            ));
        }
        cfg.profile.validate_unix_socket_policy()?;
        cfg.profile.validate_userns()?;
        cfg.profile.validate_pidns()?;
        // Validate task ID.
        crate::sanitize_task_id(&cfg.task_id)?;

        // Defense-in-depth: reject /sys/fs/cgroup in sandbox paths.
        crate::reject_cgroup_paths(&cfg.profile.read_paths)?;
        crate::reject_cgroup_paths(&cfg.profile.write_paths)?;

        // Defense-in-depth: validate work_dir is within mounted paths.
        crate::validate_work_dir(
            &cfg.work_dir,
            &cfg.profile.read_paths,
            &cfg.profile.write_paths,
        )?;

        let tmp_guard = crate::env::TmpDirGuard::new(crate::env::make_tmp_dir(&cfg.task_id)?);

        let audit_ctx = cfg
            .audit_sink
            .as_ref()
            .map(|sink| AuditContext::new(Arc::clone(sink), cfg.audit_verbosity.clone()));

        // Track layers for SandboxReady summary.
        let mut applied_layers = Vec::new();
        let mut skipped_layers = Vec::new();

        // ── Emit SandboxInit ───────────────────────────────────────
        if let Some(ref ctx) = audit_ctx {
            let args_field = match ctx.verbosity() {
                AuditVerbosity::Verbose => {
                    Some(args.iter().map(|a| sanitize_audit_string(a)).collect())
                }
                _ => None,
            };
            ctx.emit(AuditEvent::SandboxInit {
                timestamp: ctx.timestamp(),
                wall_clock_epoch_ns: ctx.wall_clock_epoch_ns(),
                schema_version: SCHEMA_VERSION,
                task_id: sanitize_audit_string(&cfg.task_id),
                phase: sanitize_audit_string(&cfg.phase),
                command: sanitize_audit_string(cmd),
                arg_count: args.len(),
                args: args_field,
                principal: cfg.audit_principal.as_deref().map(sanitize_audit_string),
                correlation_id: cfg
                    .audit_correlation_id
                    .as_deref()
                    .map(sanitize_audit_string),
            })?;
        }

        // Determine the actual command. We may wrap it with the
        // arapuca binary (Landlock+seccomp) and/or unshare (netns).
        let mut actual_cmd = cmd.to_string();
        let mut actual_args: Vec<String> = args.iter().map(|a| a.to_string()).collect();

        // Layer 1: Landlock wrapper. If the arapuca binary is available
        // and filesystem paths are configured, wrap through it.
        let wrapper = Self::wrapper_path();
        let use_wrapper = wrapper.is_some();
        // deny_unix_sockets blocks AF_UNIX socket creation in
        // seccomp, so the connect broker has nothing to mediate: no
        // supervisor, no UDS config, and no degradation warning.
        let uds_policy_active = cfg.profile.unix_socket_connect_policy_active();
        // Explicitly requested deny policies fail closed everywhere
        // below; a defaulted policy that cannot be enforced degrades
        // loudly (warn + audit skip) like the namespace layers.
        let uds_policy_explicit = cfg.profile.unix_socket_connect_policy_explicit();
        // Unotify spawn decision, made HERE because it selects the
        // command shape: when the supervisor is wanted and the
        // kernel supports it, the command spawns the arapuca binary
        // in supervisor mode (which forks + execs the wrapper),
        // instead of the wrapper directly. Availability is the
        // parent→child inspection direction the supervisor uses
        // (no capabilities needed at Yama scopes 0/1; scope 3 denies
        // everything). The probe result is cached — the later
        // unotify block consults the same decision.
        let audit_wants_early = (cfg.profile.audit_file_access || cfg.profile.audit_network)
            && use_wrapper
            && cfg!(feature = "serde");
        // The supervisor runs inside the same unshare the wrapper
        // gets: in the --map-root-user launch shapes it holds
        // capabilities over the namespace, so inspection works at
        // Yama scopes 0-2 (only 3 denies); a plain launch probes the
        // capless parent→child direction instead.
        // Only the --map-root-user launch shapes (netns, pidns, and
        // the modes implying them) give the supervisor capabilities
        // over the namespace: there, inspection works at Yama scopes
        // 0-2 and only 3 denies. The standalone --userns shape uses
        // --map-current-user, which is capless by design (no uid-0
        // mapping; execve drops namespace capabilities), so Yama's
        // capability bypass does not apply and the plain capless
        // probes are the truth — including when a requested --userns
        // fell back to unavailable and the launch proceeds plain.
        // Seccomp user-notification does not exist on this
        // architecture: the supervisor probes and the NOTIF_ADDFD
        // check compile only where the backend does, and the
        // availability answer is a constant false everywhere else.
        #[cfg(seccomp_supported)]
        let userns_launch = cfg.profile.use_netns
            || cfg.profile.allow_network_listeners
            || cfg.network_proxy_socket.is_some()
            || !cfg.allowed_hosts.is_empty()
            || cfg.profile.use_pidns;
        // Whether this launch runs inside a network namespace.
        // Computed before the proxy fork because the supervisor-spawn
        // decision below depends on it; the forked connect proxy's
        // socket is Some exactly when allowed_hosts are configured,
        // so this early derivation matches the post-fork one.
        let netns_launch = cfg.profile.use_netns
            || cfg.profile.allow_network_listeners
            || cfg.network_proxy_socket.is_some()
            || !cfg.allowed_hosts.is_empty();
        // Loopback egress denial — the Linux twin of the darwin
        // Seatbelt deny. Baseline launches that share the host
        // network have no namespace isolation for loopback: it IS
        // the host's loopback, so an allowed connect reaches every
        // local service, the host's sshd included. Never active in
        // netns shapes (loopback there is namespace-local and
        // carries the proxy bridge), strict shapes (AF_INET is
        // blocked by the BPF profile), or where no broker can run
        // (checked below).
        let deny_loopback = cfg!(seccomp_supported)
            && !netns_launch
            && cfg.profile.effective_seccomp_profile() == crate::SeccompProfile::Baseline;
        #[cfg(seccomp_supported)]
        let unotify_available = if userns_launch {
            crate::unotify::unotify_available_in_userns()
        } else {
            crate::unotify::unotify_available()
        };
        #[cfg(not(seccomp_supported))]
        let unotify_available = false;
        // The connect policy additionally needs NOTIF_ADDFD
        // (kernel >= 5.9) for socket delivery; audit-only features
        // work without it and must never be refused for lacking it.
        // Every launch shape now uses the parent topology — the
        // supervisor inspects its own child — so the probe that ran
        // for `unotify_available` (userns-aware) is the whole story:
        // the map-root-user shapes give the supervisor capabilities
        // over the namespace (only scope 3 denies), every other
        // shape needs the capless parent→child direction (Yama
        // scopes 0-1).
        #[cfg(seccomp_supported)]
        let policy_backend_ok =
            unotify_available && (!uds_policy_active || crate::unotify::addfd_available());
        #[cfg(not(seccomp_supported))]
        let policy_backend_ok = false;
        // A defaulted policy degrades loudly when the backend cannot
        // enforce it here; an explicit request keeps failing closed
        // (pinned-wrapper gate below, unotify_wants block later).
        let uds_degraded =
            uds_policy_active && !uds_policy_explicit && !(policy_backend_ok && use_wrapper);
        let uds_enforced = uds_policy_active && !uds_degraded;
        // The supervisor can still serve audit-only wants where the
        // connect policy's backend cannot run (e.g. NOTIF_ADDFD
        // missing on kernel 5.5-5.8): its availability requirement is
        // the plain probe, not the policy's.
        let unotify_supported = unotify_available && (!uds_enforced || policy_backend_ok);
        if uds_degraded {
            // stderr is the CLI's operator channel (no logger is
            // initialized there); log::warn! covers embedders who
            // install one.
            let why = if use_wrapper {
                "unotify supervisor unavailable (kernel < 5.9 or ptrace_scope \
                 denies inspection)"
            } else {
                "no wrapper binary available"
            };
            log::warn!(
                "unix socket connect policy: {why} — the platform default \
                 is left unenforced; explicitly request the policy to \
                 fail closed instead"
            );
            eprintln!(
                "arapuca: unix socket connect policy: {why} — the platform \
                 default is left unenforced; explicitly request the policy \
                 to fail closed instead, or opt out with \
                 --allow-unix-socket-connect (CLI) / \
                 unix_socket_connect_policy = AllowAll (library/FFI) \
                 to silence this"
            );
        }
        // The loopback denial rides the same brokered-dial machinery
        // the UDS policy uses (snapshot-pinned private dial + ADDFD
        // delivery), so its backend requirements are the policy's:
        // NOTIF_ADDFD always. Under the parent topology the
        // supervisor inspects its own child for every shape, so the
        // probe that ran for `unotify_available` (userns-aware) is
        // the whole story. Like a defaulted UDS policy it degrades
        // loudly when the backend cannot run — never fails the
        // launch, never silently.
        #[cfg(seccomp_supported)]
        let loopback_backend_ok = unotify_available && crate::unotify::addfd_available();
        #[cfg(not(seccomp_supported))]
        let loopback_backend_ok = false;
        let deny_loopback_active = deny_loopback && loopback_backend_ok && use_wrapper;
        // The --allow-proxy-env carve-out: the caller's proxy
        // endpoints are an explicit trust grant punched through the
        // loopback deny, so a payload meant to egress through a
        // local proxy can reach it. Same gate as the proxy-var
        // injection, so the carve never appears in shapes where the
        // vars are not injected. Credentials in the URL are
        // stripped during parsing and never reach the config.
        let loopback_allows: Vec<(std::net::IpAddr, u16)> =
            if cfg.profile.allow_proxy_env && deny_loopback_active {
                crate::proxy::endpoints_from_env()
            } else {
                Vec::new()
            };
        if deny_loopback && !deny_loopback_active {
            let why = if !use_wrapper {
                "no wrapper binary available"
            } else {
                "unotify supervisor unavailable (kernel < 5.9 or ptrace_scope \
                 denies inspection)"
            };
            log::warn!(
                "loopback egress denial: {why} — baseline launches that \
                 share the host network keep reaching host loopback \
                 services"
            );
            eprintln!(
                "arapuca: loopback egress denial: {why} — baseline launches \
                 that share the host network keep reaching host loopback \
                 services"
            );
        }
        // Both entry points now spawn the supervisor as the
        // wrapper's parent: the binary through the "--supervisor"
        // argv dispatch, selfexec through the ARAPUCA_SUPERVISOR
        // sentinel inside the trampoline (the constructor contract
        // is identical in both roles).
        let unotify_spawn = use_wrapper
            && (audit_wants_early || uds_enforced || deny_loopback_active)
            && unotify_supported;

        // ── Always pin ───────────────────────────────────────────
        // Every wrapper launch execs the pinned inode rather than a
        // path the environment could swap between resolution and
        // exec, and the ownership predicates run on the pinned
        // descriptor's fstat (plus the ancestor re-check, which the
        // selfexec shape needs because it resolves to the current
        // executable without the candidate walk). Pin-time rejection
        // fails the launch loudly: for selfexec there is no tier to
        // fall back to (the candidate IS the executable), and for the
        // binary wrapper a candidate that resolved but cannot be
        // pinned is an integrity failure, not "no wrapper available"
        // (that degrade happens at resolution and stays loud).
        let pinned_wrapper = if use_wrapper {
            let path = wrapper
                .as_ref()
                .expect("use_wrapper implies a resolved wrapper");
            Some(super::wrapper_exec::PinnedWrapper::open(
                path,
                crate::env::consumer_uid(),
            )?)
        } else {
            None
        };
        // The capability probe cannot run against a selfexec pin: its
        // protocol guard is argv[1]=="--", so probing a consumer
        // executable would exec the application's own main
        // unsandboxed. The shapes that need the probe are
        // binary-wrapper shapes.
        if let Some(pinned) = pinned_wrapper.as_ref() {
            if (cfg.profile.deny_unix_sockets || uds_enforced || unotify_spawn)
                && !crate::selfexec::selfexec_enabled()
            {
                pinned.check()?;
            }
        }

        if use_wrapper {
            let mut wrapper_args = vec!["--".to_string(), actual_cmd];
            wrapper_args.extend(actual_args);
            if unotify_spawn && !crate::selfexec::selfexec_enabled() {
                // The binary dispatches on argv; the selfexec
                // trampoline dispatches on the sentinel (its
                // constructor guard requires argv[1] == "--").
                wrapper_args.insert(0, "--supervisor".to_string());
            }
            // use_wrapper implies the pin succeeded above; exec the
            // pinned inode, never a re-resolved path.
            actual_cmd = pinned_wrapper
                .as_ref()
                .expect("wrapper launch without a pin")
                .path()
                .to_string_lossy()
                .into_owned();
            actual_args = wrapper_args;

            let abi = crate::landlock::abi_version();
            for layer in [
                SandboxLayer::Landlock,
                SandboxLayer::Rlimit,
                SandboxLayer::NoNewPrivs,
            ] {
                let detail = if layer == SandboxLayer::Landlock {
                    // Predicted from the same right-vs-ABI table the
                    // wrapper will observe, so this record cannot
                    // claim full enforcement beside a wrapper
                    // "degraded" record (e.g. ABI 5 with abstract
                    // Unix socket scoping requested).
                    Some(LayerDetail::Landlock {
                        abi_version: abi,
                        fully_enforced: crate::landlock::missing_rights(&cfg.profile, abi)
                            .is_empty(),
                    })
                } else {
                    None
                };
                if let Some(ref ctx) = audit_ctx {
                    ctx.emit(AuditEvent::LayerApplied {
                        timestamp: ctx.timestamp(),
                        layer: layer.clone(),
                        detail,
                    })?;
                }
                applied_layers.push(layer);
            }
            // Signal scoping: requested via the profile (Strict locks
            // it on by default); skipped loudly — never a failed run —
            // on kernels whose Landlock ABI predates Scope::Signal.
            if cfg.profile.effective_scope_signals() {
                if crate::landlock::signal_scope_supported() {
                    if let Some(ref ctx) = audit_ctx {
                        ctx.emit(AuditEvent::LayerApplied {
                            timestamp: ctx.timestamp(),
                            layer: SandboxLayer::SignalScope,
                            detail: None,
                        })?;
                    }
                    applied_layers.push(SandboxLayer::SignalScope);
                } else {
                    log::warn!("landlock: signal scope requested but kernel ABI < 6; skipping");
                    if let Some(ref ctx) = audit_ctx {
                        ctx.emit(AuditEvent::LayerSkipped {
                            timestamp: ctx.timestamp(),
                            layer: SandboxLayer::SignalScope,
                            reason: SkipReason::KernelUnsupported,
                        })?;
                    }
                    skipped_layers.push(SandboxLayer::SignalScope);
                }
            }
            #[cfg(seccomp_supported)]
            {
                if let Some(ref ctx) = audit_ctx {
                    ctx.emit(AuditEvent::LayerApplied {
                        timestamp: ctx.timestamp(),
                        layer: SandboxLayer::Seccomp,
                        detail: None,
                    })?;
                }
                applied_layers.push(SandboxLayer::Seccomp);
            }
            #[cfg(not(seccomp_supported))]
            {
                log::warn!("seccomp not available on this architecture");
                if let Some(ref ctx) = audit_ctx {
                    ctx.emit(AuditEvent::LayerSkipped {
                        timestamp: ctx.timestamp(),
                        layer: SandboxLayer::Seccomp,
                        reason: SkipReason::PlatformUnsupported,
                    })?;
                }
                skipped_layers.push(SandboxLayer::Seccomp);
            }
        } else {
            // Wrapper binary not available — no
            // Landlock/seccomp/rlimit/NO_NEW_PRIVS.
            //
            // On seccomp-supported architectures (x86_64, aarch64),
            // always fail: the sandbox is meaningless without the
            // wrapper applying Landlock + seccomp + rlimits.
            // On other architectures, only fail if filesystem
            // restrictions were explicitly requested.
            if cfg!(seccomp_supported) {
                return Err(Error::Process(
                    "arapuca wrapper binary not found — refusing to launch \
                     without Landlock/seccomp enforcement"
                        .into(),
                ));
            }
            let has_paths =
                !cfg.profile.read_paths.is_empty() || !cfg.profile.write_paths.is_empty();
            if has_paths {
                return Err(Error::Process(
                    "filesystem restrictions requested but arapuca wrapper binary \
                     not found"
                        .into(),
                ));
            }
            let reason = SkipReason::NotAvailable;
            for layer in [
                SandboxLayer::Landlock,
                SandboxLayer::Rlimit,
                SandboxLayer::NoNewPrivs,
            ] {
                if let Some(ref ctx) = audit_ctx {
                    ctx.emit(AuditEvent::LayerSkipped {
                        timestamp: ctx.timestamp(),
                        layer: layer.clone(),
                        reason: reason.clone(),
                    })?;
                }
                skipped_layers.push(layer);
            }
            #[cfg(seccomp_supported)]
            {
                if let Some(ref ctx) = audit_ctx {
                    ctx.emit(AuditEvent::LayerSkipped {
                        timestamp: ctx.timestamp(),
                        layer: SandboxLayer::Seccomp,
                        reason: reason.clone(),
                    })?;
                }
                skipped_layers.push(SandboxLayer::Seccomp);
            }
            #[cfg(not(seccomp_supported))]
            {
                if let Some(ref ctx) = audit_ctx {
                    ctx.emit(AuditEvent::LayerSkipped {
                        timestamp: ctx.timestamp(),
                        layer: SandboxLayer::Seccomp,
                        reason: SkipReason::PlatformUnsupported,
                    })?;
                }
                skipped_layers.push(SandboxLayer::Seccomp);
            }
        }

        // ── CONNECT proxy (allowed_hosts) ──────────────────────────
        // If the caller supplied allowed_hosts, fork the CONNECT proxy
        // now (before any netns decisions), then use the proxy socket
        // as the effective network_proxy_socket.
        //
        // The guard ensures cleanup (kill child, remove socket dir) if
        // any subsequent operation in launch() fails before the proxy
        // state is moved into Process.
        struct ConnectProxyGuard {
            pid: Option<i32>,
            pidfd: Option<std::os::fd::OwnedFd>,
            socket: Option<std::path::PathBuf>,
        }
        impl ConnectProxyGuard {
            fn defuse(&mut self) {
                self.pid = None;
                self.pidfd = None;
                self.socket = None;
            }
        }
        impl Drop for ConnectProxyGuard {
            fn drop(&mut self) {
                crate::bridge::cleanup_connect_proxy(self.pid, self.pidfd.take(), &self.socket);
            }
        }

        let mut connect_proxy_guard = if !cfg.allowed_hosts.is_empty() {
            // Fail closed without an exec-able image: the proxy child
            // re-execs a dispatch-capable binary (the pinned wrapper
            // here, the consumer executable under selfexec), and
            // exec'ing the caller's own process would run the
            // embedder's main instead of the role. On seccomp
            // architectures the wrapperless launch has already failed
            // above; this is the non-seccomp-arch refusal, remediable
            // by installing the arapuca binary or enabling selfexec.
            let Some(pinned) = pinned_wrapper.as_ref() else {
                return Err(Error::Process(
                    "allowed_hosts requires an exec-able wrapper binary for the \
                     connect proxy; none was resolvable -- install arapuca or \
                     enable selfexec mode"
                        .into(),
                ));
            };
            let (sock, pid, pidfd) = crate::bridge::fork_connect_proxy(
                &cfg.allowed_hosts,
                cfg.profile.seccomp_debug,
                pinned.fd(),
                "arapuca",
            )?;
            ConnectProxyGuard {
                pid: Some(pid),
                pidfd,
                socket: Some(sock),
            }
        } else {
            ConnectProxyGuard {
                pid: None,
                pidfd: None,
                socket: None,
            }
        };

        let connect_proxy_pid_local = connect_proxy_guard.pid;
        let connect_proxy_pidfd_local = connect_proxy_guard.pidfd.take();
        let connect_proxy_socket_local = connect_proxy_guard.socket.clone();

        // Effective proxy socket: prefer the newly forked proxy; fall
        // back to the caller-supplied `network_proxy_socket`.
        let effective_proxy_socket: Option<&std::path::Path> = connect_proxy_socket_local
            .as_deref()
            .or(cfg.network_proxy_socket.as_deref());

        // When allowed_hosts or a caller-supplied proxy socket is
        // set, network namespace isolation is implicitly enabled
        // (the in-namespace bridge only makes sense inside netns).
        // Same derivation as netns_launch above: the fork has run,
        // so connect_proxy_socket_local.is_some() now equals
        // !cfg.allowed_hosts.is_empty().
        let effective_use_netns = netns_launch;

        // A network-namespace launch implies a PID namespace: inside
        // one, kill(-1) and pid-addressed signals only reach
        // same-namespace processes, closing the same-uid signal hole.
        // The CLI has coupled these since the beginning; the library
        // now matches, and no_pid_ns is the explicit opt-out. Raw
        // use_pidns (true) stays explicit-on.
        let effective_use_pidns =
            cfg.profile.use_pidns || (effective_use_netns && !cfg.profile.no_pid_ns);

        // ── User namespace (--userns) ────────────────────────────
        // Isolation-hardening only; never part of `effective_use_netns`
        // or any bridge/DNS eligibility. A requested-but-unavailable
        // namespace degrades loudly (warning + audit skip) rather than
        // failing the run: the flag is not load-bearing for any
        // policy — the unix socket connect policy enforces at Yama
        // scopes 0/1 without a namespace. If that ever changes, this
        // fallback must become fail-closed.
        if cfg.profile.use_userns && effective_use_netns {
            return Err(crate::Error::Validation(
                "--userns is exclusive with the network-namespace modes \
                 (network proxy / allowed hosts imply one)"
                    .into(),
            ));
        }
        let userns_active = cfg.profile.use_userns && crate::netns::userns_current_user_available();

        // SysV IPC isolation rides the same user-namespace machinery
        // as the namespace launch shapes (CLONE_NEWIPC needs
        // CAP_SYS_ADMIN over the userns), so it derives from those
        // shapes rather than standing alone. A requested-but-
        // unavailable namespace degrades loudly (warning + audit
        // skip), matching the userns pattern -- it is
        // defense-in-depth, never load-bearing.
        let ipcns_launch_shape = effective_use_netns || effective_use_pidns || userns_active;
        let ipcns_requested = match cfg.profile.use_ipcns {
            Some(explicit) => explicit,
            None => ipcns_launch_shape,
        };
        // An explicit request without a namespace launch shape would
        // be silently unenforced: --ipc only rides the unshare shapes
        // below, and the plain Command branch never gets it. Fail
        // closed on the combination instead of auditing a layer that
        // does not exist (found by the 2026-11-23 review).
        if cfg.profile.use_ipcns == Some(true) && !ipcns_launch_shape {
            return Err(crate::Error::Validation(
                "use_ipcns requires a namespace launch shape \
                 (netns, pidns, or userns); a plain launch cannot isolate SysV IPC"
                    .into(),
            ));
        }
        let effective_use_ipcns = ipcns_requested && crate::netns::ipcns_available();
        if ipcns_requested {
            if effective_use_ipcns {
                if let Some(ref ctx) = audit_ctx {
                    ctx.emit(AuditEvent::LayerApplied {
                        timestamp: ctx.timestamp(),
                        layer: SandboxLayer::IpcNamespace,
                        detail: None,
                    })?;
                }
                applied_layers.push(SandboxLayer::IpcNamespace);
            } else {
                log::warn!(
                    "ipc namespace requested but unshare --ipc is unavailable \
                     on this host; continuing without it — under strict the \
                     SysV seccomp block still installs, so in-sandbox SysV \
                     IPC (PostgreSQL shared buffers, MIT-SHM) will EPERM"
                );
                if let Some(ref ctx) = audit_ctx {
                    ctx.emit(AuditEvent::LayerSkipped {
                        timestamp: ctx.timestamp(),
                        layer: SandboxLayer::IpcNamespace,
                        reason: SkipReason::NotAvailable,
                    })?;
                }
                skipped_layers.push(SandboxLayer::IpcNamespace);
            }
        }
        if cfg.profile.use_userns && !userns_active {
            log::warn!(
                "--userns requested but user namespaces are unavailable \
                 on this host; continuing without the user namespace"
            );
            if let Some(ref ctx) = audit_ctx {
                ctx.emit(AuditEvent::LayerSkipped {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::UserNamespace,
                    reason: SkipReason::PartialFailure(
                        "user namespaces unavailable on this host".into(),
                    ),
                })?;
            }
            skipped_layers.push(SandboxLayer::UserNamespace);
        }

        // ── DNS capture eligibility ────────────────────────────────
        let mount_ns_ok =
            cfg.profile.dns_capture && effective_use_netns && crate::netns::mount_ns_available();
        let dns_capture_active = mount_ns_ok;

        if cfg.profile.dns_capture && !dns_capture_active {
            if !effective_use_netns {
                log::warn!("DNS capture requires use_netns");
            } else if !mount_ns_ok {
                log::warn!(
                    "DNS capture requires mount namespace support (unshare --mount); \
                     falling back to netns-only"
                );
            }
        }

        // ── Network namespace ──────────────────────────────────────
        let mut command = if effective_use_netns {
            let mut c = Command::new("unshare");
            if effective_use_ipcns {
                c.arg("--ipc");
            }
            if dns_capture_active && use_wrapper {
                c.args(["--user", "--net", "--mount", "--map-root-user", "--"]);
            } else {
                c.args(["--user", "--net", "--map-root-user", "--"]);
            }
            c.arg(&actual_cmd);
            c.args(&actual_args);
            if let Some(ref ctx) = audit_ctx {
                ctx.emit(AuditEvent::LayerApplied {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::NetworkNamespace,
                    detail: None,
                })?;
            }
            applied_layers.push(SandboxLayer::NetworkNamespace);
            c
        } else if effective_use_pidns {
            // PID namespace without network namespace: need a user
            // namespace for unprivileged unshare(CLONE_NEWPID).
            let mut c = Command::new("unshare");
            if effective_use_ipcns {
                c.arg("--ipc");
            }
            c.args(["--user", "--map-root-user", "--"]);
            c.arg(&actual_cmd);
            c.args(&actual_args);
            if let Some(ref ctx) = audit_ctx {
                ctx.emit(AuditEvent::LayerSkipped {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::NetworkNamespace,
                    reason: SkipReason::NotConfigured,
                })?;
            }
            skipped_layers.push(SandboxLayer::NetworkNamespace);
            c
        } else if userns_active {
            // Standalone user namespace with the current uid/gid
            // mapped 1:1: capless target, host network shared, no
            // other namespace. Same unshare exec shape as the netns
            // modes (in-place exec, no extra process for the cgroup
            // pids budget).
            let mut c = Command::new("unshare");
            if effective_use_ipcns {
                c.arg("--ipc");
            }
            c.args(["--user", "--map-current-user", "--"]);
            c.arg(&actual_cmd);
            c.args(&actual_args);
            if let Some(ref ctx) = audit_ctx {
                ctx.emit(AuditEvent::LayerSkipped {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::NetworkNamespace,
                    reason: SkipReason::NotConfigured,
                })?;
                ctx.emit(AuditEvent::LayerApplied {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::UserNamespace,
                    detail: None,
                })?;
            }
            applied_layers.push(SandboxLayer::UserNamespace);
            c
        } else {
            let mut c = Command::new(&actual_cmd);
            c.args(&actual_args);
            if let Some(ref ctx) = audit_ctx {
                ctx.emit(AuditEvent::LayerSkipped {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::NetworkNamespace,
                    reason: SkipReason::NotConfigured,
                })?;
            }
            skipped_layers.push(SandboxLayer::NetworkNamespace);
            c
        };

        // Set working directory.
        if let Some(ref work_dir) = cfg.work_dir {
            command.current_dir(work_dir);
        }

        // Build minimal environment.
        let mut env_vars = crate::env::minimal_env(tmp_guard.path());

        // Add Landlock/rlimit env vars for the wrapper.
        if use_wrapper {
            let mut profile = cfg.profile.clone();
            profile.write_paths.push(tmp_guard.path().to_path_buf());
            profile.read_paths.push(tmp_guard.path().to_path_buf());
            env_vars.extend(crate::env::wrapper_env(&profile)?);
        }

        // Add network proxy socket (non-ARAPUCA prefix, not stripped).
        if let Some(proxy) = effective_proxy_socket {
            env_vars.push((
                "AGENT_NETWORK_PROXY".into(),
                proxy.to_string_lossy().into_owned(),
            ));
        }

        // If allowed_hosts caused a connect proxy to be forked, emit
        // an audit event for the ConnectProxy layer now that we have
        // the effective socket path.
        if connect_proxy_socket_local.is_some() {
            if let Some(ref ctx) = audit_ctx {
                ctx.emit(AuditEvent::LayerApplied {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::ConnectProxy,
                    detail: None,
                })?;
            }
            applied_layers.push(SandboxLayer::ConnectProxy);
        }

        // The wrapper's proxy env excludes loopback from the proxy
        // vars by default; allowed-hosts entries that grant a
        // loopback endpoint must NOT be excluded, or the target's
        // proxy-aware clients bypass the proxy for the one path
        // that reaches the host's local services. The config's
        // allowlist is the source of truth; callers that fork the
        // proxy themselves and hand over only the socket (the CLI's
        // --allow-host shape) pass the value through the launcher
        // environment instead, the same channel the readiness
        // budget uses.
        let no_proxy_kv = match crate::env::proxy_no_proxy_env(&cfg.allowed_hosts) {
            Some(kv) => Some(kv),
            None => std::env::var_os("ARAPUCA_PROXY_NO_PROXY").map(|v| {
                (
                    "ARAPUCA_PROXY_NO_PROXY".to_string(),
                    v.to_string_lossy().into_owned(),
                )
            }),
        };
        if let Some((key, value)) = no_proxy_kv {
            env_vars.push((key, value));
        }

        // Configure the proxy bridge when netns + proxy socket are
        // both set. The wrapper binary forks a TCP-to-UDS relay child.
        // The library only configures the env var here — the actual
        // bridge fork and readiness confirmation happen inside the
        // wrapper binary. The binary emits its own audit event on
        // successful bridge startup.
        match crate::env::bridge_env(effective_use_netns, effective_proxy_socket) {
            Ok(Some(kv)) => {
                env_vars.push(kv);
                if let Some(ref ctx) = audit_ctx {
                    ctx.emit(AuditEvent::LayerApplied {
                        timestamp: ctx.timestamp(),
                        layer: SandboxLayer::ProxyBridge,
                        detail: Some(LayerDetail::ProxyBridge {
                            port: crate::env::BRIDGE_PORT,
                            uds_path: effective_proxy_socket
                                .map(|p| p.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                        }),
                    })?;
                }
                applied_layers.push(SandboxLayer::ProxyBridge);
            }
            Ok(None) => {
                if let Some(ref ctx) = audit_ctx {
                    ctx.emit(AuditEvent::LayerSkipped {
                        timestamp: ctx.timestamp(),
                        layer: SandboxLayer::ProxyBridge,
                        reason: SkipReason::NotConfigured,
                    })?;
                }
                skipped_layers.push(SandboxLayer::ProxyBridge);
            }
            Err(e) => {
                return Err(e);
            }
        }

        // Append caller-supplied env vars (filtered for safety).
        let filter_result = crate::env::filter_caller_env(&cfg.env);
        env_vars.extend(filter_result.passed);

        // --allow-proxy-env for tools that must reach the network
        // through a local proxy. Mirrors the darwin side's credential
        // gate on every axis: proxy URLs can embed credentials, so the
        // vars are never injected into a target with no outbound
        // egress -- that would hand the untrusted process a secret it
        // can read but never legitimately use. Egress therefore
        // requires BOTH a seccomp tier that permits INET sockets
        // (Baseline; under the default Strict every socket(AF_INET) is
        // EPERM'd, so no proxy is reachable, host or bridge) AND a
        // topology with somewhere to reach: no network namespace (host
        // network), or a namespace with a bridge proxy to reach (the
        // CONNECT proxy with its allowed-hosts confinement, or the
        // caller-supplied relay socket -- the CLI's --allow-host
        // shape arrives as the latter, the CLI forking the proxy
        // itself). A namespace without a bridge is loopback-only. In the
        // bridge shapes the wrapper overwrites HTTP(S)_PROXY/NO_PROXY
        // with the bridge URL, so the injected credentials that reach
        // the target are ALL_PROXY/all_proxy. Injected keys are
        // recorded separately in the EnvPolicy audit event so an
        // auditor can tell launcher injections apart from caller vars
        // that passed the filter.
        let mut injected_keys = Vec::new();
        if cfg.profile.allow_proxy_env
            && cfg.profile.effective_seccomp_profile() == crate::SeccompProfile::Baseline
            && (!effective_use_netns || effective_proxy_socket.is_some())
        {
            for key in &[
                "HTTP_PROXY",
                "http_proxy",
                "HTTPS_PROXY",
                "https_proxy",
                "ALL_PROXY",
                "all_proxy",
                "NO_PROXY",
                "no_proxy",
            ] {
                if let Ok(val) = std::env::var(key) {
                    if !val.is_empty() {
                        env_vars.push(((*key).to_string(), val));
                        injected_keys.push(InjectedEnvVar {
                            key: (*key).to_string(),
                            reason: InjectReason::ProxyEnv,
                        });
                    }
                }
            }
        }

        // ── Emit EnvPolicy ─────────────────────────────────────────
        if let Some(ref ctx) = audit_ctx {
            ctx.emit(AuditEvent::EnvPolicy {
                timestamp: ctx.timestamp(),
                passed_keys: env_vars.iter().map(|(k, _)| k.clone()).collect(),
                injected_keys,
                dropped: filter_result.dropped,
            })?;
        }
        applied_layers.push(SandboxLayer::EnvFilter);

        command.env_clear();
        for (k, v) in &env_vars {
            command.env(k, v);
        }
        // Forward the readiness-budget knob into the wrapper env: the
        // caller's own ARAPUCA_* variables were filtered out of
        // env_vars above, so without this the knob could never reach
        // the fork sites that read it in the wrapper process (the
        // bridge fork's parent) -- only the connect-proxy fork, whose
        // parent is the launcher itself, would honor it. The value is
        // read here, launcher-side, so a caller cannot smuggle any
        // other ARAPUCA_* variable through this path.
        if use_wrapper {
            if let Ok(v) = std::env::var("ARAPUCA_READINESS_TIMEOUT_MS") {
                if !v.trim().is_empty() {
                    command.env("ARAPUCA_READINESS_TIMEOUT_MS", v.trim());
                }
            }
        }
        // The wrapper/selfexec reads this to skip the strict SysV
        // IPC block when the launch shape already isolated the IPC
        // namespace (cross-namespace shmat is impossible there, and
        // blocking would only break in-sandbox SysV use). Set after
        // env_clear, gated on the wrapper like ARAPUCA_PID_NS: it is
        // a wrapper contract variable, and a wrapper-less launch
        // has no consumer — without the gate the variable would leak
        // into the target's environment.
        if use_wrapper && effective_use_ipcns {
            command.env("ARAPUCA_IPC_NS", "1");
        }
        let wrapper_exec_fd = pinned_wrapper.as_ref().map(|p| p.fd());
        if let Some(fd) = wrapper_exec_fd {
            command.env("ARAPUCA_WRAPPER_EXEC_FD", fd.to_string());
        }
        if use_wrapper {
            // The wrapper sweeps inherited descriptors immediately
            // before execve; E delimits the caller's extra_fds window.
            // Always set, even to 0: the wrapper requires it, so a
            // launcher/wrapper version skew fails closed instead of
            // silently sweeping descriptors the caller asked for.
            command.env(super::fd::TARGET_FDS_ENV, cfg.extra_fds.len().to_string());
        }

        // Validate extra FDs before PTY allocation so that validation
        // failures cannot leak openpty FDs.
        super::fd::validate_extra_fds(&cfg.extra_fds, cfg)?;
        let mut fds_to_inherit = std::mem::ManuallyDrop::new(cfg.extra_fds.clone());

        // ── PTY allocation (TTY mode) ─────────────────────────────
        let (pty_master_fd, pty_slave_fd) = if cfg.tty {
            if cfg.stdin.is_some() || cfg.stdout.is_some() || cfg.stderr.is_some() {
                return Err(Error::Validation(
                    "tty mode is incompatible with stdin/stdout/stderr redirection".into(),
                ));
            }

            let mut master: libc::c_int = -1;
            let mut slave: libc::c_int = -1;
            // SAFETY: openpty with null name/termios/winsize. Parent is
            // single-threaded at this point (no threads spawned yet), so
            // the CLOEXEC race window is safe.
            let ret = unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if ret != 0 {
                return Err(Error::Process(format!(
                    "openpty: {}",
                    std::io::Error::last_os_error()
                )));
            }
            // SAFETY: valid FDs from openpty.
            unsafe {
                libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
                libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
            }

            // Copy parent's terminal size (fallback to 24x80).
            let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
            // SAFETY: TIOCGWINSZ on stdin.
            if unsafe { libc::ioctl(0, libc::TIOCGWINSZ as libc::Ioctl, &mut ws) } == 0
                && ws.ws_row > 0
                && ws.ws_col > 0
            {
                // SAFETY: TIOCSWINSZ on the PTY master.
                unsafe { libc::ioctl(master, libc::TIOCSWINSZ as libc::Ioctl, &ws) };
            } else {
                ws.ws_row = 24;
                ws.ws_col = 80;
                unsafe { libc::ioctl(master, libc::TIOCSWINSZ as libc::Ioctl, &ws) };
            }

            (Some(master), Some(slave))
        } else {
            (None, None)
        };

        // Set stdin/stdout/stderr redirection.
        if cfg.tty {
            command.stdin(Stdio::null());
            command.stdout(Stdio::null());
            command.stderr(Stdio::null());
        } else {
            super::setup_stdio(&mut command, cfg.stdin, "stdin", Command::stdin)?;
            super::setup_stdio(&mut command, cfg.stdout, "stdout", Command::stdout)?;
            super::setup_stdio(&mut command, cfg.stderr, "stderr", Command::stderr)?;
        }

        // ── Audit pipe for wrapper binary verification ─────────────
        // When auditing is active and the wrapper binary is used, create
        // a pipe so the wrapper can report which layers it actually
        // applied. The write end is passed as an extra FD; the parent
        // reads from the read end after spawn.
        //
        // Pipe FDs are tracked in pipe_guard so early returns (? on
        // emit calls between pipe creation and spawn) close them
        // automatically via Drop. Defused after spawn succeeds.
        struct PipeGuard(Vec<RawFd>);
        impl PipeGuard {
            fn push(&mut self, fd: RawFd) {
                self.0.push(fd);
            }
            fn defuse(mut self) {
                self.0.clear();
            }
        }
        impl Drop for PipeGuard {
            fn drop(&mut self) {
                for &fd in &self.0 {
                    unsafe { libc::close(fd) };
                }
            }
        }
        let mut pipe_guard = PipeGuard(Vec::new());

        let audit_pipe = if audit_ctx.is_some() && use_wrapper {
            let mut fds = [0i32; 2];
            // SAFETY: fds is a valid 2-element array. O_CLOEXEC prevents
            // leaking the read end to the child process.
            let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
            if ret == 0 {
                let target_fd = 3 + fds_to_inherit.len() as i32;
                // Bypasses validate_extra_fds intentionally: pipe2 returns
                // the lowest unused FDs, so the write-end cannot collide
                // with any already-open user FD in fds_to_inherit.
                fds_to_inherit.push(fds[1]);
                pipe_guard.push(fds[0]);
                pipe_guard.push(fds[1]);
                Some((fds[0], fds[1], target_fd))
            } else {
                log::warn!("audit pipe creation failed, continuing without");
                None
            }
        } else {
            None
        };

        // Add ARAPUCA_AUDIT_FD to wrapper env so it knows which FD to write to.
        if let Some((_, _, target_fd)) = audit_pipe {
            command.env("ARAPUCA_AUDIT_FD", target_fd.to_string());
        }

        // ── DNS audit pipe ────────────────────────────────────────
        // When DNS capture is enabled, create a pipe for the bridge's
        // DNS server to write NDJSON audit lines. The parent reads
        // these after the process exits and emits NetworkBlocked events.
        let dns_audit_pipe = if dns_capture_active && use_wrapper {
            let mut fds = [0i32; 2];
            let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
            if ret == 0 {
                let target_fd = 3 + fds_to_inherit.len() as i32;
                fds_to_inherit.push(fds[1]);
                command.env("ARAPUCA_DNS_AUDIT_FD", target_fd.to_string());
                pipe_guard.push(fds[0]);
                pipe_guard.push(fds[1]);
                Some((fds[0], fds[1]))
            } else {
                log::warn!("DNS audit pipe creation failed, continuing without");
                None
            }
        } else {
            None
        };

        if let Some(ref ctx) = audit_ctx {
            if dns_audit_pipe.is_some() {
                ctx.emit(AuditEvent::LayerApplied {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::DnsCapture,
                    detail: Some(LayerDetail::DnsCapture { port: 53 }),
                })?;
                applied_layers.push(SandboxLayer::DnsCapture);
            } else {
                let reason = if !cfg.profile.dns_capture {
                    SkipReason::NotConfigured
                } else if !cfg!(feature = "serde") {
                    SkipReason::ComponentMissing(
                        "serde feature required for DNS audit parsing".into(),
                    )
                } else if !use_wrapper {
                    SkipReason::ComponentMissing("wrapper binary not available".into())
                } else {
                    SkipReason::PartialFailure("mount namespace unavailable".into())
                };
                ctx.emit(AuditEvent::LayerSkipped {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::DnsCapture,
                    reason,
                })?;
                skipped_layers.push(SandboxLayer::DnsCapture);
            }
        }

        // ── Unotify audit pipe + supervisor config ────────────────
        // Audit features need a pipe for the supervisor's NDJSON
        // lines (and the serde feature to parse them). The UDS
        // connect policy needs neither — it must reach the wrapper
        // whenever it is active, independent of the audit sink and
        // the serde feature (enforcement decoupled from audit).
        let audit_wants = (cfg.profile.audit_file_access || cfg.profile.audit_network)
            && use_wrapper
            && cfg!(feature = "serde");
        let mut unotify_wants =
            audit_wants || (uds_enforced && use_wrapper) || deny_loopback_active;
        // Availability was decided at routing time with the
        // direction-aware probe (scope 2 works under the netns
        // modes' user namespace; scopes 0/1 work plain; only 3
        // denies everything). Re-probing here with the plain probe
        // would wrongly refuse netns runs on Yama-2 hosts and
        // wrongly clear audit runs whose supervisor is in fact
        // spawnable (leaving a spawned supervisor with no config —
        // a dead run).
        if unotify_wants && !unotify_supported {
            if uds_enforced {
                return Err(Error::Process(
                    "unix socket connect policy requires seccomp \
                     user notification with NOTIF_ADDFD support \
                     (kernel >= 5.9, ptrace access; Yama ptrace_scope \
                     >= 2 denies it on plain launches, scope 3 denies \
                     it inside the namespace shapes); opt out with \
                     --allow-unix-socket-connect (CLI) or \
                     unix_socket_connect_policy = AllowAll (library/FFI) \
                     — the policy is left unenforced"
                        .into(),
                ));
            }
            // Audit-only features keep the lenient skip; a defaulted
            // connect policy degrades loudly here as well (the warn
            // fired at routing time; the audit skip is emitted below).
            if !uds_policy_active {
                log::warn!("unotify: not available on this kernel — skipping supervisor");
            }
            unotify_wants = false;
        }
        let mut unotify_audit_pipe = None;
        if unotify_wants {
            // The loopback denial rides the same config as the UDS
            // policy; when the UDS policy is being stripped for
            // degradation, the loopback tokens survive (they were
            // cleared from deny_loopback_active instead when their
            // own backend is unavailable).
            let config_env = if uds_degraded {
                // Strip the UDS tokens so the wrapper/selfexec never
                // see a policy the launcher decided not to enforce;
                // audit tokens survive when audit features are on.
                let mut stripped = cfg.profile.clone();
                stripped.unix_socket_connect_policy =
                    crate::profile::UnixSocketConnectPolicy::AllowAll;
                crate::env::unotify_env(&stripped, deny_loopback_active, &loopback_allows)
            } else {
                crate::env::unotify_env(&cfg.profile, deny_loopback_active, &loopback_allows)
            };
            if audit_wants {
                let mut fds = [0i32; 2];
                let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
                if ret == 0 {
                    let target_fd = 3 + fds_to_inherit.len() as i32;
                    fds_to_inherit.push(fds[1]);
                    command.env("ARAPUCA_UNOTIFY_AUDIT_FD", target_fd.to_string());
                    pipe_guard.push(fds[0]);
                    pipe_guard.push(fds[1]);
                    if let Some(kv) = &config_env {
                        command.env(&kv.0, &kv.1);
                    }
                    unotify_audit_pipe = Some((fds[0], fds[1]));
                } else if uds_enforced || deny_loopback_active {
                    // Fail-closed: without the pipe the wrapper never
                    // forks the supervisor and the enforced connect
                    // policies would be silently unenforced.
                    return Err(Error::Process(
                        "unotify audit pipe creation failed while an \
                         enforced connect policy (unix socket connect \
                         policy, loopback egress denial) is active"
                            .into(),
                    ));
                } else {
                    log::warn!("unotify audit pipe creation failed, continuing without");
                }
            } else if let Some(kv) = &config_env {
                // Policy-only: no audit pipe; the supervisor discards
                // events (audit fd -1).
                command.env(&kv.0, &kv.1);
            }
        }

        if let Some(ref ctx) = audit_ctx {
            // A defaulted policy the backend cannot enforce gets its
            // own skip record even when an audit-only supervisor does
            // run: the supervisor's presence must not read as the
            // connect policy being enforced.
            let uds_degraded_reason = || {
                if uds_policy_active && !use_wrapper {
                    SkipReason::ComponentMissing("wrapper binary not available".into())
                } else {
                    SkipReason::ComponentMissing(
                        "connect broker unavailable; defaulted unix socket \
                         connect policy left unenforced"
                            .into(),
                    )
                }
            };
            if uds_degraded {
                ctx.emit(AuditEvent::LayerSkipped {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::UnotifySupervisor,
                    reason: uds_degraded_reason(),
                })?;
                skipped_layers.push(SandboxLayer::UnotifySupervisor);
            }
            // A degraded policy emits ONLY the skip record: listing
            // the layer as applied alongside — even with an honest
            // "audit-only" detail — makes SandboxReady read the
            // connect broker as enforced for consumers keying on the
            // layer lists. The audit-only supervisor itself needs no
            // applied record; its events are its footprint.
            if unotify_wants && !uds_degraded {
                ctx.emit(AuditEvent::LayerApplied {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::UnotifySupervisor,
                    detail: {
                        let enforced = match (uds_enforced, deny_loopback_active) {
                            (true, true) => "connect broker (UDS policy + loopback deny)",
                            (true, false) => "connect broker (UDS policy)",
                            (false, true) => "connect broker (loopback deny)",
                            (false, false) => "connect broker (audit-only)",
                        };
                        // The supervisor runs, but the loopback denial
                        // could not be enforced (NOTIF_ADDFD missing,
                        // inspection denied): the applied record must
                        // say so instead of reading as the denial being
                        // active.
                        if deny_loopback && !deny_loopback_active {
                            Some(LayerDetail::Other(format!(
                                "{enforced}; loopback egress denial unavailable"
                            )))
                        } else if (false, false) == (uds_enforced, deny_loopback_active) {
                            // Audit-only supervisor: no enforced policy,
                            // and the pre-existing convention records no
                            // detail — its events are its footprint.
                            None
                        } else {
                            Some(LayerDetail::Other(enforced.into()))
                        }
                    },
                })?;
                applied_layers.push(SandboxLayer::UnotifySupervisor);
            } else if !uds_degraded {
                let reason = if !cfg.profile.audit_file_access
                    && !cfg.profile.audit_network
                    && !uds_policy_active
                    && !deny_loopback
                {
                    SkipReason::NotConfigured
                } else if deny_loopback && !deny_loopback_active {
                    if !use_wrapper {
                        SkipReason::ComponentMissing("wrapper binary not available".into())
                    } else {
                        SkipReason::ComponentMissing(
                            "connect broker unavailable; loopback egress \
                             denial left unenforced"
                                .into(),
                        )
                    }
                } else if uds_policy_active && !use_wrapper {
                    SkipReason::ComponentMissing("wrapper binary not available".into())
                } else if !cfg!(feature = "serde") {
                    SkipReason::ComponentMissing(
                        "serde feature required for unotify audit parsing".into(),
                    )
                } else if !use_wrapper {
                    SkipReason::ComponentMissing("wrapper binary not available".into())
                } else {
                    SkipReason::PartialFailure("pipe creation failed".into())
                };
                ctx.emit(AuditEvent::LayerSkipped {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::UnotifySupervisor,
                    reason,
                })?;
                skipped_layers.push(SandboxLayer::UnotifySupervisor);
            }
        }

        // ── PID namespace pipe ─────────────────────────────────────
        // When PID namespace is active, create a pipe for the wrapper
        // parent to report the target's host PID. Set ARAPUCA_PID_NS
        // so the wrapper knows to call unshare(CLONE_NEWPID) + fork().
        let pid_report_pipe = if use_wrapper && (effective_use_pidns || unotify_spawn) {
            if effective_use_pidns {
                command.env("ARAPUCA_PID_NS", "1");
            }
            let mut fds = [0i32; 2];
            let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
            if ret == 0 {
                let target_fd = 3 + fds_to_inherit.len() as i32;
                fds_to_inherit.push(fds[1]);
                command.env("ARAPUCA_PID_REPORT_FD", target_fd.to_string());
                pipe_guard.push(fds[0]);
                pipe_guard.push(fds[1]);
                Some((fds[0], fds[1]))
            } else if effective_use_pidns {
                log::warn!("PID report pipe creation failed, continuing without pidns");
                None
            } else {
                // The supervisor launch's pid report is load-bearing
                // for signaling (pidfd) and the orphan sweep.
                return Err(Error::Process(
                    "pid report pipe creation failed for the supervisor launch".into(),
                ));
            }
        } else {
            None
        };

        // ── Supervisor-mode env (parent topology) ──────────────────
        // The sentinel gates the internal entry point; the exec fd
        // makes the supervisor exec the wrapper through the SAME
        // pinned inode (never a PATH re-lookup); the tty marker
        // tells the supervisor to hand the foreground group to the
        // wrapper (terminal signals reach the target, not the
        // supervisor). ARAPUCA_PID_NS selects the pid-report writer
        // (relay vs the supervisor itself).
        if unotify_spawn {
            command.env("ARAPUCA_SUPERVISOR", "1");
            if let Some(pinned) = pinned_wrapper.as_ref() {
                command.env("ARAPUCA_WRAPPER_EXEC_FD", pinned.fd().to_string());
            }
            if cfg.tty {
                command.env("ARAPUCA_SUPERVISOR_TTY", "1");
            }
        }

        // ── Create cgroup ──────────────────────────────────────────
        let limits = CgroupLimits {
            memory_max_mb: cfg.profile.max_memory_mb,
            pids_max: cfg.profile.max_pids,
            cpu_max_pct: cfg.profile.max_cpu_pct,
            // The pidns overhead is two: the PID-1 init (orphan
            // reaper) and the relay-side target fork.
            pids_overhead: (if effective_use_pidns { 2 } else { 0 })
                + (if effective_use_netns { 1 } else { 0 }),
        };

        let mut cgroup_path = None;
        if let Some(ref mgr) = self.cgroup_mgr {
            if limits.has_limits() {
                match mgr.create(&cfg.task_id, &limits) {
                    Ok(result) => {
                        if !result.degraded.is_empty() {
                            match cfg.profile.cgroup_policy {
                                CgroupPolicy::Required => {
                                    if let Some(ref p) = result.path {
                                        let _ = mgr.destroy(p);
                                    }
                                    return Err(Error::Cgroup(format!(
                                        "resource limits requested but controllers \
                                         not delegated: {} — fix with: {CGROUP_DELEGATE_HINT}",
                                        result.degraded.join(", ")
                                    )));
                                }
                                CgroupPolicy::BestEffort => {
                                    let msg = if result.path.is_some() {
                                        "enforcement is partial"
                                    } else {
                                        "no controllers available — enforcement is not active"
                                    };
                                    log::warn!(
                                        "cgroup: controllers not delegated: {} — {msg}",
                                        result.degraded.join(", ")
                                    );
                                }
                            }
                        }
                        if let Some(p) = result.path {
                            if result.memory_applied && !result.swap_disabled {
                                log::warn!("cgroup: memory.swap.max could not be set");
                            }
                            if let Some(ref ctx) = audit_ctx {
                                ctx.emit(AuditEvent::LayerApplied {
                                    timestamp: ctx.timestamp(),
                                    layer: SandboxLayer::Cgroup,
                                    detail: Some(LayerDetail::Cgroup {
                                        path: sanitize_audit_string(&p.to_string_lossy()),
                                        swap_disabled: result.swap_disabled,
                                        degraded: result.degraded.clone(),
                                    }),
                                })?;
                            }
                            applied_layers.push(SandboxLayer::Cgroup);
                            cgroup_path = Some(p);
                        } else {
                            if let Some(ref ctx) = audit_ctx {
                                ctx.emit(AuditEvent::LayerSkipped {
                                    timestamp: ctx.timestamp(),
                                    layer: SandboxLayer::Cgroup,
                                    reason: SkipReason::NotAvailable,
                                })?;
                            }
                            skipped_layers.push(SandboxLayer::Cgroup);
                        }
                    }
                    Err(e) => {
                        return Err(Error::Cgroup(format!("cgroup creation failed: {e}")));
                    }
                }
            }
        } else if limits.has_limits() {
            match cfg.profile.cgroup_policy {
                CgroupPolicy::Required => {
                    return Err(Error::Cgroup(format!(
                        "resource limits requested (memory={}MB, cpu={}%, pids={}) \
                         but cgroups unavailable — fix with: {CGROUP_DELEGATE_HINT}",
                        cfg.profile.max_memory_mb, cfg.profile.max_cpu_pct, cfg.profile.max_pids
                    )));
                }
                CgroupPolicy::BestEffort => {
                    log::warn!(
                        "cgroup: resource limits requested (memory={}MB, cpu={}%, pids={}) \
                         but cgroups unavailable — limits will not be enforced",
                        cfg.profile.max_memory_mb,
                        cfg.profile.max_cpu_pct,
                        cfg.profile.max_pids
                    );
                    if let Some(ref ctx) = audit_ctx {
                        ctx.emit(AuditEvent::LayerSkipped {
                            timestamp: ctx.timestamp(),
                            layer: SandboxLayer::Cgroup,
                            reason: SkipReason::NotAvailable,
                        })?;
                    }
                    skipped_layers.push(SandboxLayer::Cgroup);
                }
            }
        }

        // ── Cgroup sync pipe ──────────────────────────────────────
        // When a cgroup was successfully created, create a parent→child
        // pipe so the wrapper blocks until the parent has added the PID
        // to the cgroup. This closes the race window where the child
        // runs without cgroup limits between spawn and add_pid.
        let cgroup_sync_pipe = if cgroup_path.is_some() {
            let mut fds = [0i32; 2];
            // Both ends created with O_CLOEXEC to avoid leaking the
            // write end if another thread forks between pipe2 and
            // fcntl. The read end's CLOEXEC is cleared by remap_fds
            // when it's placed in the fds_to_inherit array.
            let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
            if ret == 0 {
                let target_fd = 3 + fds_to_inherit.len() as i32;
                fds_to_inherit.push(fds[0]);
                command.env("ARAPUCA_CGROUP_SYNC_FD", target_fd.to_string());
                pipe_guard.push(fds[0]);
                pipe_guard.push(fds[1]);
                Some((fds[0], fds[1]))
            } else {
                log::warn!("cgroup sync pipe creation failed, continuing without");
                None
            }
        } else {
            None
        };

        // ── Emit pre_exec layer events from parent ─────────────────
        // pre_exec is async-signal-safe — no AuditContext allowed inside.
        // We emit from the parent with the semantic "will be applied."
        if let Some(ref ctx) = audit_ctx {
            ctx.emit(AuditEvent::LayerApplied {
                timestamp: ctx.timestamp(),
                layer: SandboxLayer::Setsid,
                detail: None,
            })?;
            ctx.emit(AuditEvent::LayerApplied {
                timestamp: ctx.timestamp(),
                layer: SandboxLayer::Pdeathsig,
                detail: None,
            })?;

            let inherited: Vec<i32> = (0..fds_to_inherit.len()).map(|i| (3 + i) as i32).collect();
            ctx.emit(AuditEvent::LayerApplied {
                timestamp: ctx.timestamp(),
                layer: SandboxLayer::FdSanitization,
                detail: None,
            })?;
            ctx.emit(AuditEvent::FdInheritance {
                timestamp: ctx.timestamp(),
                inherited_fds: inherited,
                stdin_redirected: cfg.stdin.is_some() || cfg.tty,
                stdout_redirected: cfg.stdout.is_some() || cfg.tty,
                stderr_redirected: cfg.stderr.is_some() || cfg.tty,
            })?;
        }
        applied_layers.push(SandboxLayer::Setsid);
        applied_layers.push(SandboxLayer::Pdeathsig);
        applied_layers.push(SandboxLayer::FdSanitization);

        if let Some(ref ctx) = audit_ctx {
            if effective_use_pidns && pid_report_pipe.is_some() {
                ctx.emit(AuditEvent::LayerApplied {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::PidNamespace,
                    detail: None,
                })?;
                applied_layers.push(SandboxLayer::PidNamespace);
            } else {
                let reason = if !effective_use_pidns {
                    SkipReason::NotConfigured
                } else {
                    SkipReason::PartialFailure("PID report pipe creation failed".into())
                };
                ctx.emit(AuditEvent::LayerSkipped {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::PidNamespace,
                    reason,
                })?;
                skipped_layers.push(SandboxLayer::PidNamespace);
            }
        }

        #[cfg(unix)]
        if cfg.tty {
            if let Some(ref ctx) = audit_ctx {
                ctx.emit(AuditEvent::LayerApplied {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::Pty,
                    detail: None,
                })?;
            }
            applied_layers.push(SandboxLayer::Pty);
        }

        // SAFETY: pre_exec runs between fork and exec. Only
        // async-signal-safe functions are permitted. We use raw libc
        // calls (setsid, prctl) and fd::remap_fds (fcntl, dup2, close).
        // ManuallyDrop prevents free() on the Vec in the child process.
        let parent_pid = unsafe { libc::getpid() };
        // Captured before the child can lower RLIMIT_NOFILE (the wrapper
        // applies ARAPUCA_RLIMIT_NOFILE, which defaults to 1024), so the
        // blind fallback in fd::sweep_inherited still reaches descriptors
        // above the lowered bound. Clamped because rlim_cur may be
        // fs.nr_open, far past i32.
        let nofile_bound = {
            let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
            // SAFETY: getrlimit with a valid rlimit pointer.
            let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
            if rc == 0 {
                rl.rlim_cur.min(65_536) as i32
            } else {
                4_096
            }
        };
        // Capture the final remap-window size before the Vec is moved
        // into the pre_exec closure; the reservation below needs it.
        let target_window_len = fds_to_inherit.len();
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    libc::_exit(1);
                }

                // Descriptors the caller holds without CLOEXEC would
                // otherwise reach the target: nothing past this point
                // sweeps them, and Rust's Command only marks what it
                // opens itself. Marking them close-on-exec is enough —
                // remap_fds re-enables the caller's extra_fds,
                // inherit_exec_fd re-enables the pinned wrapper
                // descriptor, and the PTY slave is dup2'd onto stdio
                // below. Placed after the pdeathsig re-check so a sweep
                // that blocks cannot leave the child orphaned.
                super::fd::sweep_inherited(
                    super::fd::TARGET_FD_BASE,
                    super::fd::SweepMode::MarkCloexec,
                    nofile_bound,
                )?;
                if libc::prctl(libc::PR_SET_DUMPABLE, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }

                // Evacuate PTY slave FD above the remap ceiling if it
                // falls in [3, 3+N) — MUST happen before remap_fds.
                #[cfg(unix)]
                let mut slave_fd = pty_slave_fd;
                #[cfg(unix)]
                if let Some(ref mut sfd) = slave_fd {
                    let ceiling = 3 + fds_to_inherit.len() as i32;
                    if *sfd >= 3 && *sfd < ceiling {
                        let high = libc::fcntl(*sfd, libc::F_DUPFD_CLOEXEC, ceiling);
                        if high == -1 {
                            return Err(std::io::Error::last_os_error());
                        }
                        libc::close(*sfd);
                        *sfd = high;
                    }
                }

                if !fds_to_inherit.is_empty() {
                    super::fd::remap_fds(&mut fds_to_inherit)?;
                }
                if let Some(fd) = wrapper_exec_fd {
                    super::wrapper_exec::inherit_exec_fd(fd)?;
                }

                // PTY slave setup: acquire controlling terminal, then
                // redirect stdio. TIOCSCTTY runs after setsid() which
                // is the only valid ordering per POSIX. Under the
                // supervisor topology the ctty belongs to the WRAPPER
                // (the supervisor's fork child setsid's and takes it),
                // not to this process: a supervisor holding the
                // terminal leaves the target's group un-orphaned, so a
                // terminal SIGTSTP would stop the target with nobody
                // to SIGCONT it — a wedge until --timeout.
                #[cfg(unix)]
                if let Some(sfd) = slave_fd {
                    if !unotify_spawn {
                        // SAFETY: TIOCSCTTY on the slave PTY. arg=0: do
                        // not steal from another session (the slave is
                        // always unowned after openpty + setsid).
                        if libc::ioctl(sfd, libc::TIOCSCTTY as libc::Ioctl, 0i32) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    if libc::dup2(sfd, 0) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::dup2(sfd, 1) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::dup2(sfd, 2) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if sfd > 2 {
                        libc::close(sfd);
                    }
                }

                Ok(())
            });
        }

        // ── Emit policy summary events ─────────────────────────────
        if let Some(ref ctx) = audit_ctx {
            ctx.emit(AuditEvent::FilesystemPolicy {
                timestamp: ctx.timestamp(),
                read_paths: cfg
                    .profile
                    .read_paths
                    .iter()
                    .map(|p| sanitize_audit_string(&p.to_string_lossy()))
                    .collect(),
                write_paths: cfg
                    .profile
                    .write_paths
                    .iter()
                    .map(|p| sanitize_audit_string(&p.to_string_lossy()))
                    .collect(),
            })?;

            ctx.emit(AuditEvent::ResourceLimits {
                timestamp: ctx.timestamp(),
                memory_mb: cfg.profile.max_memory_mb,
                cpu_pct: cfg.profile.max_cpu_pct,
                max_pids: cfg.profile.max_pids,
                cpu_timeout_secs: cfg.profile.cpu_timeout_secs,
                max_file_size_mb: cfg.profile.max_file_size_mb,
                max_open_files: cfg.profile.max_open_files,
                allow_exec: cfg.profile.allow_exec,
            })?;

            ctx.emit(AuditEvent::NetworkPolicy {
                timestamp: ctx.timestamp(),
                isolated: effective_use_netns,
                proxy_socket: effective_proxy_socket
                    .map(|p| sanitize_audit_string(&p.to_string_lossy())),
            })?;

            #[cfg(seccomp_supported)]
            if use_wrapper {
                // Report the filter the wrapper will actually install:
                // allow_network_listeners downgrades the wrapper's tier
                // to Baseline, and the block gates derive from the same
                // launcher-side namespace decisions the wrapper consumes
                // (ARAPUCA_PID_NS / ARAPUCA_IPC_NS). A wrapper-less launch
                // installs no seccomp filter and emits no event.
                let effective_profile = cfg.profile.effective_seccomp_profile();
                if effective_profile != cfg.profile.seccomp_profile {
                    log::info!(
                        "seccomp: allow_network_listeners downgrades the wrapper \
                         tier to baseline (the network namespace is the egress \
                         boundary)"
                    );
                }
                let seccomp = crate::seccomp::summary(
                    &effective_profile,
                    cfg.profile.deny_unix_sockets,
                    !effective_use_pidns,
                    effective_profile == crate::SeccompProfile::Strict && !effective_use_ipcns,
                );
                ctx.emit(AuditEvent::SeccompPolicy {
                    timestamp: ctx.timestamp(),
                    tier1_kill_count: seccomp.tier1_kill_count,
                    tier2_eperm_count: seccomp.tier2_eperm_count,
                    cross_process_rc_blocked: seccomp.cross_process_rc_blocked,
                    sysvipc_blocked: seccomp.sysvipc_blocked,
                    socket_filter: seccomp.socket_filter,
                    deny_unix_sockets: seccomp.deny_unix_sockets,
                    prctl_filter: seccomp.prctl_filter,
                    clone_ns_filter: seccomp.clone_ns_filter,
                    clone3_enosys: seccomp.clone3_enosys,
                    io_uring_enosys: seccomp.io_uring_enosys,
                    execveat_filter: seccomp.execveat_filter,
                    kill_filter: seccomp.kill_filter,
                    allow_exec: cfg.profile.allow_exec,
                })?;
            }
        }

        // ── Emit SandboxReady ──────────────────────────────────────
        if let Some(ref ctx) = audit_ctx {
            ctx.emit(AuditEvent::SandboxReady {
                timestamp: ctx.timestamp(),
                applied_layers: applied_layers.clone(),
                skipped_layers: skipped_layers.clone(),
            })?;
        }

        // ── Spawn ──────────────────────────────────────────────────
        // Defuse the pipe guard — from here on, pipes are closed
        // explicitly (error handler on spawn failure, or post-spawn
        // cleanup on success).
        pipe_guard.defuse();

        // Hold the remap window so the runtime's spawn-time allocations
        // (the child-error pipe) cannot land inside it; see
        // fd::reserve_target_window.
        let reserved_window = super::fd::reserve_target_window(target_window_len);
        let spawn_result = command.spawn();
        super::fd::close_reserved(&reserved_window);
        let mut child = spawn_result.map_err(|e| {
            if let Some(ref ctx) = audit_ctx {
                let _ = ctx.emit(AuditEvent::LayerFailed {
                    timestamp: ctx.timestamp(),
                    layer: SandboxLayer::ProcessSpawn,
                    error: sanitize_audit_string(&format!("spawn failed: {e}")),
                });
            }
            if let Some((read_fd, write_fd, _)) = audit_pipe {
                unsafe {
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
            }
            if let Some((read_fd, write_fd)) = dns_audit_pipe {
                unsafe {
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
            }
            if let Some((read_fd, write_fd)) = unotify_audit_pipe {
                unsafe {
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
            }
            if let Some((read_fd, write_fd)) = pid_report_pipe {
                unsafe {
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
            }
            if let Some((read_fd, write_fd)) = cgroup_sync_pipe {
                unsafe {
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
            }
            #[cfg(unix)]
            {
                if let Some(m) = pty_master_fd {
                    unsafe { libc::close(m) };
                }
                if let Some(s) = pty_slave_fd {
                    unsafe { libc::close(s) };
                }
            }
            if let Some(ref path) = cgroup_path {
                if let Some(ref mgr) = self.cgroup_mgr {
                    let _ = mgr.destroy(path);
                }
            }
            Error::Process(format!("start sandboxed process: {e}"))
        })?;

        // ── Open pidfd for race-free signaling ────────────────────
        let mut pidfd: Option<std::os::unix::io::OwnedFd> = {
            let ret = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id() as i32, 0) };
            if ret >= 0 {
                Some(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(ret as i32) })
            } else {
                log::warn!(
                    "pidfd_open failed: {} (falling back to kill)",
                    std::io::Error::last_os_error()
                );
                None
            }
        };
        let mut stored_target_pid: Option<u32> = None;

        // ── Close PTY slave in parent ──────────────────────────────
        #[cfg(unix)]
        if let Some(s) = pty_slave_fd {
            // SAFETY: valid FD from openpty, no longer needed in parent.
            unsafe { libc::close(s) };
        }

        // ── Close sync pipe read end in parent ────────────────────
        if let Some((read_fd, _)) = cgroup_sync_pipe {
            unsafe { libc::close(read_fd) };
        }

        // ── Add PID to cgroup BEFORE reading audit pipe ───────────
        // The wrapper blocks on the sync pipe at startup, waiting for
        // the parent to confirm cgroup membership. We must do add_pid
        // + sync_write before the audit pipe read, otherwise the
        // parent would deadlock (waiting for audit EOF while the
        // wrapper waits for the sync byte).
        if let (Some(mgr), Some(path)) = (&self.cgroup_mgr, &cgroup_path) {
            if let Err(e) = mgr.add_pid(path, child.id()) {
                // Close sync pipe without writing — wrapper sees EOF and exits.
                if let Some((_, write_fd)) = cgroup_sync_pipe {
                    unsafe { libc::close(write_fd) };
                }
                let _ = child.kill();
                let _ = child.wait();
                let _ = mgr.destroy(path);
                // Clean up remaining pipe FDs to prevent leaks.
                if let Some((read_fd, write_fd, _)) = audit_pipe {
                    unsafe {
                        libc::close(read_fd);
                        libc::close(write_fd);
                    }
                }
                if let Some((read_fd, write_fd)) = dns_audit_pipe {
                    unsafe {
                        libc::close(read_fd);
                        libc::close(write_fd);
                    }
                }
                if let Some((read_fd, write_fd)) = pid_report_pipe {
                    unsafe {
                        libc::close(read_fd);
                        libc::close(write_fd);
                    }
                }
                if let Some((read_fd, write_fd)) = unotify_audit_pipe {
                    unsafe {
                        libc::close(read_fd);
                        libc::close(write_fd);
                    }
                }
                #[cfg(unix)]
                if let Some(m) = pty_master_fd {
                    unsafe { libc::close(m) };
                }
                return Err(Error::Cgroup(format!("add_pid failed: {e}")));
            }
        }

        // ── Signal cgroup readiness to wrapper ────────────────────
        if let Some((_, write_fd)) = cgroup_sync_pipe {
            // Write a single byte to unblock the wrapper, then close.
            unsafe { libc::write(write_fd, [1u8].as_ptr().cast(), 1) };
            unsafe { libc::close(write_fd) };
        }

        // ── Read wrapper audit pipe ────────────────────────────────
        // Close write end in parent (essential — otherwise EOF never
        // arrives). Then read all lines until EOF. The wrapper writes
        // events before execve; the write end closes at exec (CLOEXEC
        // is cleared, but the wrapper explicitly closes it).
        if let Some((read_fd, write_fd, _)) = audit_pipe {
            // SAFETY: write_fd is a valid descriptor from pipe().
            unsafe { libc::close(write_fd) };
            let wrapper_failed = validate_wrapper_audit(read_fd);
            // SAFETY: read_fd is a valid descriptor from pipe().
            unsafe { libc::close(read_fd) };

            if wrapper_failed {
                let _ = child.kill();
                let _ = child.wait();
                if let Some((r, w)) = pid_report_pipe {
                    unsafe {
                        libc::close(r);
                        libc::close(w);
                    }
                }
                if let Some((r, w)) = dns_audit_pipe {
                    unsafe {
                        libc::close(r);
                        libc::close(w);
                    }
                }
                if let Some((r, w)) = unotify_audit_pipe {
                    unsafe {
                        libc::close(r);
                        libc::close(w);
                    }
                }
                #[cfg(unix)]
                if let Some(m) = pty_master_fd {
                    unsafe { libc::close(m) };
                }
                if let Some(ref path) = cgroup_path {
                    if let Some(ref mgr) = self.cgroup_mgr {
                        let _ = mgr.destroy(path);
                    }
                }
                return Err(Error::Process(
                    "wrapper reported sandbox layer failure".into(),
                ));
            }
        }

        // ── Read PID report pipe ──────────────────────────────────
        // The wrapper parent writes the target's host PID (4 bytes,
        // little-endian i32) after the audit events. Read it after
        // validate_wrapper_audit to avoid deadlock.
        if let Some((read_fd, write_fd)) = pid_report_pipe {
            unsafe { libc::close(write_fd) };
            let mut buf = [0u8; 4];
            let n = loop {
                let ret = unsafe { libc::read(read_fd, buf.as_mut_ptr().cast(), 4) };
                if ret >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    break ret;
                }
            };
            unsafe { libc::close(read_fd) };
            if n == 4 {
                let target_pid = i32::from_le_bytes(buf);
                if target_pid > 0 {
                    log::debug!("pidns: target host PID = {target_pid}");
                    let ret = unsafe { libc::syscall(libc::SYS_pidfd_open, target_pid, 0) };
                    if ret >= 0 {
                        pidfd =
                            Some(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(ret as i32) });
                    } else {
                        log::warn!(
                            "pidns: pidfd_open for target failed: {}",
                            std::io::Error::last_os_error()
                        );
                        pidfd = None;
                    }
                    stored_target_pid = Some(target_pid as u32);
                } else {
                    log::warn!("pidns: invalid target PID from report pipe: {target_pid}");
                }
            } else {
                log::warn!("pidns: failed to read target PID from report pipe");
            }
        }

        // Close DNS audit pipe write end in parent. The read end is
        // kept open — Process::wait() reads it after the child exits.
        let dns_audit_read_fd = if let Some((read_fd, write_fd)) = dns_audit_pipe {
            unsafe { libc::close(write_fd) };
            Some(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(read_fd) })
        } else {
            None
        };

        // Close unotify audit pipe write end in parent.
        let unotify_audit_read_fd = if let Some((read_fd, write_fd)) = unotify_audit_pipe {
            unsafe { libc::close(write_fd) };
            Some(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(read_fd) })
        } else {
            None
        };

        // ── Emit ProcessStarted ────────────────────────────────────
        if let Some(ref ctx) = audit_ctx {
            ctx.emit(AuditEvent::ProcessStarted {
                timestamp: ctx.timestamp(),
                pid: stored_target_pid.unwrap_or(child.id()),
            })?;
        }

        // Defuse the connect proxy guard — ownership transfers to
        // Process which handles cleanup in its Drop impl.
        connect_proxy_guard.defuse();

        Ok(Process {
            child: crate::process::ChildHandle::Managed(child),
            tmp_dir: tmp_guard.defuse(),
            cgroup_path,
            cgroup_mgr: self.cgroup_mgr.clone(),
            dns_audit_pipe: dns_audit_read_fd,
            unotify_capture: unotify_audit_read_fd.map(crate::process::UnotifyCapture::spawn),
            pidfd,
            target_pid: stored_target_pid,
            pidns_active: effective_use_pidns,
            waited: false,
            connect_proxy_pid: connect_proxy_pid_local,
            connect_proxy_pidfd: connect_proxy_pidfd_local,
            connect_proxy_socket: connect_proxy_socket_local,
            #[cfg(feature = "microvm")]
            passt: None,
            pty_master: pty_master_fd.map(|fd| {
                // SAFETY: fd is a valid master FD from openpty with CLOEXEC set.
                unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd) }
            }),
            audit_ctx,
            final_stats: None,
        })
    }

    fn available(&self) -> crate::Result<()> {
        std::process::Command::new("unshare")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| {
                Error::Process(format!(
                    "unshare not found: {e} (required for network namespace isolation)"
                ))
            })?;
        Ok(())
    }

    fn netns_available(&self) -> bool {
        crate::netns::available()
    }

    fn cgroups_available(&self) -> bool {
        self.cgroup_mgr.is_some()
    }
}

/// Read and validate audit events from the wrapper binary's pipe.
///
/// The wrapper writes one JSON line per applied layer. We read until
/// EOF (the wrapper closes the FD before execve) and validate the
/// stream: a layer reporting failure, a truncated or errored stream,
/// or the absence of a load-bearing layer's applied record all count
/// as wrapper failure. Buffer bounded to 64 KiB to prevent OOM from a
/// compromised wrapper.
///
/// This is honest evidence only against a trusted wrapper binary —
/// a substituted wrapper writes syntactically valid lines, which is
/// why the wrapper path is ownership-verified before spawn. Layers
/// that legitimately report a non-applied status are whitelisted per
/// layer below, so an honest skip never reads as a failure.
fn validate_wrapper_audit(read_fd: RawFd) -> bool {
    const MAX_BUF: usize = 64 * 1024;
    let mut buf = vec![0u8; MAX_BUF];
    let mut total = 0;
    let mut clean_eof = false;

    loop {
        // SAFETY: read_fd is a valid descriptor, buf is valid memory.
        let n = unsafe {
            libc::read(
                read_fd,
                buf[total..].as_mut_ptr().cast::<libc::c_void>(),
                buf.len() - total,
            )
        };
        if n == 0 {
            clean_eof = true;
            break;
        }
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            log::warn!("wrapper audit pipe read error: {err}");
            break;
        }
        total += n as usize;
        if total >= MAX_BUF {
            log::warn!("wrapper audit pipe exceeded 64 KiB, truncating");
            break;
        }
    }

    if total == 0 {
        log::error!("wrapper audit pipe: no events received (wrapper crashed?)");
        return true;
    }
    if !clean_eof {
        // Mid-stream error or truncation: the text parsed below is
        // partial, so absence of a failure line proves nothing.
        log::error!("wrapper audit pipe: incomplete stream");
        return true;
    }

    let text = String::from_utf8_lossy(&buf[..total]);
    let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
    log::info!("wrapper audit: received {} events", lines.len());

    let mut has_failures = false;
    for line in &lines {
        if line.contains(r#""status":"failed""#) {
            log::error!(
                "wrapper audit: layer failure reported: {}",
                sanitize_audit_string(line)
            );
            has_failures = true;
        }
        if line.contains(r#""status":"degraded""#) {
            // Partial application (e.g. the resolv.conf read-only
            // remount failing while the bind mount holds, or Landlock
            // on a kernel ABI below the requested rights): not
            // launch-fatal, but the operator must see it.
            log::warn!(
                "wrapper audit: partial layer application: {}",
                sanitize_audit_string(line)
            );
        }
        if line.contains(r#""status":"skipped""#) {
            // A layer consciously not installed on this platform
            // (e.g. seccomp off x86_64/aarch64): nothing was
            // enforced, so surface it rather than let it read as
            // silence.
            log::warn!(
                "wrapper audit: layer skipped: {}",
                sanitize_audit_string(line)
            );
        }
    }

    // Presence assertion for the load-bearing layers, derived from
    // this build's configuration. A wrapper that crashed after fork
    // but before reporting, or one that never applied a layer this
    // build requires, must not read as success. Whitelisted
    // non-applied statuses per layer keep honest skips out of the
    // failure set: Landlock degrades on old kernel ABIs, and seccomp
    // reports skipped on architectures it was not compiled for.
    let seccomp_ok: &[&str] = if cfg!(seccomp_supported) {
        &["applied"]
    } else {
        &["skipped"]
    };
    let expected: &[(&str, &[&str])] = &[
        ("Landlock", &["applied", "degraded"]),
        ("Seccomp", seccomp_ok),
        ("Rlimit", &["applied"]),
    ];
    for (layer, statuses) in expected {
        let found = lines.iter().any(|l| {
            l.contains(&format!("\"layer\":\"{layer}\""))
                && statuses
                    .iter()
                    .any(|s| l.contains(&format!("\"status\":\"{s}\"")))
        });
        if !found {
            log::error!("wrapper audit: no {statuses:?} record for {layer}");
            has_failures = true;
        }
    }

    has_failures
}
