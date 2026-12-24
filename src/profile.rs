#[cfg(unix)]
use std::os::unix::io::RawFd;
use std::path::PathBuf;
use std::sync::Arc;

use crate::audit::{AuditSink, AuditVerbosity};

/// Isolation level for a sandboxed process.
#[derive(Debug, Clone, Default)]
pub enum Isolation {
    /// Process-level sandbox (Landlock, seccomp, cgroups, netns).
    #[default]
    Process,
    /// Micro-VM sandbox (libkrun). Strongest isolation — the
    /// subprocess runs inside a lightweight virtual machine with
    /// its own kernel. Requires the `microvm` feature.
    MicroVm(MicroVmConfig),
}

impl Isolation {
    /// Returns the image source if this is a MicroVm isolation.
    pub fn image_source(&self) -> Option<&ImageSource> {
        match self {
            Self::MicroVm(cfg) => Some(&cfg.image),
            Self::Process => None,
        }
    }
}

/// Configuration for micro-VM isolation.
///
/// No `Default` — the caller must explicitly choose the image,
/// CPU count, and memory allocation.
#[derive(Debug, Clone)]
pub struct MicroVmConfig {
    /// Image to boot.
    pub image: ImageSource,
    /// Number of vCPUs.
    pub cpus: u32,
    /// RAM in MB.
    pub mem_mb: u32,
    /// Files to inject into the guest via cloud-init write_files.
    /// Each entry: (guest_path, content, optional permissions).
    pub write_files: Vec<GuestFile>,
}

/// A file to inject into a micro-VM guest.
#[derive(Debug, Clone)]
pub struct GuestFile {
    /// Absolute path in the guest.
    pub path: String,
    /// File content.
    pub content: String,
    /// File permissions (e.g., "0644"). Defaults to "0644" if None.
    pub permissions: Option<String>,
}

/// Source for a micro-VM root filesystem image.
#[derive(Debug, Clone)]
pub enum ImageSource {
    /// Absolute path to a qcow2 file.
    Path(PathBuf),
    /// Distro specifier resolved via built-in or external providers.
    Distro { name: String, version: String },
}

/// Seccomp filter profile for the sandbox.
///
/// Controls the restrictiveness of the syscall filter applied to the
/// sandboxed process. The filter is applied by the arapuca wrapper
/// binary after Landlock and before execve.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SeccompProfile {
    /// Blocks AF_INET/AF_INET6 sockets, symlink, memfd_create,
    /// io_uring, pidfd, and other syscalls. Additionally EPERMs the
    /// whole SysV IPC syscall set whenever the launch does not
    /// isolate the IPC namespace, and cross-process resource control
    /// (both tiers share that block) whenever the target shares the
    /// host PID namespace. Designed for untrusted code (scripts,
    /// build tools, agents).
    #[default]
    Strict,
    /// Blocks only sandbox-escape syscalls (ptrace, mount, namespace
    /// ops, kernel modules, bpf). Everything else is allowed.
    /// Designed for trusted-but-isolated applications (Claude Code,
    /// compilers) that need network sockets, memfd, io_uring, etc.
    /// Relies on Landlock + netns for the actual confinement.
    Baseline,
}

impl SeccompProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Baseline => "baseline",
        }
    }
}

/// Policy for cgroup resource limits when controllers aren't delegated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CgroupPolicy {
    /// Hard-fail if cgroups are unavailable and resource limits are
    /// requested. The sandbox refuses to launch.
    #[default]
    Required,
    /// Log a warning and continue with whatever cgroup controllers
    /// are delegated. Controllers that are unavailable are skipped.
    /// Landlock, seccomp, and namespace isolation still apply.
    /// Memory and PID limits require their respective cgroup
    /// controllers and cannot be enforced without them.
    BestEffort,
}

/// Maximum accepted cpu-time budget for [`Profile::cpu_timeout_secs`].
///
/// Shared by every validation site: the rlimit apply, the wrapper's
/// environment parse, and the FFI setter that rejects the value at
/// configuration time instead of letting the spawned child fail.
pub(crate) const MAX_CPU_TIMEOUT_SECS: u64 = 30 * 24 * 3600;

/// Validate one consumer-named loopback endpoint.
///
/// Shared by the profile-level validation (fail at launch) and the
/// Seatbelt profile generator (fail at emission): the generator is
/// reachable with directly constructed data, so the rule cannot live
/// in only one of the two.
///
/// Only the exact spellings the Seatbelt `localhost` matcher can
/// address are accepted — 127.0.0.1 and ::1. Other 127.0.0.0/8
/// addresses are rejected rather than granted as their .1 twin:
/// the matcher cannot distinguish them, so accepting one would
/// silently change what the caller granted.
pub(crate) fn validate_loopback_endpoint(ip: std::net::IpAddr, port: u16) -> crate::Result<()> {
    if port == 0 {
        return Err(crate::Error::Validation(
            "loopback endpoint port must be non-zero".into(),
        ));
    }
    if ip != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        && ip != std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    {
        return Err(crate::Error::Validation(format!(
            "loopback endpoint {ip} must be 127.0.0.1 or ::1 \
             (the localhost matcher cannot address other spellings)"
        )));
    }
    Ok(())
}

/// Filesystem and resource restrictions for a sandboxed process.
#[derive(Debug, Clone, Default)]
pub struct Profile {
    /// Isolation level. Defaults to process-level sandbox.
    pub isolation: Isolation,
    /// Allowed read-only paths (canonicalized).
    pub read_paths: Vec<PathBuf>,
    /// Allowed read-write paths (canonicalized).
    pub write_paths: Vec<PathBuf>,
    /// Memory limit in MB (0 = no limit). Enforced via cgroups v2
    /// `memory.max` on Linux and RSS polling on macOS. u64 to
    /// support >4GB.
    pub max_memory_mb: u64,
    /// CPU percentage limit (0 = no limit; 200 = 2 cores).
    pub max_cpu_pct: u32,
    /// Maximum number of processes (0 = no limit). Enforced via
    /// cgroups v2 `pids.max` on Linux.
    pub max_pids: u32,
    /// Cgroup enforcement policy. Defaults to Required.
    pub cgroup_policy: CgroupPolicy,
    /// Hard CPU-time cap in seconds via RLIMIT_CPU (0 = no limit).
    /// Kills the process with SIGXCPU after this many seconds of
    /// cumulative CPU time (user + system). Independent of
    /// `max_cpu_pct` (proportional scheduling via cgroup `cpu.max`).
    pub cpu_timeout_secs: u64,
    /// Maximum file size in MB via RLIMIT_FSIZE (0 = no limit).
    pub max_file_size_mb: u64,
    /// Maximum open file descriptors via RLIMIT_NOFILE (0 = no limit).
    pub max_open_files: u64,
    /// Whether execve is permitted (for git, test runners, etc.).
    pub allow_exec: bool,
    /// Use CLONE_NEWNET for network namespace isolation (Linux only).
    pub use_netns: bool,
    /// Use CLONE_NEWPID for PID namespace isolation (Linux only).
    ///
    /// When enabled, the wrapper binary calls `unshare(CLONE_NEWPID)` +
    /// `fork()` so the target runs as PID 1 in an isolated namespace,
    /// unable to see or signal host processes. Requires a user namespace
    /// (provided by `use_netns`, or added automatically when `use_pidns`
    /// is true without `use_netns`).
    pub use_pidns: bool,
    /// Run under a user namespace with the current uid/gid mapped
    /// 1:1 (`unshare --user --map-current-user`). Linux only.
    ///
    /// An isolation-hardening layer, not an enforcement mechanism:
    /// the target is capless (mapping a non-root uid clears the
    /// namespace capabilities across exec), the host network is
    /// fully shared, and Yama ptrace coverage is unchanged (plain
    /// runs stay enforceable only at scopes 0/1). Never interacts
    /// with `use_netns`: the two are mutually exclusive, and this
    /// flag must not leak into network-namespace, bridge, or DNS
    /// eligibility anywhere.
    ///
    /// One namespace does ride along by default: SysV IPC
    /// isolation (`use_ipcns` derives on for this shape too).
    /// Opt out with `use_ipcns: Some(false)`.
    pub use_userns: bool,
    /// Enable DNS query capture inside the network namespace.
    ///
    /// When enabled, the bridge child runs a DNS server on UDP port 53
    /// that intercepts queries, logs them as `NetworkBlocked` audit
    /// events, and responds with NXDOMAIN.
    ///
    /// Requires `use_netns`, non-empty `read_paths` or `write_paths`
    /// (so the wrapper binary is invoked), and mount namespace support
    /// (`unshare --mount`). The `serde` Cargo feature is required for
    /// NDJSON parsing of audit events.
    pub dns_capture: bool,
    /// Opt the child out of the implicit "ALL APPLICATION PACKAGES" SID
    /// (Windows LPAC). Off by default: most non-Microsoft-signed binaries
    /// (and even some Microsoft ones, e.g. certutil.exe/whoami.exe) depend
    /// on registry keys/DLLs that were never ACL'd for the
    /// "ALL RESTRICTED APPLICATION PACKAGES" SID and fail to launch at all
    /// under LPAC (STATUS_DLL_INIT_FAILED/ACCESS_DENIED). AppContainer
    /// alone (without this) already denies filesystem access by default,
    /// which is the property that matters; LPAC only tightens read access
    /// to System32/Program Files (Microsoft-signed, non-attacker-controlled)
    /// and should stay opt-in until target binaries are verified compatible.
    /// No effect on non-Windows platforms.
    pub lpac: bool,
    /// Seccomp filter profile. Defaults to Strict.
    pub seccomp_profile: SeccompProfile,
    /// Deny Unix socket creation and retained Unix sockets/io_uring rings.
    /// Off by default; applies to both seccomp profiles. Supported only by
    /// Linux x86_64/aarch64 process isolation. Unsupported requests fail.
    /// Runtimes using Unix sockets or socketpairs may require this off.
    pub deny_unix_sockets: bool,
    /// Opt out of the PID namespace that a network-namespace launch
    /// implies. Inside a PID namespace, `kill(-1)` and pid-addressed
    /// signals only reach same-namespace processes, so the default
    /// couples the two; callers that genuinely need host-PID
    /// visibility set this. Exclusive with `use_pidns` (a profile
    /// combining both is a validation error).
    pub no_pid_ns: bool,
    /// Landlock signal scoping (Linux, kernel ABI 6+): the sandboxed
    /// process cannot send signals to processes outside its Landlock
    /// domain — closing `kill(-1, SIGKILL)` and friends against the
    /// supervising user's other processes.
    ///
    /// `None` (the default) derives from the seccomp profile: on with
    /// Strict, off with Baseline. `Some(v)` is explicit. On kernels
    /// below ABI 6 the scope is skipped with an audit event, never a
    /// failed run.
    pub scope_signals: Option<bool>,
    /// Deny filesystem-metadata mutation (chmod/chown/xattr/
    /// truncate class, including chattr ioctls) with seccomp EPERM.
    /// Landlock cannot restrict these on paths it otherwise grants,
    /// so without this tier a sandboxed process can `chmod 000
    /// ~/.ssh` or plant world-writable files on multi-user hosts.
    /// Every variant is denied, path-based and fd-based alike
    /// (`fchmod` works on `O_RDONLY` descriptors); only `ftruncate`
    /// survives, gated by Landlock write rights, and so does the
    /// timestamp family — GNU touch always utimensats after creating
    /// a file, and denying it breaks every build script that touches
    /// files. Creation modes (umask, O_CREAT) are likewise not
    /// covered.
    ///
    /// `None` (the default) derives from the seccomp profile: on
    /// with Strict, off with Baseline. `Some(v)` is explicit.
    pub deny_fs_metadata: Option<bool>,
    /// Restrict socket creation to an allowlist of domains
    /// (AF_UNIX, AF_NETLINK, and — under the Baseline profile, which
    /// permits networking — AF_INET/AF_INET6). Everything else
    /// (AF_VSOCK, AF_PACKET, AF_ALG, ...) EPERMs. AF_VSOCK matters
    /// most: it bypasses network namespaces entirely.
    ///
    /// `None` (the default) derives from the seccomp profile: on
    /// with Strict, off with Baseline. `Some(v)` is explicit.
    pub restrict_socket_domains: Option<bool>,
    /// Isolate SysV IPC (and, with a /dev/mqueue remount, POSIX
    /// message queues) in a new IPC namespace. Without it, a
    /// sandboxed process can `shmat` by ID onto any segment owned
    /// by the same uid — X11 MIT-SHM buffers included — reading and
    /// writing shared memory outside every other confinement layer.
    /// For plain (non-namespace) launches the strict seccomp tier
    /// EPERMs the whole SysV syscall set instead (see the
    /// `SeccompProfile::Strict` docs); inside an IPC namespace that
    /// block is skipped, so in-sandbox SysV use keeps working there.
    ///
    /// `None` (the default) isolates whenever the user-namespace
    /// machinery is active (netns, pidns, or standalone userns
    /// launch shapes); `Some(false)` opts out for callers that need
    /// host SysV IPC. An explicit `Some(true)` without a namespace
    /// launch shape is a validation error, not a silent no-op.
    /// POSIX mqueues are isolated for `mq_open` (it resolves through
    /// the namespace's mount); path access through the host's
    /// `/dev/mqueue` mount follows Landlock instead. POSIX shared
    /// memory (`shm_open` → `/dev/shm` files) is neither isolated by
    /// the IPC namespace nor covered by the SysV seccomp block: it
    /// is ordinary file access, gated by the Landlock path grants
    /// — grant `/dev/shm` only to workloads that may share it.
    pub use_ipcns: Option<bool>,
    /// Selective Unix-socket connect policy (Linux process
    /// isolation only).
    ///
    /// The platform `Default` brokers every `connect()` through the
    /// seccomp-unotify supervisor and denies the well-known
    /// privileged daemon sockets (docker, podman system, containerd,
    /// CRI-O, dbus system bus, libvirt, the systemd manager
    /// directory — which on systemd ≥ 257 also carries the varlink
    /// `io.systemd.Manager` socket — LXD, snapd) plus the same-user
    /// session daemons (`/run/user/<uid>/bus` and the
    /// `/run/user/<uid>/systemd/` manager directory) with `EACCES`.
    /// Landlock, seccomp, and network namespaces do not confine
    /// `connect()` to pathname Unix sockets, so without this policy
    /// a sandboxed process can drive a root-owned daemon (e.g. the
    /// docker daemon) or `systemd-run --user` and escape all
    /// confinement. Everything else keeps working: rootless daemon
    /// sockets under `/run/user/<uid>/` (e.g. rootless podman) stay
    /// reachable.
    ///
    /// Scope of the guarantee: pathname `connect(2)` of every
    /// socket type — a datagram socket the target explicitly
    /// connects to is brokered like any other (the broker has no
    /// socket-type gate), while datagram `sendto`/`sendmsg` sends
    /// are not intercepted at all. journald (`/dev/log` aliases under
    /// `/run/systemd/journal`) stays reachable by design: the deny
    /// list targets manager channels, not the journal. Abstract-
    /// namespace sockets and same-uid agent sockets outside the deny
    /// roots (ssh-agent in `/tmp/ssh-*`, X11 in `/tmp/.X11-unix`, D-Bus
    /// autolaunch sockets in `/tmp/dbus-*`, the PulseAudio native
    /// socket at `/run/user/<uid>/pulse/native`) are not covered;
    /// extend [`Profile::unix_socket_deny_roots`] to deny those.
    /// Under the host root account every denied daemon is reachable
    /// anyway — the policy confines same-uid reachability, not
    /// root's own privileges.
    ///
    /// Requires kernel ≥ 5.9 (seccomp `NOTIF_ADDFD`) and a supervisor
    /// that can inspect the target (a user namespace via `use_netns`/
    /// `use_pidns`, or Yama `ptrace_scope` = 0). An explicitly
    /// requested deny policy fails the launch when the backend
    /// cannot run — the target never runs unenforced. The platform
    /// `Default` degrades loudly instead (warning + audit skip):
    /// it is not load-bearing for any other layer.
    pub unix_socket_connect_policy: UnixSocketConnectPolicy,
    /// Extra deny roots for [`Profile::unix_socket_connect_policy`]:
    /// a connect is denied when the peer's bound path equals a root
    /// or lies beneath it. Merged with the built-in list. Paths must
    /// be absolute and must not contain `:` or `,` (environment
    /// encoding). Nonexistent roots are kept literal.
    pub unix_socket_deny_roots: Vec<PathBuf>,
    /// Legacy opt-in for denying `connect()` to the same-user session
    /// daemons — the user's D-Bus (`/run/user/<uid>/bus`) and the
    /// systemd user manager directory (`/run/user/<uid>/systemd`,
    /// which covers the private D-Bus socket and the varlink Manager
    /// sibling). The platform default already denies both (see
    /// [`Profile::unix_socket_connect_policy`]); the flag only adds
    /// them under an explicit `DenyPrivileged` policy (the
    /// `--allow-user-session-sockets` middle ground) and is a
    /// subsumed no-op otherwise — it never fails validation on its
    /// own. CLI, FFI, and raw library spellings all make it an
    /// explicit deny request: on a backend that cannot enforce it,
    /// the launch fails closed instead of dropping the denial.
    pub deny_user_session_sockets: bool,
    /// Audit file access via seccomp user notification.
    ///
    /// Intercepts `openat`/`openat2`/`open`/`execve` syscalls and emits
    /// `FileAccess` and `ProcessSpawn` audit events. The syscalls are
    /// always allowed through — this is observation only.
    ///
    /// On Linux, requires kernel ≥ 5.5
    /// (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`). Silently skipped on older
    /// kernels or when Yama `ptrace_scope` blocks cross-process
    /// `/proc/<pid>/mem` access (unless a user namespace is active
    /// via `use_netns` or `use_pidns`).
    ///
    /// On macOS, arms the Seatbelt denial capture: file accesses the
    /// sandbox refuses are reported as `FileDenied` events (denied
    /// path plus operation), parsed from the sandbox violation log
    /// after the process exits. On current macOS the violation
    /// record names the offending process itself, so denials raised
    /// by descendants of the launched process are not reported;
    /// record shapes that carry a process-group field can still
    /// match them, since the launched process is a session leader
    /// and descendants share its process group.
    pub audit_file_access: bool,
    /// Audit network connections via seccomp user notification.
    ///
    /// Intercepts `connect`/`sendto`/`sendmsg`/`sendmmsg` syscalls.
    /// When `use_netns` is active, allows connections to the bridge
    /// address and blocks all other INET connections with ECONNREFUSED.
    /// When `use_netns` is not active, logs connections without blocking.
    ///
    /// Requires kernel ≥ 5.5. Same Yama constraints as `audit_file_access`.
    pub audit_network: bool,
    /// Switch child process seccomp filters to debug mode.
    ///
    /// When enabled, internal child processes (bridge, connect proxy,
    /// unotify supervisor) use `SECCOMP_RET_TRAP` instead of
    /// `SECCOMP_RET_KILL_PROCESS`, with a SIGSYS handler that prints
    /// blocked syscall names to stderr. Does NOT affect the main
    /// sandbox filter protecting the untrusted process.
    pub seccomp_debug: bool,
    /// Forward standard HTTP(S) proxy environment variables from the
    /// launching process to the sandboxed process.
    ///
    /// The caller-env filter normally strips `HTTP_PROXY`/`HTTPS_PROXY`/
    /// `NO_PROXY` (and lowercase/`ALL_PROXY` variants) because an
    /// attacker-influenced proxy could redirect or MITM the sandboxed
    /// process's traffic. When true, the launcher instead injects those
    /// variables from its OWN environment (a trusted operator source),
    /// bypassing the filter, so tools that must reach the network
    /// through a local proxy work in baseline network mode.
    ///
    /// Only meaningful when outbound network is allowed (macOS baseline
    /// seccomp mode). Ignored on other platforms.
    pub allow_proxy_env: bool,
    /// Grant the sandboxed process access to the macOS Keychain
    /// (macOS only; ignored on other platforms).
    ///
    /// The deny-default Seatbelt profile blocks the Mach services and
    /// files that `Security.framework` needs to read Keychain items,
    /// so tools that authenticate via the login Keychain (e.g. stored
    /// OAuth tokens) report "not logged in" inside the
    /// sandbox. When true, the profile additionally allows the
    /// `securityd`/`trustd` Mach lookups and read access to the
    /// Keychain database files so native Keychain authentication works.
    ///
    /// On macOS this also points `HOME` at the launching user's real home
    /// directory (the Keychain search list is derived from `HOME`; the
    /// sandbox's default temp `HOME` omits the login keychain, so items
    /// cannot be found otherwise). Confinement is unaffected — the mount
    /// profile, not `$HOME`, bounds what is accessible.
    ///
    /// This widens the sandbox: the process can read any Keychain item
    /// the invoking user can. Enable only for trusted tools that need
    /// Keychain-backed credentials.
    pub allow_keychain: bool,
    /// Consumer-named loopback TCP endpoints the sandboxed process
    /// must be able to connect to (macOS only; ignored elsewhere).
    ///
    /// Default empty. Each entry names one `(IP, port)` the payload
    /// may reach over TCP; in the strict Seatbelt shape these are the
    /// only outbound TCP allows unless `allow_network_listeners`
    /// re-opens loopback (its broader allow lands later in the
    /// profile), and in the baseline network shape they are carved
    /// out of the loopback deny alongside the launcher's proxy
    /// endpoints.
    ///
    /// Trust model: the caller vouches for the service listening on
    /// the endpoint. The grant is scoped by the Seatbelt `localhost`
    /// host matcher, which covers 127.0.0.1, ::1, and (observed on
    /// current macOS) the host's own interface addresses, so an
    /// entry lets the payload reach EVERY service listening on that
    /// port — not just the one the caller had in mind. On macOS there
    /// is no network namespace, so loopback inside the sandbox is the
    /// host's loopback: granting a port that a privileged service
    /// also listens on exposes that service to the payload.
    ///
    /// Validation accepts only 127.0.0.1 and ::1 — the spellings the
    /// matcher can actually address — and rejects port 0.
    pub allowed_loopback_endpoints: Vec<(std::net::IpAddr, u16)>,
    /// Additional exact macOS Mach service names allowed for XPC lookup.
    ///
    /// Empty by default. Each entry grants only `mach-lookup` for that exact
    /// global service name; no wildcard matching is supported.
    pub mach_lookup_services: Vec<String>,
    /// Allow the process to bind and accept TCP connections.
    ///
    /// Off by default. Seatbelt's network address filters do not provide a
    /// reliable loopback-only bind/inbound boundary: the `localhost` matcher
    /// can also permit wildcard binds. Enable only for trusted applications
    /// that need a local listener. On Linux this enables an isolated network
    /// namespace with loopback up and baseline seccomp so listeners remain
    /// confined to that namespace.
    pub allow_network_listeners: bool,
    /// Keep the same-user session daemons reachable while still
    /// denying the privileged daemon sockets (the
    /// `--allow-user-session-sockets` middle ground). Mutually
    /// exclusive with the legacy `deny_user_session_sockets` flag and
    /// with an explicit `AllowAll`: those combinations are rejected
    /// at validation, matching the CLI's flag-interplay checks.
    pub allow_user_session_sockets: bool,
    /// Accept zero OS-level confinement on platforms that have no
    /// sandbox backend (anything but Linux, macOS, and Windows). The
    /// default is `false`: `Other::launch` and direct apply refuse to
    /// run there, because the target would execute with no isolation
    /// while the caller believes a sandbox was applied. Set this only
    /// for a deliberate, audited opt-out. On Linux, macOS, and
    /// Windows the field is inert.
    pub allow_unsupported_platform: bool,
}

impl Profile {
    /// The TCP port the in-namespace bridge and CONNECT proxy listen
    /// on.
    ///
    /// A method rather than a field so the shape cannot suggest
    /// configurability: the port is a fixed public-API contract (see
    /// [`crate::env::BRIDGE_PORT`]) that downstream consumers build
    /// proxy URLs against.
    pub fn bridge_port(&self) -> u16 {
        crate::env::BRIDGE_PORT
    }

    /// Effective signal-scoping request: `None` follows the seccomp
    /// profile (Strict locks it on, Baseline leaves it off), an
    /// explicit value wins. Computed where the real profile lives —
    /// the launcher — never in the wrapper, whose reconstructed
    /// profile always reads as Strict.
    pub fn effective_scope_signals(&self) -> bool {
        self.scope_signals
            .unwrap_or(self.seccomp_profile == SeccompProfile::Strict)
    }

    /// Effective metadata-denial request, same derivation rule as
    /// [`Profile::effective_scope_signals`].
    pub fn effective_deny_fs_metadata(&self) -> bool {
        self.deny_fs_metadata
            .unwrap_or(self.seccomp_profile == SeccompProfile::Strict)
    }

    /// Effective socket-domain-restriction request, same derivation
    /// rule as [`Profile::effective_scope_signals`].
    pub fn effective_restrict_socket_domains(&self) -> bool {
        self.restrict_socket_domains
            .unwrap_or(self.seccomp_profile == SeccompProfile::Strict)
    }

    /// The seccomp profile the wrapper will actually enforce.
    /// `allow_network_listeners` needs AF_INET/AF_INET6 sockets for
    /// loopback listeners, so the wrapper's tier downgrades Strict to
    /// Baseline (Linux only; the network namespace remains the actual
    /// egress boundary). The audit event and the wrapper environment
    /// must both derive from here so the enforcement record never
    /// diverges from the installed filter.
    ///
    /// This is a LAUNCH-TOPOLOGY derivation: direct apply
    /// (`arapuca_apply`) creates no network namespace and must keep
    /// the caller's requested tier instead — Baseline without the
    /// netns would be an egress hole, not a listener mode.
    pub fn effective_seccomp_profile(&self) -> SeccompProfile {
        if cfg!(target_os = "linux") && self.allow_network_listeners {
            SeccompProfile::Baseline
        } else {
            self.seccomp_profile.clone()
        }
    }

    /// Whether the unix socket connect broker must run for this
    /// profile. `deny_unix_sockets` supersedes the connect policy:
    /// when AF_UNIX socket creation is denied wholesale, there is
    /// nothing for the broker to mediate.
    pub fn unix_socket_connect_policy_active(&self) -> bool {
        !self.deny_unix_sockets
            && matches!(
                self.effective_unix_socket_connect_policy(),
                UnixSocketConnectPolicy::DenySession | UnixSocketConnectPolicy::DenyPrivileged
            )
    }

    /// Effective Unix-socket connect policy after platform
    /// resolution.
    ///
    /// `Default` resolves to `DenySession` where the unotify connect
    /// broker can enforce it (Linux x86_64/aarch64, process
    /// isolation) and to `AllowAll` everywhere else (other platforms,
    /// MicroVm), where denial is an inert no-op. Explicit variants
    /// pass through unchanged and are validated strictly.
    pub fn effective_unix_socket_connect_policy(&self) -> UnixSocketConnectPolicy {
        // The middle ground is requested explicitly, so it applies to
        // both the platform Default and an explicitly requested
        // DenySession (the CLI flag behaves the same way). AllowAll
        // stays AllowAll here; validation rejects the combination.
        let requested = match self.unix_socket_connect_policy {
            UnixSocketConnectPolicy::Default if self.allow_user_session_sockets => {
                UnixSocketConnectPolicy::DenyPrivileged
            }
            UnixSocketConnectPolicy::DenySession if self.allow_user_session_sockets => {
                UnixSocketConnectPolicy::DenyPrivileged
            }
            other => other,
        };
        match requested {
            UnixSocketConnectPolicy::Default => {
                if cfg!(seccomp_supported) && matches!(self.isolation, Isolation::Process) {
                    UnixSocketConnectPolicy::DenySession
                } else {
                    UnixSocketConnectPolicy::AllowAll
                }
            }
            other => other,
        }
    }

    /// Whether an operator explicitly requested a deny policy, as
    /// opposed to leaving the platform `Default` in place. Explicit
    /// requests fail closed wherever the unotify backend cannot
    /// enforce them; the default degrades loudly instead.
    ///
    /// Explicit deny roots and the `deny_user_session_sockets` flag
    /// count as explicit requests too: they are security controls a
    /// caller asked for, so silently dropping them on an unavailable
    /// backend (or in direct apply, which has no broker) is not an
    /// option.
    pub fn unix_socket_connect_policy_explicit(&self) -> bool {
        matches!(
            self.unix_socket_connect_policy,
            UnixSocketConnectPolicy::DenySession | UnixSocketConnectPolicy::DenyPrivileged
        ) || !self.unix_socket_deny_roots.is_empty()
            || self.deny_user_session_sockets
            || self.allow_user_session_sockets
    }

    /// Validate the PID-namespace opt-out: it is meaningless (and
    /// ambiguous) alongside an explicit `use_pidns`, so fail closed
    /// on the combination instead of guessing which one wins.
    pub fn validate_pidns(&self) -> crate::Result<()> {
        if self.no_pid_ns && self.use_pidns {
            return Err(crate::Error::Validation(
                "no_pid_ns is exclusive with use_pidns: pick one".into(),
            ));
        }
        Ok(())
    }

    /// Validate the `use_userns` combination rules.
    ///
    /// Fail-closed on ambiguous requests rather than choosing a
    /// mapping: the netns-implying modes already create a user
    /// namespace with a root mapping, and PID namespaces require
    /// the netns launch shape. Called by the CLI and the launcher;
    /// the launcher additionally rejects a user namespace requested
    /// alongside a network proxy (a `Config`-level field).
    pub fn validate_userns(&self) -> crate::Result<()> {
        if !self.use_userns {
            return Ok(());
        }
        if !cfg!(target_os = "linux") {
            return Err(crate::Error::Validation("--userns requires Linux".into()));
        }
        if self.use_netns || self.use_pidns {
            return Err(crate::Error::Validation(
                "--userns is exclusive with the network-namespace modes \
                 (--deny-network, --allow-host, --allow-network-listeners, \
                 --proxy-socket) and with --pid namespaces"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Validate the consumer-named loopback endpoints.
    ///
    /// See [`Profile::allowed_loopback_endpoints`] for the trust
    /// model. Entries must name 127.0.0.1 or ::1 — the spellings the
    /// Seatbelt localhost matcher can address — and a non-zero port;
    /// anything else is rejected rather than silently narrowed or
    /// dropped, because a security grant that changes shape on the
    /// way into the profile would make the sandbox stricter or
    /// looser than the caller configured.
    pub fn validate_allowed_loopback_endpoints(&self) -> crate::Result<()> {
        for (ip, port) in &self.allowed_loopback_endpoints {
            validate_loopback_endpoint(*ip, *port)?;
        }
        Ok(())
    }

    /// Validate exact Mach service names used for macOS XPC lookup grants.
    ///
    /// A leading hyphen is rejected so that a mistyped `--allow-xpc
    /// --deny-network` cannot silently consume a flag as the service name.
    /// No real macOS Mach service name begins with a hyphen.
    pub fn validate_mach_lookup_services(&self) -> crate::Result<()> {
        for service in &self.mach_lookup_services {
            let valid_chars = service.chars().all(|ch| {
                ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ' ' | '(' | ')')
            });
            if service.is_empty()
                || service.len() > 255
                || service.trim() != service
                || service.starts_with('-')
                || !valid_chars
            {
                return Err(crate::Error::Validation(format!(
                    "invalid Mach service name {service:?}; expected 1-255 ASCII letters, \
                     digits, dots, underscores, hyphens, spaces, or parentheses, not starting \
                     with a hyphen"
                )));
            }
        }
        Ok(())
    }

    /// Validate availability of an explicitly requested Unix socket policy.
    pub fn validate_unix_socket_policy(&self) -> crate::Result<()> {
        if self.deny_unix_sockets
            && (!cfg!(seccomp_supported) || !matches!(self.isolation, Isolation::Process))
        {
            return Err(crate::Error::Validation(
                "Unix socket denial requires Linux x86_64/aarch64 process isolation".into(),
            ));
        }
        self.validate_unix_connect_policy()
    }

    /// Validate the Unix socket connect policy and its deny roots.
    ///
    /// Fail-closed: an explicitly requested deny policy on an
    /// unsupported platform/isolation is an error, never a silent
    /// no-op, and explicitly configured deny roots are rejected where
    /// they cannot be enforced (including MicroVm, where host sockets
    /// are unreachable and the roots would be silently dropped).
    /// The platform `Default` is exempt: it resolves per backend, so
    /// it validates everywhere. Explicit deny roots and the legacy
    /// `deny_user_session_sockets` flag are security configuration,
    /// not defaults: they fail closed where they cannot be
    /// enforced.
    fn validate_unix_connect_policy(&self) -> crate::Result<()> {
        use std::fmt::Write as _;

        let policy_active = matches!(
            self.effective_unix_socket_connect_policy(),
            UnixSocketConnectPolicy::DenySession | UnixSocketConnectPolicy::DenyPrivileged
        );
        let policy_explicit = self.unix_socket_connect_policy_explicit();

        if policy_explicit
            && (!cfg!(seccomp_supported) || !matches!(self.isolation, Isolation::Process))
        {
            let mut msg = String::from(
                "unix socket connect policy requires \
                 Linux x86_64/aarch64 process isolation",
            );
            if !cfg!(seccomp_supported) {
                let _ = write!(msg, "; opt out with unix_socket_connect_policy = AllowAll");
            }
            return Err(crate::Error::Validation(msg));
        }
        if !self.unix_socket_deny_roots.is_empty() && !policy_active {
            return Err(crate::Error::Validation(
                "unix_socket_deny_roots requires \
                 an active unix socket connect policy"
                    .into(),
            ));
        }
        if self.deny_user_session_sockets
            && self.unix_socket_connect_policy != UnixSocketConnectPolicy::Default
            && !policy_active
        {
            return Err(crate::Error::Validation(
                "deny_user_session_sockets requires \
                 an active unix socket connect policy"
                    .into(),
            ));
        }
        if self.allow_user_session_sockets {
            if self.unix_socket_connect_policy == UnixSocketConnectPolicy::AllowAll {
                return Err(crate::Error::Validation(
                    "allow_user_session_sockets is mutually exclusive with \
                     unix_socket_connect_policy = AllowAll"
                        .into(),
                ));
            }
            if self.deny_user_session_sockets {
                return Err(crate::Error::Validation(
                    "allow_user_session_sockets is mutually exclusive with \
                     deny_user_session_sockets"
                        .into(),
                ));
            }
        }
        for root in &self.unix_socket_deny_roots {
            if root.as_os_str().is_empty() {
                return Err(crate::Error::Validation(
                    "unix socket deny root was not a valid path \
                     (NULL or non-UTF-8 from the caller)"
                        .into(),
                ));
            }
            if !root.is_absolute() {
                return Err(crate::Error::Validation(format!(
                    "unix socket deny root must be absolute: {}",
                    root.display()
                )));
            }
            let s = root.to_string_lossy();
            if s.contains(':') || s.contains(',') {
                return Err(crate::Error::Validation(format!(
                    "unix socket deny root must not contain ':' or ',': {s}"
                )));
            }
        }
        Ok(())
    }
}

/// Selective Unix-socket connect policy. See
/// [`Profile::unix_socket_connect_policy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnixSocketConnectPolicy {
    /// Platform default: deny `connect()` to the privileged daemon
    /// sockets and the same-user session daemons wherever the
    /// unotify connect broker can enforce the policy (Linux
    /// x86_64/aarch64, process isolation); inert everywhere else
    /// (other platforms, MicroVm). When the backend is unavailable
    /// on a supported platform (kernel < 5.9, Yama `ptrace_scope`
    /// denies supervisor inspection, no wrapper binary), a
    /// defaulted policy degrades loudly — warning plus audit skip —
    /// instead of failing the launch, matching the namespace
    /// layers' degradation pattern.
    #[default]
    Default,
    /// Explicitly requested denial of both the privileged daemon
    /// sockets and the same-user session daemons. This is what
    /// `Default` resolves to on supported platforms; requesting it
    /// explicitly makes the launch fail closed wherever the backend
    /// cannot enforce it.
    DenySession,
    /// Deny `connect()` to the privileged daemon sockets only; the
    /// same-user session daemons stay reachable (the
    /// `--allow-user-session-sockets` middle ground).
    DenyPrivileged,
    /// Legacy opt-out: no `connect()` brokering.
    AllowAll,
}

#[cfg(test)]
mod unix_policy_tests {
    use super::*;

    #[test]
    fn explicitly_requested_policy_requires_a_supported_backend() {
        let mut profile = Profile::default();
        assert!(profile.validate_unix_socket_policy().is_ok());
        profile.deny_unix_sockets = true;
        assert_eq!(
            profile.validate_unix_socket_policy().is_ok(),
            cfg!(seccomp_supported)
        );
        profile.isolation = Isolation::MicroVm(MicroVmConfig {
            image: ImageSource::Path(PathBuf::from("/unused")),
            cpus: 1,
            mem_mb: 128,
            write_files: vec![],
        });
        assert!(profile.validate_unix_socket_policy().is_err());
    }

    #[test]
    fn defaulted_connect_policy_resolves_per_backend() {
        // The sentinel default is never a validation error: it
        // resolves to denial where the backend can enforce it and to
        // an inert no-op elsewhere.
        let mut profile = Profile::default();
        assert!(profile.validate_unix_socket_policy().is_ok());
        let expected = if cfg!(seccomp_supported) {
            UnixSocketConnectPolicy::DenySession
        } else {
            UnixSocketConnectPolicy::AllowAll
        };
        assert_eq!(profile.effective_unix_socket_connect_policy(), expected);
        // MicroVm: host sockets are unreachable inside the VM, so a
        // defaulted policy is an inert no-op, not a launch error.
        profile.isolation = Isolation::MicroVm(MicroVmConfig {
            image: ImageSource::Path(PathBuf::from("/unused")),
            cpus: 1,
            mem_mb: 128,
            write_files: vec![],
        });
        assert!(profile.validate_unix_socket_policy().is_ok());
        assert_eq!(
            profile.effective_unix_socket_connect_policy(),
            UnixSocketConnectPolicy::AllowAll
        );
    }

    #[test]
    fn explicit_deny_policy_fails_closed_where_unsupported() {
        let mut profile = Profile::default();
        for policy in [
            UnixSocketConnectPolicy::DenySession,
            UnixSocketConnectPolicy::DenyPrivileged,
        ] {
            profile.unix_socket_connect_policy = policy;
            assert_eq!(
                profile.validate_unix_socket_policy().is_ok(),
                cfg!(seccomp_supported)
            );
            profile.isolation = Isolation::MicroVm(MicroVmConfig {
                image: ImageSource::Path(PathBuf::from("/unused")),
                cpus: 1,
                mem_mb: 128,
                write_files: vec![],
            });
            assert!(
                profile.validate_unix_socket_policy().is_err(),
                "explicit {policy:?} must refuse MicroVm, not no-op"
            );
            profile.isolation = Isolation::Process;
        }
    }

    #[test]
    fn session_socket_flag_is_an_explicit_deny_request() {
        let mut profile = crate::Profile {
            deny_user_session_sockets: true,
            ..Default::default()
        };
        // The flag is explicit security configuration: it fails
        // closed on platforms that cannot enforce it, like an
        // explicit policy variant.
        assert!(profile.unix_socket_connect_policy_explicit());
        assert_eq!(
            profile.validate_unix_socket_policy().is_ok(),
            cfg!(seccomp_supported)
        );
        // Under the explicit opt-out there is no policy to attach to.
        profile.unix_socket_connect_policy = UnixSocketConnectPolicy::AllowAll;
        assert!(profile.validate_unix_socket_policy().is_err());
    }

    #[test]
    fn deny_unix_sockets_supersedes_the_connect_policy() {
        let profile = crate::Profile {
            deny_unix_sockets: true,
            ..Default::default()
        };
        assert!(!profile.unix_socket_connect_policy_active());
        #[cfg(seccomp_supported)]
        {
            let mut profile = profile;
            profile.deny_unix_sockets = false;
            assert!(profile.unix_socket_connect_policy_active());
        }
    }

    #[test]
    fn explicit_deny_roots_are_explicit_configuration() {
        let profile = crate::Profile {
            unix_socket_deny_roots: vec![PathBuf::from("/run/sensitive-daemon")],
            ..Default::default()
        };
        assert!(profile.unix_socket_connect_policy_explicit());
        assert_eq!(
            profile.validate_unix_socket_policy().is_ok(),
            cfg!(seccomp_supported)
        );
        // The plain default has no explicit security configuration.
        assert!(!crate::Profile::default().unix_socket_connect_policy_explicit());
    }

    #[test]
    fn allowed_loopback_endpoints_validate_loopback_only() {
        let ok = |ip: &str| crate::Profile {
            allowed_loopback_endpoints: vec![(ip.parse().unwrap(), 8118)],
            ..Default::default()
        };
        assert!(
            ok("127.0.0.1")
                .validate_allowed_loopback_endpoints()
                .is_ok()
        );
        assert!(ok("::1").validate_allowed_loopback_endpoints().is_ok());
        // The default is valid (empty list).
        assert!(
            crate::Profile::default()
                .validate_allowed_loopback_endpoints()
                .is_ok()
        );

        // Anything the localhost matcher cannot address is rejected,
        // not narrowed to a matcher: the caller must name a spelling
        // the grant actually honors. Other 127.0.0.0/8 addresses
        // would silently become 127.0.0.1 grants.
        for bad in [
            "127.255.0.5",
            "192.168.3.100",
            "0.0.0.0",
            "::",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            let profile = ok(bad);
            let err = profile
                .validate_allowed_loopback_endpoints()
                .expect_err("non-loopback endpoint must fail validation");
            assert!(err.to_string().contains("loopback"), "got: {err}");
        }

        // Port 0 is rejected.
        let profile = crate::Profile {
            allowed_loopback_endpoints: vec![("127.0.0.1".parse().unwrap(), 0)],
            ..Default::default()
        };
        let err = profile
            .validate_allowed_loopback_endpoints()
            .expect_err("port 0 must fail validation");
        assert!(err.to_string().contains("non-zero"), "got: {err}");
    }

    #[test]
    fn mach_lookup_services_are_exact_safe_names() {
        let profile = Profile {
            mach_lookup_services: vec!["mul-xpc (Apple)_OpenStep".into()],
            ..Default::default()
        };
        assert!(profile.validate_mach_lookup_services().is_ok());

        let mut profile = Profile {
            mach_lookup_services: vec!["service\") (allow default) (deny nothing \"".into()],
            ..Default::default()
        };
        assert!(profile.validate_mach_lookup_services().is_err());
        profile.mach_lookup_services = vec!["com.apple.*".into()];
        assert!(profile.validate_mach_lookup_services().is_err());
        // A flag swallowed as a service name must not pass validation.
        profile.mach_lookup_services = vec!["--deny-network".into()];
        assert!(profile.validate_mach_lookup_services().is_err());
    }
}

/// Full configuration for launching a sandboxed process.
#[derive(Clone)]
pub struct Config {
    /// Security restrictions to apply.
    pub profile: Profile,
    /// Per-agent socket directory (created via tempdir, mode 0700).
    pub socket_dir: PathBuf,
    /// Task identifier. Validated: ^[a-zA-Z0-9-]+$, max 128 chars.
    pub task_id: String,
    /// Current phase (opaque to arapuca — passed through to caller).
    pub phase: String,
    /// Working directory for the subprocess (None = inherit).
    pub work_dir: Option<PathBuf>,
    /// Redirect subprocess stdin from this FD (None = inherit).
    #[cfg(unix)]
    pub stdin: Option<RawFd>,
    /// Redirect subprocess stdout to this FD (None = inherit).
    #[cfg(unix)]
    pub stdout: Option<RawFd>,
    /// Redirect subprocess stderr to this FD (None = inherit).
    #[cfg(unix)]
    pub stderr: Option<RawFd>,
    /// Additional FDs to inherit to the subprocess.
    #[cfg(unix)]
    pub extra_fds: Vec<RawFd>,
    /// Allocate a PTY pair and attach the slave as the child's
    /// controlling terminal. Incompatible with stdin/stdout/stderr
    /// redirection.
    #[cfg(unix)]
    pub tty: bool,
    /// Path to the network proxy Unix socket. When set, the subprocess
    /// receives an env var pointing to this socket. Uses a non-ARAPUCA
    /// prefix so it is not stripped by the binary.
    pub network_proxy_socket: Option<PathBuf>,
    /// Allowed outbound host:port pairs for the CONNECT proxy.
    /// When non-empty, `Launch()` forks a CONNECT proxy (like `--allow-host`
    /// in the CLI), sets `network_proxy_socket` to the proxy socket path,
    /// and enables network namespace isolation automatically.
    /// Linux only.
    #[cfg(target_os = "linux")]
    pub allowed_hosts: Vec<crate::bridge::AllowedHost>,
    /// Caller-supplied environment variables for the subprocess.
    /// Filtered by the platform launcher before use: ARAPUCA_*,
    /// LD_*, DYLD_*, and other dangerous names are silently dropped.
    /// Callers should not provide duplicate keys. On Windows, entries are
    /// sorted case-insensitively and process lookup uses the first matching
    /// entry. Launcher-managed keys are removed and re-added so sandbox
    /// values take precedence.
    pub env: Vec<(String, String)>,
    /// Optional audit event sink. When None, no events are emitted
    /// and zero audit overhead is incurred.
    pub audit_sink: Option<Arc<dyn AuditSink>>,
    /// Controls how much detail audit events include.
    pub audit_verbosity: AuditVerbosity,
    /// Caller-supplied principal identity for audit records.
    pub audit_principal: Option<String>,
    /// Caller-supplied correlation ID for distributed tracing.
    pub audit_correlation_id: Option<String>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("Config");
        s.field("profile", &self.profile)
            .field("socket_dir", &self.socket_dir)
            .field("task_id", &self.task_id)
            .field("phase", &self.phase)
            .field("work_dir", &self.work_dir);
        #[cfg(unix)]
        {
            s.field("stdin", &self.stdin)
                .field("stdout", &self.stdout)
                .field("stderr", &self.stderr)
                .field("extra_fds", &self.extra_fds)
                .field("tty", &self.tty);
        }
        s.field("network_proxy_socket", &self.network_proxy_socket);
        #[cfg(target_os = "linux")]
        s.field(
            "allowed_hosts",
            &format!("[{} hosts]", self.allowed_hosts.len()),
        );
        s.field("env", &format!("[{} vars]", self.env.len()))
            .field(
                "audit_sink",
                if self.audit_sink.is_some() {
                    &"Some(<AuditSink>)"
                } else {
                    &"None"
                },
            )
            .field("audit_verbosity", &self.audit_verbosity)
            .field("audit_principal", &self.audit_principal)
            .field("audit_correlation_id", &self.audit_correlation_id)
            .finish()
    }
}

/// Resource usage statistics from cgroups v2.
///
/// All fields are best-effort — they return zero if the corresponding
/// cgroup controller is unavailable or the stat file is unreadable.
#[derive(Debug, Clone, Default)]
pub struct ResourceUsage {
    /// Current memory usage in bytes.
    pub memory_current_bytes: i64,
    /// Peak memory usage in bytes (kernel 5.19+).
    pub memory_peak_bytes: i64,
    /// Total CPU time consumed in seconds.
    pub cpu_usage_seconds: f64,
    /// Number of processes in the cgroup.
    pub pid_count: i64,
    /// Total I/O bytes read (summed across all devices).
    pub io_read_bytes: i64,
    /// Total I/O bytes written (summed across all devices).
    pub io_write_bytes: i64,
}

#[cfg(all(test, target_os = "linux"))]
mod userns_tests {
    use super::*;

    #[test]
    fn userns_valid_without_conflicts() {
        let mut profile = Profile::default();
        assert!(profile.validate_userns().is_ok());
        profile.use_userns = true;
        assert!(profile.validate_userns().is_ok());
    }

    #[test]
    fn userns_rejects_netns_and_pidns_combinations() {
        let mut profile = Profile {
            use_userns: true,
            use_netns: true,
            ..Default::default()
        };
        assert!(profile.validate_userns().is_err());
        profile.use_netns = false;
        profile.use_pidns = true;
        assert!(profile.validate_userns().is_err());
        profile.use_pidns = false;
        assert!(profile.validate_userns().is_ok());
    }
}

#[cfg(test)]
mod scope_signals_tests {
    use super::*;

    #[test]
    fn effective_seccomp_profile_downgrades_for_listeners() {
        // The audit record and the wrapper env both derive from this:
        // allow_network_listeners needs AF_INET sockets, so the wrapper
        // enforces Baseline even when Strict was requested. Without the
        // shared derivation the two could diverge and the record would
        // misreport the enforced filter.
        let mut p = Profile {
            seccomp_profile: SeccompProfile::Strict,
            ..Default::default()
        };
        assert_eq!(p.effective_seccomp_profile(), SeccompProfile::Strict);
        p.allow_network_listeners = true;
        // The downgrade is Linux-only: only there does the wrapper
        // seccomp tier exist to downgrade (macOS confinement is
        // Seatbelt, not seccomp).
        #[cfg(target_os = "linux")]
        assert_eq!(p.effective_seccomp_profile(), SeccompProfile::Baseline);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(p.effective_seccomp_profile(), SeccompProfile::Strict);
        // Baseline passes through unchanged.
        p.seccomp_profile = SeccompProfile::Baseline;
        assert_eq!(p.effective_seccomp_profile(), SeccompProfile::Baseline);
    }

    #[test]
    fn scope_signals_derives_from_seccomp_profile() {
        let mut p = Profile::default();
        assert_eq!(p.seccomp_profile, SeccompProfile::Strict);
        assert!(p.effective_scope_signals(), "Strict default locks it on");

        p.seccomp_profile = SeccompProfile::Baseline;
        assert!(!p.effective_scope_signals(), "Baseline leaves it off");

        p.scope_signals = Some(true);
        assert!(p.effective_scope_signals(), "explicit Some(true) wins");

        p.scope_signals = Some(false);
        assert!(!p.effective_scope_signals(), "explicit Some(false) wins");
    }
}

#[cfg(test)]
mod pidns_coupling_tests {
    use super::*;

    #[test]
    fn no_pid_ns_is_exclusive_with_use_pidns() {
        let p = Profile {
            no_pid_ns: true,
            use_pidns: true,
            ..Default::default()
        };
        let err = p.validate_pidns().expect_err("combination must fail");
        assert!(err.to_string().contains("exclusive"), "unexpected: {err}");

        let ok = Profile {
            no_pid_ns: true,
            ..Default::default()
        };
        assert!(ok.validate_pidns().is_ok());
    }
}

#[cfg(test)]
mod bridge_port_tests {
    use super::*;

    #[test]
    fn bridge_port_matches_the_public_contract() {
        // Downstream consumers build proxy URLs against this value;
        // the accessor must never drift from the exported constant.
        assert_eq!(Profile::default().bridge_port(), crate::env::BRIDGE_PORT);
        assert_eq!(crate::env::BRIDGE_PORT, 18080);
    }
}
