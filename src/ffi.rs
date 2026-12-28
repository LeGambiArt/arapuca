//! C FFI layer for arapuca.
//!
//! Provides a C-compatible API using opaque types, null-checked pointers,
//! and thread-local error strings.
//!
//! # Safety Contract
//!
//! 1. All pointer params are null-checked before dereference.
//! 2. `_free()` functions use `Option::take()` — double-free is a safe no-op.
//! 3. Opaque types are `!Send` — callers must not share across threads.
//! 4. All `const char*` params are validated (null, UTF-8, length).
//! 5. `arapuca_last_error()` returns a thread-local pointer valid until
//!    the next arapuca call on the same thread.
//! 6. Strings returned by arapuca MUST be freed with `arapuca_free_string()`,
//!    NOT with `free()` — different allocators.

use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
#[cfg(unix)]
use std::os::unix::io::RawFd;
use std::path::PathBuf;

use crate::platform::Sandbox;
use crate::{Config, Profile};

/// Maximum length for string inputs via FFI (4 KiB).
const MAX_STRING_LEN: usize = 4096;

// ─── Thread-local error storage ─────────────────────────────────────

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn set_error(msg: &str) {
    LAST_ERROR.with(|e| {
        *e.borrow_mut() = CString::new(msg).ok();
    });
}

fn clear_error() {
    LAST_ERROR.with(|e| {
        *e.borrow_mut() = None;
    });
}

// ─── Opaque types ───────────────────────────────────────────────────

/// Opaque profile builder.
pub struct ArapucaProfile {
    inner: Option<Profile>,
}

/// Opaque sandbox handle (platform-specific, type-erased).
pub struct ArapucaSandbox {
    inner: Option<Box<dyn Sandbox>>,
}

/// Opaque launch config.
pub struct ArapucaConfig {
    inner: Option<Config>,
}

/// Opaque process handle.
pub struct ArapucaProcess {
    inner: Option<crate::Process>,
}

// ─── Non-opaque types ───────────────────────────────────────────────

/// Resource usage statistics from cgroups v2.
#[repr(C)]
pub struct ArapucaResourceUsage {
    pub memory_current_bytes: i64,
    pub memory_peak_bytes: i64,
    pub cpu_usage_seconds: f64,
    pub pid_count: i64,
    pub io_read_bytes: i64,
    pub io_write_bytes: i64,
}

// ─── Profile API ────────────────────────────────────────────────────

/// Create a new profile builder.
#[unsafe(no_mangle)]
pub extern "C" fn arapuca_profile_new() -> *mut ArapucaProfile {
    clear_error();
    Box::into_raw(Box::new(ArapucaProfile {
        inner: Some(Profile::default()),
    }))
}

/// Add a read-only path to the profile. Returns 0 on success, -1 on error.
///
/// # Safety
/// `profile` and `path` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_add_read_path(
    profile: *mut ArapucaProfile,
    path: *const c_char,
) -> i32 {
    clear_error();
    let Some(profile) = (unsafe { profile.as_mut() }) else {
        set_error("null profile pointer");
        return -1;
    };
    let Some(inner) = profile.inner.as_mut() else {
        set_error("profile already freed");
        return -1;
    };
    let path = match unsafe { validate_cstr(path) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return -1;
        }
    };
    inner.read_paths.push(PathBuf::from(path));
    0
}

/// Add a read-write path to the profile. Returns 0 on success, -1 on error.
///
/// # Safety
/// `profile` and `path` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_add_write_path(
    profile: *mut ArapucaProfile,
    path: *const c_char,
) -> i32 {
    clear_error();
    let Some(profile) = (unsafe { profile.as_mut() }) else {
        set_error("null profile pointer");
        return -1;
    };
    let Some(inner) = profile.inner.as_mut() else {
        set_error("profile already freed");
        return -1;
    };
    let path = match unsafe { validate_cstr(path) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return -1;
        }
    };
    inner.write_paths.push(PathBuf::from(path));
    0
}

/// Set memory limit in MB. Enforced via cgroups v2 `memory.max`
/// on Linux (through the launch path) and RSS polling on macOS.
/// Does NOT set RLIMIT_AS, which would break Go/JVM/.NET runtimes.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_memory_mb(profile: *mut ArapucaProfile, mb: u64) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.max_memory_mb = mb;
        }
    }
}

/// Set CPU percentage limit.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_cpu_pct(profile: *mut ArapucaProfile, pct: u32) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.max_cpu_pct = pct;
        }
    }
}

/// Set maximum PIDs. Enforced via cgroups v2 `pids.max` on Linux
/// (through the launch path). Does NOT set RLIMIT_NPROC, which is
/// a per-UID system-wide limit that breaks sandboxed workloads.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_max_pids(profile: *mut ArapucaProfile, pids: u32) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.max_pids = pids;
        }
    }
}

/// Set maximum file size in MB (RLIMIT_FSIZE).
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_max_file_size_mb(
    profile: *mut ArapucaProfile,
    mb: u64,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.max_file_size_mb = mb;
        }
    }
}

/// Set maximum open file descriptors (RLIMIT_NOFILE).
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_max_open_files(profile: *mut ArapucaProfile, n: u64) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.max_open_files = n;
        }
    }
}

/// Enable/disable exec permission for sandboxed processes.
///
/// When enabled, read paths gain the Landlock `Execute` access right,
/// allowing `execve` on any binary reachable through them. Write
/// paths also gain Execute (they receive full access). When disabled
/// (the default), only the target binary and the ELF interpreter are
/// executable.
///
/// Scripts that use a shebang (e.g. `#!/usr/bin/env python3`) require
/// `allow_exec = true` because the kernel's script interpreter
/// resolution needs Execute on the interpreter binary, not just the
/// script itself.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_allow_exec(
    profile: *mut ArapucaProfile,
    enabled: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.allow_exec = enabled;
        }
    }
}

/// Set cgroup enforcement policy.
///
/// When `best_effort` is true, the sandbox uses whatever cgroup
/// controllers are delegated and skips the rest with a warning.
/// When false (default), missing cgroup controllers cause a hard failure.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_cgroup_best_effort(
    profile: *mut ArapucaProfile,
    best_effort: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.cgroup_policy = if best_effort {
                crate::CgroupPolicy::BestEffort
            } else {
                crate::CgroupPolicy::Required
            };
        }
    }
}

/// Set a hard CPU-time cap in seconds via RLIMIT_CPU.
///
/// Kills the process with SIGXCPU after `seconds` of cumulative CPU
/// time. Independent of `max_cpu_pct` (proportional scheduling).
/// Set to 0 to disable (default).
///
/// Returns 0 on success, -1 when the value exceeds the accepted
/// maximum (30 days) — rejected here, at configuration time, instead
/// of failing later in the spawned child with an exit the caller
/// cannot attribute.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_cpu_timeout(
    profile: *mut ArapucaProfile,
    seconds: u64,
) -> i32 {
    if seconds > crate::profile::MAX_CPU_TIMEOUT_SECS {
        set_error(&format!(
            "cpu timeout {seconds}s exceeds maximum ({}s)",
            crate::profile::MAX_CPU_TIMEOUT_SECS
        ));
        return -1;
    }
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.cpu_timeout_secs = seconds;
        }
    }
    0
}

/// Enable/disable network namespace isolation.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_netns(profile: *mut ArapucaProfile, enabled: bool) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.use_netns = enabled;
        }
    }
}

/// Allow the sandboxed process to bind and accept TCP connections.
///
/// On macOS, Seatbelt cannot guarantee that listeners are confined to
/// loopback; enable only for trusted applications. On Linux, listeners are
/// confined to the isolated network namespace.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_network_listeners(
    profile: *mut ArapucaProfile,
    enabled: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.allow_network_listeners = enabled;
        }
    }
}

/// Set the seccomp profile for the sandboxed process.
///
/// `profile_str` must be a null-terminated string: `"strict"` (default)
/// or `"baseline"`. Strict blocks AF_INET/AF_INET6, memfd_create,
/// io_uring, and other advanced syscalls. Baseline blocks only
/// sandbox-escape syscalls and is designed for trusted-but-isolated
/// applications such as Claude Code that need full POSIX syscall
/// access. Returns 0 on success, -1 if the profile string is invalid.
///
/// # Safety
/// `profile` and `profile_str` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_seccomp(
    profile: *mut ArapucaProfile,
    profile_str: *const c_char,
) -> i32 {
    clear_error();
    let Some(profile) = (unsafe { profile.as_mut() }) else {
        set_error("null profile pointer");
        return -1;
    };
    let Some(inner) = profile.inner.as_mut() else {
        set_error("profile already freed");
        return -1;
    };
    let s = match unsafe { validate_cstr(profile_str) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return -1;
        }
    };
    match s.as_str() {
        "strict" => inner.seccomp_profile = crate::SeccompProfile::Strict,
        "baseline" => inner.seccomp_profile = crate::SeccompProfile::Baseline,
        _ => {
            set_error("invalid seccomp profile: expected \"strict\" or \"baseline\"");
            return -1;
        }
    }
    0
}

/// Enable or disable PID namespace isolation.
///
/// When enabled, the sandboxed process runs in an isolated PID
/// namespace where it cannot see or signal host processes.
/// Requires a user namespace (provided by netns or added
/// automatically).
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_pidns(profile: *mut ArapucaProfile, enabled: bool) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.use_pidns = enabled;
        }
    }
}

/// Enable/disable an empty user namespace for the sandboxed process.
///
/// An isolation-hardening layer, not an enforcement mechanism: the
/// target is capless (mapping a non-root uid clears the namespace
/// capabilities across exec) and the host network stays shared.
/// Linux only, and exclusive with the network-namespace modes
/// (netns, allowed hosts, network listeners, proxy socket) and with
/// PID namespaces — the launch fails validation on a combination.
/// No effect on non-Linux platforms.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_userns(profile: *mut ArapucaProfile, enabled: bool) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.use_userns = enabled;
        }
    }
}

/// Enable/disable Windows LPAC (Less Privileged AppContainer).
///
/// Off by default. AppContainer confinement is always engaged on
/// Windows regardless of this setting; LPAC additionally strips the
/// implicit "ALL APPLICATION PACKAGES" SID, which most non-Microsoft-
/// signed binaries depend on for registry/DLL access and will fail to
/// launch without. No effect on non-Windows platforms.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_lpac(profile: *mut ArapucaProfile, enabled: bool) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.lpac = enabled;
        }
    }
}

/// Enable DNS query capture inside the network namespace.
///
/// When enabled alongside netns, the bridge child intercepts DNS
/// queries and emits `NetworkBlocked` audit events. Requires the
/// `serde` feature and the wrapper binary with filesystem paths.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_dns_capture(
    profile: *mut ArapucaProfile,
    enabled: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.dns_capture = enabled;
        }
    }
}

/// Set micro-VM isolation on a profile with a distro image source.
///
/// Records Isolation::MicroVm on the profile. NOTE: the C launch
/// path dispatches through the platform backend, which refuses
/// MicroVm-tagged profiles rather than silently running a process
/// sandbox — use the `arapuca vm run` CLI subcommand or the library
/// API for VM launches. The field still participates in validation
/// (an explicitly requested unix-socket deny policy on a MicroVm
/// profile fails instead of silently dropping). Requires the
/// `microvm` feature.
///
/// # Safety
/// `profile` and `distro`/`version` must be valid pointers.
#[cfg(feature = "microvm")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_isolation_microvm(
    profile: *mut ArapucaProfile,
    distro: *const c_char,
    version: *const c_char,
    cpus: u32,
    mem_mb: u32,
) -> i32 {
    clear_error();
    let Some(profile) = (unsafe { profile.as_mut() }) else {
        set_error("null profile pointer");
        return -1;
    };
    let Some(inner) = profile.inner.as_mut() else {
        set_error("profile already freed");
        return -1;
    };
    let distro = match unsafe { validate_cstr(distro) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return -1;
        }
    };
    let version = match unsafe { validate_cstr(version) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return -1;
        }
    };
    if cpus == 0 || mem_mb == 0 {
        set_error("cpus and mem_mb must be non-zero");
        return -1;
    }
    inner.isolation = crate::Isolation::MicroVm(crate::MicroVmConfig {
        image: crate::ImageSource::Distro {
            name: distro,
            version,
        },
        cpus,
        mem_mb,
        write_files: vec![],
    });
    0
}

/// Set micro-VM isolation on a profile with an explicit image path.
///
/// # Safety
/// `profile` and `image_path` must be valid pointers.
#[cfg(feature = "microvm")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_isolation_microvm_path(
    profile: *mut ArapucaProfile,
    image_path: *const c_char,
    cpus: u32,
    mem_mb: u32,
) -> i32 {
    clear_error();
    let Some(profile) = (unsafe { profile.as_mut() }) else {
        set_error("null profile pointer");
        return -1;
    };
    let Some(inner) = profile.inner.as_mut() else {
        set_error("profile already freed");
        return -1;
    };
    let path = match unsafe { validate_cstr(image_path) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return -1;
        }
    };
    if cpus == 0 || mem_mb == 0 {
        set_error("cpus and mem_mb must be non-zero");
        return -1;
    }
    inner.isolation = crate::Isolation::MicroVm(crate::MicroVmConfig {
        image: crate::ImageSource::Path(PathBuf::from(path)),
        cpus,
        mem_mb,
        write_files: vec![],
    });
    0
}

/// Free a profile. Safe to call with NULL.
///
/// # Safety
/// `profile` must be NULL or a valid pointer from `arapuca_profile_new()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_free(profile: *mut ArapucaProfile) {
    if !profile.is_null() {
        let mut p = unsafe { Box::from_raw(profile) };
        p.inner.take();
    }
}

// ─── Sandbox API ────────────────────────────────────────────────────

/// Create a new sandbox for the current platform.
///
/// Returns NULL on error (check `arapuca_last_error()`).
#[unsafe(no_mangle)]
pub extern "C" fn arapuca_sandbox_new() -> *mut ArapucaSandbox {
    clear_error();
    match crate::platform::new_boxed() {
        Ok(sb) => Box::into_raw(Box::new(ArapucaSandbox { inner: Some(sb) })),
        Err(e) => {
            set_error(&format!("{e}"));
            std::ptr::null_mut()
        }
    }
}

/// Check whether cgroups v2 resource limits are available.
///
/// # Safety
/// `sb` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_sandbox_cgroups_available(sb: *const ArapucaSandbox) -> bool {
    let Some(sb) = (unsafe { sb.as_ref() }) else {
        return false;
    };
    sb.inner.as_ref().is_some_and(|s| s.cgroups_available())
}

/// Free a sandbox handle. Safe to call with NULL.
///
/// # Safety
/// `sb` must be NULL or a valid pointer from `arapuca_sandbox_new()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_sandbox_free(sb: *mut ArapucaSandbox) {
    if !sb.is_null() {
        let mut s = unsafe { Box::from_raw(sb) };
        s.inner.take();
    }
}

// ─── Config API ─────────────────────────────────────────────────────

/// Create a new launch config.
#[unsafe(no_mangle)]
pub extern "C" fn arapuca_config_new() -> *mut ArapucaConfig {
    clear_error();
    Box::into_raw(Box::new(ArapucaConfig {
        inner: Some(Config {
            profile: Profile::default(),
            socket_dir: PathBuf::new(),
            task_id: String::new(),
            phase: String::new(),
            work_dir: None,
            #[cfg(unix)]
            stdin: None,
            #[cfg(unix)]
            stdout: None,
            #[cfg(unix)]
            stderr: None,
            #[cfg(unix)]
            extra_fds: Vec::new(),
            #[cfg(unix)]
            tty: false,
            network_proxy_socket: None,
            #[cfg(target_os = "linux")]
            allowed_hosts: Vec::new(),
            env: Vec::new(),
            audit_sink: None,
            audit_verbosity: crate::audit::AuditVerbosity::Standard,
            audit_principal: None,
            audit_correlation_id: None,
        }),
    }))
}

/// Accept zero confinement on platforms without OS-level sandboxing.
/// By default arapuca_launch REFUSES to run on such platforms (the
/// target would execute with no isolation while audits claim a
/// sandbox); set `allow = true` only when that trade-off is
/// explicitly accepted. The flag rides on the config's profile, which
/// the backend also checks, so it cannot be lost between the C
/// wrapper and the library launch path. On Linux, macOS, and Windows
/// this is a no-op.
///
/// # Safety
/// `config` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_set_allow_unsupported_platform(
    config: *mut ArapucaConfig,
    allow: bool,
) {
    if let Some(config) = unsafe { config.as_mut() }
        && let Some(inner) = config.inner.as_mut()
    {
        inner.profile.allow_unsupported_platform = allow;
    }
}

/// Set the profile on a config (clones the profile).
///
/// # Safety
/// Both pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_set_profile(
    cfg: *mut ArapucaConfig,
    profile: *const ArapucaProfile,
) -> i32 {
    clear_error();
    let (Some(cfg), Some(profile)) = (unsafe { cfg.as_mut() }, unsafe { profile.as_ref() }) else {
        set_error("null pointer");
        return -1;
    };
    let (Some(cfg_inner), Some(profile_inner)) = (cfg.inner.as_mut(), profile.inner.as_ref())
    else {
        set_error("already freed");
        return -1;
    };
    cfg_inner.profile = profile_inner.clone();
    0
}

/// Set the task ID on a config.
///
/// # Safety
/// Both pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_set_task_id(
    cfg: *mut ArapucaConfig,
    task_id: *const c_char,
) -> i32 {
    unsafe { set_config_string(cfg, task_id, |c, s| c.task_id = s) }
}

/// Set the phase on a config.
///
/// # Safety
/// Both pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_set_phase(
    cfg: *mut ArapucaConfig,
    phase: *const c_char,
) -> i32 {
    unsafe { set_config_string(cfg, phase, |c, s| c.phase = s) }
}

/// Set the socket directory on a config.
///
/// # Safety
/// Both pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_set_socket_dir(
    cfg: *mut ArapucaConfig,
    dir: *const c_char,
) -> i32 {
    unsafe { set_config_string(cfg, dir, |c, s| c.socket_dir = PathBuf::from(s)) }
}

/// Set the working directory on a config.
///
/// # Safety
/// Both pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_set_work_dir(
    cfg: *mut ArapucaConfig,
    dir: *const c_char,
) -> i32 {
    unsafe { set_config_string(cfg, dir, |c, s| c.work_dir = Some(PathBuf::from(s))) }
}

/// Helper to set an FD field on a config with validation.
///
/// FDs 0, 1, 2 are valid — `F_DUPFD_CLOEXEC` creates a new FD without
/// disturbing the parent's original stdio descriptors.
#[cfg(unix)]
fn set_config_fd(cfg: *mut ArapucaConfig, fd: i32, setter: impl FnOnce(&mut Config, i32)) -> i32 {
    clear_error();
    let Some(cfg) = (unsafe { cfg.as_mut() }) else {
        set_error("null config pointer");
        return -1;
    };
    let Some(inner) = cfg.inner.as_mut() else {
        set_error("config already freed");
        return -1;
    };
    if fd < 0 {
        set_error("invalid fd: must be >= 0");
        return -1;
    }
    setter(inner, fd);
    0
}

/// Set stdin FD on a config. Returns 0 on success, -1 on error.
///
/// # Safety
/// `cfg` must be a valid pointer.
#[cfg(unix)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_set_stdin_fd(cfg: *mut ArapucaConfig, fd: i32) -> i32 {
    set_config_fd(cfg, fd, |c, fd| c.stdin = Some(fd))
}

/// Set stdout FD on a config. Returns 0 on success, -1 on error.
///
/// # Safety
/// `cfg` must be a valid pointer.
#[cfg(unix)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_set_stdout_fd(cfg: *mut ArapucaConfig, fd: i32) -> i32 {
    set_config_fd(cfg, fd, |c, fd| c.stdout = Some(fd))
}

/// Set stderr FD on a config. Returns 0 on success, -1 on error.
///
/// # Safety
/// `cfg` must be a valid pointer.
#[cfg(unix)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_set_stderr_fd(cfg: *mut ArapucaConfig, fd: i32) -> i32 {
    set_config_fd(cfg, fd, |c, fd| c.stderr = Some(fd))
}

/// Allocate a PTY pair for the subprocess and attach the slave as its
/// controlling terminal. Incompatible with stdin/stdout/stderr
/// redirection: a config combining both fails validation at launch.
/// Unix only.
///
/// # Safety
/// `cfg` must be a valid pointer.
#[cfg(unix)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_set_tty(cfg: *mut ArapucaConfig, enabled: bool) {
    if let Some(cfg) = unsafe { cfg.as_mut() } {
        if let Some(inner) = cfg.inner.as_mut() {
            inner.tty = enabled;
        }
    }
}

/// Set network proxy socket path on a config.
///
/// # Safety
/// Both pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_set_network_proxy(
    cfg: *mut ArapucaConfig,
    path: *const c_char,
) -> i32 {
    unsafe {
        set_config_string(cfg, path, |c, s| {
            c.network_proxy_socket = Some(PathBuf::from(s));
        })
    }
}

/// Add an allowed outbound host:port for the CONNECT proxy. Linux only.
///
/// When at least one allowed host is configured, `arapuca_sandbox_launch()`
/// automatically forks a CONNECT proxy (equivalent to `--allow-host` in the
/// CLI) and enables network namespace isolation.
///
/// `host` must be a valid ASCII hostname or domain suffix (leading `.` for
/// wildcard suffix matching, e.g. `.googleapis.com`). `port` must be 1-65535.
///
/// Returns 0 on success, -1 on error (call `arapuca_last_error()` for details).
///
/// # Safety
/// `cfg` must be a valid pointer from `arapuca_config_new()`. `host` must be
/// a valid null-terminated UTF-8 C string.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_add_allowed_host(
    cfg: *mut ArapucaConfig,
    host: *const c_char,
    port: u16,
) -> i32 {
    clear_error();
    let Some(cfg) = (unsafe { cfg.as_mut() }) else {
        set_error("null config pointer");
        return -1;
    };
    let Some(inner) = cfg.inner.as_mut() else {
        set_error("config already freed");
        return -1;
    };
    let host_str = match unsafe { validate_cstr(host) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return -1;
        }
    };
    if port == 0 {
        set_error("allowed host port must be 1-65535");
        return -1;
    }
    let host = host_str.to_ascii_lowercase();
    if let Err(e) = crate::bridge::validate_hostname(&host) {
        set_error(&e);
        return -1;
    }
    inner
        .allowed_hosts
        .push(crate::bridge::AllowedHost::new(host, port));
    0
}

/// Add a caller-supplied environment variable to the config.
///
/// Both key and value are validated (UTF-8, max 4096 bytes each).
/// Dangerous env vars (ARAPUCA_*, LD_*, etc.) are filtered at
/// launch time by the platform launcher, not here.
///
/// # Safety
/// All pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_add_env(
    cfg: *mut ArapucaConfig,
    key: *const c_char,
    value: *const c_char,
) -> i32 {
    clear_error();
    let Some(cfg) = (unsafe { cfg.as_mut() }) else {
        set_error("null config pointer");
        return -1;
    };
    let Some(inner) = cfg.inner.as_mut() else {
        set_error("config already freed");
        return -1;
    };
    let k = match unsafe { validate_cstr(key) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return -1;
        }
    };
    let v = match unsafe { validate_cstr(value) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return -1;
        }
    };
    inner.env.push((k, v));
    0
}

/// Add environment variables from an already-open file descriptor.
/// Unix only.
///
/// Reads `fd` at call time, to EOF, as newline-separated `KEY=VALUE`
/// entries (see `--env-file` in the man page for the format and
/// limits). The descriptor is duplicated before reading, so the
/// caller keeps ownership of `fd`.
///
/// Unlike the CLI `--env-file`, this does NOT reject dangerous or
/// sandbox-managed keys itself — it follows
/// [`arapuca_config_add_env`] semantics: entries are stored as given
/// and the platform launcher's `filter_caller_env` drops dangerous
/// names at launch time.
///
/// Later entries win on key collision, both within the file and
/// against entries added earlier via `arapuca_config_add_env` or a
/// previous `arapuca_config_add_env_file`. On any error the config
/// is left unchanged. At most 1024 entries in the merged caller
/// environment. An empty file is a no-op. Error messages name the
/// descriptor and line number, never the offending line.
///
/// Returns 0 on success, -1 on error (call `arapuca_last_error()`).
///
/// # Safety
/// `cfg` must be a valid pointer. `fd` must be a valid descriptor
/// number; the fd itself is duplicated, never closed.
#[cfg(unix)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_add_env_file(cfg: *mut ArapucaConfig, fd: i32) -> i32 {
    clear_error();
    let Some(cfg) = (unsafe { cfg.as_mut() }) else {
        set_error("null config pointer");
        return -1;
    };
    let Some(inner) = cfg.inner.as_mut() else {
        set_error("config already freed");
        return -1;
    };
    if fd < 0 {
        set_error("invalid fd: must be >= 0");
        return -1;
    }
    let entries = match crate::env::read_env_file(fd) {
        Ok(entries) => entries,
        Err(e) => {
            set_error(&e.to_string());
            return -1;
        }
    };
    if entries.is_empty() {
        // Empty file: no-op, even if the config already holds enough
        // entries to trip the merged cap.
        return 0;
    }
    // Atomic merge: fully build and validate the merged vec before
    // touching `inner.env`, so any error leaves the config unchanged.
    // Later entries win, both within the file and against keys
    // already in the config.
    let file_entries =
        crate::env::dedupe_env_last_wins(entries.into_iter().map(|e| (e.key, e.value)).collect());
    let new_keys: std::collections::HashSet<&str> =
        file_entries.iter().map(|(k, _)| k.as_str()).collect();
    let mut merged = inner.env.clone();
    merged.retain(|(k, _)| !new_keys.contains(k.as_str()));
    merged.extend(file_entries);
    if merged.len() > crate::env::MAX_ENV_FILE_ENTRIES {
        set_error(&format!(
            "merged environment exceeds the {} entry limit",
            crate::env::MAX_ENV_FILE_ENTRIES
        ));
        return -1;
    }
    inner.env = merged;
    0
}

/// Callback type for receiving audit events as JSON.
///
/// # Safety contract
///
/// - `event_json` is valid only for the duration of the callback. The
///   callback must copy the data if it needs to retain it.
/// - `user_data` must remain valid until `arapuca_process_cleanup()`
///   returns. Passing stack or freed heap memory is undefined behavior.
/// - The callback may be invoked from any thread. The callback and
///   `user_data` must be safe for concurrent access.
/// - The callback must return normally. `longjmp`, C++ exceptions, and
///   Go panics in cgo callbacks are undefined behavior.
/// - The callback must not call any arapuca function (no reentrancy).
#[cfg(feature = "serde")]
pub type ArapucaAuditCallback = unsafe extern "C" fn(
    event_json: *const c_char,
    event_json_len: usize,
    user_data: *mut std::ffi::c_void,
);

#[cfg(feature = "serde")]
struct FfiAuditSink {
    callback: ArapucaAuditCallback,
    user_data: *mut std::ffi::c_void,
}

// SAFETY: The FFI contract documented above requires user_data to be
// thread-safe and to outlive the sandbox lifecycle. Non-local control
// flow from within the callback is documented as UB.
#[cfg(feature = "serde")]
unsafe impl Send for FfiAuditSink {}
#[cfg(feature = "serde")]
unsafe impl Sync for FfiAuditSink {}

#[cfg(feature = "serde")]
impl crate::audit::AuditSink for FfiAuditSink {
    fn emit(&self, event: crate::audit::AuditEvent) {
        let json = serde_json::to_string(&event)
            .unwrap_or_else(|_| r#"{"error":"audit event serialization failed"}"#.into());
        let cstr = match CString::new(json) {
            Ok(s) => s,
            // serde_json escapes control characters, so a raw NUL here
            // is not expected; if it ever happens, fall back to a marker
            // event rather than dropping the emit silently — the
            // consumer learns an event was lost and why.
            Err(_) => {
                set_error("audit event contained an interior null byte");
                CString::new(r#"{"error":"audit event contained interior null byte"}"#)
                    .expect("static string")
            }
        };
        let ptr = cstr.as_ptr();
        let len = cstr.as_bytes().len();
        unsafe { (self.callback)(ptr, len, self.user_data) };
    }
}

/// Set an audit callback on a config. Requires the `serde` feature.
///
/// The callback receives JSON-serialized audit events during the
/// sandbox lifecycle. See `ArapucaAuditCallback` for the safety
/// contract.
///
/// A NULL `cb` is rejected with an error — there is no "clear the
/// callback" path; build a fresh config instead.
///
/// Returns 0 on success, -1 on error.
///
/// # Safety
/// `cfg` must be a valid pointer. `cb` must be a valid function
/// pointer or NULL (NULL is rejected, not called). `user_data` must
/// remain valid until `arapuca_process_cleanup()`.
#[cfg(feature = "serde")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_set_audit_callback(
    cfg: *mut ArapucaConfig,
    cb: ArapucaAuditCallback,
    user_data: *mut std::ffi::c_void,
) -> i32 {
    clear_error();
    let Some(cfg) = (unsafe { cfg.as_mut() }) else {
        set_error("null config pointer");
        return -1;
    };
    let Some(inner) = cfg.inner.as_mut() else {
        set_error("config already freed");
        return -1;
    };
    // A plain function pointer in the ABI instead of Option<fn>:
    // cbindgen cannot express Rust's niche optimization, so an
    // Option<fn> parameter becomes an opaque struct in the header
    // that no C consumer can construct. Casting to usize only
    // compares the pointer; a null fn pointer is never called.
    if cb as usize == 0 {
        set_error("null callback pointer");
        return -1;
    }
    let sink = FfiAuditSink {
        callback: cb,
        user_data,
    };
    inner.audit_sink = Some(std::sync::Arc::new(sink));
    0
}

/// Free a config. Safe to call with NULL.
///
/// # Safety
/// `cfg` must be NULL or a valid pointer from `arapuca_config_new()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_config_free(cfg: *mut ArapucaConfig) {
    if !cfg.is_null() {
        let mut c = unsafe { Box::from_raw(cfg) };
        c.inner.take();
    }
}

// ─── Launch + Process API ───────────────────────────────────────────

/// Launch a sandboxed subprocess.
///
/// # Threading contract
///
/// Safe to call from a multithreaded process (a Go runtime, a tokio
/// or Java FFI pool). Every child the launch chain creates either
/// execs a fresh image before doing any non-trivial work: the
/// supervisor's wrapper fork uses pre-built exec arrays, and the
/// bridge and connect-proxy children exec into internal roles. The
/// rest perform only allocation-free raw syscalls before their own
/// exec or exit.
///
/// The CALLING THREAD must outlive the returned process: the
/// children carry PR_SET_PDEATHSIG bound to the calling thread, and
/// the kernel delivers that signal when the forking THREAD exits,
/// not the process. A launcher thread that retires mid-run (tokio
/// retires blocking-pool threads after ten seconds idle; Java pools
/// give no persistence guarantee) silently SIGKILLs the whole
/// sandbox chain. Call from a long-lived thread or the main thread,
/// and keep the handle alive.
///
/// Known residuals, all availability-shaped unless stated:
///
/// - Selfexec-shaped launches in a consumer whose ELF constructors
///   spawned threads still fork allocating PID-namespace children
///   inside the wrapper.
/// - Microvm builds: the microvm child allocates between its fork
///   and the VM start call.
/// - `allowed_hosts` requires an install of the arapuca binary (or
///   selfexec mode); without one the launch is refused.
/// - The exec'd bridge and connect-proxy children re-run the
///   consumer's ELF constructors before the role runner takes over;
///   the `ARAPUCA_INTERNAL_*` sentinels are visible to those
///   constructors. In the CLI shape that pre-role stretch is loader
///   startup only. In the SELFEXEC SHAPE the constructor-spawned
///   threads are alive when the exec'd images apply their Landlock
///   rulesets and seccomp filters. In the internal helper roles
///   (bridge, connect proxy, unotify supervisor) the seccomp filter
///   is installed with TSYNC and covers them; the wrapper role
///   installs the target's filter on the CALLING THREAD only, so its
///   constructor threads stay outside seccomp until the target
///   execve (threads do not survive exec). The Landlock ruleset
///   binds the calling thread only in every image (the kernel
///   applies a Landlock ruleset to the calling task's credentials;
///   no thread-synchronization mechanism exists for it), so those
///   threads keep their unrestricted filesystem credentials for the
///   lifetime of the image they run in. The readiness budget
///   (`ARAPUCA_READINESS_TIMEOUT_MS`, five seconds by default and as
///   the floor; the launcher forwards it into the wrapper
///   environment) bounds only the parent's wait, and only up to the
///   readiness byte: it does not confine anything. Embedders whose
///   constructors spawn threads get full role confinement only for
///   the role's own threads. Under selfexec the roles also rely on
///   the trampoline dispatch running before the consumer's runtime
///   starts; a consumer whose constructors break that ordering is
///   unsupported.
/// - A lock the calling process holds at a fork instant does not
///   delay the children: they never acquire it, because they never
///   allocate between the fork and their exec.
///
/// Returns NULL on error (check `arapuca_last_error()`).
///
/// # Safety
/// All pointers must be valid. `args` must have `args_count` entries.
/// `extra_fds` must have `extra_fds_count` entries (or be NULL if 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_launch(
    sb: *mut ArapucaSandbox,
    cfg: *const ArapucaConfig,
    cmd: *const c_char,
    args: *const *const c_char,
    args_count: usize,
    extra_fds: *const i32,
    extra_fds_count: usize,
) -> *mut ArapucaProcess {
    clear_error();

    // Validate sandbox.
    let Some(sb) = (unsafe { sb.as_mut() }) else {
        set_error("null sandbox pointer");
        return std::ptr::null_mut();
    };
    let Some(sandbox) = sb.inner.as_ref() else {
        set_error("sandbox already freed");
        return std::ptr::null_mut();
    };

    // Validate config.
    let Some(cfg) = (unsafe { cfg.as_ref() }) else {
        set_error("null config pointer");
        return std::ptr::null_mut();
    };
    let Some(config) = cfg.inner.as_ref() else {
        set_error("config already freed");
        return std::ptr::null_mut();
    };

    // Fail closed on platforms with no OS-level confinement: the
    // target would run completely unisolated while the audit stream
    // reports a sandbox. Operators who accept that can opt in via
    // arapuca_config_set_allow_unsupported_platform.
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        if let Err(e) = sandbox.available()
            && !config.profile.allow_unsupported_platform
        {
            set_error(&format!(
                "{e}; refusing to launch without confinement \
                 (opt in with arapuca_config_set_allow_unsupported_platform)"
            ));
            return std::ptr::null_mut();
        }
    }

    // Validate command.
    let cmd_str = match unsafe { validate_cstr(cmd) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return std::ptr::null_mut();
        }
    };

    // Parse args array.
    let mut arg_strings = Vec::with_capacity(args_count);
    if args_count > 0 {
        if args.is_null() {
            set_error("null args pointer with non-zero count");
            return std::ptr::null_mut();
        }
        for i in 0..args_count {
            let arg_ptr = unsafe { *args.add(i) };
            match unsafe { validate_cstr(arg_ptr) } {
                Ok(s) => arg_strings.push(s),
                Err(msg) => {
                    set_error(&format!("arg[{i}]: {msg}"));
                    return std::ptr::null_mut();
                }
            }
        }
    }
    let arg_refs: Vec<&str> = arg_strings.iter().map(|s| s.as_str()).collect();

    // Clone config and add extra FDs (Unix) or handles (Windows, future).
    let launch_config = {
        #[allow(unused_mut)]
        let mut cfg = config.clone();
        #[cfg(unix)]
        if extra_fds_count > 0 && !extra_fds.is_null() {
            for i in 0..extra_fds_count {
                cfg.extra_fds.push(unsafe { *extra_fds.add(i) } as RawFd);
            }
        }
        let _ = (extra_fds, extra_fds_count);
        cfg
    };

    // Launch.
    match sandbox.launch(&launch_config, &cmd_str, &arg_refs) {
        Ok(proc) => Box::into_raw(Box::new(ArapucaProcess { inner: Some(proc) })),
        Err(e) => {
            set_error(&format!("{e}"));
            std::ptr::null_mut()
        }
    }
}

/// Get the PID of a sandboxed process.
///
/// # Safety
/// `proc` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_process_pid(proc_: *const ArapucaProcess) -> u32 {
    let Some(proc_) = (unsafe { proc_.as_ref() }) else {
        return 0;
    };
    proc_.inner.as_ref().map_or(0, |p| p.pid())
}

/// Send a signal to a sandboxed process.
///
/// On Linux 5.3+, uses pidfd_send_signal for race-free delivery.
/// Falls back to kill() on older kernels or non-Linux platforms.
///
/// Returns 0 on success, -1 on error (check `arapuca_last_error()`).
///
/// # Safety
/// `proc` must be a valid pointer.
#[cfg(unix)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_process_signal(proc_: *const ArapucaProcess, signal: i32) -> i32 {
    clear_error();
    let Some(proc_) = (unsafe { proc_.as_ref() }) else {
        set_error("null process pointer");
        return -1;
    };
    let Some(process) = proc_.inner.as_ref() else {
        set_error("process already cleaned up");
        return -1;
    };
    match process.signal(signal) {
        Ok(()) => 0,
        Err(e) => {
            set_error(&e.to_string());
            -1
        }
    }
}

/// Wait for a sandboxed process to exit.
///
/// Returns:
/// - `>= 0`: exit code
/// - `< -1`: killed by signal (value = -signal_number)
/// - `-1`: error (check `arapuca_last_error()`)
///
/// # Safety
/// `proc` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_process_wait(proc_: *mut ArapucaProcess) -> i32 {
    clear_error();
    let Some(proc_) = (unsafe { proc_.as_mut() }) else {
        set_error("null process pointer");
        return -1;
    };
    let Some(process) = proc_.inner.as_mut() else {
        set_error("process already cleaned up");
        return -1;
    };

    match process.wait() {
        Ok(status) => {
            if let Some(code) = status.code() {
                return code;
            }
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                if let Some(sig) = status.signal() {
                    return -sig;
                }
            }
            -1
        }
        Err(e) => {
            set_error(&format!("{e}"));
            -1
        }
    }
}

/// Read resource usage from the process's cgroup.
///
/// Must be called before `arapuca_process_cleanup()`.
/// Returns 0 on success, -1 on error.
///
/// # Safety
/// Both pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_process_resource_stats(
    proc_: *const ArapucaProcess,
    out: *mut ArapucaResourceUsage,
) -> i32 {
    clear_error();
    let Some(proc_) = (unsafe { proc_.as_ref() }) else {
        set_error("process pointer is null");
        return -1;
    };
    let Some(out) = (unsafe { out.as_mut() }) else {
        set_error("output pointer is null");
        return -1;
    };
    let Some(process) = proc_.inner.as_ref() else {
        set_error("process has already been freed");
        return -1;
    };

    let stats = process.resource_stats();
    out.memory_current_bytes = stats.memory_current_bytes;
    out.memory_peak_bytes = stats.memory_peak_bytes;
    out.cpu_usage_seconds = stats.cpu_usage_seconds;
    out.pid_count = stats.pid_count;
    out.io_read_bytes = stats.io_read_bytes;
    out.io_write_bytes = stats.io_write_bytes;
    0
}

/// Read OOM kill count from the process's cgroup.
///
/// Must be called before `arapuca_process_cleanup()`.
///
/// # Safety
/// `proc` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_process_oom_count(proc_: *const ArapucaProcess) -> u32 {
    clear_error();
    let Some(proc_) = (unsafe { proc_.as_ref() }) else {
        set_error("process pointer is null");
        return 0;
    };
    let Some(process) = proc_.inner.as_ref() else {
        set_error("process has already been freed");
        return 0;
    };
    process.oom_count()
}

/// Clean up the sandbox temp directory, cgroup, and free the process handle.
/// Safe to call with NULL.
///
/// Must only be called after `arapuca_process_wait()` returns.
/// The pointer is invalid after this call.
///
/// # Safety
/// `proc` must be NULL or a valid pointer from `arapuca_launch()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_process_cleanup(proc_: *mut ArapucaProcess) {
    if !proc_.is_null() {
        let mut p = unsafe { Box::from_raw(proc_) };
        if let Some(process) = p.inner.take() {
            process.cleanup();
        }
    }
}

// ─── Apply API ──────────────────────────────────────────────────────

/// Enable Unix socket denial (Linux x86_64/aarch64 process isolation only).
/// Unsupported enabled requests fail at launch/application.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_deny_unix_sockets(
    profile: *mut ArapucaProfile,
    enabled: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.deny_unix_sockets = enabled;
        }
    }
}

/// Opt out of the PID namespace a network-namespace launch implies
/// (inside one, signals only reach same-namespace processes).
/// Exclusive with an explicit `arapuca_profile_set_pidns(true)`:
/// the launch fails validation on the combination.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_no_pid_ns(
    profile: *mut ArapucaProfile,
    enabled: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.no_pid_ns = enabled;
        }
    }
}

/// Isolate SysV IPC in a new IPC namespace. Calling this overrides
/// the derived default (isolated whenever the user-namespace launch
/// machinery is active); not calling it keeps the default.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_use_ipcns(
    profile: *mut ArapucaProfile,
    enabled: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.use_ipcns = Some(enabled);
        }
    }
}

/// Restrict socket creation to an allowlist of domains (AF_UNIX,
/// AF_NETLINK, plus AF_INET/AF_INET6 under Baseline). Calling this
/// overrides the derived default (on with the Strict seccomp
/// profile); not calling it keeps the default.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_restrict_socket_domains(
    profile: *mut ArapucaProfile,
    enabled: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.restrict_socket_domains = Some(enabled);
        }
    }
}

/// Deny filesystem-metadata mutation (chmod/chown/xattr/truncate
/// class, including chattr ioctls) with seccomp EPERM. Calling this overrides the
/// derived default (on with the Strict seccomp profile); not
/// calling it keeps the default.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_deny_fs_metadata(
    profile: *mut ArapucaProfile,
    enabled: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.deny_fs_metadata = Some(enabled);
        }
    }
}

/// Set Landlock signal scoping explicitly (Linux, kernel ABI 6+):
/// the sandboxed process cannot send signals to processes outside
/// its Landlock domain. Calling this overrides the derived default
/// (on with the Strict seccomp profile); not calling it keeps the
/// default. Kernels below ABI 6 skip the scope with an audit event.
/// No effect on non-Linux platforms.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_scope_signals(
    profile: *mut ArapucaProfile,
    enabled: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.scope_signals = Some(enabled);
        }
    }
}

/// Deny connects to the same-user session sockets: the session bus
/// (XDG_RUNTIME_DIR/bus) and `systemd --user` private socket. Without
/// this, a sandboxed process can start user units that run outside
/// every sandbox layer.
///
/// CLI parity: with the policy left at the platform default, setting
/// this flag resolves to an explicitly requested full-deny policy
/// (fail-closed where the backend cannot enforce it), exactly like
/// --deny-user-session-sockets on the CLI. Under an explicitly set
/// AllowAll the flag fails validation rather than silently skipping
/// the denial; under the explicit middle ground
/// (unix_socket_connect_policy = DenyPrivileged) it is valid and
/// re-adds the session roots. Setting the flag back to false does
/// not demote an already-explicit policy. Linux x86_64/aarch64
/// process isolation only.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_deny_user_session_sockets(
    profile: *mut ArapucaProfile,
    enabled: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            // CLI parity: --deny-user-session-sockets is an explicit
            // full-deny request (fail-closed where the backend cannot
            // enforce it). An explicitly set AllowAll or middle-ground
            // policy is left alone — the flag then fails validation
            // rather than silently overriding the operator's choice.
            if enabled
                && inner.unix_socket_connect_policy
                    == crate::profile::UnixSocketConnectPolicy::Default
            {
                inner.unix_socket_connect_policy =
                    crate::profile::UnixSocketConnectPolicy::DenySession;
            }
            inner.deny_user_session_sockets = enabled;
        }
    }
}

/// Set the Unix socket connect policy (Linux process isolation only).
/// Pass `enabled = true` for `DenySession` — an explicitly requested
/// policy that denies connects to privileged daemon sockets AND the
/// same-user session daemons (user bus, systemd --user) via the
/// unotify connect broker, failing closed wherever it cannot be
/// enforced — or `false` for `AllowAll` (the legacy opt-out; the
/// platform default cannot be restored through this setter).
/// Unsupported `true` requests fail at launch/application.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_unix_socket_connect_policy(
    profile: *mut ArapucaProfile,
    enabled: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.unix_socket_connect_policy = if enabled {
                crate::profile::UnixSocketConnectPolicy::DenySession
            } else {
                crate::profile::UnixSocketConnectPolicy::AllowAll
            };
        }
    }
}

/// Keep the same-user session daemons reachable while still denying
/// the privileged daemon sockets — the C equivalent of the CLI's
/// `--allow-user-session-sockets` middle ground.
///
/// `enabled = true` resolves the policy to `DenyPrivileged` (whether
/// it was the platform default or an explicitly requested
/// `DenySession`), so the privileged roots stay denied and the
/// session roots are left out. It is mutually exclusive with
/// `arapuca_profile_set_deny_user_session_sockets(..., true)` and
/// with `arapuca_profile_set_unix_socket_connect_policy(p, false)`
/// (AllowAll): those combinations fail validation, matching the CLI
/// flag-interplay rules. `enabled = false` clears the middle-ground
/// request; it does not restore a previous policy, so use
/// `arapuca_profile_set_unix_socket_connect_policy` for that.
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_set_allow_user_session_sockets(
    profile: *mut ArapucaProfile,
    enabled: bool,
) {
    if let Some(profile) = unsafe { profile.as_mut() } {
        if let Some(inner) = profile.inner.as_mut() {
            inner.allow_user_session_sockets = enabled;
            if enabled {
                // Mirror the CLI flag, which sets the middle-ground
                // policy explicitly. Leave AllowAll alone: the
                // combination is rejected by validation rather than
                // silently overriding the operator's opt-out.
                match inner.unix_socket_connect_policy {
                    crate::profile::UnixSocketConnectPolicy::Default
                    | crate::profile::UnixSocketConnectPolicy::DenySession => {
                        inner.unix_socket_connect_policy =
                            crate::profile::UnixSocketConnectPolicy::DenyPrivileged;
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Add a deny root for the Unix socket connect policy (merged with
/// the built-in list). The path must be absolute and must not
/// contain `:` or `,`; invalid paths fail at launch/application.
/// No-op when the policy is `AllowAll` at launch time (roots
/// configured without the policy fail validation).
///
/// A NULL or non-UTF-8 `root` is recorded as an invalid entry, so the
/// next launch fails validation instead of running with a deny root
/// silently missing. This function cannot report the error itself
/// (the ABI returns void).
///
/// # Safety
/// `profile` must be a valid pointer; `root` must be a valid
/// NUL-terminated C string, or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_add_unix_socket_deny_root(
    profile: *mut ArapucaProfile,
    root: *const c_char,
) {
    let Some(profile) = (unsafe { profile.as_mut() }) else {
        return;
    };
    let Some(inner) = profile.inner.as_mut() else {
        return;
    };
    // SAFETY: root is a valid NUL-terminated C string per contract.
    let root = (unsafe { root.as_ref() }).and_then(|c| {
        // SAFETY: c points at the first byte of the NUL-terminated
        // string above.
        (unsafe { std::ffi::CStr::from_ptr(c) }).to_str().ok()
    });
    // An unusable path is pushed as an empty entry: validation rejects
    // it, so a deny root is never dropped in silence. A security
    // setting that disappears without a word is worse than a launch
    // that fails.
    inner
        .unix_socket_deny_roots
        .push(std::path::PathBuf::from(root.unwrap_or("")));
}

/// Add an exact Mach service name to grant XPC lookups for on macOS.
/// Services are validated at launch (1-255 chars, ASCII letters,
/// digits, dots, underscores, hyphens, spaces, parentheses; no
/// leading hyphen; no surrounding whitespace). The list is only
/// enforced on macOS — on other platforms the entries are ignored.
///
/// A NULL or non-UTF-8 `service` is recorded as an invalid entry,
/// so the next launch fails validation instead of running with a
/// grant silently missing. This function cannot report the error
/// itself (the ABI returns void).
///
/// # Safety
/// `profile` must be a valid pointer; `service` must be a valid
/// NUL-terminated C string, or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_add_mach_lookup_service(
    profile: *mut ArapucaProfile,
    service: *const c_char,
) {
    let Some(profile) = (unsafe { profile.as_mut() }) else {
        return;
    };
    let Some(inner) = profile.inner.as_mut() else {
        return;
    };
    // SAFETY: service is a valid NUL-terminated C string per contract.
    let service = (unsafe { service.as_ref() }).and_then(|c| {
        // SAFETY: c points at the first byte of the NUL-terminated
        // string above.
        (unsafe { std::ffi::CStr::from_ptr(c) }).to_str().ok()
    });
    // Same fail-closed shape as the unix socket deny roots: an
    // unusable name is pushed as an empty entry the launch rejects,
    // because a security grant that disappears without a word is
    // worse than a launch that fails.
    inner
        .mach_lookup_services
        .push(service.unwrap_or("").to_string());
}

/// Add a loopback TCP endpoint the sandboxed process may connect to
/// (macOS only; on other platforms the entry is inert).
///
/// The caller names the exact `(ip, port)` the payload must reach —
/// the trust grant is the caller's, and it covers every service
/// listening on that port (see the `allowed_loopback_endpoints`
/// field docs). `ip` must be 127.0.0.1 or ::1 — the spellings the
/// Seatbelt localhost matcher can address — and `port` must be
/// non-zero; other values are rejected here, at configuration time,
/// so a mis-set profile fails before the target is spawned.
///
/// Returns 0 on success, -1 on error (last error via
/// `arapuca_last_error`).
///
/// # Safety
/// `profile` must be a valid pointer; `ip` must be a valid
/// NUL-terminated C string.
///
/// Unlike the void `add_*` setters, this one validates eagerly and
/// reports: the arguments have a fixed shape that is cheap to check
/// here, so a bad entry fails now instead of at launch.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_profile_add_loopback_endpoint(
    profile: *mut ArapucaProfile,
    ip: *const c_char,
    port: u16,
) -> i32 {
    clear_error();
    let Some(profile) = (unsafe { profile.as_mut() }) else {
        set_error("null profile pointer");
        return -1;
    };
    let Some(inner) = profile.inner.as_mut() else {
        set_error("profile already freed");
        return -1;
    };
    let ip_str = match unsafe { validate_cstr(ip) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return -1;
        }
    };
    let ip: std::net::IpAddr = match ip_str.parse() {
        Ok(ip) => ip,
        Err(e) => {
            set_error(&format!("invalid IP address {ip_str:?}: {e}"));
            return -1;
        }
    };
    if let Err(e) = crate::profile::validate_loopback_endpoint(ip, port) {
        set_error(&e.to_string());
        return -1;
    }
    inner.allowed_loopback_endpoints.push((ip, port));
    0
}

/// Apply sandbox restrictions to the current process. Fail-closed.
/// Returns 0 on success, -1 on error.
///
/// With Unix socket denial enabled, apply before untrusted execution in a
/// single-threaded process with exclusive FD-table ownership. No signal
/// handler may change descriptors during application. Inherited
/// anon_inode:[io_uring] descriptors are rejected under every profile
/// (the scan covers the descriptor table only): the caller must have
/// torn down all usable pre-existing io_uring contexts/submission
/// mappings, including descriptor-less registered rings and outstanding
/// asynchronous work. FD scanning cannot establish their absence; use
/// fresh-exec launch when these preconditions cannot be guaranteed.
///
/// Direct apply installs the cross-process resource-control block in
/// BOTH seccomp profiles, including the user-wide and process-group
/// selectors (setpriority PRIO_USER/PRIO_PGRP, ioprio_set
/// IOPRIO_WHO_USER/IOPRIO_WHO_PGRP): the caller may share its session
/// and user with the rest of the system, so who=0 selectors must not
/// reach it. The SysV IPC syscall set (shm*, sem*, msg*) is blocked
/// under Strict only — Baseline embedders keep SysV. Workloads that
/// manage child processes' resource limits through arapuca_apply will
/// EPERM those calls. On architectures without seccomp support
/// arapuca_apply installs nothing and returns success.
///
/// Direct apply does NOT enforce the unix socket connect policy: it
/// never creates the unotify supervisor that brokers connect(), so
/// the platform default is not applied here. Explicitly configured
/// deny roots (and the session-deny flag) are rejected instead of
/// being silently skipped. The listener-mode Baseline downgrade is a
/// launch-topology rule (the launcher creates the network namespace
/// that makes it safe); direct apply keeps the requested seccomp
/// tier because it creates no namespace.
///
/// On platforms with no OS-level sandbox backend at all, direct
/// apply refuses unless the profile's allow_unsupported_platform is
/// set (Rust callers only; the C API exposes no such setter for
/// arapuca_apply).
///
/// # Safety
/// `profile` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_apply(profile: *const ArapucaProfile) -> i32 {
    clear_error();
    let Some(profile) = (unsafe { profile.as_ref() }) else {
        set_error("null profile pointer");
        return -1;
    };
    let Some(inner) = profile.inner.as_ref() else {
        set_error("profile already freed");
        return -1;
    };

    // Fail closed on platforms with no OS-level confinement: there is
    // no backend here, so the call would otherwise report success
    // after applying nothing. Rust callers can opt in via
    // Profile::allow_unsupported_platform.
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    if !inner.allow_unsupported_platform {
        set_error(
            "platform has no OS-level sandbox; refusing to apply restrictions \
             (set Profile::allow_unsupported_platform to accept zero confinement)",
        );
        return -1;
    }

    if let Err(e) = crate::wrapper::validate_unix_socket_policy(inner, true) {
        set_error(&e.to_string());
        return -1;
    }

    #[cfg(target_os = "linux")]
    {
        let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1i64, 0i64, 0i64, 0i64) };
        if ret != 0 {
            set_error(&format!(
                "PR_SET_NO_NEW_PRIVS: {}",
                std::io::Error::last_os_error()
            ));
            return -1;
        }
    }
    #[cfg(target_os = "linux")]
    // Same derivation and ABI gate as the wrapper env: a requested
    // scope on a pre-6.12 kernel is skipped, not failed, matching
    // the launch path's loud-skip semantics.
    let scope_signals =
        inner.effective_scope_signals() && crate::landlock::signal_scope_supported();
    #[cfg(target_os = "linux")]
    match crate::landlock::apply(inner, None, scope_signals) {
        Err(e) => {
            set_error(&format!("landlock: {e}"));
            return -1;
        }
        Ok(crate::landlock::RulesetStatus::PartiallyEnforced) => {
            // Not an error — the ruleset confines what the kernel ABI
            // allows — but direct apply has no audit pipe to carry a
            // degraded record, so the caller's only signal is the
            // log. Prominent on purpose: silently returning success
            // would read as full enforcement on old kernels.
            log::warn!(
                "arapuca_apply: landlock partially enforced \
                 (kernel ABI below requested rights)"
            );
        }
        Ok(_) => {}
    }
    #[cfg(seccomp_supported)]
    {
        // The unotify broker never runs in direct apply, so no
        // supervisor needs the target dumpable: nothing to block.
        let block_dumpable_zero = false;
        // Direct apply has no PID namespace (host pids stay
        // nameable), so the cross-process resource tier blocks in
        // BOTH tiers here — same seccomp-only vectors as the launch
        // topology, no Landlock dependency. Same for SysV IPC: no
        // namespace is created, so strict blocks it (baseline keeps
        // it).
        let block_cross_process_rc = true;
        let block_sysvipc = true;
        // Direct apply creates no network namespace, so the
        // launch-topology listener downgrade (allow_network_listeners
        // -> Baseline) is NOT applicable here: with no netns to
        // confine egress, Baseline would be a weaker filter than the
        // caller asked for. The requested tier stays in force.
        let requested_profile = inner.seccomp_profile.clone();
        if let Err(e) = crate::seccomp::apply(
            &requested_profile,
            inner.deny_unix_sockets,
            block_dumpable_zero,
            inner.effective_deny_fs_metadata(),
            inner.effective_restrict_socket_domains(),
            block_cross_process_rc,
            block_sysvipc,
            // Direct apply has no setsid guarantee: block the
            // process-group selectors that would reach the
            // embedder's own session.
            true,
            // No connect broker exists on this path, so the
            // loopback-deny shape (and its raw-socket denies)
            // never applies here.
            false,
        ) {
            set_error(&format!("seccomp: {e}"));
            return -1;
        }
    }
    #[cfg(all(target_os = "linux", not(seccomp_supported)))]
    log::warn!("seccomp not available on this architecture");
    #[cfg(unix)]
    if let Err(e) = crate::rlimit::apply(inner) {
        set_error(&format!("rlimit: {e}"));
        return -1;
    }
    let _ = inner;
    0
}

// ─── Utility functions ──────────────────────────────────────────────

/// Create a socket directory (mode 0700, random suffix).
///
/// Returns a path string. Caller MUST free with `arapuca_free_string()`.
/// Returns NULL on error.
#[unsafe(no_mangle)]
pub extern "C" fn arapuca_make_socket_dir() -> *mut c_char {
    clear_error();
    match crate::env::make_socket_dir() {
        Ok(path) => match CString::new(path.to_string_lossy().as_bytes()) {
            Ok(cs) => cs.into_raw(),
            Err(e) => {
                set_error(&format!("path encoding: {e}"));
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            set_error(&format!("{e}"));
            std::ptr::null_mut()
        }
    }
}

/// Create a temp directory for a task (random suffix).
///
/// Returns a path string. Caller MUST free with `arapuca_free_string()`.
/// Returns NULL on error.
///
/// # Safety
/// `task_id` must be a valid null-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_make_tmp_dir(task_id: *const c_char) -> *mut c_char {
    clear_error();
    let task_id = match unsafe { validate_cstr(task_id) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return std::ptr::null_mut();
        }
    };
    match crate::env::make_tmp_dir(&task_id) {
        Ok(path) => match CString::new(path.to_string_lossy().as_bytes()) {
            Ok(cs) => cs.into_raw(),
            Err(e) => {
                set_error(&format!("path encoding: {e}"));
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            set_error(&format!("{e}"));
            std::ptr::null_mut()
        }
    }
}

/// Find the arapuca wrapper binary.
///
/// Returns the path to the arapuca wrapper binary, or NULL if no
/// acceptable candidate exists.
///
/// The candidate must pass the ownership check described on
/// `arapuca::env::wrapper_path` wherever it is found — a bounded walk
/// of the executable's directory tree, then PATH: same uid as the
/// consumer executable (or root), not group- or world-writable. A
/// PATH entry holding a hostile or wrongly-permitted file is
/// rejected, never returned. Treat NULL as "no enforceable wrapper"
/// and either install the wrapper relative to the executable, place
/// it in PATH with acceptable ownership, or enable selfexec mode via
/// `arapuca_enable_selfexec_mode()` (a Linux-only mode; on the other
/// platforms that call is a no-op and resolution is unchanged). A
/// wrapperless launch on macOS proceeds without rlimits, and the
/// launcher reports that loudly.
///
/// The result is informational: callers that exec it themselves take
/// over the enforcement responsibility the launcher would carry.
/// Caller MUST free with `arapuca_free_string()`.
#[unsafe(no_mangle)]
pub extern "C" fn arapuca_wrapper_path() -> *mut c_char {
    match crate::env::wrapper_path() {
        Some(path) => match CString::new(path.to_string_lossy().as_bytes()) {
            Ok(cs) => cs.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        None => std::ptr::null_mut(),
    }
}

/// Enable selfexec mode: `wrapper_path()` returns `current_exe()`.
///
/// Linux-only: the selfexec trampoline exists only on Linux, so on
/// the other platforms this call is a no-op that leaves selfexec
/// mode disabled and records the refusal through
/// `arapuca_last_error()` — an embedder that ignores the channel
/// keeps the normal wrapper resolution and its loud wrapperless
/// fallback instead of a silent unsandboxed exec of the consumer's
/// own main. Call before the first launch. Once enabled, the
/// consumer binary acts as its own Landlock/seccomp trampoline — no
/// separate `arapuca` binary is needed.
#[unsafe(no_mangle)]
pub extern "C" fn arapuca_enable_selfexec_mode() {
    clear_error();
    #[cfg(target_os = "linux")]
    {
        crate::selfexec::enable_selfexec_mode();
    }
    #[cfg(not(target_os = "linux"))]
    {
        crate::selfexec::enable_selfexec_mode();
        set_error("selfexec mode is Linux-only; it remains disabled");
    }
}

/// Calculate disk usage of a directory in MB.
///
/// Returns 0 on error or if the path doesn't exist.
///
/// # Safety
/// `path` must be a valid null-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_disk_usage_mb(path: *const c_char) -> u64 {
    clear_error();
    let path = match unsafe { validate_cstr(path) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return 0;
        }
    };
    crate::diskquota::usage_mb(std::path::Path::new(&path))
}

/// Free a string returned by arapuca.
///
/// MUST be used instead of `free()` — the string was allocated by
/// Rust's allocator, not the C allocator.
///
/// # Safety
/// `s` must be NULL or a pointer returned by a arapuca function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_free_string(s: *mut c_char) {
    if !s.is_null() {
        let _ = unsafe { CString::from_raw(s) };
    }
}

// ─── Probes ─────────────────────────────────────────────────────────

/// Probe the Landlock ABI version. Returns 0 if unavailable.
#[unsafe(no_mangle)]
pub extern "C" fn arapuca_landlock_abi_version() -> u32 {
    #[cfg(target_os = "linux")]
    {
        crate::landlock::abi_version()
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Probe whether network namespace isolation is available.
#[unsafe(no_mangle)]
pub extern "C" fn arapuca_netns_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        crate::netns::available()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

// ─── Error handling ─────────────────────────────────────────────────

/// Get the last error message. Returns NULL if no error.
///
/// The returned pointer is valid until the next arapuca call on
/// the same thread. Caller must NOT free it.
#[unsafe(no_mangle)]
pub extern "C" fn arapuca_last_error() -> *const c_char {
    LAST_ERROR.with(|e| {
        let borrow = e.borrow();
        match borrow.as_ref() {
            Some(s) => s.as_ptr(),
            None => std::ptr::null(),
        }
    })
}

// ─── Internal helpers ───────────────────────────────────────────────

/// Validate a C string pointer: null-check, UTF-8, length bound.
///
/// # Safety
/// `ptr` must be either null or point to a valid null-terminated C string.
unsafe fn validate_cstr(ptr: *const c_char) -> Result<String, String> {
    if ptr.is_null() {
        return Err("null string pointer".into());
    }
    let cstr = unsafe { CStr::from_ptr(ptr) };
    let s = cstr.to_str().map_err(|e| format!("invalid UTF-8: {e}"))?;
    if s.len() > MAX_STRING_LEN {
        return Err(format!(
            "string too long ({} bytes, max {MAX_STRING_LEN})",
            s.len()
        ));
    }
    Ok(s.to_string())
}

/// Helper to set a string field on a config.
///
/// # Safety
/// Both pointers must be valid.
unsafe fn set_config_string(
    cfg: *mut ArapucaConfig,
    value: *const c_char,
    setter: impl FnOnce(&mut Config, String),
) -> i32 {
    clear_error();
    let Some(cfg) = (unsafe { cfg.as_mut() }) else {
        set_error("null config pointer");
        return -1;
    };
    let Some(inner) = cfg.inner.as_mut() else {
        set_error("config already freed");
        return -1;
    };
    let s = match unsafe { validate_cstr(value) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return -1;
        }
    };
    setter(inner, s);
    0
}

// ─── Micro-VM API ──────────────────────────────────────────────────

/// Check whether micro-VM isolation is available on this system.
///
/// Returns true if KVM and qemu-img are available.
#[cfg(feature = "microvm")]
#[unsafe(no_mangle)]
pub extern "C" fn arapuca_microvm_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        crate::platform::MicroVm::new()
            .and_then(|vm| {
                use crate::platform::Sandbox;
                vm.available()
            })
            .is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Pull (download and cache) a micro-VM image.
///
/// Returns the cached image path as a string. Caller MUST free
/// with `arapuca_free_string()`. Returns NULL on error.
///
/// # Safety
/// `distro` and `version` must be valid null-terminated strings.
#[cfg(feature = "microvm")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arapuca_image_pull(
    distro: *const c_char,
    version: *const c_char,
) -> *mut c_char {
    clear_error();
    let distro = match unsafe { validate_cstr(distro) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return std::ptr::null_mut();
        }
    };
    let version = match unsafe { validate_cstr(version) } {
        Ok(s) => s,
        Err(msg) => {
            set_error(&msg);
            return std::ptr::null_mut();
        }
    };

    let source = crate::ImageSource::Distro {
        name: distro,
        version,
    };
    match crate::images::resolve(&source, &Default::default()) {
        Ok(cached) => match CString::new(cached.path.to_string_lossy().as_bytes()) {
            Ok(cs) => cs.into_raw(),
            Err(e) => {
                set_error(&format!("path encoding: {e}"));
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            set_error(&format!("{e}"));
            std::ptr::null_mut()
        }
    }
}

// ─── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_create_and_free() {
        let p = arapuca_profile_new();
        assert!(!p.is_null());
        unsafe { arapuca_profile_free(p) };
    }

    // Linux-only by reachability, not by code: the platform gate in
    // validate_unix_socket_policy fires before the deny-roots loop, so
    // on non-Linux the poisoned root is masked by the "requires Linux
    // process isolation" error (fail-closed either way).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_rejected_deny_root_fails_the_next_launch() {
        // The setter cannot report an error (void ABI), so a path it
        // cannot use must poison the profile rather than vanish.
        let p = arapuca_profile_new();
        assert!(!p.is_null());
        unsafe {
            arapuca_profile_set_unix_socket_connect_policy(p, true);
            // NULL root: the shape a caller gets from an allocation
            // failure, and the one an inattentive binding passes.
            arapuca_profile_add_unix_socket_deny_root(p, std::ptr::null());
            let err = (*p)
                .inner
                .as_ref()
                .unwrap()
                .validate_unix_socket_policy()
                .expect_err("an unusable deny root must fail validation");
            assert!(
                err.to_string().contains("not a valid path"),
                "unexpected error: {err}"
            );
            arapuca_profile_free(p);
        }
    }

    #[test]
    fn profile_set_network_listeners() {
        let p = arapuca_profile_new();
        assert!(!p.is_null());
        unsafe {
            assert!(!(*p).inner.as_ref().unwrap().allow_network_listeners);
            arapuca_profile_set_network_listeners(p, true);
            assert!((*p).inner.as_ref().unwrap().allow_network_listeners);
            arapuca_profile_free(p);
        }
    }

    #[test]
    fn profile_set_cpu_timeout_validates_at_config_time() {
        let p = arapuca_profile_new();
        assert!(!p.is_null());
        unsafe {
            // In-range values are accepted and round-trip.
            assert_eq!(arapuca_profile_set_cpu_timeout(p, 3600), 0);
            assert_eq!((*p).inner.as_ref().unwrap().cpu_timeout_secs, 3600);
            assert_eq!(arapuca_profile_set_cpu_timeout(p, 0), 0);
            assert_eq!((*p).inner.as_ref().unwrap().cpu_timeout_secs, 0);
            // Out-of-range is rejected here, not in the spawned child.
            assert_eq!(
                arapuca_profile_set_cpu_timeout(p, crate::profile::MAX_CPU_TIMEOUT_SECS + 1),
                -1
            );
            // The rejected value must not stick.
            assert_eq!((*p).inner.as_ref().unwrap().cpu_timeout_secs, 0);
            arapuca_profile_free(p);
        }
    }

    #[test]
    fn profile_set_userns_roundtrip_and_exclusivity() {
        let p = arapuca_profile_new();
        assert!(!p.is_null());
        unsafe {
            assert!(!(*p).inner.as_ref().unwrap().use_userns);
            arapuca_profile_set_userns(p, true);
            assert!((*p).inner.as_ref().unwrap().use_userns);
            // The setter only records; the combination rules are the
            // launcher's to enforce, so userns+netns must fail
            // validation rather than one flag silently winning. The
            // error differs by platform: Linux rejects the combination,
            // everything else rejects the flag itself. Both fail closed.
            arapuca_profile_set_netns(p, true);
            let err = (*p)
                .inner
                .as_ref()
                .unwrap()
                .validate_userns()
                .expect_err("userns+netns must fail validation");
            #[cfg(target_os = "linux")]
            assert!(
                err.to_string().contains("exclusive"),
                "unexpected error: {err}"
            );
            #[cfg(not(target_os = "linux"))]
            assert!(
                err.to_string().contains("requires Linux"),
                "unexpected error: {err}"
            );
            arapuca_profile_free(p);
        }
    }

    #[test]
    fn profile_set_deny_user_session_sockets_compat() {
        let p = arapuca_profile_new();
        assert!(!p.is_null());
        unsafe {
            arapuca_profile_set_deny_user_session_sockets(p, true);
            assert!((*p).inner.as_ref().unwrap().deny_user_session_sockets);
            // CLI parity: the flag is an explicit full-deny request
            // (fail-closed where the backend cannot enforce it), not
            // the silently-degrading platform default.
            assert_eq!(
                (*p).inner.as_ref().unwrap().unix_socket_connect_policy,
                crate::profile::UnixSocketConnectPolicy::DenySession
            );
            #[cfg(seccomp_supported)]
            assert!(
                (*p).inner
                    .as_ref()
                    .unwrap()
                    .validate_unix_socket_policy()
                    .is_ok()
            );
            #[cfg(not(seccomp_supported))]
            assert!(
                (*p).inner
                    .as_ref()
                    .unwrap()
                    .validate_unix_socket_policy()
                    .is_err()
            );
            // Explicit AllowAll keeps the operator's choice: the flag
            // then fails validation rather than overriding it.
            arapuca_profile_set_unix_socket_connect_policy(p, false);
            let err = (*p)
                .inner
                .as_ref()
                .unwrap()
                .validate_unix_socket_policy()
                .expect_err("session-socket denial without the connect policy must fail");
            assert!(
                err.to_string().contains("requires"),
                "unexpected error: {err}"
            );
            arapuca_profile_free(p);
        }
    }

    #[test]
    fn profile_allow_user_session_sockets_middle_ground() {
        let p = arapuca_profile_new();
        assert!(!p.is_null());
        unsafe {
            // Default request.
            assert_eq!(
                (*p).inner.as_ref().unwrap().unix_socket_connect_policy,
                crate::profile::UnixSocketConnectPolicy::Default
            );
            // The middle ground resolves to explicit DenyPrivileged.
            arapuca_profile_set_allow_user_session_sockets(p, true);
            assert_eq!(
                (*p).inner.as_ref().unwrap().unix_socket_connect_policy,
                crate::profile::UnixSocketConnectPolicy::DenyPrivileged
            );
            // Explicit DenySession (the policy setter's `true`) also
            // downgrades to the middle ground.
            arapuca_profile_set_unix_socket_connect_policy(p, true);
            assert_eq!(
                (*p).inner.as_ref().unwrap().unix_socket_connect_policy,
                crate::profile::UnixSocketConnectPolicy::DenySession
            );
            arapuca_profile_set_allow_user_session_sockets(p, true);
            assert_eq!(
                (*p).inner.as_ref().unwrap().unix_socket_connect_policy,
                crate::profile::UnixSocketConnectPolicy::DenyPrivileged
            );
            #[cfg(seccomp_supported)]
            assert_eq!(
                (*p).inner
                    .as_ref()
                    .unwrap()
                    .effective_unix_socket_connect_policy(),
                crate::profile::UnixSocketConnectPolicy::DenyPrivileged
            );
            // AllowAll is the explicit opt-out: the middle-ground
            // flag is rejected rather than silently overriding it.
            arapuca_profile_set_unix_socket_connect_policy(p, false);
            assert!(
                (*p).inner
                    .as_ref()
                    .unwrap()
                    .validate_unix_socket_policy()
                    .is_err()
            );
            // The legacy session-deny flag conflicts with the middle
            // ground, matching the CLI's mutually-exclusive flags.
            arapuca_profile_set_allow_user_session_sockets(p, false);
            arapuca_profile_set_unix_socket_connect_policy(p, true);
            arapuca_profile_set_deny_user_session_sockets(p, true);
            arapuca_profile_set_allow_user_session_sockets(p, true);
            assert!(
                (*p).inner
                    .as_ref()
                    .unwrap()
                    .validate_unix_socket_policy()
                    .is_err()
            );
            arapuca_profile_free(p);
        }
    }

    #[test]
    fn config_allow_unsupported_platform_roundtrip() {
        let c = arapuca_config_new();
        assert!(!c.is_null());
        unsafe {
            // Default: refuse zero confinement.
            assert!(
                !(*c)
                    .inner
                    .as_ref()
                    .unwrap()
                    .profile
                    .allow_unsupported_platform
            );
            arapuca_config_set_allow_unsupported_platform(c, true);
            assert!(
                (*c).inner
                    .as_ref()
                    .unwrap()
                    .profile
                    .allow_unsupported_platform
            );
            arapuca_config_set_allow_unsupported_platform(c, false);
            assert!(
                !(*c)
                    .inner
                    .as_ref()
                    .unwrap()
                    .profile
                    .allow_unsupported_platform
            );
            arapuca_config_free(c);
        }
    }

    #[test]
    fn profile_add_mach_lookup_service_validates() {
        let p = arapuca_profile_new();
        assert!(!p.is_null());
        unsafe {
            // NULL: the shape an inattentive binding passes. It must
            // poison the list, not vanish.
            arapuca_profile_add_mach_lookup_service(p, std::ptr::null());
            let err = (*p)
                .inner
                .as_ref()
                .unwrap()
                .validate_mach_lookup_services()
                .expect_err("a NULL service must fail validation");
            assert!(
                err.to_string().contains("invalid Mach service name"),
                "unexpected error: {err}"
            );
            arapuca_profile_free(p);
        }

        let p = arapuca_profile_new();
        assert!(!p.is_null());
        let valid = std::ffi::CString::new("com.apple.securityd").unwrap();
        unsafe {
            arapuca_profile_add_mach_lookup_service(p, valid.as_ptr());
            (*p).inner
                .as_ref()
                .unwrap()
                .validate_mach_lookup_services()
                .expect("a well-formed service name must pass");
            arapuca_profile_free(p);
        }
    }

    #[test]
    fn profile_add_loopback_endpoint_validates_at_config_time() {
        let p = arapuca_profile_new();
        assert!(!p.is_null());
        unsafe {
            // A valid loopback endpoint round-trips.
            let ip = std::ffi::CString::new("127.0.0.1").unwrap();
            assert_eq!(
                arapuca_profile_add_loopback_endpoint(p, ip.as_ptr(), 8118),
                0
            );
            assert_eq!(
                (*p).inner.as_ref().unwrap().allowed_loopback_endpoints,
                vec![("127.0.0.1".parse().unwrap(), 8118)]
            );

            // Unparseable, non-addressable, and port-0 entries are
            // rejected here, not at launch, and do not stick.
            let bad_ip = std::ffi::CString::new("not-an-ip").unwrap();
            assert_eq!(
                arapuca_profile_add_loopback_endpoint(p, bad_ip.as_ptr(), 8118),
                -1
            );
            let lan_ip = std::ffi::CString::new("192.168.3.100").unwrap();
            assert_eq!(
                arapuca_profile_add_loopback_endpoint(p, lan_ip.as_ptr(), 8118),
                -1
            );
            // A 127.0.0.0/8 spelling the localhost matcher cannot
            // address is rejected, not silently granted as its .1
            // twin.
            let lan127 = std::ffi::CString::new("127.255.0.5").unwrap();
            assert_eq!(
                arapuca_profile_add_loopback_endpoint(p, lan127.as_ptr(), 8118),
                -1
            );
            assert_eq!(arapuca_profile_add_loopback_endpoint(p, ip.as_ptr(), 0), -1);
            assert_eq!(
                arapuca_profile_add_loopback_endpoint(p, std::ptr::null(), 8118),
                -1
            );
            assert_eq!(
                (*p).inner
                    .as_ref()
                    .unwrap()
                    .allowed_loopback_endpoints
                    .len(),
                1
            );

            arapuca_profile_free(p);
        }

        // A NULL profile pointer is an error, not a crash.
        let ip = std::ffi::CString::new("127.0.0.1").unwrap();
        assert_eq!(
            unsafe {
                arapuca_profile_add_loopback_endpoint(std::ptr::null_mut(), ip.as_ptr(), 8118)
            },
            -1
        );
    }

    #[cfg(unix)]
    #[test]
    fn config_set_tty_roundtrip() {
        let sb = arapuca_sandbox_new();
        assert!(!sb.is_null());
        let c = arapuca_config_new();
        assert!(!c.is_null());
        unsafe {
            assert!(!(*c).inner.as_ref().unwrap().tty);
            arapuca_config_set_tty(c, true);
            assert!((*c).inner.as_ref().unwrap().tty);
            arapuca_config_free(c);
            arapuca_sandbox_free(sb);
        }
    }

    #[test]
    fn null_profile_free_is_safe() {
        unsafe { arapuca_profile_free(std::ptr::null_mut()) };
    }

    #[test]
    fn error_lifecycle() {
        clear_error();
        assert!(arapuca_last_error().is_null());

        set_error("test error");
        let err = arapuca_last_error();
        assert!(!err.is_null());
        let msg = unsafe { CStr::from_ptr(err) }.to_str().unwrap();
        assert_eq!(msg, "test error");

        clear_error();
        assert!(arapuca_last_error().is_null());
    }

    #[test]
    fn landlock_abi_version_probe() {
        let v = arapuca_landlock_abi_version();
        eprintln!("FFI landlock ABI: {v}");
    }

    #[test]
    fn sandbox_create_and_free() {
        let sb = arapuca_sandbox_new();
        assert!(!sb.is_null());
        unsafe { arapuca_sandbox_free(sb) };
    }

    #[test]
    fn null_sandbox_free_is_safe() {
        unsafe { arapuca_sandbox_free(std::ptr::null_mut()) };
    }

    #[test]
    fn config_create_and_free() {
        let cfg = arapuca_config_new();
        assert!(!cfg.is_null());
        unsafe { arapuca_config_free(cfg) };
    }

    #[cfg(feature = "serde")]
    #[test]
    fn audit_callback_null_rejected_and_fn_accepted() {
        let cfg = arapuca_config_new();
        assert!(!cfg.is_null());
        unsafe extern "C" fn sink(
            _json: *const c_char,
            _len: usize,
            _user_data: *mut std::ffi::c_void,
        ) {
        }
        unsafe {
            // SAFETY: Option<extern "C" fn> uses the null-pointer
            // niche, so this is the bit pattern a C caller's NULL
            // produces. The setter only compares it (as usize); a
            // null fn pointer is never called.
            let null_cb: ArapucaAuditCallback = std::mem::transmute(None::<ArapucaAuditCallback>);
            let rc = arapuca_config_set_audit_callback(cfg, null_cb, std::ptr::null_mut());
            assert_eq!(rc, -1, "a NULL callback must be rejected");

            let rc = arapuca_config_set_audit_callback(cfg, sink, std::ptr::null_mut());
            assert_eq!(rc, 0, "a valid callback must be accepted");
            arapuca_config_free(cfg);
        }
    }

    #[test]
    fn config_set_fields() {
        let cfg = arapuca_config_new();
        let profile = arapuca_profile_new();

        unsafe {
            let task = CString::new("test-task").unwrap();
            let phase = CString::new("executing").unwrap();
            let dir = CString::new("/tmp/test").unwrap();

            assert_eq!(arapuca_config_set_task_id(cfg, task.as_ptr()), 0);
            assert_eq!(arapuca_config_set_phase(cfg, phase.as_ptr()), 0);
            assert_eq!(arapuca_config_set_socket_dir(cfg, dir.as_ptr()), 0);
            assert_eq!(arapuca_config_set_work_dir(cfg, dir.as_ptr()), 0);
            assert_eq!(arapuca_config_set_profile(cfg, profile), 0);
            #[cfg(unix)]
            {
                assert_eq!(arapuca_config_set_stdin_fd(cfg, 0), 0);
                assert_eq!(arapuca_config_set_stdout_fd(cfg, 1), 0);
                assert_eq!(arapuca_config_set_stderr_fd(cfg, 2), 0);

                // Negative FDs are rejected.
                assert_eq!(arapuca_config_set_stdin_fd(cfg, -1), -1);
                assert_eq!(arapuca_config_set_stdout_fd(cfg, -1), -1);
                assert_eq!(arapuca_config_set_stderr_fd(cfg, -1), -1);
            }

            let key = CString::new("MY_TOKEN").unwrap();
            let val = CString::new("secret123").unwrap();
            assert_eq!(arapuca_config_add_env(cfg, key.as_ptr(), val.as_ptr()), 0);

            let key2 = CString::new("CONFIG").unwrap();
            let val2 = CString::new("a=b=c").unwrap();
            assert_eq!(arapuca_config_add_env(cfg, key2.as_ptr(), val2.as_ptr()), 0);

            arapuca_profile_free(profile);
            arapuca_config_free(cfg);
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_add_env_file_success_and_replacement() {
        use std::io::{Seek, Write};
        use std::os::unix::io::AsRawFd;
        let cfg = arapuca_config_new();
        unsafe {
            let k = CString::new("FOO").unwrap();
            let v = CString::new("old").unwrap();
            assert_eq!(arapuca_config_add_env(cfg, k.as_ptr(), v.as_ptr()), 0);
            let mut tmp = tempfile::tempfile().unwrap();
            tmp.write_all(b"FOO=new\nBAR=baz\n").unwrap();
            tmp.seek(std::io::SeekFrom::Start(0)).unwrap();
            assert_eq!(arapuca_config_add_env_file(cfg, tmp.as_raw_fd()), 0);
            let inner = (*cfg).inner.as_ref().unwrap();
            let get = |key: &str| {
                inner
                    .env
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.clone())
            };
            assert_eq!(get("FOO").as_deref(), Some("new"));
            assert_eq!(get("BAR").as_deref(), Some("baz"));
            // Keys stay unique after the merge.
            let mut keys: Vec<_> = inner.env.iter().map(|(k, _)| k.clone()).collect();
            keys.sort();
            keys.dedup();
            assert_eq!(keys.len(), inner.env.len());
            arapuca_config_free(cfg);
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_add_env_file_invalid_fd() {
        let cfg = arapuca_config_new();
        unsafe {
            assert_eq!(arapuca_config_add_env_file(cfg, -1), -1);
            assert_eq!(arapuca_config_add_env_file(cfg, 1 << 20), -1);
            // Failed calls leave the config unchanged.
            assert!((*cfg).inner.as_ref().unwrap().env.is_empty());
            // Null cfg is rejected like the other setters.
            assert_eq!(arapuca_config_add_env_file(std::ptr::null_mut(), 0), -1);
            arapuca_config_free(cfg);
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_add_env_file_malformed_leaves_config_unchanged() {
        use std::io::{Seek, Write};
        use std::os::unix::io::AsRawFd;
        let cfg = arapuca_config_new();
        unsafe {
            let k = CString::new("KEEP").unwrap();
            let v = CString::new("me").unwrap();
            assert_eq!(arapuca_config_add_env(cfg, k.as_ptr(), v.as_ptr()), 0);
            let mut tmp = tempfile::tempfile().unwrap();
            tmp.write_all(b"GOOD=1\nBROKEN LINE\n").unwrap();
            tmp.seek(std::io::SeekFrom::Start(0)).unwrap();
            assert_eq!(arapuca_config_add_env_file(cfg, tmp.as_raw_fd()), -1);
            let inner = (*cfg).inner.as_ref().unwrap();
            assert_eq!(inner.env.len(), 1);
            assert_eq!(inner.env[0].0, "KEEP");
            // The error names the descriptor and line number, and
            // never echoes the offending line's content.
            let err = std::ffi::CStr::from_ptr(arapuca_last_error())
                .to_string_lossy()
                .into_owned();
            assert!(err.contains("line 2"), "{err}");
            assert!(!err.contains("BROKEN LINE"), "{err}");
            arapuca_config_free(cfg);
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_add_env_file_empty_is_noop() {
        use std::io::{Seek, Write};
        use std::os::unix::io::AsRawFd;
        let cfg = arapuca_config_new();
        unsafe {
            let mut tmp = tempfile::tempfile().unwrap();
            tmp.write_all(b"").unwrap();
            tmp.seek(std::io::SeekFrom::Start(0)).unwrap();
            assert_eq!(arapuca_config_add_env_file(cfg, tmp.as_raw_fd()), 0);
            assert!((*cfg).inner.as_ref().unwrap().env.is_empty());
            arapuca_config_free(cfg);
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_add_env_file_dangerous_keys_stored_verbatim() {
        // FFI parity with arapuca_config_add_env: no policy rejection
        // at call time. The platform launcher's filter_caller_env
        // drops dangerous names at launch, as with add_env.
        use std::io::{Seek, Write};
        use std::os::unix::io::AsRawFd;
        let cfg = arapuca_config_new();
        unsafe {
            let mut tmp = tempfile::tempfile().unwrap();
            tmp.write_all(b"LD_PRELOAD=/evil.so\nHOME=/custom\n")
                .unwrap();
            tmp.seek(std::io::SeekFrom::Start(0)).unwrap();
            assert_eq!(arapuca_config_add_env_file(cfg, tmp.as_raw_fd()), 0);
            let inner = (*cfg).inner.as_ref().unwrap();
            assert_eq!(inner.env.len(), 2);
            arapuca_config_free(cfg);
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_add_env_file_merged_cap_leaves_config_unchanged() {
        use std::io::{Seek, Write};
        use std::os::unix::io::AsRawFd;
        let cfg = arapuca_config_new();
        unsafe {
            // Pre-load 1023 entries; two new keys would push the
            // merged environment past the 1024 cap.
            for i in 0..1023 {
                let k = CString::new(format!("PRE{i}")).unwrap();
                let v = CString::new(format!("v{i}")).unwrap();
                assert_eq!(arapuca_config_add_env(cfg, k.as_ptr(), v.as_ptr()), 0);
            }
            // PRE0=replaced exercises the retain path; NEW1/NEW2
            // push the merged vec over the cap.
            let mut tmp = tempfile::tempfile().unwrap();
            tmp.write_all(b"PRE0=replaced\nNEW1=a\nNEW2=b\n").unwrap();
            tmp.seek(std::io::SeekFrom::Start(0)).unwrap();
            assert_eq!(arapuca_config_add_env_file(cfg, tmp.as_raw_fd()), -1);
            let err = std::ffi::CStr::from_ptr(arapuca_last_error())
                .to_string_lossy()
                .into_owned();
            assert!(err.contains("1024"), "{err}");
            let inner = (*cfg).inner.as_ref().unwrap();
            assert_eq!(inner.env.len(), 1023, "config must be unchanged on error");
            assert_eq!(inner.env[0].0, "PRE0");
            assert_eq!(inner.env[0].1, "v0");
            arapuca_config_free(cfg);
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_add_env_file_duplicate_keys_within_file() {
        use std::io::{Seek, Write};
        use std::os::unix::io::AsRawFd;
        let cfg = arapuca_config_new();
        unsafe {
            let mut tmp = tempfile::tempfile().unwrap();
            tmp.write_all(b"K=first\nK=second\n").unwrap();
            tmp.seek(std::io::SeekFrom::Start(0)).unwrap();
            assert_eq!(arapuca_config_add_env_file(cfg, tmp.as_raw_fd()), 0);
            let inner = (*cfg).inner.as_ref().unwrap();
            assert_eq!(inner.env.len(), 1);
            assert_eq!(inner.env[0].1, "second");
            arapuca_config_free(cfg);
        }
    }

    #[test]
    fn wrapper_path_returns_something() {
        let p = arapuca_wrapper_path();
        // NULL is a legitimate outcome (no ownership-acceptable
        // candidate anywhere); free what came back either way.
        if !p.is_null() {
            unsafe { arapuca_free_string(p) };
        }
    }

    #[test]
    fn null_free_string_is_safe() {
        unsafe { arapuca_free_string(std::ptr::null_mut()) };
    }

    #[test]
    fn disk_usage_nonexistent() {
        let path = CString::new("/nonexistent-xyz-123").unwrap();
        let mb = unsafe { arapuca_disk_usage_mb(path.as_ptr()) };
        assert_eq!(mb, 0);
    }

    #[test]
    fn string_length_validation() {
        let long = "a".repeat(MAX_STRING_LEN + 1);
        let cs = CString::new(long).unwrap();
        let result = unsafe { validate_cstr(cs.as_ptr()) };
        assert!(result.is_err());
    }
}

#[cfg(test)]
mod scope_signals_ffi_tests {
    use super::*;

    #[test]
    fn profile_set_scope_signals_overrides_derivation() {
        let p = arapuca_profile_new();
        assert!(!p.is_null());
        unsafe {
            let inner = (*p).inner.as_ref().unwrap();
            assert!(inner.effective_scope_signals(), "Strict default on");
            arapuca_profile_set_scope_signals(p, false);
            assert_eq!((*p).inner.as_ref().unwrap().scope_signals, Some(false));
            assert!(!(*p).inner.as_ref().unwrap().effective_scope_signals());
            arapuca_profile_free(p);
        }
    }
}

#[cfg(target_os = "linux")]
#[cfg(test)]
mod ipcns_validation_ffi_tests {
    use super::*;

    /// An explicit IPC-namespace request on a plain launch must fail
    /// closed: --ipc only rides the unshare shapes, and a silent
    /// no-op would audit a layer that does not exist (found by the
    /// 2026-11-23 review).
    ///
    /// Linux-only: the namespace launch shapes this validation
    /// reasons about exist only in the Linux launcher. The other
    /// platforms ignore namespace flags wholesale, so the
    /// fail-closed contract is observable here alone.
    #[test]
    fn explicit_ipcns_without_launch_shape_fails() {
        // The launch must reach the Linux launcher's shape logic, which
        // requires the wrapper binary to be discoverable — build it
        // first (make test-unit does) or skip when running a bare
        // `cargo test --lib` on a tree where it was never built.
        if crate::env::wrapper_path().is_none() {
            eprintln!("skipping: arapuca wrapper binary not built");
            return;
        }
        let sb = arapuca_sandbox_new();
        assert!(!sb.is_null());
        let p = arapuca_profile_new();
        assert!(!p.is_null());
        let c = arapuca_config_new();
        assert!(!c.is_null());
        unsafe {
            arapuca_profile_set_use_ipcns(p, true);
            let task_id = std::ffi::CString::new("ipcns-validation-test").unwrap();
            arapuca_config_set_task_id(c, task_id.as_ptr());
            arapuca_config_set_profile(c, p);
            // No netns/pidns/userns: a plain launch shape.
            let proc = arapuca_launch(
                sb,
                c,
                c"/bin/true".as_ptr(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            );
            assert!(proc.is_null(), "launch must fail closed");
            let err = std::ffi::CStr::from_ptr(arapuca_last_error())
                .to_string_lossy()
                .into_owned();
            assert!(
                err.contains("use_ipcns requires a namespace launch shape"),
                "unexpected error: {err}"
            );
            arapuca_config_free(c);
            arapuca_profile_free(p);
            arapuca_sandbox_free(sb);
        }
    }
}
