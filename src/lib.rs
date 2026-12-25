//! Arapuca — Linux process sandbox.
//!
//! Provides Landlock filesystem restrictions, seccomp BPF syscall filtering,
//! cgroups v2 resource limits, network namespace isolation, and process
//! lifecycle management. Available as both a Rust library (with C FFI) and
//! a CLI binary.
//!
//! The sandbox is a mandatory security boundary — even a fully compromised
//! subprocess is contained by OS-enforced restrictions.
//!
//! # Threading contract for embedders
//!
//! [`Sandbox::launch`](crate::platform::Sandbox) (and the FFI
//! `arapuca_launch`) is safe to call from a multithreaded process:
//! every fork child in the launch chain either execs a fresh image
//! before doing non-trivial work (the supervisor's wrapper fork via
//! pre-built exec arrays; the bridge and connect-proxy children via
//! internal roles) or performs only allocation-free raw syscalls
//! before its own exec or exit. The calling thread must outlive the
//! returned [`Process`](crate::Process): the children's
//! PR_SET_PDEATHSIG binds to the calling THREAD, so a launcher
//! thread that retires mid-run takes the whole sandbox chain down
//! with it. The selfexec shape carries one confinement gap the
//! embedder must know about: threads spawned by the consumer's ELF
//! constructors are alive when the exec'd images apply their
//! Landlock rulesets and seccomp filters. In the internal helper
//! roles (bridge, connect proxy, unotify supervisor) the seccomp
//! filter goes in with TSYNC and covers them; the wrapper role
//! installs the target's filter on the calling thread only, so its
//! constructor threads stay outside that filter until the target
//! execve (threads do not survive exec). The Landlock ruleset binds
//! the calling thread only in every image (the kernel has no
//! thread-synchronization mechanism for Landlock), so those threads
//! stay outside Landlock for the image's lifetime. The full residual
//! list and the readiness-budget knob are documented on
//! `arapuca_launch` in the FFI module.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod audit;
#[cfg(target_os = "linux")]
pub mod bridge;
#[cfg(target_os = "linux")]
pub mod cgroup;
pub mod diskquota;
pub mod dns;
pub mod env;
mod error;
pub mod ffi;
pub mod images;
#[cfg(target_os = "linux")]
pub mod landlock;
#[cfg(target_os = "linux")]
pub mod netns;
#[cfg(target_os = "linux")]
pub mod pidns;
pub mod platform;
mod process;
mod profile;
pub mod proxy;
#[cfg(unix)]
pub mod rlimit;
#[cfg(seccomp_supported)]
pub mod seccomp;
pub mod selfexec;
#[cfg(unix)]
pub mod terminal;
#[cfg(seccomp_supported)]
pub mod unotify;
mod validate;
#[cfg(target_os = "linux")]
pub mod vm;
pub mod wrapper;

pub use process::Process;

pub use audit::sanitize_audit_string;
pub use error::Error;
pub use profile::{
    CgroupPolicy, Config, GuestFile, ImageSource, Isolation, MicroVmConfig, Profile, ResourceUsage,
    SeccompProfile, UnixSocketConnectPolicy,
};
#[cfg(unix)]
pub use validate::{
    GUEST_PATH_DENY_PREFIXES, normalize_path, reject_cgroup_paths, validate_guest_file_content,
    validate_guest_path, validate_guest_permissions, validate_work_dir,
};
pub use validate::{MAX_GUEST_FILE_SIZE, MAX_GUEST_WRITE_FILES, sanitize_task_id};

/// Result type for arapuca operations.
pub type Result<T> = std::result::Result<T, Error>;
