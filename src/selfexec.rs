//! Selfexec mode: allows a Go binary (via go-arapuca) to act as its
//! own Landlock/seccomp trampoline, eliminating the need for a
//! separate `arapuca` wrapper binary.
//!
//! # Architecture
//!
//! A cgo `__attribute__((constructor))` checks `ARAPUCA_WRAPPER=1`
//! AND `argv[1] == "--"` on the C side using `getenv()` and
//! `__libc_argc`/`__libc_argv`. Only when both match does it call
//! into Rust via `arapuca_handle_selfexec_if_wrapper(argc, argv)`.
//!
//! The trampoline parses the C argv, dispatches supervisor-role
//! launches to `run_supervisor_mode`, and delegates the wrapper role
//! to `crate::wrapper::run_wrapper_path` — the same setup sequence
//! the `arapuca` binary runs. It never returns.
//!
//! # Constructor context constraints
//!
//! This code runs before Go's runtime starts. All error exits use
//! `libc::_exit()` (never `std::process::exit()`). Argv comes from
//! C pointers (not `std::env::args_os()` which has init_array
//! ordering issues). Edition 2024 automatically catches unwinds
//! at `extern "C"` boundaries.

use std::sync::atomic::{AtomicBool, Ordering};

static USE_SELFEXEC: AtomicBool = AtomicBool::new(false);

/// Enable selfexec mode: the consumer binary acts as its own
/// trampoline.
///
/// Linux-only by construction: the trampoline does not exist on the
/// other platforms, so a "selfexec launch" there execs the
/// consumer's own main unsandboxed. Off Linux this call is a no-op
/// (the FFI entry reports the refusal through the error channel) and
/// launches keep resolving the wrapper binary, falling back to the
/// loud wrapperless shape when none is acceptable.
pub fn enable_selfexec_mode() {
    #[cfg(target_os = "linux")]
    USE_SELFEXEC.store(true, Ordering::Release);
    #[cfg(not(target_os = "linux"))]
    log::warn!("selfexec mode requires Linux; the request is ignored here");
}

pub fn selfexec_enabled() -> bool {
    USE_SELFEXEC.load(Ordering::Acquire)
}

// ─── Linux-only trampoline implementation ───────────────────────────

#[cfg(target_os = "linux")]
use std::ffi::{CStr, OsStr};

/// Entry point called from the C constructor in go-arapuca.
/// The C side has already verified ARAPUCA_WRAPPER=1 AND argv[1]=="--".
/// argc/argv are passed from C (__libc_argc/__libc_argv) to avoid
/// dependency on Rust's std::env::args_os() .init_array ordering.
///
/// This function never returns — it applies sandbox restrictions
/// and exec-s into the target command, or _exit-s on failure.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
pub extern "C" fn arapuca_handle_selfexec_if_wrapper(
    argc: libc::c_int,
    argv: *const *const libc::c_char,
) {
    run_selfexec_entry(argc, argv);
    // run_selfexec_entry is -> ! so this is unreachable, but the
    // return type here is () for FFI compatibility.
}

/// The trampoline body: parse the C argv, dispatch supervisor-role
/// launches, then hand the wrapper role to the unified setup
/// sequence. All error exits use _exit(1) (constructor context: no
/// atexit handlers, no Rust-buffered io). Allocating Rust stdlib
/// calls (String) are acceptable here because glibc initializes the
/// allocator before .init_array processing; a panic aborts at this
/// function's `extern "C"` caller boundary (edition-2024 nounwind
/// ABI) rather than unwinding into the Go runtime.
#[cfg(target_os = "linux")]
fn run_selfexec_entry(argc: libc::c_int, argv: *const *const libc::c_char) -> ! {
    use crate::wrapper::write_stderr;
    // Ignore SIGPIPE before anything else can write: under selfexec
    // this image is the consumer binary in constructor context, where
    // no runtime has disarmed the default disposition yet (the arapuca
    // binary gets the ignore from Rust's std init; a Go consumer gets
    // nothing). The trampoline writes to the audit pipe and stderr
    // during setup, and the launcher is free to drop the audit
    // reader at any time -- that must cost the run its audit tail,
    // not its life: a default-disposition SIGPIPE would kill the
    // trampoline mid-setup and pdeathsig SIGKILL the rest of the
    // launch. The wrapper path restores SIG_DFL before the target
    // exec, so the target keeps the conventional pipe death.
    // SAFETY: signal disposition change on self.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };

    // ── Parse argv from C pointers ───────────────────────────────
    // argv[0] = binary, argv[1] = "--" (verified by C guard),
    // argv[2..] = command and args.
    if argc < 3 {
        write_stderr("arapuca: selfexec: missing command after --\n");
        // SAFETY: terminal exit, no unwinding past this point.
        unsafe { libc::_exit(1) };
    }

    let mut args: Vec<String> = Vec::with_capacity(argc as usize);
    for i in 0..argc {
        // SAFETY: the C contract guarantees argc valid pointers.
        let ptr = unsafe { *argv.add(i as usize) };
        if ptr.is_null() {
            break;
        }
        // SAFETY: each argv entry is a valid NUL-terminated string.
        let cstr = unsafe { CStr::from_ptr(ptr) };
        match cstr.to_str() {
            Ok(s) => args.push(s.to_string()),
            Err(_) => {
                write_stderr("arapuca: selfexec: invalid UTF-8 in argv\n");
                // SAFETY: terminal exit.
                unsafe { libc::_exit(1) };
            }
        }
    }

    if args.len() < 3 {
        write_stderr("arapuca: selfexec: missing command after --\n");
        // SAFETY: terminal exit.
        unsafe { libc::_exit(1) };
    }

    // ── Internal-role dispatch ──────────────────────────────
    // The bridge and connect-proxy children exec this image with
    // argv [exe, --, --internal-<role>, ...] plus a sentinel env.
    // Conjunctive gate: the marker without the sentinel falls
    // through, so a target literally named "--internal-bridge"
    // still runs; the roles never see ARAPUCA_SUPERVISOR, so the
    // ordering against the supervisor check is a specificity
    // preference only.
    #[cfg(target_os = "linux")]
    crate::bridge::run_internal_role_if_requested(&args);

    // ── Supervisor-role dispatch ──────────────────────────────
    // The launcher execs the same binary for the supervisor role:
    // argv ["--", cmd, ...] plus ARAPUCA_SUPERVISOR=1 on top of the
    // wrapper contract. The constructor contract is identical in
    // both roles, so this dispatch — checked before the wrapper
    // path, after the argv parse it hands its &[String] to — is the
    // only thing that distinguishes them. A supervisor never runs
    // the wrapper path, and run_supervisor_mode never returns. On
    // architectures without seccomp user-notification the dispatch
    // fails closed (an unguarded call would not even compile there)
    // instead of falling through to a shape that would run the
    // target without its supervisor.
    if std::env::var_os("ARAPUCA_SUPERVISOR").as_deref() == Some(OsStr::new("1")) {
        #[cfg(seccomp_supported)]
        crate::unotify::run_supervisor_mode(&args);
        #[cfg(not(seccomp_supported))]
        {
            write_stderr("arapuca: selfexec: supervisor mode requires seccomp support\n");
            // SAFETY: terminal exit.
            unsafe { libc::_exit(1) };
        }
    }

    // ── Defense-in-depth sentinel check ───────────────────────────
    // C side already verified, but replicate for safety. The
    // unified path re-checks the sentinel as its dispatch gate;
    // replicating here keeps a broken constructor contract failing
    // with the trampoline's own diagnostic.
    if std::env::var_os("ARAPUCA_WRAPPER").as_deref() != Some(OsStr::new("1")) {
        write_stderr("arapuca: selfexec: ARAPUCA_WRAPPER not set\n");
        // SAFETY: terminal exit.
        unsafe { libc::_exit(1) };
    }

    // The wrapper role: from here the argv/env contract is identical
    // to the binary's internal wrapper path, so the setup sequence is
    // shared. The unified path consumes the launcher's fd contract
    // (including the pinned-executable descriptor) itself.
    crate::wrapper::run_wrapper_path(&args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn enable_then_enabled() {
        enable_selfexec_mode();
        assert!(selfexec_enabled());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn enable_is_a_noop_off_linux() {
        // There is no trampoline off Linux: enabling must not
        // engage the mode (a selfexec-shaped launch would exec the
        // consumer's own main unsandboxed).
        enable_selfexec_mode();
        assert!(!selfexec_enabled());
    }
}
