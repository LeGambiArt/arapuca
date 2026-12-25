//! Sandboxed process lifecycle.
//!
//! Represents a running sandboxed subprocess with methods for waiting,
//! reading resource usage, and cleanup.

use std::path::PathBuf;

#[cfg(unix)]
use std::os::unix::io::AsFd;

use crate::ResourceUsage;
use crate::audit::{AuditContext, AuditEvent};

/// Child process variant — either a std::process::Child or a raw
/// PID from fork() (used by the micro-VM path where we fork
/// directly instead of going through Command).
#[cfg(not(windows))]
pub(crate) enum ChildHandle {
    Managed(std::process::Child),
    #[cfg_attr(not(feature = "microvm"), allow(dead_code))]
    Forked(u32),
}

/// A running sandboxed subprocess.
pub struct Process {
    /// The child process handle (Unix platforms).
    #[cfg(not(windows))]
    pub(crate) child: ChildHandle,
    /// Process handle (Windows). Owned — CloseHandle on drop.
    #[cfg(windows)]
    pub(crate) process_handle: std::os::windows::io::OwnedHandle,
    /// Process ID (Windows).
    #[cfg(windows)]
    pub(crate) process_id: u32,
    /// Sandbox-created temp directory (HOME for the subprocess).
    pub(crate) tmp_dir: PathBuf,
    /// Cgroup path (None if no cgroup). Linux only.
    #[cfg(target_os = "linux")]
    pub(crate) cgroup_path: Option<PathBuf>,
    /// DNS audit pipe read end. Read in wait() after child exits.
    #[cfg(target_os = "linux")]
    pub(crate) dns_audit_pipe: Option<std::os::unix::io::OwnedFd>,
    /// Live unotify audit capture (Linux): a reader thread drains
    /// the supervisor's audit pipe during the run so the pipe cannot
    /// overflow, and wait() parses the buffered lines. None when no
    /// unotify audit pipe was created for the launch.
    #[cfg(target_os = "linux")]
    pub(crate) unotify_capture: Option<UnotifyCapture>,
    /// pidfd for the sandboxed process (Linux 5.3+). Enables
    /// race-free signaling via pidfd_send_signal. None on older
    /// kernels or non-Linux platforms.
    #[cfg(target_os = "linux")]
    pub(crate) pidfd: Option<std::os::unix::io::OwnedFd>,
    /// Host PID of the actual target when PID namespace is active.
    /// Without pidns, this is None and pid() returns child.id().
    #[cfg(target_os = "linux")]
    pub(crate) target_pid: Option<u32>,
    /// Whether the target runs in a PID namespace (namespace
    /// collapse reaps orphans there; the process-group sweep is
    /// skipped). With the supervisor topology the pid report exists
    /// for every supervisor launch, so target_pid alone no longer
    /// distinguishes pidns runs from plain ones.
    #[cfg(target_os = "linux")]
    pub(crate) pidns_active: bool,
    /// Set to true after wait() successfully reaps the child.
    /// Guards signal() against PID-recycling races on the kill()
    /// fallback path.
    pub(crate) waited: bool,
    /// Live Seatbelt denial capture (macOS): a `log stream`
    /// subscriber whose output is buffered during the run and
    /// drained into audit events after the child exits. None when
    /// denial capture is not armed.
    #[cfg(target_os = "macos")]
    pub(crate) seatbelt_capture: Option<SeatbeltCapture>,
    /// Cancellation flag for macOS memory monitor thread.
    #[cfg(target_os = "macos")]
    pub(crate) monitor_cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// Join handle for macOS memory monitor thread.
    #[cfg(target_os = "macos")]
    pub(crate) monitor_handle: Option<std::thread::JoinHandle<()>>,
    /// Reference to the cgroup manager for stats/cleanup. Linux only.
    #[cfg(target_os = "linux")]
    pub(crate) cgroup_mgr: Option<std::sync::Arc<crate::cgroup::CgroupManager>>,
    /// Job Object handle. Kept alive for JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE:
    /// when the handle closes (drop or parent crash), Windows kills all
    /// processes in the Job Object.
    #[cfg(windows)]
    #[allow(dead_code)]
    pub(crate) job_handle: Option<std::os::windows::io::OwnedHandle>,
    /// AppContainer profile name for cleanup.
    #[cfg(windows)]
    pub(crate) container_name: Option<String>,
    /// Saved DACLs for restoration during cleanup.
    #[cfg(windows)]
    pub(crate) saved_dacls: Vec<crate::platform::windows::SavedDacl>,
    /// CONNECT proxy child PID (Linux only). Forked by the library
    /// when `Config::allowed_hosts` is non-empty. Killed on drop.
    #[cfg(target_os = "linux")]
    pub(crate) connect_proxy_pid: Option<i32>,
    /// pidfd for the CONNECT proxy child. Closed on drop.
    #[cfg(target_os = "linux")]
    pub(crate) connect_proxy_pidfd: Option<std::os::fd::OwnedFd>,
    /// Socket path for the CONNECT proxy (for cleanup).
    #[cfg(target_os = "linux")]
    pub(crate) connect_proxy_socket: Option<PathBuf>,
    /// Passt network proxy handle (micro-VM only). Kept alive for
    /// the VM's lifetime; killed on cleanup/drop.
    #[cfg(all(target_os = "linux", feature = "microvm"))]
    pub(crate) passt: Option<crate::platform::microvm_net::PasstHandle>,
    /// PTY master FD (parent side). Present when `Config::tty` was set.
    /// The caller should proxy I/O on this FD via `pty_master()`.
    /// Closed automatically on drop.
    #[cfg(unix)]
    pub(crate) pty_master: Option<std::os::unix::io::OwnedFd>,
    /// Audit context for emitting lifecycle events.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) audit_ctx: Option<AuditContext>,
    /// Resource stats captured in wait() while cgroup still exists.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) final_stats: Option<ResourceUsage>,
}

impl Process {
    /// Get the PID of the sandboxed process.
    ///
    /// When PID namespace isolation is active, returns the target's
    /// host PID (not the wrapper/relay PID).
    #[cfg(not(windows))]
    pub fn pid(&self) -> u32 {
        #[cfg(target_os = "linux")]
        if let Some(tp) = self.target_pid {
            return tp;
        }
        match &self.child {
            ChildHandle::Managed(c) => c.id(),
            ChildHandle::Forked(pid) => *pid,
        }
    }

    /// Get the PID of the sandboxed process.
    #[cfg(windows)]
    pub fn pid(&self) -> u32 {
        self.process_id
    }

    /// Path to the process's temporary directory.
    pub fn tmp_dir(&self) -> &std::path::Path {
        &self.tmp_dir
    }

    /// Returns the PTY master FD, if TTY mode was requested.
    ///
    /// The returned `BorrowedFd` is lifetime-bound to this `Process`,
    /// preventing use-after-close.
    #[cfg(unix)]
    pub fn pty_master(&self) -> Option<std::os::unix::io::BorrowedFd<'_>> {
        self.pty_master.as_ref().map(|fd| fd.as_fd())
    }

    /// Send a signal to the sandboxed process.
    ///
    /// On Linux 5.3+, uses `pidfd_send_signal` for race-free delivery.
    /// Falls back to `kill()` on older kernels or non-Linux platforms,
    /// but only if `wait()` has not been called — after wait, the PID
    /// may be recycled and signaling is refused.
    #[cfg(unix)]
    pub fn signal(&self, sig: i32) -> crate::Result<()> {
        if self.waited {
            return Err(crate::Error::Process(
                "cannot signal after wait(): process already reaped".into(),
            ));
        }

        let pid = self.pid();
        if pid == 0 {
            return Err(crate::Error::Process("process already reaped".into()));
        }

        #[cfg(target_os = "linux")]
        if let Some(ref fd) = self.pidfd {
            use std::os::unix::io::AsRawFd;
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    sig,
                    std::ptr::null::<libc::c_void>(),
                    0u32,
                )
            };
            if ret != 0 {
                return Err(crate::Error::Syscall {
                    name: "pidfd_send_signal",
                    source: std::io::Error::last_os_error(),
                });
            }
            return Ok(());
        }

        let ret = unsafe { libc::kill(pid as libc::pid_t, sig) };
        if ret != 0 {
            return Err(crate::Error::Syscall {
                name: "kill",
                source: std::io::Error::last_os_error(),
            });
        }
        Ok(())
    }

    /// Wait for the process to exit and return the exit status.
    #[cfg(not(windows))]
    pub fn wait(&mut self) -> crate::Result<std::process::ExitStatus> {
        if self.waited {
            return Err(crate::Error::Process("process already waited".into()));
        }
        let pid = self.pid();

        // Capture the child's PID before wait() clears it. setsid()
        // in pre_exec makes child PID = PGID, so we can kill the
        // entire process group after the child exits to clean up
        // orphaned descendants that may hold pipe FDs open.
        // In supervisor mode the direct child is the supervisor,
        // which made the WRAPPER a group leader (setpgid) — the
        // group to sweep is the wrapper's, reported via the pid
        // report and stored in target_pid. Keying on the
        // supervisor's own pid would either be a no-op (the wrapper
        // left that group) or, after a pid recycle, kill an
        // unrelated process group.
        #[cfg(target_os = "linux")]
        let child_pgid: i32 = match self.target_pid {
            Some(p) if p > 1 => p as i32,
            _ => match &self.child {
                ChildHandle::Managed(c) => c.id() as i32,
                ChildHandle::Forked(p) => *p as i32,
            },
        };

        // macOS: wait for child to exit without reaping (WNOWAIT),
        // then cancel the memory monitor, join it, then reap.
        // This prevents PID recycling between reap and monitor stop.
        #[cfg(target_os = "macos")]
        if self.monitor_cancel.is_some() {
            let mut siginfo: libc::siginfo_t = unsafe { std::mem::zeroed() };
            loop {
                let ret = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        pid as libc::id_t,
                        &mut siginfo,
                        libc::WEXITED | libc::WNOWAIT,
                    )
                };
                if ret == 0 {
                    break;
                }
                if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    break;
                }
            }
            // Child is dead but still a zombie — safe to stop monitor.
            if let Some(cancel) = self.monitor_cancel.take() {
                cancel.store(true, std::sync::atomic::Ordering::Release);
            }
            if let Some(handle) = self.monitor_handle.take() {
                let _ = handle.join();
            }
        }

        let status = match &mut self.child {
            ChildHandle::Managed(c) => c
                .wait()
                .map_err(|e| crate::Error::Process(format!("wait: {e}")))?,
            ChildHandle::Forked(child_pid) => {
                use std::os::unix::process::ExitStatusExt;
                let mut wstatus: libc::c_int = 0;
                // SAFETY: child_pid is a valid PID from fork.
                let ret = unsafe { libc::waitpid(*child_pid as libc::pid_t, &mut wstatus, 0) };
                if ret < 0 {
                    return Err(crate::Error::Process(format!(
                        "waitpid: {}",
                        std::io::Error::last_os_error()
                    )));
                }
                // Mark as reaped so Drop's *pid > 0 guard skips it,
                // preventing SIGKILL to a recycled PID.
                *child_pid = 0;
                std::process::ExitStatus::from_raw(wstatus)
            }
        };
        self.waited = true;

        // Kill orphaned descendants in the child's process group.
        // setsid() in pre_exec makes child PID = PGID. After the
        // child exits, orphaned grandchildren (e.g., a tracee whose
        // tracer was killed by SIGSYS) may hold inherited pipe FDs,
        // preventing EOF on the caller's pipes. In pidns mode,
        // namespace collapse handles this automatically.
        #[cfg(target_os = "linux")]
        if !self.pidns_active && child_pgid > 1 {
            unsafe { libc::kill(-child_pgid, libc::SIGKILL) };
        }

        // Read blocked-network audit data before emitting
        // ProcessExited, so NetworkBlocked events appear before
        // the exit event.
        self.read_dns_audit_pipe(pid);
        self.read_unotify_audit_pipe(pid);
        self.read_seatbelt_denials(pid);

        // Capture stats while cgroup still exists (before cleanup
        // destroys it). Eliminates the TOCTOU gap.
        self.final_stats = Some(self.resource_stats());
        let oom = self.oom_count();

        if let Some(ref ctx) = self.audit_ctx {
            use std::os::unix::process::ExitStatusExt;
            // Post-exit: can't abort, so discard mandatory emit errors.
            if let Err(e) = ctx.emit(AuditEvent::ProcessExited {
                timestamp: ctx.timestamp(),
                pid,
                exit_code: status.code(),
                signal: status.signal(),
                oom_kill_count: oom,
            }) {
                log::error!("audit emit failed: {e}");
            }

            if let Some(ref stats) = self.final_stats {
                if let Err(e) = ctx.emit(AuditEvent::ResourceUsage {
                    timestamp: ctx.timestamp(),
                    memory_current_bytes: stats.memory_current_bytes,
                    memory_peak_bytes: stats.memory_peak_bytes,
                    cpu_seconds: stats.cpu_usage_seconds,
                    pid_count: stats.pid_count,
                    io_read_bytes: stats.io_read_bytes,
                    io_write_bytes: stats.io_write_bytes,
                }) {
                    log::error!("audit emit failed: {e}");
                }
            }
        }

        Ok(status)
    }

    /// Wait for the process to exit and return the exit status.
    #[cfg(windows)]
    pub fn wait(&mut self) -> crate::Result<std::process::ExitStatus> {
        if self.waited {
            return Err(crate::Error::Process("process already waited".into()));
        }
        use std::os::windows::io::AsRawHandle;
        use std::os::windows::process::ExitStatusExt;
        use windows_sys::Win32::Foundation::{HANDLE, WAIT_FAILED};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, INFINITE, WaitForSingleObject,
        };

        // SAFETY: process_handle is a valid process HANDLE.
        let ret =
            unsafe { WaitForSingleObject(self.process_handle.as_raw_handle() as HANDLE, INFINITE) };
        if ret == WAIT_FAILED {
            return Err(crate::Error::Process(format!(
                "WaitForSingleObject: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut exit_code: u32 = 1;
        // SAFETY: process_handle is valid, exit_code is a valid pointer.
        let ret = unsafe {
            GetExitCodeProcess(
                self.process_handle.as_raw_handle() as HANDLE,
                &mut exit_code,
            )
        };
        if ret == 0 {
            return Err(crate::Error::Process(format!(
                "GetExitCodeProcess: {}",
                std::io::Error::last_os_error()
            )));
        }

        let status = std::process::ExitStatus::from_raw(exit_code);
        let pid = self.process_id;

        if let Some(ref ctx) = self.audit_ctx {
            if let Err(e) = ctx.emit(AuditEvent::ProcessExited {
                timestamp: ctx.timestamp(),
                pid,
                exit_code: Some(exit_code as i32),
                signal: None,
                oom_kill_count: 0,
            }) {
                log::error!("audit emit failed: {e}");
            }
        }

        self.waited = true;
        Ok(status)
    }

    /// Read DNS audit events from the bridge child's pipe and emit
    /// `NetworkBlocked` events via the audit context.
    #[cfg(target_os = "linux")]
    #[cfg_attr(not(feature = "serde"), allow(unused_variables))]
    fn read_dns_audit_pipe(&mut self, pid: u32) {
        let owned_fd = match self.dns_audit_pipe.take() {
            Some(fd) => fd,
            None => return,
        };
        use std::os::unix::io::AsRawFd;
        let fd = owned_fd.as_raw_fd();

        // Poll with a 1-second timeout — the bridge should be dead
        // (pdeathsig) by now, but SIGKILL delivery is asynchronous.
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let poll_ret = loop {
            let ret = unsafe { libc::poll(&mut pfd, 1, 1000) };
            if ret >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break ret;
            }
        };
        if poll_ret == 0 {
            log::warn!("DNS audit pipe: timeout waiting for EOF (bridge may still be alive)");
            drop(owned_fd);
            return;
        }

        // Read all available data. Set O_NONBLOCK so we never block
        // waiting for the bridge child to die (SIGKILL is asynchronous).
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        const MAX_AUDIT_DRAIN: usize = 16 * 1024 * 1024;
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            if data.len() >= MAX_AUDIT_DRAIN {
                log::warn!("dns audit pipe: truncating at {MAX_AUDIT_DRAIN} bytes");
                break;
            }
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if err.raw_os_error() == Some(libc::EAGAIN) {
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let ret = unsafe { libc::poll(&mut pfd, 1, 1000) };
                    if ret <= 0 {
                        break;
                    }
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            data.extend_from_slice(&buf[..n as usize]);
        }
        drop(owned_fd);

        #[cfg(not(feature = "serde"))]
        if !data.is_empty() {
            log::warn!(
                "DNS audit: {} bytes discarded (compile with 'serde' feature to emit events)",
                data.len()
            );
        }

        #[cfg(feature = "serde")]
        if !data.is_empty() {
            let ctx = match self.audit_ctx {
                Some(ref ctx) => ctx,
                None => return,
            };
            let text = String::from_utf8_lossy(&data);
            for line in text.lines() {
                if line.is_empty() {
                    continue;
                }
                #[derive(serde::Deserialize)]
                struct DnsAuditLine {
                    domain: String,
                    qtype: String,
                }
                match serde_json::from_str::<DnsAuditLine>(line) {
                    Ok(entry) => {
                        if let Err(e) = ctx.emit(AuditEvent::NetworkBlocked {
                            timestamp: ctx.timestamp(),
                            pid,
                            destination: crate::audit::sanitize_audit_string(&entry.domain),
                            protocol: "dns".into(),
                            detail: Some(crate::audit::sanitize_audit_string(&entry.qtype)),
                        }) {
                            log::error!("audit emit failed: {e}");
                        }
                    }
                    Err(e) => {
                        log::debug!("DNS audit: skipping malformed line: {e}");
                    }
                }
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[cfg_attr(windows, allow(dead_code))]
    fn read_dns_audit_pipe(&mut self, _pid: u32) {}

    #[cfg(target_os = "linux")]
    #[cfg_attr(not(feature = "serde"), allow(unused_variables))]
    fn read_unotify_audit_pipe(&mut self, pid: u32) {
        let mut capture = match self.unotify_capture.take() {
            Some(c) => c,
            None => return,
        };
        let ctx = match self.audit_ctx.as_ref() {
            Some(ctx) => ctx,
            None => {
                // No sink to parse for; still stop the reader so the
                // thread and its descriptor do not linger.
                capture.stop_reader();
                return;
            }
        };

        // The supervisor outlives the wrapper by milliseconds and
        // flushes its summary lines on exit; the reader sees EOF when
        // every writer is gone. Wait for that with a ceiling, then
        // stop the reader. A capture that never reaches EOF has an
        // unknowable tail -- whatever a still-open writer keeps
        // writing lands in a pipe whose reader is gone, and the
        // writer's own overflow summary cannot flush either -- so it
        // is marked as a drop rather than passed off as complete.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !capture.reader_done() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let reader_finished = capture.reader_done();
        capture.stop_reader();

        let lines = capture.take_lines();
        let dropped = capture.dropped_count();

        let mut text = String::with_capacity(lines.len() * 96);
        for line in &lines {
            text.push_str(line);
            text.push('\n');
        }
        emit_unotify_bytes(ctx, pid, text.as_bytes());

        // The reader discards lines at channel capacity, and a
        // cancelled reader loses everything a still-open writer keeps
        // writing; both are holes in the consumer's audit trail, so
        // both are marked the same way the writer-side drops are. An
        // unfinished capture cannot know its count -- the writer is
        // still holding the pipe -- so the marker reports the known
        // drops and at least one unknown loss.
        let count = if reader_finished {
            dropped
        } else {
            dropped.max(1)
        };
        if count > 0 {
            let reason = if reader_finished {
                "capture buffer full"
            } else {
                "capture closed before EOF"
            };
            log::warn!("unotify: {count} audit events dropped ({reason})");
            if let Err(e) = ctx.emit(AuditEvent::DenialsDropped {
                timestamp: ctx.timestamp(),
                pid,
                count,
            }) {
                log::error!("audit emit failed: {e}");
            }
        }
    }

    #[cfg(all(not(target_os = "linux"), not(windows)))]
    fn read_unotify_audit_pipe(&mut self, _pid: u32) {}

    #[cfg(target_os = "macos")]
    #[cfg(target_os = "macos")]
    fn read_seatbelt_denials(&mut self, pid: u32) {
        let mut capture = match self.seatbelt_capture.take() {
            Some(c) => c,
            None => return,
        };
        let ctx = match self.audit_ctx {
            Some(ref ctx) => ctx,
            None => return,
        };

        // A violation record travels kernel -> logd -> the stream's
        // pipe; measured end-to-end latency from process exit to the
        // line reaching the pipe is well under 100ms. Without this
        // grace the tail of a deny-then-exit workload: the entire
        // signal for a payload that reads a denied path and exits
        // would be lost to the kill below.
        std::thread::sleep(std::time::Duration::from_millis(500));

        if !capture
            .reader_alive
            .load(std::sync::atomic::Ordering::Acquire)
        {
            log::warn!(
                "seatbelt denial capture: the log stream exited before \
                 the sandboxed process (logd restart?); denial events \
                 may be missing"
            );
        }
        capture.shutdown();

        emit_seatbelt_denials(
            ctx,
            pid,
            &capture.lines,
            &capture.scope,
            capture.emit_network,
            capture.emit_file,
        );

        // Report the incompleteness after the denial events so the
        // drop marker closes the trail rather than opening it; the
        // events carry denial-time timestamps that predate this
        // report.
        // The channel and the unresolved buffer each count their own
        // overflow; both are records the consumer never received, so
        // one marker covers the total.
        let dropped = capture.dropped.load(std::sync::atomic::Ordering::Acquire)
            + capture.scope.dropped_count();
        if dropped > 0 {
            log::warn!(
                "seatbelt denial capture: {dropped} records dropped \
                 (capture buffer full)"
            );
            if let Err(e) = ctx.emit(AuditEvent::DenialsDropped {
                timestamp: ctx.timestamp(),
                pid,
                count: dropped,
            }) {
                log::error!("audit emit failed: {e}");
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[cfg_attr(windows, allow(dead_code))]
    fn read_seatbelt_denials(&mut self, _pid: u32) {}

    /// Read resource usage from the agent's cgroup.
    ///
    /// Must be called before `cleanup()` which destroys the cgroup.
    /// Returns zero values if cgroups are unavailable.
    pub fn resource_stats(&self) -> ResourceUsage {
        #[cfg(target_os = "linux")]
        if let (Some(mgr), Some(path)) = (&self.cgroup_mgr, &self.cgroup_path) {
            return mgr.read_stats(path);
        }
        ResourceUsage::default()
    }

    /// Read the OOM kill count from the agent's cgroup.
    ///
    /// Must be called before `cleanup()` which destroys the cgroup.
    /// Returns 0 if cgroups are unavailable.
    pub fn oom_count(&self) -> u32 {
        #[cfg(target_os = "linux")]
        if let (Some(mgr), Some(path)) = (&self.cgroup_mgr, &self.cgroup_path) {
            return mgr.read_oom_events(path);
        }
        0
    }

    /// Clean up the sandbox temp directory and cgroup.
    ///
    /// Must only be called after `wait()` returns. Uses `take()` on
    /// cgroup/Windows fields so Drop sees None and does not double-
    /// cleanup. For tmpdir, Drop uses an `exists()` guard instead
    /// (tmpdir stays PathBuf to preserve the public API).
    #[allow(unused_mut)]
    pub fn cleanup(mut self) {
        #[allow(unused_mut)]
        let mut cgroup_destroyed = false;
        #[cfg(target_os = "linux")]
        {
            let mgr = self.cgroup_mgr.take();
            let path = self.cgroup_path.take();
            if let (Some(mgr), Some(path)) = (&mgr, &path) {
                cgroup_destroyed = mgr.destroy(path).is_ok();
            }
        }

        #[cfg(windows)]
        let mut dacls_restored = true;
        #[cfg(windows)]
        let mut container_deleted = false;
        #[cfg(windows)]
        {
            let saved_dacls = std::mem::take(&mut self.saved_dacls);
            for saved in &saved_dacls {
                if let Err(e) = crate::platform::windows::restore_dacl(saved) {
                    log::warn!("failed to restore DACL: {e}");
                    dacls_restored = false;
                }
            }
            if let Some(name) = self.container_name.take() {
                container_deleted = crate::platform::windows::delete_app_container(&name).is_ok();
            }
        }

        let tmpdir_removed = if self.tmp_dir.exists() {
            std::fs::remove_dir_all(&self.tmp_dir).is_ok()
        } else {
            true
        };

        if let Some(ref ctx) = self.audit_ctx {
            if let Err(e) = ctx.emit(AuditEvent::SandboxCleanup {
                timestamp: ctx.timestamp(),
                cgroup_destroyed,
                tmpdir_removed,
                #[cfg(windows)]
                dacls_restored: Some(dacls_restored),
                #[cfg(not(windows))]
                dacls_restored: None,
                #[cfg(windows)]
                container_deleted: Some(container_deleted),
                #[cfg(not(windows))]
                container_deleted: None,
            }) {
                log::error!("audit emit failed: {e}");
            }
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // macOS: cancel the memory monitor before killing/reaping
        // the child to prevent PID recycling races.
        #[cfg(target_os = "macos")]
        {
            if let Some(cancel) = self.monitor_cancel.take() {
                cancel.store(true, std::sync::atomic::Ordering::Release);
            }
            if let Some(handle) = self.monitor_handle.take() {
                let _ = handle.join();
            }
            // Kill the denial-capture stream for never-waited
            // processes. wait() drains the capture first, leaving
            // None here, so this cannot double-kill a recycled pid.
            // The buffered lines are discarded: emitting audit
            // events from Drop would reorder the event stream.
            if let Some(mut capture) = self.seatbelt_capture.take() {
                capture.shutdown();
            }
        }

        // Capture the PGID before killing/reaping the child (same
        // supervisor-mode re-keying as in wait(): the wrapper's
        // group, not the supervisor's).
        #[cfg(target_os = "linux")]
        let child_pgid: i32 = match self.target_pid {
            Some(p) if p > 1 => p as i32,
            _ => match &self.child {
                ChildHandle::Managed(c) => c.id() as i32,
                ChildHandle::Forked(p) => *p as i32,
            },
        };

        // Kill the child process first to ensure resources can be
        // reclaimed. Without this, cgroups can't be destroyed while
        // occupied, and a live process would run unsupervised after
        // its containment is removed.
        #[cfg(not(windows))]
        #[allow(clippy::collapsible_match)]
        match &mut self.child {
            ChildHandle::Managed(c) => {
                if !self.waited {
                    // pidfd targets the sandboxed process (target in
                    // pidns); c.wait() waits for the wrapper/relay
                    // which exits after the target.
                    #[cfg(target_os = "linux")]
                    if let Some(ref fd) = self.pidfd {
                        use std::os::unix::io::AsRawFd;
                        let _ = unsafe {
                            libc::syscall(
                                libc::SYS_pidfd_send_signal,
                                fd.as_raw_fd(),
                                libc::SIGKILL,
                                std::ptr::null::<libc::c_void>(),
                                0u32,
                            )
                        };
                    } else {
                        let _ = c.kill();
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = c.kill();
                    }
                    let _ = c.wait();
                }
            }
            ChildHandle::Forked(pid) if *pid > 0 => {
                #[cfg(target_os = "linux")]
                if let Some(ref fd) = self.pidfd {
                    use std::os::unix::io::AsRawFd;
                    let _ = unsafe {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            fd.as_raw_fd(),
                            libc::SIGKILL,
                            std::ptr::null::<libc::c_void>(),
                            0u32,
                        )
                    };
                } else {
                    unsafe { libc::kill(*pid as libc::pid_t, libc::SIGKILL) };
                }
                #[cfg(not(target_os = "linux"))]
                unsafe {
                    libc::kill(*pid as libc::pid_t, libc::SIGKILL);
                }
                unsafe {
                    libc::waitpid(*pid as libc::pid_t, std::ptr::null_mut(), 0);
                }
            }
            _ => {}
        }

        // Kill orphaned descendants (same rationale as in wait()).
        // Only when wait() hasn't already done this — otherwise the
        // PGID may have been recycled.
        #[cfg(target_os = "linux")]
        if !self.waited && !self.pidns_active && child_pgid > 1 {
            unsafe { libc::kill(-child_pgid, libc::SIGKILL) };
        }

        #[cfg(target_os = "linux")]
        drop(self.dns_audit_pipe.take());
        #[cfg(target_os = "linux")]
        if let Some(mut capture) = self.unotify_capture.take() {
            capture.stop_reader();
        }

        #[cfg(target_os = "linux")]
        crate::bridge::cleanup_connect_proxy(
            self.connect_proxy_pid,
            self.connect_proxy_pidfd.take(),
            &self.connect_proxy_socket,
        );

        #[cfg(target_os = "linux")]
        if let (Some(mgr), Some(path)) = (&self.cgroup_mgr, &self.cgroup_path) {
            let _ = mgr.destroy(path);
        }

        #[cfg(windows)]
        {
            for saved in &self.saved_dacls {
                let _ = crate::platform::windows::restore_dacl(saved);
            }
            if let Some(ref name) = self.container_name {
                let _ = crate::platform::windows::delete_app_container(name);
            }
        }

        if self.tmp_dir.exists() {
            let _ = std::fs::remove_dir_all(&self.tmp_dir);
        }
    }
}

// ─── Seatbelt denial capture (macOS) ──────────────────────────────

/// Live capture of Seatbelt denial reports.
///
/// Seatbelt violations are reported through the unified log by the
/// Sandbox kernel extension. The records live only in logd's
/// in-memory segment: they are evicted after a few minutes and never
/// reach the persistent store, so a post-exit `log show` query races
/// their eviction and archives hold nothing. A live `log stream`
/// subscriber receives every record, so the capture runs for the
/// whole sandbox lifetime and is drained after the child exits.
///
/// Only a content predicate delivers the records reliably:
/// structured predicates (subsystem, category) receive nothing unless
/// another subscriber happens to filter by message content. The
/// subscription therefore filters on `deny(` and the subsystem,
/// category and pid checks happen on the delivered lines.
///
/// The stream is machine-wide: every sandbox violation record on
/// the host matches the predicate, including records from other
/// sandboxes and from arbitrary processes that emit through
/// `os_log` with the subsystem and category of their choosing.
/// Attribution is therefore a security decision, not a
/// convenience: the reader scopes buffered lines to the launched
/// pid once it is published (see [`SeatbeltCapture::publish_pid`]),
/// and the drain rejects records whose `processID` field names a
/// live process other than the kernel or the sandbox itself. The
/// field is written by logd and cannot be chosen through message
/// text, so forged records carry their emitter's pid.
#[cfg(target_os = "macos")]
pub(crate) struct SeatbeltCapture {
    stream: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    reader: Option<std::thread::JoinHandle<()>>,
    /// Cleared by the reader thread on exit. Read at drain time to
    /// detect a capture that ended early (logd restart).
    reader_alive: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Records discarded because the channel was full.
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// The launched process's pid once known; 0 until then. The
    /// reader thread scopes buffered lines to this pid: records
    /// arriving before the launch cannot belong to this sandbox.
    pid: std::sync::Arc<std::sync::atomic::AtomicU32>,
    /// Descendant-scoping state, shared with the drain: the member
    /// set the reader resolves live and the unresolved buffer it
    /// fills when the offender exits before the record arrives.
    scope: std::sync::Arc<SeatbeltMembers>,
    /// Emit NetworkBlocked events from network denials. Mirrors the
    /// historical gate: network-denial capture armed only when
    /// network egress is denied or the consumer asked for network
    /// auditing.
    emit_network: bool,
    /// Emit FileDenied events from file denials. Mirrors the Linux
    /// broker: file events gated on `audit_file_access`.
    emit_file: bool,
}

/// Bounded channel capacity for captured records. A full channel
/// drops incoming records and counts them for the DenialsDropped
/// event; the denial trail reports its own incompleteness.
#[cfg(target_os = "macos")]
pub(crate) const SEATBELT_CAPTURE_CAPACITY: usize = 4096;

#[cfg(target_os = "macos")]
impl SeatbeltCapture {
    /// Publish the launched process's pid. Called once, right after
    /// the sandbox child spawns; records delivered before this are
    /// foreign by construction and are not buffered.
    pub(crate) fn publish_pid(&self, pid: u32) {
        self.pid.store(pid, std::sync::atomic::Ordering::Release);
    }

    /// Kill the stream child, reap it, and join the reader thread.
    /// Buffered lines are left in the channel for the caller to
    /// drain (or to discard, on the never-waited path). Without the
    /// reap the killed child stays a zombie for the embedder's
    /// lifetime, and zombie entries count toward the per-uid
    /// process limit, so a long-lived embedder trends toward hard
    /// launch failures.
    pub(crate) fn shutdown(&mut self) {
        let _ = self.stream.kill();
        let _ = self.stream.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// Parse the unotify audit pipe's NDJSON bytes and emit audit
/// events for each line. Split out of the drain so the line shapes
/// and the drop accounting are unit-testable without a live pipe.
///
/// The `"dropped"` line is the supervisor's own overflow report: its
/// writes are O_NONBLOCK, so a full pipe costs the event and bumps a
/// counter that the next successful write flushes as this summary.
/// A drop is a hole in the consumer's audit trail, so it is emitted
/// as a `DenialsDropped` event -- the log line alone is invisible to
/// consumers that run without a logger initialized.
#[cfg(all(target_os = "linux", feature = "serde"))]
fn emit_unotify_bytes(ctx: &crate::audit::AuditContext, pid: u32, data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        #[derive(serde::Deserialize)]
        struct UnotifyLine {
            #[serde(rename = "type")]
            event_type: String,
            #[serde(default)]
            pid: u32,
            #[serde(default)]
            path: Option<String>,
            #[serde(default)]
            flags: Option<u32>,
            #[serde(default)]
            is_write: Option<bool>,
            #[serde(default)]
            binary: Option<String>,
            #[serde(default)]
            dest: Option<String>,
            #[serde(default)]
            protocol: Option<String>,
            #[serde(default)]
            syscall: Option<String>,
            #[serde(default)]
            reason: Option<String>,
            #[serde(default)]
            count: Option<u64>,
            #[serde(default)]
            nr: Option<i64>,
        }
        match serde_json::from_str::<UnotifyLine>(line) {
            Ok(entry) => {
                let event_pid = if entry.pid > 0 { entry.pid } else { pid };
                let result = match entry.event_type.as_str() {
                    "file_access" => ctx.emit(AuditEvent::FileAccess {
                        timestamp: ctx.timestamp(),
                        pid: event_pid,
                        path: crate::audit::sanitize_audit_string(&entry.path.unwrap_or_default()),
                        flags: entry.flags.unwrap_or(0),
                        is_write: entry.is_write.unwrap_or(false),
                    }),
                    "process_spawn" => ctx.emit(AuditEvent::ProcessSpawn {
                        timestamp: ctx.timestamp(),
                        pid: event_pid,
                        binary: crate::audit::sanitize_audit_string(
                            &entry.binary.unwrap_or_default(),
                        ),
                    }),
                    "network_blocked" => ctx.emit(AuditEvent::NetworkBlocked {
                        timestamp: ctx.timestamp(),
                        pid: event_pid,
                        destination: crate::audit::sanitize_audit_string(
                            &entry.dest.unwrap_or_default(),
                        ),
                        protocol: crate::audit::sanitize_audit_string(
                            &entry
                                .syscall
                                .clone()
                                .or(entry.protocol)
                                .unwrap_or_else(|| "tcp".into()),
                        ),
                        detail: Some("unotify".into()),
                    }),
                    "loopback_blocked" => ctx.emit(AuditEvent::NetworkBlocked {
                        timestamp: ctx.timestamp(),
                        pid: event_pid,
                        destination: crate::audit::sanitize_audit_string(
                            &entry.dest.unwrap_or_default(),
                        ),
                        protocol: crate::audit::sanitize_audit_string(
                            &entry
                                .syscall
                                .clone()
                                .or(entry.protocol)
                                .unwrap_or_else(|| "tcp".into()),
                        ),
                        detail: Some("loopback".into()),
                    }),
                    "fastopen_blocked" => ctx.emit(AuditEvent::NetworkBlocked {
                        timestamp: ctx.timestamp(),
                        pid: event_pid,
                        destination: crate::audit::sanitize_audit_string(
                            &entry.dest.unwrap_or_default(),
                        ),
                        protocol: crate::audit::sanitize_audit_string(
                            &entry
                                .syscall
                                .clone()
                                .or(entry.protocol)
                                .unwrap_or_else(|| "tcp".into()),
                        ),
                        detail: Some("tcp-fastopen".into()),
                    }),
                    "unix_socket_blocked" => ctx.emit(AuditEvent::UnixSocketBlocked {
                        timestamp: ctx.timestamp(),
                        pid: event_pid,
                        path: crate::audit::sanitize_audit_string(&entry.path.unwrap_or_default()),
                        syscall: crate::audit::sanitize_audit_string(
                            &entry.syscall.unwrap_or_else(|| "connect".into()),
                        ),
                        detail: entry
                            .reason
                            .map(|r| crate::audit::sanitize_audit_string(&r)),
                    }),
                    "inspection_failed" => ctx.emit(AuditEvent::InspectionFailed {
                        timestamp: ctx.timestamp(),
                        pid: event_pid,
                        syscall: entry
                            .nr
                            .map(|n| n.to_string())
                            .or(entry.syscall)
                            .unwrap_or_default(),
                    }),
                    "dropped" => {
                        // A count-less dropped line still marks a
                        // hole; report one rather than nothing.
                        let count = entry.count.unwrap_or(1);
                        log::warn!("unotify: {count} audit events dropped (pipe full)");
                        ctx.emit(AuditEvent::DenialsDropped {
                            timestamp: ctx.timestamp(),
                            pid,
                            count,
                        })
                    }
                    _ => {
                        log::debug!("unotify: unknown event type: {}", entry.event_type);
                        Ok(())
                    }
                };
                if let Err(e) = result {
                    log::error!("unotify audit emit failed: {e}");
                }
            }
            Err(e) => {
                log::debug!("unotify audit: skipping malformed line: {e}");
            }
        }
    }
}

/// Without the serde feature the lines cannot be parsed into events;
/// say so instead of discarding them in silence.
#[cfg(all(target_os = "linux", not(feature = "serde")))]
fn emit_unotify_bytes(_ctx: &crate::audit::AuditContext, _pid: u32, data: &[u8]) {
    if !data.is_empty() {
        log::warn!(
            "unotify audit: {} bytes discarded (compile with 'serde' feature to emit events)",
            data.len()
        );
    }
}

/// Bounded capacity for the unotify audit capture channel. The
/// reader drains the pipe continuously, so the channel is the only
/// accumulation point; beyond this the reader counts drops (which
/// surface as `DenialsDropped` events) instead of growing without
/// limit. An npm-class install produces a few hundred events; this
/// holds twenty times that before dropping.
#[cfg(target_os = "linux")]
pub(crate) const UNOTIFY_CAPTURE_CAPACITY: usize = 8192;

/// Ceiling for a single buffered line in the reader thread. Real
/// unotify lines are a few hundred bytes of JSON; anything past
/// this without a newline is a misbehaving writer, not an event,
/// so the bytes are dropped (and counted like a channel-full
/// drop) instead of growing the buffer without limit.
#[cfg(target_os = "linux")]
const MAX_PENDING_LINE: usize = 1024 * 1024;

/// Account a buffered partial line as a lost event and discard it.
/// The EOF exit sends `pending` as a final event instead -- there the
/// writer is gone, so the bytes are a complete-as-they-get line. On
/// every other exit (cancel, poll error, read error) a writer may
/// still be mid-line, so the bytes are a lost event, not a
/// truncated one: count them like a channel-full drop.
#[cfg(target_os = "linux")]
fn discard_pending(
    pending: &mut Vec<u8>,
    drop_count: &std::sync::Arc<std::sync::atomic::AtomicU64>,
) {
    if !pending.is_empty() {
        drop_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        pending.clear();
    }
}

/// Live unotify audit capture (Linux): a reader thread that drains
/// the supervisor's O_NONBLOCK audit pipe for the whole run and
/// buffers complete lines in a bounded channel.
///
/// Without it the pipe was read only at `wait()`: a workload that
/// produces more events than the pipe holds (an npm install's
/// loading phase alone overflows the default 64KB) lost every event
/// that hit a full pipe -- guaranteed to include the postinstall
/// tail, the part behavioral auditing exists for. The writer never
/// blocks (O_NONBLOCK is load-bearing: a blocking write would wedge
/// the supervisor's notification loop), so the reader side must
/// keep up instead.
#[cfg(target_os = "linux")]
pub(crate) struct UnotifyCapture {
    lines: std::sync::mpsc::Receiver<String>,
    reader: Option<std::thread::JoinHandle<()>>,
    /// Set by the reader thread when it exits (EOF, error, or
    /// cancel). The drain waits on it: EOF means every writer is
    /// gone and the tail has been read.
    reader_done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Set by the drain or Drop to stop the reader between polls.
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Lines discarded because the channel was full.
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

#[cfg(target_os = "linux")]
impl UnotifyCapture {
    /// Start the reader thread on the pipe's read end. The thread
    /// owns the descriptor: it closes when the thread exits, so a
    /// never-waited `Process` drop leaks nothing once the reader
    /// stops.
    pub(crate) fn spawn(read_fd: std::os::unix::io::OwnedFd) -> Self {
        use std::os::unix::io::AsRawFd;
        use std::sync::Arc;
        use std::sync::atomic::Ordering;
        use std::sync::mpsc::sync_channel;

        let raw = read_fd.as_raw_fd();
        // Non-blocking reads: after a poll wakeup the read can only
        // return what is already buffered, never block.
        // SAFETY: fcntl on a valid descriptor owned by this scope.
        unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        let (tx, rx) = sync_channel::<String>(UNOTIFY_CAPTURE_CAPACITY);
        let reader_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let done_flag = Arc::clone(&reader_done);
        let cancel_flag = Arc::clone(&cancel);
        let drop_count = Arc::clone(&dropped);

        let reader = std::thread::spawn(move || {
            // read_fd moves in here; it closes when the thread ends.
            let _fd = read_fd;
            let mut pending: Vec<u8> = Vec::new();
            let mut buf = [0u8; 4096];
            'outer: loop {
                if cancel_flag.load(Ordering::Relaxed) {
                    discard_pending(&mut pending, &drop_count);
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: raw,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: pfd is a valid stack-local pollfd.
                let ret = unsafe { libc::poll(&mut pfd, 1, 250) };
                if ret == 0 {
                    continue;
                }
                if ret < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    discard_pending(&mut pending, &drop_count);
                    break;
                }
                if pfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                    discard_pending(&mut pending, &drop_count);
                    break;
                }
                // Drain everything currently readable; EOF (all
                // writers gone) exits through read() == 0.
                loop {
                    // The drain may cancel while a writer keeps the
                    // pipe non-empty; without this check the drain
                    // loop would starve the cancel flag and the
                    // join in stop_reader could block without bound.
                    if cancel_flag.load(Ordering::Relaxed) {
                        discard_pending(&mut pending, &drop_count);
                        break 'outer;
                    }
                    // SAFETY: buf is a valid buffer of the given
                    // length and raw is a valid descriptor.
                    let n = unsafe { libc::read(raw, buf.as_mut_ptr().cast(), buf.len()) };
                    if n == 0 {
                        // A trailing partial line still counts as an
                        // event if the writer died mid-line.
                        if !pending.is_empty() {
                            let line = String::from_utf8_lossy(&pending).into_owned();
                            if tx.try_send(line).is_err() {
                                drop_count.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        break 'outer;
                    }
                    if n < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        if err.kind() == std::io::ErrorKind::WouldBlock {
                            break;
                        }
                        discard_pending(&mut pending, &drop_count);
                        break 'outer;
                    }
                    pending.extend_from_slice(&buf[..n as usize]);
                    while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
                        let line: Vec<u8> = pending.drain(..=pos).collect();
                        let line = String::from_utf8_lossy(&line).into_owned();
                        let line = line.trim_end_matches('\n').to_string();
                        if tx.try_send(line).is_err() {
                            drop_count.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    // No newline yet. Drop a line past the ceiling
                    // instead of buffering without bound: the bytes
                    // count as one lost event, and whatever partial
                    // line follows is skipped downstream as
                    // malformed.
                    if pending.len() > MAX_PENDING_LINE {
                        drop_count.fetch_add(1, Ordering::Relaxed);
                        pending.clear();
                    }
                }
            }
            done_flag.store(true, Ordering::Release);
        });

        UnotifyCapture {
            lines: rx,
            reader: Some(reader),
            reader_done,
            cancel,
            dropped,
        }
    }

    /// Whether the reader thread has exited. EOF (all writers
    /// closed) is the normal exit; the drain waits for it so the
    /// supervisor's tail is complete before the events are parsed.
    fn reader_done(&self) -> bool {
        self.reader_done.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Stop and join the reader. Bounded: the poll timeout is 250ms
    /// and the cancel check runs inside the drain loop too, so a
    /// writer that keeps the pipe continuously non-empty cannot hold
    /// the join open.
    fn stop_reader(&mut self) {
        self.cancel
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }

    /// Lines the reader discarded at channel capacity.
    fn dropped_count(&self) -> u64 {
        self.dropped.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Take the buffered lines, in write order.
    fn take_lines(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(line) = self.lines.try_recv() {
            out.push(line);
        }
        out
    }
}

/// How the sandbox is set up before the child spawns when a
/// [`SeatbeltCapture`] is armed: logd needs a moment to activate
/// the subscription, and denials before activation are lost.
#[cfg(target_os = "macos")]
pub(crate) const SEATBELT_CAPTURE_SETTLE: std::time::Duration =
    std::time::Duration::from_millis(250);

/// Spawn the `log stream` subscriber for Seatbelt denial capture.
///
/// Returns None (with a warning) when the stream cannot start. The
/// sandbox then runs without denial capture, the same posture as the
/// old post-exit query when `log show` failed to spawn.
#[cfg(target_os = "macos")]
pub(crate) fn spawn_seatbelt_capture(
    emit_network: bool,
    emit_file: bool,
) -> Option<SeatbeltCapture> {
    use std::os::unix::process::CommandExt as _;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc::sync_channel;

    let mut stream = match std::process::Command::new("/usr/bin/log")
        .args([
            "stream",
            "--style",
            "ndjson",
            "--predicate",
            "eventMessage CONTAINS \"deny(\"",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        // Own process group: an interactive Ctrl-C hits the
        // foreground group and would otherwise end the capture
        // while the sandboxed process keeps running.
        .process_group(0)
        .spawn()
    {
        Ok(s) => s,
        Err(e) => {
            log::warn!("failed to spawn 'log stream': {e}");
            return None;
        }
    };
    let stdout = match stream.stdout.take() {
        Some(s) => s,
        None => {
            let _ = stream.kill();
            let _ = stream.wait();
            return None;
        }
    };

    let (tx, rx) = sync_channel::<String>(SEATBELT_CAPTURE_CAPACITY);
    let reader_alive = Arc::new(AtomicBool::new(true));
    let dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let pid = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let alive = Arc::clone(&reader_alive);
    let drop_count = Arc::clone(&dropped);
    let scope = Arc::clone(&pid);
    let members = Arc::new(SeatbeltMembers::default());
    let scoping = Arc::clone(&members);
    let reader = std::thread::spawn(move || {
        use std::io::BufRead;
        let reader = std::io::BufReader::new(stdout);
        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            // The stream writes a non-JSON header (and, when
            // signaled, a footer); event records all carry
            // eventMessage.
            if line.is_empty() || !line.contains("\"eventMessage\"") {
                continue;
            }
            // A kill mid-record leaves a partial NDJSON line on the
            // pipe: without the closing brace the record is
            // incomplete, and parsing it would emit a denial with a
            // truncated path. Count it as dropped, never emit it.
            if !line.ends_with('}') {
                drop_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                continue;
            }
            // The log tool records its own invocation under
            // com.apple.log, and the predicate text contains
            // "deny(" so those records arrive here too.
            if line.contains("\"subsystem\":\"com.apple.log\"") {
                continue;
            }
            // Scope to the launched pid before buffering. Records
            // that predate the launch cannot belong to this
            // sandbox, and unscoped buffering lets a flooding
            // process erase this sandbox's records from the bounded
            // channel. Both the message-text form and the legacy
            // field forms match what the drain accepts.
            let pid = scope.load(std::sync::atomic::Ordering::Acquire);
            if pid != 0 {
                let pid_msg = format!("({pid}) deny(");
                let pid_field = format!("\"processID\":{pid},");
                let pid_field_end = format!("\"processID\":{pid}}}");
                let pgid_field = format!("\"processGroupID\":{pid},");
                let pgid_field_end = format!("\"processGroupID\":{pid}}}");
                if !line.contains(&pid_msg)
                    && !line.contains(&pid_field)
                    && !line.contains(&pid_field_end)
                    && !line.contains(&pgid_field)
                    && !line.contains(&pgid_field_end)
                {
                    // Descendant attribution: a descendant's
                    // violation record carries processID 0 and names
                    // the offender only in the message slot. The
                    // launched pid is the tree's process-group id
                    // (the launch setsid()s the target), so a live
                    // getpgid resolves membership while the tree is
                    // alive; an offender that exited first is
                    // buffered for the drain-time retry, and a
                    // foreign group is dropped here.
                    if seatbelt_process_id(&line) == Some(0) {
                        let offender = seatbelt_event_message(&line)
                            .as_deref()
                            .and_then(seatbelt_message_offender);
                        match offender {
                            Some(offender) => match seatbelt_pgid_of(offender) {
                                Some(pgid) if pgid == pid as i32 => {
                                    scoping.insert(offender);
                                }
                                Some(_) => continue,
                                None => {
                                    scoping.buffer_unresolved(
                                        line.clone(),
                                        offender,
                                        SEATBELT_CAPTURE_CAPACITY,
                                    );
                                    continue;
                                }
                            },
                            None => continue,
                        }
                    } else {
                        continue;
                    }
                }
            }
            if tx.try_send(line).is_err() {
                drop_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        alive.store(false, std::sync::atomic::Ordering::Release);
    });

    Some(SeatbeltCapture {
        stream,
        lines: rx,
        reader: Some(reader),
        reader_alive,
        dropped,
        pid,
        scope: members,
        emit_network,
        emit_file,
    })
}

/// Classified Seatbelt denial.
#[derive(Debug, PartialEq, Eq)]
#[cfg(any(target_os = "macos", test))]
enum SeatbeltDenial {
    Network {
        destination: String,
        protocol: String,
    },
    File {
        path: String,
        operation: String,
    },
    /// The record matched this sandbox's pid but its operation did
    /// not parse into a known denial shape. Surfaced as a count at
    /// drain time: a payload cannot make its denials disappear by
    /// shaping the record (a crafted process name, a crafted path)
    /// without leaving a trace.
    Anomaly,
    Skip,
}

/// Denials raised by the system while bringing the process up
/// (dyld, the runtime) rather than by the payload's behavior.
/// They arrive on every strict launch and would bury the signal
/// under noise, so they are filtered. Extend the lists here when
/// a new bootstrap denial shows up, not at the consumer.
#[cfg(any(target_os = "macos", test))]
const SEATBELT_BOOTSTRAP_DENY_PATHS: &[&str] = &["/dev/dtracehelper"];
#[cfg(any(target_os = "macos", test))]
const SEATBELT_BOOTSTRAP_DENY_OPS: &[&str] = &["system-info"];

/// Classify a Seatbelt violation record into a denial kind.
///
/// `line` is the raw NDJSON record (legacy shapes embed escaped
/// quotes that are matched as-is); `msg` is the unescaped
/// eventMessage; `pid` is the launched process. Current macOS puts
/// the attribution slot `({pid}) deny(` between the process name
/// and the denied operation. The name is attacker-controlled (the
/// payload picks its own basename), the slot is the kernel's, so
/// the parse anchors there. Records without the slot (older macOS
/// shapes, matched by logd-written fields) fall back to the first
/// `deny(`. A record that matches the pid but does not parse into
/// a known operation is [`SeatbeltDenial::Anomaly`], never a silent
/// skip. Operations outside the network and file families
/// (mach-lookup, user-preference-read, system-info, ...) are Skip:
/// they are neither NetworkBlocked nor FileDenied material.
#[cfg(any(target_os = "macos", test))]
fn seatbelt_denial_kind(line: &str, msg: &str, pid: u32) -> SeatbeltDenial {
    let pid_anchor = format!("({pid}) deny(");
    let (op, arg) = match msg.find(&pid_anchor) {
        Some(anchor) => {
            let after = &msg[anchor + pid_anchor.len()..];
            match seatbelt_op_and_arg(after) {
                Some(pair) => pair,
                None => return SeatbeltDenial::Anomaly,
            }
        }
        None => (seatbelt_operation(msg).to_string(), seatbelt_argument(msg)),
    };
    if op.is_empty() {
        return SeatbeltDenial::Anomaly;
    }
    if SEATBELT_BOOTSTRAP_DENY_OPS.contains(&op.as_str()) {
        return SeatbeltDenial::Skip;
    }
    // Known kernel operations outside the report families: real,
    // but neither NetworkBlocked nor FileDenied material.
    if op.starts_with("mach-") || op.starts_with("user-preference") {
        return SeatbeltDenial::Skip;
    }
    if op.starts_with("network") {
        // Legacy shapes carry quoted addresses; match them on the
        // raw line. The extractor sees only network operations: a
        // file path that happens to contain `remote tcp ` must not
        // turn a file denial into a fabricated network event.
        if let Some((destination, protocol)) = extract_seatbelt_destination(line) {
            return SeatbeltDenial::Network {
                destination,
                protocol,
            };
        }
        let destination = if arg.is_empty() {
            "<unknown>".to_string()
        } else {
            arg
        };
        return SeatbeltDenial::Network {
            destination,
            protocol: "network".to_string(),
        };
    }
    if op.starts_with("file-") || op.starts_with("process-exec") {
        if arg.is_empty() {
            return SeatbeltDenial::Anomaly;
        }
        if SEATBELT_BOOTSTRAP_DENY_PATHS.contains(&arg.as_str()) {
            return SeatbeltDenial::Skip;
        }
        return SeatbeltDenial::File {
            path: arg,
            operation: op,
        };
    }
    SeatbeltDenial::Anomaly
}

/// Parse `N) <op> <arg>`: the text after the anchored `deny(`.
/// Returns None when the record does not carry the expected shape
/// (a forged anchor inside a crafted process name or path lands
/// here). The operation can carry a trailing `*` (a filter family,
/// e.g. `process-exec*`); the argument is a quoted string (paths
/// with spaces) or a bare token up to whitespace.
#[cfg(any(target_os = "macos", test))]
fn seatbelt_op_and_arg(rest: &str) -> Option<(String, String)> {
    let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    let rest = rest[digits..].strip_prefix(')')?.trim_start();
    if rest.is_empty() {
        return None;
    }
    let op_end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '*'))
        .unwrap_or(rest.len());
    let op = rest[..op_end].to_string();
    let arg = rest[op_end..].trim_start();
    let arg = if let Some(stripped) = arg.strip_prefix('"') {
        stripped
            .find('"')
            .map(|end| stripped[..end].to_string())
            .unwrap_or_else(|| stripped.to_string())
    } else {
        arg.find(|c: char| c.is_ascii_whitespace())
            .map(|end| arg[..end].to_string())
            .unwrap_or_else(|| arg.to_string())
    };
    Some((op, arg))
}

/// Drain the captured violation records and emit audit events.
///
/// The reader thread already scopes buffered records to the
/// launched pid (published right after the child spawns); this pass
/// re-checks: the violation record carries the offending pid in
/// the message text and older macOS recorded it in the line's
/// processID/processGroupID fields, and the logd-written processID
/// field additionally rejects records emitted by other live
/// processes. A pid-matched record that does not parse into a known
/// denial shape is counted and warned about rather than dropped
/// silently: a payload must not be able to make its denials
/// disappear without a trace.
#[cfg(any(target_os = "macos", test))]
fn emit_seatbelt_denials(
    ctx: &crate::audit::AuditContext,
    pid: u32,
    lines: &std::sync::mpsc::Receiver<String>,
    scope: &SeatbeltMembers,
    emit_network: bool,
    emit_file: bool,
) {
    let mut foreign_subsystem: u64 = 0;
    let mut rejected: u64 = 0;
    let mut anomalous: u64 = 0;
    let mut unresolved: u64 = 0;
    let mut unresolved_foreign: u64 = 0;
    let mut duplicates: u64 = 0;

    // Drain-time retry: a record whose offender was gone at arrival
    // gets one more lookup here, inside the grace window -- an
    // offender that outlived the target (an orphaned descendant)
    // resolves now. A lookup that lands on a foreign group (the
    // offender's pid was reused) is counted like a failed one: the
    // record is lost either way and the trail must say so. A
    // still-dead offender stays unresolved: counted and warned
    // below, never silently dropped.
    for (line, offender) in scope.take_unresolved() {
        match seatbelt_pgid_of(offender) {
            Some(pgid) if pgid == pid as i32 => {
                scope.insert(offender);
                emit_seatbelt_record(
                    ctx,
                    pid,
                    &line,
                    Some(offender),
                    scope,
                    emit_network,
                    emit_file,
                    &mut foreign_subsystem,
                    &mut rejected,
                    &mut anomalous,
                    &mut duplicates,
                );
            }
            Some(_) => unresolved_foreign += 1,
            None => unresolved += 1,
        }
    }

    while let Ok(line) = lines.try_recv() {
        emit_seatbelt_record(
            ctx,
            pid,
            &line,
            None,
            scope,
            emit_network,
            emit_file,
            &mut foreign_subsystem,
            &mut rejected,
            &mut anomalous,
            &mut duplicates,
        );
    }
    if foreign_subsystem > 0 {
        log::debug!(
            "seatbelt denial capture: {foreign_subsystem} pid-matched \
             records carried an unknown subsystem"
        );
    }
    if rejected > 0 {
        log::warn!(
            "seatbelt denial capture: rejected {rejected} records \
             whose processID named another live process"
        );
    }
    if anomalous > 0 {
        log::warn!(
            "seatbelt denial capture: {anomalous} pid-matched records \
             did not parse into a known denial shape"
        );
    }
    if unresolved > 0 {
        log::warn!(
            "seatbelt denial capture: {unresolved} descendant records \
             could not be attributed (the offender exited before the \
             record arrived and stayed dead); count them as lost"
        );
    }
    if unresolved_foreign > 0 {
        log::warn!(
            "seatbelt denial capture: {unresolved_foreign} buffered \
             descendant records resolved to a foreign process group at \
             drain time (the offender's pid was reused); count them as lost"
        );
    }
    // Records lost to attribution are denials the consumer never
    // received: the gap rides the same incompleteness marker as
    // buffer drops, so an embedding consumer without log capture
    // sees it.
    let lost = unresolved + unresolved_foreign;
    if lost > 0 {
        if let Err(e) = ctx.emit(AuditEvent::DenialsDropped {
            timestamp: ctx.timestamp(),
            pid,
            count: lost,
        }) {
            log::error!("audit emit failed: {e}");
        }
    }
    if duplicates > 0 {
        // The coalesced violations were never delivered as events, so
        // the total rides the same incompleteness marker as buffer
        // drops: an embedding consumer without log capture sees the
        // gap in the trail.
        if let Err(e) = ctx.emit(AuditEvent::DenialsDropped {
            timestamp: ctx.timestamp(),
            pid,
            count: duplicates,
        }) {
            log::error!("audit emit failed: {e}");
        }
        log::debug!(
            "seatbelt denial capture: {duplicates} duplicate-report \
             notices skipped (coalesced violations)"
        );
    }
}

/// Classify and emit one scoped violation record.
///
/// `resolved_offender` names the pid the drain-time retry resolved
/// (already inserted into the member set by the caller); `None` for
/// channel records, where membership is re-derived below.
#[cfg(any(target_os = "macos", test))]
#[allow(clippy::too_many_arguments)]
fn emit_seatbelt_record(
    ctx: &crate::audit::AuditContext,
    pid: u32,
    line: &str,
    resolved_offender: Option<u32>,
    scope: &SeatbeltMembers,
    emit_network: bool,
    emit_file: bool,
    foreign_subsystem: &mut u64,
    rejected: &mut u64,
    anomalous: &mut u64,
    duplicates: &mut u64,
) {
    let pid_msg = format!("({pid}) deny(");
    let pid_field = format!("\"processID\":{pid},");
    let pid_field_end = format!("\"processID\":{pid}}}");
    let pgid_field = format!("\"processGroupID\":{pid},");
    let pgid_field_end = format!("\"processGroupID\":{pid}}}");
    let fast_path = line.contains(&pid_msg)
        || line.contains(&pid_field)
        || line.contains(&pid_field_end)
        || line.contains(&pgid_field)
        || line.contains(&pgid_field_end);
    // The classification anchor: the launched pid's own slot, or
    // the resolved descendant's. The kernel writes the slot between
    // the process name and the denied operation; anchoring there is
    // what keeps a crafted process name or a crafted path from
    // steering the parse.
    let mut anchor = pid;
    if !fast_path {
        // Descendant attribution: the kernel reports a descendant's
        // violation with processID 0 and the offender only in the
        // message slot. The record is ours when the offender was
        // resolved into this sandbox's process group (the member
        // set is sticky, so dead members still attribute).
        if seatbelt_process_id(line) != Some(0) {
            return;
        }
        let Some(msg) = seatbelt_event_message(line) else {
            return;
        };
        let Some(offender) = resolved_offender.or_else(|| seatbelt_message_offender(&msg)) else {
            return;
        };
        if offender != pid && !scope.contains(offender) {
            return;
        }
        anchor = offender;
    }
    if !line.contains("\"category\":\"violation\"") {
        return;
    }
    let known_subsystem = line.contains("\"subsystem\":\"com.apple.sandbox\"")
        || line.contains("\"subsystem\":\"com.apple.sandbox.reporting\"");
    if !known_subsystem {
        *foreign_subsystem += 1;
        return;
    }
    // The processID field is written by logd and cannot be
    // chosen through message text: kernel records carry 0 and
    // records from live processes carry their emitter's pid.
    // A record naming any other live process is not this
    // sandbox's, whatever its message text claims.
    if let Some(owner) = seatbelt_process_id(line) {
        if owner != 0 && owner != u64::from(pid) {
            *rejected += 1;
            return;
        }
    }
    let Some(msg) = seatbelt_event_message(line) else {
        return;
    };
    if seatbelt_is_duplicate_report(&msg) {
        // The kernel coalesced repeated violations into this notice;
        // keep the frequency auditable instead of discarding it.
        *duplicates += seatbelt_duplicate_report_count(&msg).unwrap_or(1);
        return;
    }
    let timestamp = seatbelt_log_epoch_ns(line)
        .and_then(|wall| wall.checked_sub(ctx.wall_clock_epoch_ns()))
        .map(crate::audit::AuditTimestamp)
        .unwrap_or_else(|| ctx.timestamp());
    let event = match seatbelt_denial_kind(line, &msg, anchor) {
        SeatbeltDenial::Network {
            destination,
            protocol,
        } if emit_network => Some(AuditEvent::NetworkBlocked {
            timestamp,
            pid,
            destination: crate::audit::sanitize_audit_string(&destination),
            protocol: crate::audit::sanitize_audit_string(&protocol),
            detail: Some("seatbelt-deny".into()),
        }),
        SeatbeltDenial::File { path, operation } if emit_file => Some(AuditEvent::FileDenied {
            timestamp,
            pid,
            path: crate::audit::sanitize_audit_string(&path),
            operation: crate::audit::sanitize_audit_string(&operation),
            detail: Some("seatbelt-deny".into()),
        }),
        SeatbeltDenial::Anomaly => {
            *anomalous += 1;
            None
        }
        _ => None,
    };
    if let Some(event) = event {
        if let Err(e) = ctx.emit(event) {
            log::error!("audit emit failed: {e}");
        }
    }
}

/// Descendant-scoping state shared between the reader thread and
/// the drain.
///
/// The darwin launch `setsid()`s the target, so the launched pid IS
/// the process-group id of the whole target tree. The kernel
/// attributes a descendant's violation record to `processID: 0` and
/// names the offender only in the message text `NAME(pid) deny(`, so
/// the reader resolves membership live while the tree is alive
/// (`getpgid(offender) == launched pid`), remembers resolved pids
/// here, and buffers the records it could not resolve (the offender
/// exited before the record arrived) for a drain-time retry.
#[cfg(any(target_os = "macos", test))]
#[derive(Default)]
pub(crate) struct SeatbeltMembers {
    /// Offender pids resolved into this sandbox's process group.
    /// Sticky: a pid resolved once stays a member after it exits, so
    /// later records from the same (now-dead) offender still
    /// attribute. Only the never-resolved-while-alive case is lost.
    members: std::sync::Mutex<std::collections::HashSet<u32>>,
    /// Records whose offender was already gone at arrival, buffered
    /// with the parsed offender pid for the drain-time retry. A
    /// short-lived offender (its entire denial-to-exit span shorter
    /// than the logd delivery tail, measured at ~44ms) cannot be
    /// resolved post-mortem: macOS offers no pid lookup for a reaped
    /// process. Those records are counted and warned at drain time,
    /// never silently dropped.
    unresolved: std::sync::Mutex<Vec<(String, u32)>>,
    /// Records discarded from the unresolved buffer at capacity.
    dropped: std::sync::atomic::AtomicU64,
}

#[cfg(any(target_os = "macos", test))]
impl SeatbeltMembers {
    fn contains(&self, pid: u32) -> bool {
        self.members.lock().unwrap().contains(&pid)
    }

    fn insert(&self, pid: u32) {
        self.members.lock().unwrap().insert(pid);
    }

    /// Take the unresolved buffer for the drain-time retry.
    fn take_unresolved(&self) -> Vec<(String, u32)> {
        std::mem::take(&mut *self.unresolved.lock().unwrap())
    }

    /// Records discarded from the unresolved buffer at capacity.
    /// Read at drain time and folded into the same accounting as
    /// channel drops, so the overflow is part of the trail's
    /// incompleteness marker rather than a silent gap.
    fn dropped_count(&self) -> u64 {
        self.dropped.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Buffer an unresolvable record, bounded by the capture
    /// capacity. A flooding volume of dead-offender records must not
    /// grow the buffer without limit; the overflow is counted for
    /// the drop warning like a full channel.
    fn buffer_unresolved(&self, line: String, offender: u32, capacity: usize) {
        let mut buf = self.unresolved.lock().unwrap();
        if buf.len() < capacity {
            buf.push((line, offender));
        } else {
            self.dropped
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// The live process-group lookup for descendant attribution: the
/// record's offender belongs to this sandbox when its process group
/// is the launched pid. Returns None when the lookup fails (the
/// offender exited and was reaped, or is not visible).
#[cfg(any(target_os = "macos", all(unix, test)))]
fn seatbelt_pgid_of(pid: u32) -> Option<i32> {
    if pid == 0 {
        return None;
    }
    // SAFETY: getpgid with a scalar pid.
    let pgid = unsafe { libc::getpgid(pid as libc::pid_t) };
    if pgid < 0 { None } else { Some(pgid) }
}

/// Non-Unix test builds have no getpgid; the retry path resolves
/// nothing there and every buffered record stays unresolved.
#[cfg(all(not(unix), test))]
fn seatbelt_pgid_of(_pid: u32) -> Option<i32> {
    None
}

/// The offender pid from the message's attribution slot,
/// `NAME(pid) deny(`. The FIRST such slot is the kernel's -- it sits
/// between the process name and the denied operation, ahead of any
/// attacker-controlled argument text -- so a payload crafting its
/// own basename or a denied path cannot redirect the parse to a
/// later slot; a crafted early slot that does not belong to this
/// sandbox fails the process-group check instead of attributing.
#[cfg(any(target_os = "macos", test))]
fn seatbelt_message_offender(msg: &str) -> Option<u32> {
    let mut rest = msg;
    while let Some(i) = rest.find(" deny(") {
        // The slot's shape is `(digits)` immediately before the
        // marker: drop the closing paren, then take the digits back
        // to the opening one.
        let mut before = &rest[..i];
        if before.ends_with(')') {
            before = &before[..before.len() - 1];
        }
        if let Some(open) = before.rfind('(') {
            let digits = &before[open + 1..];
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(pid) = digits.parse::<u32>() {
                    if pid != 0 {
                        return Some(pid);
                    }
                }
            }
        }
        rest = &rest[i + 1..];
    }
    None
}

/// The logd-written `processID` field of a record, when present and
/// numeric. Kernel-attributed violation records carry 0; records
/// from live processes carry the emitter's pid.
#[cfg(any(target_os = "macos", test))]
fn seatbelt_process_id(line: &str) -> Option<u64> {
    const KEY: &str = "\"processID\":";
    let start = line.find(KEY)? + KEY.len();
    let rest = &line[start..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// The operation token of a `deny(N) <op> <arg>` message.
///
/// Operations can carry a trailing `*` (a filter family, e.g.
/// `process-exec*`); the star is part of the name.
#[cfg(any(target_os = "macos", test))]
fn seatbelt_operation(msg: &str) -> &str {
    let Some(start) = msg.find("deny(") else {
        return "";
    };
    let after = &msg[start + 5..];
    let Some(close) = after.find(')') else {
        return "";
    };
    let rest = after[close + 1..].trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '*'))
        .unwrap_or(rest.len());
    &rest[..end]
}

/// The argument token of a `deny(N) <op> <arg>` message: a quoted
/// string (paths with spaces) or a bare token up to whitespace.
#[cfg(any(target_os = "macos", test))]
fn seatbelt_argument(msg: &str) -> String {
    let op_len = seatbelt_operation(msg).len();
    let Some(start) = msg.find("deny(") else {
        return String::new();
    };
    let after = &msg[start + 5..];
    let Some(close) = after.find(')') else {
        return String::new();
    };
    let rest = after[close + 1..]
        .trim_start()
        .get(op_len..)
        .map(str::trim_start)
        .unwrap_or("");
    if rest.is_empty() {
        return String::new();
    }
    if let Some(stripped) = rest.strip_prefix('"') {
        return stripped
            .find('"')
            .map(|end| stripped[..end].to_string())
            .unwrap_or_else(|| stripped.to_string());
    }
    let end = rest
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(rest.len());
    rest[..end].to_string()
}

/// Extract the unescaped eventMessage value from an NDJSON record.
#[cfg(any(target_os = "macos", test))]
fn seatbelt_event_message(line: &str) -> Option<String> {
    const KEY: &str = "\"eventMessage\":\"";
    let start = line.find(KEY)? + KEY.len();
    let rest = &line[start..];
    let mut value = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(value),
            '\\' => match chars.next() {
                Some('n') => value.push('\n'),
                Some('t') => value.push('\t'),
                Some('r') => value.push('\r'),
                Some(e @ ('"' | '\\' | '/')) => value.push(e),
                Some(other) => {
                    value.push('\\');
                    value.push(other);
                }
                None => return Some(value),
            },
            other => value.push(other),
        }
    }
    Some(value)
}

/// Whether the record is a duplicate-report notice (the kernel
/// coalesces repeated violations) rather than a fresh denial.
#[cfg(any(target_os = "macos", test))]
fn seatbelt_is_duplicate_report(msg: &str) -> bool {
    seatbelt_duplicate_report_count(msg).is_some()
}

/// The coalesced violation count a duplicate-report notice carries
/// ("3 duplicate reports for ..."), so the attempt frequency stays
/// auditable instead of being discarded with the notice.
#[cfg(any(target_os = "macos", test))]
fn seatbelt_duplicate_report_count(msg: &str) -> Option<u64> {
    let sp = msg.find(' ')?;
    let (count, tail) = msg.split_at(sp);
    if count.is_empty() || !count.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !tail.trim_start().starts_with("duplicate report") {
        return None;
    }
    count.parse().ok()
}

/// Parse the wall-clock epoch (nanoseconds) of a log record's
/// `timestamp` field, e.g. `2026-12-24 15:22:27.939217-0300`.
#[cfg(any(target_os = "macos", test))]
fn seatbelt_log_epoch_ns(line: &str) -> Option<u64> {
    const KEY: &str = "\"timestamp\":\"";
    let start = line.find(KEY)? + KEY.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    seatbelt_timestamp_to_epoch_ns(&rest[..end])
}

/// Days from 1970-01-01 for a civil date (Howard Hinnant's
/// `days_from_civil`).
#[cfg(any(target_os = "macos", test))]
fn seatbelt_days_from_civil(y: i64, m: u64, d: u64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Convert a unified-log timestamp (`2026-12-24 15:22:27.939217-0300`,
/// optional fraction, `Z` or `+HHMM`/`-HHMM` offset) to epoch ns.
#[cfg(any(target_os = "macos", test))]
fn seatbelt_timestamp_to_epoch_ns(ts: &str) -> Option<u64> {
    let b = ts.as_bytes();
    if b.len() < 19 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b' ' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year: i64 = ts.get(0..4)?.parse().ok()?;
    let month: u64 = ts.get(5..7)?.parse().ok()?;
    let day: u64 = ts.get(8..10)?.parse().ok()?;
    let hour: u64 = ts.get(11..13)?.parse().ok()?;
    let minute: u64 = ts.get(14..16)?.parse().ok()?;
    let second: u64 = ts.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month) || day == 0 || day > 31 || hour > 23 || minute > 59 || second > 60
    {
        return None;
    }

    let mut rest = &ts[19..];
    let mut frac_ns: u64 = 0;
    if rest.starts_with('.') {
        let digits: String = rest[1..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        rest = &rest[1 + digits.len()..];
        // Scale the fraction to nanoseconds (9 digits); longer
        // fractions are truncated, shorter ones padded.
        let take = digits.len().min(9);
        let scaled = format!("{}{}", &digits[..take], "0".repeat(9 - take));
        frac_ns = scaled.parse().ok()?;
    }

    let offset_secs: i64 = match rest.as_bytes().first() {
        Some(b'Z') => 0,
        Some(b'+') | Some(b'-') => {
            if rest.len() < 5 {
                return None;
            }
            let oh: i64 = rest.get(1..3)?.parse().ok()?;
            let om: i64 = rest.get(3..5)?.parse().ok()?;
            let mag = oh * 3600 + om * 60;
            if rest.starts_with('-') { -mag } else { mag }
        }
        _ => 0,
    };

    let days = seatbelt_days_from_civil(year, month, day);
    let secs = days * 86400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64 - offset_secs;
    if secs < 0 {
        return None;
    }
    Some(secs as u64 * 1_000_000_000 + frac_ns)
}

/// Extract a network destination from a Seatbelt denial log line.
#[cfg(any(target_os = "macos", test))]
fn extract_seatbelt_destination(ndjson_line: &str) -> Option<(String, String)> {
    let msg_start = ndjson_line.find("\"eventMessage\"")?;
    let msg_area = &ndjson_line[msg_start..];

    // Try unescaped addr "..." first, then JSON-escaped addr \"...\"
    if let Some(addr_pos) = msg_area.find("addr \"") {
        let start = addr_pos + 6;
        let rest = &msg_area[start..];
        if let Some(end) = rest.find('"') {
            return Some((rest[..end].to_string(), "network".into()));
        }
    }
    if let Some(addr_pos) = msg_area.find("addr \\\"") {
        let start = addr_pos + 7;
        let rest = &msg_area[start..];
        if let Some(end) = rest.find("\\\"") {
            return Some((rest[..end].to_string(), "network".into()));
        }
    }

    for (proto_str, proto_name) in [("remote tcp ", "tcp"), ("remote udp ", "udp")] {
        if let Some(pos) = msg_area.find(proto_str) {
            let start = pos + proto_str.len();
            let rest = &msg_area[start..];
            let end = rest.find(['"', ')', ',']).unwrap_or(rest.len());
            let addr = rest[..end].trim();
            if !addr.is_empty() {
                return Some((addr.to_string(), proto_name.into()));
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn process_drop_cleans_tmpdir() {
        let dir = crate::env::make_tmp_dir("drop-test").unwrap();
        assert!(dir.exists());
        {
            let child = std::process::Command::new("true")
                .spawn()
                .expect("failed to spawn true");
            let _process = Process {
                child: ChildHandle::Managed(child),
                tmp_dir: dir.clone(),
                #[cfg(target_os = "linux")]
                cgroup_path: None,
                #[cfg(target_os = "linux")]
                cgroup_mgr: None,
                #[cfg(target_os = "linux")]
                dns_audit_pipe: None,
                #[cfg(target_os = "linux")]
                unotify_capture: None,
                #[cfg(target_os = "linux")]
                pidfd: None,
                #[cfg(target_os = "linux")]
                target_pid: None,
                #[cfg(target_os = "linux")]
                pidns_active: false,
                waited: false,
                #[cfg(target_os = "linux")]
                connect_proxy_pid: None,
                #[cfg(target_os = "linux")]
                connect_proxy_pidfd: None,
                #[cfg(target_os = "linux")]
                connect_proxy_socket: None,
                #[cfg(target_os = "macos")]
                seatbelt_capture: None,
                #[cfg(target_os = "macos")]
                monitor_cancel: None,
                #[cfg(target_os = "macos")]
                monitor_handle: None,
                #[cfg(all(target_os = "linux", feature = "microvm"))]
                passt: None,
                pty_master: None,
                audit_ctx: None,
                final_stats: None,
            };
        }
        assert!(!dir.exists(), "Drop should have removed the tmpdir");
    }

    #[test]
    fn seatbelt_extract_addr_escaped() {
        // macOS log show --style ndjson escapes quotes inside
        // eventMessage as \". Test the escaped addr pattern.
        let line = "{\"processID\":42,\"eventMessage\":\"deny(1) network-outbound addr \\\"1.2.3.4:443\\\"\"}";
        let (dest, proto) = extract_seatbelt_destination(line).unwrap();
        assert_eq!(dest, "1.2.3.4:443");
        assert_eq!(proto, "network");
    }

    #[test]
    fn seatbelt_extract_remote_tcp() {
        let line =
            r#"{"processID":42,"eventMessage":"deny(1) network-outbound remote tcp 10.0.0.1:80"}"#;
        let (dest, proto) = extract_seatbelt_destination(line).unwrap();
        assert_eq!(dest, "10.0.0.1:80");
        assert_eq!(proto, "tcp");
    }

    #[test]
    fn seatbelt_extract_remote_udp() {
        let line =
            r#"{"processID":42,"eventMessage":"deny(1) network-outbound remote udp 8.8.8.8:53"}"#;
        let (dest, proto) = extract_seatbelt_destination(line).unwrap();
        assert_eq!(dest, "8.8.8.8:53");
        assert_eq!(proto, "udp");
    }

    #[test]
    fn seatbelt_extract_no_match() {
        let line = r#"{"processID":42,"eventMessage":"deny(1) file-read-data /etc/passwd"}"#;
        assert!(extract_seatbelt_destination(line).is_none());
    }

    #[test]
    fn seatbelt_extract_no_event_message() {
        let line = r#"{"processID":42,"subsystem":"sandbox"}"#;
        assert!(extract_seatbelt_destination(line).is_none());
    }

    #[test]
    fn seatbelt_kind_remote_wildcard_shape() {
        // Current macOS reports the denied filter, not the target.
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: curl(9) deny(1) network-outbound remote:*:81"}"#;
        let msg = "Sandbox: curl(9) deny(1) network-outbound remote:*:81";
        assert_eq!(
            seatbelt_denial_kind(line, msg, 9),
            SeatbeltDenial::Network {
                destination: "remote:*:81".into(),
                protocol: "network".into(),
            }
        );
    }

    #[test]
    fn seatbelt_kind_dns_socket_path_shape() {
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: curl(9) deny(1) network-outbound \/private\/var\/run\/mDNSResponder"}"#;
        let msg = "Sandbox: curl(9) deny(1) network-outbound /private/var/run/mDNSResponder";
        assert_eq!(
            seatbelt_denial_kind(line, msg, 9),
            SeatbeltDenial::Network {
                destination: "/private/var/run/mDNSResponder".into(),
                protocol: "network".into(),
            }
        );
    }

    #[test]
    fn seatbelt_kind_network_bind() {
        // The old CONTAINS "network" predicate delivered bind
        // denials as NetworkBlocked; the routing keeps that.
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: nc(9) deny(1) network-bind local:*:1234"}"#;
        let msg = "Sandbox: nc(9) deny(1) network-bind local:*:1234";
        assert_eq!(
            seatbelt_denial_kind(line, msg, 9),
            SeatbeltDenial::Network {
                destination: "local:*:1234".into(),
                protocol: "network".into(),
            }
        );
    }

    #[test]
    fn seatbelt_kind_network_without_argument() {
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: x(9) deny(1) network-outbound"}"#;
        let msg = "Sandbox: x(9) deny(1) network-outbound";
        assert_eq!(
            seatbelt_denial_kind(line, msg, 9),
            SeatbeltDenial::Network {
                destination: "<unknown>".into(),
                protocol: "network".into(),
            }
        );
    }

    #[test]
    fn seatbelt_kind_legacy_addr_wins_over_generic_fallback() {
        // Legacy quoted-address shape must parse to the address,
        // not the raw remainder token.
        let line = "{\"processID\":42,\"eventMessage\":\"deny(1) network-outbound addr \\\"1.2.3.4:443\\\"\"}";
        let msg = "deny(1) network-outbound addr \"1.2.3.4:443\"";
        assert_eq!(
            seatbelt_denial_kind(line, msg, 42),
            SeatbeltDenial::Network {
                destination: "1.2.3.4:443".into(),
                protocol: "network".into(),
            }
        );
    }

    #[test]
    fn seatbelt_kind_non_network_ops_skip() {
        for (line, msg) in [
            (
                r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: cat(9) deny(1) system-info vfs.disk-space"}"#,
                "Sandbox: cat(9) deny(1) system-info vfs.disk-space",
            ),
            (
                r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: x(9) deny(1) mach-lookup com.apple.foo"}"#,
                "Sandbox: x(9) deny(1) mach-lookup com.apple.foo",
            ),
        ] {
            assert_eq!(seatbelt_denial_kind(line, msg, 9), SeatbeltDenial::Skip);
        }
    }

    #[test]
    fn seatbelt_kind_no_deny_marker_is_an_anomaly() {
        // A violation record that matches the pid but carries no
        // denial shape at all is surfaced, not silently skipped.
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"irrelevant"}"#;
        assert_eq!(
            seatbelt_denial_kind(line, "irrelevant", 9),
            SeatbeltDenial::Anomaly
        );
    }

    #[test]
    fn seatbelt_kind_unknown_op_is_an_anomaly() {
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: x(9) deny(1) not-an-op /x"}"#;
        let msg = "Sandbox: x(9) deny(1) not-an-op /x";
        assert_eq!(seatbelt_denial_kind(line, msg, 9), SeatbeltDenial::Anomaly);
    }

    #[test]
    fn seatbelt_kind_crafted_name_cannot_suppress_denials() {
        // The payload controls its own basename. A name carrying a
        // fake deny( marker cannot steal the parse: the kernel's
        // attribution slot is anchored on, and the denial is
        // reported.
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: x(1) deny(1) (15274) deny(1) file-read-data \/private\/etc\/sudoers"}"#;
        let msg = "Sandbox: x(1) deny(1) (15274) deny(1) file-read-data /private/etc/sudoers";
        assert_eq!(
            seatbelt_denial_kind(line, msg, 15274),
            SeatbeltDenial::File {
                path: "/private/etc/sudoers".into(),
                operation: "file-read-data".into(),
            }
        );
    }

    #[test]
    fn seatbelt_kind_pid_echoing_name_is_an_anomaly() {
        // A name embedding the pid and a fake marker fits the
        // 15-char name budget; anchoring on it yields an unusable
        // shape, which is surfaced rather than silently consumed.
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: x(15274) deny( (15274) deny(1) file-read-data \/x"}"#;
        let msg = "Sandbox: x(15274) deny( (15274) deny(1) file-read-data /x";
        assert_eq!(
            seatbelt_denial_kind(line, msg, 15274),
            SeatbeltDenial::Anomaly
        );
    }

    #[test]
    fn seatbelt_kind_pid_anchor_in_a_denied_path_is_an_anomaly() {
        // A denied path containing the pid and a marker cannot turn
        // another process's record (or its own) into a well-formed
        // event: the anchor inside the path does not parse.
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: evil(999) deny(1) file-read-data \/tmp\/x(777) deny(1) y"}"#;
        let msg = "Sandbox: evil(999) deny(1) file-read-data /tmp/x(777) deny(1) y";
        assert_eq!(
            seatbelt_denial_kind(line, msg, 777),
            SeatbeltDenial::Anomaly
        );
    }

    #[test]
    fn seatbelt_kind_file_read_data() {
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: cat(65305) deny(1) file-read-data \/private\/etc\/sudoers"}"#;
        let msg = "Sandbox: cat(65305) deny(1) file-read-data /private/etc/sudoers";
        assert_eq!(
            seatbelt_denial_kind(line, msg, 65305),
            SeatbeltDenial::File {
                path: "/private/etc/sudoers".into(),
                operation: "file-read-data".into(),
            }
        );
    }

    #[test]
    fn seatbelt_kind_file_star_op() {
        // Filter families carry a trailing star on file ops too.
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: x(9) deny(2) file-read* \/Library\/Preferences\/a"}"#;
        let msg = "Sandbox: x(9) deny(2) file-read* /Library/Preferences/a";
        assert_eq!(
            seatbelt_denial_kind(line, msg, 9),
            SeatbeltDenial::File {
                path: "/Library/Preferences/a".into(),
                operation: "file-read*".into(),
            }
        );
    }

    #[test]
    fn seatbelt_kind_process_exec_star() {
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: sandbox-exec(9) deny(1) process-exec* \/usr\/sbin\/screencapture"}"#;
        let msg = "Sandbox: sandbox-exec(9) deny(1) process-exec* /usr/sbin/screencapture";
        assert_eq!(
            seatbelt_denial_kind(line, msg, 9),
            SeatbeltDenial::File {
                path: "/usr/sbin/screencapture".into(),
                operation: "process-exec*".into(),
            }
        );
    }

    #[test]
    fn seatbelt_kind_quoted_path_with_spaces() {
        let line = "{\"subsystem\":\"com.apple.sandbox.reporting\",\"category\":\"violation\",\"eventMessage\":\"Sandbox: x(9) deny(1) file-read-data \\\"/private/tmp/a b\\\"\"}";
        let msg = "Sandbox: x(9) deny(1) file-read-data \"/private/tmp/a b\"";
        assert_eq!(
            seatbelt_denial_kind(line, msg, 9),
            SeatbeltDenial::File {
                path: "/private/tmp/a b".into(),
                operation: "file-read-data".into(),
            }
        );
    }

    #[test]
    fn seatbelt_kind_bootstrap_denials_filtered() {
        // dyld probes dtrace at exec; the runtime queries disk
        // space. Both are system behavior, not payload behavior.
        for (line, msg) in [
            (
                r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: cat(9) deny(1) file-read-data \/dev\/dtracehelper"}"#,
                "Sandbox: cat(9) deny(1) file-read-data /dev/dtracehelper",
            ),
            (
                r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: cat(9) deny(1) system-info vfs.disk-space"}"#,
                "Sandbox: cat(9) deny(1) system-info vfs.disk-space",
            ),
        ] {
            assert_eq!(seatbelt_denial_kind(line, msg, 9), SeatbeltDenial::Skip);
        }
    }

    #[test]
    fn seatbelt_kind_file_without_path_is_an_anomaly() {
        let line = r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","eventMessage":"Sandbox: x(9) deny(1) file-read-data"}"#;
        let msg = "Sandbox: x(9) deny(1) file-read-data";
        assert_eq!(seatbelt_denial_kind(line, msg, 9), SeatbeltDenial::Anomaly);
    }

    /// Drain a synthetic capture and pin what the consumer sees:
    /// pid matching, duplicate skipping, subsystem allowlisting,
    /// bootstrap filtering, and both emission gates.
    #[test]
    fn seatbelt_drain_emits_gated_denial_events() {
        use std::sync::mpsc::sync_channel;
        use std::sync::{Arc, Mutex};

        struct VecSink(Mutex<Vec<crate::audit::AuditEvent>>);
        impl crate::audit::AuditSink for VecSink {
            fn emit(&self, event: crate::audit::AuditEvent) {
                self.0.lock().unwrap().push(event);
            }
        }

        let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
        let sink: Arc<dyn crate::audit::AuditSink> = Arc::clone(&vec_sink) as _;
        let ctx = crate::audit::AuditContext::new(sink, crate::audit::AuditVerbosity::Standard);

        let (tx, rx) = sync_channel::<String>(64);
        for line in [
            // Our pid, kernel-attributed network denial: emitted when
            // emit_network.
            r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"timestamp":"2099-01-01 00:00:01.000000Z","eventMessage":"Sandbox: curl(777) deny(1) network-outbound remote:*:443"}"#.to_string(),
            // Our pid, kernel-attributed file denial: emitted when
            // emit_file.
            r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"timestamp":"2099-01-01 00:00:00.061000Z","eventMessage":"Sandbox: cat(777) deny(1) file-read-data \/private\/etc\/sudoers"}"#.to_string(),
            // Another sandbox's process: skipped regardless of gates.
            r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: cat(999) deny(1) file-read-data \/x"}"#.to_string(),
            // Forged record: the message claims our pid but the
            // logd-written processID names the emitter: rejected.
            r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":4242,"eventMessage":"Sandbox: forged(777) deny(1) file-read-data \/etc\/passwd"}"#.to_string(),
            // A pid-matched record that does not parse into a known
            // denial shape: consumed with a trace, never emitted.
            r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: x(777) deny(1) not-an-op \/x"}"#.to_string(),
            // Duplicate report: skipped.
            r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"1 duplicate report for Sandbox: cat(777) deny(1) file-read-data \/private\/etc\/sudoers"}"#.to_string(),
            // Bootstrap noise for our pid: filtered.
            r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: cat(777) deny(1) file-read-data \/dev\/dtracehelper"}"#.to_string(),
            // Pid matches but the subsystem is not a sandbox
            // violation log: counted and skipped.
            r#"{"subsystem":"com.apple.foo","category":"violation","processID":0,"eventMessage":"Sandbox: x(777) deny(1) file-read-data \/x"}"#.to_string(),
        ] {
            tx.send(line).unwrap();
        }
        drop(tx);

        emit_seatbelt_denials(&ctx, 777, &rx, &SeatbeltMembers::default(), true, true);

        let events = vec_sink.0.lock().unwrap();
        let network: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, crate::audit::AuditEvent::NetworkBlocked { .. }))
            .collect();
        let file: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, crate::audit::AuditEvent::FileDenied { .. }))
            .collect();
        assert_eq!(network.len(), 1, "one NetworkBlocked, got: {network:?}");
        assert_eq!(file.len(), 1, "one FileDenied, got: {file:?}");

        match &network[0] {
            crate::audit::AuditEvent::NetworkBlocked {
                destination,
                protocol,
                detail,
                pid,
                ..
            } => {
                assert_eq!(destination, "remote:*:443");
                assert_eq!(protocol, "network");
                assert_eq!(detail.as_deref(), Some("seatbelt-deny"));
                assert_eq!(*pid, 777);
            }
            _ => panic!("expected NetworkBlocked"),
        }
        match &file[0] {
            crate::audit::AuditEvent::FileDenied {
                path,
                operation,
                pid,
                ..
            } => {
                assert_eq!(path, "/private/etc/sudoers");
                assert_eq!(operation, "file-read-data");
                assert_eq!(*pid, 777);
            }
            _ => panic!("expected FileDenied"),
        }

        // Denial-time timestamps: the two records are 939ms apart;
        // capture-time timestamps would collapse them to ~0. The
        // records carry a future wall clock so they are always
        // after the context anchor.
        let ts = |e: &crate::audit::AuditEvent| match e {
            crate::audit::AuditEvent::NetworkBlocked { timestamp, .. }
            | crate::audit::AuditEvent::FileDenied { timestamp, .. } => timestamp.0,
            _ => panic!("unexpected event"),
        };
        let delta = ts(network[0]).abs_diff(ts(file[0]));
        assert_eq!(delta, 939_000_000, "denial-time delta, got {delta}ns");

        // The duplicate-report notice (coalesced violations) rides the
        // DenialsDropped marker at the audit-event level, not just the
        // log: an embedding consumer without log capture sees it.
        let dropped: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, crate::audit::AuditEvent::DenialsDropped { .. }))
            .collect();
        assert_eq!(
            dropped.len(),
            1,
            "the coalesced count must reach the audit sink: {dropped:?}"
        );
        match &dropped[0] {
            crate::audit::AuditEvent::DenialsDropped { count, pid, .. } => {
                assert_eq!(*count, 1, "the notice carried one coalesced violation");
                assert_eq!(*pid, 777);
            }
            _ => panic!("expected DenialsDropped"),
        }

        // Gates: same records, both flags off: nothing is emitted.
        drop(events);
        let vec_sink2 = Arc::new(VecSink(Mutex::new(Vec::new())));
        let sink2: Arc<dyn crate::audit::AuditSink> = Arc::clone(&vec_sink2) as _;
        let ctx2 = crate::audit::AuditContext::new(sink2, crate::audit::AuditVerbosity::Standard);
        let (tx2, rx2) = sync_channel::<String>(64);
        tx2
            .send(r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: curl(777) deny(1) network-outbound remote:*:443"}"#.to_string())
            .unwrap();
        tx2
            .send(r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: cat(777) deny(1) file-read-data \/private\/etc\/sudoers"}"#.to_string())
            .unwrap();
        drop(tx2);
        emit_seatbelt_denials(&ctx2, 777, &rx2, &SeatbeltMembers::default(), false, false);
        assert!(vec_sink2.0.lock().unwrap().is_empty());

        // Mixed gates: network-only and file-only configurations
        // emit exactly their own kind and nothing of the other.
        for (emit_network, emit_file, expect_network, expect_file) in
            [(true, false, 1, 0), (false, true, 0, 1)]
        {
            let sink_m = Arc::new(VecSink(Mutex::new(Vec::new())));
            let sink_dyn: Arc<dyn crate::audit::AuditSink> = Arc::clone(&sink_m) as _;
            let ctx_m =
                crate::audit::AuditContext::new(sink_dyn, crate::audit::AuditVerbosity::Standard);
            let (tx_m, rx_m) = sync_channel::<String>(64);
            tx_m
                .send(r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: curl(777) deny(1) network-outbound remote:*:443"}"#.to_string())
                .unwrap();
            tx_m
                .send(r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: cat(777) deny(1) file-read-data \/private\/etc\/sudoers"}"#.to_string())
                .unwrap();
            drop(tx_m);
            emit_seatbelt_denials(
                &ctx_m,
                777,
                &rx_m,
                &SeatbeltMembers::default(),
                emit_network,
                emit_file,
            );
            let got = sink_m.0.lock().unwrap();
            let n = got
                .iter()
                .filter(|e| matches!(e, crate::audit::AuditEvent::NetworkBlocked { .. }))
                .count();
            let f = got
                .iter()
                .filter(|e| matches!(e, crate::audit::AuditEvent::FileDenied { .. }))
                .count();
            assert_eq!(
                n, expect_network,
                "NetworkBlocked count for ({emit_network}, {emit_file})"
            );
            assert_eq!(
                f, expect_file,
                "FileDenied count for ({emit_network}, {emit_file})"
            );
        }
    }

    #[test]
    fn seatbelt_message_offender_parses_the_first_slot() {
        // The kernel's slot sits between the process name and the
        // denied operation.
        assert_eq!(
            seatbelt_message_offender("Sandbox: node(21562) deny(1) file-read-data /path"),
            Some(21_562)
        );
        // A crafted path cannot redirect the parse to a later
        // slot: the first valid slot wins.
        assert_eq!(
            seatbelt_message_offender(
                "Sandbox: evil(999) deny(1) file-read-data /tmp/x(777) deny(1) y"
            ),
            Some(999)
        );
        // Non-digit slots never parse.
        assert_eq!(
            seatbelt_message_offender("Sandbox: a(b) deny(1) file-read-data /x"),
            None
        );
        assert_eq!(seatbelt_message_offender("no anchor here"), None);
        // Pid 0 is not a process.
        assert_eq!(
            seatbelt_message_offender("Sandbox: x(0) deny(1) file-read-data /x"),
            None
        );
    }

    /// Drain-level descendant attribution: a kernel-attributed
    /// record (processID 0) whose message slot names a pid the
    /// reader resolved into this sandbox's group is emitted with
    /// the launched pid; every shape that must not attribute is
    /// not.
    #[test]
    fn seatbelt_drain_attributes_resolved_descendants() {
        use std::sync::mpsc::sync_channel;
        use std::sync::{Arc, Mutex};

        struct VecSink(Mutex<Vec<crate::audit::AuditEvent>>);
        impl crate::audit::AuditSink for VecSink {
            fn emit(&self, event: crate::audit::AuditEvent) {
                self.0.lock().unwrap().push(event);
            }
        }

        let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
        let sink: Arc<dyn crate::audit::AuditSink> = Arc::clone(&vec_sink) as _;
        let ctx = crate::audit::AuditContext::new(sink, crate::audit::AuditVerbosity::Standard);

        // 888 is a member (resolved live by the reader, sticky after
        // it exits); 999 belongs to another sandbox; 777 is the
        // launched pid (fast path).
        let scope = SeatbeltMembers::default();
        scope.insert(888);

        let (tx, rx) = sync_channel::<String>(64);
        for line in [
            // Member descendant: emitted, carrying the LAUNCHED pid
            // (the consumer's correlation key).
            r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: node(888) deny(1) file-read-data \/secret"}"#.to_string(),
            // A non-member descendant: another sandbox's tree.
            r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: cat(999) deny(1) file-read-data \/x"}"#.to_string(),
            // Forged record: kernel-attribution shape claimed, but
            // the logd-written processID names a live emitter:
            // rejected by the forgery gate even though the message
            // slot names a member.
            r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":4242,"eventMessage":"Sandbox: forged(888) deny(1) file-read-data \/etc\/passwd"}"#.to_string(),
            // A member record that does not parse into a known
            // denial shape: consumed with a trace, never emitted.
            r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: x(888) deny(1) not-an-op \/x"}"#.to_string(),
            // A crafted early slot naming the member pid followed
            // by the real anchor: the FIRST slot wins the parse, so
            // the record attributes with the crafted slot's
            // argument -- the same name-controlled-anchor residual
            // the launched-pid shape documents (the payload picks
            // its own basename; the content is still its own real
            // denial).
            r#"{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: x(888) deny(1) file-read-data \/tmp\/y(888) deny(1) file-read-data \/secret"}"#.to_string(),
        ] {
            tx.send(line).unwrap();
        }
        drop(tx);

        emit_seatbelt_denials(&ctx, 777, &rx, &scope, false, true);

        let events = vec_sink.0.lock().unwrap();
        let file: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, crate::audit::AuditEvent::FileDenied { .. }))
            .collect();
        assert_eq!(
            file.len(),
            2,
            "the member record and the crafted-slot record, got: {file:?}"
        );
        match &file[0] {
            crate::audit::AuditEvent::FileDenied {
                path,
                pid,
                operation,
                ..
            } => {
                assert_eq!(path, "/secret");
                assert_eq!(operation, "file-read-data");
                assert_eq!(*pid, 777, "the event carries the launched pid");
            }
            _ => panic!("expected FileDenied"),
        }
        match &file[1] {
            crate::audit::AuditEvent::FileDenied { path, .. } => {
                assert_eq!(path, "/tmp/y(888)");
            }
            _ => panic!("expected FileDenied"),
        }
    }

    /// The drain-time retry: a record buffered because its offender
    /// was gone at arrival is resolved when the offender is still
    /// alive at drain time (the orphaned-descendant shape). Uses a
    /// real session leader so getpgid resolves against the kernel.
    #[cfg(all(unix, test))]
    #[test]
    fn seatbelt_drain_retry_resolves_a_live_offender() {
        use std::os::unix::process::CommandExt;
        use std::sync::mpsc::sync_channel;
        use std::sync::{Arc, Mutex};

        struct VecSink(Mutex<Vec<crate::audit::AuditEvent>>);
        impl crate::audit::AuditSink for VecSink {
            fn emit(&self, event: crate::audit::AuditEvent) {
                self.0.lock().unwrap().push(event);
            }
        }

        // Own process group: pgid == pid, the same invariant the
        // darwin launch gives the target tree.
        let mut leader = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 5; true"])
            .process_group(0)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn session leader");
        let leader_pid = leader.id();

        let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
        let sink: Arc<dyn crate::audit::AuditSink> = Arc::clone(&vec_sink) as _;
        let ctx = crate::audit::AuditContext::new(sink, crate::audit::AuditVerbosity::Standard);

        let scope = SeatbeltMembers::default();
        let record = |pid: u32| {
            format!(
                r#"{{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: node({pid}) deny(1) file-read-data \/secret"}}"#
            )
        };
        // The live offender "could not be resolved at arrival" (the
        // buffer path); the drain retry resolves it.
        scope.buffer_unresolved(record(leader_pid), leader_pid, 64);
        // A dead, reaped offender: the retry cannot resolve it, and
        // its record must not silently vanish (nor emit).
        let mut dead = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let dead_pid = dead.id();
        let _ = dead.wait();
        scope.buffer_unresolved(record(dead_pid), dead_pid, 64);
        // A live offender in a FOREIGN group (this test process, in
        // the harness's group, never the leader's): the retry must
        // not attribute it, and the loss must be counted rather than
        // silent.
        let foreign_pid = std::process::id();
        scope.buffer_unresolved(record(foreign_pid), foreign_pid, 64);

        let (tx, rx) = sync_channel::<String>(64);
        drop(tx);
        emit_seatbelt_denials(&ctx, leader_pid, &rx, &scope, false, true);

        let events = vec_sink.0.lock().unwrap();
        let file: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, crate::audit::AuditEvent::FileDenied { .. }))
            .collect();
        assert_eq!(
            file.len(),
            1,
            "only the session leader's record; the dead and the \
             foreign offenders must not attribute, got: {file:?}"
        );
        match &file[0] {
            crate::audit::AuditEvent::FileDenied { path, pid, .. } => {
                assert_eq!(path, "/secret");
                assert_eq!(*pid, leader_pid);
            }
            _ => panic!("expected FileDenied"),
        }

        // The two lost records (the dead offender, the foreign-group
        // one) ride the DenialsDropped marker: the gap in the trail
        // is visible at the audit-event level, not only in logs.
        let dropped: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, crate::audit::AuditEvent::DenialsDropped { .. }))
            .collect();
        assert_eq!(
            dropped.len(),
            1,
            "one lost-record marker for the drain retry, got: {dropped:?}"
        );
        match &dropped[0] {
            crate::audit::AuditEvent::DenialsDropped { count, pid, .. } => {
                assert_eq!(*count, 2, "the dead and the foreign record");
                assert_eq!(*pid, leader_pid);
            }
            _ => panic!("expected DenialsDropped"),
        }

        let _ = leader.kill();
        let _ = leader.wait();
    }

    /// The unresolved buffer's overflow accounting: records past the
    /// capacity are counted, the buffer keeps exactly the capacity,
    /// and the counter is readable for the drain-time marker. Runs
    /// on every platform (it exercises the only SeatbeltMembers
    /// surface with no macOS or Unix dependency), which also keeps
    /// the buffer helper and its counter live in non-Unix test
    /// builds.
    #[test]
    fn seatbelt_unresolved_overflow_counts_drops() {
        let scope = SeatbeltMembers::default();
        let record = |n: u32| {
            format!(
                r#"{{"subsystem":"com.apple.sandbox.reporting","category":"violation","processID":0,"eventMessage":"Sandbox: node({n}) deny(1) file-read-data /x"}}"#
            )
        };
        for n in 0..8u32 {
            scope.buffer_unresolved(record(n), 1000 + n, 4);
        }
        assert_eq!(scope.dropped_count(), 4, "records past the capacity");
        let buffered = scope.take_unresolved();
        assert_eq!(buffered.len(), 4, "the buffer holds exactly the capacity");
        assert_eq!(
            scope.dropped_count(),
            4,
            "taking does not reset the counter"
        );
        assert!(scope.take_unresolved().is_empty());
    }

    // ── Capture lifecycle oracles (macOS) ─────────────────────────
    //
    // The drain-test family above feeds the pure drain function a
    // synthetic channel; these tests drive the real lifecycle
    // (spawn, publish, shutdown, reap, Drop) because a defect in
    // any of them keeps the default suite green.

    #[cfg(target_os = "macos")]
    struct NoopSink;

    #[cfg(target_os = "macos")]
    impl crate::audit::AuditSink for NoopSink {
        fn emit(&self, _event: crate::audit::AuditEvent) {}
    }

    /// shutdown() reaps the stream child: an unreaped kill leaves a
    /// zombie that counts toward the per-uid process limit, so a
    /// long-lived embedder trends toward hard launch failures.
    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_shutdown_reaps_the_stream_child() {
        let Some(mut capture) = spawn_seatbelt_capture(true, true) else {
            panic!("capture spawn failed");
        };
        capture.publish_pid(1);
        let stream_pid = capture.stream.id() as libc::pid_t;
        capture.shutdown();
        // Reaped by the shutdown: the pid is no longer a child of
        // this process. An unreaped kill would leave a zombie that
        // waitpid reports here.
        let mut status: libc::c_int = 0;
        let ret = unsafe { libc::waitpid(stream_pid, &mut status, libc::WNOHANG) };
        assert_eq!(ret, -1, "the stream child must be reaped by shutdown");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    /// Drop of a never-waited Process kills and reaps the capture:
    /// the stream must not outlive its owner, and must not linger
    /// as a zombie either.
    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_drop_kills_and_reaps_the_stream_child() {
        let Some(capture) = spawn_seatbelt_capture(true, true) else {
            panic!("capture spawn failed");
        };
        let stream_pid = capture.stream.id() as libc::pid_t;

        let child = std::process::Command::new("true")
            .spawn()
            .expect("failed to spawn true");
        let process = Process {
            child: ChildHandle::Managed(child),
            tmp_dir: crate::env::make_tmp_dir("seatbelt-drop").unwrap(),
            waited: false,
            seatbelt_capture: Some(capture),
            monitor_cancel: None,
            monitor_handle: None,
            pty_master: None,
            audit_ctx: None,
            final_stats: None,
        };
        drop(process);
        // Killed: the pid no longer exists. A live stream child
        // would answer kill(pid, 0) with 0.
        let alive = unsafe { libc::kill(stream_pid, 0) };
        assert_eq!(alive, -1, "the stream child must be dead after Drop");
        // Reaped: no zombie remains for the embedder.
        let mut status: libc::c_int = 0;
        let ret = unsafe { libc::waitpid(stream_pid, &mut status, libc::WNOHANG) };
        assert_eq!(ret, -1, "the stream child must be reaped by Drop");
    }

    /// The drain pays the grace after the reap (measured tail
    /// latency is under 100ms, the bound is 500ms) and survives a
    /// reader that already exited: killing the stream mid-run is
    /// the logd-restart shape, and the drain must warn rather than
    /// hang or panic.
    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_drain_pays_the_grace_and_survives_a_dead_reader() {
        let Some(mut capture) = spawn_seatbelt_capture(true, true) else {
            panic!("capture spawn failed");
        };
        capture.publish_pid(1);
        // Kill the stream without going through shutdown: the
        // reader hits EOF and exits before the drain runs.
        let _ = capture.stream.kill();
        let _ = capture.stream.wait();
        std::thread::sleep(std::time::Duration::from_millis(100));

        let ctx = crate::audit::AuditContext::new(
            std::sync::Arc::new(NoopSink),
            crate::audit::AuditVerbosity::Standard,
        );
        let child = std::process::Command::new("true")
            .spawn()
            .expect("failed to spawn true");
        let mut process = Process {
            child: ChildHandle::Managed(child),
            tmp_dir: crate::env::make_tmp_dir("seatbelt-grace").unwrap(),
            waited: false,
            seatbelt_capture: Some(capture),
            monitor_cancel: None,
            monitor_handle: None,
            pty_master: None,
            audit_ctx: Some(ctx),
            final_stats: None,
        };
        let start = std::time::Instant::now();
        process.read_seatbelt_denials(1);
        let elapsed = start.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(400),
            "the drain must pay the grace, took {elapsed:?}"
        );
        drop(process);
    }

    /// A full buffer reports its own incompleteness: the drain
    /// emits DenialsDropped carrying the count.
    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_drain_reports_a_full_buffer() {
        use std::sync::{Arc, Mutex};

        struct VecSink(Mutex<Vec<crate::audit::AuditEvent>>);
        impl crate::audit::AuditSink for VecSink {
            fn emit(&self, event: crate::audit::AuditEvent) {
                self.0.lock().unwrap().push(event);
            }
        }
        let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
        let ctx = crate::audit::AuditContext::new(
            Arc::clone(&vec_sink) as Arc<dyn crate::audit::AuditSink>,
            crate::audit::AuditVerbosity::Standard,
        );

        let Some(capture) = spawn_seatbelt_capture(true, true) else {
            panic!("capture spawn failed");
        };
        capture.publish_pid(1);
        capture
            .dropped
            .store(7, std::sync::atomic::Ordering::Release);

        let child = std::process::Command::new("true")
            .spawn()
            .expect("failed to spawn true");
        let mut process = Process {
            child: ChildHandle::Managed(child),
            tmp_dir: crate::env::make_tmp_dir("seatbelt-dropped").unwrap(),
            waited: false,
            seatbelt_capture: Some(capture),
            monitor_cancel: None,
            monitor_handle: None,
            pty_master: None,
            audit_ctx: Some(ctx),
            final_stats: None,
        };
        process.read_seatbelt_denials(1);
        let events = vec_sink.0.lock().unwrap();
        let dropped: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, crate::audit::AuditEvent::DenialsDropped { count, .. } if *count == 7))
            .collect();
        assert_eq!(
            dropped.len(),
            1,
            "one DenialsDropped with count 7, got {events:?}"
        );
        drop(process);
    }

    #[test]
    fn seatbelt_event_message_unescapes() {
        let line =
            r#"{"eventMessage":"Sandbox: cat(1) deny(1) file-read-data \/private\/tmp\/a b"}"#;
        assert_eq!(
            seatbelt_event_message(line).as_deref(),
            Some("Sandbox: cat(1) deny(1) file-read-data /private/tmp/a b")
        );
    }

    #[test]
    fn seatbelt_event_message_missing() {
        assert!(seatbelt_event_message(r#"{"pid":1}"#).is_none());
    }

    #[test]
    fn seatbelt_duplicate_report_detection() {
        assert!(seatbelt_is_duplicate_report(
            "1 duplicate report for Sandbox: cat(1) deny(1) file-read-data /x"
        ));
        assert!(seatbelt_is_duplicate_report(
            "3 duplicate reports for Sandbox: cat(1) deny(1) file-read-data /x"
        ));
        assert!(!seatbelt_is_duplicate_report(
            "Sandbox: cat(1) deny(1) file-read-data /x"
        ));
        assert!(!seatbelt_is_duplicate_report(""));
    }

    #[test]
    fn seatbelt_duplicate_report_count_is_auditable() {
        // The coalesced count must parse, so the drain can report
        // attempt frequency instead of discarding the notice.
        assert_eq!(
            seatbelt_duplicate_report_count("1 duplicate report for Sandbox: cat(1) deny(1) x"),
            Some(1)
        );
        assert_eq!(
            seatbelt_duplicate_report_count("42 duplicate reports for Sandbox: cat(1) deny(1) x"),
            Some(42)
        );
        assert_eq!(
            seatbelt_duplicate_report_count("Sandbox: cat(1) deny(1) x"),
            None
        );
        assert_eq!(
            seatbelt_duplicate_report_count("x duplicate report for y"),
            None
        );
    }

    #[test]
    fn seatbelt_timestamp_parses_with_offset_and_fraction() {
        assert_eq!(
            seatbelt_timestamp_to_epoch_ns("2026-12-24 15:22:27.939217-0300"),
            Some(1_798_136_547_939_217_000)
        );
    }

    #[test]
    fn seatbelt_timestamp_parses_utc_without_fraction() {
        assert_eq!(
            seatbelt_timestamp_to_epoch_ns("2026-12-24 15:22:27Z"),
            Some(1_798_125_747_000_000_000)
        );
    }

    #[test]
    fn seatbelt_timestamp_rejects_garbage() {
        assert_eq!(seatbelt_timestamp_to_epoch_ns("not a timestamp"), None);
        assert_eq!(seatbelt_timestamp_to_epoch_ns("2026-13-99 99:99:99Z"), None);
        assert_eq!(seatbelt_timestamp_to_epoch_ns(""), None);
    }

    #[test]
    fn seatbelt_log_epoch_ns_extracts_from_record() {
        let line = r#"{"timestamp":"2026-12-24 15:22:27.939217-0300","eventMessage":"x"}"#;
        assert_eq!(seatbelt_log_epoch_ns(line), Some(1_798_136_547_939_217_000));
    }

    /// The supervisor's overflow summary must reach the audit sink,
    /// not only the log: a consumer without a logger initialized
    /// sees the hole in its trail through the DenialsDropped event.
    #[cfg(all(target_os = "linux", feature = "serde"))]
    #[test]
    fn unotify_dropped_line_emits_denials_dropped() {
        use std::sync::{Arc, Mutex};

        struct VecSink(Mutex<Vec<crate::audit::AuditEvent>>);
        impl crate::audit::AuditSink for VecSink {
            fn emit(&self, event: crate::audit::AuditEvent) {
                self.0.lock().unwrap().push(event);
            }
        }
        let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
        let sink: Arc<dyn crate::audit::AuditSink> = Arc::clone(&vec_sink) as _;
        let ctx = crate::audit::AuditContext::new(sink, crate::audit::AuditVerbosity::Standard);

        emit_unotify_bytes(
            &ctx,
            77,
            b"{\"type\":\"dropped\",\"count\":12}\n{\"type\":\"file_access\",\"pid\":77,\"path\":\"/x\",\"flags\":0,\"is_write\":false}\n",
        );

        let events = vec_sink.0.lock().unwrap();
        let dropped: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, crate::audit::AuditEvent::DenialsDropped { .. }))
            .collect();
        assert_eq!(dropped.len(), 1, "the drop must surface, got: {events:?}");
        match &dropped[0] {
            crate::audit::AuditEvent::DenialsDropped { count, pid, .. } => {
                assert_eq!(*count, 12);
                assert_eq!(*pid, 77);
            }
            _ => panic!("expected DenialsDropped"),
        }
        // The regular events around the summary still flow.
        assert!(events.iter().any(|e| matches!(
            e,
            crate::audit::AuditEvent::FileAccess { path, .. } if path == "/x"
        )));
    }

    /// A count-less dropped line is malformed but still marks a
    /// hole; it must not vanish (the old parse arm was a no-op).
    #[cfg(all(target_os = "linux", feature = "serde"))]
    #[test]
    fn unotify_countless_dropped_line_still_reports() {
        use std::sync::{Arc, Mutex};

        struct VecSink(Mutex<Vec<crate::audit::AuditEvent>>);
        impl crate::audit::AuditSink for VecSink {
            fn emit(&self, event: crate::audit::AuditEvent) {
                self.0.lock().unwrap().push(event);
            }
        }
        let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
        let sink: Arc<dyn crate::audit::AuditSink> = Arc::clone(&vec_sink) as _;
        let ctx = crate::audit::AuditContext::new(sink, crate::audit::AuditVerbosity::Standard);

        emit_unotify_bytes(&ctx, 77, b"{\"type\":\"dropped\"}\n");

        let events = vec_sink.0.lock().unwrap();
        assert_eq!(events.len(), 1, "one event, got: {events:?}");
        match &events[0] {
            crate::audit::AuditEvent::DenialsDropped { count, .. } => {
                assert_eq!(*count, 1, "an uncounted drop reports as one");
            }
            _ => panic!("expected DenialsDropped"),
        }
    }

    /// A line past the reader's per-line ceiling is dropped and
    /// counted, not buffered without bound; the drain's own EOF wait
    /// bounds the timeline, so the test waits the same way.
    #[cfg(target_os = "linux")]
    #[test]
    fn unotify_capture_drops_a_runaway_line() {
        use std::io::Write as _;
        use std::os::fd::FromRawFd;

        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let read_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
        let mut write_file = unsafe { std::fs::File::from_raw_fd(fds[1]) };

        let mut capture = crate::process::UnotifyCapture::spawn(read_fd);
        // Twice the ceiling with no newline: the reader must drop
        // and keep draining instead of wedging the blocked writer
        // (write_all through a 64KB pipe only completes because the
        // reader keeps up). A terminated line after the runaway
        // bytes exercises the post-clear path; its exact bytes are
        // timing-dependent (filler tail may coalesce in), so the
        // oracle is the drop count.
        let filler = vec![b'x'; 2 * 1024 * 1024];
        write_file.write_all(&filler).unwrap();
        write_file
            .write_all(b"{\"type\":\"dropped\",\"count\":1}\n")
            .unwrap();
        drop(write_file);

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !capture.reader_done() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        capture.stop_reader();
        assert!(
            capture.dropped_count() >= 1,
            "the runaway bytes must count as drops"
        );
    }

    /// A writer that still holds the pipe past the drain's EOF
    /// ceiling leaves an unknowable tail -- whatever it keeps
    /// writing lands in a pipe whose reader is gone, and its own
    /// overflow summary cannot flush either. The drain must mark
    /// the hole with a DenialsDropped event instead of passing the
    /// capture off as complete.
    #[cfg(all(target_os = "linux", feature = "serde"))]
    #[test]
    fn unotify_capture_open_writer_past_ceiling_is_marked() {
        use std::io::Write as _;
        use std::os::fd::FromRawFd;
        use std::sync::{Arc, Mutex};

        struct VecSink(Mutex<Vec<crate::audit::AuditEvent>>);
        impl crate::audit::AuditSink for VecSink {
            fn emit(&self, event: crate::audit::AuditEvent) {
                self.0.lock().unwrap().push(event);
            }
        }

        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let read_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
        // The write end stays open through the drain: the reader
        // never sees EOF, so the drain must hit its ceiling.
        let mut write_file = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        write_file
            .write_all(
                b"{\"type\":\"file_access\",\"pid\":77,\"path\":\"/x\",\"flags\":0,\"is_write\":false}\n",
            )
            .unwrap();

        let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
        let sink: Arc<dyn crate::audit::AuditSink> = Arc::clone(&vec_sink) as _;
        let ctx = crate::audit::AuditContext::new(sink, crate::audit::AuditVerbosity::Standard);

        let dir = crate::env::make_tmp_dir("unotify-ceiling-test").unwrap();
        let child = std::process::Command::new("true")
            .spawn()
            .expect("failed to spawn true");
        let mut process = Process {
            child: ChildHandle::Managed(child),
            tmp_dir: dir,
            cgroup_path: None,
            cgroup_mgr: None,
            dns_audit_pipe: None,
            unotify_capture: Some(crate::process::UnotifyCapture::spawn(read_fd)),
            connect_proxy_pid: None,
            connect_proxy_pidfd: None,
            connect_proxy_socket: None,
            pidfd: None,
            target_pid: None,
            pidns_active: false,
            waited: false,
            #[cfg(target_os = "macos")]
            seatbelt_capture: None,
            #[cfg(target_os = "macos")]
            monitor_cancel: None,
            #[cfg(target_os = "macos")]
            monitor_handle: None,
            #[cfg(all(target_os = "linux", feature = "microvm"))]
            passt: None,
            pty_master: None,
            audit_ctx: Some(ctx),
            final_stats: None,
        };

        process.read_unotify_audit_pipe(77);
        drop(write_file);

        let events = vec_sink.0.lock().unwrap();
        // The event written before the ceiling still flows.
        assert!(events.iter().any(|e| matches!(
            e,
            crate::audit::AuditEvent::FileAccess { path, .. } if path == "/x"
        )));
        let dropped: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, crate::audit::AuditEvent::DenialsDropped { .. }))
            .collect();
        assert_eq!(
            dropped.len(),
            1,
            "an unfinished capture must be marked, got: {events:?}"
        );
        match &dropped[0] {
            crate::audit::AuditEvent::DenialsDropped { count, .. } => {
                assert!(*count >= 1, "the marker reports at least one loss");
            }
            _ => panic!("expected DenialsDropped"),
        }
    }

    #[cfg(all(target_os = "linux", feature = "serde"))]
    #[test]
    fn dns_audit_pipe_emits_network_blocked() {
        use std::sync::{Arc, Mutex};

        struct VecSink(Mutex<Vec<crate::audit::AuditEvent>>);
        impl crate::audit::AuditSink for VecSink {
            fn emit(&self, event: crate::audit::AuditEvent) {
                self.0.lock().unwrap().push(event);
            }
        }

        let mut pipe_fds = [0i32; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let pipe_read = pipe_fds[0];
        let pipe_write = pipe_fds[1];

        let ndjson = b"{\"domain\":\"evil.example.com\",\"qtype\":\"A\"}\n\
                       {\"domain\":\"bad.test\",\"qtype\":\"AAAA\"}\n";
        unsafe {
            libc::write(pipe_write, ndjson.as_ptr().cast(), ndjson.len());
            libc::close(pipe_write);
        }

        let vec_sink = Arc::new(VecSink(Mutex::new(Vec::new())));
        let sink: Arc<dyn crate::audit::AuditSink> = Arc::clone(&vec_sink) as _;
        let ctx = crate::audit::AuditContext::new(sink, crate::audit::AuditVerbosity::Standard);

        let dir = crate::env::make_tmp_dir("dns-audit-test").unwrap();
        let child = std::process::Command::new("true")
            .spawn()
            .expect("failed to spawn true");
        let mut process = Process {
            child: ChildHandle::Managed(child),
            tmp_dir: dir,
            cgroup_path: None,
            cgroup_mgr: None,
            dns_audit_pipe: Some(unsafe {
                use std::os::fd::FromRawFd;
                std::os::fd::OwnedFd::from_raw_fd(pipe_read)
            }),
            unotify_capture: None,
            connect_proxy_pid: None,
            connect_proxy_pidfd: None,
            connect_proxy_socket: None,
            pidfd: None,
            target_pid: None,
            pidns_active: false,
            waited: false,
            #[cfg(target_os = "macos")]
            seatbelt_capture: None,
            #[cfg(target_os = "macos")]
            monitor_cancel: None,
            #[cfg(target_os = "macos")]
            monitor_handle: None,
            #[cfg(all(target_os = "linux", feature = "microvm"))]
            passt: None,
            pty_master: None,
            audit_ctx: Some(ctx),
            final_stats: None,
        };

        process.read_dns_audit_pipe(42);

        let captured = vec_sink.0.lock().unwrap();
        let blocked: Vec<_> = captured
            .iter()
            .filter(|e| matches!(e, crate::audit::AuditEvent::NetworkBlocked { .. }))
            .collect();
        assert_eq!(blocked.len(), 2, "should emit 2 NetworkBlocked events");

        if let crate::audit::AuditEvent::NetworkBlocked {
            destination,
            protocol,
            detail,
            ..
        } = &blocked[0]
        {
            assert_eq!(destination, "evil.example.com");
            assert_eq!(protocol, "dns");
            assert_eq!(detail.as_deref(), Some("A"));
        } else {
            panic!("expected NetworkBlocked");
        }

        if let crate::audit::AuditEvent::NetworkBlocked {
            destination,
            detail,
            ..
        } = &blocked[1]
        {
            assert_eq!(destination, "bad.test");
            assert_eq!(detail.as_deref(), Some("AAAA"));
        } else {
            panic!("expected NetworkBlocked");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn signal_after_wait_without_pidfd_returns_error() {
        let child = std::process::Command::new("true")
            .spawn()
            .expect("failed to spawn true");
        let mut process = Process {
            child: ChildHandle::Managed(child),
            tmp_dir: crate::env::make_tmp_dir("signal-test").unwrap(),
            #[cfg(target_os = "linux")]
            cgroup_path: None,
            #[cfg(target_os = "linux")]
            cgroup_mgr: None,
            #[cfg(target_os = "linux")]
            dns_audit_pipe: None,
            #[cfg(target_os = "linux")]
            unotify_capture: None,
            #[cfg(target_os = "linux")]
            pidfd: None,
            #[cfg(target_os = "linux")]
            target_pid: None,
            #[cfg(target_os = "linux")]
            pidns_active: false,
            waited: false,
            #[cfg(target_os = "linux")]
            connect_proxy_pid: None,
            #[cfg(target_os = "linux")]
            connect_proxy_pidfd: None,
            #[cfg(target_os = "linux")]
            connect_proxy_socket: None,
            #[cfg(target_os = "macos")]
            seatbelt_capture: None,
            #[cfg(target_os = "macos")]
            monitor_cancel: None,
            #[cfg(target_os = "macos")]
            monitor_handle: None,
            #[cfg(all(target_os = "linux", feature = "microvm"))]
            passt: None,
            pty_master: None,
            audit_ctx: None,
            final_stats: None,
        };
        let _ = process.wait();
        let result = process.signal(libc::SIGTERM);
        assert!(
            result.is_err(),
            "signal after wait without pidfd should fail"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("cannot signal after wait"),
            "expected 'cannot signal after wait', got: {err}"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn double_wait_returns_error() {
        let child = std::process::Command::new("true")
            .spawn()
            .expect("failed to spawn true");
        let mut process = Process {
            child: ChildHandle::Managed(child),
            tmp_dir: crate::env::make_tmp_dir("double-wait-test").unwrap(),
            #[cfg(target_os = "linux")]
            cgroup_path: None,
            #[cfg(target_os = "linux")]
            cgroup_mgr: None,
            #[cfg(target_os = "linux")]
            dns_audit_pipe: None,
            #[cfg(target_os = "linux")]
            unotify_capture: None,
            #[cfg(target_os = "linux")]
            pidfd: None,
            #[cfg(target_os = "linux")]
            target_pid: None,
            #[cfg(target_os = "linux")]
            pidns_active: false,
            waited: false,
            #[cfg(target_os = "linux")]
            connect_proxy_pid: None,
            #[cfg(target_os = "linux")]
            connect_proxy_pidfd: None,
            #[cfg(target_os = "linux")]
            connect_proxy_socket: None,
            #[cfg(target_os = "macos")]
            seatbelt_capture: None,
            #[cfg(target_os = "macos")]
            monitor_cancel: None,
            #[cfg(target_os = "macos")]
            monitor_handle: None,
            #[cfg(all(target_os = "linux", feature = "microvm"))]
            passt: None,
            pty_master: None,
            audit_ctx: None,
            final_stats: None,
        };
        assert!(process.wait().is_ok());
        let result = process.wait();
        assert!(result.is_err(), "double wait should fail");
        assert!(
            result.unwrap_err().to_string().contains("already waited"),
            "expected 'already waited' error"
        );
    }
}
