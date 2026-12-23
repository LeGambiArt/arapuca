//! Executable-bound compatibility checks for standalone Unix socket denial.

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{Error, Result};

/// Keep the queried executable inode pinned through the actual wrapper exec.
#[derive(Debug)]
pub(super) struct PinnedWrapper {
    fd: OwnedFd,
}

impl PinnedWrapper {
    /// Pin `path`, verifying the ownership predicates on the pinned
    /// descriptor itself.
    ///
    /// The file-level predicates (regular file, owner is the
    /// consumer's uid or root, no group/world write bits) run on the
    /// fstat of the descriptor that will be exec'd, so the check and
    /// the exec reference the same inode — an attacker can replace
    /// the path after the open, the exec still follows the verified
    /// inode. The parent-directory component is path-based by
    /// necessity (fstat has no parent) and is re-checked here so
    /// selfexec pins — which resolve to the current executable
    /// without the candidate walk — get the same rule. `consumer_uid`
    /// is a parameter so tests can exercise the uid clauses without
    /// depending on the running user.
    pub(super) fn open(path: &Path, consumer_uid: Option<u32>) -> Result<Self> {
        crate::env::verify_wrapper_ancestors(path)?;
        let file = File::open(path)?;
        crate::env::verify_wrapper_fd(file.as_raw_fd(), path, consumer_uid)?;
        // Reserve outside the extra-FD/internal-pipe remapping range.
        let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 64) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: successful duplication returns a descriptor we own.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    pub(super) fn fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    pub(super) fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.fd()))
    }

    pub(super) fn check(&self) -> Result<()> {
        self.check_with_timeout(Duration::from_secs(5))
    }

    fn check_with_timeout(&self, timeout: Duration) -> Result<()> {
        let fd = self.fd();
        let mut command = Command::new(self.path());
        command
            .arg("--wrapper-capabilities")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        // SAFETY: child-side setter only invokes async-signal-safe fcntl.
        unsafe { command.pre_exec(move || inherit_exec_fd(fd)) };
        let mut child = command.spawn()?;
        let result = (|| {
            let mut stdout = child
                .stdout
                .take()
                .ok_or_else(|| Error::Process("missing capability pipe".into()))?;
            let pipe_fd = stdout.as_raw_fd();
            let flags = unsafe { libc::fcntl(pipe_fd, libc::F_GETFL) };
            if flags < 0
                || unsafe { libc::fcntl(pipe_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            let deadline = Instant::now() + timeout;
            let mut output = Vec::new();
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(Error::Validation(
                        "wrapper capability query timed out".into(),
                    ));
                }
                let poll_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
                let mut pfd = libc::pollfd {
                    fd: pipe_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: pfd points to a valid pollfd, nfds=1.
                let n = unsafe { libc::poll(&mut pfd, 1, poll_ms) };
                if n < 0 {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(e.into());
                }
                if n == 0 {
                    continue;
                }
                let mut buf = [0u8; 128];
                match stdout.read(&mut buf) {
                    Ok(0) => {
                        break;
                    }
                    Ok(n) => {
                        output.extend_from_slice(&buf[..n]);
                        if output.len() > 128 {
                            return Err(Error::Validation(
                                "oversized wrapper capability response".into(),
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e.into()),
                }
            }
            if output != crate::wrapper::UNIX_SOCKET_CAPABILITY.as_bytes() {
                return Err(Error::Validation(
                    "wrapper does not support complete Unix socket denial".into(),
                ));
            }
            Ok(())
        })();
        // Kill the process group before reaping to avoid a PID reuse
        // window between waitpid and kill. Linux pid_max <= 4194304,
        // well within i32 range.
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
        let _ = child.kill();
        let _ = child.wait();
        result
    }
}

/// Preserve the pinned executable through exec; the trampoline closes it.
pub(super) fn inherit_exec_fd(fd: i32) -> std::io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A private fixture directory: the ancestor rule rejects any
    /// candidate under a group/world-writable directory, and the
    /// system temp dir is `1777`, so fixtures live under the build
    /// directory instead.
    fn fixture_dir() -> tempfile::TempDir {
        tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target"))
            .expect("fixture dir under target")
    }

    fn fixture(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("wrapper");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn unsupported_malformed_and_oversized_responses_are_rejected() {
        for body in [
            "exit 1",
            "printf ''",
            "printf 'wrong\\n'",
            "i=0; while [ $i -lt 200 ]; do printf x; i=$((i+1)); done",
        ] {
            let dir = fixture_dir();
            let path = fixture(dir.path(), body);
            let pinned = PinnedWrapper::open(&path, None).unwrap();
            assert!(pinned.check().is_err(), "{body}");
        }
    }

    #[test]
    fn capability_is_bound_to_the_original_inode() {
        let dir = fixture_dir();
        let path = fixture(dir.path(), "printf 'arapuca unix-socket-denial-v1\\n'");
        let pinned = PinnedWrapper::open(&path, None).unwrap();
        std::fs::rename(&path, dir.path().join("old")).unwrap();
        fixture(dir.path(), "exit 1");
        assert!(pinned.check().is_ok());
    }

    #[test]
    fn hung_probe_is_killed_and_reaped() {
        let dir = fixture_dir();
        let path = fixture(dir.path(), "while :; do :; done");
        let pinned = PinnedWrapper::open(&path, None).unwrap();
        let start = Instant::now();
        assert!(
            pinned
                .check_with_timeout(Duration::from_millis(30))
                .is_err()
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn pin_rejects_group_writable_candidate() {
        // Group-write rejects outside the user-private-group shape
        // (gid != owner uid); make the mismatch real when the
        // privilege allows, and fall back to the ambient egid when
        // it does not. In the uid:gid shape (root, or a UPG user)
        // group-write passes by design — the predicate unit oracle
        // in env.rs covers that logic.
        let dir = fixture_dir();
        let path = fixture(dir.path(), "exit 0");
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o770);
        std::fs::set_permissions(&path, perms).unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        if gid == uid {
            use std::os::unix::fs::chown;
            let foreign_gid = gid.wrapping_add(1);
            let changed = chown(&path, Some(uid), Some(foreign_gid)).is_ok() && {
                use std::os::unix::fs::MetadataExt;
                std::fs::metadata(&path)
                    .map(|md| md.gid() != md.uid())
                    .unwrap_or(false)
            };
            if !changed {
                // Some shared filesystems coerce ownership on chown
                // (a container's virtiofs share reports every file as
                // the container user): the group-mismatch clause
                // cannot be staged there. The predicate unit oracle
                // in env.rs covers the logic instead.
                eprintln!("skipping: fixture group is the owner's private group");
                return;
            }
        }
        let err = PinnedWrapper::open(&path, None).unwrap_err().to_string();
        assert!(
            err.contains("writable by group or others")
                && err.contains(path.display().to_string().as_str()),
            "rejection must name the path and the clause: {err}"
        );
    }

    #[test]
    fn pin_rejects_symlink_into_writable_tree() {
        // The ancestor walk runs over the tree the path resolves
        // into: a symlink at a clean path aliasing a candidate under
        // a 1777 directory must reject, not pass on the link's own
        // clean parents.
        let outer = fixture_dir();
        let planted = outer.path().join("planted");
        std::fs::create_dir(&planted).unwrap();
        let mut perms = std::fs::metadata(&planted).unwrap().permissions();
        perms.set_mode(0o1777);
        std::fs::set_permissions(&planted, perms).unwrap();
        let real = fixture(&planted, "exit 0");
        let alias = outer.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let err = PinnedWrapper::open(&alias, None).unwrap_err().to_string();
        assert!(
            err.contains("group/world-writable directory") && err.contains("planted"),
            "rejection must name the resolved tree's writable ancestor: {err}"
        );
    }

    #[test]
    fn pin_rejects_unresolvable_candidate() {
        // Fail closed: a dangling symlink (or an entry that vanishes
        // between resolution and the pin) must not fall back to
        // judging the link's own clean parents — the walk rejects
        // instead of inspecting the unresolved components.
        let outer = fixture_dir();
        let alias = outer.path().join("dangling");
        std::os::unix::fs::symlink(outer.path().join("nowhere"), &alias).unwrap();
        let err = PinnedWrapper::open(&alias, None).unwrap_err().to_string();
        assert!(
            err.contains("cannot be resolved"),
            "an unresolvable candidate must fail closed: {err}"
        );
    }

    #[test]
    fn pin_rejects_candidate_in_world_writable_directory() {
        // Sticky is no exemption: a 1777 directory (the /tmp shape)
        // rejects even a candidate whose own metadata passes.
        let outer = fixture_dir();
        let planted = outer.path().join("planted");
        std::fs::create_dir(&planted).unwrap();
        let mut perms = std::fs::metadata(&planted).unwrap().permissions();
        perms.set_mode(0o1777);
        std::fs::set_permissions(&planted, perms).unwrap();
        let path = fixture(&planted, "exit 0");
        let err = PinnedWrapper::open(&path, None).unwrap_err().to_string();
        assert!(
            err.contains("group/world-writable directory") && err.contains("planted"),
            "rejection must name the failing ancestor: {err}"
        );
    }

    #[test]
    fn sticky_non_writable_directory_is_accepted() {
        // A 1755 sticky directory is not group/world-writable: only
        // the owner can plant in it, so candidates there pass.
        let outer = fixture_dir();
        let planted = outer.path().join("sticky-accept");
        std::fs::create_dir(&planted).unwrap();
        let mut perms = std::fs::metadata(&planted).unwrap().permissions();
        perms.set_mode(0o1755);
        std::fs::set_permissions(&planted, perms).unwrap();
        let path = fixture(&planted, "exit 0");
        assert!(PinnedWrapper::open(&path, None).is_ok());
    }

    #[test]
    fn pin_rejects_uid_mismatch() {
        // The consumer-uid predicate is injectable: uid 4242 is not
        // the fixture's owner and not root. Skipped when the suite
        // runs as root: the fixture is then root-owned and the root
        // carve-out accepts it.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: fixture is root-owned under the root carve-out");
            return;
        }
        let dir = fixture_dir();
        let path = fixture(dir.path(), "exit 0");
        let err = PinnedWrapper::open(&path, Some(4242))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("owned by uid") && err.contains("4242"),
            "rejection must name the uid clause: {err}"
        );
    }

    #[test]
    fn pin_rejects_non_regular_file() {
        let dir = fixture_dir();
        let err = PinnedWrapper::open(dir.path(), None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not a regular file"),
            "rejection must name the clause: {err}"
        );
    }
}
