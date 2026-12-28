//! Environment and directory utilities for sandboxed processes.
//!
//! Provides functions for constructing minimal environments, creating
//! temp directories, socket directories, and canonicalizing paths.

use std::path::{Path, PathBuf};

use crate::audit::{DropReason, DroppedEnvVar};

/// Construct a minimal environment for a sandboxed subprocess.
///
/// Only includes HOME, TMPDIR, PATH, and LANG. This prevents
/// information leakage from the host environment to the agent.
pub fn minimal_env(tmp_dir: &Path) -> Vec<(String, String)> {
    vec![
        ("HOME".into(), tmp_dir.to_string_lossy().into_owned()),
        ("TMPDIR".into(), tmp_dir.to_string_lossy().into_owned()),
        (
            "PATH".into(),
            "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin".into(),
        ),
        ("LANG".into(), "C.UTF-8".into()),
    ]
}

/// Result of filtering caller-supplied environment variables.
pub struct FilterResult {
    /// Variables that passed the filter.
    pub passed: Vec<(String, String)>,
    /// Variables that were dropped, with the reason for each.
    pub dropped: Vec<DroppedEnvVar>,
}

/// Filter caller-supplied env vars, dropping dangerous entries.
///
/// Drops vars that could subvert sandbox confinement:
/// - `ARAPUCA_*` — sandbox config re-injection
/// - `AGENT_NETWORK_PROXY` — set by launcher, not caller
/// - `LD_*`, `DYLD_*` — dynamic linker injection
/// - `COR_*`, `CORECLR_*`, `DOTNET_*`, `COMPLUS_*` — .NET profiler/runtime injection
/// - `__COMPAT_LAYER` — Windows compatibility shim injection
/// - Interpreter injection: `BASH_ENV`, `ENV`, `PYTHONPATH`,
///   `PYTHONSTARTUP`, `NODE_OPTIONS`, `PERL5OPT`, `PERL5LIB`
/// - `COMSPEC`, `PSModulePath`, `PATHEXT` — Windows shell/exec injection
pub fn filter_caller_env(env: &[(String, String)]) -> FilterResult {
    let mut passed = Vec::new();
    let mut dropped = Vec::new();

    for (k, v) in env {
        if let Some(reason) = drop_reason(k) {
            dropped.push(DroppedEnvVar {
                key: k.clone(),
                reason,
            });
        } else {
            passed.push((k.clone(), v.clone()));
        }
    }

    FilterResult { passed, dropped }
}

pub fn drop_reason(key: &str) -> Option<DropReason> {
    if key.starts_with("ARAPUCA_") {
        return Some(DropReason::ArapucaPrefix);
    }
    if key == "AGENT_NETWORK_PROXY" {
        return Some(DropReason::LauncherReserved);
    }
    if key.starts_with("LD_") {
        return Some(DropReason::LdPrefix);
    }
    if key.starts_with("DYLD_") {
        return Some(DropReason::DyldPrefix);
    }
    if key.starts_with("COR_")
        || key.starts_with("CORECLR_")
        || key.starts_with("DOTNET_")
        || key.starts_with("COMPLUS_")
    {
        return Some(DropReason::DotnetPrefix);
    }
    // npm reads both spellings of its config prefix.
    if key.starts_with("NPM_CONFIG_") || key.starts_with("npm_config_") {
        return Some(DropReason::SupplyChain);
    }
    if key == "__COMPAT_LAYER" {
        return Some(DropReason::WindowsShimInjection);
    }
    if matches!(
        key,
        "BASH_ENV"
            | "ENV"
            | "PYTHONPATH"
            | "PYTHONSTARTUP"
            | "NODE_OPTIONS"
            | "PERL5OPT"
            | "PERL5LIB"
            | "ZDOTDIR"
            | "IFS"
            | "PROMPT_COMMAND"
    ) {
        return Some(DropReason::InterpreterInjection);
    }
    if matches!(key, "COMSPEC" | "PSModulePath" | "PATHEXT") {
        return Some(DropReason::ShellInjection);
    }
    if matches!(
        key,
        "GCONV_PATH" | "HOSTALIASES" | "LOCPATH" | "GETCONF_DIR"
    ) {
        return Some(DropReason::RuntimeInjection);
    }
    if matches!(
        key,
        "RUBYOPT"
            | "RUBYLIB"
            | "JAVA_TOOL_OPTIONS"
            | "_JAVA_OPTIONS"
            | "CLASSPATH"
            | "PYTHONHOME"
            | "GOFLAGS"
            | "GIT_CONFIG_GLOBAL"
            | "GIT_CONFIG_SYSTEM"
            | "GIT_SSH_COMMAND"
            | "GIT_SSH"
            | "GIT_EXEC_PATH"
            | "GIT_TEMPLATE_DIR"
            | "GIT_EXTERNAL_DIFF"
            | "GIT_ASKPASS"
            | "GIT_EDITOR"
            | "GIT_SEQUENCE_EDITOR"
            | "OPENSSL_CONF"
            | "EDITOR"
            | "VISUAL"
            | "PAGER"
            | "CARGO_HOME"
    ) {
        return Some(DropReason::RuntimeInjection);
    }
    if matches!(
        key,
        "http_proxy"
            | "HTTP_PROXY"
            | "https_proxy"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "all_proxy"
            | "NO_PROXY"
            | "no_proxy"
            | "ftp_proxy"
            | "FTP_PROXY"
            | "SOCKS_PROXY"
            | "socks_proxy"
            | "CGI_HTTP_PROXY"
            | "CURL_CA_BUNDLE"
            | "SSL_CERT_FILE"
            | "SSL_CERT_DIR"
            | "REQUESTS_CA_BUNDLE"
    ) {
        return Some(DropReason::RuntimeInjection);
    }
    // Package-source integrity: turning off TLS verification,
    // redirecting module or package sources, disabling checksums, or
    // injecting trust anchors for the language package managers. Each
    // of these rewrites what code the sandboxed target downloads and
    // executes. The prefixes below (RUSTC, CARGO_, GEM_, BUNDLE_,
    // UV_) exist for the same reason as the exact names: every one
    // of them redirects where a package manager fetches code from,
    // or which toolchain builds it, and the inventories keep growing
    // -- a prefix closes the whole family instead of chasing each
    // spelling (CARGO_HOME keeps its RuntimeInjection classification
    // through the exact-match arm above).
    if matches!(
        key,
        "NODE_TLS_REJECT_UNAUTHORIZED"
            | "NODE_EXTRA_CA_CERTS"
            | "NODE_PATH"
            | "GOPROXY"
            | "GOSUMDB"
            | "GOPRIVATE"
            | "GONOSUMCHECK"
            | "GONOSUMDB"
            | "PIP_INDEX_URL"
            | "PIP_EXTRA_INDEX_URL"
            | "PIP_CONFIG_FILE"
            | "GIT_CONFIG_COUNT"
            | "MAVEN_OPTS"
            | "MAKEFLAGS"
    ) || key.starts_with("RUSTC")
        || key.starts_with("CARGO_")
        || key.starts_with("GEM_")
        || key.starts_with("BUNDLE_")
        || key.starts_with("UV_")
    {
        return Some(DropReason::SupplyChain);
    }
    // Command execution through pager or VCS helper variables: the
    // values run as programs inside the sandbox.
    if matches!(
        key,
        "GIT_PROXY_COMMAND" | "GIT_PAGER" | "LESSOPEN" | "LESSCLOSE" | "MANPAGER" | "CURL_HOME"
    ) {
        return Some(DropReason::RuntimeInjection);
    }
    if key == "JAVA_HOME" {
        return Some(DropReason::RuntimeInjection);
    }
    None
}

// ─── Env-file reading (`--env-file`) ───────────────────────────

/// Maximum bytes read from an env-file descriptor (1 MiB).
///
/// Reading stops after one byte past the limit so an input exactly
/// at the cap is accepted and one byte over is rejected.
pub const MAX_ENV_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum entries accepted from one env-file descriptor, and the
/// maximum size of a merged caller environment.
pub const MAX_ENV_FILE_ENTRIES: usize = 1024;

/// Maximum bytes for one key or one value read from an env file.
pub const MAX_ENV_ENTRY_BYTES: usize = 4096;

/// One parsed entry from an env file.
///
/// The line number is carried for diagnostics so callers can name
/// the offending line without echoing its content (an env-file line
/// may hold a secret).
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvFileEntry {
    /// Variable name (non-empty, at most [`MAX_ENV_ENTRY_BYTES`] bytes).
    pub key: String,
    /// Variable value (may be empty, at most [`MAX_ENV_ENTRY_BYTES`] bytes).
    pub value: String,
    /// 1-based line number in the descriptor's input.
    pub line: usize,
}

/// Error reading or parsing an env-file descriptor.
///
/// The display string names the descriptor and, when known, the line
/// number. It never includes the line's content.
#[cfg(unix)]
#[derive(Debug)]
pub struct EnvFileError {
    fd: i32,
    line: Option<usize>,
    message: String,
}

#[cfg(unix)]
impl std::fmt::Display for EnvFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(line) => write!(f, "descriptor {}: line {}: {}", self.fd, line, self.message),
            None => write!(f, "descriptor {}: {}", self.fd, self.message),
        }
    }
}

#[cfg(unix)]
impl std::error::Error for EnvFileError {}

#[cfg(unix)]
fn env_file_err(fd: i32, line: Option<usize>, message: impl Into<String>) -> EnvFileError {
    EnvFileError {
        fd,
        line,
        message: message.into(),
    }
}

/// Read and parse a `KEY=VALUE` env file from an already-open file
/// descriptor. Unix only.
///
/// The descriptor is duplicated before reading, so the caller keeps
/// ownership of `fd` (it is never closed here). The duplicate shares
/// the file offset, so a second `read_env_file` on the same `fd`
/// observes EOF.
///
/// Format: one entry per line, split on the first `=` (values may
/// contain `=` and whitespace verbatim; nothing is trimmed). Lines
/// may end in LF or CRLF; blank lines are skipped; there is no
/// comment syntax. Keys and values are at most
/// [`MAX_ENV_ENTRY_BYTES`] bytes; a file carries at most
/// [`MAX_ENV_FILE_ENTRIES`] entries; at most [`MAX_ENV_FILE_BYTES`]
/// bytes are read. NUL bytes and non-UTF-8 input are rejected.
/// Errors name the descriptor and line number, never the line's
/// content.
#[cfg(unix)]
pub fn read_env_file(fd: i32) -> Result<Vec<EnvFileEntry>, EnvFileError> {
    use std::io::Read;
    use std::os::unix::io::FromRawFd;

    if fd < 0 {
        return Err(env_file_err(fd, None, "descriptor must be non-negative"));
    }
    // Duplicate so the caller keeps ownership. F_DUPFD_CLOEXEC sets
    // close-on-exec atomically with the duplicate, so the copy cannot
    // leak into the sandboxed target through an exec race.
    // SAFETY: fcntl on the caller-supplied descriptor; the return
    // value is checked for -1 before use.
    let duped = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        let errno = std::io::Error::last_os_error();
        return Err(env_file_err(fd, None, format!("cannot duplicate: {errno}")));
    }
    // SAFETY: `duped` is owned by us and closed exactly once (on drop).
    let file = unsafe { std::fs::File::from_raw_fd(duped) };
    let mut buf = Vec::new();
    // One byte past the cap distinguishes "exactly at the limit" from
    // "over it".
    if let Err(e) = file.take(MAX_ENV_FILE_BYTES + 1).read_to_end(&mut buf) {
        return Err(env_file_err(fd, None, format!("cannot read: {e}")));
    }
    if buf.len() as u64 > MAX_ENV_FILE_BYTES {
        return Err(env_file_err(
            fd,
            None,
            format!("input exceeds the {MAX_ENV_FILE_BYTES}-byte limit"),
        ));
    }
    parse_env_file(fd, &buf)
}

/// Parse the bytes of an env file. Errors name the descriptor and
/// line number (1-based) but never the line's content.
#[cfg(unix)]
fn parse_env_file(fd: i32, buf: &[u8]) -> Result<Vec<EnvFileEntry>, EnvFileError> {
    let mut entries = Vec::new();
    for (idx, raw_line) in buf.split(|&b| b == b'\n').enumerate() {
        let line_no = idx + 1;
        // A trailing CR is part of a CRLF line terminator. A lone CR
        // inside the line is data.
        let line = match raw_line.last() {
            Some(b'\r') => &raw_line[..raw_line.len() - 1],
            _ => raw_line,
        };
        // Blank lines are skipped; there is no comment syntax.
        if line.is_empty() {
            continue;
        }
        let line = std::str::from_utf8(line)
            .map_err(|_| env_file_err(fd, Some(line_no), "line is not valid UTF-8"))?;
        if line.contains('\0') {
            return Err(env_file_err(fd, Some(line_no), "line contains a NUL byte"));
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| env_file_err(fd, Some(line_no), "expected KEY=VALUE (no '=' found)"))?;
        if key.is_empty() {
            return Err(env_file_err(fd, Some(line_no), "empty key"));
        }
        if key.len() > MAX_ENV_ENTRY_BYTES {
            return Err(env_file_err(
                fd,
                Some(line_no),
                format!("key exceeds the {MAX_ENV_ENTRY_BYTES}-byte limit"),
            ));
        }
        if value.len() > MAX_ENV_ENTRY_BYTES {
            return Err(env_file_err(
                fd,
                Some(line_no),
                format!("value exceeds the {MAX_ENV_ENTRY_BYTES}-byte limit"),
            ));
        }
        entries.push(EnvFileEntry {
            key: key.to_string(),
            value: value.to_string(),
            line: line_no,
        });
        if entries.len() > MAX_ENV_FILE_ENTRIES {
            return Err(env_file_err(
                fd,
                Some(line_no),
                format!("more than {MAX_ENV_FILE_ENTRIES} entries"),
            ));
        }
    }
    Ok(entries)
}

/// Deduplicate environment entries, keeping the last value for each
/// key at the position of the key's first occurrence.
pub fn dedupe_env_last_wins(entries: Vec<(String, String)>) -> Vec<(String, String)> {
    use std::collections::HashMap;
    let mut index: HashMap<String, usize> = HashMap::with_capacity(entries.len());
    let mut out: Vec<(String, String)> = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        match index.get(&key) {
            Some(&i) => out[i].1 = value,
            None => {
                index.insert(key.clone(), out.len());
                out.push((key, value));
            }
        }
    }
    out
}

/// Create a temporary directory for the sandbox.
///
/// The directory is created under the system temp dir with a random
/// suffix to prevent symlink attacks and directory squatting.
pub fn make_tmp_dir(task_id: &str) -> crate::Result<PathBuf> {
    let prefix = format!("arapuca-{task_id}-");
    let dir = make_temp_dir(&prefix)?;
    Ok(dir)
}

/// RAII guard that removes a temporary directory on drop unless defused.
///
/// Used to prevent tmpdir leaks on early error returns between
/// `make_tmp_dir()` and successful `Process` construction.
#[cfg(unix)]
pub(crate) struct TmpDirGuard {
    path: std::path::PathBuf,
    active: bool,
}

#[cfg(unix)]
impl TmpDirGuard {
    pub fn new(path: std::path::PathBuf) -> Self {
        Self { path, active: true }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub fn defuse(mut self) -> std::path::PathBuf {
        self.active = false;
        std::mem::take(&mut self.path)
    }
}

#[cfg(unix)]
impl Drop for TmpDirGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Create a socket directory for JSON-RPC communication.
///
/// Creates a directory with mode 0700 and a random suffix for the
/// control and LLM sockets.
pub fn make_socket_dir() -> crate::Result<PathBuf> {
    make_temp_dir("arapuca-sock-")
}

/// Canonicalize a list of paths, resolving symlinks and making them absolute.
///
/// Prevents symlink escape attacks where a crafted symlink inside a
/// writable path points outside it. For paths that don't exist, falls
/// back to canonicalizing the parent directory + the final component
/// (matching Go's behavior). Returns empty vec only if all paths fail.
pub fn canonicalize_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths
        .iter()
        .filter_map(|p| {
            // Try direct canonicalization first.
            if let Ok(canon) = std::fs::canonicalize(p) {
                return Some(canon);
            }
            // Fallback: canonicalize parent + append basename.
            let parent = p.parent()?;
            let name = p.file_name()?;
            let canon_parent = std::fs::canonicalize(parent).ok()?;
            Some(canon_parent.join(name))
        })
        .collect()
}

/// Platform-specific path list separator.
///
/// `:` on Unix, `;` on Windows (where `:` appears in drive letters).
const PATH_LIST_SEP: char = if cfg!(windows) { ';' } else { ':' };

/// Parse paths from a separator-delimited string.
///
/// Used by the binary to parse ARAPUCA_READ_PATHS and ARAPUCA_WRITE_PATHS
/// environment variables. Uses `:` on Unix, `;` on Windows.
pub fn parse_paths(s: &str) -> Vec<PathBuf> {
    if s.is_empty() {
        return Vec::new();
    }
    s.split(PATH_LIST_SEP)
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// Binary name for the arapuca wrapper.
const WRAPPER_BIN: &str = if cfg!(windows) {
    "arapuca.exe"
} else {
    "arapuca"
};

/// Returns the path to the arapuca wrapper binary if it exists.
///
/// When selfexec mode is enabled, returns the current executable
/// (the consumer binary acts as its own wrapper; verifying it against
/// itself is vacuous — the binary-swap concern it would address is
/// covered by the pinned-wrapper mechanism on Linux and by this
/// ownership check on the launches that resolve through here).
/// Otherwise looks next to the current executable via a short bounded
/// walk up the directory tree, then in PATH.
///
/// Candidates from every tier must pass an ownership check before
/// use: the resolved wrapper is exec'd with the consumer's sandbox
/// policy, so a planted binary is a full sandbox bypass — on macOS it
/// is the only wrapper-trust control in the chain (there is no
/// audit-pipe validation and no pinned-wrapper inode there). A
/// candidate is accepted when it is a regular file owned by the same
/// uid as the consumer executable (or by root) and not group- or
/// world-writable. The PATH tier consults caller-controlled
/// environment, but only ever returns candidates that pass the same
/// check, so an accepted-but-hostile entry cannot ride it. PATH is
/// consulted even when the current executable cannot be determined.
/// Installs that resolve through neither tier launch without the
/// wrapper — on macOS that drops rlimits, which the launcher reports
/// loudly.
pub fn wrapper_path() -> Option<PathBuf> {
    if crate::selfexec::selfexec_enabled() {
        match std::env::current_exe() {
            Ok(exe) => return Some(exe),
            Err(e) => {
                log::warn!("selfexec: current_exe() failed: {e}");
                return None;
            }
        }
    }
    // Consumer identity for the ownership check: the executable's
    // owner when it can be determined, the effective uid otherwise
    // (the PATH tier runs even when current_exe fails, and the
    // process that execs the wrapper is the same principal either
    // way).
    #[cfg(unix)]
    let consumer_uid: Option<u32> = consumer_uid();
    #[cfg(not(unix))]
    let consumer_uid: Option<u32> = None;

    // Walk up from the current executable: the wrapper sits in
    // target/debug/, but cargo's test-binary placement differs across
    // versions (deps/ vs build/<pkg>/<hash>/out/), so the distance
    // varies. A short bounded walk covers every layout without
    // escaping the target directory tree.
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent().map(|p| p.to_path_buf());
        let mut depth = 0;
        while let Some(d) = dir {
            if let Some(candidate) = accept_candidate(&d.join(WRAPPER_BIN), consumer_uid) {
                return Some(candidate);
            }
            depth += 1;
            if depth > 5 {
                break;
            }
            dir = d.parent().map(|p| p.to_path_buf());
        }
    }
    // PATH tier: same ownership checks as the walk. A candidate that
    // exists but fails them is rejected loudly rather than skipped
    // silently — an operator whose PATH entry holds a hostile or
    // wrongly-permitted file should learn why resolution failed.
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(PATH_LIST_SEP) {
            if dir.is_empty() {
                continue;
            }
            if let Some(candidate) =
                accept_candidate(&PathBuf::from(dir).join(WRAPPER_BIN), consumer_uid)
            {
                return Some(candidate);
            }
        }
    }
    None
}

/// The consumer principal for wrapper ownership checks: the
/// executable's owner when it can be determined, the effective uid
/// otherwise. The process that execs the wrapper is the same
/// principal either way.
#[cfg(unix)]
pub(crate) fn consumer_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::env::current_exe()
        .ok()
        .and_then(|exe| std::fs::metadata(exe).ok())
        .map(|md| md.uid())
        .or_else(|| Some(unsafe { libc::geteuid() }))
}

/// The first ancestor directory of `path` (up to and including `/`)
/// that is writable beyond its owner, if any.
///
/// The walk runs over the tree the path resolves into (the path is
/// canonicalized first), so a symlink at a clean path aliasing a
/// candidate planted under a writable one is judged by the tree it
/// points into, not by the link's own clean parents; symlinks in the
/// middle of the chain resolve the same way. A path that cannot be
/// resolved (a dangling symlink, an entry that vanished between the
/// caller's existence check and here) is rejected like an ancestor
/// that cannot be stat'ed: fail closed — judging the unresolved
/// components would turn this into a fail-open walk. The write
/// predicate is [`write_bits_acceptable`]: world-write rejects
/// outright, and group-write only outside the user-private-group
/// shape — a `1777` directory rejects, a `1755` sticky one does not
/// (sticky only blocks removing or renaming entries owned by
/// others, not planting new ones), and a `0775` directory owned
/// `uid:uid` does not either.
#[cfg(unix)]
pub(crate) fn writable_ancestor(path: &Path) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let resolved = match std::fs::canonicalize(path) {
        Ok(resolved) => resolved,
        // Fail closed: the unresolved path's own components were
        // never inspected, so the candidate counts as planted.
        Err(_) => return Some(path.to_path_buf()),
    };
    resolved
        .ancestors()
        .skip(1)
        .find(|dir| {
            std::fs::metadata(dir)
                .map(|md| !write_bits_acceptable(md.mode(), md.uid(), md.gid()))
                .unwrap_or(true)
        })
        .map(|dir| dir.to_path_buf())
}

/// Whether a file's group/world write bits keep it safe as part of
/// the wrapper trust chain: world-write never does (anyone can plant
/// or replace the file), and group-write only in the
/// user-private-group shape, where the owning group is the owner's
/// own (`gid == uid`) and cannot contain a second principal. A
/// shared group with write access can plant or replace the file, so
/// it rejects like world-write. This keeps user-created directories
/// under a umask-002 user-private-group install (mode `0775`, owned
/// `uid:uid`) usable, while a `0775` directory owned by any shared
/// group still rejects.
#[cfg(unix)]
pub(crate) fn write_bits_acceptable(mode: u32, uid: u32, gid: u32) -> bool {
    if mode & 0o002 != 0 {
        return false;
    }
    mode & 0o020 == 0 || gid == uid
}

/// The pin-time wrapper predicates, run on the descriptor that will
/// be exec'd (or, on platforms without fd exec, on the descriptor
/// opened from the verified path): regular file, owner is the
/// consumer executable's uid (or root), and no write bits beyond
/// the owner's (see [`write_bits_acceptable`] for the user-private-
/// group carve-out). The check and the exec reference the same
/// inode; the parent-directory component is path-based by necessity
/// (fstat has no parent) and belongs to resolution /
/// [`writable_ancestor`].
///
/// A rejected candidate names its path, the failing clause, and the
/// remedy, so an operator can tell a relocated install from a
/// planted binary.
#[cfg(unix)]
pub(crate) fn verify_wrapper_fd(
    fd: std::os::fd::RawFd,
    path: &Path,
    consumer_uid: Option<u32>,
) -> crate::Result<()> {
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::MetadataExt;
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let result = (|| {
        let md = file.metadata().map_err(|e| {
            crate::Error::Validation(format!(
                "wrapper candidate {}: stat failed: {e}",
                path.display()
            ))
        })?;
        if !md.is_file() {
            return Err(crate::Error::Validation(format!(
                "wrapper candidate {} is not a regular file",
                path.display()
            )));
        }
        if let Some(uid) = consumer_uid {
            if !wrapper_owner_acceptable(md.uid(), uid) {
                return Err(crate::Error::Validation(format!(
                    "wrapper candidate {} is owned by uid {}, expected the \
                     consumer executable's uid ({uid}) or root",
                    path.display(),
                    md.uid()
                )));
            }
        }
        if !write_bits_acceptable(md.mode(), md.uid(), md.gid()) {
            return Err(crate::Error::Validation(format!(
                "wrapper candidate {} is writable by group or others \
                 (chmod go-w)",
                path.display()
            )));
        }
        Ok(())
    })();
    // SAFETY: from_raw_fd took ownership only to read metadata;
    // hand the descriptor back untouched.
    std::mem::forget(file);
    result
}

#[cfg(unix)]
/// Whether a wrapper file's owner is acceptable for a consumer
/// running as `consumer_uid`: the consumer's own uid (the principal
/// the launcher acts for) or root (which no other principal can
/// impersonate in a non-group/world-writable file).
#[cfg(unix)]
pub(crate) fn wrapper_owner_acceptable(owner_uid: u32, consumer_uid: u32) -> bool {
    owner_uid == consumer_uid || owner_uid == 0
}

/// Pin-time form of the parent-directory rule: the full error for a
/// candidate whose ancestor chain contains a group/world-writable
/// directory (see [`writable_ancestor`]), or for one that cannot be
/// resolved at all.
#[cfg(target_os = "linux")]
pub(crate) fn verify_wrapper_ancestors(path: &Path) -> crate::Result<()> {
    if let Some(dir) = writable_ancestor(path) {
        let detail = if dir == path {
            "cannot be resolved (dangling symlink or vanished path)".to_string()
        } else {
            format!(
                "sits under group/world-writable directory {} \
                 (relocate it, or chmod go-w on the directory)",
                dir.display()
            )
        };
        return Err(crate::Error::Validation(format!(
            "wrapper candidate {}: {}",
            path.display(),
            detail
        )));
    }
    Ok(())
}

/// Whether a resolved wrapper candidate is safe to exec; returns it
/// if so, logging the rejection otherwise.
///
/// Regular file, owned by the consumer executable's uid (or root,
/// which no other principal can replace in a file nobody else can
/// write), no write bits beyond the owner's (user-private-group
/// group-write passes; see [`write_bits_acceptable`]), and no
/// ancestor directory writable beyond its owner up to `/` — a
/// candidate planted at any depth under a writable directory passes
/// the file-level checks and only the ancestor rule stops it. The
/// consumer's own uid matters because a same-uid owner is who the
/// launcher acts for; a different non-root owner means someone else
/// controls the binary the sandbox policy flows through. On
/// non-Unix platforms only the regular-file check applies.
fn accept_candidate(candidate: &Path, consumer_uid: Option<u32>) -> Option<PathBuf> {
    if !candidate.exists() {
        return None;
    }
    let acceptable = (|| {
        let Ok(md) = std::fs::metadata(candidate) else {
            return false;
        };
        if !md.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Some(uid) = consumer_uid {
                if md.uid() != uid && md.uid() != 0 {
                    return false;
                }
            }
            if !write_bits_acceptable(md.mode(), md.uid(), md.gid()) {
                return false;
            }
            if writable_ancestor(candidate).is_some() {
                return false;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = consumer_uid;
        }
        true
    })();
    if acceptable {
        Some(candidate.to_path_buf())
    } else {
        log::warn!(
            "wrapper: rejecting {}: ownership or permissions",
            candidate.display()
        );
        None
    }
}

/// Build environment variables for the arapuca wrapper binary.
///
/// These configure Landlock paths and rlimits. Uses the `ARAPUCA_*`
/// prefix so the wrapper strips them after applying.
pub fn wrapper_env(profile: &crate::Profile) -> crate::Result<Vec<(String, String)>> {
    let sep_char = PATH_LIST_SEP;
    for path in profile.read_paths.iter().chain(profile.write_paths.iter()) {
        let s = path.to_string_lossy();
        if s.contains(sep_char) {
            return Err(crate::Error::Validation(format!(
                "sandbox path must not contain '{sep_char}': {s}"
            )));
        }
    }

    let mut env = Vec::new();
    env.push(("ARAPUCA_WRAPPER".into(), "1".into()));
    if !profile.read_paths.is_empty() {
        let paths: Vec<String> = profile
            .read_paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let sep = &sep_char.to_string();
        env.push(("ARAPUCA_READ_PATHS".into(), paths.join(sep)));
    }
    if !profile.write_paths.is_empty() {
        let paths: Vec<String> = profile
            .write_paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let sep = &sep_char.to_string();
        env.push(("ARAPUCA_WRITE_PATHS".into(), paths.join(sep)));
    }
    if profile.max_file_size_mb > 0 {
        env.push((
            "ARAPUCA_RLIMIT_FSIZE".into(),
            profile
                .max_file_size_mb
                .saturating_mul(1024 * 1024)
                .to_string(),
        ));
    }
    if profile.max_open_files > 0 {
        env.push((
            "ARAPUCA_RLIMIT_NOFILE".into(),
            profile.max_open_files.to_string(),
        ));
    }
    if profile.cpu_timeout_secs > 0 {
        env.push((
            "ARAPUCA_RLIMIT_CPU".into(),
            profile.cpu_timeout_secs.to_string(),
        ));
    }
    // Always emit — never rely on absence encoding a default.
    // Linux::launch() calls env_clear() so ambient vars don't leak,
    // but defense-in-depth: explicit is better than implicit.
    // Derived from the shared helper so the wrapper's filter and the
    // launcher's audit record can never diverge.
    env.push((
        "ARAPUCA_SECCOMP_PROFILE".into(),
        profile.effective_seccomp_profile().as_str().into(),
    ));
    env.push((
        "ARAPUCA_ALLOW_EXEC".into(),
        if profile.allow_exec { "1" } else { "0" }.into(),
    ));
    env.push((
        "ARAPUCA_DENY_UNIX_SOCKETS".into(),
        if profile.deny_unix_sockets { "1" } else { "0" }.into(),
    ));
    // Derived launcher-side (the wrapper's reconstructed profile
    // always reads as Strict, so the None-default is incomputable
    // there) and gated on the kernel ABI: requesting the scope on a
    // pre-6.12 kernel would hit the crate's silent best-effort
    // downgrade. The launcher emits the matching audit skip.
    #[cfg(target_os = "linux")]
    let scope_signals =
        profile.effective_scope_signals() && crate::landlock::signal_scope_supported();
    #[cfg(not(target_os = "linux"))]
    let scope_signals = false;
    env.push((
        "ARAPUCA_SCOPE_SIGNALS".into(),
        if scope_signals { "1" } else { "0" }.into(),
    ));
    env.push((
        "ARAPUCA_DENY_FS_METADATA".into(),
        if profile.effective_deny_fs_metadata() {
            "1"
        } else {
            "0"
        }
        .into(),
    ));
    env.push((
        "ARAPUCA_RESTRICT_SOCKET_DOMAINS".into(),
        if profile.effective_restrict_socket_domains() {
            "1"
        } else {
            "0"
        }
        .into(),
    ));
    if profile.allow_network_listeners {
        env.push(("ARAPUCA_ALLOW_NETWORK_LISTENERS".into(), "1".into()));
    }
    if profile.seccomp_debug {
        env.push(("ARAPUCA_SECCOMP_DEBUG".into(), "1".into()));
    }
    Ok(env)
}

/// Fixed port for the proxy bridge TCP listener. The bridge runs
/// inside an isolated network namespace where port conflicts are
/// impossible. Used by both `bridge_env()` and the audit layer.
/// The TCP port the in-namespace bridge and CONNECT proxy listen on.
///
/// Part of the public API contract: downstream consumers import this
/// constant to construct proxy origin URLs, so changing the value
/// breaks them silently — the sandboxed process would connect to the
/// wrong port. It is not configurable; the accessor on
/// [`crate::Profile`] exists so consumers can read it without
/// importing the raw constant, and its shape deliberately does not
/// suggest optionality.
pub const BRIDGE_PORT: u16 = 18080;

/// Build the `ARAPUCA_PROXY_BRIDGE` env var for the wrapper binary.
///
/// Returns `Some((key, value))` when both `use_netns` is true and
/// `proxy_socket` is set. The value format is `<port>:<socket_path>`.
/// Returns `None` if the bridge should not be activated, or an error
/// if the socket path contains a colon (which would break parsing).
pub fn bridge_env(
    use_netns: bool,
    proxy_socket: Option<&std::path::Path>,
) -> crate::Result<Option<(String, String)>> {
    let Some(socket) = proxy_socket else {
        return Ok(None);
    };
    if !use_netns {
        return Ok(None);
    }

    let socket_str = socket.to_string_lossy();
    if socket_str.contains(':') {
        return Err(crate::Error::Validation(format!(
            "proxy socket path must not contain colons: {socket_str}"
        )));
    }

    Ok(Some((
        "ARAPUCA_PROXY_BRIDGE".into(),
        format!("{BRIDGE_PORT}:{socket_str}"),
    )))
}

/// The default loopback exclusions for the target's proxy
/// environment when the CONNECT proxy bridge is active: inside the
/// namespace, the bridge is the only loopback listener, so routing
/// an un-granted loopback destination through it would loop back
/// into the bridge rather than fail.
#[cfg(target_os = "linux")]
pub const LOOPBACK_NO_PROXY: &str = "127.0.0.1,localhost,::1";

/// Build the `ARAPUCA_PROXY_NO_PROXY` env var for the wrapper
/// binary: the NO_PROXY value the wrapper injects into the target.
///
/// `--allow-host` entries that name a loopback endpoint (a loopback
/// IPv4 literal or `localhost`) are deliberate grants of that
/// endpoint, and the target reaches them through the proxy -- the
/// proxy runs on the host, where the local service actually
/// listens. Keeping those hosts in NO_PROXY would send the target's
/// proxy-aware clients directly at the namespace's empty loopback
/// and turn the grant into a dead letter. Entries with no loopback
/// grant leave the value untouched: `None`, and the wrapper uses
/// the default exclusions.
///
/// The token list is host-granular (NO_PROXY cannot express ports):
/// a grant of `127.0.0.1:8081` removes the `127.0.0.1` exclusion
/// entirely, so every other port on that address flows through the
/// proxy and fails against the allowlist gate there -- fail-closed,
/// same answer as the direct path.
#[cfg(target_os = "linux")]
pub fn proxy_no_proxy_env(
    allowed_hosts: &[crate::bridge::AllowedHost],
) -> Option<(String, String)> {
    let granted = allowed_hosts
        .iter()
        .filter(|h| {
            h.host == "localhost"
                || h.host
                    .parse::<std::net::Ipv4Addr>()
                    .is_ok_and(|ip| ip.is_loopback())
        })
        .map(|h| h.host.clone())
        .collect::<std::collections::HashSet<_>>();
    if granted.is_empty() {
        return None;
    }
    let value = LOOPBACK_NO_PROXY
        .split(',')
        .filter(|token| !granted.contains(*token))
        .collect::<Vec<_>>()
        .join(",");
    Some(("ARAPUCA_PROXY_NO_PROXY".into(), value))
}

/// Build the `ARAPUCA_UNOTIFY_CONFIG` env var for the wrapper binary.
///
/// Encodes which unotify features are enabled (audit flags, bridge
/// port for network enforcement, UDS connect policy + deny roots,
/// loopback egress denial + its proxy carve-out). Format:
/// comma-separated flags; deny roots are colon-separated within
/// their part, carve-out endpoints are semicolon-separated within
/// theirs. Roots are validated at profile level to contain neither
/// separator.
pub fn unotify_env(
    profile: &crate::Profile,
    deny_loopback: bool,
    loopback_allows: &[(std::net::IpAddr, u16)],
) -> Option<(String, String)> {
    #[cfg(not(seccomp_supported))]
    let policy_active = false;
    #[cfg(seccomp_supported)]
    let policy_active = profile.unix_socket_connect_policy_active();
    if !profile.audit_file_access && !profile.audit_network && !policy_active && !deny_loopback {
        return None;
    }
    let mut parts = Vec::new();
    if profile.audit_file_access {
        parts.push("file".to_string());
    }
    if profile.audit_network {
        parts.push("network".to_string());
        if profile.use_netns {
            parts.push(format!("bridge_port={BRIDGE_PORT}"));
            parts.push("enforce".to_string());
        }
    }
    if profile.dns_capture && profile.use_netns {
        parts.push("dns_port=53".to_string());
    }
    if deny_loopback {
        parts.push("lo".to_string());
        if !loopback_allows.is_empty() {
            let endpoints = loopback_allows
                .iter()
                .map(|(ip, port)| format!("{ip}:{port}"))
                .collect::<Vec<_>>()
                .join(";");
            parts.push(format!("lo_allow={endpoints}"));
        }
    }
    if policy_active {
        parts.push("uds".to_string());
        // Merged root list: built-ins plus operator additions. Both
        // the literal and the canonicalized form of each operator
        // root are pushed: the broker compares the peer against the
        // listener's bind-time path, which getpeername returns
        // exactly as the daemon wrote it — never resolved. A daemon
        // that bound through a symlinked directory answers with that
        // literal, so a root stored only in canonical form never
        // matches it. Nonexistent roots stay literal only.
        //
        // The separator validation in the profile checked the typed
        // path; a symlink target can itself contain ':' or ',', and
        // such a resolved form cannot be encoded — it is skipped, not
        // pushed (see below), never allowed to corrupt the record.
        #[cfg(seccomp_supported)]
        {
            let mut roots = crate::unotify::builtin_unix_deny_roots();
            // Same-user session daemons: the user bus and the systemd
            // user manager can start processes outside every arapuca
            // layer (systemd-run --user; on systemd >= 257 also via
            // the varlink Manager socket beside the private D-Bus
            // one, so the whole manager directory is denied). They
            // are denied by the platform default and by an explicit
            // DenySession; the legacy opt-in flag adds them under an
            // explicit DenyPrivileged (the --allow-user-session-sockets
            // middle ground). The uid is the launcher's real one —
            // the host-side path is /run/user/<real-uid>/ even inside
            // a --map-root-user namespace.
            if profile.deny_user_session_sockets
                || profile.effective_unix_socket_connect_policy()
                    == crate::UnixSocketConnectPolicy::DenySession
            {
                // SAFETY: getuid takes no arguments.
                let uid = unsafe { libc::getuid() };
                roots.push(format!("/run/user/{uid}/bus"));
                roots.push(format!("/run/user/{uid}/systemd"));
            }
            for root in &profile.unix_socket_deny_roots {
                let literal = root.to_string_lossy().into_owned();
                roots.push(literal.clone());
                if let Ok(canonical) = std::fs::canonicalize(root) {
                    let canonical = canonical.to_string_lossy().into_owned();
                    // A resolved form containing a separator cannot be
                    // encoded without corrupting the config record.
                    // Dropping the whole config would run the policy
                    // unenforced, so the canonical form is skipped
                    // instead: the literal (already validated
                    // separator-free) still denies the bind-time path
                    // the daemon most likely echoes.
                    if canonical != literal && !canonical.contains(':') && !canonical.contains(',')
                    {
                        roots.push(canonical);
                    }
                }
            }
            parts.push(format!("uds_deny_roots={}", roots.join(":")));
        }
    }
    Some(("ARAPUCA_UNOTIFY_CONFIG".into(), parts.join(",")))
}

/// Parse the `ARAPUCA_UNOTIFY_CONFIG` env var in the wrapper binary.
///
/// The UDS policy tokens are parsed strictly: a malformed or unknown
/// `uds*` part is an error (never a silent downgrade to a less
/// restrictive policy).
#[cfg(seccomp_supported)]
pub fn parse_unotify_config() -> Result<Option<crate::unotify::UnotifyConfig>, String> {
    let Some(val) = std::env::var("ARAPUCA_UNOTIFY_CONFIG").ok() else {
        return Ok(None);
    };
    let mut audit_file_access = false;
    let mut audit_network = false;
    let mut bridge_port = None;
    let mut dns_port = None;
    let mut enforce_network = false;
    let mut enforce_unix_connect = false;
    let mut deny_loopback = false;
    let mut loopback_allows = Vec::new();
    let mut unix_deny_roots = Vec::new();

    for part in val.split(',') {
        match part {
            "file" => audit_file_access = true,
            "network" => audit_network = true,
            "enforce" => enforce_network = true,
            "uds" => enforce_unix_connect = true,
            "lo" => deny_loopback = true,
            s if s.starts_with("lo_allow=") => {
                let endpoints = s.strip_prefix("lo_allow=").unwrap_or_default();
                if endpoints.is_empty() {
                    return Err("malformed ARAPUCA_UNOTIFY_CONFIG: empty lo_allow".into());
                }
                for endpoint in endpoints.split(';') {
                    let (ip, port) = endpoint.rsplit_once(':').ok_or_else(|| {
                        format!("malformed ARAPUCA_UNOTIFY_CONFIG: bad endpoint: {endpoint}")
                    })?;
                    let ip = ip.parse::<std::net::IpAddr>().map_err(|_| {
                        format!("malformed ARAPUCA_UNOTIFY_CONFIG: bad endpoint IP: {ip}")
                    })?;
                    let port = port.parse::<u16>().map_err(|_| {
                        format!("malformed ARAPUCA_UNOTIFY_CONFIG: bad endpoint port: {port}")
                    })?;
                    loopback_allows.push((ip, port));
                }
            }
            s if s.starts_with("lo") => {
                return Err(format!(
                    "malformed ARAPUCA_UNOTIFY_CONFIG: unknown lo part: {s}"
                ));
            }
            s if s.starts_with("bridge_port=") => {
                bridge_port = s.strip_prefix("bridge_port=").and_then(|p| p.parse().ok());
            }
            s if s.starts_with("dns_port=") => {
                dns_port = s.strip_prefix("dns_port=").and_then(|p| p.parse().ok());
            }
            s if s.starts_with("uds_deny_roots=") => {
                let roots = s.strip_prefix("uds_deny_roots=").unwrap_or_default();
                if roots.is_empty() {
                    return Err("malformed ARAPUCA_UNOTIFY_CONFIG: empty uds_deny_roots".into());
                }
                for root in roots.split(':') {
                    if root.is_empty() {
                        return Err("malformed ARAPUCA_UNOTIFY_CONFIG: empty deny root".into());
                    }
                    unix_deny_roots.push(root.to_string());
                }
            }
            s if s.starts_with("uds") => {
                return Err(format!(
                    "malformed ARAPUCA_UNOTIFY_CONFIG: unknown uds part: {s}"
                ));
            }
            _ => {}
        }
    }

    // A carve-out without the deny it carves is malformed: it can
    // only arise from a hand-crafted or corrupted config, and the
    // endpoints would be silently inert. Checked BEFORE the
    // nothing-enabled early return, which would otherwise swallow it.
    if !loopback_allows.is_empty() && !deny_loopback {
        return Err("malformed ARAPUCA_UNOTIFY_CONFIG: lo_allow without lo".into());
    }

    if !audit_file_access && !audit_network && !enforce_unix_connect && !deny_loopback {
        return Ok(None);
    }

    Ok(Some(crate::unotify::UnotifyConfig {
        audit_file_access,
        audit_network,
        bridge_port,
        dns_port,
        enforce_network,
        enforce_unix_connect,
        deny_loopback,
        loopback_allows,
        unix_deny_roots,
    }))
}

/// Per-platform default read and write paths for `arapuca run`.
///
/// Returns `(read_paths, write_paths)` with the minimal filesystem
/// access a sandboxed process needs to function. Follows the container
/// runtime model: curated specific entries, not blanket virtual
/// filesystem trees.
///
/// # Security
///
/// These defaults define the sandbox attack surface. Adding paths here
/// expands what a sandboxed process can access.
///
/// `/proc`, `/sys`, and blanket `/dev` are deliberately excluded:
/// - `/proc` — exposes host process info, environ, ASLR layout
/// - `/sys` — Landlock is hierarchical, so `/sys` transitively
///   grants `/sys/fs/cgroup/**` read (cgroup path invariant)
/// - `/dev` (blanket) — exposes `/dev/shm`, `/dev/kmsg`
/// - `/dev/fd`, `/dev/stdin`, `/dev/stdout`, `/dev/stderr` — symlinks
///   to `/proc/self/fd/*`, re-opening the `/proc` exposure after
///   `canonicalize_paths()` resolves them
/// - `/dev/pts` — hierarchical access to all host pseudo-terminals
/// - `/dev/tty` — canonicalizes to the parent's `/dev/pts/N`,
///   granting Landlock read access to the parent's terminal device
///
/// Paths are NOT canonicalized here — the caller handles that after
/// merging with user-specified `-v` paths.
#[cfg(target_os = "linux")]
pub fn default_sandbox_paths() -> (Vec<PathBuf>, Vec<PathBuf>) {
    let read = vec![
        // System binaries and libraries.
        PathBuf::from("/usr"),
        PathBuf::from("/lib"),
        PathBuf::from("/lib64"),
        PathBuf::from("/bin"),
        PathBuf::from("/sbin"),
        // TLS certificates.
        PathBuf::from("/etc/ssl"),
        PathBuf::from("/etc/pki"),
        PathBuf::from("/etc/ca-certificates"),
        // Name resolution and dynamic linking.
        PathBuf::from("/etc/resolv.conf"),
        PathBuf::from("/etc/hosts"),
        PathBuf::from("/etc/host.conf"),
        PathBuf::from("/etc/nsswitch.conf"),
        PathBuf::from("/etc/ld.so.cache"),
        // Container tooling configuration (containers.conf,
        // registries.conf, policy.json). No credentials: auth.json
        // lives under the user's XDG runtime dir, not here.
        PathBuf::from("/etc/containers"),
        // Subuid/subgid allocation maps (same class as /etc/passwd).
        PathBuf::from("/etc/subuid"),
        PathBuf::from("/etc/subgid"),
        // Locale and user info.
        PathBuf::from("/etc/localtime"),
        PathBuf::from("/etc/passwd"),
        PathBuf::from("/etc/group"),
        // Device nodes (curated, not blanket /dev).
        // /dev/null is granted read-write in the write list below:
        // opening it O_RDWR is the standard POSIX discard-sink
        // pattern (libuv-based tools such as BIND 9.20 nslookup/dig
        // require it at init). The grant is file-scoped — Landlock
        // rules on a non-directory path cannot confer
        // directory-manipulation rights (those are checked against
        // the parent hierarchy, i.e. /dev, which is not granted) —
        // and writes are discarded by the driver. Note the grant is
        // additive: it cannot be revoked per-run via `-v
        // /dev/null:ro`. /dev/zero, /dev/urandom and /dev/random
        // stay read-only (no demonstrated need for write access;
        // macOS Seatbelt grants write on /dev/null only).
        PathBuf::from("/dev/zero"),
        PathBuf::from("/dev/urandom"),
        PathBuf::from("/dev/random"),
        // NOTE: /tmp is intentionally NOT granted by default — it is
        // host-shared and would leak any secret placed there by other
        // processes/users. Callers must opt in explicitly via
        // `-v /tmp/some-subdir` (or similar) if they need it visible.
    ];
    // /dev/null rw: harmless discard sink, required by the common
    // O_RDWR open pattern (see the device-nodes note above).
    let write = vec![PathBuf::from("/dev/null")];
    (read, write)
}

/// macOS: Seatbelt profile handles system paths.
#[cfg(target_os = "macos")]
pub fn default_sandbox_paths() -> (Vec<PathBuf>, Vec<PathBuf>) {
    (Vec::new(), Vec::new())
}

/// Windows: AppContainer handles system DLL access.
#[cfg(target_os = "windows")]
pub fn default_sandbox_paths() -> (Vec<PathBuf>, Vec<PathBuf>) {
    (Vec::new(), Vec::new())
}

/// Fallback for unsupported platforms.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn default_sandbox_paths() -> (Vec<PathBuf>, Vec<PathBuf>) {
    (Vec::new(), Vec::new())
}

/// Create a temporary directory with a random suffix.
///
/// Uses the `tempfile` crate which calls `mkdtemp` on Unix (mode 0700,
/// created atomically) and secure temp-dir creation on Windows.
/// `keep()` prevents auto-deletion — the caller owns cleanup.
/// Build the `ARAPUCA_CONNECT_PROXY` env var for the wrapper binary.
///
/// Returns `Some((key, value))` when `allowed_hosts` is non-empty.
/// The value is a comma-separated list of `host:port` pairs.
/// Returns `None` when there are no allowed hosts to configure.
///
/// # Errors
///
/// Returns an error if any host string contains a comma or colon
/// (which would break parsing).
#[cfg(target_os = "linux")]
pub fn connect_proxy_env(
    allowed_hosts: &[crate::bridge::AllowedHost],
) -> crate::Result<Option<(String, String)>> {
    if allowed_hosts.is_empty() {
        return Ok(None);
    }
    let mut parts = Vec::with_capacity(allowed_hosts.len());
    for h in allowed_hosts {
        if h.host.contains(',') || h.host.contains(':') {
            return Err(crate::Error::Validation(format!(
                "allowed host must not contain ',' or ':': {}",
                h.host
            )));
        }
        parts.push(format!("{}:{}", h.host, h.port));
    }
    Ok(Some(("ARAPUCA_CONNECT_PROXY".into(), parts.join(","))))
}

/// Parse the `ARAPUCA_CONNECT_PROXY` environment variable.
///
/// Returns the list of allowed host:port pairs encoded by
/// [`connect_proxy_env`], or `None` if the variable is not set.
#[cfg(target_os = "linux")]
pub fn parse_connect_proxy_env() -> crate::Result<Option<Vec<crate::bridge::AllowedHost>>> {
    let val = match std::env::var("ARAPUCA_CONNECT_PROXY") {
        Ok(v) => v,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(crate::Error::Validation(
                "ARAPUCA_CONNECT_PROXY is not valid UTF-8".into(),
            ));
        }
    };
    let mut hosts = Vec::new();
    for pair in val.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let Some(colon) = pair.rfind(':') else {
            return Err(crate::Error::Validation(format!(
                "invalid ARAPUCA_CONNECT_PROXY entry (expected host:port): {pair}"
            )));
        };
        let host = pair[..colon].to_string();
        let port_str = &pair[colon + 1..];
        let port = port_str.parse::<u16>().map_err(|_| {
            crate::Error::Validation(format!(
                "invalid port in ARAPUCA_CONNECT_PROXY entry: {pair}"
            ))
        })?;
        if port == 0 {
            return Err(crate::Error::Validation(format!(
                "port must be 1-65535 in ARAPUCA_CONNECT_PROXY entry: {pair}"
            )));
        }
        hosts.push(crate::bridge::AllowedHost::new(host, port));
    }
    if hosts.is_empty() {
        return Ok(None);
    }
    Ok(Some(hosts))
}

fn make_temp_dir(prefix: &str) -> crate::Result<PathBuf> {
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(std::env::temp_dir())?;
    Ok(dir.keep())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse the `uds_deny_roots=` part of an ARAPUCA_UNOTIFY_CONFIG
    /// value into its exact entries (roots are ':'-separated).
    #[cfg(seccomp_supported)]
    fn default_roots(config: &str) -> Vec<&str> {
        config
            .split(',')
            .find_map(|p| p.strip_prefix("uds_deny_roots="))
            .expect("uds_deny_roots part")
            .split(':')
            .collect()
    }

    #[test]
    fn unotify_env_default_policy_includes_session_roots() {
        // The platform default resolves to DenySession wherever the
        // unotify backend can enforce it, and the two session daemon
        // sockets ride the merged deny-root list. On platforms
        // without the backend the default is inert: no config at all
        // unless audit features ask for one.
        let profile = crate::Profile::default();
        #[cfg(seccomp_supported)]
        {
            let (k, v) = unotify_env(&profile, false, &[])
                .expect("default policy must produce a unotify config");
            assert_eq!(k, "ARAPUCA_UNOTIFY_CONFIG");
            // SAFETY: getuid takes no arguments.
            let uid = unsafe { libc::getuid() };
            assert!(v.contains("uds,"));
            let roots = default_roots(&v);
            // Exact entries: the bus socket and the whole user
            // manager directory, not a directory-prefix substring
            // (the old /run/user/<uid>/systemd/private spelling would
            // satisfy a prefix assertion while leaving the varlink
            // Manager sibling reachable).
            assert!(roots.iter().any(|r| *r == format!("/run/user/{uid}/bus")));
            assert!(
                roots
                    .iter()
                    .any(|r| *r == format!("/run/user/{uid}/systemd"))
            );
            assert!(
                !roots
                    .iter()
                    .any(|r| *r == format!("/run/user/{uid}/systemd/private"))
            );
            // Builtin privileged roots ride the default config too.
            assert!(roots.contains(&"/run/docker.sock"));
            assert!(roots.contains(&"/run/systemd/io.systemd.Manager"));
        }
        #[cfg(not(seccomp_supported))]
        assert!(unotify_env(&profile, false, &[]).is_none());
    }

    #[cfg(seccomp_supported)]
    #[test]
    fn unotify_env_omits_uds_when_af_unix_is_denied() {
        let mut profile = crate::Profile {
            deny_unix_sockets: true,
            ..Default::default()
        };
        // No audit features: no unotify config at all.
        assert!(unotify_env(&profile, false, &[]).is_none());
        // Audit-only config must not carry the uds token/roots.
        profile.audit_file_access = true;
        let (_, v) = unotify_env(&profile, false, &[]).expect("audit config");
        assert!(!v.split(',').any(|p| p == "uds"), "{v}");
        assert!(!v.contains("uds_deny_roots="), "{v}");
    }

    #[test]
    fn unotify_env_loopback_denial_and_carve_out() {
        // The loopback denial rides the same config as the UDS policy
        // and never appears on its own when inactive; the proxy
        // carve-out endpoints ride with it, semicolon-separated.
        // AllowAll keeps the assertions platform-independent: the
        // Default policy resolves to DenySession on backends that
        // can enforce it, which would emit uds parts too.
        let profile = crate::Profile {
            unix_socket_connect_policy: crate::UnixSocketConnectPolicy::AllowAll,
            ..Default::default()
        };
        assert!(unotify_env(&profile, false, &[]).is_none());

        let (_, v) = unotify_env(
            &profile,
            true,
            &[
                ("127.0.0.1".parse().unwrap(), 8118u16),
                ("::1".parse().unwrap(), 8118u16),
            ],
        )
        .expect("loopback config");
        assert!(v.split(',').any(|p| p == "lo"), "{v}");
        assert!(
            v.split(',')
                .any(|p| p == "lo_allow=127.0.0.1:8118;::1:8118"),
            "{v}"
        );

        // No carve-out: no lo_allow part at all.
        let (_, v) = unotify_env(&profile, true, &[]).expect("config");
        assert!(!v.contains("lo_allow"), "{v}");
    }

    #[test]
    #[cfg(seccomp_supported)]
    fn parse_unotify_config_loopback_round_trip() {
        // Round-trip through the wrapper-side parser.
        // SAFETY: single-threaded test setup before any threads spawn.
        unsafe {
            std::env::set_var(
                "ARAPUCA_UNOTIFY_CONFIG",
                "lo,lo_allow=127.0.0.1:8118;::1:8118",
            );
        }
        let config = parse_unotify_config()
            .expect("parse")
            .expect("config present");
        assert!(config.deny_loopback);
        assert_eq!(
            config.loopback_allows,
            vec![
                ("127.0.0.1".parse().unwrap(), 8118u16),
                ("::1".parse().unwrap(), 8118u16),
            ]
        );
        assert!(!config.enforce_unix_connect);

        // Malformed endpoints and unknown lo parts are errors, never
        // silent downgrades; a carve-out without its deny is too.
        for bad in [
            "lo,lo_allow=",
            "lo,lo_allow=127.0.0.1",
            "lo,lo_allow=not-an-ip:80",
            "lo,lo_allow=127.0.0.1:99999",
            "lo,lo_whatever",
            "lo_allow=127.0.0.1:8118",
        ] {
            // SAFETY: single-threaded test setup before any threads spawn.
            unsafe { std::env::set_var("ARAPUCA_UNOTIFY_CONFIG", bad) };
            assert!(parse_unotify_config().is_err(), "must reject {bad}");
        }
        // SAFETY: single-threaded test teardown.
        unsafe { std::env::remove_var("ARAPUCA_UNOTIFY_CONFIG") };
    }

    #[test]
    fn unotify_env_middle_ground_keeps_session_roots_out() {
        // The --allow-user-session-sockets middle ground: privileged
        // roots only, session daemons reachable.
        #[cfg(seccomp_supported)]
        {
            let mut profile = crate::Profile {
                unix_socket_connect_policy: crate::UnixSocketConnectPolicy::DenyPrivileged,
                ..Default::default()
            };
            // SAFETY: getuid takes no arguments.
            let uid = unsafe { libc::getuid() };
            let (_, v) = unotify_env(&profile, false, &[]).expect("config");
            let roots = default_roots(&v);
            assert!(!roots.iter().any(|r| *r == format!("/run/user/{uid}/bus")));
            assert!(
                !roots
                    .iter()
                    .any(|r| *r == format!("/run/user/{uid}/systemd"))
            );
            // The legacy opt-in re-adds them under the middle ground.
            profile.deny_user_session_sockets = true;
            let (_, v) = unotify_env(&profile, false, &[]).expect("config");
            let roots = default_roots(&v);
            assert!(roots.iter().any(|r| *r == format!("/run/user/{uid}/bus")));
            assert!(
                roots
                    .iter()
                    .any(|r| *r == format!("/run/user/{uid}/systemd"))
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn wrapper_acceptable_rejects_permissive_modes() {
        // Stage under the build directory: the ancestor rule rejects
        // candidates under a group/world-writable directory, and on
        // Linux the system temp dir is 1777.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("arapuca-wrapper-accept-test");
        std::fs::create_dir_all(&dir).unwrap();
        let candidate = dir.join("arapuca-wrapper");
        std::fs::write(&candidate, b"#!/bin/sh\n").unwrap();
        let exe = std::env::current_exe().unwrap();
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata(&exe).unwrap().uid();
        let accept = |mode: u32| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(mode)).unwrap();
            accept_candidate(&candidate, Some(uid)).is_some()
        };
        // World-writable candidates (and group-writable ones outside
        // the user-private-group shape) are rejected even though the
        // ownership matches.
        assert!(!accept(0o666));
        assert!(!accept(0o622));
        // Owner-writable, locked down elsewhere: accepted.
        assert!(accept(0o644));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wrapper_acceptable_rejects_missing() {
        assert!(accept_candidate(Path::new("/nonexistent/arapuca"), Some(1)).is_none());
    }

    #[test]
    #[cfg(unix)]
    fn wrapper_write_bits_predicate() {
        // World-write never passes; group-write only in the
        // user-private-group shape (gid == uid), so a umask-002
        // install's 0775 uid:uid directories stay usable while any
        // shared group's writable directory rejects.
        assert!(write_bits_acceptable(0o755, 1000, 20));
        assert!(write_bits_acceptable(0o775, 1000, 1000));
        assert!(write_bits_acceptable(0o770, 1000, 1000));
        assert!(!write_bits_acceptable(0o775, 1000, 20));
        assert!(!write_bits_acceptable(0o770, 1000, 1001));
        assert!(!write_bits_acceptable(0o777, 1000, 1000));
        assert!(!write_bits_acceptable(0o002, 0, 0));
    }

    #[test]
    #[cfg(unix)]
    fn wrapper_owner_predicate() {
        // The consumer's own uid and root are acceptable owners of a
        // wrapper; any other uid means someone else controls the
        // binary the sandbox policy flows through. Exercised as a
        // pure predicate because staging a foreign-owned file is
        // impossible on filesystems that coerce ownership.
        assert!(wrapper_owner_acceptable(1000, 1000));
        assert!(wrapper_owner_acceptable(0, 1000));
        assert!(!wrapper_owner_acceptable(1, 1000));
        assert!(!wrapper_owner_acceptable(1000, 1001));
    }

    /// A PATH-directory candidate must pass the same ownership checks
    /// as the walk: this pins the PATH tier's gating without depending
    /// on where the test binary happens to sit (the walk would find
    /// the real wrapper first).
    #[test]
    #[cfg(unix)]
    fn path_tier_is_ownership_gated() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // Stage under the build directory (same ancestor-rule reason
        // as the permissive-modes test above).
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("arapuca-wrapper-path-tier");
        std::fs::create_dir_all(&dir).unwrap();
        let candidate = dir.join("arapuca");
        std::fs::write(&candidate, b"#!/bin/sh\n").unwrap();
        let uid = std::fs::metadata(std::env::current_exe().unwrap())
            .unwrap()
            .uid();
        std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Same-uid, locked down: accepted.
        assert_eq!(
            accept_candidate(&candidate, Some(uid)).map(|p| p.display().to_string()),
            Some(candidate.display().to_string())
        );
        // Wrong uid (and not root): rejected. Under a root test
        // runner the candidate is root-owned, and the root exception
        // accepts any root-owned candidate regardless of the
        // consumer uid — so give the file a different non-root owner
        // instead.
        if uid == 0 {
            use std::os::unix::fs::chown;
            chown(&candidate, Some(1), None).unwrap();
            if std::fs::metadata(&candidate).unwrap().uid() == 1 {
                assert!(accept_candidate(&candidate, Some(0)).is_none());
                chown(&candidate, Some(0), None).unwrap();
            } else {
                // Some shared filesystems coerce ownership on chown
                // (a container's virtiofs share reports every file as
                // the container user): the uid-mismatch clause cannot
                // be staged there. The owner-predicate unit oracle
                // covers the logic instead.
                eprintln!("skipping uid-mismatch clause: filesystem coerces ownership");
            }
        } else {
            assert!(accept_candidate(&candidate, Some(uid + 1)).is_none());
        }
        // World-writable: rejected even for a matching uid.
        std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(accept_candidate(&candidate, Some(uid)).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn minimal_env_contains_essentials() {
        let env = minimal_env(Path::new("/tmp/test"));
        let keys: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
        assert!(keys.contains(&"HOME"));
        assert!(keys.contains(&"TMPDIR"));
        assert!(keys.contains(&"PATH"));
        assert!(keys.contains(&"LANG"));
        assert_eq!(env.len(), 4);
    }

    #[test]
    fn parse_paths_empty() {
        assert!(parse_paths("").is_empty());
    }

    #[test]
    fn parse_paths_single() {
        let paths = parse_paths("/usr/lib");
        assert_eq!(paths, vec![PathBuf::from("/usr/lib")]);
    }

    #[test]
    fn parse_paths_multiple() {
        let sep = PATH_LIST_SEP;
        let input = format!("/a{sep}/b{sep}/c");
        let paths = parse_paths(&input);
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/a"),
                PathBuf::from("/b"),
                PathBuf::from("/c")
            ]
        );
    }

    #[test]
    fn parse_paths_trims_whitespace() {
        let sep = PATH_LIST_SEP;
        let input = format!(" /a {sep} /b ");
        let paths = parse_paths(&input);
        assert_eq!(paths, vec![PathBuf::from("/a"), PathBuf::from("/b")]);
    }

    #[test]
    fn filter_drops_arapuca_prefix() {
        let env = vec![("ARAPUCA_READ_PATHS".into(), "/".into())];
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert_eq!(result.dropped.len(), 1);
        assert_eq!(result.dropped[0].reason, DropReason::ArapucaPrefix);
    }

    #[test]
    fn filter_drops_ld_prefix() {
        let env = vec![
            ("LD_PRELOAD".into(), "/evil.so".into()),
            ("LD_LIBRARY_PATH".into(), "/tmp".into()),
        ];
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert_eq!(result.dropped.len(), 2);
        assert!(
            result
                .dropped
                .iter()
                .all(|d| d.reason == DropReason::LdPrefix)
        );
    }

    #[test]
    fn filter_drops_dyld_prefix() {
        let env = vec![("DYLD_INSERT_LIBRARIES".into(), "/evil.dylib".into())];
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert_eq!(result.dropped[0].reason, DropReason::DyldPrefix);
    }

    /// Contract test: every proxy var forwarded by `--allow-proxy-env`
    /// (see the darwin launcher) must be dropped by `filter_caller_env`,
    /// so re-injecting from the trusted launcher env is safe and the two
    /// lists cannot silently drift apart.
    #[test]
    fn filter_drops_all_proxy_vars_that_allow_proxy_env_forwards() {
        let forwarded = [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ];
        for key in &forwarded {
            let env = vec![((*key).to_string(), "http://proxy".into())];
            let result = filter_caller_env(&env);
            assert!(
                result.passed.is_empty(),
                "filter must drop {key} so allow_proxy_env can safely re-inject it"
            );
            assert_eq!(result.dropped[0].reason, DropReason::RuntimeInjection);
        }
    }

    #[test]
    fn filter_drops_interpreter_injection() {
        let blocked = [
            "BASH_ENV",
            "ENV",
            "PYTHONPATH",
            "PYTHONSTARTUP",
            "NODE_OPTIONS",
            "PERL5OPT",
            "PERL5LIB",
        ];
        let env: Vec<(String, String)> = blocked
            .iter()
            .map(|k| (k.to_string(), "malicious".into()))
            .collect();
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert!(
            result
                .dropped
                .iter()
                .all(|d| d.reason == DropReason::InterpreterInjection)
        );
    }

    #[test]
    fn filter_drops_supply_chain_redirection() {
        // TLS-disable, module-source redirection, checksum bypass, and
        // CA injection for the language package managers. GOSUMDB and
        // GOPRIVATE are the modern Go checksum toggles (the blocked
        // GONOSUM* names are the inert legacy spellings); GIT_CONFIG_COUNT
        // opts git into the config-chain mechanism that can point at an
        // attacker-controlled include; MAKEFLAGS and MAVEN_OPTS inject
        // variables and JVM options into every spawned build tool.
        let blocked = [
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "NODE_EXTRA_CA_CERTS",
            "NODE_PATH",
            "GOPROXY",
            "GOSUMDB",
            "GOPRIVATE",
            "GONOSUMCHECK",
            "GONOSUMDB",
            "PIP_INDEX_URL",
            "PIP_EXTRA_INDEX_URL",
            "PIP_CONFIG_FILE",
            "GIT_CONFIG_COUNT",
            "MAVEN_OPTS",
            "MAKEFLAGS",
        ];
        let env: Vec<(String, String)> = blocked
            .iter()
            .map(|k| (k.to_string(), "http://attacker".into()))
            .collect();
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert!(
            result
                .dropped
                .iter()
                .all(|d| d.reason == DropReason::SupplyChain)
        );
    }

    #[test]
    fn filter_drops_toolchain_config_prefixes_as_supply_chain() {
        // The prefix families: each entry redirects what code a
        // package manager fetches or which toolchain builds it.
        // CARGO_HOME stays RuntimeInjection (exact match earlier), so
        // the CARGO_ prefix arm is exercised through other spellings.
        let blocked = [
            "RUSTC",
            "RUSTC_WRAPPER",
            "RUSTC_BOOTSTRAP",
            "CARGO_REGISTRIES_CRATES_IO_PROTOCOL",
            "CARGO_NET_GIT_FETCH_WITH_CLI",
            "GEM_SOURCE",
            "BUNDLE_MIRROR__SOURCE",
            "BUNDLE_BIN",
            "UV_INDEX_URL",
            "UV_EXTRA_INDEX_URL",
            "UV_PYTHON_DOWNLOAD_URL",
        ];
        let env: Vec<(String, String)> = blocked
            .iter()
            .map(|k| (k.to_string(), "http://attacker".into()))
            .collect();
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert!(
            result
                .dropped
                .iter()
                .all(|d| d.reason == DropReason::SupplyChain)
        );
    }

    #[test]
    fn filter_drops_npm_config_prefix_both_cases() {
        let env = vec![
            ("NPM_CONFIG_REGISTRY".to_string(), "http://x".into()),
            ("npm_config_registry".to_string(), "http://x".into()),
        ];
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert_eq!(result.dropped.len(), 2);
    }

    #[test]
    fn filter_drops_command_execution_helpers() {
        let blocked = [
            "GIT_PROXY_COMMAND",
            "GIT_PAGER",
            "LESSOPEN",
            "LESSCLOSE",
            "MANPAGER",
            "CURL_HOME",
            "JAVA_HOME",
        ];
        let env: Vec<(String, String)> = blocked
            .iter()
            .map(|k| (k.to_string(), "/malicious/helper".into()))
            .collect();
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert!(
            result
                .dropped
                .iter()
                .all(|d| d.reason == DropReason::RuntimeInjection)
        );
    }

    #[test]
    fn filter_drops_agent_network_proxy() {
        let env = vec![("AGENT_NETWORK_PROXY".into(), "/tmp/evil.sock".into())];
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert_eq!(result.dropped[0].reason, DropReason::LauncherReserved);
    }

    #[test]
    fn filter_preserves_normal_vars() {
        let env = vec![
            ("MY_TOKEN".into(), "secret123".into()),
            ("JIRA_URL".into(), "https://jira.example.com".into()),
        ];
        let result = filter_caller_env(&env);
        assert_eq!(result.passed.len(), 2);
        assert_eq!(result.passed[0].0, "MY_TOKEN");
        assert_eq!(result.passed[1].0, "JIRA_URL");
        assert!(result.dropped.is_empty());
    }

    #[test]
    fn filter_preserves_value_with_equals() {
        let env = vec![("CONFIG".into(), "key=value=extra".into())];
        let result = filter_caller_env(&env);
        assert_eq!(result.passed.len(), 1);
        assert_eq!(result.passed[0].1, "key=value=extra");
    }

    #[test]
    fn filter_drops_dotnet_prefix() {
        let env = vec![
            ("DOTNET_EnableDiagnostics".into(), "1".into()),
            ("CORECLR_PROFILER".into(), "evil".into()),
            ("COR_ENABLE_PROFILING".into(), "1".into()),
            ("COMPLUS_ForceENC".into(), "1".into()),
        ];
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert!(
            result
                .dropped
                .iter()
                .all(|d| d.reason == DropReason::DotnetPrefix)
        );
    }

    #[test]
    fn filter_drops_shell_injection() {
        let env = vec![
            ("COMSPEC".into(), "cmd.exe".into()),
            ("PATHEXT".into(), ".exe".into()),
        ];
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert!(
            result
                .dropped
                .iter()
                .all(|d| d.reason == DropReason::ShellInjection)
        );
    }

    #[test]
    fn filter_drops_compat_layer() {
        let env = vec![("__COMPAT_LAYER".into(), "RunAsInvoker".into())];
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert_eq!(result.dropped[0].reason, DropReason::WindowsShimInjection);
    }

    #[test]
    fn filter_mixed_pass_and_drop() {
        let env = vec![
            ("SAFE_VAR".into(), "ok".into()),
            ("LD_PRELOAD".into(), "/evil.so".into()),
            ("ANOTHER_SAFE".into(), "ok".into()),
        ];
        let result = filter_caller_env(&env);
        assert_eq!(result.passed.len(), 2);
        assert_eq!(result.dropped.len(), 1);
        assert_eq!(result.dropped[0].key, "LD_PRELOAD");
    }

    #[test]
    fn canonicalize_existing_paths() {
        let existing = std::env::temp_dir();
        let nonexistent_child = existing.join("nonexistent-xyz-arapuca-test");
        let paths = vec![existing.clone(), nonexistent_child];
        let result = canonicalize_paths(&paths);
        let canon_existing = std::fs::canonicalize(&existing).unwrap();
        assert!(result.contains(&canon_existing));
        assert_eq!(result.len(), 2);
    }

    #[test]
    fn canonicalize_fully_nonexistent() {
        let paths = vec![PathBuf::from("/no-such-parent-xyz/child")];
        let result = canonicalize_paths(&paths);
        assert!(result.is_empty());
    }

    #[test]
    fn bridge_env_both_set() {
        let result = bridge_env(true, Some(Path::new("/tmp/proxy.sock"))).unwrap();
        let (key, value) = result.unwrap();
        assert_eq!(key, "ARAPUCA_PROXY_BRIDGE");
        assert_eq!(value, format!("{BRIDGE_PORT}:/tmp/proxy.sock"));
    }

    #[test]
    fn bridge_env_no_netns() {
        let result = bridge_env(false, Some(Path::new("/tmp/proxy.sock"))).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn bridge_env_no_socket() {
        let result = bridge_env(true, None).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn bridge_env_neither_set() {
        let result = bridge_env(false, None).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn bridge_env_colon_in_path() {
        let result = bridge_env(true, Some(Path::new("/tmp/bad:path.sock")));
        assert!(result.is_err());
    }

    #[test]
    fn wrapper_env_omits_per_uid_rlimits() {
        let profile = crate::Profile {
            max_memory_mb: 256,
            max_pids: 100,
            max_file_size_mb: 512,
            ..Default::default()
        };
        let env = wrapper_env(&profile).unwrap();
        let keys: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
        assert!(
            !keys.contains(&"ARAPUCA_RLIMIT_AS"),
            "wrapper_env must not emit ARAPUCA_RLIMIT_AS"
        );
        assert!(
            !keys.contains(&"ARAPUCA_RLIMIT_NPROC"),
            "wrapper_env must not emit ARAPUCA_RLIMIT_NPROC"
        );
    }

    #[test]
    fn wrapper_env_emits_remaining_rlimits() {
        let profile = crate::Profile {
            max_memory_mb: 256,
            max_pids: 100,
            max_file_size_mb: 512,
            max_open_files: 1024,
            read_paths: vec![PathBuf::from("/usr")],
            ..Default::default()
        };
        let env = wrapper_env(&profile).unwrap();
        let map: std::collections::HashMap<&str, &str> =
            env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

        let fsize_bytes = (512u64 * 1024 * 1024).to_string();
        assert_eq!(map.get("ARAPUCA_RLIMIT_FSIZE"), Some(&fsize_bytes.as_str()));
        assert_eq!(map.get("ARAPUCA_RLIMIT_NOFILE"), Some(&"1024"));
        assert_eq!(map.get("ARAPUCA_READ_PATHS"), Some(&"/usr"));
        assert!(!map.contains_key("ARAPUCA_RLIMIT_NPROC"));
    }

    #[test]
    fn wrapper_env_marks_network_listener_permission() {
        let profile = crate::Profile {
            allow_network_listeners: true,
            ..Default::default()
        };
        let env = wrapper_env(&profile).unwrap();
        let map: std::collections::HashMap<&str, &str> =
            env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(map.get("ARAPUCA_ALLOW_NETWORK_LISTENERS"), Some(&"1"));
        if cfg!(target_os = "linux") {
            assert_eq!(map.get("ARAPUCA_SECCOMP_PROFILE"), Some(&"baseline"));
        } else {
            assert_eq!(map.get("ARAPUCA_SECCOMP_PROFILE"), Some(&"strict"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn tmpdir_guard_cleans_up_on_drop() {
        let dir = make_tmp_dir("guard-drop-test").unwrap();
        assert!(dir.exists());
        {
            let _guard = TmpDirGuard::new(dir.clone());
        }
        assert!(!dir.exists());
    }

    #[cfg(unix)]
    #[test]
    fn tmpdir_guard_defuse_preserves_dir() {
        let dir = make_tmp_dir("guard-defuse-test").unwrap();
        assert!(dir.exists());
        let path = {
            let guard = TmpDirGuard::new(dir.clone());
            guard.defuse()
        };
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&path);
    }

    #[test]
    fn filter_drops_shell_injection_extended() {
        let env: Vec<(String, String)> = ["ZDOTDIR", "IFS", "PROMPT_COMMAND"]
            .iter()
            .map(|k| (k.to_string(), "x".into()))
            .collect();
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert_eq!(result.dropped.len(), 3);
        assert!(
            result
                .dropped
                .iter()
                .all(|d| d.reason == DropReason::InterpreterInjection)
        );
    }

    #[test]
    fn filter_drops_openssl_conf() {
        let env = vec![("OPENSSL_CONF".into(), "/evil.cnf".into())];
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert_eq!(result.dropped[0].reason, DropReason::RuntimeInjection);
    }

    #[test]
    fn filter_drops_editor_vars() {
        let env: Vec<(String, String)> = ["EDITOR", "VISUAL", "PAGER"]
            .iter()
            .map(|k| (k.to_string(), "/bin/sh".into()))
            .collect();
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert!(
            result
                .dropped
                .iter()
                .all(|d| d.reason == DropReason::RuntimeInjection)
        );
    }

    #[test]
    fn filter_drops_git_injection() {
        let env: Vec<(String, String)> = [
            "GIT_EXEC_PATH",
            "GIT_TEMPLATE_DIR",
            "GIT_EXTERNAL_DIFF",
            "GIT_ASKPASS",
            "GIT_SSH",
        ]
        .iter()
        .map(|k| (k.to_string(), "/evil".into()))
        .collect();
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert!(
            result
                .dropped
                .iter()
                .all(|d| d.reason == DropReason::RuntimeInjection)
        );
    }

    #[test]
    fn filter_drops_proxy_extended() {
        let env: Vec<(String, String)> = ["ftp_proxy", "SOCKS_PROXY", "CGI_HTTP_PROXY"]
            .iter()
            .map(|k| (k.to_string(), "http://evil".into()))
            .collect();
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert!(
            result
                .dropped
                .iter()
                .all(|d| d.reason == DropReason::RuntimeInjection)
        );
    }

    #[test]
    fn filter_drops_cargo_home() {
        let env = vec![("CARGO_HOME".into(), "/tmp/evil-cargo".into())];
        let result = filter_caller_env(&env);
        assert!(result.passed.is_empty());
        assert_eq!(result.dropped[0].reason, DropReason::RuntimeInjection);
    }

    #[test]
    fn default_sandbox_paths_write_grants_only_devnull() {
        let (_read, write) = default_sandbox_paths();
        // The only default write grant is the /dev/null discard
        // sink (file-scoped rights; see default_sandbox_paths docs).
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                write,
                vec![PathBuf::from("/dev/null")],
                "default write paths must be exactly /dev/null"
            );
        }
        // Other platforms return empty lists (their sandbox
        // mechanisms handle device policy themselves).
        #[cfg(not(target_os = "linux"))]
        {
            assert!(write.is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn default_sandbox_paths_linux_includes_system() {
        let (read, write) = default_sandbox_paths();
        assert!(read.iter().any(|p| p == Path::new("/usr")));
        assert!(read.iter().any(|p| p == Path::new("/bin")));
        // /dev/null is granted rw (write list), not read-only.
        assert!(!read.iter().any(|p| p == Path::new("/dev/null")));
        assert!(write.iter().any(|p| p == Path::new("/dev/null")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn default_sandbox_paths_linux_excludes_tmp() {
        // /tmp is host-shared; it must not be granted by default or a
        // sandboxed process can read secrets left there by others.
        let (read, _write) = default_sandbox_paths();
        assert!(!read.iter().any(|p| p == Path::new("/tmp")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn default_sandbox_paths_linux_excludes_virtual_fs() {
        let (read, write) = default_sandbox_paths();
        let all: Vec<&Path> = read
            .iter()
            .chain(write.iter())
            .map(|p| p.as_path())
            .collect();

        // Blanket /proc, /sys, /dev must not be present.
        assert!(!all.contains(&Path::new("/proc")), "must not include /proc");
        assert!(!all.contains(&Path::new("/sys")), "must not include /sys");
        assert!(
            !all.contains(&Path::new("/dev")),
            "must not include blanket /dev"
        );

        // Symlinks into /proc must not be present.
        assert!(
            !all.contains(&Path::new("/dev/fd")),
            "must not include /dev/fd (symlink to /proc/self/fd)"
        );
        assert!(
            !all.contains(&Path::new("/dev/stdin")),
            "must not include /dev/stdin"
        );
        assert!(
            !all.contains(&Path::new("/dev/stdout")),
            "must not include /dev/stdout"
        );
        assert!(
            !all.contains(&Path::new("/dev/stderr")),
            "must not include /dev/stderr"
        );

        // /dev/pts grants hierarchical access to all host PTYs.
        assert!(
            !all.contains(&Path::new("/dev/pts")),
            "must not include /dev/pts"
        );

        // /dev/tty canonicalizes to parent's /dev/pts/N.
        assert!(
            !all.contains(&Path::new("/dev/tty")),
            "must not include /dev/tty"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn default_sandbox_paths_linux_no_cgroup_ancestor() {
        let (read, write) = default_sandbox_paths();
        let cgroup = Path::new("/sys/fs/cgroup");
        for p in read.iter().chain(write.iter()) {
            assert!(
                !cgroup.starts_with(p),
                "path {} is an ancestor of /sys/fs/cgroup",
                p.display()
            );
        }
    }
    // ─── env-file tests ────────────────────────────────────────

    #[cfg(unix)]
    fn env_file_entries(bytes: &[u8]) -> Result<Vec<EnvFileEntry>, EnvFileError> {
        use std::io::{Seek, Write};
        use std::os::unix::io::AsRawFd;
        let mut tmp = tempfile::tempfile().expect("temp file");
        tmp.write_all(bytes).expect("write temp file");
        // The reader shares the duplicate's offset; rewind so it
        // sees the content from the start.
        tmp.seek(std::io::SeekFrom::Start(0))
            .expect("rewind temp file");
        read_env_file(tmp.as_raw_fd())
    }

    #[cfg(unix)]
    #[test]
    fn env_file_basic_entries() {
        let entries = env_file_entries(b"FOO=bar\nTERM=xterm\n").unwrap();
        let pairs: Vec<(&str, &str)> = entries
            .iter()
            .map(|e| (e.key.as_str(), e.value.as_str()))
            .collect();
        assert_eq!(pairs, [("FOO", "bar"), ("TERM", "xterm")]);
        assert_eq!(entries[0].line, 1);
        assert_eq!(entries[1].line, 2);
    }

    #[cfg(unix)]
    #[test]
    fn env_file_value_may_contain_equals_and_whitespace() {
        let entries = env_file_entries(b"A=b=c\nB= leading and trailing \n").unwrap();
        assert_eq!(entries[0].value, "b=c");
        assert_eq!(entries[1].value, " leading and trailing ");
    }

    #[cfg(unix)]
    #[test]
    fn env_file_empty_value_and_crlf() {
        let entries = env_file_entries(b"EMPTY=\r\nA=1\r\n").unwrap();
        assert_eq!(entries[0].value, "");
        assert_eq!(entries[0].line, 1);
        assert_eq!(entries[1].key, "A");
    }

    #[cfg(unix)]
    #[test]
    fn env_file_blank_lines_skipped() {
        let entries = env_file_entries(b"\n\r\n\nFOO=bar\n\n").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].line, 4);
    }

    #[cfg(unix)]
    #[test]
    fn env_file_splits_on_first_equals() {
        let entries = env_file_entries(b"K=a=b=c").unwrap();
        assert_eq!(entries[0].key, "K");
        assert_eq!(entries[0].value, "a=b=c");
    }

    #[cfg(unix)]
    #[test]
    fn env_file_rejects_missing_equals() {
        let err = env_file_entries(b"FOO=bar\nNOT_AN_ENTRY\n").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("line 2"), "error names the line: {msg}");
        assert!(!msg.contains("bar"), "error does not echo content: {msg}");
    }

    #[cfg(unix)]
    #[test]
    fn env_file_rejects_empty_key() {
        let err = env_file_entries(b"=value\n").unwrap_err();
        assert!(err.to_string().contains("line 1"));
    }

    #[cfg(unix)]
    #[test]
    fn env_file_rejects_nul_bytes() {
        let err = env_file_entries(b"KEY=va\x00lue\n").unwrap_err();
        assert!(err.to_string().contains("NUL"));
    }

    #[cfg(unix)]
    #[test]
    fn env_file_rejects_non_utf8() {
        let err = env_file_entries(b"KEY=\xff\xfe\n").unwrap_err();
        assert!(err.to_string().contains("UTF-8"));
    }

    #[cfg(unix)]
    #[test]
    fn env_file_key_limit() {
        let key = "K".repeat(MAX_ENV_ENTRY_BYTES + 1);
        let input = format!("{key}=v\n");
        let err = env_file_entries(input.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("key exceeds"));
        let key = "K".repeat(MAX_ENV_ENTRY_BYTES);
        let input = format!("{key}=v\n");
        assert!(env_file_entries(input.as_bytes()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn env_file_value_limit() {
        let value = "v".repeat(MAX_ENV_ENTRY_BYTES + 1);
        let input = format!("K={value}\n");
        let err = env_file_entries(input.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("value exceeds"));
        let value = "v".repeat(MAX_ENV_ENTRY_BYTES);
        let input = format!("K={value}\n");
        assert!(env_file_entries(input.as_bytes()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn env_file_entry_count_exact_limit_ok() {
        let mut input = String::new();
        for i in 0..MAX_ENV_FILE_ENTRIES {
            input.push_str(&format!("K{i}=v\n"));
        }
        let entries = env_file_entries(input.as_bytes()).unwrap();
        assert_eq!(entries.len(), MAX_ENV_FILE_ENTRIES);
    }

    #[cfg(unix)]
    #[test]
    fn env_file_read_size_exact_limit_ok() {
        // 256 lines of exactly 4096 bytes = exactly 1 MiB.
        let line = format!("K={}\n", "a".repeat(MAX_ENV_ENTRY_BYTES - 3));
        assert_eq!(line.len(), MAX_ENV_ENTRY_BYTES);
        let mut buf = Vec::with_capacity(MAX_ENV_FILE_BYTES as usize);
        for _ in 0..(MAX_ENV_FILE_BYTES / MAX_ENV_ENTRY_BYTES as u64) {
            buf.extend_from_slice(line.as_bytes());
        }
        assert_eq!(buf.len() as u64, MAX_ENV_FILE_BYTES);
        let entries = env_file_entries(&buf).unwrap();
        assert_eq!(
            entries.len(),
            (MAX_ENV_FILE_BYTES / MAX_ENV_ENTRY_BYTES as u64) as usize
        );
    }

    #[cfg(unix)]
    #[test]
    fn env_file_entry_count_limit() {
        let mut input = String::new();
        for i in 0..=MAX_ENV_FILE_ENTRIES {
            input.push_str(&format!("K{i}=v{i}\n"));
        }
        let err = env_file_entries(input.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("1024 entries"));
    }

    #[cfg(unix)]
    #[test]
    fn env_file_read_size_limit() {
        // One byte over the cap fails; the exact cap is accepted.
        let line = b"K=v\n";
        let mut input = line.repeat(MAX_ENV_FILE_BYTES as usize / line.len() + 1);
        input.truncate(MAX_ENV_FILE_BYTES as usize + 1);
        // The truncation splits a line; either way the read must
        // fail on the size cap before parsing happens.
        let err = env_file_entries(&input).unwrap_err();
        assert!(err.to_string().contains("1 MiB") || err.to_string().contains("1048576"));
    }

    #[cfg(unix)]
    #[test]
    fn env_file_bad_descriptor() {
        let err = read_env_file(-1).unwrap_err();
        assert!(err.to_string().contains("non-negative"));
        // A descriptor that is not open: fcntl(F_DUPFD_CLOEXEC) fails.
        let err = read_env_file(1 << 20).unwrap_err();
        assert!(err.to_string().contains("cannot duplicate"));
    }

    #[cfg(unix)]
    #[test]
    fn env_file_error_never_echoes_value() {
        let secret = "supersecrettoken123";
        // Oversized value containing the secret.
        let value = format!("{secret}{}", "x".repeat(MAX_ENV_ENTRY_BYTES));
        let input = format!("K={value}\n");
        let err = env_file_entries(input.as_bytes()).unwrap_err();
        assert!(!err.to_string().contains(secret));
    }

    #[test]
    fn dedupe_env_last_wins_basic() {
        let entries = vec![
            ("A".to_string(), "1".to_string()),
            ("B".to_string(), "2".to_string()),
            ("A".to_string(), "3".to_string()),
        ];
        let out = dedupe_env_last_wins(entries);
        assert_eq!(
            out,
            vec![
                ("A".to_string(), "3".to_string()),
                ("B".to_string(), "2".to_string()),
            ]
        );
    }

    #[test]
    fn dedupe_env_last_wins_unique_unchanged() {
        let entries = vec![
            ("A".to_string(), "1".to_string()),
            ("B".to_string(), "2".to_string()),
        ];
        assert_eq!(dedupe_env_last_wins(entries.clone()), entries);
    }
}

#[cfg(test)]
mod scope_signals_env_tests {
    use super::*;

    fn value_for(profile: &crate::Profile) -> String {
        wrapper_env(profile)
            .unwrap()
            .into_iter()
            .find(|(k, _)| k == "ARAPUCA_SCOPE_SIGNALS")
            .map(|(_, v)| v)
            .expect("ARAPUCA_SCOPE_SIGNALS always emitted")
    }

    #[test]
    fn scope_signals_env_follows_explicit_off() {
        // Kernel-independent: an explicit opt-out must reach the
        // wrapper as 0 whatever the running kernel supports.
        let profile = crate::Profile {
            scope_signals: Some(false),
            ..Default::default()
        };
        assert_eq!(value_for(&profile), "0");
    }

    #[test]
    fn scope_signals_env_off_with_baseline() {
        let profile = crate::Profile {
            seccomp_profile: crate::SeccompProfile::Baseline,
            ..Default::default()
        };
        assert_eq!(value_for(&profile), "0");
    }
}
