---
title: ARAPUCA
section: 1
header: Arapuca Manual
footer: arapuca
---

# NAME

arapuca - sandbox a command with kernel-enforced isolation

# SYNOPSIS

**arapuca** **run** [*flags*] **-\-** *command* [*args*...]

**arapuca** **-h** | **-\-help**

**arapuca** **-V** | **-\-version**

# DESCRIPTION

**arapuca run** launches *command* in a process-level sandbox with
user-friendly CLI flags. Uses the library's platform abstraction for
cross-platform support (Landlock + seccomp on Linux, Seatbelt on
macOS, AppContainer on Windows).

The internal wrapper path (**arapuca -\-** *command*) applies sandbox
restrictions to the current process, then replaces itself with
*command* via **execve**(2). Configured via environment variables.
Used internally by the library as a subprocess wrapper — direct CLI
invocations require **ARAPUCA_WRAPPER=1** to be set by the library.
Unrecognized subcommands or flags are rejected.

On Linux, **arapuca** enforces Landlock filesystem restrictions,
seccomp BPF syscall filtering, POSIX resource limits, and sets
**PR_SET_PDEATHSIG** so the subprocess is killed if the parent dies.

On macOS, **arapuca** enforces POSIX resource limits only (filesystem
and network restrictions are applied by the caller via
**sandbox-exec**(1)).

The sandbox is fail-closed: if any restriction fails to apply,
**arapuca** exits non-zero and the target command never runs.

All **ARAPUCA_\*** environment variables are stripped before exec so
the sandboxed process cannot inspect its own configuration.
Non-**ARAPUCA** variables (e.g., **AGENT_NETWORK_PROXY**) are
preserved.

# OPTIONS (arapuca run)

**-v** *path*[**:ro**]
:   Allow access to *path*. Read-write by default; append **:ro** for
    read-only. Repeatable. Paths must be absolute. Default system paths
    (*/usr*, */lib*, */bin*, */etc/ssl*, */tmp*, device nodes) are
    readable. Only the private per-task temp dir is writable by default.
    */proc*, */sys*, and blanket */dev* are NOT included by default.
    Use **-v /tmp** to grant write access to all of */tmp*.

**-\-cwd** *path*
:   Set the working directory for the sandboxed process. The path must
    be absolute, must exist, must be a directory, and must be within a
    mounted path (default or **-v**). Symlinks are resolved before the
    containment check. Useful for programmatic callers that need to set
    the working directory without shell wrappers.

**-\-env** *KEY*=*VALUE*
:   Pass an environment variable to the sandboxed process. Dangerous
    variables (**LD_PRELOAD**, **ARAPUCA_\***, **DYLD_\***, interpreter
    injection vectors) are rejected. Sandbox-managed variables (**HOME**,
    **TMPDIR**, **PATH**, **LANG**) cannot be overridden. Repeatable.

**-\-env-file** *FD*
:   Pass environment variables read from an already-open, readable
    file descriptor. Keeps values off the command line, where they
    would be visible in **ps**(1) and **/proc/**pid**/cmdline**. *FD*
    must be a non-negative decimal integer naming an inherited
    descriptor; it is duplicated before reading and left open for the
    caller. One **KEY=VALUE** pair per line, split on the first **=**
    (values may contain **=** and whitespace verbatim; nothing is
    trimmed). Lines may end in LF or CRLF; blank lines are skipped;
    there is no comment syntax. Keys and values are at most 4096
    bytes; a file carries at most 1024 entries; at most 1 MiB is
    read; the merged caller environment is capped at 1024 entries.
    Empty keys are rejected; NUL bytes and non-UTF-8 input are
    rejected. Dangerous variables and the sandbox-managed variables
    (**HOME**, **TMPDIR**, **PATH**, **LANG**) are rejected outright,
    exactly as with **-\-env**. Repeatable; flags are processed left
    to right and later entries win — within one file, across
    multiple **-\-env-file** flags, and across **-\-env** /
    **-\-env-file** in either order. On any error the sandboxed
    process is never run. Not supported on non-Unix platforms, where
    the flag is rejected. The C API exposes the same mechanism as
    **arapuca_config_add_env_file**(*cfg*, *fd*); unlike the CLI
    flag it does not reject dangerous keys at call time, it follows
    **arapuca_config_add_env** semantics and lets the launcher's
    filter drop them at launch.

**-\-timeout** *N*
:   Kill the process after *N* seconds. Sends **SIGTERM** first, then
    **SIGKILL** after a 5-second grace period. *N* must be greater
    than 0.

**-\-memory** *N*
:   Memory limit in megabytes. Enforced via cgroups v2 on Linux, RSS
    polling on macOS, Job Objects on Windows.

**-\-cpus** *N*
:   CPU limit as a percentage of a single core. 200 means 2 cores.

**-\-pids** *N*
:   Maximum number of PIDs (cgroups v2 on Linux, Job Objects on Windows).
    Helpers count against the limit: when the unix socket connect
    policy is enforced, the unotify supervisor occupies one slot.

**-\-task-id** *NAME*
:   Identifier for cgroup directory and audit events. Must match
    **[a-zA-Z0-9-]+**, max 128 characters. Defaults to **run-***pid*.

**-\-seccomp** *mode*
:   Seccomp BPF filter profile. **strict** (default) blocks AF_INET,
    symlink, memfd_create, io_uring, and other syscalls — designed for
    untrusted code. **baseline** blocks only sandbox-escape syscalls
    (ptrace, mount, namespace ops, kernel modules, bpf) and adds
    `/proc` + `/sys` read access — designed for trusted-but-isolated
    applications like Claude Code that need full runtime capabilities
    while being confined by Landlock + netns. **baseline** keeps
    `memfd_create` (libffi >= 3.5 needs it whenever
    `/proc/self/maps` is unreadable — PID-namespace shapes, or any
    strict launch); fileless exec of the memfd itself stays closed
    by the `execveat(AT_EMPTY_PATH)` EPERM rule — Landlock cannot
    see memfds — and the accepted residual is exec of memfd content
    via `execve("/proc/self/fd/N")`, an image that inherits every
    sandbox layer, no different in capability from anonymous
    executable mmap, which both tiers allow.

    Both tiers deny cross-process resource control against host
    processes (prlimit64, setpriority, sched_*, ioprio_set) with
    EPERM whenever the target shares the host PID namespace — the
    kernel-sent-signal vectors (e.g. `prlimit64(victim, RLIMIT_CPU)`
    delivering SIGXCPU) are seccomp-only and need no Landlock.
    The filter is on the pid ARGUMENT: pid 0 (the kernel's
    self-target spelling, which glibc's setrlimit and self-renice
    use) stays legal in both tiers; an explicit own-pid
    self-target does NOT. Inside a PID namespace the block is
    skipped, so in-sandbox child management keeps working. Note
    that **baseline** does not scope signals: direct
    `kill(2)`/`tgkill`/`pidfd_send_signal` of same-uid host
    processes remain possible under baseline; use **strict** when
    untrusted code must not signal host processes.

**-\-allow-host** *host*:*port*
:   Allow HTTPS traffic to *host*:*port* via a CONNECT proxy tunnel.
    Repeatable. Supports exact match (**api.example.com:443**) and
    wildcard suffix match (**\*.googleapis.com:443** — matches the
    domain itself and any subdomain). When specified, the sandboxed
    process runs in a network
    namespace with no direct network access. A CONNECT proxy on the
    host network tunnels traffic only to listed hosts. DNS resolution
    happens in the proxy with IP validation (loopback, RFC 1918,
    CGNAT, link-local, and cloud metadata addresses are rejected to
    prevent DNS rebinding SSRF). Linux only.

**-\-allow-xpc** *name*
:   Allow exact Mach service *name* lookup for XPC. Repeatable; names are
    matched exactly, wildcards are not accepted, and names beginning with a
    hyphen are rejected (so a mistyped flag cannot be consumed as the name).
    macOS only.

**-\-allow-keychain**
:   Allow macOS Keychain access. Grants `mach-lookup` for the Keychain
    services (com.apple.SecurityServer, com.apple.ocspd, and — without
    networking — com.apple.trustd/trustd.agent) and read access to the
    system Keychain directories and the metadata store; the user's login
    keychain directory is added to the read paths. HOME is pointed at the
    launching user's real home directory, because the Keychain search list
    is derived from it and the sandbox's default temp HOME omits the login
    keychain — confinement is unaffected (the mount profile, not `$HOME`,
    bounds what is accessible). This widens the sandbox: the process can
    read any Keychain item the invoking user can. Enable only for trusted
    tools that need Keychain-backed credentials. macOS only.

**-\-allow-network-listeners**
:   Allow TCP bind and inbound connections. Off by default. On Linux this
    enables a network namespace with loopback up and baseline seccomp; the
    namespace keeps listeners off the host network. On macOS, Seatbelt's
    network address filters cannot reliably limit listeners to loopback:
    the rule may permit wildcard binds and inbound connections on host
    interfaces. Use only for trusted programs. This option does not enable
    general outbound access; outbound policy remains controlled separately.
    Cannot be combined with **--deny-network**.

**-\-allow-loopback-endpoint** *IP:PORT*
:   Let the sandboxed process connect to one local TCP endpoint. Repeatable;
    each occurrence grants one port. The address must be 127.0.0.1 or `::1`
    (bracketed as `[::1]:port`; these are the spellings the Seatbelt `localhost`
    matcher addresses) with a non-zero port; anything else is a configuration
    error. In the strict Seatbelt shape these grants are the only outbound
    TCP allows (unless **--allow-network-listeners** re-opens loopback). In
    the baseline shape they join the proxy carve-out. The grant widens the
    sandbox: the Seatbelt `localhost` matcher also matches the host's own
    interface addresses on current macOS, and there is no network namespace,
    so the entry lets the payload reach every service listening on that port.
    Grant a port only when the payload may talk to whatever listens there.
    Cannot be combined with **--deny-network**. macOS only; on other platforms
    the flag does nothing (with a warning).

**-\-i-know-its-unsupported**
:   Accept zero confinement on platforms without an OS-level sandbox
    (anything but Linux, macOS, and Windows). Without this flag
    **arapuca run** refuses to launch on such platforms — the target
    would run completely unisolated while the run reports a sandbox.
    With it, the launch proceeds and prints a warning. On supported
    platforms the flag is a no-op. The flag does NOT override the
    unix-socket connect validation: an explicitly requested deny
    policy still fails the launch where it cannot be enforced. The
    C API equivalent is
    **arapuca_config_set_allow_unsupported_platform()**; by default
    **arapuca_launch** returns NULL with an error on unsupported
    platforms.

**-t**, **-\-tty**
:   Allocate a pseudo-terminal (PTY) for the sandboxed process. Enables
    interactive programs (shells, editors, TUI applications) that require
    a terminal. Requires stdin and stdout to be a terminal. The **TERM**
    environment variable is forwarded from the host (sanitized).

**-\-deny-privileged-unix-sockets**
:   Explicitly request the connect policy that denies privileged
    daemon sockets (docker, podman system, containerd, CRI-O, dbus
    system bus, libvirt, the systemd manager directory, LXD, snapd)
    and the same-user session daemons. Where the backend cannot
    enforce it (kernel < 5.9, Yama **ptrace_scope** >= 2 on plain
    runs, missing wrapper binary), the launch fails closed instead
    of degrading. Linux x86_64/aarch64 only.

**-\-deny-user-session-sockets**
:   Alias of **-\-deny-privileged-unix-sockets**.

**-\-allow-user-session-sockets**
:   Middle ground: keep the same-user session daemons (user bus,
    **systemd --user**) reachable while the privileged daemon sockets
    stay denied. Fails closed where the backend cannot enforce it.
    Mutually exclusive with the **-\-deny-*-unix-sockets** flags and
    with **-\-allow-unix-socket-connect**.

**-\-unix-socket-deny-root** *PATH*
:   Add a deny root for the unix socket connect policy: a connect is
    denied when the peer's bound path equals the root or lies beneath
    it. Merged with the built-in list. The path must be absolute and
    must not contain **:** or **,**. Linux only.

**-\-allow-unix-socket-connect**
:   Disable the unix socket connect policy entirely (legacy behavior:
    no **connect()** brokering).

# ENVIRONMENT (internal wrapper)

**ARAPUCA_WRAPPER**

:   Internal sentinel. Must be set to **1** by the library when invoking
    the wrapper path. Direct invocations without this variable are
    rejected. Stripped before exec.

The following variables configure the internal wrapper path.
They are not used by **arapuca run** (which uses CLI flags instead).

**ARAPUCA_READ_PATHS**

:   Colon-separated list of paths the subprocess may read. Each path
    and everything below it is readable.

        ARAPUCA_READ_PATHS=/usr:/lib:/lib64:/bin:/etc:/dev

**ARAPUCA_WRITE_PATHS**

:   Colon-separated list of paths the subprocess may read and write.

        ARAPUCA_WRITE_PATHS=/tmp/workspace

**ARAPUCA_RLIMIT_AS**

:   Maximum virtual memory size in bytes. Enforced via **setrlimit**(2)
    (**RLIMIT_AS**). Set to 0 or omit to leave unlimited.

    On Apple Silicon, **RLIMIT_AS** should not be set -- macOS
    aggressively maps virtual memory and setting this limit causes
    immediate **SIGKILL**.

**ARAPUCA_RLIMIT_NPROC**

:   Maximum number of processes for the user. Enforced via
    **setrlimit**(2) (**RLIMIT_NPROC**). Set to 0 or omit to leave
    unlimited.

**ARAPUCA_RLIMIT_CPU**

:   Maximum CPU time in seconds. Enforced via **setrlimit**(2)
    (**RLIMIT_CPU**). The kernel sends **SIGXCPU** when the soft limit
    is reached and **SIGKILL** at the hard limit. Set to 0 or omit to
    leave unlimited.

**ARAPUCA_PID_NS**

:   Set to `1` by the launcher when the launch shape includes a PID
    namespace. The wrapper calls **unshare(CLONE_NEWPID)** and forks;
    the cross-process resource-control seccomp block is skipped (host
    pids are unnameable there). Absent means host PID namespace: the
    block installs. Fail-closed default: embedders hand-building the
    wrapper environment must set it or the block stays on.

**ARAPUCA_IPC_NS**

:   Set to `1` by the launcher when the launch shape isolated the IPC
    namespace (via `unshare --ipc`). The wrapper skips the strict-tier
    SysV IPC seccomp block in that case (cross-namespace `shmat` is
    impossible). Absent means host IPC namespace: the block installs
    under strict.

**ARAPUCA_RLIMIT_FSIZE**

:   Maximum file size in bytes. Enforced via **setrlimit**(2)
    (**RLIMIT_FSIZE**). Writes that would exceed the limit receive
    **SIGXFSZ**. Set to 0 or omit to leave unlimited.

# EXIT STATUS

**0**
:   The target command exited successfully.

**1**
:   Usage error (unrecognized subcommand or flag, missing **ARAPUCA_WRAPPER**
    sentinel, no **-\-** separator, command not found, or sandbox setup
    failed). A diagnostic is printed to stderr.

**>1**
:   The target command exited with a non-zero status. The exit code is
    passed through.

**125**
:   Sandbox infrastructure error (**arapuca run** only). Invalid flags,
    sandbox setup failure, or CONNECT proxy failure.

**137**
:   The target command was killed by **SIGKILL** (e.g., parent died and
    **PR_SET_PDEATHSIG** fired, cgroup OOM kill, or timeout SIGKILL).

**143**
:   The target command was killed by **SIGTERM** (e.g., timeout fired).

# SECURITY

## Linux

On Linux (kernel 5.13+), **arapuca** enforces:

**Unix socket connect policy**
:   **connect()** to pathname Unix sockets is not confined by Landlock,
    seccomp, or network namespaces. The default policy therefore brokers
    every **connect()** through a seccomp user-notify supervisor and
    denies, with **EACCES**, the well-known privileged daemon sockets
    (docker, podman system, containerd, CRI-O, dbus system bus,
    libvirt, the systemd manager directory — which on systemd >= 257
    also carries the varlink io.systemd.Manager socket — LXD, snapd)
    and the same-user session daemons (/run/user/*uid*/bus and the
    /run/user/*uid*/systemd/ manager directory). Rootless
    daemon sockets and other ordinary sockets stay reachable.
    Scope: pathname **connect(2)** of every socket type — a
    datagram socket the target explicitly connects to is brokered
    like any other; datagram **sendto**/**sendmsg** sends are not
    intercepted — and are equally invisible to **-\-audit-network**
    (only brokered connects produce events). journald (/dev/log and
    its /run/systemd/journal
    aliases) stays reachable by design: the deny list targets
    manager channels, not the journal. Abstract-namespace sockets
    and same-uid agent sockets outside the
    deny roots (ssh-agent in /tmp/ssh-*, X11 in /tmp/.X11-unix, D-Bus
    autolaunch in /tmp/dbus-*, the PulseAudio native socket) are not
    covered — extend the list with **-\-unix-socket-deny-root**.
    Requires kernel >= 5.9 (NOTIF_ADDFD) and a supervisor that can
    inspect the target (Yama **ptrace_scope** 0-1 plain, 0-2 inside the
    network-namespace modes). When the backend cannot enforce it, an
    explicitly requested deny policy fails the launch; the platform
    default degrades loudly (warning + audit skip) and the launch
    continues without the policy. Opt out with
    **-\-allow-unix-socket-connect**.

**Landlock**
:   Restricts filesystem access to the paths listed in
    **ARAPUCA_READ_PATHS** and **ARAPUCA_WRITE_PATHS**. All other
    paths are inaccessible. Supports ABI versions 1 through 6.
    On kernels whose ABI cannot carry every requested access right
    the ruleset applies partially; the wrapper's Landlock layer
    record then reads `degraded` (surfaced as a warning by the
    launcher's wrapper-audit validation) instead of `applied`. That
    record exists on library launches, which configure an audit
    sink and the wrapper audit pipe; CLI `run` invocations create
    no such pipe, and partial enforcement surfaces there only
    through the launcher's `fully_enforced` prediction in its own
    audit stream.

**Seccomp BPF**
:   Installs a syscall filter with two tiers:

    *KILL_PROCESS*: ptrace, mount, chroot, unshare, setns, clone3,
    memfd_create, io_uring, bpf, kexec, kernel module loading.

    *EPERM*: symlink, link, socket(AF_INET), socket(AF_INET6),
    perf_event_open, and — in both tiers, whenever the target shares
    the host PID namespace — cross-process resource control
    (prlimit64, setpriority, sched_setscheduler, sched_setparam,
    sched_setaffinity, sched_setattr, ioprio_set, move_pages,
    migrate_pages with a pid argument other than 0; pid 0 — the
    kernel's self-target spelling — stays legal).

    Under **strict**, whenever the launch does NOT isolate the IPC
    namespace (plain launches), the whole SysV IPC syscall set
    (shmget/shmat/shmctl/shmdt, semget/semctl/semop/semtimedop,
    msgget/msgctl/msgsnd/msgrcv) is denied with EPERM: `shmat` by
    ID reaches any same-uid segment outside every other confinement
    layer. Workloads that need SysV under a plain strict launch
    (PostgreSQL shared buffers, X11 MIT-SHM clients) must use a
    namespace launch shape (`--deny-network`, `--userns`) or
    **baseline**. Namespace launch shapes (netns/pidns/userns)
    isolate SysV IPC instead and skip the block, so in-sandbox SysV
    use keeps working there — EXCEPT when `unshare --ipc` is
    unavailable on the host: the launch continues without the
    namespace (a loud skip is audited) and the seccomp block still
    installs, fail-closed. **baseline** keeps SysV IPC in both
    shapes. POSIX shared memory (`shm_open` -> `/dev/shm` files) is
    not covered: it is ordinary file access, gated by the Landlock
    path grants.

    **socket**(AF_UNIX) is allowed -- it is needed for IPC with the
    host (JSON-RPC control socket, LLM proxy).

    On architectures without seccomp support (Linux outside
    x86_64/aarch64) the wrapper installs no filter and records the
    Seccomp layer as `skipped` on the internal audit pipe, so audit
    consumers can distinguish a consciously absent filter from an
    enforced one. The launcher-side audit stream carries the
    equivalent as a `LayerSkipped` event.

**PR_SET_NO_NEW_PRIVS**
:   Set before Landlock and seccomp. Prevents privilege escalation via
    setuid binaries.

**DNS capture (resolv.conf override)**
:   Under **-\-deny-network** the sandbox bind-mounts a `nameserver
    127.0.0.1` resolv.conf over `/etc/resolv.conf` before Landlock.
    The wrapper's layer record on the internal audit pipe
    distinguishes the two halves: `applied` (bind mount and
    read-only remount both fine), `degraded` (bind mount active, DNS
    capture works, but the read-only remount failed — the target can
    rewrite the file and degrade query observability; egress stays
    confined), or `failed` (no override). The launcher consumes
    that pipe for failure validation (a `failed` record fails the
    launch, `degraded` logs a warning); the record is not forwarded
    into the caller's audit event stream. Library launches only:
    CLI `run` invocations create no wrapper audit pipe.

**PR_SET_PDEATHSIG**
:   Sends **SIGKILL** to the subprocess if the parent process dies.
    Prevents orphaned sandboxed processes.

## macOS

On macOS, **arapuca** enforces only POSIX resource limits. Filesystem
and network restrictions are applied externally by **sandbox-exec**(1)
using a Seatbelt profile generated by the arapuca library.

## Both Platforms

**POSIX resource limits**
:   **RLIMIT_AS**, **RLIMIT_NPROC**, **RLIMIT_CPU**, and
    **RLIMIT_FSIZE** are set as both soft and hard limits, so the
    subprocess cannot raise them.

**Environment stripping**
:   All **ARAPUCA_\*** variables are removed. The subprocess cannot
    discover its own sandbox configuration. Variables passed via
    **-\-env** or **-\-env-file** follow the same filter and the
    launcher-managed keys stay authoritative.

# EXAMPLES

## arapuca run

Run a command with default sandboxing:

    arapuca run -- /bin/echo hello

Grant read-only access to a project directory:

    arapuca run -v /home/user/project:ro -- ls /home/user/project

Sandbox a Claude Code agent with selective HTTPS access:

    arapuca run \
      -v /home/user/repo \
      --allow-host us-east5-aiplatform.googleapis.com:443 \
      --allow-host oauth2.googleapis.com:443 \
      --env VERTEXAI_PROJECT=my-project \
      --timeout 600 --memory 3072 \
      -- claude --bare -p --model claude-sonnet-4-6

Interactive PTY session inside the sandbox:

    arapuca run -t \
      -v /home/user/project:ro \
      --seccomp baseline \
      -- /bin/bash

## Internal wrapper (arapuca -\-)

Run a Python script with read access to system paths and write access
to a workspace directory (requires **ARAPUCA_WRAPPER=1**):

    ARAPUCA_READ_PATHS=/usr:/lib:/lib64:/bin:/etc:/dev \
    ARAPUCA_WRITE_PATHS=/tmp/workspace \
    arapuca -- python3 agent.py

Run a command with resource limits (2 GB memory, 256 processes, 1 hour
CPU, 1 GB max file size):

    ARAPUCA_RLIMIT_AS=2147483648 \
    ARAPUCA_RLIMIT_NPROC=256 \
    ARAPUCA_RLIMIT_CPU=3600 \
    ARAPUCA_RLIMIT_FSIZE=1073741824 \
    arapuca -- ./run-tests.sh

The internal wrapper requires **ARAPUCA_WRAPPER=1** — direct CLI
invocations are rejected. Use **arapuca run** instead.

# SEE ALSO

**landlock**(7), **seccomp**(2), **setrlimit**(2), **sandbox-exec**(1),
**prctl**(2), **execve**(2), **unshare**(1)

# AUTHORS

Sergio Correia \<scorreia@redhat.com\>
