//! Integration tests for the loopback egress denial in baseline
//! launches that share the host network.
//!
//! Mirrors the darwin Seatbelt pair: on Linux there is no network
//! namespace in these shapes, so loopback inside the sandbox IS the
//! host's loopback, and an allowed connect reaches every local
//! service — the host's sshd included. The denial is enforced by the
//! unotify connect broker (snapshot-pinned dial + ADDFD delivery),
//! so the blocking tests skip with a message when the launch itself
//! reports the broker unavailable (kernel < 5.9, ptrace restrictions)
//! instead of failing on environments that cannot enforce it.

#![cfg(target_os = "linux")]

use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::process::Command;

fn arapuca_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_arapuca"))
}

fn python3_available() -> bool {
    Command::new("python3")
        .arg("-c")
        .arg("pass")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The launcher's loud degradation marker: the loopback denial could
/// not be enforced on this kernel, so the launch proceeds with the
/// hole open and says so on stderr.
const DEGRADED_MARKER: &str = "loopback egress denial: ";
/// Fail-closed launch refusals carry a different phrasing (no
/// colon after "denial") and mean a bug on a capable host, not an
/// environment limit: the launcher's probes passed, the wrapper
/// refused anyway. Assert on it instead of skipping.
const REFUSAL_MARKER: &str = "refusing to run without the enforced connect policies";

/// First non-loopback IPv4 address across the host interfaces, via
/// getifaddrs(3). None in loopback-only environments.
fn host_nonloopback_v4() -> Option<Ipv4Addr> {
    // SAFETY: getifaddrs writes a list the loop below walks before
    // freeifaddrs releases it.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return None;
        }
        let mut cur = ifap;
        let mut found = None;
        while !cur.is_null() {
            // SAFETY: cur is a list element handed out by getifaddrs.
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null()
                // SAFETY: ifa_addr points at a sockaddr the kernel
                // filled in; the family field decides the concrete
                // struct, and AF_INET is checked before the cast.
                && (*ifa.ifa_addr).sa_family as libc::c_int == libc::AF_INET
            {
                // SAFETY: validated AF_INET sockaddr.
                let sa = ifa.ifa_addr as *const libc::sockaddr_in;
                let ip = Ipv4Addr::from(u32::from_be((*sa).sin_addr.s_addr));
                if !ip.is_loopback() && !ip.is_unspecified() {
                    found = Some(ip);
                }
            }
            cur = (*cur).ifa_next;
        }
        libc::freeifaddrs(ifap);
        found
    }
}

/// Run a python3 connect attempt to `addr:port` inside the sandbox.
fn try_connect(
    extra_args: &[&str],
    env: &[(&str, &str)],
    addr: &str,
    port: u16,
) -> std::process::Output {
    let script = format!(
        r#"
import socket
try:
    s = socket.create_connection(("{addr}", {port}), timeout=10)
    s.close()
    print("CONNECT_OK")
except OSError as e:
    print("CONNECT_ERRNO", e.errno)
"#
    );
    let mut cmd = Command::new(arapuca_bin());
    cmd.args(["run"])
        .args(extra_args)
        .arg("--")
        .arg("python3")
        .arg("-c")
        .arg(script);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

/// A baseline launch that shares the host network must not let a
/// sandboxed payload connect to a host loopback service — the same
/// hole the darwin Seatbelt deny closes there.
#[test]
fn baseline_blocks_loopback_egress() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();

    let out = try_connect(&["--seccomp", "baseline"], &[], "127.0.0.1", port);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains(REFUSAL_MARKER) {
        panic!(
            "launch refused fail-closed on a host whose probes passed: \
             {stderr}"
        );
    }
    if stderr.contains(DEGRADED_MARKER) {
        eprintln!("skipping: connect broker unavailable on this kernel");
        return;
    }
    assert!(
        stdout.contains("CONNECT_ERRNO 111"),
        "baseline: a sandboxed payload must be denied by the broker \
         (ECONNREFUSED), not fail for another reason; \
         stdout: {stdout} stderr: {stderr}",
    );
}

/// The same hole over IPv6 loopback (::1).
#[test]
fn baseline_blocks_loopback_egress_v6() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    let listener = TcpListener::bind("[::1]:0").expect("bind v6 loopback listener");
    let port = listener.local_addr().unwrap().port();

    let out = try_connect(&["--seccomp", "baseline"], &[], "::1", port);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains(REFUSAL_MARKER) {
        panic!(
            "launch refused fail-closed on a host whose probes passed: \
             {stderr}"
        );
    }
    if stderr.contains(DEGRADED_MARKER) {
        eprintln!("skipping: connect broker unavailable on this kernel");
        return;
    }
    assert!(
        stdout.contains("CONNECT_ERRNO 111"),
        "baseline: a sandboxed payload must be denied by the broker \
         (ECONNREFUSED), not fail for another reason; \
         stdout: {stdout} stderr: {stderr}",
    );
}

/// The deny is scoped to loopback: a host service on a non-loopback
/// address stays reachable in the baseline shape (there is no network
/// namespace, so the payload shares the host network by design).
#[test]
fn baseline_keeps_non_loopback_egress() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    let Some(ip) = host_nonloopback_v4() else {
        eprintln!("skipping: no non-loopback host address");
        return;
    };
    let listener =
        TcpListener::bind((ip, 0)).unwrap_or_else(|e| panic!("bind listener on {ip}: {e}"));
    let port = listener.local_addr().unwrap().port();

    let out = try_connect(&["--seccomp", "baseline"], &[], &ip.to_string(), port);
    assert!(
        out.status.success(),
        "baseline: non-loopback host egress must stay allowed; \
         stdout: {} stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// The `--allow-proxy-env` carve-out: the caller's proxy endpoint is
/// an explicit trust grant punched through the loopback deny. The
/// same endpoint WITHOUT the opt-in stays denied even with the proxy
/// vars set.
#[test]
fn baseline_proxy_env_carve_out() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();
    let proxy_url = format!("http://127.0.0.1:{port}");

    let out = try_connect(
        &["--seccomp", "baseline", "--allow-proxy-env"],
        &[
            ("HTTP_PROXY", proxy_url.as_str()),
            ("http_proxy", proxy_url.as_str()),
        ],
        "127.0.0.1",
        port,
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains(REFUSAL_MARKER) {
        panic!(
            "launch refused fail-closed on a host whose probes passed: \
             {stderr}"
        );
    }
    if stderr.contains(DEGRADED_MARKER) {
        eprintln!("skipping: connect broker unavailable on this kernel");
        return;
    }
    assert!(
        out.status.success(),
        "baseline + --allow-proxy-env: the configured proxy endpoint \
         must be reachable; stdout: {} stderr: {stderr}",
        String::from_utf8_lossy(&out.stdout),
    );

    let out = try_connect(
        &["--seccomp", "baseline"],
        &[
            ("HTTP_PROXY", proxy_url.as_str()),
            ("http_proxy", proxy_url.as_str()),
        ],
        "127.0.0.1",
        port,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("CONNECT_ERRNO 111"),
        "baseline without --allow-proxy-env: the loopback endpoint \
         must be denied by the broker (ECONNREFUSED); \
         stdout: {stdout} stderr: {stderr}",
    );

    // Port scoping: the carve-out grants exactly the proxy's
    // (ip, port). A different loopback port must stay denied even
    // with the proxy vars set — otherwise the grant re-opens
    // loopback wholesale.
    let other = TcpListener::bind("127.0.0.1:0").expect("bind second loopback listener");
    let other_port = other.local_addr().unwrap().port();
    let out = try_connect(
        &["--seccomp", "baseline", "--allow-proxy-env"],
        &[
            ("HTTP_PROXY", proxy_url.as_str()),
            ("http_proxy", proxy_url.as_str()),
        ],
        "127.0.0.1",
        other_port,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("CONNECT_ERRNO 111"),
        "baseline + --allow-proxy-env: only the configured proxy \
         endpoint is carved out; a different loopback port must stay \
         denied (ECONNREFUSED); stdout: {stdout} stderr: {stderr}",
    );
}

/// A dual-stack client spells 127.0.0.1 as ::ffff:127.0.0.1 in an
/// AF_INET6 sockaddr -- Java does this for every loopback connect on
/// a dual-stack socket. The broker must classify the mapped spelling
/// exactly like the plain v4 form: the carve grants it with
/// --allow-proxy-env, the denial holds without it, and the port
/// scoping survives the normalization.
#[test]
fn baseline_carve_matches_the_mapped_spelling() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();
    let proxy_url = format!("http://127.0.0.1:{port}");

    // The mapped spelling against a granted endpoint: the connect
    // goes through (the whole point -- a Java payload must reach
    // its proxy).
    let out = try_connect(
        &["--seccomp", "baseline", "--allow-proxy-env"],
        &[
            ("HTTP_PROXY", proxy_url.as_str()),
            ("http_proxy", proxy_url.as_str()),
        ],
        "::ffff:127.0.0.1",
        port,
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains(REFUSAL_MARKER) {
        panic!("launch refused fail-closed on a host whose probes passed: {stderr}");
    }
    if stderr.contains(DEGRADED_MARKER) {
        eprintln!("skipping: connect broker unavailable on this kernel");
        return;
    }
    assert!(
        out.status.success(),
        "the mapped spelling of a granted endpoint must connect; \
         stdout: {} stderr: {stderr}",
        String::from_utf8_lossy(&out.stdout),
    );

    // Without the carve: still denied.
    let out = try_connect(
        &["--seccomp", "baseline"],
        &[("HTTP_PROXY", proxy_url.as_str())],
        "::ffff:127.0.0.1",
        port,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("CONNECT_ERRNO 111"),
        "the mapped spelling must not bypass the loopback denial; \
         stdout: {stdout} stderr: {stderr}",
    );

    // Port scoping survives the normalization: the grant is exactly
    // the proxy's (ip, port).
    let other = TcpListener::bind("127.0.0.1:0").expect("bind second loopback listener");
    let other_port = other.local_addr().unwrap().port();
    drop(other);
    let out = try_connect(
        &["--seccomp", "baseline", "--allow-proxy-env"],
        &[
            ("HTTP_PROXY", proxy_url.as_str()),
            ("http_proxy", proxy_url.as_str()),
        ],
        "::ffff:127.0.0.1",
        other_port,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("CONNECT_ERRNO 111"),
        "only the granted endpoint is carved out in any spelling; \
         stdout: {stdout} stderr: {stderr}",
    );
}

/// Strict (the default) blocks every AF_INET socket at the BPF tier,
/// so the payload cannot even create the socket — no broker involved.
#[test]
fn strict_blocks_inet_entirely() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();

    let out = try_connect(&[], &[], "127.0.0.1", port);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("CONNECT_ERRNO 1"),
        "strict: AF_INET sockets are blocked at creation (EPERM); \
         stdout: {stdout} stderr: {stderr}",
    );
}

/// The unspecified-address spellings of loopback: the kernel routes
/// connects aimed at 0.0.0.0 / :: to loopback, so the deny must
/// cover them or every loopback service reopens to a payload that
/// spells its destination that way.
#[test]
fn baseline_blocks_unspecified_address_bypass() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    let v4_listener = TcpListener::bind("127.0.0.1:0").expect("bind v4 listener");
    let v4_port = v4_listener.local_addr().unwrap().port();
    let v6_listener = TcpListener::bind("[::1]:0").expect("bind v6 listener");
    let v6_port = v6_listener.local_addr().unwrap().port();

    for (label, addr, port) in [
        ("v4-unspecified", "0.0.0.0", v4_port),
        ("v6-unspecified", "::", v6_port),
        ("v6-mapped-unspecified", "::ffff:0.0.0.0", v4_port),
    ] {
        let out = try_connect(&["--seccomp", "baseline"], &[], addr, port);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains(DEGRADED_MARKER) {
            eprintln!("skipping: connect broker unavailable on this kernel");
            return;
        }
        assert!(
            stdout.contains("CONNECT_ERRNO 111"),
            "{label}: a connect aimed at the unspecified address must be \
             denied by the broker (ECONNREFUSED), not fail for another \
             reason; stdout: {stdout} stderr: {stderr}",
        );
    }
}

/// MSG_FASTOPEN is a full TCP connect with no connect(2) — the broker
/// must deny it in these shapes rather than CONTINUE it (a racing
/// payload could rewrite the destination buffer to loopback after the
/// check). RFC 7413 clients fall back to a regular connect(), which
/// the broker handles.
#[test]
fn baseline_blocks_fastopen_connects() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();

    // MSG_FASTOPEN is 0x20000000 on Linux. sendto carries the flags
    // in args[3]; sendmsg in args[2] — both handler arms must deny.
    // sendmmsg shares sendto's args[3] arm and its masked BPF entry
    // is structurally identical, so the two spellings below cover
    // both code paths.
    let script = format!(
        r#"
import socket, sys
for name in ("sendto", "sendmsg"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(4)
    try:
        if name == "sendto":
            s.sendto(b"x", 0x20000000, ("127.0.0.1", {port}))
        else:
            s.sendmsg([b"x"], [], 0x20000000, ("127.0.0.1", {port}))
        print("FASTOPEN_SUCCEEDED", name)
    except OSError as e:
        print("FASTOPEN_ERRNO", name, e.errno)
        if e.errno == 95:  # EOPNOTSUPP: the denial's signature
            print("EOPNOTSUPP_OK", name)
    s.close()
"#
    );
    let out = std::process::Command::new(arapuca_bin())
        .args(["run", "--seccomp", "baseline"])
        .arg("--")
        .arg("python3")
        .arg("-c")
        .arg(script)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains(REFUSAL_MARKER) {
        panic!(
            "launch refused fail-closed on a host whose probes passed: \
             {stderr}"
        );
    }
    if stderr.contains(DEGRADED_MARKER) {
        eprintln!("skipping: connect broker unavailable on this kernel");
        return;
    }
    for name in ["sendto", "sendmsg"] {
        assert!(
            stdout.contains(&format!("EOPNOTSUPP_OK {name}")),
            "baseline: a MSG_FASTOPEN {name} is an unmediated connect and \
             must fail with EOPNOTSUPP; stdout: {stdout} stderr: {stderr}",
        );
        assert!(
            !stdout.contains(&format!("FASTOPEN_SUCCEEDED {name}")),
            "the fastopen connect must not reach the loopback listener"
        );
    }
}

/// The file-capability residual, closed at the exec boundary: a
/// setcap'd binary must exec CAPLESS inside a baseline sandbox even
/// when the launcher is root. Under no-new-privs the kernel
/// intersects the file-capability grant with the old permitted set;
/// the wrapper's scrub empties its capability sets before the
/// payload's exec, so the grant intersects with nothing and raw
/// sockets (which bypass the connect broker entirely) stay out of
/// the payload's reach.
///
/// Root-gated: setcap needs CAP_SETFCAP, so CI's unprivileged runner
/// skips. The unsandboxed control arm self-validates the setup: if
/// it does not gain the capability (nosuid-mounted workdir, setcap
/// unavailable), the test skips rather than passing vacuously.
#[test]
fn baseline_execs_file_capped_binaries_capless() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    // SAFETY: geteuid takes no arguments.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: requires root (setcap)");
        return;
    }
    // The workdir must live on a suid-honoring mount or the
    // file-capability grant never applies and the probe is vacuous:
    // the checkout's target/ (not /tmp, which is commonly nosuid).
    let work = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("captest");
    let _ = std::fs::create_dir_all(&work);
    let python = {
        let out = std::process::Command::new("python3")
            .arg("-c")
            .arg("import sys; print(sys.executable)")
            .output()
            .expect("locate python3");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let capped = work.join("pycapped");
    std::fs::copy(&python, &capped).expect("copy python3");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&capped, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let script = "print(open(\"/proc/self/status\").read().split(\"CapEff:\")[1][:14].strip())";
    let setcap = std::process::Command::new("setcap")
        .args(["cap_net_raw=ep"])
        .arg(&capped)
        .status();
    match setcap {
        Ok(s) if s.success() => {}
        _ => {
            eprintln!("skipping: setcap unavailable or failed");
            return;
        }
    }

    // Control: the binary must gain the capability UNSANDBOXED, or
    // the mount/setcap setup cannot exercise the grant at all.
    let control = std::process::Command::new(&capped)
        .arg("-c")
        .arg(script)
        .output()
        .expect("unsandboxed control run");
    let control_caps = String::from_utf8_lossy(&control.stdout).trim().to_string();
    let Ok(control_val) = u64::from_str_radix(&control_caps, 16) else {
        eprintln!("skipping: could not parse control CapEff {control_caps:?}");
        return;
    };
    if control_val == 0 {
        eprintln!("skipping: unsandboxed control gained no capability (nosuid mount?)");
        return;
    }

    let out = std::process::Command::new(arapuca_bin())
        .args(["run", "--seccomp", "baseline"])
        .arg("-v")
        .arg(format!("{}:ro", work.display()))
        .arg("--")
        .arg(&capped)
        .arg("-c")
        .arg(script)
        .output()
        .expect("spawn arapuca run");
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let sandboxed_val = u64::from_str_radix(&stdout, 16)
        .unwrap_or_else(|_| panic!("could not parse sandboxed CapEff {stdout:?}"));
    assert!(
        sandboxed_val == 0,
        "a file-capped binary must exec capless inside the sandbox; \
         CapEff={stdout} (unsandboxed control: {control_caps}); stderr: {stderr}",
    );
    let _ = std::fs::remove_dir_all(&work);
}

/// Raw and packet sockets are denied in the loopback-egress shape:
/// they bypass connect()-mediation entirely (a raw TCP frame needs no
/// connect(2)), so the deny closes them at socket() creation with
/// argument-filtered seccomp. Datagram sockets keep working — only
/// SOCK_RAW and AF_PACKET go away.
#[test]
fn baseline_blocks_raw_and_packet_sockets() {
    if !python3_available() {
        eprintln!("skipping: requires python3");
        return;
    }
    let script = r#"
import socket
for name, args in [
    ("AF_INET/SOCK_RAW", (socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)),
    ("AF_INET6/SOCK_RAW", (socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_TCP)),
    ("AF_PACKET", (socket.AF_PACKET, socket.SOCK_RAW, 3)),
]:
    try:
        s = socket.socket(*args)
        print("RAW_OK", name)
        s.close()
    except OSError as e:
        print("RAW_ERRNO", name, e.errno)
try:
    d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, 0)
    print("DGRAM_OK")
    d.close()
except OSError as e:
    print("DGRAM_ERRNO", e.errno)
"#;
    let out = std::process::Command::new(arapuca_bin())
        .args(["run", "--seccomp", "baseline"])
        .arg("--")
        .arg("python3")
        .arg("-c")
        .arg(script)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains(REFUSAL_MARKER) {
        panic!("launch refused fail-closed on a host whose probes passed: {stderr}");
    }
    for name in ["AF_INET/SOCK_RAW", "AF_INET6/SOCK_RAW", "AF_PACKET"] {
        assert!(
            stdout.contains(&format!("RAW_ERRNO {name} 1")),
            "{name} must be denied with EPERM at socket() creation; \
             stdout: {stdout} stderr: {stderr}",
        );
    }
    assert!(
        !stdout.contains("RAW_OK"),
        "no raw socket may be created in the deny shape; stdout: {stdout}",
    );
    // The positive control: ordinary datagram sockets are untouched.
    assert!(
        stdout.contains("DGRAM_OK"),
        "regular SOCK_DGRAM creation must keep working; \
         stdout: {stdout} stderr: {stderr}",
    );
}
