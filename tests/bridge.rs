//! Integration tests for the network namespace proxy bridge.
//!
//! These tests require `unshare --user --net` to work, which needs
//! unprivileged user namespace support. Skipped if unavailable.

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, Read as _, Write as _};
    use std::net::{Shutdown, TcpStream};
    use std::os::fd::AsRawFd as _;
    use std::process::Command;
    use std::time::Duration;

    fn netns_available() -> bool {
        Command::new("unshare")
            .args(["--user", "--net", "--map-current-user", "--", "/bin/true"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    fn netns_root_available() -> bool {
        Command::new("unshare")
            .args(["--user", "--net", "--map-root-user", "--", "/bin/true"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// Re-exec the current test binary inside a fresh user+network
    /// namespace with full capabilities (CAP_NET_ADMIN for loopback).
    /// The inner invocation sees `ARAPUCA_TEST_IN_NETNS=1` and runs
    /// the test body directly.
    fn reexec_in_netns(test_name: &str) {
        let exe = std::env::current_exe().expect("current_exe");
        let output = Command::new("unshare")
            .args(["--user", "--net", "--map-root-user", "--"])
            .arg(&exe)
            .args([test_name, "--exact", "--nocapture", "--test-threads=1"])
            .env("ARAPUCA_TEST_IN_NETNS", "1")
            .output()
            .expect("unshare failed to launch");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "inner test failed (exit {:?}):\nstdout: {stdout}\nstderr: {stderr}",
            output.status.code(),
        );
    }

    fn in_netns() -> bool {
        std::env::var("ARAPUCA_TEST_IN_NETNS").is_ok()
    }

    /// Open the arapuca binary as the internal-role exec target for
    /// direct fork_bridge calls: production callers pass /proc/self/exe
    /// (the wrapper image); tests cannot exec the test binary (it has no
    /// role dispatch), so they exec the real CLI and exercise the same
    /// dispatch the wrapper path uses.
    fn role_exec_fd() -> (std::fs::File, String) {
        let path = std::path::PathBuf::from(env!("CARGO_BIN_EXE_arapuca"));
        let file = std::fs::File::open(&path).unwrap();
        (file, path.to_string_lossy().into_owned())
    }

    fn build_dns_query(domain: &str, qtype: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0x00, 0x01]);
        buf.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in domain.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
        buf.push((qtype >> 8) as u8);
        buf.push(qtype as u8);
        buf.push(0x00);
        buf.push(0x01);
        buf
    }

    /// Start a UDS echo server that copies input back to the client.
    /// Returns the join handle (runs until the client disconnects).
    fn spawn_uds_echo(path: &std::path::Path) -> std::thread::JoinHandle<()> {
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut conn = match stream {
                    Ok(c) => c,
                    Err(_) => break,
                };
                let mut buf = [0u8; 1024];
                loop {
                    let n = match io::Read::read(&mut conn, &mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if conn.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        })
    }

    #[test]
    fn loopback_up_in_namespace() {
        if !netns_available() {
            eprintln!("skipping: unshare --user --net not available");
            return;
        }

        let output = Command::new("unshare")
            .args([
                "--user",
                "--net",
                "--map-current-user",
                "--",
                "cat",
                "/sys/class/net/lo/operstate",
            ])
            .output()
            .expect("unshare failed");

        let state = String::from_utf8_lossy(&output.stdout);
        let state = state.trim();
        assert!(
            state == "down" || state == "unknown",
            "lo should be down/unknown in a fresh netns, got: {state}"
        );
    }

    #[test]
    fn fork_bridge_starts_and_relays() {
        if in_netns() {
            fork_bridge_starts_and_relays_inner();
            return;
        }
        if !netns_root_available() {
            eprintln!("skipping: unshare --user --net --map-root-user not available");
            return;
        }
        reexec_in_netns("linux::fork_bridge_starts_and_relays");
    }

    fn fork_bridge_starts_and_relays_inner() {
        let dir = tempfile::tempdir().unwrap();
        let uds_path = dir.path().join("echo.sock");

        let _echo = spawn_uds_echo(&uds_path);

        let (exec, argv0) = role_exec_fd();
        let port = arapuca::bridge::fork_bridge(0, Some(&uds_path), None, exec.as_raw_fd(), &argv0)
            .unwrap();
        assert!(port > 0, "fork_bridge should return a valid port");

        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client.write_all(b"hello through bridge").unwrap();
        client.shutdown(Shutdown::Write).unwrap();

        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert_eq!(response, b"hello through bridge");
    }

    #[test]
    fn fork_bridge_pdeathsig() {
        if in_netns() {
            fork_bridge_pdeathsig_inner();
            return;
        }
        if !netns_root_available() {
            eprintln!("skipping: unshare --user --net --map-root-user not available");
            return;
        }
        reexec_in_netns("linux::fork_bridge_pdeathsig");
    }

    fn fork_bridge_pdeathsig_inner() {
        let dir = tempfile::tempdir().unwrap();
        let uds_path = dir.path().join("echo.sock");

        let _echo = spawn_uds_echo(&uds_path);

        // Pipe for the child to report the bridge port.
        let mut pipe_fds = [0i32; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let pipe_read = pipe_fds[0];
        let pipe_write = pipe_fds[1];

        let uds_for_child = uds_path.clone();
        let child_pid = unsafe { libc::fork() };
        assert!(child_pid >= 0, "fork failed");

        if child_pid == 0 {
            // Child: call fork_bridge, report port, then sleep.
            unsafe { libc::close(pipe_read) };
            let (exec, argv0) = role_exec_fd();
            let port = match arapuca::bridge::fork_bridge(
                0,
                Some(&uds_for_child),
                None,
                exec.as_raw_fd(),
                &argv0,
            ) {
                Ok(p) => p,
                Err(_) => unsafe { libc::_exit(2) },
            };
            let port_bytes = port.to_ne_bytes();
            let _ = unsafe {
                libc::write(
                    pipe_write,
                    port_bytes.as_ptr() as *const libc::c_void,
                    port_bytes.len(),
                )
            };
            unsafe { libc::close(pipe_write) };
            loop {
                unsafe { libc::pause() };
            }
        }

        // Parent
        unsafe { libc::close(pipe_write) };

        let mut port_buf = [0u8; 2];
        let n = unsafe {
            libc::read(
                pipe_read,
                port_buf.as_mut_ptr() as *mut libc::c_void,
                port_buf.len(),
            )
        };
        unsafe { libc::close(pipe_read) };
        assert_eq!(n, 2, "child should report bridge port");
        let port = u16::from_ne_bytes(port_buf);

        // Verify relay works while child is alive.
        {
            let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
            client.write_all(b"before kill").unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).unwrap();
            assert_eq!(resp, b"before kill");
        }

        // Kill the child (parent of bridge). pdeathsig should
        // deliver SIGKILL to the bridge grandchild.
        unsafe { libc::kill(child_pid, libc::SIGKILL) };
        unsafe { libc::waitpid(child_pid, std::ptr::null_mut(), 0) };

        std::thread::sleep(Duration::from_millis(200));

        // Bridge grandchild should be dead — connection refused.
        let result = TcpStream::connect(("127.0.0.1", port));
        assert!(result.is_err(), "bridge should be dead after parent killed");
    }

    #[test]
    fn fork_bridge_dns_capture() {
        if in_netns() {
            fork_bridge_dns_capture_inner();
            return;
        }
        if !netns_root_available() {
            eprintln!("skipping: unshare --user --net --map-root-user not available");
            return;
        }
        reexec_in_netns("linux::fork_bridge_dns_capture");
    }

    fn fork_bridge_dns_capture_inner() {
        let mut pipe_fds = [0i32; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let pipe_read = pipe_fds[0];
        let pipe_write = pipe_fds[1];

        let (exec, argv0) = role_exec_fd();
        let port =
            arapuca::bridge::fork_bridge(0, None, Some(pipe_write), exec.as_raw_fd(), &argv0)
                .unwrap();
        assert_eq!(port, 0, "DNS-only mode should return port 0");

        unsafe { libc::close(pipe_write) };

        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let query = build_dns_query("evil.example.com", 1);
        sock.send_to(&query, "127.0.0.1:53").unwrap();

        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = sock.recv_from(&mut buf).unwrap();
        assert!(n >= 12, "response too short");
        assert_ne!(buf[2] & 0x80, 0, "QR bit should be set (response)");
        assert_eq!(buf[3] & 0x0F, 3, "RCODE should be NXDOMAIN (3)");

        std::thread::sleep(Duration::from_millis(100));

        let mut data = Vec::new();
        unsafe {
            let flags = libc::fcntl(pipe_read, libc::F_GETFL);
            libc::fcntl(pipe_read, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        loop {
            let mut tmp = [0u8; 1024];
            let n = unsafe { libc::read(pipe_read, tmp.as_mut_ptr().cast(), tmp.len()) };
            if n <= 0 {
                break;
            }
            data.extend_from_slice(&tmp[..n as usize]);
        }
        unsafe { libc::close(pipe_read) };

        let text = String::from_utf8_lossy(&data);
        assert!(
            text.contains("evil.example.com"),
            "audit should contain domain, got: {text}"
        );
        assert!(
            text.contains("\"qtype\":\"A\""),
            "audit should contain qtype, got: {text}"
        );
    }

    #[test]
    fn fork_bridge_dns_with_relay() {
        if in_netns() {
            fork_bridge_dns_with_relay_inner();
            return;
        }
        if !netns_root_available() {
            eprintln!("skipping: unshare --user --net --map-root-user not available");
            return;
        }
        reexec_in_netns("linux::fork_bridge_dns_with_relay");
    }

    fn fork_bridge_dns_with_relay_inner() {
        let dir = tempfile::tempdir().unwrap();
        let uds_path = dir.path().join("echo.sock");
        let _echo = spawn_uds_echo(&uds_path);

        let mut pipe_fds = [0i32; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let pipe_read = pipe_fds[0];
        let pipe_write = pipe_fds[1];

        let (exec, argv0) = role_exec_fd();
        let port = arapuca::bridge::fork_bridge(
            0,
            Some(&uds_path),
            Some(pipe_write),
            exec.as_raw_fd(),
            &argv0,
        )
        .unwrap();
        assert!(port > 0, "relay mode should return a valid port");

        unsafe { libc::close(pipe_write) };

        // Verify TCP relay works.
        {
            let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
            client.write_all(b"relay test").unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).unwrap();
            assert_eq!(resp, b"relay test");
        }

        // Verify DNS capture works alongside relay.
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let query = build_dns_query("test.example.org", 28);
        sock.send_to(&query, "127.0.0.1:53").unwrap();

        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = sock.recv_from(&mut buf).unwrap();
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0F, 3, "RCODE should be NXDOMAIN");

        std::thread::sleep(Duration::from_millis(100));

        let mut data = Vec::new();
        unsafe {
            let flags = libc::fcntl(pipe_read, libc::F_GETFL);
            libc::fcntl(pipe_read, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        loop {
            let mut tmp = [0u8; 1024];
            let n = unsafe { libc::read(pipe_read, tmp.as_mut_ptr().cast(), tmp.len()) };
            if n <= 0 {
                break;
            }
            data.extend_from_slice(&tmp[..n as usize]);
        }
        unsafe { libc::close(pipe_read) };

        let text = String::from_utf8_lossy(&data);
        assert!(
            text.contains("test.example.org"),
            "audit should contain domain, got: {text}"
        );
        assert!(
            text.contains("\"qtype\":\"AAAA\""),
            "audit should contain qtype, got: {text}"
        );
    }
    #[test]
    fn fork_connect_proxy_enforces_the_allowlist_end_to_end() {
        // Library-parity oracle for the exec'd connect proxy: the
        // direct API call (the shape FFI embedders exercise through
        // launch) must produce a speaking, policy-enforcing proxy.
        // The CLI path is covered by the run suite; this call shape
        // had no committed coverage of its own.
        //
        // The oracle pins the three distinguishable policy branches:
        // an allowlist miss answers 403, an allowlist pass whose
        // host does not resolve answers 502 (proving the exec'd role
        // reached the allowlist check and completed a full NSS
        // resolution after its Landlock and seccomp setup), and an
        // allowlist entry that names a loopback endpoint grants
        // exactly that address -- the range filter's one loopback
        // exception -- with a live relay round trip and a 403 for
        // the un-granted port next to it.
        // A real listener on the host's loopback: the granted port
        // echoes, the neighbouring port is dark.
        let granted_port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                listener.set_nonblocking(true).unwrap();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                loop {
                    match listener.accept() {
                        Ok((mut s, _)) => {
                            s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                                .unwrap();
                            let mut buf = [0u8; 64];
                            match s.read(&mut buf) {
                                Ok(n) if n > 0 => {
                                    let _ = s.write_all(&buf[..n]);
                                }
                                _ => {}
                            }
                            return;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(_) => return,
                    }
                    if std::time::Instant::now() >= deadline {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            });
            port
        };
        let ungranted_port = {
            // Bind a second port and drop the listener: nothing
            // listens there, and the 403 must come from the proxy's
            // range filter, not a connection refusal.
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let hosts = vec![
            arapuca::bridge::AllowedHost::new("allowed-nxdomain.invalid".to_string(), 443),
            arapuca::bridge::AllowedHost::new("127.0.0.1".to_string(), granted_port),
        ];
        let (exec, argv0) = role_exec_fd();
        let (sock, pid, pidfd) =
            arapuca::bridge::fork_connect_proxy(&hosts, false, exec.as_raw_fd(), &argv0)
                .expect("fork_connect_proxy");

        // Allowlist miss: 403.
        let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        stream
            .write_all(b"CONNECT denied-nxdomain.invalid:443 HTTP/1.1\r\n\r\n")
            .unwrap();
        let status = read_http_status(&mut stream);
        assert!(
            status.starts_with("HTTP/1.1 403"),
            "allowlist miss must be refused: {status}"
        );

        // Allowlist pass with an unresolvable host: the request
        // clears the allowlist and fails at resolution: 502.
        let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        stream
            .write_all(b"CONNECT allowed-nxdomain.invalid:443 HTTP/1.1\r\n\r\n")
            .unwrap();
        let status = read_http_status(&mut stream);
        assert!(
            status.starts_with("HTTP/1.1 502"),
            "allowlist pass must reach DNS resolution: {status}"
        );

        // Granted loopback endpoint: the range filter carves out
        // exactly the addresses the allowlist names, the tunnel is
        // established, and the relay round-trips through the real
        // host-side listener.
        let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        let connect_req = format!("CONNECT 127.0.0.1:{granted_port} HTTP/1.1\r\n\r\n");
        stream.write_all(connect_req.as_bytes()).unwrap();
        let status = read_http_status(&mut stream);
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "a granted loopback endpoint must tunnel: {status}"
        );
        stream.write_all(b"RELAYOK").unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut relayed = [0u8; 7];
        stream.read_exact(&mut relayed).unwrap();
        assert_eq!(&relayed, b"RELAYOK", "the tunnel must relay");

        // The port next to the grant: same host, no grant -- the
        // range filter keeps rejecting it.
        let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        let connect_req = format!("CONNECT 127.0.0.1:{ungranted_port} HTTP/1.1\r\n\r\n");
        stream.write_all(connect_req.as_bytes()).unwrap();
        let status = read_http_status(&mut stream);
        assert!(
            status.starts_with("HTTP/1.1 403"),
            "an un-granted port on a granted host must stay refused: {status}"
        );

        arapuca::bridge::cleanup_connect_proxy(Some(pid), pidfd, &Some(sock));
    }

    /// The same exec'd proxy under the forward-GET shape: what every
    /// standard HTTP client sends for plain http:// URLs through a
    /// proxy (absolute-URI request line, no tunnel). The allowlist
    /// gate, the range filter and the loopback carve-out must all
    /// answer exactly as they do for CONNECT; origin-form lines
    /// (a client speaking directly at the proxy) get a 400.
    #[test]
    fn fork_connect_proxy_forwards_absolute_gets() {
        let granted_port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                listener.set_nonblocking(true).unwrap();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                loop {
                    match listener.accept() {
                        Ok((mut s, _)) => {
                            s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                                .unwrap();
                            let mut buf = [0u8; 512];
                            if let Ok(n) = s.read(&mut buf) {
                                // Echo the request head back verbatim: the
                                // oracle asserts the proxy forwarded the
                                // absolute-form line unmodified.
                                let _ = s.write_all(&buf[..n]);
                            }
                            return;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(_) => return,
                    }
                    if std::time::Instant::now() >= deadline {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            });
            port
        };
        let hosts = vec![arapuca::bridge::AllowedHost::new(
            "127.0.0.1".to_string(),
            granted_port,
        )];
        let (exec, argv0) = role_exec_fd();
        let (sock, pid, pidfd) =
            arapuca::bridge::fork_connect_proxy(&hosts, false, exec.as_raw_fd(), &argv0)
                .expect("fork_connect_proxy");

        // Forward-GET to the granted port: the request line is
        // forwarded as received and the response relays back.
        let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        let request = format!(
            "GET http://127.0.0.1:{granted_port}/marker HTTP/1.1\r\n\
             Host: 127.0.0.1:{granted_port}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut echoed = Vec::new();
        let mut buf = [0u8; 512];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => echoed.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("read forward-GET response: {e}"),
            }
            if echoed.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&echoed);
        assert!(
            text.starts_with(&format!(
                "GET http://127.0.0.1:{granted_port}/marker HTTP/1.1"
            )),
            "the forwarded line must arrive unmodified, got: {text}"
        );

        // Forward-GET to the un-granted port next to it: 403.
        let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        let request = format!(
            "GET http://127.0.0.1:{}/marker HTTP/1.1\r\n\r\n",
            granted_port.wrapping_add(1)
        );
        stream.write_all(request.as_bytes()).unwrap();
        let status = read_http_status(&mut stream);
        assert!(
            status.starts_with("HTTP/1.1 403"),
            "an un-granted forward target must be refused: {status}"
        );

        // Origin-form line: the client is speaking directly at the
        // proxy, not proxying -- 400, not a relay.
        let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        stream
            .write_all(b"GET /marker HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let status = read_http_status(&mut stream);
        assert!(
            status.starts_with("HTTP/1.1 400"),
            "an origin-form line must be rejected: {status}"
        );

        // https:// must never forward: the client has to CONNECT.
        let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        stream
            .write_all(b"GET https://127.0.0.1/ HTTP/1.1\r\n\r\n")
            .unwrap();
        let status = read_http_status(&mut stream);
        assert!(
            status.starts_with("HTTP/1.1 400"),
            "an https forward target must be rejected: {status}"
        );

        arapuca::bridge::cleanup_connect_proxy(Some(pid), pidfd, &Some(sock));
    }

    /// A request line past the reader's bound must get a status, not
    /// a silent EOF: clients debugging a refused fetch need to see
    /// the proxy answered, and a dropped connection is exactly the
    /// nothing-failed-loud shape the forward path set out to remove.
    #[test]
    fn fork_connect_proxy_answers_oversized_lines() {
        let hosts = vec![arapuca::bridge::AllowedHost::new(
            "allowed-nxdomain.invalid".to_string(),
            443,
        )];
        let (exec, argv0) = role_exec_fd();
        let (sock, pid, pidfd) =
            arapuca::bridge::fork_connect_proxy(&hosts, false, exec.as_raw_fd(), &argv0)
                .expect("fork_connect_proxy");

        // Past the line bound with no terminator: the reader stops
        // at the ceiling and the proxy must answer 400.
        let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        let oversized = vec![b'x'; 64 * 1024];
        stream.write_all(&oversized).unwrap();
        let status = read_http_status(&mut stream);
        assert!(
            status.starts_with("HTTP/1.1 400"),
            "an oversized line must get a status, got: {status}"
        );

        arapuca::bridge::cleanup_connect_proxy(Some(pid), pidfd, &Some(sock));
    }

    /// Read the status line of an HTTP response from the proxy (the
    /// first line, without the trailing CRLF).
    fn read_http_status(stream: &mut std::os::unix::net::UnixStream) -> String {
        let mut buf = [0u8; 256];
        let mut header = Vec::new();
        loop {
            let n = stream.read(&mut buf).expect("read proxy response");
            header.extend_from_slice(&buf[..n]);
            if header.windows(4).any(|w| w == b"\r\n\r\n") || n == 0 {
                break;
            }
        }
        let text = String::from_utf8_lossy(&header);
        text.lines()
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_string()
    }
}
