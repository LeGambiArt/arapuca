//! Parse the launcher's proxy environment for the loopback-egress
//! trust grant.
//!
//! The baseline network shape denies host-local connect destinations
//! (macOS: a Seatbelt deny after the TCP allow; Linux: the unotify
//! connect broker). `--allow-proxy-env` exists so a payload can reach
//! the network through the caller's proxy, and the common local proxy
//! lives on loopback — so the caller's proxy endpoints are an explicit
//! trust grant carved back out of that deny.
//!
//! Only `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` (upper and lowercase)
//! are carved. `NO_PROXY` lists hosts that bypass the proxy; those
//! are direct connections and stay under the loopback deny.
//!
//! Only IP literals and `localhost` produce endpoints. A proxy named
//! by DNS is either remote (never blocked by the loopback deny, so it
//! needs no carve-out) or a local service under a name the caller can
//! spell as an IP literal; resolving names at launch time would grant
//! whatever the resolver said that instant. Credentials in the URL
//! are stripped during parsing and never leave this module.

use std::net::IpAddr;

/// Proxy variables the carve-out reads. NO_PROXY is deliberately
/// absent: its entries bypass the proxy, so they are direct
/// connections and stay denied like any other loopback destination.
pub const PROXY_ENV_KEYS: [&str; 6] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// Default port for a URL without an explicit one, by scheme.
fn default_port(scheme: &str) -> u16 {
    match scheme.to_ascii_lowercase().as_str() {
        "https" => 443,
        "socks" | "socks4" | "socks4a" | "socks5" | "socks5h" => 1080,
        // Unknown or absent scheme: curl treats a bare host[:port] as
        // an http proxy.
        _ => 80,
    }
}

/// Parse a proxy URL into (scheme, host, port). Returns `None` for
/// values too malformed to identify an authority.
pub fn parse_proxy_url(value: &str) -> Option<(String, String, u16)> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let (scheme, rest) = match value.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        // No scheme: the whole value is the authority.
        None => (String::new(), value),
    };
    // Cut path, query, and fragment.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // Strip userinfo (credentials) — everything up to the last '@'.
    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if hostport.is_empty() {
        return None;
    }

    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        // Bracketed IPv6 literal: [::1]:8118 or [::1]. A trailing
        // ":port" must parse cleanly or the whole value is rejected —
        // falling back to the scheme default would grant a port the
        // caller never spelled.
        let (h, tail) = stripped.split_once(']')?;
        if tail.is_empty() {
            (h.to_string(), None)
        } else {
            let p = tail.strip_prefix(':')?;
            (h.to_string(), Some(p.parse::<u16>().ok()?))
        }
    } else if hostport.matches(':').count() == 1 {
        // Exactly one colon: host:port (a bare IPv6 literal has
        // multiple colons and no port).
        match hostport.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => match p.parse::<u16>() {
                Ok(port) => (h.to_string(), Some(port)),
                Err(_) => (hostport.to_string(), None),
            },
            _ => (hostport.to_string(), None),
        }
    } else {
        (hostport.to_string(), None)
    };
    if host.is_empty() {
        return None;
    }
    Some((
        scheme.clone(),
        host,
        port.unwrap_or_else(|| default_port(&scheme)),
    ))
}

/// Whether `ip` is a loopback destination: 127.0.0.0/8, ::1, and the
/// IPv4-mapped forms of both (a connect target written as
/// `::ffff:127.0.0.1` reaches the same services as `127.0.0.1`).
/// The whole `0.0.0.0/8` block counts as well: the kernel delivers
/// a connect aimed at the unspecified address to loopback (the local
/// route), and the rest of the block has no legitimate connect
/// target, so treating any of it as non-loopback reopens loopback
/// services to a payload that spells its destination that way.
pub fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.octets()[0] == 0,
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback() || mapped.octets()[0] == 0)
        }
    }
}

/// Resolve a parsed proxy host to endpoint addresses.
///
/// IP literals pass through (an IPv4-mapped IPv6 literal is
/// normalized to its IPv4 form — the carve-out is compared against
/// connect destinations, and the same service is reachable both
/// ways). `localhost` expands to both loopback families. Any other
/// name yields nothing: a remote proxy is never blocked by the
/// loopback deny, and a local one can be named by its address.
pub fn endpoint_ips(host: &str) -> Vec<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(mapped) => vec![IpAddr::V4(mapped)],
                None => vec![ip],
            },
            IpAddr::V4(_) => vec![ip],
        };
    }
    if host.eq_ignore_ascii_case("localhost") {
        return vec![
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ];
    }
    Vec::new()
}

/// Read the launcher's proxy variables and produce the carve-out
/// endpoint set: deduplicated `(ip, port)` pairs.
pub fn endpoints_from_env() -> Vec<(IpAddr, u16)> {
    let mut out: Vec<(IpAddr, u16)> = Vec::new();
    for key in PROXY_ENV_KEYS {
        let Ok(value) = std::env::var(key) else {
            continue;
        };
        let Some((_, host, port)) = parse_proxy_url(&value) else {
            continue;
        };
        for ip in endpoint_ips(&host) {
            let endpoint = (ip, port);
            if !out.contains(&endpoint) {
                out.push(endpoint);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(o: &[u8; 4]) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(o[0], o[1], o[2], o[3]))
    }

    #[test]
    fn parses_scheme_host_port() {
        let (s, h, p) = parse_proxy_url("http://127.0.0.1:8118").unwrap();
        assert_eq!((s.as_str(), h.as_str(), p), ("http", "127.0.0.1", 8118));
        let (s, _, p) = parse_proxy_url("https://proxy.example").unwrap();
        assert_eq!((s.as_str(), p), ("https", 443));
        let (s, _, p) = parse_proxy_url("socks5h://10.0.0.1").unwrap();
        assert_eq!((s.as_str(), p), ("socks5h", 1080));
        let (_, h, p) = parse_proxy_url("127.0.0.1:8118").unwrap();
        assert_eq!((h.as_str(), p), ("127.0.0.1", 8118));
    }

    #[test]
    fn strips_credentials_and_paths() {
        let (_, h, p) = parse_proxy_url("http://user:secret@127.0.0.1:8118/ignored").unwrap();
        assert_eq!((h.as_str(), p), ("127.0.0.1", 8118));
        let (_, h, _) = parse_proxy_url("http://scorreia@localhost:8080").unwrap();
        assert_eq!(h, "localhost");
    }

    #[test]
    fn parses_bracketed_v6() {
        let (_, h, p) = parse_proxy_url("http://[::1]:8118").unwrap();
        assert_eq!((h.as_str(), p), ("::1", 8118));
        let (_, h, p) = parse_proxy_url("http://[::1]").unwrap();
        assert_eq!((h.as_str(), p), ("::1", 80));
        // Bare v6 literal without brackets: no port, http default.
        let (_, h, p) = parse_proxy_url("http://::1").unwrap();
        assert_eq!((h.as_str(), p), ("::1", 80));
    }

    #[test]
    fn malformed_bracketed_ports_reject_the_value() {
        // A malformed port must not silently grant the scheme
        // default — the caller never spelled that port.
        assert!(parse_proxy_url("http://[::1]:8118x").is_none());
        assert!(parse_proxy_url("http://[::1]:garbage").is_none());
        assert!(parse_proxy_url("http://[::1]:99999").is_none());
        assert!(parse_proxy_url("http://[::1]junk").is_none());
    }

    #[test]
    fn rejects_malformed() {
        assert!(parse_proxy_url("").is_none());
        assert!(parse_proxy_url("http://").is_none());
        assert!(parse_proxy_url("http://user@").is_none());
        assert!(parse_proxy_url("http://[::1").is_none());
    }

    #[test]
    fn localhost_expands_both_families() {
        let mut ips = endpoint_ips("localhost");
        ips.sort();
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            ]
        );
        assert_eq!(endpoint_ips("proxy.example"), Vec::<IpAddr>::new());
        assert_eq!(
            endpoint_ips("127.0.0.5"),
            vec![IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 5))]
        );
    }

    #[test]
    fn v4_mapped_normalizes_to_v4() {
        let ips = endpoint_ips("::ffff:127.0.0.1");
        assert_eq!(ips, vec![v4(&[127, 0, 0, 1])]);
        // A v4-mapped non-loopback address keeps its v4 form.
        let ips = endpoint_ips("::ffff:10.1.2.3");
        assert_eq!(ips, vec![v4(&[10, 1, 2, 3])]);
    }

    #[test]
    fn loopback_detection() {
        assert!(is_loopback(v4(&[127, 0, 0, 1])));
        assert!(is_loopback(v4(&[127, 255, 0, 5])));
        assert!(!is_loopback(v4(&[128, 0, 0, 1])));
        assert!(is_loopback("::1".parse().unwrap()));
        assert!(is_loopback("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_loopback("::ffff:10.0.0.1".parse().unwrap()));
        assert!(!is_loopback("fe80::1".parse().unwrap()));
        // The unspecified address and the rest of 0/8: the kernel
        // delivers connects to them on loopback, so the deny must
        // cover them.
        assert!(is_loopback(v4(&[0, 0, 0, 0])));
        assert!(is_loopback(v4(&[0, 0, 0, 5])));
        assert!(is_loopback("::".parse().unwrap()));
        assert!(is_loopback("::ffff:0.0.0.0".parse().unwrap()));
    }
}
