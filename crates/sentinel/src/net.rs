//! Small address helpers for bind-safety checks (config validation).

use std::net::{IpAddr, Ipv4Addr};

/// Parses a bind host: an IP literal, or `localhost` as `127.0.0.1`.
/// Anything else (a DNS name) is `None`.
#[must_use]
pub fn parse_host(host: &str) -> Option<IpAddr> {
    if host == "localhost" {
        return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    host.parse::<IpAddr>().ok()
}

/// True for an address in the CGNAT range `100.64.0.0/10`, the range
/// Tailscale assigns.
#[must_use]
pub fn is_tailscale(ip: IpAddr) -> bool {
    // `Ipv4Addr::is_shared` covers this but is still nightly-gated.
    matches!(ip, IpAddr::V4(v4) if {
        let [o1, o2, ..] = v4.octets();
        o1 == 100 && (64..=127).contains(&o2)
    })
}

/// True for hosts where plaintext is acceptable: loopback, `localhost`,
/// or a Tailscale (`WireGuard`) address. `host` may carry a port.
#[must_use]
pub fn is_loopback_or_tailscale(host: &str) -> bool {
    let bare = if let Ok(addr) = host.parse::<std::net::SocketAddr>() {
        addr.ip().to_string()
    } else if let Some((h, port)) = host.rsplit_once(':')
        && port.chars().all(|c| c.is_ascii_digit())
        && !h.contains(':')
    {
        h.to_string()
    } else {
        host.to_string()
    };
    parse_host(&bare).is_some_and(|ip| ip.is_loopback() || is_tailscale(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailscale_range() {
        assert!(is_tailscale("100.64.0.1".parse().unwrap()));
        assert!(is_tailscale("100.127.255.254".parse().unwrap()));
        assert!(!is_tailscale("100.63.0.1".parse().unwrap()));
        assert!(!is_tailscale("100.128.0.1".parse().unwrap()));
        assert!(!is_tailscale("::1".parse().unwrap()));
    }

    #[test]
    fn loopback_or_tailscale_hosts() {
        assert!(is_loopback_or_tailscale("localhost"));
        assert!(is_loopback_or_tailscale("127.0.0.1:50051"));
        assert!(is_loopback_or_tailscale("[::1]:50051"));
        assert!(is_loopback_or_tailscale("100.100.1.2:50051"));
        assert!(!is_loopback_or_tailscale("203.0.113.9:50051"));
        assert!(!is_loopback_or_tailscale("hub.example.com:443"));
    }
}
