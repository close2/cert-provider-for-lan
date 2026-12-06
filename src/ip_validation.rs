use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IpValidationError {
    #[error("only private RFC 1918 IPv4 (or RFC 4193 ULA IPv6) addresses are allowed")]
    NotPrivateLanIp,
}

/// Validates that an IP address belongs to a private local network:
/// - IPv4: RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), plus optionally CGNAT (`100.64.0.0/10`)
/// - IPv6: RFC 4193 ULA (`fc00::/7`, typically `fd00::/8`), rejecting loopback, link-local, multicast, and public IPs.
pub fn validate_lan_ip(ip: IpAddr, allow_cgnat: bool) -> Result<(), IpValidationError> {
    match ip {
        IpAddr::V4(v4) => validate_v4(v4, allow_cgnat),
        IpAddr::V6(v6) => validate_v6(v6, allow_cgnat),
    }
}

fn validate_v4(ip: Ipv4Addr, allow_cgnat: bool) -> Result<(), IpValidationError> {
    if ip.is_private() {
        return Ok(());
    }
    if allow_cgnat {
        let octets = ip.octets();
        if octets[0] == 100 && (octets[1] & 0xc0) == 64 {
            return Ok(());
        }
    }
    Err(IpValidationError::NotPrivateLanIp)
}

fn validate_v6(ip: Ipv6Addr, allow_cgnat: bool) -> Result<(), IpValidationError> {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return validate_v4(mapped, allow_cgnat);
    }
    let segments = ip.segments();
    // RFC 4193 Unique Local Addresses: fc00::/7 (first 7 bits == 1111_110)
    if (segments[0] & 0xfe00) == 0xfc00 {
        return Ok(());
    }
    Err(IpValidationError::NotPrivateLanIp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_rfc1918_and_ula() {
        for addr in [
            "10.0.0.1",
            "172.16.5.4",
            "172.31.255.254",
            "192.168.1.50",
            "fd12:3456:789a::1",
            "fc00::1",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(validate_lan_ip(ip, false).is_ok(), "failed for {addr}");
        }
    }

    #[test]
    fn rejects_public_loopback_link_local() {
        for addr in [
            "8.8.8.8",
            "1.1.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.32.0.1",
            "100.64.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(validate_lan_ip(ip, false).is_err(), "should reject {addr}");
        }
    }

    #[test]
    fn cgnat_respects_flag() {
        let ip: IpAddr = "100.64.1.10".parse().unwrap();
        assert!(validate_lan_ip(ip, false).is_err());
        assert!(validate_lan_ip(ip, true).is_ok());
    }
}
