//! SSRF protection for download URLs and discovery redirects.
//!
//! Validates that URLs target public networks only, blocking private and internal
//! IPs, cloud metadata endpoints, and hostnames that resolve to internal addresses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

use crate::error::{Error, Result};

/// Hostnames that are always refused, even with `allow_private_ips`.
const BLOCKED_HOSTNAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    // GCP metadata service
    "metadata.google.internal",
    // Kubernetes in-cluster service discovery
    "kubernetes.default.svc",
];

/// Whether `addr` is not a global unicast address: private, loopback, link-local,
/// CGNAT, documentation, benchmarking, reserved, unspecified, broadcast or multicast.
#[must_use]
pub(crate) fn is_internal_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => is_internal_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_internal_v4(v4),
            None => is_internal_v6(v6),
        },
    }
}

fn is_internal_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0 // "this network"
        || (a == 100 && (b & 0xc0) == 64) // 100.64.0.0/10 CGNAT (RFC 6598)
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
        || (a == 198 && (b & 0xfe) == 18) // 198.18.0.0/15 benchmarking
        || a >= 240 // 240.0.0.0/4 reserved
}

fn is_internal_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (first & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (first & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (first & 0xffc0) == 0xfec0 // fec0::/10 site-local (deprecated)
        || (first == 0x2001 && ip.segments()[1] == 0x0db8) // 2001:db8::/32 documentation
        || ip.segments()[..6] == [0, 0, 0, 0, 0, 0] // IPv4-compatible / reserved ::/96
}

/// Reject URLs that use a non-HTTP scheme or target internal networks.
///
/// Scheme, hostname presence and the blocked-hostname list are always enforced.
/// With `allow_private_ips` the IP-based checks (literal and resolved) are skipped.
///
/// DNS is resolved here and again by the HTTP client when it connects, so a DNS
/// rebinding attack can still slip between the two; this check raises the bar but
/// does not pin the connection to the checked address.
pub(crate) async fn validate_download_url(url: &Url, allow_private_ips: bool) -> Result<()> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Error::validation(format!(
            "URL must use http or https scheme, got {:?}",
            url.scheme()
        )));
    }
    let host = url
        .host()
        .ok_or_else(|| Error::validation(format!("URL must include a hostname: {url}")))?;

    match host {
        Host::Domain(domain) => {
            let name = domain.trim_end_matches('.').to_ascii_lowercase();
            if BLOCKED_HOSTNAMES.contains(&name.as_str()) {
                return Err(Error::validation(format!(
                    "URL must not target internal hosts: {name:?}"
                )));
            }
            if allow_private_ips {
                return Ok(());
            }
            let port = url.port_or_known_default().unwrap_or(443);
            let addrs = tokio::net::lookup_host((name.as_str(), port))
                .await
                .map_err(|e| Error::validation(format!("DNS resolution failed for {name:?} during SSRF check: {e}")))?;
            for addr in addrs {
                if is_internal_ip(addr.ip()) {
                    return Err(Error::validation(format!(
                        "URL hostname {name:?} resolves to private/internal IP: {}",
                        addr.ip()
                    )));
                }
            }
            Ok(())
        }
        Host::Ipv4(ip) => check_literal(IpAddr::V4(ip), allow_private_ips),
        Host::Ipv6(ip) => check_literal(IpAddr::V6(ip), allow_private_ips),
    }
}

fn check_literal(ip: IpAddr, allow_private_ips: bool) -> Result<()> {
    if !allow_private_ips && is_internal_ip(ip) {
        return Err(Error::validation(format!(
            "URL must not target private/internal IP: {ip}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn internal_addresses() {
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_internal_ip(ip(s)), "{s} should be internal");
        }
    }

    #[test]
    fn public_addresses() {
        for s in [
            "8.8.8.8",
            "1.1.1.1",
            "100.63.255.255",
            "100.128.0.0",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_internal_ip(ip(s)), "{s} should be public");
        }
    }

    #[tokio::test]
    async fn rejects_bad_schemes_and_hosts() {
        for u in [
            "ftp://example.com/x",
            "file:///etc/passwd",
            "http://localhost/x",
            "http://LOCALHOST./x",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://127.0.0.1/x",
            "http://[::1]/x",
            "http://169.254.169.254/latest/meta-data/",
        ] {
            let url = Url::parse(u).unwrap();
            assert!(
                validate_download_url(&url, false).await.is_err(),
                "{u} should be rejected"
            );
        }
    }

    #[tokio::test]
    async fn allow_private_ips_still_blocks_metadata_hosts() {
        let ok = Url::parse("http://127.0.0.1:8080/x").unwrap();
        assert!(validate_download_url(&ok, true).await.is_ok());
        let blocked = Url::parse("http://metadata.google.internal/").unwrap();
        assert!(validate_download_url(&blocked, true).await.is_err());
    }

    #[tokio::test]
    async fn public_ip_literal_is_allowed() {
        let url = Url::parse("https://8.8.8.8/x").unwrap();
        assert!(validate_download_url(&url, false).await.is_ok());
    }
}
