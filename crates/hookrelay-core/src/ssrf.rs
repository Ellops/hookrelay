//! SSRF protection for outbound webhook target URLs.
//!
//! Blocks non-HTTP(S) schemes, embedded credentials, loopback, private RFC1918,
//! link-local/cloud metadata (`169.254.169.254`), unspecified, and multicast literals.
//!
//! Registration only sees the name, and a public name can still resolve to a private
//! address. The dispatcher therefore checks every resolved address again with
//! [`is_blocked_ip`] before it connects.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;
use url::{Host, Url};

/// Validation failure returned for unsafe outbound webhook URLs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UrlGuardError {
    /// Failed to parse the URL string.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    /// Scheme is not `http` or `https`.
    #[error("disallowed URL scheme `{0}`; expected http or https")]
    DisallowedScheme(String),
    /// URL embeds username/password credentials.
    #[error("embedded URL credentials are not allowed")]
    CredentialsNotAllowed,
    /// URL lacks a host component.
    #[error("URL must contain a host")]
    MissingHost,
    /// Host resolves directly to a restricted IP range or metadata hostname.
    #[error("target host `{0}` is blocked by SSRF policy")]
    BlockedHost(String),
}

/// Validates a webhook target URL against SSRF policy.
///
/// Set `allow_private_targets = true` only in local development or automated loopback tests.
///
/// # Errors
/// Returns [`UrlGuardError`] when the URL violates the guard rules.
pub fn validate_target_url(raw: &str, allow_private_targets: bool) -> Result<Url, UrlGuardError> {
    let url = Url::parse(raw).map_err(|e| UrlGuardError::InvalidUrl(e.to_string()))?;
    match url.scheme() {
        "http" | "https" => {}
        other => return Err(UrlGuardError::DisallowedScheme(other.to_string())),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UrlGuardError::CredentialsNotAllowed);
    }
    let host = url.host().ok_or(UrlGuardError::MissingHost)?;
    if !allow_private_targets {
        match host {
            Host::Domain(domain) => {
                // `localhost.` and `localhost` are the same name to DNS.
                let lower = domain
                    .strip_suffix('.')
                    .unwrap_or(domain)
                    .to_ascii_lowercase();
                #[allow(clippy::case_sensitive_file_extension_comparisons)]
                if lower == "localhost"
                    || lower.ends_with(".localhost")
                    || lower.ends_with(".local")
                    || lower.ends_with(".internal")
                    || lower == "metadata.google.internal"
                {
                    return Err(UrlGuardError::BlockedHost(domain.to_string()));
                }
            }
            Host::Ipv4(ip) => {
                if is_blocked_ip(IpAddr::V4(ip)) {
                    return Err(UrlGuardError::BlockedHost(ip.to_string()));
                }
            }
            Host::Ipv6(ip) => {
                if is_blocked_ip(IpAddr::V6(ip)) {
                    return Err(UrlGuardError::BlockedHost(ip.to_string()));
                }
            }
        }
    }
    Ok(url)
}

/// Returns `true` when `ip` belongs to a loopback, private, link-local, metadata,
/// unspecified, multicast, or IPv4-mapped restricted range.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

const fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_documentation()
        // CGNAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // Reserved 0.0.0.0/8
        || o[0] == 0
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }
    let s = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique local fc00::/7
        || (s[0] & 0xFE00) == 0xFC00
        // Link-local fe80::/10
        || (s[0] & 0xFFC0) == 0xFE80
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_metadata_loopback_private_and_schemes() {
        let blocked = [
            "http://127.0.0.1:8080/hook",
            "http://localhost/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/hook",
            "http://172.16.5.4/hook",
            "http://192.168.1.10/hook",
            "http://[::1]:8000/hook",
            "http://[::ffff:127.0.0.1]/hook",
            "http://[fe80::1]/hook",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://localhost./hook",
            "http://LOCALHOST./hook",
            "http://api.localhost./hook",
            "http://printer.local./hook",
            "http://db.internal./hook",
            "http://metadata.google.internal./computeMetadata/v1/",
            "file:///etc/passwd",
            "https://user:pass@example.com/hook",
        ];
        for url in blocked {
            assert!(
                validate_target_url(url, false).is_err(),
                "expected {url} to be blocked"
            );
        }

        assert!(validate_target_url("https://example.com/webhooks/hookrelay", false).is_ok());
        assert!(validate_target_url("http://127.0.0.1:9999/test", true).is_ok());
    }
}
