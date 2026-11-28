use anyhow::{bail, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
#[value(rename_all = "kebab-case")]
pub enum AssetCategory {
    Router,
    NetworkAppliance,
    Server,
    LinuxMachine,
    WindowsMachine,
    CctvSystem,
    IpCamera,
    Printer,
    IndustrialEquipment,
    Atm,
    IotDevice,
    WebApplication,
    Database,
    NetworkService,
}

impl AssetCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Router => "router",
            Self::NetworkAppliance => "network-appliance",
            Self::Server => "server",
            Self::LinuxMachine => "linux-machine",
            Self::WindowsMachine => "windows-machine",
            Self::CctvSystem => "cctv-system",
            Self::IpCamera => "ip-camera",
            Self::Printer => "printer",
            Self::IndustrialEquipment => "industrial-equipment",
            Self::Atm => "atm",
            Self::IotDevice => "iot-device",
            Self::WebApplication => "web-application",
            Self::Database => "database",
            Self::NetworkService => "network-service",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
#[value(rename_all = "kebab-case")]
pub enum IdentificationConfidence {
    /// An operator's documented identification assertion; not independently verified.
    OperatorConfirmed,
    Inferred,
    Unknown,
}

impl IdentificationConfidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OperatorConfirmed => "operator-confirmed",
            Self::Inferred => "inferred",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
#[value(rename_all = "kebab-case")]
pub enum AuthorizationBasis {
    Owned,
    ExplicitAuthorization,
}

impl AuthorizationBasis {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owned => "owned",
            Self::ExplicitAuthorization => "explicit-authorization",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TargetKind {
    IpAddress,
    DnsName,
}

impl TargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IpAddress => "ip-address",
            Self::DnsName => "dns-name",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalTarget {
    value: String,
    kind: TargetKind,
}

impl CanonicalTarget {
    pub fn value(&self) -> &str {
        &self.value
    }

    pub const fn kind(&self) -> TargetKind {
        self.kind
    }
}

/// Canonicalize one exact IP address or ASCII DNS name without resolving it.
/// CIDRs, wildcards, URLs, ports, and target ranges are intentionally rejected.
pub fn canonicalize_target(input: &str) -> Result<CanonicalTarget> {
    let input = input.trim();
    if input.is_empty() {
        bail!("asset target must not be empty");
    }
    if let Ok(address) = input.parse::<IpAddr>() {
        return Ok(CanonicalTarget {
            value: address.to_string(),
            kind: TargetKind::IpAddress,
        });
    }
    if !input.is_ascii() {
        bail!("DNS asset targets must be ASCII; provide an IDNA/punycode name explicitly");
    }
    if input.chars().any(|character| {
        character.is_whitespace() || matches!(character, '/' | '\\' | '?' | '#' | '@' | ':' | '*')
    }) {
        bail!("asset target must be one exact IP address or DNS name, not a URL, range, wildcard, or host:port");
    }

    let without_root_dot = input.strip_suffix('.').unwrap_or(input);
    let normalized = without_root_dot.to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 253 {
        bail!("DNS asset target must contain 1 to 253 ASCII characters");
    }
    if normalized
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        bail!("malformed numeric IP address is not a valid DNS target");
    }

    for label in normalized.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("DNS labels must contain 1 to 63 ASCII characters");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            bail!("DNS labels may contain only ASCII letters, digits, or interior hyphens");
        }
    }

    Ok(CanonicalTarget {
        value: normalized,
        kind: TargetKind::DnsName,
    })
}

/// Parse an RFC 3339 expiry, require it to be in the future, and normalize to UTC.
pub fn normalize_future_expiry(input: &str) -> Result<String> {
    let timestamp = DateTime::parse_from_rfc3339(input)
        .context("authorization expiry must be an RFC 3339 timestamp with a timezone")?
        .with_timezone(&Utc);
    if timestamp <= Utc::now() {
        bail!("authorization expiry must be in the future");
    }
    Ok(timestamp.to_rfc3339_opts(SecondsFormat::Millis, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_exact_ipv4_ipv6_and_dns_names_without_resolving_them() {
        let ipv4 = canonicalize_target(" 192.0.2.1 ").unwrap();
        assert_eq!(ipv4.value, "192.0.2.1");
        assert_eq!(ipv4.kind, TargetKind::IpAddress);

        let ipv6 = canonicalize_target("2001:0db8:0:0::1").unwrap();
        assert_eq!(ipv6.value, "2001:db8::1");
        assert_eq!(ipv6.kind, TargetKind::IpAddress);

        let dns = canonicalize_target("Router.Example.COM.").unwrap();
        assert_eq!(dns.value, "router.example.com");
        assert_eq!(dns.kind, TargetKind::DnsName);
    }

    #[test]
    fn rejects_non_exact_or_non_dns_target_forms() {
        for invalid in [
            "",
            "https://example.com",
            "example.com:443",
            "example.com/path",
            "example.com?x=1",
            "example.com#fragment",
            "*.example.com",
            "192.0.2.0/24",
            "192.0.2.999",
            "2001:db8::zz",
            "a..example.com",
            "-invalid.example",
            "invalid-.example",
            "café.example",
        ] {
            assert!(
                canonicalize_target(invalid).is_err(),
                "accepted {invalid:?}"
            );
        }
    }

    #[test]
    fn validates_and_normalizes_future_rfc3339_expiry() {
        assert_eq!(
            normalize_future_expiry("2030-01-01T01:00:00+01:00").unwrap(),
            "2030-01-01T00:00:00.000Z"
        );
        assert!(normalize_future_expiry("not-a-date").is_err());
        assert!(normalize_future_expiry("2020-01-01T00:00:00Z").is_err());
    }
}
