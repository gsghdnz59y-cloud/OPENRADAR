use anyhow::{bail, Context, Result};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedRecord {
    pub registry: String,
    pub country: String,
    pub resource_type: String,
    pub start_ip: String,
    pub end_ip: String,
    pub ip_version: u8,
    pub start_num: String,
    pub end_num: String,
    pub prefix_len: Option<u8>,
    pub status: String,
    pub allocation_date: String,
}

pub fn numeric_ip(ip: IpAddr) -> (u8, String) {
    let (version, number) = match ip {
        IpAddr::V4(value) => (4, u32::from(value) as u128),
        IpAddr::V6(value) => (6, u128::from(value)),
    };
    (version, format!("{number:039}"))
}

pub fn parse_ip_network(input: &str) -> Result<(String, String, u8, u8, String, String)> {
    if let Ok(network) = input.parse::<IpNet>() {
        return match network {
            IpNet::V4(net) => Ok(net_parts_v4(net)),
            IpNet::V6(net) => Ok(net_parts_v6(net)),
        };
    }
    let ip: IpAddr = input
        .parse()
        .with_context(|| format!("invalid IP or CIDR: {input}"))?;
    let (version, number) = numeric_ip(ip);
    Ok((
        ip.to_string(),
        ip.to_string(),
        version,
        if version == 4 { 32 } else { 128 },
        number.clone(),
        number,
    ))
}

fn net_parts_v4(net: Ipv4Net) -> (String, String, u8, u8, String, String) {
    let first = IpAddr::V4(net.network());
    let last = IpAddr::V4(net.broadcast());
    let (version, start) = numeric_ip(first);
    let (_, end) = numeric_ip(last);
    (
        first.to_string(),
        last.to_string(),
        version,
        net.prefix_len(),
        start,
        end,
    )
}

fn net_parts_v6(net: Ipv6Net) -> (String, String, u8, u8, String, String) {
    let first = IpAddr::V6(net.network());
    let last = IpAddr::V6(net.broadcast());
    let (version, start) = numeric_ip(first);
    let (_, end) = numeric_ip(last);
    (
        first.to_string(),
        last.to_string(),
        version,
        net.prefix_len(),
        start,
        end,
    )
}

/// Parse one line of the RIR delegated extended format. Non-IP resource types are ignored.
pub fn parse_delegated_line(
    line: &str,
    country_filter: Option<&str>,
) -> Result<Option<DelegatedRecord>> {
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let fields: Vec<&str> = line.split('|').collect();
    if fields.len() < 7 {
        bail!(
            "delegated record has {} fields; expected at least 7",
            fields.len()
        );
    }
    let (registry, country, resource_type, start, value, date, status) = (
        fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6],
    );
    if !matches!(resource_type, "ipv4" | "ipv6") {
        return Ok(None);
    }
    if country_filter.is_some_and(|want| !country.eq_ignore_ascii_case(want)) {
        return Ok(None);
    }

    let (start_ip, end_ip, version, prefix_len, start_num, end_num) = if resource_type == "ipv6" {
        let prefix: u8 = value.parse().context("invalid IPv6 prefix length")?;
        if prefix > 128 {
            bail!("IPv6 prefix length is greater than 128");
        }
        let net: Ipv6Net = format!("{start}/{prefix}")
            .parse()
            .context("invalid IPv6 RIR allocation")?;
        let (start_ip, end_ip, version, prefix_len, start_num, end_num) = net_parts_v6(net);
        (
            start_ip,
            end_ip,
            version,
            Some(prefix_len),
            start_num,
            end_num,
        )
    } else {
        let first: IpAddr = start.parse().context("invalid IPv4 allocation start")?;
        if !first.is_ipv4() {
            bail!("IPv4 record does not contain an IPv4 address");
        }
        let count: u128 = value.parse().context("invalid IPv4 allocation size")?;
        if count == 0 || count > (u32::MAX as u128 + 1) {
            bail!("invalid IPv4 allocation size");
        }
        let first_num = u32::from(match first {
            IpAddr::V4(v) => v,
            _ => unreachable!(),
        }) as u128;
        let last_num = first_num
            .checked_add(count - 1)
            .context("IPv4 allocation overflows address space")?;
        if last_num > u32::MAX as u128 {
            bail!("IPv4 allocation overflows address space");
        }
        let first_ip = IpAddr::V4((first_num as u32).into());
        let last_ip = IpAddr::V4((last_num as u32).into());
        let prefix = if count.is_power_of_two() && first_num % count == 0 {
            Some(32 - count.trailing_zeros() as u8)
        } else {
            None
        };
        let (version, first_text) = numeric_ip(first_ip);
        let (_, last_text) = numeric_ip(last_ip);
        (
            first_ip.to_string(),
            last_ip.to_string(),
            version,
            prefix,
            first_text,
            last_text,
        )
    };
    Ok(Some(DelegatedRecord {
        registry: registry.to_ascii_lowercase(),
        country: country.to_ascii_uppercase(),
        resource_type: resource_type.to_string(),
        start_ip,
        end_ip,
        ip_version: version,
        start_num,
        end_num,
        prefix_len,
        status: status.to_string(),
        allocation_date: date.to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_delegation_and_filters_country() {
        let line = "apnic|IQ|ipv4|192.0.2.0|256|20200101|allocated";
        let record = parse_delegated_line(line, Some("IQ")).unwrap().unwrap();
        assert_eq!(record.end_ip, "192.0.2.255");
        assert_eq!(record.prefix_len, Some(24));
        assert!(parse_delegated_line(line, Some("US")).unwrap().is_none());
    }

    #[test]
    fn parses_ipv6_prefix() {
        let line = "apnic|IQ|ipv6|2001:db8::|32|20200101|allocated";
        let record = parse_delegated_line(line, Some("IQ")).unwrap().unwrap();
        assert_eq!(record.ip_version, 6);
        assert_eq!(record.prefix_len, Some(32));
        assert_eq!(record.start_ip, "2001:db8::");
    }

    #[test]
    fn ignores_non_ip_resources_and_comments() {
        assert!(parse_delegated_line("# comment", None).unwrap().is_none());
        assert!(
            parse_delegated_line("apnic|IQ|asn|1|1|20200101|allocated", None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejects_malformed_and_overflowing_records() {
        assert!(
            parse_delegated_line("apnic|IQ|ipv4|192.0.2.0|999999999999|d|allocated", None).is_err()
        );
        assert!(parse_delegated_line("apnic|IQ|ipv6|2001:db8::|129|d|allocated", None).is_err());
    }
}
