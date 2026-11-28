use anyhow::{bail, Context, Result};
use chrono::NaiveDate;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, Ipv6Addr},
};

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
    /// RIPE's opaque holder identifier, scoped to one file series and not stable across snapshots.
    pub opaque_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RirIqSnapshot {
    pub serial: String,
    pub start_date: String,
    pub end_date: String,
    pub utc_offset: String,
    pub declared_records: u64,
    pub records: Vec<DelegatedRecord>,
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

/// Parse one line of an RIR delegated extended record. Non-IP resource types are ignored.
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
        let address: Ipv6Addr = start.parse().context("invalid IPv6 allocation start")?;
        let net: Ipv6Net = format!("{address}/{prefix}")
            .parse()
            .context("invalid IPv6 RIR allocation")?;
        if net.network() != address {
            bail!("IPv6 RIR allocation start is not aligned to its prefix");
        }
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
    let opaque_id = fields
        .get(7)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(|value| {
            if value.len() > 256 || value.chars().any(char::is_control) {
                bail!("invalid opaque holder identifier");
            }
            Ok(value.to_string())
        })
        .transpose()?;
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
        opaque_id,
    }))
}

/// Validate an entire RIPE NCC extended-statistics snapshot and return only IQ IPv4/IPv6 rows.
pub fn parse_ripe_iq_snapshot(bytes: &[u8]) -> Result<RirIqSnapshot> {
    const MAX_RECORDS: u64 = 1_000_000;
    let text = std::str::from_utf8(bytes).context("RIPE snapshot is not valid UTF-8")?;
    let mut header: Option<(String, String, String, String, u64)> = None;
    let mut declared_by_type = BTreeMap::<String, u64>::new();
    let mut actual_by_type = BTreeMap::<String, u64>::new();
    let mut records_seen = 0_u64;
    let mut records = Vec::new();
    let mut seen_iq_keys = HashSet::new();
    let mut ip_ranges = Vec::<(u8, u128, u128)>::new();
    let mut asn_ranges = Vec::<(u64, u64)>::new();

    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() > 4096 {
            bail!(
                "RIPE snapshot line {} exceeds the 4096-byte limit",
                index + 1
            );
        }
        let fields: Vec<&str> = line.split('|').collect();
        if header.is_none() {
            if fields.len() != 7 || fields[0] != "2" || fields[1] != "ripencc" {
                bail!("RIPE snapshot is missing a valid version-2 ripencc header");
            }
            let serial = fields[2].to_string();
            serial
                .parse::<u64>()
                .context("RIPE snapshot serial is not an unsigned integer")?;
            let declared_records: u64 = fields[3]
                .parse()
                .context("RIPE snapshot declared record count is invalid")?;
            if declared_records == 0 || declared_records > MAX_RECORDS {
                bail!("RIPE snapshot declares an implausible record count");
            }
            for (label, value) in [("start date", fields[4]), ("end date", fields[5])] {
                NaiveDate::parse_from_str(value, "%Y%m%d")
                    .with_context(|| format!("invalid RIPE snapshot {label}: {value}"))?;
            }
            if fields[4] > fields[5]
                || fields[6].len() != 5
                || !matches!(fields[6].as_bytes()[0], b'+' | b'-')
                || !fields[6][1..].bytes().all(|byte| byte.is_ascii_digit())
            {
                bail!("RIPE snapshot date range or UTC offset is invalid");
            }
            header = Some((
                serial,
                fields[4].to_string(),
                fields[5].to_string(),
                fields[6].to_string(),
                declared_records,
            ));
            continue;
        }

        if fields.len() >= 6 && fields[1] == "*" && fields[5] == "summary" {
            if fields[0] != "ripencc" || fields.len() != 6 {
                bail!("RIPE snapshot has a malformed summary line {}", index + 1);
            }
            let resource_type = fields[2];
            if !matches!(resource_type, "ipv4" | "ipv6" | "asn") {
                bail!("RIPE snapshot has an unknown summary resource type");
            }
            let count: u64 = fields[4]
                .parse()
                .context("RIPE snapshot summary count is invalid")?;
            if declared_by_type
                .insert(resource_type.to_string(), count)
                .is_some()
            {
                bail!("RIPE snapshot repeats a summary type");
            }
            continue;
        }

        if fields.len() < 7 || fields[0] != "ripencc" {
            bail!("RIPE snapshot has a malformed record on line {}", index + 1);
        }
        records_seen = records_seen
            .checked_add(1)
            .context("RIPE snapshot record count overflowed")?;
        if records_seen > MAX_RECORDS {
            bail!("RIPE snapshot exceeds the maximum supported record count");
        }
        let resource_type = fields[2];
        if !matches!(resource_type, "ipv4" | "ipv6" | "asn") {
            bail!(
                "RIPE snapshot has an unknown resource type on line {}",
                index + 1
            );
        }
        *actual_by_type.entry(resource_type.to_string()).or_default() += 1;
        let has_country_and_date = matches!(fields[6], "allocated" | "assigned");
        let is_unassigned_special = matches!(fields[6], "reserved" | "available");
        if has_country_and_date {
            if fields[1].len() != 2 || !fields[1].bytes().all(|byte| byte.is_ascii_alphabetic()) {
                bail!(
                    "RIPE snapshot has an invalid country code on line {}",
                    index + 1
                );
            }
            if fields[5] != "00000000" {
                NaiveDate::parse_from_str(fields[5], "%Y%m%d")
                    .with_context(|| format!("invalid allocation date on line {}", index + 1))?;
            }
        } else if is_unassigned_special {
            // The current official feed contains unassigned reserved/available ranges with
            // blank country/date and no extensions; these are outside the older spec's status set.
            if !fields[1].is_empty() || !fields[5].is_empty() || fields.len() != 7 {
                bail!(
                    "RIPE snapshot has an invalid reserved/available row on line {}",
                    index + 1
                );
            }
        } else {
            bail!(
                "RIPE snapshot has an unsupported status on line {}",
                index + 1
            );
        }
        if let Some(opaque_id) = fields.get(7) {
            if opaque_id.len() > 256 || opaque_id.chars().any(char::is_control) {
                bail!(
                    "RIPE snapshot has an invalid opaque holder ID on line {}",
                    index + 1
                );
            }
        }
        if matches!(resource_type, "ipv4" | "ipv6") {
            let record = parse_delegated_line(line, None)?
                .context("RIPE IP record was unexpectedly filtered")?;
            if has_country_and_date {
                ip_ranges.push((
                    record.ip_version,
                    record
                        .start_num
                        .parse()
                        .context("invalid numeric IP range start")?,
                    record
                        .end_num
                        .parse()
                        .context("invalid numeric IP range end")?,
                ));
            }
            if !fields[1].eq_ignore_ascii_case("IQ") {
                continue;
            }
            let key = (record.resource_type.clone(), record.start_num.clone());
            if !seen_iq_keys.insert(key) {
                bail!("RIPE snapshot contains duplicate IQ allocation starts");
            }
            records.push(record);
            continue;
        }
        let asn_start: u64 = fields[3]
            .parse()
            .context("RIPE snapshot contains an invalid ASN start")?;
        let asn_count: u64 = fields[4]
            .parse()
            .context("RIPE snapshot contains an invalid ASN count")?;
        const MAX_ASN_VALUE: u64 = u32::MAX as u64 + 1;
        if asn_count == 0
            || asn_start
                .checked_add(asn_count - 1)
                .is_none_or(|last| last > MAX_ASN_VALUE)
        {
            bail!("RIPE snapshot contains an out-of-range ASN record");
        }
        if has_country_and_date {
            asn_ranges.push((asn_start, asn_start + asn_count - 1));
        }
        if !fields[1].eq_ignore_ascii_case("IQ") {
            continue;
        }
    }

    let (serial, start_date, end_date, utc_offset, declared_records) =
        header.context("RIPE snapshot contains no version header")?;
    if records_seen != declared_records {
        bail!("RIPE snapshot declares {declared_records} records but contains {records_seen}");
    }
    ip_ranges.sort_unstable();
    if ip_ranges
        .windows(2)
        .any(|pair| pair[0].0 == pair[1].0 && pair[1].1 <= pair[0].2)
    {
        bail!("RIPE snapshot contains overlapping IP allocation records");
    }
    asn_ranges.sort_unstable();
    if asn_ranges.windows(2).any(|pair| pair[1].0 <= pair[0].1) {
        bail!("RIPE snapshot contains overlapping ASN records");
    }
    if declared_by_type.len() != 3
        || !["ipv4", "ipv6", "asn"]
            .iter()
            .all(|kind| declared_by_type.contains_key(*kind))
    {
        bail!("RIPE snapshot is missing a resource-type summary");
    }
    if declared_by_type
        .iter()
        .any(|(kind, declared)| actual_by_type.get(kind).copied().unwrap_or(0) != *declared)
        || actual_by_type
            .iter()
            .any(|(kind, actual)| declared_by_type.get(kind) != Some(actual))
    {
        bail!("RIPE snapshot summary counts do not match its records");
    }
    let summary_total = declared_by_type.values().try_fold(0_u64, |sum, count| {
        sum.checked_add(*count)
            .context("RIPE snapshot summary count overflowed")
    })?;
    if summary_total != declared_records {
        bail!("RIPE snapshot summary total does not match its declared record count");
    }
    Ok(RirIqSnapshot {
        serial,
        start_date,
        end_date,
        utc_offset,
        declared_records,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ripe_fixture(records: &[&str]) -> String {
        let mut ipv4 = 0;
        let mut ipv6 = 0;
        let mut asn = 0;
        for record in records {
            match record.split('|').nth(2).unwrap() {
                "ipv4" => ipv4 += 1,
                "ipv6" => ipv6 += 1,
                "asn" => asn += 1,
                kind => panic!("unknown fixture type {kind}"),
            }
        }
        format!(
            "2|ripencc|12345|{}|19700101|20261127|+0100\n\
             ripencc|*|ipv4|*|{ipv4}|summary\n\
             ripencc|*|ipv6|*|{ipv6}|summary\n\
             ripencc|*|asn|*|{asn}|summary\n{}\n",
            records.len(),
            records.join("\n")
        )
    }

    #[test]
    fn parses_ipv4_delegation_and_filters_country() {
        let line = "apnic|IQ|ipv4|192.0.2.0|256|20200101|allocated";
        let record = parse_delegated_line(line, Some("IQ")).unwrap().unwrap();
        assert_eq!(record.end_ip, "192.0.2.255");
        assert_eq!(record.prefix_len, Some(24));
        assert_eq!(record.opaque_id, None);
        assert!(parse_delegated_line(line, Some("US")).unwrap().is_none());
    }

    #[test]
    fn parses_ipv6_prefix_and_extended_opaque_id() {
        let line = "ripencc|IQ|ipv6|2001:db8::|32|20200101|allocated|holder-17";
        let record = parse_delegated_line(line, Some("IQ")).unwrap().unwrap();
        assert_eq!(record.ip_version, 6);
        assert_eq!(record.prefix_len, Some(32));
        assert_eq!(record.start_ip, "2001:db8::");
        assert_eq!(record.opaque_id.as_deref(), Some("holder-17"));
        assert!(
            parse_delegated_line("ripencc|IQ|ipv6|2001:db8:1::1|48|20200101|allocated", None)
                .is_err()
        );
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

    #[test]
    fn validates_ripe_header_counts_and_keeps_only_ripencc_iq_addresses() {
        let fixture = ripe_fixture(&[
            "ripencc|IQ|ipv4|198.51.100.0|256|20250101|allocated|holder-a",
            "ripencc|IQ|ipv6|2001:db8:1::|48|20250102|assigned|holder-b",
            "ripencc|US|ipv4|203.0.113.0|256|20250103|allocated|holder-c",
            "ripencc|IQ|asn|64512|1|20250104|allocated|holder-d",
            "ripencc||ipv4|192.0.2.0|256||reserved",
            "ripencc||asn|64513|1||available",
        ]);
        let snapshot = parse_ripe_iq_snapshot(fixture.as_bytes()).unwrap();
        assert_eq!(snapshot.serial, "12345");
        assert_eq!(snapshot.declared_records, 6);
        assert_eq!(snapshot.records.len(), 2);
        assert_eq!(snapshot.records[0].opaque_id.as_deref(), Some("holder-a"));
        assert_eq!(snapshot.records[1].resource_type, "ipv6");
    }

    #[test]
    fn rejects_truncated_malformed_or_duplicate_ripe_snapshots() {
        let valid = ripe_fixture(&["ripencc|IQ|ipv4|198.51.100.0|256|20250101|allocated|holder-a"]);
        let truncated = valid.lines().take(4).collect::<Vec<_>>().join("\n");
        assert!(parse_ripe_iq_snapshot(truncated.as_bytes()).is_err());
        let malformed = valid.replace("|256|", "|bogus|");
        assert!(parse_ripe_iq_snapshot(malformed.as_bytes()).is_err());
        let mismatched = valid.replace("|ipv4|*|1|summary", "|ipv4|*|2|summary");
        assert!(parse_ripe_iq_snapshot(mismatched.as_bytes()).is_err());
        let duplicate = ripe_fixture(&[
            "ripencc|IQ|ipv4|198.51.100.0|256|20250101|allocated|holder-a",
            "ripencc|IQ|ipv4|198.51.100.0|512|20250102|allocated|holder-b",
        ]);
        assert!(parse_ripe_iq_snapshot(duplicate.as_bytes()).is_err());
    }

    #[test]
    fn validates_non_iq_rows_and_asn_boundary() {
        let malformed_non_iq = ripe_fixture(&[
            "ripencc|IQ|ipv4|198.51.100.0|256|20250101|allocated|holder-a",
            "ripencc|US|ipv4|not-an-ip|256|20250103|allocated|holder-b",
        ]);
        assert!(parse_ripe_iq_snapshot(malformed_non_iq.as_bytes()).is_err());

        let boundary_asn =
            ripe_fixture(&["ripencc|IQ|asn|4294967296|1|20250104|allocated|holder-c"]);
        assert!(parse_ripe_iq_snapshot(boundary_asn.as_bytes()).is_ok());
    }
}
