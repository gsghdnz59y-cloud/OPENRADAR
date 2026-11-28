use anyhow::{bail, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use reqwest::blocking::{Client, Response};
use serde::Serialize;
use serde_json::{json, Value};
use std::{collections::HashSet, io::Read, time::Duration};

pub const OSV_QUERY_URL: &str = "https://api.osv.dev/v1/query";
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_ATTEMPTS: usize = 3;
const MAX_RETRY_DELAY: Duration = Duration::from_secs(5);
const MAX_ECOSYSTEM_LEN: usize = 100;
const MAX_PACKAGE_LEN: usize = 256;
const MAX_VERSION_LEN: usize = 128;
const MAX_ID_LEN: usize = 128;
const MAX_SUMMARY_LEN: usize = 4096;
const MAX_REFERENCE_URL_LEN: usize = 2048;
const USER_AGENT: &str = concat!("OPENRADAR/", env!("CARGO_PKG_VERSION"), " (OSV lookup)");

#[derive(Debug, Serialize)]
pub struct PackageVersionQuery {
    pub source_id: &'static str,
    pub api_endpoint: String,
    pub ecosystem: String,
    pub package: String,
    pub version: String,
    pub queried_at: String,
    pub complete: bool,
    pub additional_page_available: bool,
    pub interpretation: &'static str,
    pub warning: Option<&'static str>,
    pub advisories: Vec<OsvAdvisory>,
}

#[derive(Debug, Serialize)]
pub struct OsvAdvisory {
    pub id: String,
    pub summary: Option<String>,
    pub aliases: Vec<String>,
    pub published: Option<String>,
    pub modified: Option<String>,
    pub severity: Vec<Value>,
    pub affected_packages: Vec<AffectedPackageEvidence>,
    pub references: Vec<OsvReference>,
    pub source_url: String,
}

#[derive(Debug, Serialize)]
pub struct AffectedPackageEvidence {
    pub ecosystem: String,
    pub name: String,
    pub versions: Vec<String>,
    pub ranges: Vec<Value>,
    pub severity: Vec<Value>,
}

#[derive(Debug, Serialize)]
pub struct OsvReference {
    pub reference_type: Option<String>,
    pub url: String,
}

/// Query OSV for one package version. Only ecosystem, package, and version are sent.
pub fn lookup_package_version(
    ecosystem: &str,
    package: &str,
    version: &str,
) -> Result<PackageVersionQuery> {
    let ecosystem = validate_query_field("ecosystem", ecosystem, MAX_ECOSYSTEM_LEN)?;
    let package = validate_query_field("package name", package, MAX_PACKAGE_LEN)?;
    let version = validate_query_field("version", version, MAX_VERSION_LEN)?;
    let client = Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(REQUEST_TIMEOUT)
        .user_agent(USER_AGENT)
        .build()
        .context("building bounded OSV API client")?;

    query_package_version_at(&client, OSV_QUERY_URL, &ecosystem, &package, &version)
}

fn query_package_version_at(
    client: &Client,
    url: &str,
    ecosystem: &str,
    package: &str,
    version: &str,
) -> Result<PackageVersionQuery> {
    let request_body = json!({
        "package": {"name": package, "ecosystem": ecosystem},
        "version": version
    });
    let request_body = serde_json::to_vec(&request_body).context("serializing OSV query JSON")?;
    let mut response = None;
    for attempt in 0..MAX_ATTEMPTS {
        match client
            .post(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(request_body.clone())
            .send()
        {
            Ok(reply) if reply.status() == reqwest::StatusCode::OK => {
                response = Some(reply);
                break;
            }
            Ok(reply)
                if (reply.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
                    || reply.status().is_server_error())
                    && attempt + 1 < MAX_ATTEMPTS =>
            {
                let status = reply.status();
                let delay = retry_delay(retry_after_delay(&reply), attempt)?;
                std::thread::sleep(delay);
                eprintln!("OSV returned HTTP {status}; retrying after {delay:?}");
            }
            Ok(reply) => bail!("OSV API returned HTTP {}", reply.status()),
            Err(error)
                if (error.is_timeout() || error.is_connect()) && attempt + 1 < MAX_ATTEMPTS =>
            {
                let delay = retry_delay(None, attempt)?;
                std::thread::sleep(delay);
                eprintln!("OSV request failed transiently; retrying after {delay:?}");
            }
            Err(error) => return Err(error).context("sending bounded OSV package/version query"),
        }
    }
    let mut response = response.context("OSV query exhausted its bounded retry attempts")?;
    let body = read_bounded_body(&mut response, MAX_RESPONSE_BYTES)?;
    parse_osv_response(url, ecosystem, package, version, &body)
}

fn retry_after_delay(response: &Response) -> Option<Duration> {
    let value = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?;
    if let Ok(seconds) = value.trim().parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let retry_at = DateTime::parse_from_rfc2822(value)
        .ok()?
        .with_timezone(&Utc);
    Some(
        retry_at
            .signed_duration_since(Utc::now())
            .to_std()
            .unwrap_or_default(),
    )
}

fn retry_delay(retry_after: Option<Duration>, attempt: usize) -> Result<Duration> {
    let exponential = Duration::from_millis(250_u64.saturating_mul(1_u64 << attempt));
    let delay = retry_after.unwrap_or(exponential);
    if delay > MAX_RETRY_DELAY {
        bail!("OSV Retry-After/backoff delay {delay:?} exceeds the five-second retry limit");
    }
    Ok(delay)
}

fn read_bounded_body(response: &mut Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(length) = response.content_length() {
        if length > max_bytes as u64 {
            bail!("OSV response Content-Length {length} exceeds the {max_bytes}-byte limit");
        }
    }
    let mut body = Vec::new();
    response
        .by_ref()
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut body)
        .context("reading bounded OSV response body")?;
    if body.len() > max_bytes {
        bail!("OSV response body exceeds the {max_bytes}-byte limit");
    }
    Ok(body)
}

fn parse_osv_response(
    endpoint: &str,
    ecosystem: &str,
    package: &str,
    version: &str,
    body: &[u8],
) -> Result<PackageVersionQuery> {
    if body.len() > MAX_RESPONSE_BYTES {
        bail!("OSV response body exceeds the {MAX_RESPONSE_BYTES}-byte limit");
    }
    let document: Value = serde_json::from_slice(body).context("parsing OSV query JSON")?;
    let vulnerabilities = document
        .get("vulns")
        .and_then(Value::as_array)
        .context("OSV response is missing its vulns array")?;
    let next_page_token = match document.get("next_page_token") {
        None | Some(Value::Null) => None,
        Some(Value::String(token)) if !token.trim().is_empty() => Some(token),
        Some(Value::String(_)) => None,
        Some(_) => bail!("OSV next_page_token must be a string when present"),
    };
    let mut seen_ids = HashSet::with_capacity(vulnerabilities.len());
    let advisories = vulnerabilities
        .iter()
        .map(|item| parse_advisory(item, ecosystem, package))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .filter(|advisory| seen_ids.insert(advisory.id.clone()))
        .collect::<Vec<_>>();
    let additional_page_available = next_page_token.is_some();
    Ok(PackageVersionQuery {
        source_id: "osv",
        api_endpoint: endpoint.to_owned(),
        ecosystem: ecosystem.to_owned(),
        package: package.to_owned(),
        version: version.to_owned(),
        queried_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        complete: !additional_page_available,
        additional_page_available,
        interpretation: "OSV matched this package/version query; this does not confirm software installation, asset presence, reachability, exploitability, or vulnerability of a device.",
        warning: additional_page_available.then_some(
            "OSV indicates additional results; only the first bounded response page is shown.",
        ),
        advisories,
    })
}

fn parse_advisory(item: &Value, ecosystem: &str, package: &str) -> Result<OsvAdvisory> {
    let id = item
        .get("id")
        .and_then(Value::as_str)
        .context("OSV advisory is missing its id")?;
    validate_record_id(id)?;
    let summary = optional_text(item, "summary", MAX_SUMMARY_LEN)?;
    let aliases = parse_aliases(item.get("aliases"))?;
    let published = optional_timestamp(item, "published")?;
    let modified = optional_timestamp(item, "modified")?;
    let severity = optional_object_array(item, "severity")?;
    let affected = item
        .get("affected")
        .and_then(Value::as_array)
        .with_context(|| format!("OSV advisory {id} is missing its affected array"))?;
    let affected_packages = affected
        .iter()
        .filter_map(|entry| match parse_affected(entry, ecosystem, package) {
            Ok(Some(value)) => Some(Ok(value)),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<Result<Vec<_>>>()?;
    if affected_packages.is_empty() {
        bail!("OSV advisory {id} does not identify the queried ecosystem/package in its affected array");
    }
    let references = parse_references(item.get("references"))?;
    Ok(OsvAdvisory {
        id: id.to_owned(),
        summary,
        aliases,
        published,
        modified,
        severity,
        affected_packages,
        references,
        source_url: format!("https://osv.dev/vulnerability/{id}"),
    })
}

fn parse_affected(
    value: &Value,
    query_ecosystem: &str,
    query_package: &str,
) -> Result<Option<AffectedPackageEvidence>> {
    let package = value
        .get("package")
        .and_then(Value::as_object)
        .context("OSV affected entry is missing its package object")?;
    let ecosystem = package
        .get("ecosystem")
        .and_then(Value::as_str)
        .context("OSV affected package is missing its ecosystem")?;
    let name = package
        .get("name")
        .and_then(Value::as_str)
        .context("OSV affected package is missing its name")?;
    if ecosystem != query_ecosystem || !package_names_match(ecosystem, name, query_package) {
        return Ok(None);
    }
    let versions = optional_string_array(value, "versions")?;
    let ranges = optional_value_array(value, "ranges")?;
    let severity = optional_object_array(value, "severity")?;
    Ok(Some(AffectedPackageEvidence {
        ecosystem: ecosystem.to_owned(),
        name: name.to_owned(),
        versions,
        ranges,
        severity,
    }))
}

fn optional_text(value: &Value, key: &str, max_len: usize) -> Result<Option<String>> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.len() <= max_len => Ok(Some(text.clone())),
        Some(Value::String(_)) => bail!("OSV {key} exceeds the {max_len}-character limit"),
        Some(_) => bail!("OSV {key} must be a string when present"),
    }
}

fn optional_timestamp(value: &Value, key: &str) -> Result<Option<String>> {
    let Some(text) = optional_text(value, key, 64)? else {
        return Ok(None);
    };
    chrono::DateTime::parse_from_rfc3339(&text)
        .with_context(|| format!("OSV {key} must be an RFC 3339 timestamp"))?;
    Ok(Some(text))
}

fn parse_aliases(value: Option<&Value>) -> Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let aliases = value
        .as_array()
        .context("OSV aliases must be an array when present")?;
    let mut seen = HashSet::with_capacity(aliases.len());
    aliases
        .iter()
        .map(|alias| {
            let alias = alias
                .as_str()
                .context("OSV alias entries must be strings")?;
            validate_record_id(alias)?;
            Ok(alias.to_owned())
        })
        .filter_map(|alias: Result<String>| match alias {
            Ok(alias) if seen.insert(alias.clone()) => Some(Ok(alias)),
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect()
}

fn optional_string_array(value: &Value, key: &str) -> Result<Vec<String>> {
    let Some(value) = value.get(key) else {
        return Ok(Vec::new());
    };
    let values = value
        .as_array()
        .with_context(|| format!("OSV {key} must be an array when present"))?;
    values
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|text| !text.trim().is_empty())
                .map(ToOwned::to_owned)
                .with_context(|| format!("OSV {key} entries must be non-empty strings"))
        })
        .collect()
}

fn optional_value_array(value: &Value, key: &str) -> Result<Vec<Value>> {
    let Some(value) = value.get(key) else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .map(ToOwned::to_owned)
        .with_context(|| format!("OSV {key} must be an array when present"))
}

fn optional_object_array(value: &Value, key: &str) -> Result<Vec<Value>> {
    let Some(value) = value.get(key) else {
        return Ok(Vec::new());
    };
    let values = value
        .as_array()
        .with_context(|| format!("OSV {key} must be an array when present"))?;
    if values.iter().any(|item| !item.is_object()) {
        bail!("OSV {key} entries must be JSON objects");
    }
    Ok(values.to_vec())
}

fn parse_references(value: Option<&Value>) -> Result<Vec<OsvReference>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let references = value
        .as_array()
        .context("OSV references must be an array when present")?;
    references
        .iter()
        .map(|reference| {
            let url = reference
                .get("url")
                .and_then(Value::as_str)
                .context("OSV reference is missing its URL")?;
            validate_http_url(url)?;
            let reference_type = match reference.get("type") {
                None | Some(Value::Null) => None,
                Some(Value::String(text)) if text.len() <= 128 => Some(text.to_owned()),
                Some(_) => bail!("OSV reference type must be a string when present"),
            };
            Ok(OsvReference {
                reference_type,
                url: url.to_owned(),
            })
        })
        .collect()
}

fn validate_http_url(value: &str) -> Result<()> {
    if value.len() > MAX_REFERENCE_URL_LEN {
        bail!("OSV reference URL exceeds the {MAX_REFERENCE_URL_LEN}-character limit");
    }
    let url = reqwest::Url::parse(value).context("OSV reference URL is invalid")?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        bail!("OSV reference URL must use HTTP or HTTPS and include a host");
    }
    Ok(())
}

fn validate_record_id(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_ID_LEN
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":_.-".contains(&byte))
    {
        bail!("OSV record identifiers must be 1–{MAX_ID_LEN} ASCII letters, digits, colon, underscore, dot, or hyphen");
    }
    Ok(())
}

fn validate_query_field(label: &str, value: &str, max_len: usize) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        bail!("{label} must not be empty");
    }
    if value.len() > max_len {
        bail!("{label} exceeds the {max_len}-byte limit");
    }
    if value.chars().any(char::is_control) {
        bail!("{label} must not contain control characters");
    }
    Ok(value.to_owned())
}

fn package_names_match(ecosystem: &str, affected_name: &str, query_name: &str) -> bool {
    match ecosystem {
        "PyPI" => pep503_name(affected_name) == pep503_name(query_name),
        "NuGet" => affected_name.eq_ignore_ascii_case(query_name),
        "crates.io" => affected_name
            .replace('_', "-")
            .eq_ignore_ascii_case(&query_name.replace('_', "-")),
        _ => affected_name == query_name,
    }
}

fn pep503_name(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut separator = false;
    for character in value.chars() {
        if matches!(character, '-' | '_' | '.') {
            if !separator {
                output.push('-');
            }
            separator = true;
        } else {
            output.push(character.to_ascii_lowercase());
            separator = false;
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener},
        thread,
    };

    fn advisory(id: &str, ecosystem: &str, package: &str) -> Value {
        json!({
            "id": id,
            "aliases": ["CVE-2024-12345", "GHSA-abcd-efgh-ijkl"],
            "summary": "Test advisory",
            "published": "2024-01-02T03:04:05Z",
            "modified": "2024-01-03T03:04:05Z",
            "severity": [{"type": "CVSS_V3", "score": "7.5"}],
            "affected": [{
                "package": {"ecosystem": ecosystem, "name": package},
                "versions": ["1.0.0"],
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}],
                "severity": []
            }],
            "references": [{"type": "ADVISORY", "url": "https://example.test/advisory"}]
        })
    }

    fn serve(body: String) -> (String, thread::JoinHandle<String>) {
        serve_sequence(vec![(200, String::new(), body)])
    }

    fn serve_sequence(
        responses: Vec<(u16, String, String)>,
    ) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address: SocketAddr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut all_requests = String::new();
            for (status, extra_headers, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let mut block = [0_u8; 1024];
                let header_end;
                loop {
                    let read = stream.read(&mut block).unwrap();
                    assert_ne!(read, 0);
                    request.extend_from_slice(&block[..read]);
                    if let Some(position) = request.windows(4).position(|part| part == b"\r\n\r\n")
                    {
                        header_end = position + 4;
                        break;
                    }
                }
                let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
                let content_length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap();
                while request.len() < header_end + content_length {
                    let read = stream.read(&mut block).unwrap();
                    assert_ne!(read, 0);
                    request.extend_from_slice(&block[..read]);
                }
                all_requests.push_str(&String::from_utf8_lossy(&request));
                all_requests.push('\n');
                let reason = match status {
                    200 => "OK",
                    429 => "Too Many Requests",
                    503 => "Service Unavailable",
                    _ => "Error",
                };
                write!(
                    stream,
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            all_requests
        });
        (format!("http://{address}/v1/query"), handle)
    }

    fn client() -> Client {
        Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap()
    }

    #[test]
    fn sends_only_package_version_query_and_returns_source_evidence() {
        let body =
            json!({"vulns": [advisory("GHSA-abcd-efgh-ijkl", "PyPI", "jinja2")]}).to_string();
        let (url, server) = serve(body);
        let result = query_package_version_at(&client(), &url, "PyPI", "jinja2", "1.0.0").unwrap();
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /v1/query HTTP/1.1"));
        let request_body = request.split("\r\n\r\n").nth(1).unwrap();
        let request_json: Value = serde_json::from_str(request_body).unwrap();
        assert_eq!(
            request_json,
            json!({"package":{"name":"jinja2","ecosystem":"PyPI"},"version":"1.0.0"})
        );
        assert_eq!(result.source_id, "osv");
        assert!(result.complete);
        assert_eq!(result.advisories.len(), 1);
        assert_eq!(result.advisories[0].aliases[0], "CVE-2024-12345");
        assert_eq!(result.advisories[0].affected_packages[0].ranges.len(), 1);
        assert_eq!(
            result.advisories[0].source_url,
            "https://osv.dev/vulnerability/GHSA-abcd-efgh-ijkl"
        );
        assert!(result.interpretation.contains("does not confirm"));
    }

    #[test]
    fn reports_osv_pagination_instead_of_claiming_complete_results() {
        let body = json!({"vulns": [], "next_page_token": "opaque-token"}).to_string();
        let (url, server) = serve(body);
        let result = query_package_version_at(&client(), &url, "npm", "example", "1.0.0").unwrap();
        server.join().unwrap();
        assert!(!result.complete);
        assert!(result.additional_page_available);
        assert!(result.warning.is_some());
    }

    #[test]
    fn retries_transient_server_failure_with_bounded_backoff() {
        let (url, server) = serve_sequence(vec![
            (
                503,
                "Retry-After: 0\r\n".to_owned(),
                r#"{"error":"temporary"}"#.to_owned(),
            ),
            (200, String::new(), r#"{"vulns":[]}"#.to_owned()),
        ]);
        let result = query_package_version_at(&client(), &url, "npm", "example", "1.0.0").unwrap();
        let requests = server.join().unwrap();
        assert!(result.complete);
        assert_eq!(requests.matches("POST /v1/query HTTP/1.1").count(), 2);
    }

    #[test]
    fn refuses_retry_after_longer_than_the_bounded_limit() {
        let (url, server) = serve_sequence(vec![(
            429,
            "Retry-After: 6\r\n".to_owned(),
            r#"{"error":"slow down"}"#.to_owned(),
        )]);
        let error =
            query_package_version_at(&client(), &url, "npm", "example", "1.0.0").unwrap_err();
        server.join().unwrap();
        assert!(error
            .to_string()
            .contains("exceeds the five-second retry limit"));
    }

    #[test]
    fn accepts_empty_query_results_without_claiming_asset_safety() {
        let (url, server) = serve(r#"{"vulns":[]}"#.to_owned());
        let result =
            query_package_version_at(&client(), &url, "PyPI", "new-package", "0.1.0").unwrap();
        server.join().unwrap();
        assert!(result.advisories.is_empty());
        assert!(result.complete);
        assert!(result.interpretation.contains("does not confirm"));
    }

    #[test]
    fn fails_closed_on_wrong_package_identity_or_malformed_advisory() {
        let mut wrong_package = advisory("OSV-2024-1", "PyPI", "other-package");
        let error = parse_osv_response(
            "https://api.osv.dev/v1/query",
            "PyPI",
            "wanted",
            "1",
            &json!({"vulns":[wrong_package.clone()]})
                .to_string()
                .into_bytes(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("does not identify the queried"));

        wrong_package["affected"][0]["package"]["name"] = json!("wanted");
        wrong_package["id"] = json!("invalid/id");
        assert!(parse_osv_response(
            "https://api.osv.dev/v1/query",
            "PyPI",
            "wanted",
            "1",
            &json!({"vulns":[wrong_package]}).to_string().into_bytes()
        )
        .is_err());
    }

    #[test]
    fn validates_query_fields_and_registry_name_normalization() {
        assert!(validate_query_field("version", "\n", MAX_VERSION_LEN).is_err());
        assert!(validate_query_field("package", "ok\u{7f}name", MAX_PACKAGE_LEN).is_err());
        assert!(package_names_match(
            "PyPI",
            "My_Package.name",
            "my-package-name"
        ));
        assert!(package_names_match(
            "NuGet",
            "Newtonsoft.Json",
            "newtonsoft.json"
        ));
        assert!(package_names_match("crates.io", "serde_json", "serde-json"));
        assert!(!package_names_match("npm", "Example", "example"));
    }

    #[test]
    fn rejects_unsafe_reference_schemes_and_oversized_responses() {
        assert!(validate_http_url("javascript:alert(1)").is_err());
        assert!(validate_http_url("https://example.test/reference").is_ok());
        assert!(parse_osv_response(
            "https://api.osv.dev/v1/query",
            "x",
            "y",
            "z",
            &vec![b' '; MAX_RESPONSE_BYTES + 1]
        )
        .is_err());
    }
}
