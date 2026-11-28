use crate::{database, vulnerability};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, SecondsFormat, Utc};
use md5::{Digest, Md5};
use reqwest::blocking::{Client, RequestBuilder};
use reqwest::header::{
    HeaderName, HeaderValue, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, RETRY_AFTER,
};
use rusqlite::{params, Connection};
use serde::Serialize;
use serde_json::Value;
use std::{io::Read, thread, time::Duration};

pub const NVD_API_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
pub const CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const RIPE_IQ_URL: &str =
    "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest";
pub const FIRST_EPSS_URL: &str = "https://api.first.org/data/v1/epss";
const NVD_PAGE_SIZE: u64 = 2_000;
const NVD_MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const NVD_LOOKUP_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const CISA_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const RIPE_MAX_RESPONSE_BYTES: usize = 24 * 1024 * 1024;
const RIPE_CHECKSUM_MAX_RESPONSE_BYTES: usize = 1024;
const EPSS_MAX_RESPONSE_BYTES: usize = 256 * 1024;
const EPSS_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const EPSS_REQUEST_SPACING: Duration = Duration::from_secs(1);
const EPSS_MAX_RETRY_WAIT: Duration = Duration::from_secs(5);
const MAX_ATTEMPTS: usize = 3;
const WATCH_POLL_SECONDS: u64 = 30;
const ERROR_RETRY_SECONDS: i64 = 300;
const SOURCE_LEASE_SECONDS: i64 = 180;

#[derive(Clone, Copy)]
struct SyncEndpoints<'a> {
    cisa: &'a str,
    nvd: &'a str,
    ripe: &'a str,
}

#[derive(Debug, Serialize)]
pub struct SourceRunSummary {
    pub source_id: String,
    pub status: String,
    pub records_processed: u64,
    pub pages_processed: u64,
    pub complete: bool,
    pub cursor: u64,
    pub total: Option<u64>,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct SyncRunSummary {
    pub sources: Vec<SourceRunSummary>,
    pub failed_sources: u64,
}

#[derive(Debug, Serialize)]
pub struct SyncStatus {
    pub paused: bool,
    pub sources: Vec<database::SourceSyncState>,
}

struct HttpPayload {
    status: reqwest::StatusCode,
    body: Vec<u8>,
    etag: Option<String>,
    last_modified: Option<String>,
    retry_after: Option<Duration>,
}

pub fn status(connection: &Connection) -> Result<SyncStatus> {
    Ok(SyncStatus {
        paused: database::sync_is_paused(connection)?,
        sources: database::source_sync_states(connection)?,
    })
}

pub fn run_selected(
    connection: &mut Connection,
    source: &str,
    max_pages: Option<u64>,
) -> Result<SyncRunSummary> {
    if max_pages == Some(0) {
        bail!("--max-pages must be greater than zero");
    }
    let selected: &[&str] = match source {
        "all" => &["cisa-kev", "nvd", "rir-iq"],
        "nvd" => &["nvd"],
        "cisa-kev" => &["cisa-kev"],
        "rir-iq" => &["rir-iq"],
        _ => bail!("unknown sync source '{source}'; use all, nvd, cisa-kev, or rir-iq"),
    };
    if source == "rir-iq" && max_pages.is_some() {
        bail!("--max-pages applies only to paginated NVD synchronization");
    };
    let endpoints = SyncEndpoints {
        cisa: CISA_KEV_URL,
        nvd: NVD_API_URL,
        ripe: RIPE_IQ_URL,
    };
    let mut summary = SyncRunSummary {
        sources: Vec::with_capacity(selected.len()),
        failed_sources: 0,
    };
    for source_id in selected {
        let result = run_source_at(
            connection,
            source_id,
            endpoints,
            max_pages,
            Duration::from_secs(6),
            Duration::from_secs(if *source_id == "nvd" { 6 } else { 1 }),
        );
        if result.status == "failed" {
            summary.failed_sources += 1;
        }
        summary.sources.push(result);
    }
    Ok(summary)
}

/// Fetch one exact CVE record from NVD and cache only that returned record.
pub fn lookup_nvd_cve(
    connection: &mut Connection,
    cve_id: &str,
) -> Result<Option<database::CveRecord>> {
    lookup_nvd_cve_at(
        connection,
        NVD_API_URL,
        cve_id,
        Duration::from_secs(6),
        Duration::from_secs(6),
    )
}

fn lookup_nvd_cve_at(
    connection: &mut Connection,
    url: &str,
    cve_id: &str,
    min_spacing: Duration,
    retry_base: Duration,
) -> Result<Option<database::CveRecord>> {
    let cve_id = vulnerability::parse_cve_id(cve_id)?;
    let lease_owner = try_acquire_source_lease(connection, "nvd")?
        .context("another NVD request is active; retry the CVE lookup shortly")?;
    let result = lookup_nvd_cve_under_lease(
        connection,
        url,
        &cve_id,
        min_spacing,
        retry_base,
        &lease_owner,
    );
    let release = release_source_lease(connection, "nvd", &lease_owner);
    match (result, release) {
        (Ok(record), Ok(())) => Ok(record),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(release_error)) => Err(release_error),
        (Err(error), Err(release_error)) => Err(error.context(format!(
            "also failed to release the NVD request lease: {release_error}"
        ))),
    }
}

fn lookup_nvd_cve_under_lease(
    connection: &mut Connection,
    url: &str,
    cve_id: &str,
    min_spacing: Duration,
    retry_base: Duration,
    lease_owner: &str,
) -> Result<Option<database::CveRecord>> {
    let state = read_nvd_state(connection)?;
    wait_for_nvd_spacing(state.last_request_at.as_deref(), min_spacing)?;
    record_request_attempt(connection, "nvd", lease_owner)?;

    let mut headers = Vec::new();
    if let Ok(api_key) = std::env::var("NVD_API_KEY") {
        if !api_key.trim().is_empty() {
            headers.push((HeaderName::from_static("apikey"), api_key));
        }
    }
    let payload = http_get(
        &http_client()?,
        url,
        &[("cveIds".to_string(), cve_id.to_string())],
        &headers,
        NVD_LOOKUP_MAX_RESPONSE_BYTES,
        retry_base,
    )?;
    if payload.status != reqwest::StatusCode::OK {
        bail!(
            "NVD CVE API returned unexpected HTTP status {}",
            payload.status
        );
    }
    let document: Value =
        serde_json::from_slice(&payload.body).context("parsing NVD CVE lookup JSON")?;
    let total = document
        .get("totalResults")
        .and_then(Value::as_u64)
        .context("NVD CVE lookup is missing a valid totalResults value")?;
    if total == 0 {
        return Ok(None);
    }
    if total != 1 {
        bail!("exact NVD CVE lookup returned {total} records instead of one");
    }
    let (mut records, skipped) = vulnerability::normalize_nvd_page(&document, "NVD CVE API")?;
    if skipped != 0 || records.len() != 1 {
        bail!("NVD exact CVE lookup did not contain one valid CVE record");
    }
    let record = records.remove(0);
    if record.id != cve_id {
        bail!(
            "NVD exact CVE lookup returned a different identifier: {}",
            record.id
        );
    }
    database::upsert_cve(connection, &record)?;
    Ok(Some(record))
}

/// Look up one validated CVE ID in FIRST EPSS, using a 24-hour local cache.
pub fn lookup_epss_score(
    connection: &mut Connection,
    cve_id: &str,
) -> Result<Option<database::EpssScore>> {
    lookup_epss_score_at(
        connection,
        FIRST_EPSS_URL,
        cve_id,
        EPSS_REQUEST_SPACING,
        Duration::from_millis(500),
    )
}

fn lookup_epss_score_at(
    connection: &mut Connection,
    url: &str,
    cve_id: &str,
    min_spacing: Duration,
    retry_base: Duration,
) -> Result<Option<database::EpssScore>> {
    let cve_id = vulnerability::parse_cve_id(cve_id)?;
    if let Some(cached) = database::fresh_epss_score(connection, &cve_id, EPSS_CACHE_TTL)? {
        return Ok(Some(cached));
    }
    let lease_owner = try_acquire_source_lease(connection, "first-epss")?
        .context("another FIRST EPSS request is active; retry the lookup shortly")?;
    let result = lookup_epss_under_lease(
        connection,
        url,
        &cve_id,
        min_spacing,
        retry_base,
        &lease_owner,
    );
    let release = release_source_lease(connection, "first-epss", &lease_owner);
    match (result, release) {
        (Ok(score), Ok(())) => Ok(score),
        (Err(error), Ok(())) => {
            let message = format!("{error:#}");
            match database::record_sync_error(connection, "first-epss", &message) {
                Ok(()) => Err(error),
                Err(state_error) => Err(error.context(format!(
                    "also failed to record FIRST EPSS lookup error: {state_error}"
                ))),
            }
        }
        (Ok(_), Err(release_error)) => Err(release_error),
        (Err(error), Err(release_error)) => Err(error.context(format!(
            "also failed to release the FIRST EPSS lookup lease: {release_error}"
        ))),
    }
}

fn lookup_epss_under_lease(
    connection: &Connection,
    url: &str,
    cve_id: &str,
    min_spacing: Duration,
    retry_base: Duration,
    lease_owner: &str,
) -> Result<Option<database::EpssScore>> {
    let payload = first_epss_get(
        connection,
        url,
        cve_id,
        min_spacing,
        retry_base,
        lease_owner,
    )?;
    if payload.status != reqwest::StatusCode::OK {
        bail!(
            "FIRST EPSS API returned unexpected HTTP status {}",
            payload.status
        );
    }
    let document: Value =
        serde_json::from_slice(&payload.body).context("parsing FIRST EPSS lookup JSON")?;
    if document.get("status").and_then(Value::as_str) != Some("OK")
        || document.get("status-code").and_then(Value::as_u64) != Some(200)
    {
        bail!("FIRST EPSS response has an invalid status envelope");
    }
    let total = document
        .get("total")
        .and_then(Value::as_u64)
        .context("FIRST EPSS response is missing a valid total value")?;
    let records = document
        .get("data")
        .and_then(Value::as_array)
        .context("FIRST EPSS response is missing a data array")?;
    if total == 0 {
        if !records.is_empty() {
            bail!("FIRST EPSS returned records while declaring total=0");
        }
        record_epss_lookup_success(connection, 0)?;
        return Ok(None);
    }
    if total != 1 || records.len() != 1 {
        bail!(
            "exact FIRST EPSS lookup returned {total} total record(s) and {} row(s), expected one",
            records.len()
        );
    }
    let record = &records[0];
    let returned_cve = record
        .get("cve")
        .and_then(Value::as_str)
        .context("FIRST EPSS record is missing its CVE identifier")?;
    if returned_cve != cve_id {
        bail!("FIRST EPSS returned CVE {returned_cve} for exact lookup {cve_id}");
    }
    let score = parse_epss_probability(record.get("epss"), "epss")?;
    let percentile = parse_epss_probability(record.get("percentile"), "percentile")?;
    let score_date = record
        .get("date")
        .and_then(Value::as_str)
        .context("FIRST EPSS record is missing its score date")?;
    let parsed_date = NaiveDate::parse_from_str(score_date, "%Y-%m-%d")
        .context("FIRST EPSS score date must use YYYY-MM-DD")?;
    if parsed_date > Utc::now().date_naive() {
        bail!("FIRST EPSS score date is in the future");
    }
    let source_url = format!("{}?cve={cve_id}", url.trim_end_matches('?'));
    let cached = database::store_epss_score(
        connection,
        cve_id,
        score,
        percentile,
        score_date,
        &source_url,
    )?;
    record_epss_lookup_success(connection, 1)?;
    Ok(Some(cached))
}

fn parse_epss_probability(value: Option<&Value>, field: &str) -> Result<f64> {
    let text = value
        .and_then(Value::as_str)
        .with_context(|| format!("FIRST EPSS {field} value must be a decimal string"))?;
    let parsed = text
        .parse::<f64>()
        .with_context(|| format!("FIRST EPSS {field} value is not a valid number"))?;
    if !parsed.is_finite() || !(0.0..=1.0).contains(&parsed) {
        bail!("FIRST EPSS {field} value must be finite and within 0.0..=1.0");
    }
    Ok(parsed)
}

fn first_epss_get(
    connection: &Connection,
    url: &str,
    cve_id: &str,
    min_spacing: Duration,
    retry_base: Duration,
    lease_owner: &str,
) -> Result<HttpPayload> {
    let client = http_client_with_timeout(Duration::from_secs(6))?;
    let query = [("cve".to_string(), cve_id.to_string())];
    for attempt in 0..MAX_ATTEMPTS {
        let state = database::source_sync_states(connection)?
            .into_iter()
            .find(|item| item.source_id == "first-epss")
            .context("FIRST EPSS source state is missing; run database migration")?;
        wait_for_epss_spacing(state.last_request_at.as_deref(), min_spacing)
            .context("waiting for FIRST EPSS request spacing")?;
        record_request_attempt(connection, "first-epss", lease_owner)?;
        let request = client.get(url).query(&query);
        match send_limited(request, EPSS_MAX_RESPONSE_BYTES) {
            Ok(payload) if payload.status == reqwest::StatusCode::OK => return Ok(payload),
            Ok(payload) => {
                let retryable = payload.status == reqwest::StatusCode::TOO_MANY_REQUESTS
                    || payload.status.is_server_error();
                if !retryable || attempt + 1 >= MAX_ATTEMPTS {
                    bail!(
                        "GET FIRST EPSS failed after {} attempt(s): HTTP {}",
                        attempt + 1,
                        payload.status
                    );
                }
                let delay = retry_delay(attempt, retry_base, payload.retry_after);
                if delay > EPSS_MAX_RETRY_WAIT {
                    bail!(
                        "FIRST EPSS requested a retry delay of {}s, beyond the {}s safety limit; stopped without retrying",
                        delay.as_secs(),
                        EPSS_MAX_RETRY_WAIT.as_secs()
                    );
                }
                thread::sleep(delay);
            }
            Err(error) => {
                let retryable = error
                    .downcast_ref::<reqwest::Error>()
                    .is_some_and(|cause| cause.is_timeout() || cause.is_connect());
                if !retryable || attempt + 1 >= MAX_ATTEMPTS {
                    return Err(error).context(format!(
                        "FIRST EPSS request failed after {} attempt(s)",
                        attempt + 1
                    ));
                }
                let delay = retry_delay(attempt, retry_base, None);
                if delay > EPSS_MAX_RETRY_WAIT {
                    bail!(
                        "FIRST EPSS retry delay exceeds the {}s safety limit",
                        EPSS_MAX_RETRY_WAIT.as_secs()
                    );
                }
                thread::sleep(delay);
            }
        }
    }
    bail!("FIRST EPSS request failed after {MAX_ATTEMPTS} attempts")
}

fn record_epss_lookup_success(connection: &Connection, records: u64) -> Result<()> {
    let records =
        i64::try_from(records).context("EPSS result count exceeds SQLite integer range")?;
    let changed = connection.execute(
        "UPDATE source_sync_state SET phase='lookup',last_success_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),
         last_error=NULL,items_synced=items_synced+?1 WHERE source_id='first-epss'",
        [records],
    )?;
    if changed != 1 {
        bail!("FIRST EPSS source state is missing; run database migration");
    }
    Ok(())
}

#[cfg(test)]
fn run_source(
    connection: &mut Connection,
    source_id: &str,
    cisa_url: &str,
    nvd_url: &str,
    max_pages: Option<u64>,
    min_nvd_spacing: Duration,
    retry_base: Duration,
) -> SourceRunSummary {
    run_source_at(
        connection,
        source_id,
        SyncEndpoints {
            cisa: cisa_url,
            nvd: nvd_url,
            ripe: RIPE_IQ_URL,
        },
        max_pages,
        min_nvd_spacing,
        retry_base,
    )
}

fn run_source_at(
    connection: &mut Connection,
    source_id: &str,
    endpoints: SyncEndpoints<'_>,
    max_pages: Option<u64>,
    min_nvd_spacing: Duration,
    retry_base: Duration,
) -> SourceRunSummary {
    let lease_owner = match try_acquire_source_lease(connection, source_id) {
        Ok(Some(owner)) => owner,
        Ok(None) => {
            return SourceRunSummary {
                source_id: source_id.to_string(),
                status: "busy".to_string(),
                records_processed: 0,
                pages_processed: 0,
                complete: false,
                cursor: current_cursor(connection, source_id).unwrap_or(0),
                total: current_total(connection, source_id).ok().flatten(),
                message: "Another OPENRADAR process currently owns this source sync lease."
                    .to_string(),
            };
        }
        Err(error) => return failed_source_summary(connection, source_id, error),
    };
    let result = match source_id {
        "cisa-kev" => sync_cisa(connection, endpoints.cisa, retry_base, &lease_owner),
        "nvd" => sync_nvd(
            connection,
            endpoints.nvd,
            max_pages,
            min_nvd_spacing,
            retry_base,
            &lease_owner,
        ),
        "rir-iq" => sync_ripe_iq(connection, endpoints.ripe, retry_base, &lease_owner),
        _ => Err(anyhow::anyhow!(
            "unknown synchronization source: {source_id}"
        )),
    };
    let result = match (
        result,
        release_source_lease(connection, source_id, &lease_owner),
    ) {
        (Ok(summary), Ok(())) => Ok(summary),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(release_error)) => Err(release_error),
        (Err(error), Err(release_error)) => Err(error.context(format!(
            "also failed to release source lease: {release_error}"
        ))),
    };
    match result {
        Ok(summary) => summary,
        Err(error) => failed_source_summary(connection, source_id, error),
    }
}

fn failed_source_summary(
    connection: &Connection,
    source_id: &str,
    error: anyhow::Error,
) -> SourceRunSummary {
    let message = format!("{error:#}");
    let status_error = database::record_sync_error(connection, source_id, &message);
    let message = match status_error {
        Ok(()) => message,
        Err(state_error) => format!("{message}; recording error state also failed: {state_error}"),
    };
    SourceRunSummary {
        source_id: source_id.to_string(),
        status: "failed".to_string(),
        records_processed: 0,
        pages_processed: 0,
        complete: false,
        cursor: current_cursor(connection, source_id).unwrap_or(0),
        total: current_total(connection, source_id).ok().flatten(),
        message,
    }
}

fn try_acquire_source_lease(connection: &Connection, source_id: &str) -> Result<Option<String>> {
    let now = Utc::now().timestamp();
    let expires_at = now.saturating_add(SOURCE_LEASE_SECONDS);
    let owner = format!("{}-{}", std::process::id(), Utc::now().timestamp_micros());
    let changed = connection.execute(
        "UPDATE source_sync_state SET lease_owner=?1,lease_until=?2
         WHERE source_id=?3 AND (lease_owner IS NULL OR lease_until IS NULL OR lease_until<=?4)",
        params![owner, expires_at, source_id, now],
    )?;
    if changed == 1 {
        return Ok(Some(owner));
    }
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM source_sync_state WHERE source_id=?1)",
        [source_id],
        |row| row.get(0),
    )?;
    if !exists {
        bail!("unknown synchronization source: {source_id}");
    }
    Ok(None)
}

fn release_source_lease(connection: &Connection, source_id: &str, owner: &str) -> Result<()> {
    let changed = connection.execute(
        "UPDATE source_sync_state SET lease_owner=NULL,lease_until=NULL
         WHERE source_id=?1 AND lease_owner=?2",
        params![source_id, owner],
    )?;
    if changed != 1 {
        bail!("lost the synchronization lease for source {source_id}");
    }
    Ok(())
}

fn sync_cisa(
    connection: &mut Connection,
    url: &str,
    retry_base: Duration,
    lease_owner: &str,
) -> Result<SourceRunSummary> {
    let client = http_client()?;
    let state = database::source_sync_states(connection)?
        .into_iter()
        .find(|item| item.source_id == "cisa-kev")
        .context("CISA KEV source state is missing; run database migration")?;
    let mut headers = Vec::new();
    if let Some(etag) = state.etag.as_deref() {
        headers.push((IF_NONE_MATCH, etag.to_string()));
    }
    if let Some(last_modified) = state.http_last_modified.as_deref() {
        headers.push((IF_MODIFIED_SINCE, last_modified.to_string()));
    }
    record_request_attempt(connection, "cisa-kev", lease_owner)?;
    eprintln!("CISA KEV: fetching the official catalog snapshot");
    let response = http_get(
        &client,
        url,
        &[],
        &headers,
        CISA_MAX_RESPONSE_BYTES,
        retry_base,
    )?;
    if response.status == reqwest::StatusCode::NOT_MODIFIED {
        if state.last_success_at.is_none() {
            bail!("CISA returned 304 but OPENRADAR has no successfully imported KEV snapshot");
        }
        database::record_source_not_modified(
            connection,
            "cisa-kev",
            response.etag.as_deref(),
            response.last_modified.as_deref(),
        )?;
        return Ok(SourceRunSummary {
            source_id: "cisa-kev".to_string(),
            status: "not_modified".to_string(),
            records_processed: 0,
            pages_processed: 1,
            complete: true,
            cursor: 0,
            total: state.total,
            message: "Official snapshot is unchanged; cached KEV data remains active.".to_string(),
        });
    }
    if response.status != reqwest::StatusCode::OK {
        bail!(
            "CISA KEV returned unexpected HTTP status {}",
            response.status
        );
    }
    let metadata = database::SyncResponseMetadata {
        etag: response.etag,
        last_modified: response.last_modified,
    };
    let imported = vulnerability::import_kev_bytes_with_sync(connection, &response.body, &metadata)
        .context("validating and activating the downloaded CISA KEV snapshot")?;
    eprintln!(
        "CISA KEV: validated and activated {} entries",
        imported.imported
    );
    Ok(SourceRunSummary {
        source_id: "cisa-kev".to_string(),
        status: "ok".to_string(),
        records_processed: imported.imported as u64,
        pages_processed: 1,
        complete: true,
        cursor: 0,
        total: Some(imported.declared_count as u64),
        message: format!(
            "Activated catalog {} released {}; {} entries validated.",
            imported.catalog_version, imported.date_released, imported.imported
        ),
    })
}

fn sync_ripe_iq(
    connection: &mut Connection,
    url: &str,
    retry_base: Duration,
    lease_owner: &str,
) -> Result<SourceRunSummary> {
    let client = http_client_with_timeout(Duration::from_secs(120))?;
    let state = database::source_sync_states(connection)?
        .into_iter()
        .find(|item| item.source_id == "rir-iq")
        .context("RIPE IQ source state is missing; run database migration")?;
    let mut headers = Vec::new();
    if let Some(etag) = state.etag.as_deref() {
        headers.push((IF_NONE_MATCH, etag.to_string()));
    }
    if let Some(last_modified) = state.http_last_modified.as_deref() {
        headers.push((IF_MODIFIED_SINCE, last_modified.to_string()));
    }
    record_request_attempt(connection, "rir-iq", lease_owner)?;
    eprintln!("RIPE IQ: fetching the official delegated-statistics snapshot");
    let response = http_get(
        &client,
        url,
        &[],
        &headers,
        RIPE_MAX_RESPONSE_BYTES,
        retry_base,
    )?;
    if response.status == reqwest::StatusCode::NOT_MODIFIED {
        if state.last_success_at.is_none() {
            bail!("RIPE NCC returned 304 but OPENRADAR has no verified IQ snapshot");
        }
        database::record_source_not_modified(
            connection,
            "rir-iq",
            response.etag.as_deref(),
            response.last_modified.as_deref(),
        )?;
        return Ok(SourceRunSummary {
            source_id: "rir-iq".to_string(),
            status: "not_modified".to_string(),
            records_processed: 0,
            pages_processed: 1,
            complete: true,
            cursor: 0,
            total: state.total,
            message:
                "Official RIPE IQ snapshot is unchanged; cached allocation state remains active."
                    .to_string(),
        });
    }
    if response.status != reqwest::StatusCode::OK {
        bail!(
            "RIPE NCC delegated-statistics endpoint returned unexpected HTTP status {}",
            response.status
        );
    }

    let filename = url
        .split('?')
        .next()
        .and_then(|path| path.rsplit('/').next())
        .filter(|name| !name.is_empty())
        .context("RIPE snapshot URL has no filename")?;
    let checksum_url = format!("{url}.md5");
    let checksum_response = http_get(
        &client,
        &checksum_url,
        &[],
        &[],
        RIPE_CHECKSUM_MAX_RESPONSE_BYTES,
        retry_base,
    )?;
    if checksum_response.status != reqwest::StatusCode::OK {
        bail!(
            "RIPE NCC checksum endpoint returned unexpected HTTP status {}",
            checksum_response.status
        );
    }
    let checksum_text = std::str::from_utf8(&checksum_response.body)
        .context("RIPE checksum companion is not valid UTF-8")?;
    let published_md5 = parse_ripe_md5_companion(checksum_text, filename)?;
    let actual_md5 = format!("{:x}", Md5::digest(&response.body));
    if !actual_md5.eq_ignore_ascii_case(&published_md5) {
        bail!("RIPE snapshot does not match its published MD5 checksum");
    }

    let snapshot = crate::allocation::parse_ripe_iq_snapshot(&response.body)
        .context("validating the official RIPE NCC delegated snapshot")?;
    if snapshot
        .records
        .iter()
        .any(|record| !matches!(record.status.as_str(), "allocated" | "assigned"))
    {
        bail!("RIPE IQ snapshot contains an unsupported allocation status");
    }
    let metadata = database::SyncResponseMetadata {
        etag: response.etag,
        last_modified: response.last_modified,
    };
    let imported =
        database::import_ripe_iq_snapshot(connection, &snapshot, &actual_md5, url, &metadata)?;
    eprintln!(
        "RIPE IQ: validated snapshot {}; {} IQ allocation rows recorded",
        imported.serial, imported.iq_records
    );
    Ok(SourceRunSummary {
        source_id: "rir-iq".to_string(),
        status: "ok".to_string(),
        records_processed: imported.iq_records,
        pages_processed: 1,
        complete: true,
        cursor: 0,
        total: Some(imported.total_records),
        message: format!(
            "Activated RIPE snapshot {} dated {}; {} IQ ranges, {} added, {} removed, {} changed.",
            imported.serial,
            imported.snapshot_date,
            imported.iq_records,
            imported.added,
            imported.removed,
            imported.changed
        ),
    })
}

fn parse_ripe_md5_companion(text: &str, expected_filename: &str) -> Result<String> {
    let (label, digest) = text
        .trim()
        .split_once('=')
        .context("RIPE checksum companion is missing the equals separator")?;
    let filename = label
        .trim()
        .strip_prefix("MD5 (")
        .and_then(|value| value.strip_suffix(')'))
        .context("RIPE checksum companion has an invalid file label")?;
    let digest = digest.trim();
    if filename != expected_filename
        || digest.len() != 32
        || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("RIPE checksum companion does not identify the expected snapshot file");
    }
    Ok(digest.to_ascii_lowercase())
}

fn sync_nvd(
    connection: &mut Connection,
    url: &str,
    max_pages: Option<u64>,
    min_spacing: Duration,
    retry_base: Duration,
    lease_owner: &str,
) -> Result<SourceRunSummary> {
    let client = http_client()?;
    let mut state = prepare_nvd_cycle(connection)?;
    if state.phase == "delta" && max_pages.is_some() {
        bail!("NVD delta windows cannot be safely continued with offset pagination; omit --max-pages to complete the delta run");
    }
    let mut records_processed = 0_u64;
    let mut pages_processed = 0_u64;
    eprintln!(
        "NVD: starting {} synchronization at record {}; the page cursor is saved after each transaction",
        state.phase, state.cursor
    );
    loop {
        if max_pages.is_some_and(|limit| pages_processed >= limit) {
            break;
        }
        wait_for_nvd_spacing(state.last_request_at.as_deref(), min_spacing)?;
        record_request_attempt(connection, "nvd", lease_owner)?;
        let current_cursor = state.cursor;
        let page = fetch_nvd_page(&client, url, current_cursor, &state, retry_base)
            .context("fetching NVD CVE API page")?;
        let total = page
            .get("totalResults")
            .and_then(Value::as_u64)
            .context("NVD response is missing a valid totalResults value")?;
        let response_start = page
            .get("startIndex")
            .and_then(Value::as_u64)
            .context("NVD response is missing a valid startIndex value")?;
        if response_start != current_cursor {
            bail!("NVD page startIndex mismatch: requested {current_cursor}, received {response_start}");
        }
        let page_records = page
            .get("vulnerabilities")
            .and_then(Value::as_array)
            .context("NVD response has no vulnerabilities array")?;
        if page_records.is_empty() && current_cursor < total {
            bail!("NVD returned an empty page before totalResults was reached");
        }
        let (records, skipped) = vulnerability::normalize_nvd_page(&page, "NVD CVE API")?;
        let next_cursor = current_cursor
            .checked_add(page_records.len() as u64)
            .context("NVD page cursor overflow")?;
        let complete = total == 0 || next_cursor >= total;
        let now = now_rfc3339();
        let page_count = page_records.len() as u64;
        commit_nvd_page(
            connection,
            &records,
            NvdPageCheckpoint {
                phase: &state.phase,
                next_cursor,
                total,
                valid_count: records.len() as u64,
                complete,
                now: &now,
                window_start: state.window_start.as_deref(),
                window_end: state.window_end.as_deref(),
            },
        )?;
        records_processed += records.len() as u64;
        pages_processed += 1;
        state = read_nvd_state(connection)?;
        let progress = if total == 0 {
            "0/0".to_string()
        } else {
            format!("{}/{}", if complete { total } else { next_cursor }, total)
        };
        eprintln!(
            "NVD: page {} processed; {} normalized records, {} skipped; progress {}; {}",
            pages_processed,
            records.len(),
            skipped,
            progress,
            if complete {
                "sync complete"
            } else {
                "checkpoint saved"
            }
        );
        if complete {
            break;
        }
        if page_count == 0 {
            bail!("NVD page made no cursor progress");
        }
    }
    let complete = state.phase == "idle";
    Ok(SourceRunSummary {
        source_id: "nvd".to_string(),
        status: if complete { "ok" } else { "partial" }.to_string(),
        records_processed,
        pages_processed,
        complete,
        cursor: state.cursor,
        total: state.total,
        message: if complete {
            format!(
                "NVD {} sync completed; records are locally searchable.",
                state.phase
            )
        } else {
            format!(
                "NVD sync checkpoint saved at {}/{}; rerun to resume.",
                state.cursor,
                state.total.unwrap_or(0)
            )
        },
    })
}

fn prepare_nvd_cycle(connection: &Connection) -> Result<database::SourceSyncState> {
    let state = read_nvd_state(connection)?;
    if state.phase == "delta" && state.cursor > 0 {
        eprintln!("NVD: restarting the interrupted delta window from its first page to avoid skipping results after offset reordering");
        connection.execute(
            "UPDATE source_sync_state SET cursor=0,total=NULL,items_synced=0 WHERE source_id='nvd'",
            [],
        )?;
        return read_nvd_state(connection);
    }
    if state.phase == "idle" {
        let now = now_rfc3339();
        let (phase, start) = match state.watermark.as_deref() {
            Some(watermark) => ("delta", Some(overlap_start(watermark)?)),
            None => ("bootstrap", None),
        };
        connection.execute(
            "UPDATE source_sync_state SET phase=?1,cursor=0,total=NULL,items_synced=0,
             window_start=?2,window_end=?3,last_error=NULL WHERE source_id='nvd'",
            params![phase, start, now],
        )?;
        return read_nvd_state(connection);
    }
    if state.window_end.is_none() {
        let end = now_rfc3339();
        let start = if state.phase == "delta" {
            state.watermark.as_deref().map(overlap_start).transpose()?
        } else {
            None
        };
        connection.execute(
            "UPDATE source_sync_state SET window_start=?1,window_end=?2 WHERE source_id='nvd'",
            params![start, end],
        )?;
        return read_nvd_state(connection);
    }
    Ok(state)
}

fn read_nvd_state(connection: &Connection) -> Result<database::SourceSyncState> {
    database::source_sync_states(connection)?
        .into_iter()
        .find(|item| item.source_id == "nvd")
        .context("NVD source state is missing; run database migration")
}

fn fetch_nvd_page(
    client: &Client,
    url: &str,
    cursor: u64,
    state: &database::SourceSyncState,
    retry_base: Duration,
) -> Result<Value> {
    let mut query = vec![
        ("resultsPerPage".to_string(), NVD_PAGE_SIZE.to_string()),
        ("startIndex".to_string(), cursor.to_string()),
    ];
    if state.phase == "delta" {
        query.push((
            "lastModStartDate".to_string(),
            state
                .window_start
                .as_deref()
                .context("NVD delta state is missing window_start")?
                .to_string(),
        ));
        query.push((
            "lastModEndDate".to_string(),
            state
                .window_end
                .as_deref()
                .context("NVD delta state is missing window_end")?
                .to_string(),
        ));
    }
    let mut headers = Vec::new();
    if let Ok(api_key) = std::env::var("NVD_API_KEY") {
        if !api_key.trim().is_empty() {
            headers.push((HeaderName::from_static("apikey"), api_key));
        }
    }
    let payload = http_get(
        client,
        url,
        &query,
        &headers,
        NVD_MAX_RESPONSE_BYTES,
        retry_base,
    )?;
    if payload.status != reqwest::StatusCode::OK {
        bail!(
            "NVD CVE API returned unexpected HTTP status {}",
            payload.status
        );
    }
    serde_json::from_slice(&payload.body).context("parsing NVD CVE API JSON")
}

struct NvdPageCheckpoint<'a> {
    phase: &'a str,
    next_cursor: u64,
    total: u64,
    valid_count: u64,
    complete: bool,
    now: &'a str,
    window_start: Option<&'a str>,
    window_end: Option<&'a str>,
}

fn commit_nvd_page(
    connection: &mut Connection,
    records: &[database::CveRecord],
    checkpoint: NvdPageCheckpoint<'_>,
) -> Result<()> {
    let cursor =
        i64::try_from(checkpoint.next_cursor).context("NVD cursor exceeds SQLite integer range")?;
    let total_i64 =
        i64::try_from(checkpoint.total).context("NVD totalResults exceeds SQLite integer range")?;
    let valid_i64 = i64::try_from(checkpoint.valid_count)
        .context("NVD page count exceeds SQLite integer range")?;
    let transaction = connection
        .transaction()
        .context("starting NVD page transaction")?;
    for record in records {
        database::upsert_cve(&transaction, record)?;
    }
    if checkpoint.complete {
        transaction.execute(
            "UPDATE source_sync_state SET phase='idle',cursor=0,total=?1,
             items_synced=items_synced+?2,last_attempt_at=?3,last_success_at=?3,last_request_at=?3,
             last_error=NULL,watermark=?4,window_start=NULL,window_end=NULL
             WHERE source_id='nvd'",
            params![total_i64, valid_i64, checkpoint.now, checkpoint.window_end],
        )?;
    } else {
        transaction.execute(
            "UPDATE source_sync_state SET phase=?1,cursor=?2,total=?3,
             items_synced=items_synced+?4,last_attempt_at=?5,last_request_at=?5,last_error=NULL,
             window_start=?6,window_end=?7 WHERE source_id='nvd'",
            params![
                checkpoint.phase,
                cursor,
                total_i64,
                valid_i64,
                checkpoint.now,
                checkpoint.window_start,
                checkpoint.window_end
            ],
        )?;
    }
    transaction
        .commit()
        .context("committing NVD page and resume cursor")?;
    Ok(())
}

fn current_cursor(connection: &Connection, source_id: &str) -> Result<u64> {
    Ok(database::source_sync_states(connection)?
        .into_iter()
        .find(|item| item.source_id == source_id)
        .map(|item| item.cursor)
        .unwrap_or(0))
}

fn current_total(connection: &Connection, source_id: &str) -> Result<Option<u64>> {
    Ok(database::source_sync_states(connection)?
        .into_iter()
        .find(|item| item.source_id == source_id)
        .and_then(|item| item.total))
}

fn record_request_attempt(
    connection: &Connection,
    source_id: &str,
    lease_owner: &str,
) -> Result<()> {
    let lease_until = Utc::now().timestamp().saturating_add(SOURCE_LEASE_SECONDS);
    let changed = connection.execute(
        "UPDATE source_sync_state SET last_attempt_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),
         last_request_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),lease_until=?1
         WHERE source_id=?2 AND lease_owner=?3",
        params![lease_until, source_id, lease_owner],
    )?;
    if changed != 1 {
        bail!("lost the synchronization lease for source {source_id}");
    }
    Ok(())
}

fn wait_for_nvd_spacing(last_request_at: Option<&str>, minimum: Duration) -> Result<()> {
    wait_for_source_spacing("NVD", last_request_at, minimum)
}

fn wait_for_epss_spacing(last_request_at: Option<&str>, minimum: Duration) -> Result<()> {
    wait_for_source_spacing("FIRST EPSS", last_request_at, minimum)
}

fn wait_for_source_spacing(
    source: &str,
    last_request_at: Option<&str>,
    minimum: Duration,
) -> Result<()> {
    if minimum.is_zero() {
        return Ok(());
    }
    let Some(last_request_at) = last_request_at else {
        return Ok(());
    };
    let previous = DateTime::parse_from_rfc3339(last_request_at)
        .with_context(|| format!("invalid stored {source} request time: {last_request_at}"))?;
    let elapsed = Utc::now().signed_duration_since(previous.with_timezone(&Utc));
    let minimum_chrono = ChronoDuration::from_std(minimum)
        .with_context(|| format!("{source} spacing is too large"))?;
    if elapsed < minimum_chrono {
        let remaining = (minimum_chrono - elapsed)
            .to_std()
            .unwrap_or(Duration::ZERO);
        thread::sleep(remaining);
    }
    Ok(())
}

fn overlap_start(watermark: &str) -> Result<String> {
    let parsed = DateTime::parse_from_rfc3339(watermark)
        .with_context(|| format!("invalid NVD synchronization watermark: {watermark}"))?;
    Ok((parsed.with_timezone(&Utc) - ChronoDuration::hours(1))
        .to_rfc3339_opts(SecondsFormat::Millis, true))
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn http_client() -> Result<Client> {
    http_client_with_timeout(Duration::from_secs(60))
}

fn http_client_with_timeout(timeout: Duration) -> Result<Client> {
    Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .user_agent(concat!(
            "OPENRADAR/",
            env!("CARGO_PKG_VERSION"),
            " (+https://github.com/gsghdnz59y-cloud/OPENRADAR; vulnerability-sync)"
        ))
        .build()
        .context("building bounded HTTPS client")
}

fn http_get(
    client: &Client,
    url: &str,
    query: &[(String, String)],
    headers: &[(HeaderName, String)],
    max_bytes: usize,
    retry_base: Duration,
) -> Result<HttpPayload> {
    let mut last_error = String::new();
    for attempt in 0..MAX_ATTEMPTS {
        let mut request = client.get(url).query(query);
        for (name, value) in headers {
            let value = HeaderValue::from_str(value)
                .with_context(|| format!("invalid conditional request header {name}"))?;
            request = request.header(name.clone(), value);
        }
        match send_limited(request, max_bytes) {
            Ok(payload) => {
                if payload.status.is_success()
                    || payload.status == reqwest::StatusCode::NOT_MODIFIED
                {
                    return Ok(payload);
                }
                let retryable = payload.status == reqwest::StatusCode::TOO_MANY_REQUESTS
                    || payload.status.is_server_error();
                last_error = format!("HTTP {}", payload.status);
                if !retryable {
                    bail!(
                        "GET {url} failed after {} attempt(s): {last_error}",
                        attempt + 1
                    );
                }
                if attempt + 1 >= MAX_ATTEMPTS {
                    if let Some(delay) = payload.retry_after {
                        eprintln!(
                            "Final source response requested Retry-After; waiting {}s before recording the failure",
                            delay.as_secs()
                        );
                        thread::sleep(delay);
                    }
                    bail!(
                        "GET {url} failed after {} attempt(s): {last_error}",
                        attempt + 1
                    );
                }
                let delay = retry_delay(attempt, retry_base, payload.retry_after);
                eprintln!(
                    "Source request returned {}; retrying in {}s",
                    payload.status,
                    delay.as_secs()
                );
                thread::sleep(delay);
            }
            Err(error) => {
                let retryable = error
                    .downcast_ref::<reqwest::Error>()
                    .is_some_and(|cause| cause.is_timeout() || cause.is_connect());
                last_error = format!("{error:#}");
                if !retryable || attempt + 1 >= MAX_ATTEMPTS {
                    bail!(
                        "GET {url} failed after {} attempt(s): {last_error}",
                        attempt + 1
                    );
                }
                let delay = retry_delay(attempt, retry_base, None);
                eprintln!("Source request failed; retrying in {}s", delay.as_secs());
                thread::sleep(delay);
            }
        }
    }
    bail!("GET {url} failed after {MAX_ATTEMPTS} attempts: {last_error}")
}

fn retry_delay(attempt: usize, base: Duration, retry_after: Option<Duration>) -> Duration {
    if let Some(retry_after) = retry_after {
        return retry_after;
    }
    let factor = 1_u32 << attempt.min(5);
    base.saturating_mul(factor).min(Duration::from_secs(30))
}

fn parse_retry_after(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    if let Ok(seconds) = value.trim().parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let requested = DateTime::parse_from_rfc2822(value.trim())
        .ok()?
        .with_timezone(&Utc);
    let delay = requested.signed_duration_since(now);
    if delay <= ChronoDuration::zero() {
        Some(Duration::ZERO)
    } else {
        delay.to_std().ok()
    }
}

fn send_limited(request: RequestBuilder, max_bytes: usize) -> Result<HttpPayload> {
    let mut response = request.send().context("sending HTTPS request")?;
    let status = response.status();
    let etag = response
        .headers()
        .get(ETAG)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    let last_modified = response
        .headers()
        .get(LAST_MODIFIED)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    let retry_after = response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| parse_retry_after(value, Utc::now()));
    if status == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(HttpPayload {
            status,
            body: Vec::new(),
            etag,
            last_modified,
            retry_after,
        });
    }
    if let Some(length) = response.content_length() {
        if length > max_bytes as u64 {
            bail!("response Content-Length {length} exceeds the {max_bytes}-byte limit");
        }
    }
    let mut body = Vec::new();
    response
        .by_ref()
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut body)
        .context("reading bounded response body")?;
    if body.len() > max_bytes {
        bail!("response body exceeds the {max_bytes}-byte limit");
    }
    Ok(HttpPayload {
        status,
        body,
        etag,
        last_modified,
        retry_after,
    })
}

fn source_due(state: &database::SourceSyncState, now: DateTime<Utc>) -> Result<bool> {
    if !state.enabled {
        return Ok(false);
    }
    if state.last_error.is_some() {
        if let Some(attempt) = state.last_attempt_at.as_deref() {
            let previous = DateTime::parse_from_rfc3339(attempt)
                .with_context(|| format!("invalid stored source attempt time: {attempt}"))?;
            if now.signed_duration_since(previous.with_timezone(&Utc))
                < ChronoDuration::seconds(ERROR_RETRY_SECONDS)
            {
                return Ok(false);
            }
        }
    }
    if state.source_id == "nvd" && state.phase != "idle" {
        return Ok(true);
    }
    let Some(last_success) = state.last_success_at.as_deref() else {
        return Ok(true);
    };
    let previous = DateTime::parse_from_rfc3339(last_success)
        .with_context(|| format!("invalid stored source success time: {last_success}"))?;
    let interval = ChronoDuration::from_std(Duration::from_secs(state.interval_seconds))
        .context("source interval is too large")?;
    Ok(now.signed_duration_since(previous.with_timezone(&Utc)) >= interval)
}

pub fn run_watch(connection: &mut Connection) -> Result<()> {
    eprintln!("OPENRADAR synchronization watcher is active; press Ctrl-C to stop it.");
    loop {
        if !database::sync_is_paused(connection)? {
            let now = Utc::now();
            let due = database::source_sync_states(connection)?
                .into_iter()
                .filter_map(|state| match source_due(&state, now) {
                    Ok(true) => Some(Ok(state.source_id)),
                    Ok(false) => None,
                    Err(error) => Some(Err(error)),
                })
                .collect::<Result<Vec<_>>>()?;
            for source_id in due {
                let result = run_selected(connection, &source_id, None)?;
                if result.failed_sources > 0 {
                    eprintln!(
                        "{} synchronization failed; see `openradar sync status`",
                        source_id
                    );
                }
            }
        }
        thread::sleep(Duration::from_secs(WATCH_POLL_SECONDS));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener},
        path::Path,
        sync::{Arc, Barrier},
    };

    struct MockResponse {
        status: &'static str,
        body: String,
        headers: String,
    }

    fn serve(responses: Vec<MockResponse>) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address: SocketAddr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut requests = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let mut block = [0_u8; 1024];
                loop {
                    let read = stream.read(&mut block).unwrap();
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&block[..read]);
                    if request.windows(4).any(|part| part == b"\r\n\r\n") {
                        break;
                    }
                }
                requests.push(String::from_utf8_lossy(&request).into_owned());
                write!(
                    stream,
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n",
                    response.status,
                    response.body.len(),
                    response.headers
                )
                .unwrap();
                stream.write_all(response.body.as_bytes()).unwrap();
                let _ = stream.flush();
            }
            requests
        });
        (format!("http://{address}"), handle)
    }

    fn response(status: &'static str, body: &str, headers: &str) -> MockResponse {
        MockResponse {
            status,
            body: body.to_string(),
            headers: headers.to_string(),
        }
    }

    fn memory_db() -> Connection {
        database::open(Path::new(":memory:")).unwrap()
    }

    #[test]
    fn source_lease_allows_only_one_concurrent_database_connection() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lease.db");
        drop(database::open(&path).unwrap());

        let barrier = Arc::new(Barrier::new(3));
        let workers = (0..2)
            .map(|_| {
                let path = path.clone();
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    let connection = Connection::open(path).unwrap();
                    connection.busy_timeout(Duration::from_secs(5)).unwrap();
                    barrier.wait();
                    try_acquire_source_lease(&connection, "nvd")
                        .unwrap()
                        .is_some()
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        let acquired = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .filter(|won| *won)
            .count();

        assert_eq!(acquired, 1);
    }

    fn kev_fixture(version: &str, count: usize) -> String {
        if count == 0 {
            return format!(
                r#"{{"catalogVersion":"{version}","dateReleased":"2026-11-27T12:00:00Z","count":0,"vulnerabilities":[]}}"#
            );
        }
        format!(
            r#"{{"catalogVersion":"{version}","dateReleased":"2026-11-27T12:00:00Z","count":1,"vulnerabilities":[{{"cveID":"CVE-2099-10000","vendorProject":"Test-only synthetic fixture","product":"Fixture","vulnerabilityName":"Fixture","dateAdded":"2026-11-27","shortDescription":"Test fixture only","requiredAction":"No action; test data only","dueDate":"2026-12-01","cwes":["CWE-79"],"forensicTriage":"Yes"}}]}}"#
        )
    }

    fn nvd_page(start: u64, total: u64, id: &str, summary: &str, modified: &str) -> String {
        format!(
            r#"{{"startIndex":{start},"totalResults":{total},"resultsPerPage":1,"vulnerabilities":[{{"cve":{{"id":"{id}","published":"2026-11-01T00:00:00.000Z","lastModified":"{modified}","descriptions":[{{"lang":"en","value":"{summary}"}}],"metrics":{{"cvssMetricV31":[{{"cvssData":{{"baseScore":9.8,"baseSeverity":"CRITICAL"}}}}]}}}}}}]}}"#
        )
    }

    fn ripe_fixture(serial: u64, date: &str, rows: &[&str]) -> String {
        let mut ipv4 = 0;
        let mut ipv6 = 0;
        let mut asn = 0;
        for row in rows {
            match row.split('|').nth(2).unwrap() {
                "ipv4" => ipv4 += 1,
                "ipv6" => ipv6 += 1,
                "asn" => asn += 1,
                kind => panic!("unexpected fixture resource type {kind}"),
            }
        }
        format!(
            "2|ripencc|{serial}|{}|19700101|{date}|+0100\n\
             ripencc|*|ipv4|*|{ipv4}|summary\n\
             ripencc|*|ipv6|*|{ipv6}|summary\n\
             ripencc|*|asn|*|{asn}|summary\n{}\n",
            rows.len(),
            rows.join("\n")
        )
    }

    fn ripe_md5_companion(filename: &str, body: &str) -> String {
        format!("MD5 ({filename}) = {:x}\n", Md5::digest(body.as_bytes()))
    }

    #[test]
    fn ripe_iq_sync_validates_checksum_filters_country_and_uses_conditional_requests() {
        let mut db = memory_db();
        let body = ripe_fixture(
            123,
            "20261127",
            &[
                "ripencc|IQ|ipv4|198.51.100.0|256|20250101|allocated|holder-iq",
                "ripencc|US|ipv4|203.0.113.0|256|20250102|allocated|holder-us",
            ],
        );
        let checksum = ripe_md5_companion("snapshot", &body);
        let (base, server) = serve(vec![
            response(
                "200 OK",
                &body,
                "ETag: \"ripe-v1\"\r\nLast-Modified: Fri, 27 Nov 2026 23:11:53 GMT\r\n",
            ),
            response("200 OK", &checksum, ""),
            response("304 Not Modified", "", "ETag: \"ripe-v1\"\r\n"),
        ]);
        let url = format!("{base}/snapshot");

        let first = run_source_at(
            &mut db,
            "rir-iq",
            SyncEndpoints {
                cisa: CISA_KEV_URL,
                nvd: NVD_API_URL,
                ripe: &url,
            },
            None,
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(first.status, "ok");
        assert_eq!(first.records_processed, 1);
        let snapshots = database::list_ripe_iq_snapshots(&db, 10).unwrap();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].total_records, 2);
        assert_eq!(snapshots[0].iq_records, 1);
        assert_eq!(snapshots[0].added, 1);
        let allocation = database::find_allocations(&db, "198.51.100.1".parse().unwrap())
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(allocation.source, "RIPE NCC delegated statistics");
        assert_eq!(allocation.snapshot_date.as_deref(), Some("20261127"));
        assert!(
            database::find_allocations(&db, "203.0.113.1".parse().unwrap())
                .unwrap()
                .is_empty()
        );

        let second = run_source_at(
            &mut db,
            "rir-iq",
            SyncEndpoints {
                cisa: CISA_KEV_URL,
                nvd: NVD_API_URL,
                ripe: &url,
            },
            None,
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(second.status, "not_modified");
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("GET /snapshot HTTP/1.1"));
        assert!(requests[1].starts_with("GET /snapshot.md5 HTTP/1.1"));
        assert!(requests[2]
            .to_ascii_lowercase()
            .contains("if-none-match: \"ripe-v1\""));
    }

    #[test]
    fn malformed_ripe_refresh_keeps_the_last_verified_snapshot() {
        let mut db = memory_db();
        let valid = ripe_fixture(
            123,
            "20261127",
            &["ripencc|IQ|ipv4|198.51.100.0|256|20250101|allocated|holder-iq"],
        );
        let malformed = valid.replace("|256|", "|invalid-count|");
        let responses = vec![
            response("200 OK", &valid, "ETag: \"good\"\r\n"),
            response("200 OK", &ripe_md5_companion("snapshot", &valid), ""),
            response("200 OK", &malformed, "ETag: \"bad\"\r\n"),
            response("200 OK", &ripe_md5_companion("snapshot", &malformed), ""),
        ];
        let (base, server) = serve(responses);
        let url = format!("{base}/snapshot");
        let first = run_source_at(
            &mut db,
            "rir-iq",
            SyncEndpoints {
                cisa: CISA_KEV_URL,
                nvd: NVD_API_URL,
                ripe: &url,
            },
            None,
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(first.status, "ok");
        let failed = run_source_at(
            &mut db,
            "rir-iq",
            SyncEndpoints {
                cisa: CISA_KEV_URL,
                nvd: NVD_API_URL,
                ripe: &url,
            },
            None,
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(failed.status, "failed");
        assert_eq!(database::list_ripe_iq_snapshots(&db, 10).unwrap().len(), 1);
        assert_eq!(
            database::find_allocations(&db, "198.51.100.1".parse().unwrap())
                .unwrap()
                .len(),
            1
        );
        assert!(database::source_sync_states(&db)
            .unwrap()
            .into_iter()
            .find(|state| state.source_id == "rir-iq")
            .unwrap()
            .last_error
            .is_some());
        assert_eq!(server.join().unwrap().len(), 4);
    }

    #[test]
    fn nvd_exact_lookup_uses_cve_filter_and_caches_only_the_returned_record() {
        let mut db = memory_db();
        let fixture_id = "CVE-2099-10000";
        let (url, server) = serve(vec![response(
            "200 OK",
            &nvd_page(
                0,
                1,
                fixture_id,
                "Synthetic exact-lookup fixture",
                "2026-11-25T12:00:00.000Z",
            ),
            "",
        )]);

        let record = lookup_nvd_cve_at(&mut db, &url, fixture_id, Duration::ZERO, Duration::ZERO)
            .unwrap()
            .unwrap();
        let requests = server.join().unwrap();

        assert!(requests[0].contains("GET /?cveIds=CVE-2099-10000 HTTP/1.1"));
        assert!(!requests[0].contains("startIndex="));
        assert!(!requests[0].contains("resultsPerPage="));
        assert_eq!(record.id, fixture_id);
        assert_eq!(record.source_id, "nvd");
        assert_eq!(database::counts(&db).unwrap().vulnerabilities, 1);
        assert_eq!(
            database::get_cve(&db, fixture_id).unwrap().unwrap().summary,
            "Synthetic exact-lookup fixture"
        );
        assert!(database::get_cve(&db, "CVE-2099-10001").unwrap().is_none());
    }

    #[test]
    fn epss_lookup_uses_exact_cve_filter_and_reuses_fresh_attributed_cache() {
        let mut db = memory_db();
        let fixture_id = "CVE-2021-44228";
        let body = format!(
            r#"{{"status":"OK","status-code":200,"total":1,"data":[{{"cve":"{fixture_id}","epss":"0.840000000","percentile":"0.990000000","date":"2026-11-27"}}]}}"#
        );
        let (url, server) = serve(vec![response("200 OK", &body, "")]);

        let score = lookup_epss_score_at(&mut db, &url, fixture_id, Duration::ZERO, Duration::ZERO)
            .unwrap()
            .unwrap();
        assert_eq!(score.cve_id, fixture_id);
        assert!((score.score - 0.84).abs() < 1e-12);
        assert!((score.percentile - 0.99).abs() < 1e-12);
        assert_eq!(score.score_date, "2026-11-27");
        assert_eq!(score.source_id, "first-epss");
        assert_eq!(score.attribution, "FIRST EPSS");
        assert_eq!(score.source_url, format!("{url}?cve={fixture_id}"));
        assert_eq!(
            database::latest_epss_score(&db, fixture_id)
                .unwrap()
                .unwrap()
                .score,
            0.84
        );
        assert_eq!(database::counts(&db).unwrap().vulnerabilities, 0);
        let request = server.join().unwrap().remove(0);
        assert!(request.contains("GET /?cve=CVE-2021-44228 HTTP/1.1"));

        let cached = lookup_epss_score_at(
            &mut db,
            "http://127.0.0.1:1/unreachable",
            fixture_id,
            Duration::ZERO,
            Duration::ZERO,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cached.retrieved_at, score.retrieved_at);
        let state = database::source_sync_states(&db)
            .unwrap()
            .into_iter()
            .find(|item| item.source_id == "first-epss")
            .unwrap();
        assert!(!state.enabled);
        assert!(state.last_success_at.is_some());
        assert_eq!(state.phase, "lookup");
    }

    #[test]
    fn epss_lookup_refreshes_expired_local_score() {
        let mut db = memory_db();
        database::store_epss_score(
            &db,
            "CVE-2021-44228",
            0.10,
            0.50,
            "2026-11-26",
            "https://api.first.org/data/v1/epss?cve=CVE-2021-44228",
        )
        .unwrap();
        db.execute(
            "UPDATE epss_scores SET retrieved_at='2020-01-01T00:00:00Z' WHERE cve_id='CVE-2021-44228'",
            [],
        )
        .unwrap();
        let body = r#"{"status":"OK","status-code":200,"total":1,"data":[{"cve":"CVE-2021-44228","epss":"0.200000000","percentile":"0.600000000","date":"2026-11-27"}]}"#;
        let (url, server) = serve(vec![response("200 OK", body, "")]);

        let score = lookup_epss_score_at(
            &mut db,
            &url,
            "CVE-2021-44228",
            Duration::ZERO,
            Duration::ZERO,
        )
        .unwrap()
        .unwrap();
        assert_eq!(score.score_date, "2026-11-27");
        assert!((score.score - 0.20).abs() < 1e-12);
        assert!(
            database::fresh_epss_score(&db, "CVE-2021-44228", EPSS_CACHE_TTL)
                .unwrap()
                .is_some()
        );
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[test]
    fn epss_lookup_rejects_mismatched_ids_and_invalid_probability_or_date() {
        let fixtures = [
            r#"{"status":"OK","status-code":200,"total":1,"data":[{"cve":"CVE-2021-44229","epss":"0.8","percentile":"0.9","date":"2026-11-27"}]}"#,
            r#"{"status":"OK","status-code":200,"total":1,"data":[{"cve":"CVE-2021-44228","epss":"1.2","percentile":"0.9","date":"2026-11-27"}]}"#,
            r#"{"status":"OK","status-code":200,"total":1,"data":[{"cve":"CVE-2021-44228","epss":"0.8","percentile":"0.9","date":"2026-13-27"}]}"#,
        ];
        for body in fixtures {
            let mut db = memory_db();
            let (url, server) = serve(vec![response("200 OK", body, "")]);
            let result = lookup_epss_score_at(
                &mut db,
                &url,
                "CVE-2021-44228",
                Duration::ZERO,
                Duration::ZERO,
            );
            assert!(result.is_err());
            assert!(database::latest_epss_score(&db, "CVE-2021-44228")
                .unwrap()
                .is_none());
            let state = database::source_sync_states(&db)
                .unwrap()
                .into_iter()
                .find(|item| item.source_id == "first-epss")
                .unwrap();
            assert!(state.last_error.is_some());
            let lease_released: bool = db
                .query_row(
                    "SELECT lease_owner IS NULL FROM source_sync_state WHERE source_id='first-epss'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(lease_released);
            assert_eq!(server.join().unwrap().len(), 1);
        }
    }

    #[test]
    fn epss_lookup_retries_transient_errors_but_stops_on_excessive_retry_after() {
        let mut db = memory_db();
        let body = r#"{"status":"OK","status-code":200,"total":0,"data":[]}"#;
        let (url, server) = serve(vec![
            response("503 Service Unavailable", "", ""),
            response("200 OK", body, ""),
        ]);
        assert!(lookup_epss_score_at(
            &mut db,
            &url,
            "CVE-2021-44228",
            Duration::ZERO,
            Duration::ZERO,
        )
        .unwrap()
        .is_none());
        assert_eq!(server.join().unwrap().len(), 2);

        let mut db = memory_db();
        let (url, server) = serve(vec![response(
            "429 Too Many Requests",
            "",
            "Retry-After: 60\r\n",
        )]);
        let error = lookup_epss_score_at(
            &mut db,
            &url,
            "CVE-2021-44228",
            Duration::ZERO,
            Duration::ZERO,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("beyond the 5s safety limit"));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[test]
    fn cisa_sync_uses_conditional_requests_and_preserves_active_catalog_on_invalid_refresh() {
        let mut db = memory_db();
        let (url, server) = serve(vec![
            response(
                "200 OK",
                &kev_fixture("test-v1", 1),
                "ETag: \"v1\"\r\nLast-Modified: Fri, 27 Nov 2026 12:00:00 GMT\r\n",
            ),
            response("304 Not Modified", "", "ETag: \"v1\"\r\n"),
        ]);
        let first = run_source(
            &mut db,
            "cisa-kev",
            &url,
            NVD_API_URL,
            None,
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(first.status, "ok");
        assert_eq!(database::counts(&db).unwrap().active_kev_entries, 1);
        let active = database::search_kev(&db, "CVE-2099-10000").unwrap();
        assert_eq!(active[0].cwes, vec!["CWE-79"]);
        assert_eq!(active[0].forensic_triage.as_deref(), Some("Yes"));
        assert_eq!(database::search_kev(&db, "CWE-79").unwrap().len(), 1);
        assert_eq!(database::search_kev(&db, "Yes").unwrap().len(), 1);
        let history: (String, Option<String>) = db
            .query_row(
                "SELECT cwes_json,forensic_triage FROM kev_entry_history WHERE cve_id='CVE-2099-10000' AND catalog_version='test-v1'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(history.0, "[\"CWE-79\"]");
        assert_eq!(history.1.as_deref(), Some("Yes"));
        let second = run_source(
            &mut db,
            "cisa-kev",
            &url,
            NVD_API_URL,
            None,
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(second.status, "not_modified");
        assert!(!database::sync_is_paused(&db).unwrap());
        let state = database::source_sync_states(&db).unwrap();
        let cisa = state
            .iter()
            .find(|item| item.source_id == "cisa-kev")
            .unwrap();
        assert_eq!(cisa.etag.as_deref(), Some("\"v1\""));
        assert!(cisa.last_success_at.is_some());
        let requests = server.join().unwrap();
        assert!(requests[1]
            .to_ascii_lowercase()
            .contains("if-none-match: \"v1\""));

        let bad_url = serve(vec![response(
            "200 OK",
            r#"{"catalogVersion":"broken","dateReleased":"2026-11-27T12:00:00Z","count":2,"vulnerabilities":[]}"#,
            "",
        )]);
        let failed = run_source(
            &mut db,
            "cisa-kev",
            &bad_url.0,
            NVD_API_URL,
            None,
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(failed.status, "failed");
        assert_eq!(database::counts(&db).unwrap().active_kev_entries, 1);
        let active = database::search_kev(&db, "CVE-2099-10000").unwrap();
        assert_eq!(active[0].cwes, vec!["CWE-79"]);
        assert_eq!(active[0].forensic_triage.as_deref(), Some("Yes"));
        let cisa = database::source_sync_states(&db)
            .unwrap()
            .into_iter()
            .find(|item| item.source_id == "cisa-kev")
            .unwrap();
        assert!(cisa.last_error.is_some());
        bad_url.1.join().unwrap();
    }

    #[test]
    fn nvd_bootstrap_is_resumable_and_incremental_updates_are_deduplicated() {
        let mut db = memory_db();
        let fixture_id = "CVE-2099-10000";
        let (first_url, first_server) = serve(vec![response(
            "200 OK",
            &nvd_page(
                0,
                2,
                fixture_id,
                "Synthetic test record one",
                "2026-11-25T12:00:00.000Z",
            ),
            "",
        )]);
        let partial = run_source(
            &mut db,
            "nvd",
            CISA_KEV_URL,
            &first_url,
            Some(1),
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(partial.status, "partial");
        assert_eq!(partial.cursor, 1);
        assert_eq!(database::counts(&db).unwrap().vulnerabilities, 1);
        first_server.join().unwrap();

        let (resume_url, resume_server) = serve(vec![response(
            "200 OK",
            &nvd_page(
                1,
                2,
                "CVE-2099-10001",
                "Synthetic test record two",
                "2026-11-25T12:01:00.000Z",
            ),
            "",
        )]);
        let resumed = run_source(
            &mut db,
            "nvd",
            CISA_KEV_URL,
            &resume_url,
            None,
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(resumed.status, "ok");
        assert_eq!(database::counts(&db).unwrap().vulnerabilities, 2);
        resume_server.join().unwrap();

        let (delta_url, delta_server) = serve(vec![response(
            "200 OK",
            &nvd_page(
                0,
                1,
                fixture_id,
                "Updated synthetic test record",
                "2026-11-27T12:00:00.000Z",
            ),
            "",
        )]);
        let delta = run_source(
            &mut db,
            "nvd",
            CISA_KEV_URL,
            &delta_url,
            None,
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(delta.status, "ok");
        let record = database::get_cve(&db, fixture_id).unwrap().unwrap();
        assert_eq!(record.summary, "Updated synthetic test record");
        assert_eq!(record.modified.as_deref(), Some("2026-11-27T12:00:00.000Z"));
        assert_eq!(record.source_id, "nvd");
        assert!(record.source_url.unwrap().contains(fixture_id));
        assert_eq!(database::counts(&db).unwrap().vulnerabilities, 2);
        let request = delta_server.join().unwrap().remove(0);
        assert!(request.contains("lastModStartDate="));
        assert!(request.contains("lastModEndDate="));
    }

    #[test]
    fn interrupted_nvd_delta_restarts_from_zero_after_result_set_changes() {
        let mut db = memory_db();
        let existing = database::CveRecord {
            id: "CVE-2099-10003".to_string(),
            summary: "Previously committed delta fixture".to_string(),
            published: Some("2026-11-01T00:00:00.000Z".to_string()),
            modified: Some("2026-11-27T11:00:00.000Z".to_string()),
            severity: None,
            cvss: None,
            kev: false,
            source: "NVD CVE API".to_string(),
            source_id: "nvd".to_string(),
            source_url: Some("https://nvd.nist.gov/vuln/detail/CVE-2099-10003".to_string()),
        };
        database::upsert_cve(&db, &existing).unwrap();
        db.execute(
            "UPDATE source_sync_state SET phase='delta',cursor=1,total=2,items_synced=1,
             watermark='2026-11-27T11:00:00.000Z',window_start='2026-11-27T10:00:00.000Z',
             window_end='2026-11-27T12:00:00.000Z' WHERE source_id='nvd'",
            [],
        )
        .unwrap();

        let (url, server) = serve(vec![response(
            "200 OK",
            &nvd_page(
                0,
                1,
                "CVE-2099-10004",
                "Result after delta set changed",
                "2026-11-27T11:30:00.000Z",
            ),
            "",
        )]);
        let result = run_source(
            &mut db,
            "nvd",
            CISA_KEV_URL,
            &url,
            None,
            Duration::ZERO,
            Duration::ZERO,
        );

        assert_eq!(result.status, "ok");
        assert_eq!(database::counts(&db).unwrap().vulnerabilities, 2);
        let request = server.join().unwrap().remove(0);
        assert!(request.contains("startIndex=0"));
        assert!(request.contains("lastModStartDate="));
    }

    #[test]
    fn malformed_nvd_page_keeps_cursor_and_records_outage_without_partial_rows() {
        let mut db = memory_db();
        let (url, server) = serve(vec![response(
            "200 OK",
            r#"{"startIndex":0,"totalResults":1,"vulnerabilities":"wrong-type"}"#,
            "",
        )]);
        let result = run_source(
            &mut db,
            "nvd",
            CISA_KEV_URL,
            &url,
            None,
            Duration::ZERO,
            Duration::ZERO,
        );
        assert_eq!(result.status, "failed");
        assert_eq!(database::counts(&db).unwrap().vulnerabilities, 0);
        let nvd = database::source_sync_states(&db)
            .unwrap()
            .into_iter()
            .find(|item| item.source_id == "nvd")
            .unwrap();
        assert_eq!(nvd.cursor, 0);
        assert!(nvd.last_error.unwrap().contains("vulnerabilities array"));
        server.join().unwrap();
    }

    #[test]
    fn failed_later_nvd_page_preserves_committed_rows_and_resume_cursor() {
        let mut db = memory_db();
        let fixture_id = "CVE-2099-10002";
        let (url, server) = serve(vec![
            response(
                "200 OK",
                &nvd_page(
                    0,
                    2,
                    fixture_id,
                    "Committed synthetic record",
                    "2026-11-25T12:00:00.000Z",
                ),
                "",
            ),
            response("503 Service Unavailable", "", ""),
            response("503 Service Unavailable", "", ""),
            response("503 Service Unavailable", "", ""),
        ]);
        let result = run_source(
            &mut db,
            "nvd",
            CISA_KEV_URL,
            &url,
            None,
            Duration::ZERO,
            Duration::ZERO,
        );

        assert_eq!(result.status, "failed");
        assert_eq!(database::counts(&db).unwrap().vulnerabilities, 1);
        let record = database::get_cve(&db, fixture_id).unwrap().unwrap();
        assert_eq!(record.summary, "Committed synthetic record");
        let nvd = database::source_sync_states(&db)
            .unwrap()
            .into_iter()
            .find(|item| item.source_id == "nvd")
            .unwrap();
        assert_eq!(nvd.cursor, 1);
        assert!(nvd.last_error.is_some());
        assert_eq!(server.join().unwrap().len(), 4);
    }

    #[test]
    fn bounded_http_client_retries_a_transient_server_error() {
        let (url, server) = serve(vec![
            response("503 Service Unavailable", "", ""),
            response("200 OK", "{}", ""),
        ]);
        let result = http_get(
            &http_client().unwrap(),
            &url,
            &[],
            &[],
            1024,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(result.status, reqwest::StatusCode::OK);
        assert_eq!(result.body, b"{}");
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[test]
    fn retry_after_accepts_seconds_and_http_dates_without_shortening_delay() {
        let now = DateTime::parse_from_rfc3339("2026-11-27T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let requested = Duration::from_secs(120);
        assert_eq!(parse_retry_after("120", now), Some(requested));
        assert_eq!(
            parse_retry_after("Fri, 27 Nov 2026 12:02:00 GMT", now),
            Some(requested)
        );
        assert_eq!(
            retry_delay(0, Duration::from_secs(1), Some(requested)),
            requested
        );
        assert_eq!(
            parse_retry_after("Fri, 27 Nov 2026 11:59:00 GMT", now),
            Some(Duration::ZERO)
        );
    }
}
