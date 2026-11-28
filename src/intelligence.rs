use crate::{database, sync, vulnerability};
use anyhow::{Context, Result};
use chrono::{SecondsFormat, Utc};
use rusqlite::Connection;
use serde::Serialize;

const CISA_KEV_SOURCE_URL: &str = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";

#[derive(Debug, Serialize)]
pub struct SourceLookup<T> {
    pub status: &'static str,
    pub data: Option<T>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CisaKevEvidence {
    pub source_id: &'static str,
    pub source_url: &'static str,
    pub membership: &'static str,
    pub last_successful_refresh_at: Option<String>,
    pub refresh: Option<sync::SourceRunSummary>,
    pub refresh_error: Option<String>,
    pub entry: Option<database::KevEntry>,
}

#[derive(Debug, Serialize)]
pub struct CveIntelligenceReport {
    pub cve_id: String,
    pub generated_at: String,
    pub interpretation: &'static str,
    pub nvd: SourceLookup<database::CveRecord>,
    pub cisa_kev: CisaKevEvidence,
    pub epss: SourceLookup<database::EpssScore>,
}

/// Retrieve independent CVE evidence without associating it with any asset.
/// Online mode queries NVD and EPSS by the exact CVE ID and refreshes CISA KEV.
/// Source failures are returned alongside the other sources' results.
pub fn lookup_cve_intelligence(
    connection: &mut Connection,
    cve_id: &str,
    online: bool,
) -> Result<CveIntelligenceReport> {
    let cve_id = vulnerability::parse_cve_id(cve_id)?;

    let (refresh, refresh_error) = if online {
        match sync::run_selected(connection, "cisa-kev", None) {
            Ok(summary) => (summary.sources.into_iter().next(), None),
            Err(error) => (None, Some(format!("{error:#}"))),
        }
    } else {
        (None, None)
    };

    let nvd = if online {
        source_lookup(
            sync::lookup_nvd_cve(connection, &cve_id),
            "found",
            "no_match",
        )
    } else {
        source_lookup(
            database::get_cve(connection, &cve_id).context("reading cached NVD record"),
            "cached",
            "not_cached",
        )
    };

    let epss = if online {
        source_lookup(
            sync::lookup_epss_score(connection, &cve_id),
            "scored",
            "no_score",
        )
    } else {
        source_lookup(
            database::latest_epss_score(connection, &cve_id)
                .context("reading cached FIRST EPSS score"),
            "cached",
            "not_cached",
        )
    };

    let sync_status = sync::status(connection)?;
    let last_successful_refresh_at = sync_status
        .sources
        .iter()
        .find(|state| state.source_id == "cisa-kev")
        .and_then(|state| state.last_success_at.clone());
    let entry = database::search_kev(connection, &cve_id)?
        .into_iter()
        .find(|entry| entry.cve_id.eq_ignore_ascii_case(&cve_id));
    let membership = if entry.is_some() {
        "listed_in_local_catalog"
    } else if last_successful_refresh_at.is_some() {
        "not_listed_in_last_successful_snapshot"
    } else {
        "unknown_no_successful_snapshot"
    };

    Ok(CveIntelligenceReport {
        cve_id,
        generated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        interpretation: "Provider and local-catalog advisory evidence only; these results do not establish software installation, asset exposure, or vulnerability of any device.",
        nvd,
        cisa_kev: CisaKevEvidence {
            source_id: "cisa-kev",
            source_url: CISA_KEV_SOURCE_URL,
            membership,
            last_successful_refresh_at,
            refresh,
            refresh_error,
            entry,
        },
        epss,
    })
}

fn source_lookup<T>(
    result: Result<Option<T>>,
    found_status: &'static str,
    empty_status: &'static str,
) -> SourceLookup<T> {
    match result {
        Ok(Some(data)) => SourceLookup {
            status: found_status,
            data: Some(data),
            error: None,
        },
        Ok(None) => SourceLookup {
            status: empty_status,
            data: None,
            error: None,
        },
        Err(error) => SourceLookup {
            status: "error",
            data: None,
            error: Some(format!("{error:#}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn offline_report_distinguishes_uncached_from_negative_findings() {
        let mut connection = database::open(Path::new(":memory:")).unwrap();
        let report = lookup_cve_intelligence(&mut connection, "cve-2024-12345", false).unwrap();
        assert_eq!(report.cve_id, "CVE-2024-12345");
        assert_eq!(report.nvd.status, "not_cached");
        assert_eq!(report.epss.status, "not_cached");
        assert_eq!(report.cisa_kev.membership, "unknown_no_successful_snapshot");
        assert!(report.cisa_kev.refresh.is_none());
        assert!(report.interpretation.contains("do not establish"));
    }

    #[test]
    fn source_lookup_keeps_empty_and_error_states_distinct() {
        let empty: SourceLookup<String> = source_lookup(Ok(None), "found", "no_match");
        assert_eq!(empty.status, "no_match");
        assert!(empty.data.is_none());
        assert!(empty.error.is_none());

        let failed: SourceLookup<String> = source_lookup(
            Err(anyhow::anyhow!("provider timeout")),
            "found",
            "no_match",
        );
        assert_eq!(failed.status, "error");
        assert!(failed.data.is_none());
        assert!(failed
            .error
            .as_deref()
            .unwrap()
            .contains("provider timeout"));
    }
}
