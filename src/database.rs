use crate::allocation::{numeric_ip, DelegatedRecord};
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::{net::IpAddr, path::Path, time::Duration};

#[derive(Debug, Serialize)]
pub struct AllocationMatch {
    pub registry: String,
    pub country: String,
    pub resource_type: String,
    pub start_ip: String,
    pub end_ip: String,
    pub prefix_len: Option<u8>,
    pub status: String,
    pub allocation_date: String,
}

#[derive(Debug, Serialize)]
pub struct Observation {
    pub kind: String,
    pub source: String,
    pub observed_at: String,
    pub evidence_json: String,
    pub authorized: bool,
}

#[derive(Debug, Serialize)]
pub struct CveRecord {
    pub id: String,
    pub summary: String,
    pub published: Option<String>,
    pub modified: Option<String>,
    pub severity: Option<String>,
    pub cvss: Option<f64>,
    pub kev: bool,
    pub source: String,
    pub source_id: String,
    pub source_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SourceSyncState {
    pub source_id: String,
    pub enabled: bool,
    pub interval_seconds: u64,
    pub phase: String,
    pub cursor: u64,
    pub total: Option<u64>,
    pub items_synced: u64,
    pub last_attempt_at: Option<String>,
    pub last_success_at: Option<String>,
    pub last_error: Option<String>,
    pub etag: Option<String>,
    pub http_last_modified: Option<String>,
    pub last_request_at: Option<String>,
    pub watermark: Option<String>,
    pub window_start: Option<String>,
    pub window_end: Option<String>,
}

#[derive(Debug, Default)]
pub struct SyncResponseMetadata {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KevEntry {
    pub cve_id: String,
    pub vendor_project: String,
    pub product: String,
    pub vulnerability_name: String,
    pub date_added: String,
    pub short_description: String,
    pub required_action: String,
    pub due_date: Option<String>,
    pub known_ransomware_campaign_use: Option<String>,
    pub notes: Option<String>,
}

pub fn open(path: &Path) -> Result<Connection> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating database directory {}", parent.display()))?;
    }
    let mut connection =
        Connection::open(path).with_context(|| format!("opening database {}", path.display()))?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.pragma_update(None, "foreign_keys", "ON")?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    migrate(&mut connection)?;
    Ok(connection)
}

fn migrate(connection: &mut Connection) -> Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
         CREATE TABLE IF NOT EXISTS allocations(
            id INTEGER PRIMARY KEY, registry TEXT NOT NULL, country TEXT NOT NULL, resource_type TEXT NOT NULL,
            start_ip TEXT NOT NULL, end_ip TEXT NOT NULL, ip_version INTEGER NOT NULL,
            start_num TEXT NOT NULL, end_num TEXT NOT NULL, prefix_len INTEGER, status TEXT NOT NULL,
            allocation_date TEXT NOT NULL, source TEXT NOT NULL, imported_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
            UNIQUE(registry,country,resource_type,start_ip,end_ip,status,source));
         CREATE INDEX IF NOT EXISTS idx_allocations_country ON allocations(country,ip_version);
         CREATE INDEX IF NOT EXISTS idx_allocations_range ON allocations(ip_version,start_num,end_num);
         CREATE TABLE IF NOT EXISTS observations(
            id INTEGER PRIMARY KEY, ip TEXT NOT NULL, ip_version INTEGER NOT NULL, kind TEXT NOT NULL,
            source TEXT NOT NULL, observed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
            evidence_json TEXT NOT NULL DEFAULT '{}', authorized INTEGER NOT NULL DEFAULT 0 CHECK(authorized IN (0,1)),
            UNIQUE(ip,kind,source,evidence_json));
         CREATE INDEX IF NOT EXISTS idx_observations_ip ON observations(ip);
         CREATE TABLE IF NOT EXISTS vulnerabilities(
            id TEXT PRIMARY KEY, summary TEXT NOT NULL DEFAULT '', published TEXT, severity TEXT, cvss REAL,
            kev INTEGER NOT NULL DEFAULT 0 CHECK(kev IN (0,1)), source TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
         CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity, published);
         CREATE TABLE IF NOT EXISTS kev_entries(
            cve_id TEXT PRIMARY KEY, vendor_project TEXT NOT NULL, product TEXT NOT NULL,
            vulnerability_name TEXT NOT NULL, date_added TEXT NOT NULL, short_description TEXT NOT NULL,
            required_action TEXT NOT NULL, due_date TEXT, known_ransomware_campaign_use TEXT, notes TEXT,
            catalog_version TEXT NOT NULL, date_released TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)));
         CREATE INDEX IF NOT EXISTS idx_kev_active_date ON kev_entries(active,date_added);
         CREATE INDEX IF NOT EXISTS idx_kev_product ON kev_entries(product,vendor_project);
         CREATE TABLE IF NOT EXISTS kev_entry_history(
            cve_id TEXT NOT NULL, catalog_version TEXT NOT NULL, vendor_project TEXT NOT NULL, product TEXT NOT NULL,
            vulnerability_name TEXT NOT NULL, date_added TEXT NOT NULL, short_description TEXT NOT NULL,
            required_action TEXT NOT NULL, due_date TEXT, known_ransomware_campaign_use TEXT, notes TEXT,
            date_released TEXT NOT NULL, PRIMARY KEY(cve_id,catalog_version));
         CREATE TABLE IF NOT EXISTS kev_catalog_imports(
            catalog_version TEXT PRIMARY KEY, date_released TEXT NOT NULL, declared_count INTEGER NOT NULL,
            imported_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
         INSERT OR IGNORE INTO schema_migrations(version) VALUES (1),(2),(3);"
    ).context("applying database schema")?;
    let version: i64 = connection.query_row(
        "SELECT COALESCE(MAX(version),0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    if version < 4 {
        let transaction = connection
            .transaction()
            .context("starting online-sync schema migration")?;
        transaction.execute_batch(
            "ALTER TABLE vulnerabilities ADD COLUMN modified TEXT;
             CREATE TABLE vulnerability_sources(
                cve_id TEXT NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
                source_id TEXT NOT NULL,
                source_url TEXT,
                source_published TEXT,
                source_modified TEXT,
                fetched_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                PRIMARY KEY(cve_id,source_id));
             CREATE INDEX idx_vulnerability_sources_source ON vulnerability_sources(source_id,fetched_at);
             CREATE TABLE source_sync_state(
                source_id TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
                interval_seconds INTEGER NOT NULL,
                phase TEXT NOT NULL DEFAULT 'idle',
                cursor INTEGER NOT NULL DEFAULT 0,
                total INTEGER,
                items_synced INTEGER NOT NULL DEFAULT 0,
                last_attempt_at TEXT,
                last_success_at TEXT,
                last_error TEXT,
                etag TEXT,
                http_last_modified TEXT,
                last_request_at TEXT,
                watermark TEXT,
                window_start TEXT,
                window_end TEXT,
                lease_owner TEXT,
                lease_until INTEGER);
             CREATE TABLE sync_control(
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                paused INTEGER NOT NULL DEFAULT 0 CHECK(paused IN (0,1)));
             INSERT INTO sync_control(singleton,paused) VALUES(1,0);
             INSERT INTO source_sync_state(source_id,interval_seconds,phase) VALUES
                ('nvd',7200,'bootstrap'),('cisa-kev',21600,'snapshot');
             INSERT INTO schema_migrations(version) VALUES(4);",
        )
        .context("applying online-sync schema migration")?;
        transaction
            .commit()
            .context("committing online-sync schema migration")?;
    }
    Ok(())
}

pub fn import_allocation(
    connection: &Connection,
    record: &DelegatedRecord,
    source: &str,
) -> Result<bool> {
    let changed = connection.execute(
        "INSERT OR IGNORE INTO allocations(registry,country,resource_type,start_ip,end_ip,ip_version,start_num,end_num,prefix_len,status,allocation_date,source)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![record.registry,record.country,record.resource_type,record.start_ip,record.end_ip,record.ip_version,record.start_num,record.end_num,record.prefix_len,record.status,record.allocation_date,source],
    )?;
    Ok(changed > 0)
}

pub fn find_allocations(connection: &Connection, ip: IpAddr) -> Result<Vec<AllocationMatch>> {
    let (version, number) = numeric_ip(ip);
    let mut statement = connection.prepare(
        "SELECT registry,country,resource_type,start_ip,end_ip,prefix_len,status,allocation_date
         FROM allocations WHERE ip_version=?1 AND start_num<=?2 AND end_num>=?2
         ORDER BY length(start_num) ASC, start_num ASC LIMIT 100",
    )?;
    let rows = statement.query_map(params![version, number], |row| {
        Ok(AllocationMatch {
            registry: row.get(0)?,
            country: row.get(1)?,
            resource_type: row.get(2)?,
            start_ip: row.get(3)?,
            end_ip: row.get(4)?,
            prefix_len: row.get(5)?,
            status: row.get(6)?,
            allocation_date: row.get(7)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("reading allocation matches")
}

pub fn add_observation(
    connection: &Connection,
    ip: IpAddr,
    kind: &str,
    source: &str,
    evidence_json: &str,
    authorized: bool,
) -> Result<bool> {
    let _: serde_json::Value =
        serde_json::from_str(evidence_json).context("evidence must be valid JSON")?;
    let (version, _) = numeric_ip(ip);
    let changed = connection.execute(
        "INSERT OR IGNORE INTO observations(ip,ip_version,kind,source,evidence_json,authorized) VALUES(?1,?2,?3,?4,?5,?6)",
        params![ip.to_string(),version,kind,source,evidence_json,authorized],
    )?;
    Ok(changed > 0)
}

pub fn observations_for_ip(connection: &Connection, ip: IpAddr) -> Result<Vec<Observation>> {
    let mut statement = connection.prepare("SELECT kind,source,observed_at,evidence_json,authorized FROM observations WHERE ip=?1 ORDER BY observed_at DESC")?;
    let rows = statement.query_map([ip.to_string()], |row| {
        Ok(Observation {
            kind: row.get(0)?,
            source: row.get(1)?,
            observed_at: row.get(2)?,
            evidence_json: row.get(3)?,
            authorized: row.get::<_, i64>(4)? != 0,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("reading observations")
}

pub fn upsert_cve(connection: &Connection, record: &CveRecord) -> Result<()> {
    connection.execute(
        "INSERT INTO vulnerabilities(id,summary,published,severity,cvss,kev,source,modified) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
         ON CONFLICT(id) DO UPDATE SET
            summary=CASE WHEN (instr(excluded.source,'NVD')>0 AND excluded.summary<>'') OR vulnerabilities.summary='' THEN excluded.summary ELSE vulnerabilities.summary END,
            published=CASE WHEN instr(excluded.source,'NVD')>0 THEN COALESCE(excluded.published,vulnerabilities.published) ELSE COALESCE(vulnerabilities.published,excluded.published) END,
            severity=COALESCE(excluded.severity,vulnerabilities.severity), cvss=COALESCE(excluded.cvss,vulnerabilities.cvss),
            kev=MAX(vulnerabilities.kev,excluded.kev),
            source=CASE WHEN instr(vulnerabilities.source,excluded.source)>0 THEN vulnerabilities.source ELSE vulnerabilities.source||'; '||excluded.source END,
            modified=CASE WHEN excluded.modified IS NULL THEN vulnerabilities.modified WHEN vulnerabilities.modified IS NULL OR excluded.modified>=vulnerabilities.modified THEN excluded.modified ELSE vulnerabilities.modified END,
            updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')",
        params![record.id,record.summary,record.published,record.severity,record.cvss,record.kev,record.source,record.modified],
    )?;
    connection.execute(
        "INSERT INTO vulnerability_sources(cve_id,source_id,source_url,source_published,source_modified)
         VALUES(?1,?2,?3,?4,?5)
         ON CONFLICT(cve_id,source_id) DO UPDATE SET
            source_url=COALESCE(excluded.source_url,vulnerability_sources.source_url),
            source_published=COALESCE(excluded.source_published,vulnerability_sources.source_published),
            source_modified=COALESCE(excluded.source_modified,vulnerability_sources.source_modified),
            fetched_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')",
        params![record.id,record.source_id,record.source_url,record.published,record.modified],
    )?;
    Ok(())
}

pub fn import_kev_snapshot(
    connection: &mut Connection,
    entries: &[KevEntry],
    catalog_version: &str,
    date_released: &str,
    declared_count: usize,
) -> Result<()> {
    import_kev_snapshot_with_sync(
        connection,
        entries,
        catalog_version,
        date_released,
        declared_count,
        None,
    )
}

pub fn import_kev_snapshot_with_sync(
    connection: &mut Connection,
    entries: &[KevEntry],
    catalog_version: &str,
    date_released: &str,
    declared_count: usize,
    sync_metadata: Option<&SyncResponseMetadata>,
) -> Result<()> {
    let transaction = connection
        .transaction()
        .context("starting CISA KEV import transaction")?;
    transaction.execute("UPDATE kev_entries SET active=0", [])?;
    for entry in entries {
        transaction.execute(
            "INSERT INTO kev_entries(cve_id,vendor_project,product,vulnerability_name,date_added,short_description,required_action,due_date,known_ransomware_campaign_use,notes,catalog_version,date_released,active)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,1)
             ON CONFLICT(cve_id) DO UPDATE SET vendor_project=excluded.vendor_project,product=excluded.product,
             vulnerability_name=excluded.vulnerability_name,date_added=excluded.date_added,short_description=excluded.short_description,
             required_action=excluded.required_action,due_date=excluded.due_date,known_ransomware_campaign_use=excluded.known_ransomware_campaign_use,
             notes=excluded.notes,catalog_version=excluded.catalog_version,date_released=excluded.date_released,active=1",
            params![entry.cve_id,entry.vendor_project,entry.product,entry.vulnerability_name,entry.date_added,entry.short_description,
                entry.required_action,entry.due_date,entry.known_ransomware_campaign_use,entry.notes,catalog_version,date_released],
        )?;
        transaction.execute(
            "INSERT INTO kev_entry_history(cve_id,catalog_version,vendor_project,product,vulnerability_name,date_added,short_description,required_action,due_date,known_ransomware_campaign_use,notes,date_released)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
             ON CONFLICT(cve_id,catalog_version) DO UPDATE SET vendor_project=excluded.vendor_project,product=excluded.product,
             vulnerability_name=excluded.vulnerability_name,date_added=excluded.date_added,short_description=excluded.short_description,
             required_action=excluded.required_action,due_date=excluded.due_date,known_ransomware_campaign_use=excluded.known_ransomware_campaign_use,
             notes=excluded.notes,date_released=excluded.date_released",
            params![entry.cve_id,catalog_version,entry.vendor_project,entry.product,entry.vulnerability_name,entry.date_added,entry.short_description,
                entry.required_action,entry.due_date,entry.known_ransomware_campaign_use,entry.notes,date_released],
        )?;
        let summary = format!("{}: {}", entry.vulnerability_name, entry.short_description);
        upsert_cve(
            &transaction,
            &CveRecord {
                id: entry.cve_id.clone(),
                summary,
                published: None,
                modified: None,
                severity: None,
                cvss: None,
                kev: true,
                source: "CISA KEV".to_string(),
                source_id: "cisa-kev".to_string(),
                source_url: Some(
                    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog".to_string(),
                ),
            },
        )?;
    }
    transaction.execute(
        "UPDATE vulnerabilities SET kev=CASE WHEN EXISTS(SELECT 1 FROM kev_entries WHERE kev_entries.cve_id=vulnerabilities.id AND active=1) THEN 1 ELSE 0 END",
        [],
    )?;
    transaction.execute(
        "INSERT INTO kev_catalog_imports(catalog_version,date_released,declared_count) VALUES(?1,?2,?3)
         ON CONFLICT(catalog_version) DO UPDATE SET date_released=excluded.date_released,declared_count=excluded.declared_count,imported_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')",
        params![catalog_version,date_released,declared_count],
    )?;
    if let Some(metadata) = sync_metadata {
        transaction.execute(
            "UPDATE source_sync_state SET last_attempt_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),
             last_success_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),last_error=NULL,
             etag=COALESCE(?1,etag),http_last_modified=COALESCE(?2,http_last_modified),
             items_synced=?3,cursor=0,total=?3,phase='snapshot'
             WHERE source_id='cisa-kev'",
            params![metadata.etag, metadata.last_modified, declared_count as i64],
        )?;
    }
    transaction
        .commit()
        .context("committing CISA KEV snapshot")?;
    Ok(())
}

pub fn record_source_not_modified(
    connection: &Connection,
    source_id: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> Result<()> {
    let changed = connection.execute(
        "UPDATE source_sync_state SET last_attempt_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),
         last_success_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),last_error=NULL,
         etag=COALESCE(?1,etag),http_last_modified=COALESCE(?2,http_last_modified)
         WHERE source_id=?3",
        params![etag, last_modified, source_id],
    )?;
    if changed == 0 {
        bail!("unknown synchronization source: {source_id}");
    }
    Ok(())
}

pub fn search_kev(connection: &Connection, query: &str) -> Result<Vec<KevEntry>> {
    let pattern = format!("%{}%", query.replace('%', "\\%").replace('_', "\\_"));
    let mut statement = connection.prepare(
        "SELECT cve_id,vendor_project,product,vulnerability_name,date_added,short_description,required_action,due_date,known_ransomware_campaign_use,notes
         FROM kev_entries WHERE active=1 AND (cve_id LIKE ?1 ESCAPE '\\' OR vendor_project LIKE ?1 ESCAPE '\\' OR product LIKE ?1 ESCAPE '\\' OR vulnerability_name LIKE ?1 ESCAPE '\\' OR short_description LIKE ?1 ESCAPE '\\')
         ORDER BY date_added DESC,cve_id ASC LIMIT 200",
    )?;
    let rows = statement.query_map([pattern], |row| {
        Ok(KevEntry {
            cve_id: row.get(0)?,
            vendor_project: row.get(1)?,
            product: row.get(2)?,
            vulnerability_name: row.get(3)?,
            date_added: row.get(4)?,
            short_description: row.get(5)?,
            required_action: row.get(6)?,
            due_date: row.get(7)?,
            known_ransomware_campaign_use: row.get(8)?,
            notes: row.get(9)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("searching active CISA KEV entries")
}

pub fn search_cves(
    connection: &Connection,
    query: &str,
    severity: Option<&str>,
) -> Result<Vec<CveRecord>> {
    let pattern = format!("%{}%", query.replace('%', "\\%").replace('_', "\\_"));
    let mut statement = connection.prepare(
        "SELECT v.id,v.summary,v.published,v.modified,v.severity,v.cvss,v.kev,v.source,
            COALESCE((SELECT source_id FROM vulnerability_sources WHERE cve_id=v.id ORDER BY fetched_at DESC LIMIT 1),'unknown'),
            (SELECT source_url FROM vulnerability_sources WHERE cve_id=v.id ORDER BY fetched_at DESC LIMIT 1)
         FROM vulnerabilities v
         WHERE (v.id LIKE ?1 ESCAPE '\\' OR v.summary LIKE ?1 ESCAPE '\\') AND (?2 IS NULL OR upper(v.severity)=upper(?2))
         ORDER BY v.published DESC,v.id ASC LIMIT 200"
    )?;
    let rows = statement.query_map(params![pattern, severity], |row| {
        Ok(CveRecord {
            id: row.get(0)?,
            summary: row.get(1)?,
            published: row.get(2)?,
            modified: row.get(3)?,
            severity: row.get(4)?,
            cvss: row.get(5)?,
            kev: row.get::<_, i64>(6)? != 0,
            source: row.get(7)?,
            source_id: row.get(8)?,
            source_url: row.get(9)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("searching vulnerability records")
}

pub fn get_cve(connection: &Connection, id: &str) -> Result<Option<CveRecord>> {
    connection.query_row("SELECT v.id,v.summary,v.published,v.modified,v.severity,v.cvss,v.kev,v.source,
        COALESCE((SELECT source_id FROM vulnerability_sources WHERE cve_id=v.id ORDER BY fetched_at DESC LIMIT 1),'unknown'),
        (SELECT source_url FROM vulnerability_sources WHERE cve_id=v.id ORDER BY fetched_at DESC LIMIT 1)
        FROM vulnerabilities v WHERE upper(v.id)=upper(?1)", [id], |row| Ok(CveRecord {
        id: row.get(0)?, summary: row.get(1)?, published: row.get(2)?, modified: row.get(3)?, severity: row.get(4)?, cvss: row.get(5)?, kev: row.get::<_, i64>(6)? != 0, source: row.get(7)?, source_id: row.get(8)?, source_url: row.get(9)?,
    })).optional().context("looking up CVE")
}

pub fn source_sync_states(connection: &Connection) -> Result<Vec<SourceSyncState>> {
    let mut statement = connection.prepare(
        "SELECT source_id,enabled,interval_seconds,phase,cursor,total,items_synced,
                last_attempt_at,last_success_at,last_error,etag,http_last_modified,
                last_request_at,watermark,window_start,window_end
         FROM source_sync_state ORDER BY source_id",
    )?;
    let rows = statement.query_map([], |row| {
        let interval: i64 = row.get(2)?;
        let cursor: i64 = row.get(4)?;
        let total: Option<i64> = row.get(5)?;
        let items: i64 = row.get(6)?;
        Ok(SourceSyncState {
            source_id: row.get(0)?,
            enabled: row.get::<_, i64>(1)? != 0,
            interval_seconds: interval.max(0) as u64,
            phase: row.get(3)?,
            cursor: cursor.max(0) as u64,
            total: total.map(|value| value.max(0) as u64),
            items_synced: items.max(0) as u64,
            last_attempt_at: row.get(7)?,
            last_success_at: row.get(8)?,
            last_error: row.get(9)?,
            etag: row.get(10)?,
            http_last_modified: row.get(11)?,
            last_request_at: row.get(12)?,
            watermark: row.get(13)?,
            window_start: row.get(14)?,
            window_end: row.get(15)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("reading source synchronization status")
}

pub fn sync_is_paused(connection: &Connection) -> Result<bool> {
    connection
        .query_row(
            "SELECT paused FROM sync_control WHERE singleton=1",
            [],
            |row| Ok(row.get::<_, i64>(0)? != 0),
        )
        .context("reading synchronization pause state")
}

pub fn set_sync_paused(connection: &Connection, paused: bool) -> Result<()> {
    connection
        .execute(
            "UPDATE sync_control SET paused=?1 WHERE singleton=1",
            [paused],
        )
        .context("updating synchronization pause state")?;
    Ok(())
}

pub fn set_source_interval(
    connection: &Connection,
    source_id: &str,
    interval_seconds: u64,
) -> Result<()> {
    if interval_seconds == 0 || interval_seconds > 604_800 {
        bail!("source interval must be between 1 second and 7 days");
    }
    if source_id == "nvd" && interval_seconds < 7_200 {
        bail!("NVD scheduled synchronization must be at least 2 hours apart");
    }
    let changed = connection.execute(
        "UPDATE source_sync_state SET interval_seconds=?1 WHERE source_id=?2",
        params![interval_seconds, source_id],
    )?;
    if changed == 0 {
        bail!("unknown synchronization source: {source_id}");
    }
    Ok(())
}

pub fn record_sync_error(connection: &Connection, source_id: &str, error: &str) -> Result<()> {
    let safe_error = error.chars().take(500).collect::<String>();
    let changed = connection.execute(
        "UPDATE source_sync_state SET last_attempt_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),last_error=?1 WHERE source_id=?2",
        params![safe_error, source_id],
    )?;
    if changed == 0 {
        bail!("unknown synchronization source: {source_id}");
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct Counts {
    pub allocations: u64,
    pub observations: u64,
    pub vulnerabilities: u64,
    pub active_kev_entries: u64,
}

pub fn counts(connection: &Connection) -> Result<Counts> {
    Ok(Counts {
        allocations: connection.query_row("SELECT count(*) FROM allocations", [], |r| r.get(0))?,
        observations: connection
            .query_row("SELECT count(*) FROM observations", [], |r| r.get(0))?,
        vulnerabilities: connection
            .query_row("SELECT count(*) FROM vulnerabilities", [], |r| r.get(0))?,
        active_kev_entries: connection.query_row(
            "SELECT count(*) FROM kev_entries WHERE active=1",
            [],
            |r| r.get(0),
        )?,
    })
}

pub fn integrity_check(connection: &Connection) -> Result<String> {
    connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .context("checking SQLite integrity")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allocation::parse_delegated_line;
    use std::str::FromStr;

    #[test]
    fn stores_searches_allocations_and_deduplicates() {
        let mut db = Connection::open_in_memory().unwrap();
        migrate(&mut db).unwrap();
        let item = parse_delegated_line(
            "apnic|IQ|ipv4|198.51.100.0|256|20250101|allocated",
            Some("IQ"),
        )
        .unwrap()
        .unwrap();
        assert!(import_allocation(&db, &item, "test").unwrap());
        assert!(!import_allocation(&db, &item, "test").unwrap());
        assert_eq!(
            find_allocations(&db, IpAddr::from_str("198.51.100.10").unwrap())
                .unwrap()
                .len(),
            1
        );
        assert!(
            find_allocations(&db, IpAddr::from_str("198.51.101.1").unwrap())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn records_observations_and_searches_an_empty_cve_catalog() {
        let mut db = Connection::open_in_memory().unwrap();
        migrate(&mut db).unwrap();
        add_observation(
            &db,
            "192.0.2.1".parse().unwrap(),
            "manual",
            "test",
            "{\"note\":\"authorized\"}",
            true,
        )
        .unwrap();
        assert_eq!(
            observations_for_ip(&db, "192.0.2.1".parse().unwrap())
                .unwrap()
                .len(),
            1
        );
        assert!(search_cves(&db, "CVE", Some("CRITICAL"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn online_sync_migration_preserves_existing_v3_vulnerability_data() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE schema_migrations(
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
             );
             INSERT INTO schema_migrations(version) VALUES(1),(2),(3);
             CREATE TABLE vulnerabilities(
                id TEXT PRIMARY KEY,
                summary TEXT NOT NULL DEFAULT '',
                published TEXT,
                severity TEXT,
                cvss REAL,
                kev INTEGER NOT NULL DEFAULT 0 CHECK(kev IN (0,1)),
                source TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
             );
             INSERT INTO vulnerabilities(id,summary,published,severity,cvss,kev,source)
             VALUES('CVE-2020-1234','Preserved legacy fixture','2020-01-01','HIGH',8.1,0,'legacy test source');",
        )
        .unwrap();

        migrate(&mut db).unwrap();

        let record = get_cve(&db, "CVE-2020-1234").unwrap().unwrap();
        assert_eq!(record.summary, "Preserved legacy fixture");
        assert_eq!(record.severity.as_deref(), Some("HIGH"));
        assert_eq!(record.source, "legacy test source");
        assert_eq!(record.source_id, "unknown");
        assert_eq!(counts(&db).unwrap().vulnerabilities, 1);
        assert_eq!(source_sync_states(&db).unwrap().len(), 2);
        assert_eq!(integrity_check(&db).unwrap(), "ok");
    }
}
