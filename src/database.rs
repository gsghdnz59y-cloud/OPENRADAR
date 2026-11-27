use crate::allocation::{numeric_ip, DelegatedRecord};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::{net::IpAddr, path::Path};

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
    pub severity: Option<String>,
    pub cvss: Option<f64>,
    pub kev: bool,
    pub source: String,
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
    let connection =
        Connection::open(path).with_context(|| format!("opening database {}", path.display()))?;
    connection.pragma_update(None, "foreign_keys", "ON")?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    migrate(&connection)?;
    Ok(connection)
}

fn migrate(connection: &Connection) -> Result<()> {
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
        "INSERT INTO vulnerabilities(id,summary,published,severity,cvss,kev,source) VALUES(?1,?2,?3,?4,?5,?6,?7)
         ON CONFLICT(id) DO UPDATE SET
            summary=CASE WHEN (excluded.source='NVD JSON feed' AND excluded.summary<>'') OR vulnerabilities.summary='' THEN excluded.summary ELSE vulnerabilities.summary END,
            published=CASE WHEN excluded.source='NVD JSON feed' THEN COALESCE(excluded.published,vulnerabilities.published) ELSE COALESCE(vulnerabilities.published,excluded.published) END,
            severity=COALESCE(excluded.severity,vulnerabilities.severity), cvss=COALESCE(excluded.cvss,vulnerabilities.cvss),
            kev=MAX(vulnerabilities.kev,excluded.kev),
            source=CASE WHEN instr(vulnerabilities.source,excluded.source)>0 THEN vulnerabilities.source ELSE vulnerabilities.source||'; '||excluded.source END,
            updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')",
        params![record.id,record.summary,record.published,record.severity,record.cvss,record.kev,record.source],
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
                severity: None,
                cvss: None,
                kev: true,
                source: "CISA KEV".to_string(),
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
    transaction
        .commit()
        .context("committing CISA KEV snapshot")?;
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
        "SELECT id,summary,published,severity,cvss,kev,source FROM vulnerabilities
         WHERE (id LIKE ?1 ESCAPE '\\' OR summary LIKE ?1 ESCAPE '\\') AND (?2 IS NULL OR upper(severity)=upper(?2))
         ORDER BY published DESC,id ASC LIMIT 200"
    )?;
    let rows = statement.query_map(params![pattern, severity], |row| {
        Ok(CveRecord {
            id: row.get(0)?,
            summary: row.get(1)?,
            published: row.get(2)?,
            severity: row.get(3)?,
            cvss: row.get(4)?,
            kev: row.get::<_, i64>(5)? != 0,
            source: row.get(6)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("searching vulnerability records")
}

pub fn get_cve(connection: &Connection, id: &str) -> Result<Option<CveRecord>> {
    connection.query_row("SELECT id,summary,published,severity,cvss,kev,source FROM vulnerabilities WHERE upper(id)=upper(?1)", [id], |row| Ok(CveRecord {
        id: row.get(0)?, summary: row.get(1)?, published: row.get(2)?, severity: row.get(3)?, cvss: row.get(4)?, kev: row.get::<_, i64>(5)? != 0, source: row.get(6)?,
    })).optional().context("looking up CVE")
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
        let db = Connection::open_in_memory().unwrap();
        migrate(&db).unwrap();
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
        let db = Connection::open_in_memory().unwrap();
        migrate(&db).unwrap();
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
}
