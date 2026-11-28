use crate::{
    allocation::{numeric_ip, DelegatedRecord, RirIqSnapshot},
    asset::{self, AssetCategory, AuthorizationBasis, CanonicalTarget, IdentificationConfidence},
};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::{collections::BTreeMap, net::IpAddr, path::Path, time::Duration};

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
    pub source: String,
    pub snapshot_date: Option<String>,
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
pub struct AssetRecord {
    pub id: i64,
    pub target: String,
    pub target_kind: String,
    pub category: String,
    pub label: Option<String>,
    pub identification_confidence: String,
    pub identification_basis: String,
    pub created_at: String,
    pub updated_at: String,
    pub eligible_now: bool,
    pub active_authorization_id: Option<i64>,
    pub active_authorization_expires_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AssetAuthorization {
    pub id: i64,
    pub basis: String,
    pub asserted_by: String,
    pub reference: String,
    pub starts_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct RirSnapshotSummary {
    pub id: i64,
    pub serial: String,
    pub snapshot_date: String,
    pub source_url: String,
    pub file_md5: String,
    pub fetched_at: String,
    pub total_records: u64,
    pub iq_records: u64,
    pub added: u64,
    pub removed: u64,
    pub changed: u64,
}

#[derive(Debug, Serialize)]
pub struct RirAllocationChange {
    pub change_type: String,
    pub resource_type: String,
    pub start_ip: String,
    pub old_end_ip: Option<String>,
    pub new_end_ip: Option<String>,
    pub old_prefix_len: Option<u8>,
    pub new_prefix_len: Option<u8>,
    pub old_status: Option<String>,
    pub new_status: Option<String>,
    pub old_allocation_date: Option<String>,
    pub new_allocation_date: Option<String>,
    pub old_opaque_id: Option<String>,
    pub new_opaque_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AssetDetail {
    pub asset: AssetRecord,
    pub authorizations: Vec<AssetAuthorization>,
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
    pub cwes: Vec<String>,
    pub forensic_triage: Option<String>,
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

    let version: i64 = connection.query_row(
        "SELECT COALESCE(MAX(version),0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    if version < 5 {
        let transaction = connection
            .transaction()
            .context("starting authorized asset inventory migration")?;
        transaction
            .execute_batch(
                "CREATE TABLE assets(
                id INTEGER PRIMARY KEY,
                target TEXT NOT NULL UNIQUE,
                target_kind TEXT NOT NULL CHECK(target_kind IN ('ip-address','dns-name')),
                category TEXT NOT NULL CHECK(category IN (
                    'router','network-appliance','server','linux-machine','windows-machine',
                    'cctv-system','ip-camera','printer','industrial-equipment','atm',
                    'iot-device','web-application','database','network-service'
                )),
                label TEXT,
                identification_confidence TEXT NOT NULL CHECK(identification_confidence IN (
                    'operator-confirmed','inferred','unknown'
                )),
                identification_basis TEXT NOT NULL CHECK(length(trim(identification_basis)) > 0),
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
             );
             CREATE INDEX idx_assets_category ON assets(category,target);
             CREATE TABLE asset_authorizations(
                id INTEGER PRIMARY KEY,
                asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
                basis TEXT NOT NULL CHECK(basis IN ('owned','explicit-authorization')),
                asserted_by TEXT NOT NULL CHECK(length(trim(asserted_by)) > 0),
                reference TEXT NOT NULL CHECK(length(trim(reference)) > 0),
                starts_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                CHECK(expires_at > starts_at)
             );
             CREATE INDEX idx_asset_authorizations_asset_expiry
                ON asset_authorizations(asset_id,revoked_at,expires_at);
             INSERT INTO schema_migrations(version) VALUES(5);",
            )
            .context("applying authorized asset inventory migration")?;
        transaction
            .commit()
            .context("committing authorized asset inventory migration")?;
    }

    let version: i64 = connection.query_row(
        "SELECT COALESCE(MAX(version),0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    if version < 6 {
        let transaction = connection
            .transaction()
            .context("starting CISA KEV metadata migration")?;
        transaction
            .execute_batch(
                "ALTER TABLE kev_entries ADD COLUMN cwes_json TEXT NOT NULL DEFAULT '[]';
                 ALTER TABLE kev_entries ADD COLUMN forensic_triage TEXT;
                 ALTER TABLE kev_entry_history ADD COLUMN cwes_json TEXT NOT NULL DEFAULT '[]';
                 ALTER TABLE kev_entry_history ADD COLUMN forensic_triage TEXT;
                 INSERT INTO schema_migrations(version) VALUES(6);",
            )
            .context("applying CISA KEV metadata migration")?;
        transaction
            .commit()
            .context("committing CISA KEV metadata migration")?;
    }

    let version: i64 = connection.query_row(
        "SELECT COALESCE(MAX(version),0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    if version < 7 {
        let transaction = connection
            .transaction()
            .context("starting online-first NVD lookup migration")?;
        transaction
            .execute_batch(
                "UPDATE source_sync_state SET enabled=0 WHERE source_id='nvd';
                 INSERT INTO schema_migrations(version) VALUES(7);",
            )
            .context("disabling unattended NVD corpus synchronization")?;
        transaction
            .commit()
            .context("committing online-first NVD lookup migration")?;
    }

    let version: i64 = connection.query_row(
        "SELECT COALESCE(MAX(version),0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    if version < 8 {
        let transaction = connection
            .transaction()
            .context("starting RIPE IQ allocation history migration")?;
        transaction
            .execute_batch(
                "CREATE TABLE rir_iq_snapshots(
                    id INTEGER PRIMARY KEY,
                    serial TEXT NOT NULL,
                    snapshot_date TEXT NOT NULL,
                    start_date TEXT NOT NULL,
                    utc_offset TEXT NOT NULL,
                    source_url TEXT NOT NULL,
                    file_md5 TEXT NOT NULL CHECK(length(file_md5)=32),
                    fetched_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    total_records INTEGER NOT NULL CHECK(total_records>0),
                    iq_records INTEGER NOT NULL CHECK(iq_records>0),
                    UNIQUE(serial,file_md5)
                 );
                 CREATE INDEX idx_rir_iq_snapshots_date ON rir_iq_snapshots(snapshot_date DESC,id DESC);
                 CREATE TABLE rir_iq_snapshot_allocations(
                    snapshot_id INTEGER NOT NULL REFERENCES rir_iq_snapshots(id) ON DELETE CASCADE,
                    ordinal INTEGER NOT NULL,
                    registry TEXT NOT NULL CHECK(registry='ripencc'),
                    country TEXT NOT NULL CHECK(country='IQ'),
                    resource_type TEXT NOT NULL CHECK(resource_type IN ('ipv4','ipv6')),
                    start_ip TEXT NOT NULL,
                    end_ip TEXT NOT NULL,
                    ip_version INTEGER NOT NULL CHECK(ip_version IN (4,6)),
                    start_num TEXT NOT NULL,
                    end_num TEXT NOT NULL,
                    prefix_len INTEGER,
                    status TEXT NOT NULL,
                    allocation_date TEXT NOT NULL,
                    opaque_id TEXT,
                    PRIMARY KEY(snapshot_id,ordinal),
                    UNIQUE(snapshot_id,resource_type,start_num)
                 );
                 CREATE INDEX idx_rir_iq_snapshot_range
                    ON rir_iq_snapshot_allocations(snapshot_id,ip_version,start_num,end_num);
                 CREATE TABLE rir_iq_allocation_changes(
                    id INTEGER PRIMARY KEY,
                    previous_snapshot_id INTEGER REFERENCES rir_iq_snapshots(id) ON DELETE CASCADE,
                    snapshot_id INTEGER NOT NULL REFERENCES rir_iq_snapshots(id) ON DELETE CASCADE,
                    change_type TEXT NOT NULL CHECK(change_type IN ('added','removed','changed')),
                    resource_type TEXT NOT NULL CHECK(resource_type IN ('ipv4','ipv6')),
                    start_ip TEXT NOT NULL,
                    old_end_ip TEXT,
                    new_end_ip TEXT,
                    old_prefix_len INTEGER,
                    new_prefix_len INTEGER,
                    old_status TEXT,
                    new_status TEXT,
                    old_allocation_date TEXT,
                    new_allocation_date TEXT,
                    old_opaque_id TEXT,
                    new_opaque_id TEXT
                 );
                 CREATE INDEX idx_rir_iq_changes_snapshot
                    ON rir_iq_allocation_changes(snapshot_id,change_type,resource_type,start_ip);
                 INSERT OR IGNORE INTO source_sync_state(source_id,interval_seconds,phase)
                    VALUES('rir-iq',86400,'snapshot');
                 INSERT INTO schema_migrations(version) VALUES(8);",
            )
            .context("applying RIPE IQ allocation history migration")?;
        transaction
            .commit()
            .context("committing RIPE IQ allocation history migration")?;
    }

    let version: i64 = connection.query_row(
        "SELECT COALESCE(MAX(version),0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    if version < 9 {
        let transaction = connection
            .transaction()
            .context("starting on-demand EPSS cache migration")?;
        transaction
            .execute_batch(
                "CREATE TABLE epss_scores(
                    cve_id TEXT NOT NULL,
                    score_date TEXT NOT NULL,
                    score REAL NOT NULL CHECK(score>=0.0 AND score<=1.0),
                    percentile REAL NOT NULL CHECK(percentile>=0.0 AND percentile<=1.0),
                    source_id TEXT NOT NULL CHECK(source_id='first-epss'),
                    source_url TEXT NOT NULL,
                    retrieved_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    PRIMARY KEY(cve_id,score_date)
                 );
                 CREATE INDEX idx_epss_scores_date ON epss_scores(cve_id,score_date DESC);
                 INSERT OR IGNORE INTO source_sync_state(source_id,enabled,interval_seconds,phase)
                    VALUES('first-epss',0,1,'lookup');
                 INSERT INTO schema_migrations(version) VALUES(9);",
            )
            .context("applying on-demand EPSS cache migration")?;
        transaction
            .commit()
            .context("committing on-demand EPSS cache migration")?;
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

pub fn import_ripe_iq_snapshot(
    connection: &mut Connection,
    snapshot: &RirIqSnapshot,
    file_md5: &str,
    source_url: &str,
    metadata: &SyncResponseMetadata,
) -> Result<RirSnapshotSummary> {
    if snapshot.records.is_empty() {
        bail!("RIPE snapshot contains no IQ IPv4/IPv6 allocation rows");
    }
    if file_md5.len() != 32 || !file_md5.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("RIPE snapshot MD5 must contain exactly 32 hexadecimal characters");
    }
    let serial_number: u64 = snapshot
        .serial
        .parse()
        .context("RIPE snapshot serial is not a valid integer")?;
    let transaction = connection
        .transaction()
        .context("starting RIPE IQ snapshot transaction")?;
    let previous: Option<(i64, String, String)> = transaction
        .query_row(
            "SELECT id,snapshot_date,serial FROM rir_iq_snapshots ORDER BY id DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((_, previous_date, previous_serial)) = previous.as_ref() {
        let previous_serial: u64 = previous_serial
            .parse()
            .context("stored RIPE snapshot serial is invalid")?;
        if snapshot.end_date < *previous_date
            || (snapshot.end_date == *previous_date && serial_number < previous_serial)
        {
            bail!("refusing to replace RIPE IQ state with an older snapshot");
        }
    }

    let inserted = transaction.execute(
        "INSERT OR IGNORE INTO rir_iq_snapshots(
            serial,snapshot_date,start_date,utc_offset,source_url,file_md5,total_records,iq_records
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            snapshot.serial,
            snapshot.end_date,
            snapshot.start_date,
            snapshot.utc_offset,
            source_url,
            file_md5.to_ascii_lowercase(),
            snapshot.declared_records,
            snapshot.records.len(),
        ],
    )?;
    let snapshot_id = if inserted == 1 {
        transaction.last_insert_rowid()
    } else {
        transaction.query_row(
            "SELECT id FROM rir_iq_snapshots WHERE serial=?1 AND file_md5=?2",
            params![snapshot.serial, file_md5.to_ascii_lowercase()],
            |row| row.get(0),
        )?
    };

    if inserted == 1 {
        let previous_id = previous.map(|item| item.0);
        let mut previous_records = match previous_id {
            Some(id) => load_ripe_iq_records(&transaction, id)?
                .into_iter()
                .map(|record| {
                    (
                        (record.resource_type.clone(), record.start_num.clone()),
                        record,
                    )
                })
                .collect::<BTreeMap<_, _>>(),
            None => BTreeMap::new(),
        };
        for (ordinal, record) in snapshot.records.iter().enumerate() {
            transaction.execute(
                "INSERT INTO rir_iq_snapshot_allocations(
                    snapshot_id,ordinal,registry,country,resource_type,start_ip,end_ip,ip_version,
                    start_num,end_num,prefix_len,status,allocation_date,opaque_id
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                params![
                    snapshot_id,
                    ordinal,
                    record.registry,
                    record.country,
                    record.resource_type,
                    record.start_ip,
                    record.end_ip,
                    record.ip_version,
                    record.start_num,
                    record.end_num,
                    record.prefix_len,
                    record.status,
                    record.allocation_date,
                    record.opaque_id,
                ],
            )?;
            let key = (record.resource_type.clone(), record.start_num.clone());
            match previous_records.remove(&key) {
                Some(old) if old != *record => insert_ripe_allocation_change(
                    &transaction,
                    previous_id,
                    snapshot_id,
                    "changed",
                    Some(&old),
                    Some(record),
                )?,
                Some(_) => {}
                None => insert_ripe_allocation_change(
                    &transaction,
                    previous_id,
                    snapshot_id,
                    "added",
                    None,
                    Some(record),
                )?,
            }
        }
        for old in previous_records.values() {
            insert_ripe_allocation_change(
                &transaction,
                previous_id,
                snapshot_id,
                "removed",
                Some(old),
                None,
            )?;
        }
    }

    let changed = transaction.execute(
        "UPDATE source_sync_state SET last_attempt_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),
         last_success_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),last_error=NULL,
         etag=COALESCE(?1,etag),http_last_modified=COALESCE(?2,http_last_modified),
         cursor=0,total=?3,items_synced=?4,phase='snapshot'
         WHERE source_id='rir-iq'",
        params![
            metadata.etag,
            metadata.last_modified,
            snapshot.declared_records,
            snapshot.records.len(),
        ],
    )?;
    if changed != 1 {
        bail!("RIPE IQ synchronization state is missing; run database migration");
    }
    transaction
        .commit()
        .context("committing RIPE IQ snapshot and allocation changes")?;
    read_ripe_iq_snapshot_summary(connection, snapshot_id)
}

fn insert_ripe_allocation_change(
    connection: &Connection,
    previous_snapshot_id: Option<i64>,
    snapshot_id: i64,
    change_type: &str,
    old: Option<&DelegatedRecord>,
    new: Option<&DelegatedRecord>,
) -> Result<()> {
    let record = new.or(old).context("allocation change has no record")?;
    connection.execute(
        "INSERT INTO rir_iq_allocation_changes(
            previous_snapshot_id,snapshot_id,change_type,resource_type,start_ip,
            old_end_ip,new_end_ip,old_prefix_len,new_prefix_len,old_status,new_status,
            old_allocation_date,new_allocation_date,old_opaque_id,new_opaque_id
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        params![
            previous_snapshot_id,
            snapshot_id,
            change_type,
            record.resource_type,
            record.start_ip,
            old.map(|item| item.end_ip.as_str()),
            new.map(|item| item.end_ip.as_str()),
            old.and_then(|item| item.prefix_len),
            new.and_then(|item| item.prefix_len),
            old.map(|item| item.status.as_str()),
            new.map(|item| item.status.as_str()),
            old.map(|item| item.allocation_date.as_str()),
            new.map(|item| item.allocation_date.as_str()),
            old.and_then(|item| item.opaque_id.as_deref()),
            new.and_then(|item| item.opaque_id.as_deref()),
        ],
    )?;
    Ok(())
}

fn load_ripe_iq_records(connection: &Connection, snapshot_id: i64) -> Result<Vec<DelegatedRecord>> {
    let mut statement = connection.prepare(
        "SELECT registry,country,resource_type,start_ip,end_ip,ip_version,start_num,end_num,
                prefix_len,status,allocation_date,opaque_id
         FROM rir_iq_snapshot_allocations WHERE snapshot_id=?1 ORDER BY ordinal",
    )?;
    let rows = statement.query_map([snapshot_id], |row| {
        Ok(DelegatedRecord {
            registry: row.get(0)?,
            country: row.get(1)?,
            resource_type: row.get(2)?,
            start_ip: row.get(3)?,
            end_ip: row.get(4)?,
            ip_version: row.get::<_, i64>(5)? as u8,
            start_num: row.get(6)?,
            end_num: row.get(7)?,
            prefix_len: row.get::<_, Option<i64>>(8)?.map(|value| value as u8),
            status: row.get(9)?,
            allocation_date: row.get(10)?,
            opaque_id: row.get(11)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("reading RIPE IQ allocation snapshot")
}

pub fn list_ripe_iq_snapshots(
    connection: &Connection,
    limit: usize,
) -> Result<Vec<RirSnapshotSummary>> {
    let mut statement = connection.prepare(
        "SELECT s.id,s.serial,s.snapshot_date,s.source_url,s.file_md5,s.fetched_at,
                s.total_records,s.iq_records,
                (SELECT count(*) FROM rir_iq_allocation_changes c WHERE c.snapshot_id=s.id AND c.change_type='added'),
                (SELECT count(*) FROM rir_iq_allocation_changes c WHERE c.snapshot_id=s.id AND c.change_type='removed'),
                (SELECT count(*) FROM rir_iq_allocation_changes c WHERE c.snapshot_id=s.id AND c.change_type='changed')
         FROM rir_iq_snapshots s ORDER BY s.id DESC LIMIT ?1",
    )?;
    let rows = statement.query_map([limit.clamp(1, 500) as i64], |row| {
        Ok(RirSnapshotSummary {
            id: row.get(0)?,
            serial: row.get(1)?,
            snapshot_date: row.get(2)?,
            source_url: row.get(3)?,
            file_md5: row.get(4)?,
            fetched_at: row.get(5)?,
            total_records: row.get::<_, i64>(6)?.max(0) as u64,
            iq_records: row.get::<_, i64>(7)?.max(0) as u64,
            added: row.get::<_, i64>(8)?.max(0) as u64,
            removed: row.get::<_, i64>(9)?.max(0) as u64,
            changed: row.get::<_, i64>(10)?.max(0) as u64,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("listing RIPE IQ allocation snapshots")
}

fn read_ripe_iq_snapshot_summary(
    connection: &Connection,
    snapshot_id: i64,
) -> Result<RirSnapshotSummary> {
    connection
        .query_row(
            "SELECT s.id,s.serial,s.snapshot_date,s.source_url,s.file_md5,s.fetched_at,
                    s.total_records,s.iq_records,
                    (SELECT count(*) FROM rir_iq_allocation_changes c WHERE c.snapshot_id=s.id AND c.change_type='added'),
                    (SELECT count(*) FROM rir_iq_allocation_changes c WHERE c.snapshot_id=s.id AND c.change_type='removed'),
                    (SELECT count(*) FROM rir_iq_allocation_changes c WHERE c.snapshot_id=s.id AND c.change_type='changed')
             FROM rir_iq_snapshots s WHERE s.id=?1",
            [snapshot_id],
            |row| {
                Ok(RirSnapshotSummary {
                    id: row.get(0)?,
                    serial: row.get(1)?,
                    snapshot_date: row.get(2)?,
                    source_url: row.get(3)?,
                    file_md5: row.get(4)?,
                    fetched_at: row.get(5)?,
                    total_records: row.get::<_, i64>(6)?.max(0) as u64,
                    iq_records: row.get::<_, i64>(7)?.max(0) as u64,
                    added: row.get::<_, i64>(8)?.max(0) as u64,
                    removed: row.get::<_, i64>(9)?.max(0) as u64,
                    changed: row.get::<_, i64>(10)?.max(0) as u64,
                })
            },
        )
        .context("reading RIPE IQ snapshot summary")
}

pub fn ripe_iq_snapshot_changes(
    connection: &Connection,
    snapshot_id: i64,
) -> Result<Vec<RirAllocationChange>> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM rir_iq_snapshots WHERE id=?1)",
        [snapshot_id],
        |row| row.get(0),
    )?;
    if !exists {
        bail!("unknown RIPE IQ snapshot id {snapshot_id}");
    }
    let mut statement = connection.prepare(
        "SELECT change_type,resource_type,start_ip,old_end_ip,new_end_ip,
                old_prefix_len,new_prefix_len,old_status,new_status,
                old_allocation_date,new_allocation_date,old_opaque_id,new_opaque_id
         FROM rir_iq_allocation_changes WHERE snapshot_id=?1
         ORDER BY change_type,resource_type,start_ip LIMIT 5000",
    )?;
    let rows = statement.query_map([snapshot_id], |row| {
        Ok(RirAllocationChange {
            change_type: row.get(0)?,
            resource_type: row.get(1)?,
            start_ip: row.get(2)?,
            old_end_ip: row.get(3)?,
            new_end_ip: row.get(4)?,
            old_prefix_len: row.get::<_, Option<i64>>(5)?.map(|value| value as u8),
            new_prefix_len: row.get::<_, Option<i64>>(6)?.map(|value| value as u8),
            old_status: row.get(7)?,
            new_status: row.get(8)?,
            old_allocation_date: row.get(9)?,
            new_allocation_date: row.get(10)?,
            old_opaque_id: row.get(11)?,
            new_opaque_id: row.get(12)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("reading RIPE IQ allocation changes")
}

pub fn find_allocations(connection: &Connection, ip: IpAddr) -> Result<Vec<AllocationMatch>> {
    let (version, number) = numeric_ip(ip);
    let mut statement = connection.prepare(
        "WITH matching AS (
            SELECT registry,country,resource_type,start_ip,end_ip,prefix_len,status,allocation_date,
                   source,NULL AS snapshot_date,ip_version,start_num,end_num
            FROM allocations WHERE ip_version=?1 AND start_num<=?2 AND end_num>=?2
            UNION ALL
            SELECT a.registry,a.country,a.resource_type,a.start_ip,a.end_ip,a.prefix_len,a.status,
                   a.allocation_date,'RIPE NCC delegated statistics',s.snapshot_date,a.ip_version,
                   a.start_num,a.end_num
            FROM rir_iq_snapshot_allocations a
            JOIN rir_iq_snapshots s ON s.id=a.snapshot_id
            WHERE a.snapshot_id=(SELECT id FROM rir_iq_snapshots ORDER BY id DESC LIMIT 1)
              AND a.ip_version=?1 AND a.start_num<=?2 AND a.end_num>=?2
         )
         SELECT registry,country,resource_type,start_ip,end_ip,prefix_len,status,allocation_date,source,snapshot_date
         FROM matching ORDER BY length(start_num) ASC,start_num ASC LIMIT 100",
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
            source: row.get(8)?,
            snapshot_date: row.get(9)?,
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

pub fn register_asset(
    connection: &Connection,
    target: &CanonicalTarget,
    category: AssetCategory,
    label: Option<&str>,
    confidence: IdentificationConfidence,
    identification_basis: &str,
) -> Result<bool> {
    let identification_basis =
        required_asset_text("identification basis", identification_basis, 512)?;
    let label = label
        .map(|value| required_asset_text("asset label", value, 200).map(str::to_owned))
        .transpose()?;
    let changed = connection.execute(
        "INSERT OR IGNORE INTO assets(target,target_kind,category,label,identification_confidence,identification_basis)
         VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            target.value(),
            target.kind().as_str(),
            category.as_str(),
            label,
            confidence.as_str(),
            identification_basis,
        ],
    )?;
    Ok(changed > 0)
}

pub fn create_asset_authorization(
    connection: &Connection,
    target: &CanonicalTarget,
    basis: AuthorizationBasis,
    asserted_by: &str,
    reference: &str,
    expires_at: &str,
) -> Result<i64> {
    let asserted_by = required_asset_text("asserted-by", asserted_by, 200)?;
    let reference = required_asset_text("authorization reference", reference, 512)?;
    let expires_at = asset::normalize_future_expiry(expires_at)?;
    let starts_at = timestamp_now();
    if expires_at <= starts_at {
        bail!("authorization expiry must be after its start time");
    }

    let asset_id: Option<i64> = connection
        .query_row(
            "SELECT id FROM assets WHERE target=?1 AND target_kind=?2",
            params![target.value(), target.kind().as_str()],
            |row| row.get(0),
        )
        .optional()?;
    let asset_id = asset_id.with_context(|| {
        format!(
            "asset {} is not registered; register the exact target before authorizing it",
            target.value()
        )
    })?;
    connection.execute(
        "INSERT INTO asset_authorizations(asset_id,basis,asserted_by,reference,starts_at,expires_at)
         VALUES(?1,?2,?3,?4,?5,?6)",
        params![asset_id, basis.as_str(), asserted_by, reference, starts_at, expires_at],
    )?;
    Ok(connection.last_insert_rowid())
}

pub fn revoke_asset_authorization(connection: &Connection, authorization_id: i64) -> Result<bool> {
    let changed = connection.execute(
        "UPDATE asset_authorizations SET revoked_at=?1 WHERE id=?2 AND revoked_at IS NULL",
        params![timestamp_now(), authorization_id],
    )?;
    if changed > 0 {
        return Ok(true);
    }
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM asset_authorizations WHERE id=?1)",
        [authorization_id],
        |row| row.get(0),
    )?;
    if !exists {
        bail!("unknown asset authorization grant id {authorization_id}");
    }
    Ok(false)
}

pub fn list_assets(
    connection: &Connection,
    category: Option<AssetCategory>,
    eligible_only: bool,
) -> Result<Vec<AssetRecord>> {
    read_asset_records(connection, category, eligible_only, None)
}

pub fn get_asset(connection: &Connection, target: &CanonicalTarget) -> Result<Option<AssetDetail>> {
    let Some(asset) = read_asset_records(connection, None, false, Some(target.value()))?
        .into_iter()
        .next()
    else {
        return Ok(None);
    };
    let authorizations = read_asset_authorizations(connection, asset.id)?;
    Ok(Some(AssetDetail {
        asset,
        authorizations,
    }))
}

fn read_asset_records(
    connection: &Connection,
    category: Option<AssetCategory>,
    eligible_only: bool,
    target: Option<&str>,
) -> Result<Vec<AssetRecord>> {
    let now = timestamp_now();
    let mut statement = connection.prepare(
        "SELECT a.id,a.target,a.target_kind,a.category,a.label,a.identification_confidence,
                a.identification_basis,a.created_at,a.updated_at,
                EXISTS(SELECT 1 FROM asset_authorizations x
                    WHERE x.asset_id=a.id AND x.revoked_at IS NULL
                      AND x.starts_at<=?1 AND x.expires_at>?1),
                (SELECT x.id FROM asset_authorizations x
                    WHERE x.asset_id=a.id AND x.revoked_at IS NULL
                      AND x.starts_at<=?1 AND x.expires_at>?1
                    ORDER BY x.expires_at DESC,x.id DESC LIMIT 1),
                (SELECT x.expires_at FROM asset_authorizations x
                    WHERE x.asset_id=a.id AND x.revoked_at IS NULL
                      AND x.starts_at<=?1 AND x.expires_at>?1
                    ORDER BY x.expires_at DESC,x.id DESC LIMIT 1)
         FROM assets a
         WHERE (?2 IS NULL OR a.category=?2)
           AND (?3=0 OR EXISTS(SELECT 1 FROM asset_authorizations x
                WHERE x.asset_id=a.id AND x.revoked_at IS NULL
                  AND x.starts_at<=?1 AND x.expires_at>?1))
           AND (?4 IS NULL OR a.target=?4)
         ORDER BY a.target ASC",
    )?;
    let rows = statement.query_map(
        params![
            now,
            category.map(AssetCategory::as_str),
            i64::from(eligible_only),
            target,
        ],
        |row| {
            Ok(AssetRecord {
                id: row.get(0)?,
                target: row.get(1)?,
                target_kind: row.get(2)?,
                category: row.get(3)?,
                label: row.get(4)?,
                identification_confidence: row.get(5)?,
                identification_basis: row.get(6)?,
                created_at: row.get(7)?,
                updated_at: row.get(8)?,
                eligible_now: row.get::<_, i64>(9)? != 0,
                active_authorization_id: row.get(10)?,
                active_authorization_expires_at: row.get(11)?,
            })
        },
    )?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("reading local asset inventory")
}

fn read_asset_authorizations(
    connection: &Connection,
    asset_id: i64,
) -> Result<Vec<AssetAuthorization>> {
    let now = timestamp_now();
    let mut statement = connection.prepare(
        "SELECT id,basis,asserted_by,reference,starts_at,expires_at,revoked_at
         FROM asset_authorizations WHERE asset_id=?1 ORDER BY created_at DESC,id DESC",
    )?;
    let rows = statement.query_map([asset_id], |row| {
        let starts_at: String = row.get(4)?;
        let expires_at: String = row.get(5)?;
        let revoked_at: Option<String> = row.get(6)?;
        let status = if revoked_at.is_some() {
            "revoked"
        } else if starts_at > now {
            "not-yet-active"
        } else if expires_at <= now {
            "expired"
        } else {
            "operator-asserted-active"
        };
        Ok(AssetAuthorization {
            id: row.get(0)?,
            basis: row.get(1)?,
            asserted_by: row.get(2)?,
            reference: row.get(3)?,
            starts_at,
            expires_at,
            revoked_at,
            status: status.to_string(),
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("reading asset authorization history")
}

fn required_asset_text<'a>(field: &str, value: &'a str, max_bytes: usize) -> Result<&'a str> {
    let value = value.trim();
    if value.is_empty() || value.len() > max_bytes || value.contains('\0') {
        bail!("{field} must contain 1 to {max_bytes} bytes and no NUL characters");
    }
    Ok(value)
}

fn timestamp_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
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
        let cwes_json = serde_json::to_string(&entry.cwes)?;
        transaction.execute(
            "INSERT INTO kev_entries(cve_id,vendor_project,product,vulnerability_name,date_added,short_description,required_action,due_date,known_ransomware_campaign_use,notes,cwes_json,forensic_triage,catalog_version,date_released,active)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,1)
             ON CONFLICT(cve_id) DO UPDATE SET vendor_project=excluded.vendor_project,product=excluded.product,
             vulnerability_name=excluded.vulnerability_name,date_added=excluded.date_added,short_description=excluded.short_description,
             required_action=excluded.required_action,due_date=excluded.due_date,known_ransomware_campaign_use=excluded.known_ransomware_campaign_use,
             notes=excluded.notes,cwes_json=excluded.cwes_json,forensic_triage=excluded.forensic_triage,
             catalog_version=excluded.catalog_version,date_released=excluded.date_released,active=1",
            params![entry.cve_id,entry.vendor_project,entry.product,entry.vulnerability_name,entry.date_added,entry.short_description,
                entry.required_action,entry.due_date,entry.known_ransomware_campaign_use,entry.notes,cwes_json,entry.forensic_triage,catalog_version,date_released],
        )?;
        transaction.execute(
            "INSERT INTO kev_entry_history(cve_id,catalog_version,vendor_project,product,vulnerability_name,date_added,short_description,required_action,due_date,known_ransomware_campaign_use,notes,cwes_json,forensic_triage,date_released)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
             ON CONFLICT(cve_id,catalog_version) DO UPDATE SET vendor_project=excluded.vendor_project,product=excluded.product,
             vulnerability_name=excluded.vulnerability_name,date_added=excluded.date_added,short_description=excluded.short_description,
             required_action=excluded.required_action,due_date=excluded.due_date,known_ransomware_campaign_use=excluded.known_ransomware_campaign_use,
             notes=excluded.notes,cwes_json=excluded.cwes_json,forensic_triage=excluded.forensic_triage,
             date_released=excluded.date_released",
            params![entry.cve_id,catalog_version,entry.vendor_project,entry.product,entry.vulnerability_name,entry.date_added,entry.short_description,
                entry.required_action,entry.due_date,entry.known_ransomware_campaign_use,entry.notes,cwes_json,entry.forensic_triage,date_released],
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
        "SELECT cve_id,vendor_project,product,vulnerability_name,date_added,short_description,required_action,due_date,known_ransomware_campaign_use,notes,cwes_json,forensic_triage
         FROM kev_entries WHERE active=1 AND (cve_id LIKE ?1 ESCAPE '\\' OR vendor_project LIKE ?1 ESCAPE '\\' OR product LIKE ?1 ESCAPE '\\' OR vulnerability_name LIKE ?1 ESCAPE '\\' OR short_description LIKE ?1 ESCAPE '\\' OR cwes_json LIKE ?1 ESCAPE '\\' OR COALESCE(forensic_triage,'') LIKE ?1 ESCAPE '\\')
         ORDER BY date_added DESC,cve_id ASC LIMIT 200",
    )?;
    let rows = statement.query_map([pattern], |row| {
        let cwes_json: String = row.get(10)?;
        let cwes = serde_json::from_str(&cwes_json).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                10,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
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
            cwes,
            forensic_triage: row.get(11)?,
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

#[derive(Debug, Clone, Serialize)]
pub struct EpssScore {
    pub cve_id: String,
    pub score: f64,
    pub percentile: f64,
    pub score_date: String,
    pub source_id: String,
    pub attribution: String,
    pub source_url: String,
    pub retrieved_at: String,
}

pub fn latest_epss_score(connection: &Connection, cve_id: &str) -> Result<Option<EpssScore>> {
    connection
        .query_row(
            "SELECT cve_id,score,percentile,score_date,source_id,source_url,retrieved_at
             FROM epss_scores WHERE upper(cve_id)=upper(?1)
             ORDER BY score_date DESC LIMIT 1",
            [cve_id],
            |row| {
                let source_id: String = row.get(4)?;
                Ok(EpssScore {
                    cve_id: row.get(0)?,
                    score: row.get(1)?,
                    percentile: row.get(2)?,
                    score_date: row.get(3)?,
                    attribution: "FIRST EPSS".to_string(),
                    source_id,
                    source_url: row.get(5)?,
                    retrieved_at: row.get(6)?,
                })
            },
        )
        .optional()
        .context("looking up cached EPSS score")
}

pub fn fresh_epss_score(
    connection: &Connection,
    cve_id: &str,
    max_age: Duration,
) -> Result<Option<EpssScore>> {
    let Some(score) = latest_epss_score(connection, cve_id)? else {
        return Ok(None);
    };
    let retrieved_at = DateTime::parse_from_rfc3339(&score.retrieved_at)
        .with_context(|| format!("invalid cached EPSS retrieval time: {}", score.retrieved_at))?
        .with_timezone(&Utc);
    let age = Utc::now().signed_duration_since(retrieved_at);
    let max_age = ChronoDuration::from_std(max_age).context("EPSS cache lifetime is too large")?;
    if age < ChronoDuration::zero() || age > max_age {
        return Ok(None);
    }
    Ok(Some(score))
}

pub fn store_epss_score(
    connection: &Connection,
    cve_id: &str,
    score: f64,
    percentile: f64,
    score_date: &str,
    source_url: &str,
) -> Result<EpssScore> {
    connection.execute(
        "INSERT INTO epss_scores(cve_id,score,percentile,score_date,source_id,source_url)
         VALUES(?1,?2,?3,?4,'first-epss',?5)
         ON CONFLICT(cve_id,score_date) DO UPDATE SET
            score=excluded.score,percentile=excluded.percentile,
            source_id=excluded.source_id,source_url=excluded.source_url,
            retrieved_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')",
        params![cve_id, score, percentile, score_date, source_url],
    )?;
    latest_epss_score(connection, cve_id)?.context("EPSS score disappeared after cache update")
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
    pub assets: u64,
    pub eligible_assets: u64,
    pub vulnerabilities: u64,
    pub active_kev_entries: u64,
}

pub fn counts(connection: &Connection) -> Result<Counts> {
    Ok(Counts {
        allocations: connection.query_row("SELECT count(*) FROM allocations", [], |r| r.get(0))?,
        observations: connection
            .query_row("SELECT count(*) FROM observations", [], |r| r.get(0))?,
        assets: connection.query_row("SELECT count(*) FROM assets", [], |r| r.get(0))?,
        eligible_assets: connection.query_row(
            "SELECT count(*) FROM assets a WHERE EXISTS(
                SELECT 1 FROM asset_authorizations x WHERE x.asset_id=a.id
                    AND x.revoked_at IS NULL
                    AND x.starts_at<=?1 AND x.expires_at>?1
             )",
            [timestamp_now()],
            |r| r.get(0),
        )?,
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
    use crate::allocation::{parse_delegated_line, parse_ripe_iq_snapshot};
    use std::str::FromStr;

    fn ripe_iq_fixture(serial: u64, date: &str, rows: &[&str]) -> RirIqSnapshot {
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
        let contents = format!(
            "2|ripencc|{serial}|{}|19700101|{date}|+0000\n\
             ripencc|*|ipv4|*|{ipv4}|summary\n\
             ripencc|*|ipv6|*|{ipv6}|summary\n\
             ripencc|*|asn|*|{asn}|summary\n{}\n",
            rows.len(),
            rows.join("\n")
        );
        parse_ripe_iq_snapshot(contents.as_bytes()).unwrap()
    }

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
    fn ripe_snapshot_activation_tracks_history_and_preserves_previous_state_on_invalid_input() {
        let mut db = Connection::open_in_memory().unwrap();
        migrate(&mut db).unwrap();
        let ripe_state = source_sync_states(&db)
            .unwrap()
            .into_iter()
            .find(|state| state.source_id == "rir-iq")
            .unwrap();
        assert!(ripe_state.enabled);
        assert_eq!(ripe_state.interval_seconds, 86_400);
        let first = ripe_iq_fixture(
            100,
            "20261126",
            &[
                "ripencc|IQ|ipv4|198.51.100.0|256|20250101|allocated|holder-a",
                "ripencc|IQ|ipv6|2001:db8:1::|48|20250102|assigned|holder-b",
            ],
        );
        let first_result = import_ripe_iq_snapshot(
            &mut db,
            &first,
            "00000000000000000000000000000064",
            "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
            &SyncResponseMetadata::default(),
        )
        .unwrap();
        assert_eq!(first_result.added, 2);
        assert_eq!(first_result.removed, 0);
        let allocation = find_allocations(&db, "198.51.100.10".parse().unwrap())
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(allocation.source, "RIPE NCC delegated statistics");
        assert_eq!(allocation.snapshot_date.as_deref(), Some("20261126"));
        assert_eq!(allocation.end_ip, "198.51.100.255");

        let second = ripe_iq_fixture(
            101,
            "20261127",
            &[
                "ripencc|IQ|ipv4|198.51.100.0|512|20250103|assigned|holder-a",
                "ripencc|IQ|ipv4|203.0.113.0|256|20250104|allocated|holder-c",
            ],
        );
        let second_result = import_ripe_iq_snapshot(
            &mut db,
            &second,
            "00000000000000000000000000000065",
            "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
            &SyncResponseMetadata::default(),
        )
        .unwrap();
        assert_eq!(second_result.added, 1);
        assert_eq!(second_result.removed, 1);
        assert_eq!(second_result.changed, 1);
        let changed = ripe_iq_snapshot_changes(&db, second_result.id).unwrap();
        assert_eq!(changed.len(), 3);
        assert!(changed.iter().any(|item| {
            item.change_type == "changed"
                && item.start_ip == "198.51.100.0"
                && item.old_end_ip.as_deref() == Some("198.51.100.255")
                && item.new_end_ip.as_deref() == Some("198.51.101.255")
        }));
        let summaries = list_ripe_iq_snapshots(&db, 10).unwrap();
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].id, second_result.id);
        assert_eq!(summaries[0].added, 1);
        assert_eq!(summaries[0].removed, 1);
        assert_eq!(summaries[0].changed, 1);
        assert!(find_allocations(&db, "2001:db8:1::1".parse().unwrap())
            .unwrap()
            .is_empty());
        assert_eq!(
            find_allocations(&db, "198.51.100.10".parse().unwrap()).unwrap()[0].end_ip,
            "198.51.101.255"
        );

        assert!(import_ripe_iq_snapshot(
            &mut db,
            &first,
            "not-a-checksum",
            "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
            &SyncResponseMetadata::default(),
        )
        .is_err());
        assert_eq!(list_ripe_iq_snapshots(&db, 10).unwrap().len(), 2);
        assert_eq!(integrity_check(&db).unwrap(), "ok");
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
        let states = source_sync_states(&db).unwrap();
        assert_eq!(states.len(), 4);
        assert!(
            !states
                .iter()
                .find(|state| state.source_id == "first-epss")
                .unwrap()
                .enabled
        );
        assert_eq!(integrity_check(&db).unwrap(), "ok");
    }

    #[test]
    fn kev_metadata_migration_preserves_v5_entries_and_history() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE schema_migrations(
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
             );
             INSERT INTO schema_migrations(version) VALUES(1),(2),(3),(4),(5);
             CREATE TABLE source_sync_state(
                source_id TEXT PRIMARY KEY,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
                interval_seconds INTEGER NOT NULL DEFAULT 3600,phase TEXT NOT NULL DEFAULT 'idle'
             );
             INSERT INTO source_sync_state(source_id,enabled) VALUES('nvd',1),('cisa-kev',1);
             CREATE TABLE kev_entries(
                cve_id TEXT PRIMARY KEY, vendor_project TEXT NOT NULL, product TEXT NOT NULL,
                vulnerability_name TEXT NOT NULL, date_added TEXT NOT NULL, short_description TEXT NOT NULL,
                required_action TEXT NOT NULL, due_date TEXT, known_ransomware_campaign_use TEXT, notes TEXT,
                catalog_version TEXT NOT NULL, date_released TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1))
             );
             CREATE TABLE kev_entry_history(
                cve_id TEXT NOT NULL, catalog_version TEXT NOT NULL, vendor_project TEXT NOT NULL,
                product TEXT NOT NULL, vulnerability_name TEXT NOT NULL, date_added TEXT NOT NULL,
                short_description TEXT NOT NULL, required_action TEXT NOT NULL, due_date TEXT,
                known_ransomware_campaign_use TEXT, notes TEXT, date_released TEXT NOT NULL,
                PRIMARY KEY(cve_id,catalog_version)
             );
             INSERT INTO kev_entries(cve_id,vendor_project,product,vulnerability_name,date_added,short_description,
                required_action,due_date,known_ransomware_campaign_use,notes,catalog_version,date_released,active)
             VALUES('CVE-2024-1234','Legacy vendor','Legacy product','Legacy finding','2024-01-01',
                'Preserved active entry','Update software','2024-06-01',NULL,'keep these notes','v5','2024-01-02T00:00:00Z',1);
             INSERT INTO kev_entry_history(cve_id,catalog_version,vendor_project,product,vulnerability_name,date_added,
                short_description,required_action,due_date,known_ransomware_campaign_use,notes,date_released)
             VALUES('CVE-2024-1234','v5','Legacy vendor','Legacy product','Legacy finding','2024-01-01',
                'Preserved history entry','Update software','2024-06-01',NULL,'keep these notes','2024-01-02T00:00:00Z');",
        )
        .unwrap();

        migrate(&mut db).unwrap();

        let active = search_kev(&db, "CVE-2024-1234").unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].notes.as_deref(), Some("keep these notes"));
        assert!(active[0].cwes.is_empty());
        assert_eq!(active[0].forensic_triage, None);
        let history: (String, Option<String>, String) = db
            .query_row(
                "SELECT cwes_json,forensic_triage,notes FROM kev_entry_history WHERE cve_id='CVE-2024-1234' AND catalog_version='v5'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(history.0, "[]");
        assert_eq!(history.1, None);
        assert_eq!(history.2, "keep these notes");
        let version: i64 = db
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(version, 9);
        let nvd_enabled: i64 = db
            .query_row(
                "SELECT enabled FROM source_sync_state WHERE source_id='nvd'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(nvd_enabled, 0);
    }

    #[test]
    fn asset_inventory_migration_preserves_v4_data_and_does_not_promote_legacy_flags() {
        let mut db = Connection::open_in_memory().unwrap();
        db.pragma_update(None, "foreign_keys", "ON").unwrap();
        migrate(&mut db).unwrap();
        db.execute_batch(
            "DROP TABLE asset_authorizations;
             DROP TABLE assets;
             DROP TABLE epss_scores;
             DROP TABLE rir_iq_allocation_changes;
             DROP TABLE rir_iq_snapshot_allocations;
             DROP TABLE rir_iq_snapshots;
             DELETE FROM source_sync_state WHERE source_id IN ('rir-iq','first-epss');
             ALTER TABLE kev_entries DROP COLUMN forensic_triage;
             ALTER TABLE kev_entries DROP COLUMN cwes_json;
             ALTER TABLE kev_entry_history DROP COLUMN forensic_triage;
             ALTER TABLE kev_entry_history DROP COLUMN cwes_json;
             DELETE FROM schema_migrations WHERE version IN (5,6,7,8,9);",
        )
        .unwrap();

        let allocation =
            parse_delegated_line("apnic|IQ|ipv4|192.0.2.0|256|20250101|allocated", Some("IQ"))
                .unwrap()
                .unwrap();
        import_allocation(&db, &allocation, "v4 fixture").unwrap();
        add_observation(
            &db,
            "192.0.2.1".parse().unwrap(),
            "manual",
            "legacy-authorized-flag",
            "{\"fixture\":true}",
            true,
        )
        .unwrap();
        add_observation(
            &db,
            "192.0.2.2".parse().unwrap(),
            "manual",
            "legacy-unauthorized-flag",
            "{\"fixture\":true}",
            false,
        )
        .unwrap();
        upsert_cve(
            &db,
            &CveRecord {
                id: "CVE-2021-1234".to_string(),
                summary: "Preserved v4 CVE fixture".to_string(),
                published: Some("2021-01-01T00:00:00Z".to_string()),
                modified: Some("2021-01-02T00:00:00Z".to_string()),
                severity: Some("HIGH".to_string()),
                cvss: Some(8.1),
                kev: false,
                source: "v4 fixture".to_string(),
                source_id: "nvd".to_string(),
                source_url: Some("https://nvd.nist.gov/vuln/detail/CVE-2021-1234".to_string()),
            },
        )
        .unwrap();
        set_source_interval(&db, "nvd", 14_400).unwrap();

        migrate(&mut db).unwrap();
        migrate(&mut db).unwrap();

        assert_eq!(
            find_allocations(&db, "192.0.2.1".parse().unwrap())
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            observations_for_ip(&db, "192.0.2.1".parse().unwrap())
                .unwrap()
                .len(),
            1
        );
        let legacy_flag: bool = db
            .query_row(
                "SELECT authorized FROM observations WHERE source='legacy-authorized-flag'",
                [],
                |row| Ok(row.get::<_, i64>(0)? != 0),
            )
            .unwrap();
        assert!(legacy_flag);
        assert_eq!(
            get_cve(&db, "CVE-2021-1234").unwrap().unwrap().summary,
            "Preserved v4 CVE fixture"
        );
        assert_eq!(
            source_sync_states(&db)
                .unwrap()
                .iter()
                .find(|source| source.source_id == "nvd")
                .unwrap()
                .interval_seconds,
            14_400
        );
        assert_eq!(counts(&db).unwrap().assets, 0);
        assert_eq!(counts(&db).unwrap().eligible_assets, 0);
        assert!(db
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .query([])
            .unwrap()
            .next()
            .unwrap()
            .is_none());
        let version: i64 = db
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(version, 9);
        let ripe_state = source_sync_states(&db)
            .unwrap()
            .into_iter()
            .find(|state| state.source_id == "rir-iq")
            .unwrap();
        assert!(ripe_state.enabled);
        assert_eq!(ripe_state.interval_seconds, 86_400);
        let epss_state = source_sync_states(&db)
            .unwrap()
            .into_iter()
            .find(|state| state.source_id == "first-epss")
            .unwrap();
        assert!(!epss_state.enabled);
        assert_eq!(epss_state.phase, "lookup");
        assert_eq!(integrity_check(&db).unwrap(), "ok");
    }

    #[test]
    fn asset_eligibility_requires_an_exact_active_unexpired_nonrevoked_grant() {
        let mut db = Connection::open_in_memory().unwrap();
        db.pragma_update(None, "foreign_keys", "ON").unwrap();
        migrate(&mut db).unwrap();

        let target = asset::canonicalize_target("Router.Example.com.").unwrap();
        assert!(register_asset(
            &db,
            &target,
            AssetCategory::Router,
            Some("lab gateway"),
            IdentificationConfidence::Inferred,
            "operator inventory entry",
        )
        .unwrap());
        let duplicate = asset::canonicalize_target("router.example.com").unwrap();
        assert!(!register_asset(
            &db,
            &duplicate,
            AssetCategory::Server,
            None,
            IdentificationConfidence::Unknown,
            "duplicate must not overwrite the registered category",
        )
        .unwrap());
        assert!(list_assets(&db, None, true).unwrap().is_empty());
        assert_eq!(counts(&db).unwrap().eligible_assets, 0);
        assert!(db
            .execute(
                "INSERT INTO asset_authorizations(asset_id,basis,asserted_by,reference,starts_at,expires_at)
                 VALUES(999,'owned','test operator','fixture','2020-01-01T00:00:00.000Z','2099-01-01T00:00:00.000Z')",
                [],
            )
            .is_err());

        let id = create_asset_authorization(
            &db,
            &target,
            AuthorizationBasis::ExplicitAuthorization,
            "test operator",
            "engagement TEST-42; reference only",
            "2099-01-01T00:00:00Z",
        )
        .unwrap();
        let eligible = list_assets(&db, Some(AssetCategory::Router), true).unwrap();
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[0].target, "router.example.com");
        assert_eq!(eligible[0].identification_confidence, "inferred");
        assert_eq!(eligible[0].active_authorization_id, Some(id));
        assert_eq!(counts(&db).unwrap().eligible_assets, 1);

        let detail = get_asset(&db, &target).unwrap().unwrap();
        assert_eq!(detail.authorizations[0].status, "operator-asserted-active");
        assert!(revoke_asset_authorization(&db, id).unwrap());
        assert!(!revoke_asset_authorization(&db, id).unwrap());
        assert!(list_assets(&db, None, true).unwrap().is_empty());
        assert_eq!(
            get_asset(&db, &target).unwrap().unwrap().authorizations[0].status,
            "revoked"
        );
        assert!(create_asset_authorization(
            &db,
            &asset::canonicalize_target("unregistered.example").unwrap(),
            AuthorizationBasis::Owned,
            "test operator",
            "reference only",
            "2099-01-01T00:00:00Z",
        )
        .is_err());
        assert_eq!(integrity_check(&db).unwrap(), "ok");
    }

    #[test]
    fn expired_and_not_yet_active_grants_are_not_eligible() {
        let mut db = Connection::open_in_memory().unwrap();
        db.pragma_update(None, "foreign_keys", "ON").unwrap();
        migrate(&mut db).unwrap();
        let target = asset::canonicalize_target("198.51.100.50").unwrap();
        register_asset(
            &db,
            &target,
            AssetCategory::IpCamera,
            None,
            IdentificationConfidence::Unknown,
            "asset target only; device identity unknown",
        )
        .unwrap();
        let id = create_asset_authorization(
            &db,
            &target,
            AuthorizationBasis::Owned,
            "test operator",
            "inventory reference",
            "2099-01-01T00:00:00Z",
        )
        .unwrap();

        db.execute(
            "UPDATE asset_authorizations SET starts_at='2098-01-01T00:00:00.000Z',expires_at='2099-01-01T00:00:00.000Z' WHERE id=?1",
            [id],
        )
        .unwrap();
        assert!(list_assets(&db, None, true).unwrap().is_empty());
        assert_eq!(
            get_asset(&db, &target).unwrap().unwrap().authorizations[0].status,
            "not-yet-active"
        );

        db.execute(
            "UPDATE asset_authorizations SET starts_at='2020-01-01T00:00:00.000Z',expires_at='2021-01-01T00:00:00.000Z' WHERE id=?1",
            [id],
        )
        .unwrap();
        assert!(list_assets(&db, None, true).unwrap().is_empty());
        assert_eq!(
            get_asset(&db, &target).unwrap().unwrap().authorizations[0].status,
            "expired"
        );
        db.execute(
            "UPDATE asset_authorizations SET expires_at=?1 WHERE id=?2",
            params![timestamp_now(), id],
        )
        .unwrap();
        assert!(list_assets(&db, None, true).unwrap().is_empty());
    }
}
