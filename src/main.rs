use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use openradar::{
    allocation::parse_delegated_line, asset, database, intelligence, osv, sync, vulnerability,
};
use rusqlite::Connection;
use std::{
    fs::File,
    io::{BufRead, BufReader},
    net::IpAddr,
    path::{Path, PathBuf},
};

#[derive(Parser, Debug)]
#[command(name="openradar", version, about="Online-first vulnerability intelligence and authorized asset-assessment workspace", long_about=None)]
struct Cli {
    /// SQLite workspace file (defaults to $XDG_DATA_HOME/openradar/openradar.db).
    #[arg(long, global=true, default_value_os_t=default_db_path())]
    db: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Initialize or upgrade the local database.
    Init,
    /// Show local database statistics and detected optional tools.
    Status,
    /// Run SQLite's integrity check.
    DbCheck,
    /// Synchronize online vulnerability sources; defaults to the lightweight CISA KEV snapshot.
    Sync {
        #[command(subcommand)]
        action: Option<SyncAction>,
    },
    /// Import an official RIR delegated-statistics file from disk (offline fallback).
    ImportRir {
        file: PathBuf,
        #[arg(long, default_value = "IQ")]
        country: String,
    },
    /// Refresh and inspect verified RIPE NCC Iraq allocation snapshots.
    Rir {
        #[command(subcommand)]
        action: RirAction,
    },
    /// Look up allocation records and locally recorded observations for an IP address.
    Ip { address: String },
    /// Add a manually observed record; does not connect to the target.
    AddObservation {
        address: String,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        source: String,
        #[arg(long, default_value = "{}")]
        evidence: String,
        #[arg(
            long,
            help = "Record that the observation was made under explicit authorization"
        )]
        authorized: bool,
    },
    /// Manage the local asset inventory and expiring operator-asserted authorizations.
    Assets {
        #[command(subcommand)]
        action: AssetAction,
    },
    /// Import a downloaded NVD JSON feed from a local file (offline fallback).
    ImportNvd { file: PathBuf },
    /// Import a downloaded CISA KEV JSON snapshot from a local file (offline fallback).
    ImportKev { file: PathBuf },
    /// Search locally synchronized CVE records by identifier or summary text.
    CveSearch {
        query: String,
        #[arg(long)]
        severity: Option<String>,
    },
    /// Search the active CISA Known Exploited Vulnerabilities catalog.
    KevSearch { query: String },
    /// Look up exactly one CVE through NVD and cache only its response.
    CveLookup { cve_id: String },
    /// Look up one CVE's FIRST EPSS probability and percentile; results are cached locally for 24 hours.
    EpssLookup { cve_id: String },
    /// Combine NVD, CISA KEV, and FIRST EPSS evidence; this is not an asset vulnerability finding.
    CveIntel {
        cve_id: String,
        /// Use only local records and make no external requests.
        #[arg(long)]
        offline: bool,
    },
    /// Query OSV for advisories matching one ecosystem, package, and version; sends only those fields.
    OsvLookup {
        #[arg(long)]
        ecosystem: String,
        #[arg(long)]
        package: String,
        #[arg(long = "package-version", value_name = "VERSION")]
        package_version: String,
    },
    /// Create a consistent SQLite snapshot; output must not already exist.
    Backup { output: PathBuf },
}

#[derive(Subcommand, Debug)]
enum SyncAction {
    /// Run a one-shot sync. The default is CISA KEV; NVD corpus sync requires an explicit source.
    Run {
        #[arg(long, value_enum, default_value = "cisa-kev")]
        source: SyncSource,
        #[arg(long)]
        max_pages: Option<u64>,
    },
    /// Show last success, errors, resume cursor, conditional-request metadata, and intervals.
    Status,
    /// Pause the background synchronization watcher.
    Pause,
    /// Resume the background synchronization watcher.
    Resume,
    /// Set a recurring synchronization interval in hours.
    SetInterval {
        #[arg(value_enum)]
        source: ScheduledSource,
        #[arg(value_parser = clap::value_parser!(u64).range(1..=168))]
        hours: u64,
    },
    /// Run the foreground watcher; stop with Ctrl-C.
    Watch,
}

#[derive(Subcommand, Debug)]
enum AssetAction {
    /// Register one exact IP address or DNS name; this performs no network request.
    Register {
        target: String,
        #[arg(long, value_enum)]
        category: asset::AssetCategory,
        #[arg(long)]
        label: Option<String>,
        #[arg(long, value_enum, default_value = "unknown")]
        confidence: asset::IdentificationConfidence,
        #[arg(long)]
        identification_basis: String,
    },
    /// List locally registered assets and their current eligibility state.
    List {
        #[arg(long, value_enum)]
        category: Option<asset::AssetCategory>,
    },
    /// Preview only assets with a matching, unrevoked, unexpired authorization assertion.
    Eligible {
        #[arg(long, value_enum)]
        category: Option<asset::AssetCategory>,
    },
    /// Show one exact asset and its authorization assertion history.
    Show { target: String },
    /// Add a time-bounded authorization assertion to one registered exact target.
    Authorize {
        target: String,
        #[arg(long, value_enum)]
        basis: asset::AuthorizationBasis,
        #[arg(long)]
        asserted_by: String,
        #[arg(long)]
        reference: String,
        #[arg(long)]
        expires_at: String,
    },
    /// Revoke a grant by its ID from `assets show`; this makes it ineligible immediately.
    Revoke { authorization_id: i64 },
}

#[derive(Subcommand, Debug)]
enum RirAction {
    /// Download, checksum, validate, and atomically activate the latest RIPE IQ snapshot.
    Update,
    /// List retained RIPE IQ snapshot metadata and per-snapshot change counts.
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show added, removed, or changed allocation records for one snapshot ID.
    Changes { snapshot_id: i64 },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SyncSource {
    All,
    Nvd,
    CisaKev,
    RirIq,
}

impl SyncSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Nvd => "nvd",
            Self::CisaKev => "cisa-kev",
            Self::RirIq => "rir-iq",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ScheduledSource {
    Nvd,
    CisaKev,
    RirIq,
}

impl ScheduledSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::Nvd => "nvd",
            Self::CisaKev => "cisa-kev",
            Self::RirIq => "rir-iq",
        }
    }
}

fn default_db_path() -> PathBuf {
    let root = std::env::var_os("OPENRADAR_DATA_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("XDG_DATA_HOME").map(|home| PathBuf::from(home).join("openradar"))
        })
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("."));
    if std::env::var_os("OPENRADAR_DATA_DIR").is_some()
        || std::env::var_os("XDG_DATA_HOME").is_some()
    {
        root.join("openradar.db")
    } else {
        root.join("openradar").join("openradar.db")
    }
}

fn json<T: serde::Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn show_tools() {
    println!("Optional local tools (detected only; never auto-executed):");
    for (name, args) in [
        ("curl", "--version"),
        ("openssl", "version"),
        ("git", "--version"),
        ("nmap", "--version"),
        ("nuclei", "-version"),
        ("jq", "--version"),
    ] {
        let result = std::process::Command::new(name).arg(args).output();
        match result {
            Ok(output) if output.status.success() => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                let line = stdout
                    .lines()
                    .next()
                    .or_else(|| stderr.lines().next())
                    .unwrap_or("available");
                println!("  {name}: {line}");
            }
            Ok(_) => println!("  {name}: present; version check returned non-zero"),
            Err(_) => println!("  {name}: not installed (optional)"),
        }
    }
}

fn import_rir(connection: &Connection, file: &Path, country: &str) -> Result<()> {
    let reader =
        BufReader::new(File::open(file).with_context(|| format!("opening {}", file.display()))?);
    let mut stats = ImportStats::default();
    for (index, line) in reader.lines().enumerate() {
        let line = line.with_context(|| format!("reading line {}", index + 1))?;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_delegated_line(&line, Some(country)) {
            Ok(Some(record)) => {
                stats.matched += 1;
                if database::import_allocation(
                    connection,
                    &record,
                    &format!("RIR delegated file:{}", file.display()),
                )? {
                    stats.inserted += 1;
                } else {
                    stats.duplicates += 1;
                }
            }
            Ok(None) => {}
            Err(error) => {
                stats.malformed += 1;
                if stats.errors.len() < 20 {
                    stats.errors.push(format!("line {}: {error}", index + 1));
                }
            }
        }
    }
    json(&stats)?;
    if stats.matched == 0 {
        eprintln!("No matching IPv4/IPv6 allocation rows for country {country}; the source file may not contain this country.");
    }
    Ok(())
}

#[derive(serde::Serialize, Default)]
struct ImportStats {
    matched: usize,
    inserted: usize,
    duplicates: usize,
    malformed: usize,
    errors: Vec<String>,
}

fn run_sync(connection: &mut Connection, source: SyncSource, max_pages: Option<u64>) -> Result<()> {
    let summary = sync::run_selected(connection, source.as_str(), max_pages)?;
    json(&summary)?;
    if summary.failed_sources > 0 {
        bail!(
            "{} source(s) failed; inspect `openradar sync status` and retry later",
            summary.failed_sources
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut connection = database::open(&cli.db)?;
    match cli.command {
        Command::Init => println!("OPENRADAR workspace initialized at {}", cli.db.display()),
        Command::Status => {
            println!("Database: {}", cli.db.display());
            json(&database::counts(&connection)?)?;
            json(&sync::status(&connection)?)?;
            show_tools();
            println!("Network activity: none (status reads only local data)");
        }
        Command::DbCheck => {
            let result = database::integrity_check(&connection)?;
            println!("SQLite integrity_check: {result}");
            if result != "ok" {
                bail!("database integrity check failed");
            }
        }
        Command::Sync { action } => match action {
            None => run_sync(&mut connection, SyncSource::CisaKev, None)?,
            Some(SyncAction::Run { source, max_pages }) => {
                run_sync(&mut connection, source, max_pages)?;
            }
            Some(SyncAction::Status) => json(&sync::status(&connection)?)?,
            Some(SyncAction::Pause) => {
                database::set_sync_paused(&connection, true)?;
                println!(
                    "Background synchronization paused. One-shot `sync run` remains available."
                );
            }
            Some(SyncAction::Resume) => {
                database::set_sync_paused(&connection, false)?;
                println!("Background synchronization resumed.");
            }
            Some(SyncAction::SetInterval { source, hours }) => {
                let seconds = hours
                    .checked_mul(3_600)
                    .context("interval hour count overflowed")?;
                database::set_source_interval(&connection, source.as_str(), seconds)?;
                println!("{} interval set to {hours} hour(s).", source.as_str());
            }
            Some(SyncAction::Watch) => sync::run_watch(&mut connection)?,
        },
        Command::ImportRir { file, country } => import_rir(&connection, &file, &country)?,
        Command::Rir { action } => match action {
            RirAction::Update => run_sync(&mut connection, SyncSource::RirIq, None)?,
            RirAction::History { limit } => {
                json(&database::list_ripe_iq_snapshots(&connection, limit)?)?;
            }
            RirAction::Changes { snapshot_id } => {
                json(&database::ripe_iq_snapshot_changes(
                    &connection,
                    snapshot_id,
                )?)?;
            }
        },
        Command::Ip { address } => {
            let ip: IpAddr = address
                .parse()
                .context("expected a valid IPv4 or IPv6 address")?;
            let result = IpLookup {
                address: ip.to_string(),
                allocations: database::find_allocations(&connection, ip)?,
                observations: database::observations_for_ip(&connection, ip)?,
            };
            json(&result)?;
        }
        Command::AddObservation {
            address,
            kind,
            source,
            evidence,
            authorized,
        } => {
            let ip: IpAddr = address
                .parse()
                .context("expected a valid IPv4 or IPv6 address")?;
            let added =
                database::add_observation(&connection, ip, &kind, &source, &evidence, authorized)?;
            println!(
                "{}",
                if added {
                    "Observation recorded locally."
                } else {
                    "Duplicate observation; no new row added."
                }
            );
            println!("This command made no network requests.");
        }
        Command::Assets { action } => match action {
            AssetAction::Register {
                target,
                category,
                label,
                confidence,
                identification_basis,
            } => {
                let target = asset::canonicalize_target(&target)?;
                let added = database::register_asset(
                    &connection,
                    &target,
                    category,
                    label.as_deref(),
                    confidence,
                    &identification_basis,
                )?;
                println!(
                    "{}",
                    if added {
                        "Asset registered locally."
                    } else {
                        "Asset already exists; existing record was not changed."
                    }
                );
                println!("No target network requests were made.");
            }
            AssetAction::List { category } => {
                json(&database::list_assets(&connection, category, false)?)?;
            }
            AssetAction::Eligible { category } => {
                json(&database::list_assets(&connection, category, true)?)?;
                eprintln!("Eligibility is an operator assertion only; no assessment was started.");
                eprintln!("No target network requests were made.");
            }
            AssetAction::Show { target } => {
                let target = asset::canonicalize_target(&target)?;
                let detail = database::get_asset(&connection, &target)?;
                let detail = detail
                    .with_context(|| format!("asset {} is not registered", target.value()))?;
                json(&detail)?;
                eprintln!("No target network requests were made.");
            }
            AssetAction::Authorize {
                target,
                basis,
                asserted_by,
                reference,
                expires_at,
            } => {
                let target = asset::canonicalize_target(&target)?;
                let id = database::create_asset_authorization(
                    &connection,
                    &target,
                    basis,
                    &asserted_by,
                    &reference,
                    &expires_at,
                )?;
                println!(
                    "Authorization assertion {id} recorded for exact target {}.",
                    target.value()
                );
                println!("This is not independent proof of ownership or permission.");
                println!("No target network requests were made.");
            }
            AssetAction::Revoke { authorization_id } => {
                let revoked = database::revoke_asset_authorization(&connection, authorization_id)?;
                println!(
                    "{}",
                    if revoked {
                        "Authorization revoked."
                    } else {
                        "Authorization was already revoked."
                    }
                );
                println!("No target network requests were made.");
            }
        },
        Command::ImportNvd { file } => {
            let result = vulnerability::import_nvd_file(&mut connection, &file)?;
            json(&result)?;
        }
        Command::ImportKev { file } => {
            let result = vulnerability::import_kev_file(&mut connection, &file)?;
            json(&result)?;
        }
        Command::CveSearch { query, severity } => {
            let normalized = if query.to_ascii_uppercase().starts_with("CVE-") {
                vulnerability::parse_cve_id(&query)?
            } else {
                query
            };
            json(&database::search_cves(
                &connection,
                &normalized,
                severity.as_deref(),
            )?)?;
        }
        Command::KevSearch { query } => json(&database::search_kev(&connection, &query)?)?,
        Command::CveLookup { cve_id } => {
            let cve_id = vulnerability::parse_cve_id(&cve_id)?;
            match sync::lookup_nvd_cve(&mut connection, &cve_id)? {
                Some(record) => json(&record)?,
                None => println!("NVD has no matching record for {cve_id}."),
            }
        }
        Command::EpssLookup { cve_id } => {
            let cve_id = vulnerability::parse_cve_id(&cve_id)?;
            match sync::lookup_epss_score(&mut connection, &cve_id)? {
                Some(score) => json(&score)?,
                None => println!("FIRST EPSS has no score for {cve_id}."),
            }
        }
        Command::CveIntel { cve_id, offline } => {
            let cve_id = vulnerability::parse_cve_id(&cve_id)?;
            if offline {
                eprintln!("Offline mode: using local NVD/EPSS records and the last CISA KEV snapshot only; no external requests will be made.");
            } else {
                eprintln!("Querying NVD and FIRST EPSS by CVE ID and refreshing the official CISA KEV snapshot; no asset identifier or target information is sent.");
            }
            let report = intelligence::lookup_cve_intelligence(&mut connection, &cve_id, !offline)?;
            json(&report)?;
        }
        Command::OsvLookup {
            ecosystem,
            package,
            package_version,
        } => {
            eprintln!("Sending only the ecosystem, package name, and version to the official OSV API; no asset identifier, label, authorization reference, or evidence is sent.");
            let result = osv::lookup_package_version(&ecosystem, &package, &package_version)?;
            if result.advisories.is_empty() {
                eprintln!("OSV returned no advisory for this query; that is not proof that a package or asset is safe.");
            }
            if let Some(warning) = result.warning {
                eprintln!("{warning}");
            }
            json(&result)?;
        }
        Command::Backup { output } => {
            if output.exists() {
                bail!(
                    "refusing to overwrite existing backup: {}",
                    output.display()
                );
            }
            if let Some(parent) = output.parent().filter(|path| !path.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            let output_str = output.to_str().context("backup path must be valid UTF-8")?;
            connection
                .execute("VACUUM INTO ?1", [output_str])
                .context("creating consistent SQLite backup")?;
            println!("Backup written to {}", output.display());
        }
    }
    Ok(())
}

#[derive(serde::Serialize)]
struct IpLookup {
    address: String,
    allocations: Vec<database::AllocationMatch>,
    observations: Vec<database::Observation>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_sync_run_uses_cisa_not_the_nvd_corpus() {
        let cli = Cli::try_parse_from(["openradar", "sync", "run"]).unwrap();
        let Command::Sync {
            action: Some(SyncAction::Run { source, .. }),
        } = cli.command
        else {
            panic!("expected sync run command");
        };
        assert!(matches!(source, SyncSource::CisaKev));
    }

    #[test]
    fn supports_ripe_iq_refresh_and_history_commands() {
        let cli = Cli::try_parse_from(["openradar", "rir", "update"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Rir {
                action: RirAction::Update
            }
        ));

        let cli = Cli::try_parse_from(["openradar", "sync", "run", "--source", "rir-iq"]).unwrap();
        let Command::Sync {
            action: Some(SyncAction::Run { source, .. }),
        } = cli.command
        else {
            panic!("expected RIPE IQ sync command");
        };
        assert!(matches!(source, SyncSource::RirIq));
        assert!(Cli::try_parse_from(["openradar", "rir", "history"]).is_ok());
        assert!(Cli::try_parse_from(["openradar", "rir", "changes", "1"]).is_ok());
    }

    #[test]
    fn supports_exact_epss_lookup_command() {
        let cli = Cli::try_parse_from(["openradar", "epss-lookup", "CVE-2021-44228"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::EpssLookup { cve_id } if cve_id == "CVE-2021-44228"
        ));
    }

    #[test]
    fn supports_explicit_osv_package_version_lookup() {
        let cli = Cli::try_parse_from([
            "openradar",
            "osv-lookup",
            "--ecosystem",
            "PyPI",
            "--package",
            "jinja2",
            "--package-version",
            "3.1.4",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::OsvLookup { ecosystem, package, package_version }
                if ecosystem == "PyPI" && package == "jinja2" && package_version == "3.1.4"
        ));
    }

    #[test]
    fn supports_online_and_offline_cve_intelligence_commands() {
        let online = Cli::try_parse_from(["openradar", "cve-intel", "CVE-2024-12345"]).unwrap();
        assert!(matches!(
            online.command,
            Command::CveIntel { offline: false, .. }
        ));

        let offline =
            Cli::try_parse_from(["openradar", "cve-intel", "CVE-2024-12345", "--offline"]).unwrap();
        assert!(matches!(
            offline.command,
            Command::CveIntel { offline: true, .. }
        ));
    }
}
