use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use openradar::{allocation::parse_delegated_line, database, vulnerability};
use rusqlite::Connection;
use std::{
    fs::File,
    io::{BufRead, BufReader},
    net::IpAddr,
    path::{Path, PathBuf},
};

#[derive(Parser, Debug)]
#[command(name="openradar", version, about="Offline-first internet asset and vulnerability intelligence workspace", long_about=None)]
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
    /// Import an official RIR delegated-statistics file from disk (offline).
    ImportRir {
        file: PathBuf,
        #[arg(long, default_value = "IQ")]
        country: String,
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
    /// Import a downloaded NVD JSON feed from a local file (offline).
    ImportNvd { file: PathBuf },
    /// Import a downloaded CISA KEV JSON snapshot from a local file (offline).
    ImportKev { file: PathBuf },
    /// Search locally imported CVE records by identifier or summary text.
    CveSearch {
        query: String,
        #[arg(long)]
        severity: Option<String>,
    },
    /// Search the active, locally imported CISA Known Exploited Vulnerabilities catalog.
    KevSearch { query: String },
    /// Create a consistent SQLite snapshot; output must not already exist.
    Backup { output: PathBuf },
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

fn main() -> Result<()> {
    let cli = Cli::parse();
    let connection = database::open(&cli.db)?;
    match cli.command {
        Command::Init => println!("OPENRADAR workspace initialized at {}", cli.db.display()),
        Command::Status => {
            println!("Database: {}", cli.db.display());
            json(&database::counts(&connection)?)?;
            show_tools();
            println!("Network activity: none (this command is offline)");
        }
        Command::DbCheck => {
            let result = database::integrity_check(&connection)?;
            println!("SQLite integrity_check: {result}");
            if result != "ok" {
                bail!("database integrity check failed");
            }
        }
        Command::ImportRir { file, country } => import_rir(&connection, &file, &country)?,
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
        Command::ImportNvd { file } => {
            let mut connection = connection;
            let result = vulnerability::import_nvd_file(&mut connection, &file)?;
            json(&result)?;
        }
        Command::ImportKev { file } => {
            let mut connection = connection;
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
