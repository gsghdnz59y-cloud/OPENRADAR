# OPENRADAR

**Offline-first, evidence-led internet asset and vulnerability intelligence workspace.**

> Status: early foundation (`0.1.0`). This release provides a tested local SQLite workspace, RIR allocation import/search, manual observation storage, NVD JSON import/search, and safe database backups. It does **not** perform internet scanning, vulnerability verification, or claim that an allocation is a live host.

OPENRADAR is designed as a small Rust application for Arch Linux ARM64/x86_64 and other Linux systems. The primary store is a local SQLite database. Data imports are initiated by the operator; application startup and local lookups do not contact external services.

## Implemented today

- Rust CLI with `init`, `status`, `db-check`, `import-rir`, `ip`, `add-observation`, `import-nvd`, `cve-search`, and `backup` commands.
- SQLite schema with separate RIR allocation, manually recorded observation, and vulnerability records; duplicate-safe imports, indexes, WAL mode, schema version, and integrity checks.
- IPv4/IPv6 range parsing for RIR delegated extended files, optional country filter (defaults to Iraq, `IQ`), and exact local IP-in-allocation lookups.
- Offline NVD JSON imports (NVD 2.0 and legacy feed structure) and local CVE identifier/summary/severity searches.
- Backup command using SQLite `VACUUM INTO`; it refuses to overwrite an existing backup.
- Optional tool presence/version checks. Detected tools are never launched to scan targets.
- Arch-friendly installation and interactive, data-preserving removal scripts.

## Not implemented (do not assume otherwise)

No active network collection/scanning, allowlist enforcement, fingerprinting, vulnerability checks or confirmed vulnerability findings; no NVD/EPSS/KEV/OSV network updater; no RIR downloader; no TUI dashboard or web dashboard; no Telegram, Dropbox, or WhatsApp integration; no CSV/HTML/Markdown reports; no geo/ASN reverse-DNS enrichment; no ARM64 device test has been performed. These capabilities are roadmap work, not release claims. No scan data or vulnerability results are fabricated.

## Install

Requirements: Rust 1.85 or newer, a C toolchain for bundled SQLite compilation, and Git for cloning. On Arch Linux, for example:

```sh
sudo pacman -S --needed base-devel git rust
```

Then:

```sh
git clone https://github.com/gsghdnz59y-cloud/OPENRADAR.git
cd OPENRADAR
./install.sh
openradar status
```

The installer checks Linux and architecture, builds with Cargo, installs into `~/.local/bin`, initializes `~/.local/share/openradar/openradar.db`, and reports optional tools. Add `~/.local/bin` to `PATH` if needed. It does not use sudo, install optional scanners, or access the network except Cargo dependency downloads during build.

### Build and test from source

```sh
cargo fmt --check
cargo test --locked
cargo clippy --all-targets --all-features -- -D warnings
cargo build --release --locked
```

## Quick start

```sh
openradar init
openradar status
openradar ip 192.0.2.10
```

`192.0.2.10` is from the documentation-only TEST-NET-1 block and is an example address, not a claimed observation.

### Import Iraq allocation records

Download the appropriate delegated-statistics file from the responsible RIR by a method and schedule consistent with that RIR's terms. Supply the local file explicitly:

```sh
openradar import-rir ./delegated-apnic-extended-latest --country IQ
openradar ip 203.0.113.10
```

RIR allocations are registry records only. They are not evidence that an IP is routed, reachable, or hosts a service. The importer filters by country code and stores ranges without probing addresses.

### Store an authorized observation manually

```sh
openradar add-observation 203.0.113.10 \
  --kind http-metadata --source "my authorized assessment" \
  --evidence '{"status":"recorded by operator"}' --authorized
openradar ip 203.0.113.10
```

This records the operator-supplied evidence only; it makes no network request and does not independently validate authorization or evidence.

### Import and search an offline NVD feed

Download a suitable NVD JSON feed through your own approved process, then import the local file:

```sh
openradar import-nvd ./nvdcve-2.0-recent.json
openradar cve-search CVE --severity CRITICAL
openradar cve-search "remote code execution" --severity CRITICAL
```

The imported CVE catalog is reference data. It does not establish that any asset is affected or vulnerable. NVD feed formats and availability may change; import errors are surfaced rather than silently treated as success.

## Data locations

- Database: `$XDG_DATA_HOME/openradar/openradar.db`, or `~/.local/share/openradar/openradar.db`.
- Override the default workspace directory with `OPENRADAR_DATA_DIR=/path/to/workspace`.
- Override the database with `--db /path/to/openradar.db` on any command.
- Keep backups in an operator-chosen directory using `openradar backup /path/to/new-copy.db`.
- SQLite database records are local and are not sent anywhere by this release.

## Safety and privacy

- No active scanning or target contact is implemented.
- No vulnerability is confirmed by version banners or by this catalog importer.
- No external templates or plugins are executed.
- Imported feeds are parsed as data only.
- Do not import personal, confidential, or unauthorized information.
- The `authorized` observation flag is an operator assertion, not a permission system or proof.
- Protect the local database and backups with operating-system file permissions and encrypted storage where appropriate.
- Never commit credentials, private data, real investigation exports, or local database files.

## Data sources and terms

This release contains no bundled third-party vulnerability/allocation dataset and makes no background requests. It imports local RIR delegated-extended files and NVD JSON feeds; it does not download them automatically. The other feeds researched for future work are inactive. See [`docs/SOURCES.md`](docs/SOURCES.md) for verified access, license, rate-limit, update, and integration notes for NVD, CVE List V5, CISA KEV, EPSS, OSV, GitHub Advisories, dbu.gs, CVEfeed, and RIR allocation data. The application does not redistribute source datasets in this repository.

## Architecture

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the module and data model overview. Database migrations are additive; updates do not delete the workspace.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Bug reports should distinguish observed behavior from expected behavior and omit sensitive target details.

## License

MIT; see [`LICENSE`](LICENSE). Dependencies retain their own licenses; inspect the resolved dependency tree before redistributing binaries.
