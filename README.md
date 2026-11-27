# OPENRADAR

**Online-first, evidence-led vulnerability intelligence and authorized asset-assessment workspace.**

> Status: incremental backend foundation (`0.1.0`). This increment adds resumable online synchronization from the official NVD CVE API and CISA KEV JSON catalog, local caching/search, provenance, status and scheduling controls, while retaining file imports as a fallback. It does **not** complete the requested platform, perform internet scanning, verify vulnerabilities, or claim that an allocation is a live host.

OPENRADAR is designed as a small Rust application for Arch Linux ARM64/x86_64 and other Linux systems. Synchronized data is cached in a local SQLite database for search and outage resilience. Network access occurs only when a sync command or the explicitly started foreground watcher is used; startup, status, and local lookups do not contact external services.

## Implemented today

- Rust CLI with `sync run`, `sync status`, `sync pause`, `sync resume`, `sync set-interval`, and `sync watch`, alongside local lookup/import and backup commands.
- Additive SQLite v4 migration for per-source status, resumable NVD cursor/watermark, CISA conditional-request metadata, and record-level vulnerability provenance; existing workspaces are preserved.
- IPv4/IPv6 range parsing for RIR delegated extended files, optional country filter (defaults to Iraq, `IQ`), and exact local IP-in-allocation lookups.
- NVD 2.0/legacy local imports plus online NVD CVE API bootstrap, persisted page checkpoints, last-modified delta windows with overlap, safe upserts, source links, and conservative request pacing. `NVD_API_KEY` is optional; it is read only from the process environment.
- Online CISA KEV snapshot retrieval with ETag/Last-Modified conditional requests, bounded response size, validation, atomic activation, version/date metadata, record provenance, and per-entry catalog history; local file import remains available as a fallback.
- Bounded retries for transient network/server/rate-limit failures, honoring numeric and HTTP-date `Retry-After` values without shortening provider-specified delays; saved error status, configurable intervals, and a foreground schedule watcher with persisted pause/resume state.
- Backup command using SQLite `VACUUM INTO`; it refuses to overwrite an existing backup.
- Optional tool presence/version checks. Detected tools are never launched to scan targets.
- Arch-friendly installation and interactive, data-preserving removal scripts.

## Not implemented (do not assume otherwise)

No active network collection/scanning, allowlist enforcement, fingerprinting, vulnerability checks or confirmed vulnerability findings; no EPSS, OSV, GitHub Advisory, CVE List V5, vendor/CERT sync; no RIR allocation downloader; no TUI or web dashboard; no scan history, GitHub synchronization, secret review workflow, notifications, or export reports; no native ARM64 device test has been performed. The watcher is foreground-only and must be started by the operator; OPENRADAR does not install a system service or run unattended after exit. These remain roadmap work, not release claims. No scan data or vulnerability results are fabricated.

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
openradar sync run --source cisa-kev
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

### Online NVD synchronization and CVE search

Run a resumable NVD bootstrap (the API's full corpus can take time), optionally limiting the first invocation to a page count:

```sh
openradar sync run --source nvd --max-pages 1
openradar sync status
openradar sync run --source nvd --max-pages 1  # resumes from the saved page cursor
```

Use `--max-pages` only to bound the initial bootstrap; rerun it to resume from the saved page cursor. Delta windows must run without `--max-pages`: because the NVD API uses mutable offset pagination, an interrupted delta restarts that fixed window from offset zero and idempotently replays the pages before advancing its watermark. NVD API calls are paced conservatively, serialized across local processes with a database-backed source lease, responses are size/time bounded, and each page's records and checkpoint commit together. After bootstrap, later runs use a last-modified window with a one-hour overlap to reduce boundary gaps. Provide an optional NVD API key through the `NVD_API_KEY` environment variable; do not put it in source code, CLI arguments, or a committed config file. This implementation does not verify API keys or require one.

```sh
openradar cve-search CVE --severity CRITICAL
openradar cve-search "remote code execution" --severity HIGH
```

The current NVD normalizer stores CVE ID, English description, publication/modification dates, and CVSS score/severity when supplied. It does not yet ingest CPE applicability, CWE, or affected-product/configuration data; product/vendor matching, EPSS, and exploit-availability filters are not implemented. NVD metadata is cached locally and remains searchable while offline. The catalog is reference data and does not establish that any asset is affected or vulnerable.

### Scheduled synchronization controls

The watcher is an operator-started foreground process. Its interval and pause state are stored in the workspace; it polls due work every 30 seconds and retries recorded source failures after a backoff. Use an OS service manager yourself if unattended operation is wanted; no service unit is installed by this increment.

```sh
openradar sync set-interval nvd 2        # NVD minimum: two hours
openradar sync set-interval cisa-kev 6
openradar sync watch                      # Ctrl-C to stop
openradar sync pause                      # pauses the watcher, not one-shot sync
openradar sync resume
openradar sync status
```

`openradar sync status` reads the database only. Root `openradar status` also runs fixed local version checks for optional tools; neither status command makes external network requests. Pause prevents the watcher from starting further scheduled jobs after its next check; it does not cancel a sync already in progress. `sync run` is an explicit one-shot request and is not suppressed by watcher pause state.

### Import an NVD feed from a local file (fallback)

Existing NVD 2.0 and legacy feed import is retained for offline recovery or operator-supplied files:

```sh
openradar import-nvd ./nvdcve-2.0-recent.json
openradar cve-search CVE --severity CRITICAL
openradar cve-search "remote code execution" --severity CRITICAL
```

The imported CVE catalog is reference data. It does not establish that any asset is affected or vulnerable. NVD formats and API behavior may change; import/sync errors are surfaced rather than silently treated as success.

### CISA KEV online sync and file-import fallback

Use the official CISA JSON snapshot through online sync; OPENRADAR uses stored ETag/Last-Modified headers to avoid reimporting unchanged catalogs. The local importer remains available for offline recovery:

```sh
openradar sync run --source cisa-kev
openradar import-kev ./known_exploited_vulnerabilities.json
openradar kev-search CVE-2021-44228
openradar kev-search "Microsoft"
```

The importer validates the catalog envelope, declared entry count, required text fields, date formats, optional field types, unique CVE identifiers, and identifier syntax before changing the database. It activates a complete snapshot and updates sync metadata in one SQLite transaction; a failed parse or transaction leaves the previous active catalog intact. `kev-search` searches only the active cached snapshot. KEV is exploitation-status reference data—not proof that any local asset is affected. The tool does not independently validate the publisher's full JSON Schema.

## Data locations

- Database: `$XDG_DATA_HOME/openradar/openradar.db`, or `~/.local/share/openradar/openradar.db`.
- Override the default workspace directory with `OPENRADAR_DATA_DIR=/path/to/workspace`.
- Override the database with `--db /path/to/openradar.db` on any command.
- Keep backups in an operator-chosen directory using `openradar backup /path/to/new-copy.db`.
- Local SQLite records are retained on the operator's machine; sync requests send only provider API requests and do not upload local scans (scanning is not implemented).

## Safety and privacy

- No active target scanning is implemented. Provider synchronization contacts only the fixed official NVD/CISA endpoints.
- No vulnerability is confirmed by version banners or by this catalog importer.
- No external templates or plugins are executed.
- Imported feeds are parsed as data only.
- Do not import personal, confidential, or unauthorized information.
- The `authorized` observation flag is an operator assertion, not a permission system or proof.
- Protect the local database and backups with operating-system file permissions and encrypted storage where appropriate.
- Never commit credentials, private data, real investigation exports, or local database files.

## Data sources and terms

This release does not bundle vulnerability/allocation data. Online integrations are currently limited to NVD CVE API and CISA KEV; RIR records still require local import. Other providers researched for future work are not integrated. See [`docs/SOURCES.md`](docs/SOURCES.md) for verified access, license, rate-limit, update, and integration notes. The application does not redistribute source datasets in this repository.

## Architecture

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the module and data model overview. Database migrations are additive; updates do not delete the workspace.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Bug reports should distinguish observed behavior from expected behavior and omit sensitive target details.

## License

MIT; see [`LICENSE`](LICENSE). Dependencies retain their own licenses; inspect the resolved dependency tree before redistributing binaries.
