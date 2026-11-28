# OPENRADAR

**Online-first, evidence-led vulnerability intelligence and authorized asset-assessment workspace.**

> Status: incremental backend milestone (`0.1.0`). This increment adds targeted online NVD, FIRST EPSS, and OSV lookups, CISA intelligence retrieval, automatic RIPE NCC Iraq allocation snapshots and history, local caching/search for selected sources, provenance, scheduling controls, and an exact-target asset/authorization register. It does **not** complete the requested platform, perform active assessment, verify ownership or vulnerabilities, or claim that an allocation is a live host.

See [`CHANGELOG.md`](CHANGELOG.md) for the unreleased incremental history.

OPENRADAR is designed as a small Rust application for Arch Linux ARM64/x86_64 and other Linux systems. Selected retrieved data is cached in a local SQLite database for search and outage resilience. Network access occurs only when an online CVE/EPSS/OSV lookup, sync command, or explicitly started foreground watcher is used; startup, status, and local database searches do not contact external services.

## Implemented today

- Rust CLI with `sync run`, `sync status`, `sync pause`, `sync resume`, `sync set-interval`, and `sync watch`, alongside local lookup/import and backup commands.
- Additive SQLite v4–v9 migrations for per-source synchronization state, an exact-target asset inventory with expiring/revocable authorization assertions, CISA KEV metadata, NVD corpus opt-out, retained RIPE IQ snapshot history, and an on-demand EPSS cache; existing workspace records are preserved.
- Automatic RIPE NCC Iraq (`IQ`) allocation refresh from the official delegated-statistics snapshot, with bounded retrieval, MD5 companion verification, conditional requests, strict full-file validation, atomic snapshot activation, and added/removed/changed history.
- IPv4/IPv6 range parsing for RIR delegated extended files and exact local IP-in-allocation lookups. Lookup results retain their source and snapshot date.
- Local asset registration for the requested device categories, operator-recorded identification confidence, target canonicalization without DNS resolution, and eligibility preview limited to the exact registered IP/DNS target with a current, unrevoked, unexpired authorization assertion.
- Online exact-CVE NVD lookup using the API's `cveIds` filter, caching only the selected returned record with provenance and shared request throttling; the much larger paginated corpus sync remains an explicit optional operation. `NVD_API_KEY` is optional and read only from the process environment.
- Online exact-CVE FIRST EPSS lookup using its `cve` filter, strict score/percentile/date validation, one-second per-source pacing, bounded retries/response size, source attribution/provenance, and a 24-hour local cache. It is on-demand only and is not part of the watcher or bulk data acquisition.
- Explicit OSV package/version lookup for one ecosystem, package name, and version. It sends only those three fields to the fixed OSV API, retries transient errors up to three attempts with a six-second per-attempt timeout and a 2 MiB response cap, preserves advisory identifiers, aliases, dates, source-defined severity, affected ranges and references, and reports incomplete first-page results. The output is not cached and is not an asset vulnerability finding.
- Online CISA KEV snapshot retrieval with ETag/Last-Modified conditional requests, bounded response size, validation, atomic activation, version/date metadata, record provenance, per-entry history, and preservation of optional CWE and forensic-triage fields; local file import remains available as an optional offline recovery path.
- Bounded retries for transient network/server/rate-limit failures, honoring numeric and HTTP-date `Retry-After` values without shortening provider-specified delays; saved error status, configurable intervals, and a foreground schedule watcher with persisted pause/resume state.
- Backup command using SQLite `VACUUM INTO`; it refuses to overwrite an existing backup.
- Optional tool presence/version checks. Detected tools are never launched to scan targets.
- Arch-friendly installation and interactive, data-preserving removal scripts.

## Not implemented (do not assume otherwise)

No active network collection/scanning, scanner allowlist runner, fingerprinting, or confirmed vulnerability findings; no asset-linked software inventory, general vendor/product/affected-version correlation, GitHub Advisory/CVE List V5/vendor/CERT sync, OSV bulk sync or persistent OSV cache; no RIR providers beyond RIPE IQ; no graphical dashboard or natural-language plan workflow; no assessment execution/history, GitHub synchronization, secret review workflow, notifications, or export reports; no native ARM64 device test has been performed. OSV is currently only a manual package/version query and does not correlate results with registered assets. The watcher is foreground-only and must be started by the operator; OPENRADAR does not install a system service or run unattended after exit. Asset grants and device-identification confidence are operator assertions, not independent proof. These remain roadmap work, not release claims. No scan data or vulnerability results are fabricated.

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
openradar sync run
openradar cve-lookup CVE-2024-1234  # replace with the CVE identifier you need
openradar epss-lookup CVE-2024-1234  # optional FIRST probability/percentile lookup
openradar cve-intel CVE-2024-1234    # combined NVD, CISA KEV, and EPSS evidence
openradar osv-lookup --ecosystem PyPI --package jinja2 --package-version 3.1.4
openradar ip 192.0.2.10
```

`192.0.2.10` is from the documentation-only TEST-NET-1 block and is an example address, not a claimed observation.

### Automatically refresh Iraq allocation records

Iraq is in the RIPE NCC service region. Refresh the official RIPE NCC delegated-statistics snapshot without downloading or maintaining a file yourself:

```sh
openradar rir update
openradar ip 203.0.113.10
openradar rir history
openradar rir changes 1   # replace 1 with a snapshot ID from `rir history`
```

The adapter uses the official `delegated-ripencc-extended-latest` HTTPS source, fetches and verifies its published MD5 companion, validates the whole snapshot before import, and stores only rows for `registry=ripencc` and `cc=IQ`. The full 18 MB regional snapshot is transiently held in memory and is not stored in the database. Conditional ETag/Last-Modified requests avoid reprocessing unchanged snapshots. When `openradar sync watch` is running, the source is scheduled every 24 hours by default; the watcher remains a foreground process. An additive SQLite v8 migration retains each accepted filtered snapshot and records added, removed, and changed rows. `import-rir` remains available for an explicitly supplied offline file.

RIPE's `IQ` field identifies the resource holder's registered country, not where an IP is used. Allocation records are not evidence that an IP is routed, reachable, hosting a service, or an active/authorized asset. The opaque holder ID is not stable between file versions and must not be treated as a durable organization identity. The adapter does not query RIPE Database objects or collect contact information; its data-use caveat is documented in [`docs/SOURCES.md`](docs/SOURCES.md).

### Store an authorized observation manually

```sh
openradar add-observation 203.0.113.10 \
  --kind http-metadata --source "my authorized assessment" \
  --evidence '{"status":"recorded by operator"}' --authorized
openradar ip 203.0.113.10
```

This records the operator-supplied evidence only; it makes no network request and does not independently validate authorization or evidence.

### Register an asset and preview authorization eligibility

The inventory accepts one exact IPv4/IPv6 address or ASCII DNS name per asset. It does not accept CIDRs, wildcards, URLs, or ports, and it never resolves DNS. Registration alone does not authorize an assessment. A separate, expiring grant must be explicitly recorded; grants apply only to the exact registered target, can be revoked, and are surfaced by an eligibility preview only while their start/expiry window is active.

```sh
openradar assets register 192.0.2.10 \
  --category server \
  --confidence operator-confirmed \
  --identification-basis "operator inventory record"

expiry="$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)"
openradar assets authorize 192.0.2.10 \
  --basis owned \
  --asserted-by "workspace operator" \
  --reference "inventory record REF-123" \
  --expires-at "$expiry"

openradar assets list
openradar assets eligible
openradar assets show 192.0.2.10
# Replace this placeholder with the numeric authorization ID printed by `assets show`.
openradar assets revoke GRANT_ID_FROM_ASSETS_SHOW
```

The TEST-NET address above is documentation-only; the commands make no target requests. Choose a real, future RFC 3339 expiry when recording a grant. Store only a non-sensitive reference to the authorization record—not contracts, credentials, customer data, or evidence files. `operator-confirmed` and an active grant remain operator assertions; OPENRADAR does not independently verify device identity, ownership, or permission. `assets eligible` is a local preview only and does not start an assessment. Existing `observations.authorized` flags are legacy annotations and are never promoted to authorization grants.

### Online NVD lookup and local CVE search

An NVD corpus download is not required. Request one CVE by its exact identifier:

```sh
openradar cve-lookup CVE-2024-1234  # replace with the CVE identifier you need
```

The command contacts only the official NVD CVE API with that exact `cveIds` filter, applies shared six-second pacing and a bounded response, validates that exactly the requested CVE was returned, and stores only that record. Use `cve-search` to search previously cached NVD/CISA-linked CVEs locally; those local searches make no network requests. Provide an optional NVD API key through the `NVD_API_KEY` environment variable; do not put it in source code, CLI arguments, or a committed config file. The key is not required for low-volume lookups.

```sh
openradar cve-search CVE --severity CRITICAL
openradar cve-search "remote code execution" --severity HIGH
```

The current NVD normalizer stores CVE ID, English description, publication/modification dates, and CVSS score/severity when supplied. It does not yet ingest CPE applicability, CWE, or affected-product/configuration data; asset-linked product/vendor matching and multi-source risk correlation are not implemented. A cached NVD record remains searchable while offline. A CVE record is reference data and does not establish that any asset is affected or vulnerable.

### FIRST EPSS exact-CVE lookup

For one CVE, fetch the official FIRST EPSS probability score and percentile without downloading a dataset:

```sh
openradar epss-lookup CVE-2024-1234
```

OPENRADAR validates the exact returned CVE, 0–1 values, and score date; requests are serialized by the FIRST EPSS lease, spaced at least one second apart, and limited to three attempts and a 256 KiB response. A validated result is cached locally for 24 hours with the official source URL, score date, retrieval time, and FIRST attribution. The API is intended for individual/small-batch queries; this command does not bulk-sync EPSS and is excluded from the watcher. FIRST’s materials request attribution but do not establish a clear redistribution license, so this feature is local lookup/cache functionality, not permission to republish EPSS data. EPSS is a 30-day probability estimate, not severity, confirmed exploitation, or proof that an asset is affected.

### Combined exact-CVE evidence

To inspect independent NVD, CISA KEV, and FIRST EPSS evidence in one structured report:

```sh
openradar cve-intel CVE-2024-1234
openradar cve-intel CVE-2024-1234 --offline
```

Online mode sends the exact CVE identifier to the official NVD and EPSS query endpoints and conditionally refreshes the official CISA KEV snapshot. It sends no asset identifier, target address, label, authorization reference, or assessment evidence. The EPSS adapter may reuse its fresh local 24-hour score cache. Provider errors are returned per-source where possible, so a failure from one provider does not hide the other source results. Offline mode makes no external requests; `not_cached` means only that the local workspace has no record.

The CISA section distinguishes an entry present in the local catalog, absence from the last successfully refreshed snapshot, and an unknown state when no successful snapshot is recorded. It includes the last successful refresh time and refresh result. NVD CVSS/severity, FIRST EPSS probability/percentile, and CISA KEV membership remain distinct source facts; none proves that a particular asset contains the affected software or is vulnerable. This command is intelligence lookup, not assessment. OSV remains a separate package/version query and is not included in this CVE-ID report.

### Targeted OSV package/version query

Query the official OSV API for advisories associated with one ecosystem, package name, and version:

```sh
openradar osv-lookup --ecosystem PyPI --package jinja2 --package-version 3.1.4
```

The request sends exactly the ecosystem, package name, and version to `https://api.osv.dev/v1/query`; it does not send an asset address, label, authorization reference, or evidence. These package strings can still reveal part of a software stack, so use the command only when that outbound query is acceptable. OSV documents registry-specific package-name matching and fuzzy matching of upstream versions. One logical query uses up to three attempts, each with a six-second timeout and a 2 MiB response cap; transient connection/timeouts and HTTP 429/5xx responses are retried. OPENRADAR honors a provider `Retry-After` value only up to five seconds and otherwise uses bounded backoff. It displays only the first page; if OSV supplies a next-page token, the result is marked incomplete. The output includes OSV IDs and aliases, publisher dates, source-provided severity, matched affected-package/range evidence, references, and an OSV source link. Results are not stored in SQLite and are not synchronized in the watcher.

An OSV package/version match is not proof that the software is installed on a registered asset, that vulnerable code is reachable, or that a device is vulnerable. An empty response likewise does not establish that a package or asset is safe. OSV aggregates records with differing license terms; OPENRADAR does not bulk-ingest or redistribute them, and persistent caching or export remains subject to terms review.

Full-corpus NVD synchronization remains a deliberate opt-in via `openradar sync run --source nvd`; `--source all` also includes it. It may populate a large local index and is not needed for exact-CVE lookups. Schema v7 disables its unattended watcher by default, and `openradar sync` or `openradar sync run` without a source performs only the lightweight CISA KEV snapshot sync.

### Scheduled synchronization controls

The watcher is an operator-started foreground process. Its interval and pause state are stored in the workspace; it polls due work every 30 seconds and retries recorded source failures after a backoff. Use an OS service manager yourself if unattended operation is wanted; no service unit is installed by this increment.

```sh
openradar sync set-interval cisa-kev 6
openradar sync set-interval rir-iq 24
openradar sync watch                      # Ctrl-C to stop
openradar sync pause                      # pauses the watcher, not one-shot sync
openradar sync resume
openradar sync status
```

`openradar sync status` reads the database only. Root `openradar status` also runs fixed local version checks for optional tools; neither status command makes external network requests. Pause prevents the watcher from starting further scheduled jobs after its next check; it does not cancel a sync already in progress. `sync run` is an explicit one-shot request and is not suppressed by watcher pause state.

Schema v7 disables NVD bulk synchronization in the watcher by default. The interval setting alone does not enable it; exact `cve-lookup` requests remain the normal NVD path, while full-corpus sync requires the explicit `sync run --source nvd` command.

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

The importer validates the catalog envelope, declared entry count, required text fields, date formats, optional field types, unique CVE identifiers, identifier syntax, and the optional CWE array format before changing the database. It preserves optional `forensicTriage` strings and CWE codes in active and catalog-history rows. Schema v6 adds these columns without deleting older records; legacy entries receive an empty CWE array and no triage value. It activates a complete snapshot and updates sync metadata in one SQLite transaction; a failed parse or transaction leaves the previous active catalog intact. `kev-search` searches only the active cached snapshot. KEV is exploitation-status reference data—not proof that any local asset is affected. The tool does not independently validate the publisher's complete JSON Schema.

## Data locations

- Database: `$XDG_DATA_HOME/openradar/openradar.db`, or `~/.local/share/openradar/openradar.db`.
- Override the default workspace directory with `OPENRADAR_DATA_DIR=/path/to/workspace`.
- Override the database with `--db /path/to/openradar.db` on any command.
- Keep backups in an operator-chosen directory using `openradar backup /path/to/new-copy.db`.
- Local SQLite records are retained on the operator's machine; sync requests send only provider API requests and do not upload local scans (scanning is not implemented).

## Safety and privacy

- No active target scanning is implemented. Provider operations contact only fixed official endpoints. The OSV lookup transmits only the submitted ecosystem, package name, and version.
- No vulnerability is confirmed by version banners or by this catalog importer.
- No external templates or plugins are executed.
- Imported feeds are parsed as data only.
- Do not import personal, confidential, or unauthorized information.
- OSV results are reference advisories matched to the submitted package/version query; no asset identifier or evidence is sent, and the result is never treated as proof of installation or device vulnerability.
- The legacy `authorized` observation flag and the new asset grant are operator assertions, not independently verified permission proof. The asset register requires an exact target and grant expiry, but no scanning is implemented.
- Protect the local database and backups with operating-system file permissions and encrypted storage where appropriate.
- Never commit credentials, private data, real investigation exports, or local database files.

See [`SECURITY.md`](SECURITY.md) for reporting guidance and current security limitations.

## Data sources and terms

This release does not bundle vulnerability/allocation data. Online integrations currently include targeted NVD, FIRST EPSS, and OSV lookups, CISA KEV, and RIPE NCC Iraq delegated allocations. OSV is a one-query package/version lookup only; it is not a bulk feed or an asset finding. Other providers researched for future work are not integrated. See [`docs/SOURCES.md`](docs/SOURCES.md) for verified access, license, rate-limit, update, and integration notes. The application does not redistribute source datasets in this repository.

## Architecture

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the module and data model overview. Database migrations are additive; updates do not delete the workspace.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Bug reports should distinguish observed behavior from expected behavior and omit sensitive target details.

## Support OPENRADAR

If you find OPENRADAR useful, you can support its continued development. Bitcoin (BTC, mainnet):

```text
bc1qt5vs66dplvp80aqydkrhwhm4uw05ardacrsv2m
```

The supplied address passed Bitcoin mainnet Bech32 v0 format/checksum validation; this does not verify who controls its keys. The QR independently decodes to exactly this address (not a payment link, invoice, amount, or payment request). Verify the address in your wallet before sending. Donations are voluntary; this project does not claim to track or have received any donation.

![QR code for the OPENRADAR Bitcoin donation address](docs/assets/bitcoin-donation-qr.png)

## License

MIT; see [`LICENSE`](LICENSE). Dependencies retain their own licenses; inspect the resolved dependency tree before redistributing binaries.
