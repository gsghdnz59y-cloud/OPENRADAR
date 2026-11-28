# Roadmap

This list separates implemented work from future capabilities. Prioritize correctness, source terms, tests, resumability, and ARM64 memory use.

## Foundation (current release)

- [x] SQLite schema for allocations, operator-supplied observations, and imported CVE reference data
- [x] Offline RIR delegated file import and IP-range lookup
- [x] Offline NVD JSON import and local CVE search
- [x] Offline CISA KEV snapshot import, atomic activation, entry history, and active-catalog search
- [x] Integrity check, backup, CLI status, install/uninstall, CI
- [x] Additive schema v4–v9 source provenance/synchronization, asset/authorization, CISA metadata, NVD corpus opt-out, RIPE IQ snapshot history, and local EPSS cache migrations, preserving existing data
- [x] Online CISA KEV sync with bounded download, conditional requests, CWE/forensic-triage preservation in active/history rows, atomic activation, and malformed-refresh preservation tests
- [x] Online NVD CVE API bootstrap/page resume/delta sync with bounded responses, conservative pacing, retries, provenance, and transactional checkpoints
- [x] Exact-CVE NVD API lookup with bounded single-record caching; default sync is CISA-only and unattended NVD corpus sync is disabled
- [x] Exact-CVE FIRST EPSS API lookup with response validation, conservative pacing, bounded retries, provenance/attribution, 24-hour local cache, and watcher opt-out
- [x] One-shot OSV query for an explicit ecosystem/package/version with bounded response, source-attributed affected-range evidence, pagination completeness flag, and no asset-vulnerability assertion
- [x] Consolidated exact-CVE intelligence report for NVD, FIRST EPSS, and CISA KEV, with per-source outcomes and a cache-only offline mode
- [x] Automatic RIPE NCC IQ delegated-statistics refresh with published MD5 verification, conditional requests, full-snapshot validation, atomic IQ-only activation, snapshot history, current IP provenance, and added/removed/changed diffs
- [x] Source status, error persistence, pause/resume, configurable intervals, and foreground watcher
- [x] Local mock-server tests for conditional requests, rollback, retries, duplicate/update behavior, and failed-page cursor safety
- [x] Local exact-target asset registry for requested device categories, operator-recorded identification confidence, expiring/revocable authorization assertions, and fail-closed eligibility preview
- [x] Migration fixtures preserving v4 allocation/observation/CVE/sync state and v5 KEV active/history entries without promoting legacy observation flags to authorization grants
- [x] Add responsible-disclosure policy, incremental changelog, and checksum-validated donation address QR

## Next

- [ ] Test builds on native Arch Linux ARM64 and ordinary Arch Linux x86_64; publish actual test matrix
- [ ] Add service-manager packaging or another durable schedule option; current watcher runs only while foreground process is alive
- [ ] Add source adapters one at a time (CVE List V5, GitHub Advisories, official advisories) only after rights, schema, and coverage review; expand OSV only after record-term review; do not add EPSS bulk ingestion until reuse rights are clarified
- [ ] Add asset-linked package inventory, general vendor/product/affected-version correlation, asset-level CVE correlation, and filters for vendor, product, CVSS, KEV, and EPSS; the current OSV command remains a stand-alone user-entered package/version query
- [ ] Expand official RIR allocation coverage to additional RIRs; the RIPE NCC Iraq (`IQ`) adapter is implemented with a daily watcher interval
- [ ] Add model/vendor/OS/service fingerprints and evidence-aware device identification; clearly distinguish measured confirmation from inferred guesses
- [ ] Add responsive TUI/dashboard with truthful statistics, natural-language request-to-plan review, operation progress, and cancellation
- [ ] Add asset-history comparison and assessment planning with previewed exact scope, eligible asset count, checks, and truthful duration/permission status
- [ ] Add non-destructive, opt-in scanning restricted to explicitly authorized exact targets and conservative limits
- [ ] Add vulnerability correlation status model (confirmed/potential/unverified/not vulnerable/insufficient evidence), with no banner-only confirmation
- [ ] Add optional private-by-default GitHub integration with secret detection/review and never-public-without-explicit-confirmation safeguards
- [ ] Add CSV/JSON/Markdown exports and synthetic clearly labeled examples
- [ ] Consider optional local-only web UI/API after authentication, bind-address, and CSRF threat modeling
- [ ] Evaluate optional notification adapters and their costs/terms; never commit credentials

## Explicitly out of scope

Exploitation, destructive testing, denial-of-service, credential collection, arbitrary plugin command execution, unauthorized national-scale scans, automatic public exposure of the dashboard, fabricated observations/findings, and claiming that allocated ranges represent live systems.
