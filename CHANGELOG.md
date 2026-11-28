# Changelog

This file records incremental repository changes. An `Unreleased` entry is not a tagged or packaged release.

## Unreleased

### Added

- Resumable online NVD CVE synchronization and conditional CISA KEV snapshot synchronization, with local caching, provenance, retries, source status, scheduling controls, and additive SQLite migration.
- Additive SQLite v6 migration preserving optional CISA CWE codes and forensic-triage metadata in both active KEV entries and catalog history, with malformed-refresh rollback coverage.
- Exact-CVE NVD lookup through `cveIds`, caching only the requested record; default sync now targets CISA KEV, and additive SQLite v7 disables unattended NVD corpus synchronization by default while preserving explicit manual sync.
- Automatic Iraq allocation refresh from the official RIPE NCC delegated-statistics source, with conditional retrieval, published MD5 verification, whole-snapshot validation, and atomic activation of IQ-only records.
- Additive SQLite v8 retains filtered RIPE IQ snapshots, per-snapshot allocation changes, current IP lookup provenance, and a 24-hour scheduled refresh interval; local RIR file import remains an offline fallback.
- Exact-CVE FIRST EPSS lookup with strict response/value/date validation, a 24-hour local cache, source provenance/attribution, conservative request pacing, and bounded retries; additive SQLite v9 keeps this source disabled in the watcher.
- Explicit OSV package/version advisory lookup with a fixed official endpoint, only the submitted ecosystem/name/version sent, up to three attempts for transient failures, a six-second per-attempt timeout, a 2 MiB streamed response cap, strict record identity/date/reference validation, source attribution, affected ranges, and an explicit incomplete marker when pagination remains; results are not persisted or treated as asset findings. Local mock-server tests cover request payload privacy, pagination signaling, and bounded retries.
- Consolidated exact-CVE evidence report combining NVD and FIRST EPSS lookups with a refreshed/local CISA KEV membership check, independent per-source statuses, and an offline cache-only mode; provider evidence remains distinct and is not attributed to any asset.
- A local asset registry for exact IP addresses and ASCII DNS names, requested device categories, operator-recorded identification confidence and basis, and asset status counts.
- Separate, expiring and revocable authorization assertions tied to each exact registered asset, plus a local eligibility preview and authorization history.
- A security disclosure policy and a Bitcoin donation-address QR that encodes the user-provided address exactly.

### Safety and scope

- Asset registration, authorization, eligibility, inventory search, and status are local-only; they do not resolve DNS or contact targets.
- A grant, evidence reference, or `operator-confirmed` label is an operator assertion, not independent proof.
- RIPE IQ denotes the allocation holder's registered country, not IP geolocation or active-host presence; the opaque holder ID is not treated as stable organization identity.
- EPSS is a 30-day probability estimate, not severity, confirmed exploitation, or an asset-specific vulnerability finding; bulk acquisition and redistribution remain out of scope pending rights clarification.
- OSV package/version results are API advisory matches only; they do not confirm package installation or asset vulnerability. No OSV bulk data is cached or redistributed because aggregated record licensing remains mixed and incompletely inventoried.
- Active assessment/scanning, assessment history, device fingerprinting, the dashboard, and other intelligence providers remain unimplemented.
