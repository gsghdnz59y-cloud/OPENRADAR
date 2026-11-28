# Changelog

This file records incremental repository changes. An `Unreleased` entry is not a tagged or packaged release.

## Unreleased

### Added

- Resumable online NVD CVE synchronization and conditional CISA KEV snapshot synchronization, with local caching, provenance, retries, source status, scheduling controls, and additive SQLite migration.
- Additive SQLite v6 migration preserving optional CISA CWE codes and forensic-triage metadata in both active KEV entries and catalog history, with malformed-refresh rollback coverage.
- Exact-CVE NVD lookup through `cveIds`, caching only the requested record; default sync now targets CISA KEV, and additive SQLite v7 disables unattended NVD corpus synchronization by default while preserving explicit manual sync.
- A local asset registry for exact IP addresses and ASCII DNS names, requested device categories, operator-recorded identification confidence and basis, and asset status counts.
- Separate, expiring and revocable authorization assertions tied to each exact registered asset, plus a local eligibility preview and authorization history.
- A security disclosure policy and a Bitcoin donation-address QR that encodes the user-provided address exactly.

### Safety and scope

- Asset registration, authorization, eligibility, inventory search, and status are local-only; they do not resolve DNS or contact targets.
- A grant, evidence reference, or `operator-confirmed` label is an operator assertion, not independent proof.
- Active assessment/scanning, assessment history, device fingerprinting, the dashboard, and other intelligence providers remain unimplemented.
