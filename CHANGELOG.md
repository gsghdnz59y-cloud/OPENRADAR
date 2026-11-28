# Changelog

This file records incremental repository changes. An `Unreleased` entry is not a tagged or packaged release.

## Unreleased

### Added

- Resumable online NVD CVE synchronization and conditional CISA KEV snapshot synchronization, with local caching, provenance, retries, source status, scheduling controls, and additive SQLite migration.
- A local asset registry for exact IP addresses and ASCII DNS names, requested device categories, operator-recorded identification confidence and basis, and asset status counts.
- Separate, expiring and revocable authorization assertions tied to each exact registered asset, plus a local eligibility preview and authorization history.
- A security disclosure policy and a Bitcoin donation-address QR that encodes the user-provided address exactly.

### Safety and scope

- Asset registration, authorization, eligibility, inventory search, and status are local-only; they do not resolve DNS or contact targets.
- A grant, evidence reference, or `operator-confirmed` label is an operator assertion, not independent proof.
- Active assessment/scanning, assessment history, device fingerprinting, the dashboard, and other intelligence providers remain unimplemented.
