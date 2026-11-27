# Roadmap

This list describes possible future work, not current capabilities. Prioritize correctness, source terms, tests, and ARM64 memory use.

## Foundation (current release)

- [x] SQLite schema for allocations, operator-supplied observations, and imported CVE reference data
- [x] Offline RIR delegated file import and IP-range lookup
- [x] Offline NVD JSON import and local CVE search
- [x] Offline CISA KEV snapshot import, atomic activation, entry history, and active-catalog search
- [x] Integrity check, backup, CLI status, install/uninstall, CI

## Next

- [ ] Test builds on native Arch Linux ARM64 and ordinary Arch Linux x86_64; publish actual test matrix
- [ ] Add TUI navigation and truthful operation progress/cancellation
- [ ] Add source adapters one at a time with documented terms, quotas, caching, and offline export/import
- [ ] Add EPSS import with explicit provenance and timestamps; add KEV retrieval metadata/hash and full publisher-schema validation
- [ ] Add evidence-aware asset search and historical observation comparison
- [ ] Add non-destructive, opt-in observations restricted to an operator-configured exact allowlist
- [ ] Add vulnerability correlation status model (confirmed/potential/unverified/not vulnerable/insufficient evidence), with no banner-only confirmation
- [ ] Add CSV/JSON/Markdown exports and synthetic clearly labeled examples
- [ ] Consider optional local-only web UI/API after authentication, bind-address, and CSRF threat modeling
- [ ] Evaluate optional notification adapters and their costs/terms; never commit credentials

## Explicitly out of scope

Exploitation, destructive testing, denial-of-service, credential collection, arbitrary plugin command execution, unauthorized national-scale scans, automatic public exposure of the dashboard, fabricated observations/findings, and claiming that allocated ranges represent live systems.
