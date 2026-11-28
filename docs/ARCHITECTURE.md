# Architecture

## Current crate modules

- `allocation`: strict parsers for IPv4/IPv6 and RIR delegated-extended rows. It computes inclusive address ranges and carries country, registry, allocation status, and source dates without implying reachability.
- `asset`: canonicalization for one exact IP address or ASCII DNS name without resolution, plus category, identification-confidence, authorization-basis, and RFC 3339 expiry types.
- `database`: SQLite open/migration, deduplicated allocation and operator-supplied observation storage, local assets and authorization history, CVE/KEV data, source provenance, resumable source state, scheduling controls, searches, counts, and integrity checks.
- `vulnerability`: shared NVD normalization and CISA KEV validation/import paths for both online responses and local fallback files. It treats input as inert JSON; it does not correlate CVEs with hosts or verify exploitability.
- `sync`: bounded blocking HTTPS client and provider adapters for official NVD CVE API and CISA KEV JSON. It owns conservative pacing, bounded retries, conditional requests, persisted NVD page checkpoints/delta windows, and the foreground watcher.
- `main`: Clap CLI for explicit one-shot sync, status, pause/resume, interval configuration, watcher, and local lookup/import operations.

## Current data model

`allocations` holds registry allocation rows; these are not live-host assertions. `observations` stores operator-entered facts, evidence JSON, timestamp, and a legacy authorization assertion. `assets` stores one canonical exact IP address or DNS name, a category, operator-recorded identification confidence and basis, and timestamps. `asset_authorizations` stores a separate, revocable assertion tied to one asset, with an operator, basis, reference, start, and required expiry. Eligibility is derived from a matching, currently active, unrevoked grant; it is not inferred from allocations or legacy observation flags. Neither category confidence nor an authorization grant is independently verified, and the preview does not execute an assessment. DNS names are syntax-checked but never resolved; CIDRs, wildcards, URLs, and ports are rejected.

`vulnerabilities` is a locally cached advisory catalog with normalized CVE fields, while `vulnerability_sources` retains per-CVE provider IDs, URLs, source dates, and retrieval timestamps. `kev_entries` stores the currently active CISA catalog snapshot; `kev_entry_history` retains entries keyed by catalog version and `kev_catalog_imports` tracks catalog metadata. Both active and history rows retain optional CWE codes and the optional forensic-triage string. The KEV importer validates a complete snapshot before an atomic activation transaction. `source_sync_state` persists intervals, errors, conditional-request metadata, NVD phase/cursor/window/watermark, last attempt/success timestamps, and expiring per-source leases; `sync_control` persists the watcher pause state. Schemas v4, v5, and v6 are additive and preserve existing user records; v6 supplies empty CWE arrays and no triage value for legacy rows. NVD page rows and their checkpoint advance commit in one transaction. Bootstrap pages resume from a saved offset; if a delta window is interrupted, it restarts that fixed window from offset zero because the API's offset result set may have changed. There are intentionally no host scan, vulnerability finding, credential, or target-queue tables in this increment; the app cannot report a host as vulnerable.

IPv4 and IPv6 addresses are compared as zero-padded decimal strings with an explicit version field; this avoids signed SQLite integer overflow for IPv6. Imports are duplicate-safe. Schema changes should be additive, versioned, and preserve existing workspaces.

## Safety boundaries

The only network collection implemented is explicit synchronization from fixed official NVD and CISA endpoints. It makes no requests on startup, status, or local lookup. API credentials are not hardcoded; an optional NVD key is read from the process environment. There is no scanner runner, plugin loader, or shell command templating; optional tools are version-checked only. RIR remains file-import-only. Any future active asset observation feature must require an exact authorization scope and explicit operator action, and must include cancellation, conservative rate limits, and historical comparison.

## Planned modular growth

Potential future modules include CVE List V5, EPSS, OSV and other source adapters after terms review; RIR allocation download; richer vendor/model/OS and affected-version intelligence; evidence-based device identification; assessment plans, execution, cancellation, and history; GitHub storage with secret review; TUI/dashboard/API, exporters, and notifications. The sync watcher is currently foreground-only, not an installed service. Each addition should be independently tested, documented with source licensing/limits, and must not fabricate real-world results.
