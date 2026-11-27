# Architecture

## Current crate modules

- `allocation`: strict parsers for IPv4/IPv6 and RIR delegated-extended rows. It computes inclusive address ranges and carries country, registry, allocation status, and source dates without implying reachability.
- `database`: SQLite open/migration, deduplicated allocation and operator-supplied observation storage, CVE records, range search, counts, and integrity checks.
- `vulnerability`: offline NVD JSON normalization and import. It treats input as inert JSON; it does not correlate CVEs with hosts or verify exploitability.
- `main`: small Clap CLI surface and local file/database orchestration.

## Current data model

`allocations` holds authoritative registry allocation rows. `observations` stores individual operator-entered facts, their source/evidence JSON, timestamp, and an authorization assertion. `vulnerabilities` is an offline advisory catalog. There are intentionally no host scan, vulnerability finding, credential, or target-queue tables in this release. Therefore the app cannot report a host as vulnerable.

IPv4 and IPv6 addresses are compared as zero-padded decimal strings with an explicit version field; this avoids signed SQLite integer overflow for IPv6. Imports are duplicate-safe. Schema changes should be additive, versioned, and preserve existing workspaces.

## Safety boundaries

There is no network collector, scanner runner, plugin loader, or shell command templating. Optional tool detection invokes only fixed version flags, not scans. RIR and NVD import paths read local files. The database is the local source of truth. Any future active observation feature must require a configured exact allowlist and explicit operator action, and must include cancellation and rate limits.

## Planned modular growth

Potential future modules include country/ASN attribution, passive collectors, allowed-target observations, evidence-based fingerprints, separate vulnerability verification findings, TUI, local-only dashboard/API, exporters, and notification adapters. Each should be independent, feature-gated where practical, documented with source licensing/limits, and tested without fabricating real-world results.
