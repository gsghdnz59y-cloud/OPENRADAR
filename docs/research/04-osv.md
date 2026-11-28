# OSV.dev source assessment

**Verified:** 2026-11-27. **Stable ID:** `osv`. **Initial URL:** <https://osv.dev/>.

## Findings

OSV.dev is an attractive technical source for an offline-first vulnerability tool: its maintainers publish a complete, machine-readable database export and a documented incremental-change manifest. The main caveat is legal, not technical: the export aggregates records under differing upstream licenses, and OSV does not identify a single blanket license for the entire bundle. [1] [2]

### Access, endpoints, and format

The documented lookup API is `https://api.osv.dev/v1/query` (POST JSON; package plus ecosystem and version, or commit). For example, `{"package":{"name":"serde","ecosystem":"crates.io"},"version":"1.0.0"}`. Responses contain `vulns` vulnerability objects. Large query responses paginate with `next_page_token`; API docs describe a 32 MiB response cap over HTTP/1.1 and no size cap over HTTP/2. The separate OSV schema defines records as UTF-8 JSON, with identifiers, modified/published timestamps, affected packages and ranges, references, and other fields. [3] [4] [8]

For offline ingestion, OSV documents the full archive at `https://storage.googleapis.com/osv-vulnerabilities/all.zip`, per-ecosystem ZIPs at `https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip`, individual JSON objects at `https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/<ID>.json`, and `modified_id.csv` manifests at the bucket root and per-ecosystem. The all-record export includes withdrawn records. The root manifest is reverse-chronologically sorted and contains `<ISO modified date>,<ecosystem_dir>/<id>`. [1] [2]

Live, unauthenticated checks on 2026-11-27: a HEAD request to `all.zip` returned HTTP 200 and `application/zip`; the reported content length was 3,089,914,449 bytes (about 3.09 GB). The root `modified_id.csv` returned records timestamped that day. A POST to `/v1/query` with a JSON body returned a JSON response without credentials. These checks establish current endpoint accessibility, not a service guarantee. [5]

### Authentication, limits, and freshness

Official API quickstart examples call the API with plain `curl` and no credential headers; API documentation does not document an authentication flow. The read-only checks above also succeeded without credentials. [3] [5]

The official FAQ says, “Currently there is not a limit on the API.” It publishes no numeric API quota or per-client rate ceiling, and the reviewed download documentation specifies no GCS request quota. Do not interpret this as guaranteed unlimited service. The API response-size limits above still apply. [3] [4]

OSV describes exports as continuously maintained and exposes modified timestamps for incremental refresh. Its FAQ states a data-freshness SLO target: data sources no more than 15 minutes stale, 99.5% of the time. This is a target, not a fixed archive rebuild interval or a guarantee that a specific record is imported within 15 minutes. No fixed export schedule is documented. [1] [2] [4]

### Licensing and redistribution

There is no blanket license for `all.zip` identified in the reviewed OSV documentation. OSV’s data-source page lists different source-specific licenses, including CC-BY 4.0, CC0, MIT, Apache-2.0, BSD, and Ubuntu CC-BY-SA 4.0; it also identifies Chainguard/Wolfi as CC-BY-NC-ND 4.0 / “Chainguard License for Commercial Scanners.” [1]

OSV’s contribution guidance requires data contributors to document a data license. In an October 2026 issue, an OSV maintainer said the source-license list had been expanded but was still not exhaustive; subsequent discussion concerned Chainguard’s additional commercial-scanner terms. This is evidence of a live licensing-documentation gap, not a legal ruling about any use. Before redistributing a combined offline database, determine applicable terms for each included record/source, preserve provenance and required notices/attribution, and obtain review of any NC-ND or commercial-scanner terms. Do not assume the open-source server/software license governs the data. [6] [7]

### Offline-import assessment and recommendation

**Feasible, with controls.** The official full snapshot, per-ecosystem archives, per-record JSON, and ordered change manifests provide a practical full-import plus incremental-refresh path. At the observed size, plan for roughly 3.09 GB of compressed snapshot transfer, decompression headroom, validation against OSV schema versions, provenance/license metadata, and atomic local index replacement. Retain withdrawn entries: OSV says they remain in exports, while ordinary query results omit them. Incremental deletion semantics are not uniform: OSV says upstream deletions from GCS sources are marked withdrawn, whereas deleted REST/Git records may remain valid but orphaned. Reconcile periodically against full snapshots instead of treating the change CSV alone as a complete deletion protocol. [1] [2] [4] [5]

**Recommendation: do not integrate pending validation** for a product that redistributes an offline aggregate. The technical feed is unusually suitable, but the lack of a documented bundle-wide license, mixed source terms, and acknowledged incomplete license inventory create unresolved redistribution risk. Reconsider after source-by-source legal review and a design that can exclude restricted feeds or otherwise honor their terms. A private, non-redistributed local cache may have a different risk profile, but still needs terms review.

### Targeted package/version query semantics (verified 2026-11-28)

The official `POST /v1/query` documentation supports a single package identity plus a top-level version. When identifying a package by `name`, include its case-sensitive `ecosystem` and omit `purl`; for PURL input, omit `name` and `ecosystem`. Do not send a version both in the top-level field and in a versioned PURL. Ecosystem labels and request field names are case-sensitive. Package names are generally exact, with documented registry-specific normalization for PyPI, NuGet, and crates.io. The API describes a fuzzy match against upstream versions, so a returned advisory is evidence that OSV matched that submitted ecosystem/package/version query, not proof that a host has the package installed or that an issue is exploitable on that host. [9]

Responses contain vulnerability records and can contain `next_page_token` when the query is paginated. A bounded interactive client should either follow pagination under a strict page/time/byte cap or clearly report that returned results are incomplete when a token remains; it must not silently present a partial result set as exhaustive. The OSV schema defines fields for IDs, aliases, publication/modification timestamps, severity, affected packages, versions or ranges, and references. Preserve those as source-attributed evidence and do not infer host exposure from the advisory alone. [8] [9]

A targeted request needs the package ecosystem, package name, and version. It does not need the local asset address, label, operator, authorization reference, or evidence. A privacy-preserving client should send only the package/version query, make the provider and outbound fields visible to the operator, and keep inventory and returned records in the local workspace. OSV's mixed source-license situation described above remains relevant; this milestone must not bulk ingest or redistribute OSV/GHSA records, and any later sharing/export needs a separate terms/provenance review. [1] [8] [9]

## References

[1]: https://google.github.io/osv.dev/data/ "OSV data sources and downloads"
[2]: https://google.github.io/osv.dev/faq/ "OSV frequently asked questions"
[3]: https://github.com/google/osv.dev/blob/master/docs/api/api-quickstart.md "OSV API quickstart"
[4]: https://github.com/google/osv.dev/blob/master/docs/api/post-v1-query.md "OSV POST query API specification"
[5]: https://storage.googleapis.com/osv-vulnerabilities/all.zip "OSV full database ZIP export"
[6]: https://google.github.io/osv.dev/data/new/rest-api "OSV guidance for contributing data via REST API"
[7]: https://github.com/google/osv.dev/issues/6218 "OSV issue discussing licenses of aggregated data"
[8]: https://ossf.github.io/osv-schema/ "OSV vulnerability interchange schema"
[9]: https://google.github.io/osv.dev/post-v1-query/ "OSV POST query API documentation"
