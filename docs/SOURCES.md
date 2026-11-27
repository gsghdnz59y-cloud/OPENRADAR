# External data sources

**Verified 2026-11-27.** Online synchronization is implemented only for the official NVD CVE API and the official CISA KEV JSON snapshot. RIR data remains file-import-only; all other sources below are research findings, not implemented integrations. A public URL or successful anonymous request is not evidence of unlimited access or permission to redistribute data. See [the implementation assessment](research/09-online-source-sync-assessment.md).

## Recommended integration order

### NVD — online CVE API sync implemented; feed-file import retained

NIST provides annual JSON 2.0 CVE feeds and rolling recent/modified feeds, along with metadata files that support change checks and SHA-256 validation. The separate NVD REST API has documented limits of five requests per 30 seconds without a key and 50 per 30 seconds with a key. The optional `NVD_API_KEY` is read from the process environment and never hardcoded. OPENRADAR currently uses the official paginated CVE API: bootstrap checkpoints, delta last-modified windows with one-hour overlap, approximately one request per six seconds, per-page transactions, three-attempt transient retries, bounded response size/time, and source-level error reporting. A partial bootstrap resumes by offset; an interrupted delta restarts the same bounded time window from offset zero because offset results can change while the query is in progress. The default scheduled interval is two hours (operator-configurable no lower than two hours). The current normalizer stores CVE identity, English description, publication/modification dates, and CVSS where present; it does not yet ingest CPE/CWE or affected-product/configuration data and does not read static feed metadata/checksums. Preserve attribution and review rights in embedded third-party content before redistribution. [NVD feed docs](https://nvd.nist.gov/vuln/data-feeds), [API terms](https://nvd.nist.gov/general/news/terms-of-use), [API limits](https://nvd.nist.gov/developers/start-here).

### CVE Program CVE List V5 — recommended

The official CVE bulk source is the public `CVEProject/cvelistV5` repository, with JSON archives, daily full baselines, and hourly deltas. The project says repository content is updated about every seven minutes, but the repository did not publish a consumer quota, checksum contract, availability SLA, or retry guarantee in the reviewed material. Its terms grant a broad no-charge copyright license for reproduction and distribution, provided MITRE's copyright designation and license are reproduced; the FAQ says not to modify CVE itself. Ingest version-aware JSON, preserve records as provided, and periodically reconcile a full baseline because release pages may lag the stated cadence. [Official downloads](https://www.cve.org/Downloads), [CVE List V5 repository](https://github.com/CVEProject/cvelistV5), [CVE terms](https://www.cve.org/Legal/TermsOfUse).

### CISA Known Exploited Vulnerabilities — online snapshot sync implemented

CISA publishes public JSON and CSV snapshots and a JSON Schema. Its KEV-specific license places the database under CC0 1.0. That does not cover third-party links, use of CISA/DHS marks, or implied endorsement. The reviewed official materials did not specify a numeric request quota, authentication contract, or availability SLA. OPENRADAR fetches the official JSON snapshot with ETag/Last-Modified conditional headers, a bounded body, and validates catalog metadata/count, required strings, RFC 3339 release time, ISO dates, optional-field types, and unique CVE identifier syntax before atomically activating it; per-entry history and source link/provenance are retained. Invalid snapshots preserve the previous active catalog. The adapter does not independently validate the full publisher schema or retain a source-file content hash. The default watcher interval is six hours. [Catalog and downloads](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [KEV license](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt), [JSON Schema](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json).

### GitHub Advisory Database — recommended with attribution

GitHub provides a public OSV-JSON repository mirror and a REST API. The repository declares CC BY 4.0; preserve attribution and indicate modifications when redistributing. The general unauthenticated REST limit is 60 requests per hour per IP, with secondary throttles possible; no database-wide update schedule or freshness SLA was identified. Use the public repository for offline snapshots and the REST API sparingly for incremental lookup. Expect schema/layout changes. [Advisory database](https://github.com/github/advisory-database), [REST API](https://docs.github.com/en/rest/security-advisories/global-advisories), [GitHub terms](https://docs.github.com/en/github/site-policy/github-terms-for-additional-products-and-features).

### FIRST EPSS — optional; resolve redistribution rights

FIRST publishes daily gzip-compressed CSV score snapshots and a public query API. Its general unauthenticated API limit is 1,000 requests per minute; that is not an EPSS-specific or CSV quota. FIRST asks products to attribute EPSS, but the reviewed pages did not identify a data license or clearly grant redistribution rights; the linked repository metadata had no declared license. Prefer local dated CSV snapshots over bulk API calls, but do not bundle/redistribute scores until reuse terms are clarified. [EPSS data](https://www.first.org/epss/data), [FAQ](https://www.first.org/epss/faq), [API policy](https://api.first.org/).

### OSV.dev — defer aggregate redistribution pending license review

OSV documents full ZIP snapshots and `modified_id.csv` manifests, making offline ingestion technically feasible. The full archive observed during review was about 3.09 GB compressed. The aggregate contains records with differing source licenses, including CC-BY, CC0, permissive software licenses, and some restrictive or non-commercial terms. OSV's own license inventory is acknowledged to be incomplete. No numeric download quota or fixed export interval was found; a 15-minute freshness figure is an SLO target, not a guarantee. Do not redistribute an aggregate until per-source rights, exclusions, and attribution can be handled. [Data exports](https://google.github.io/osv.dev/data/), [API docs](https://google.github.io/osv.dev/api/), [OSV schema](https://ossf.github.io/osv-schema/).

### dbu.gs trending — do not integrate without written permission

The supplied `/v1/trending` endpoint returned public JSON during review, but no formal API schema, authentication policy, quota, or complete-body reliability guarantee was found. The publisher's Terms of Use restrict technical collection and reuse absent express written consent. An About-page statement about future/free API access does not grant present permission to scrape, cache, or redistribute. Do not automate until written terms explicitly cover those uses and the publisher documents a stable API contract. [Endpoint](https://dbu.gs/v1/trending), [Terms of Use](https://dbu.gs/documents/TermsOfUse.pdf), [About](https://dbu.gs/about).

### CVEfeed high-severity RSS — supplementary only if rights are clarified

The supplied feed returned public RSS without authentication. Publisher documentation says it updates every 15 minutes and retains the latest 25 entries, but a response during review advertised a four-hour HTTP cache lifetime. The rolling window can miss items after downtime. RSS documentation permits public subscription but did not establish an open-data license or downstream redistribution rights; the broader service terms do not clearly settle RSS retention. Do not integrate until these rights and freshness expectations are confirmed. If cleared, use only as a supplementary alert source, not as a complete offline archive. [RSS feed](https://cvefeed.io/rssfeed/severity/high.xml), [RSS documentation](https://docs.cvefeed.io/integrations/rss-feeds/), [Terms](https://cvefeed.io/terms-of-service/).

## RIR allocation data

The importer accepts local RIR delegated-extended text files. Obtain them from the responsible RIR and review that registry's current terms and publication instructions. Importing an allocation records a registry claim only; it does not establish that an address is routed, reachable, or hosting a service. This application does not download or probe ranges.

## Importer requirements

For each additional adapter, document its publisher, exact endpoint, terms/license, authentication, published quota (or state when none is documented), update behavior, and offline import format. Store source URL, source version/date, retrieval time, content hash where practical, and record-level provenance. Prefer bounded downloads, change detection, backoff, schema-tolerant validation, idempotent imports, and atomic activation of verified snapshots. Never convert public reachability into a claim of unlimited access or reuse rights.

Detailed source-by-source verification notes: [NVD](research/01-nvd.md), [CISA KEV](research/02-cisa-kev.md), [EPSS](research/03-epss.md), [OSV](research/04-osv.md), [CVE List V5](research/05-cve-org.md), [dbu.gs](research/06-dbu-gs.md), [CVEfeed](research/07-cvefeed.md), and [GitHub Advisory Database](research/08-github-advisories.md).
