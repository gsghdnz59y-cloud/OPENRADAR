# NIST NVD source assessment

**Stable ID:** `nvd`
**Verified:** 2026-11-27
**Initial URL:** https://nvd.nist.gov/vuln/data-feeds

## Findings

NIST publishes NVD vulnerability data as JSON 2.0 bulk feeds as well as through the CVE/CPE REST APIs. The feed page says APIs are NIST’s preferred method for staying current, but explicitly supports local mirroring from either APIs or feeds. The annual CVE feeds are JSON 2.0 documents available as compressed GZ or ZIP; the feed convention includes `nvdcve-2.0-<year>.json.gz` / `.zip`, plus `recent` and `modified` feeds. The corresponding `.meta` object is plain text and includes last-modified time, uncompressed and compressed sizes, and SHA-256 of the uncompressed file. I fetched the official modified-feed metadata URL successfully; it returned a timestamp and checksum, confirming a machine-readable integrity/update check at that path. [1] [2]

**Access and authentication.** Bulk feed and metadata URLs are public HTTPS downloads; the cited feed documentation gives no API-key prerequisite. The separate REST API uses GET requests and JSON/UTF-8 responses. An API key is optional for API calls and is sent in the `apiKey` request header; obtaining one requires submitting an organization name, email, and organization type, agreeing to the displayed terms, then activating via email. No authenticated action was taken. [1] [3] [5]

**Quotas and rate limits.** NIST documents API limits of 5 requests per rolling 30 seconds without a key and 50 per rolling 30 seconds with a key, and recommends pauses between requests. These published limits refer to the API, not a documented fixed feed-download quota. For feeds, NIST recommends checking `.meta` before downloading and says that this should result in a reasonable use of fewer than 200 requests per day. Treat that as publisher guidance, not a guarantee of unlimited access or a feed service-level quota. [1] [3]

**Reuse and terms.** NVD’s developer guidance says NIST publications are public domain under U.S. copyright law. The API Terms of Use describe API use, ask applications using/accessing the API to display: “This product uses data from the NVD API but is not endorsed or certified by the NVD,” permit use of the NVD name to identify the source but prohibit implying endorsement, and disclaim warranties/continuous availability. The key-request terms expressly govern the API; the pages reviewed do not establish a separate, feed-specific license or give a blanket legal opinion for redistribution of every third-party element embedded in NVD records. For an API-based product, follow the requested notice and non-endorsement rules. For redistribution, preserve provenance and validate any content-specific rights/terms rather than treating a public URL alone as permission. [3] [5]

**Update cadence.** NIST says annual CVE feeds are updated nightly only when their content changes; `recent` and `modified` cover records changed in the previous eight days and update approximately every two hours. The `.meta` files also update approximately every two hours. The CVE/CPE API is described as updating as frequently as the website, without a fixed interval. The live page and fetched metadata showed the modified feed’s `lastModifiedDate` as 2026-11-24, so the documented cadence is not a promise that every individual feed will change on every cycle. [1] [2]

**Offline import assessment.** Robust offline import is feasible. A practical path is an initial import of all annual compressed CVE JSON feeds, followed by polling the `modified` feed and comparing its `.meta` checksum/timestamp before downloading; the eight-day rolling window provides some catch-up margin. Validate downloaded bytes against the advertised SHA-256 of the uncompressed document, parse against NIST’s published JSON schema, and make updates idempotent/upserts keyed by CVE ID. Retain source timestamp and raw record/provenance so local state can be rebuilt. The feed page also lists CPE dictionary and CPE-match feeds; the observed CPE-match feed was about 852 MB compressed, so that component is technically importable but should be optional for a first offline build due to its materially larger footprint. The API’s offset pagination and last-modified filters are an alternative synchronization route, but its rate limits make one-requestor, paced synchronization important. [1] [2] [3] [4] [6]

## Recommendation

**Integrate.** Use the JSON 2.0 feeds for offline bootstrap and resilient bulk synchronization, with `.meta`-based change detection and checksum validation. Keep the NVD API as an optional sync/search path rather than requiring it for offline lookup. Do not assume an unlimited download allowance; apply conservative polling, backoff, and local caching. Display NVD attribution/non-endorsement language if the product accesses the API, and retain source attribution for feed-derived records.

## Uncertainties and limits

- NIST’s reviewed pages do not publish a fixed feed-download rate cap or service-availability guarantee; the under-200-requests/day wording is a recommendation, not an entitlement. [1] [5]
- The reviewed API Terms of Use are API-specific. A dedicated feed-specific redistribution license was not identified in these pages; questions about redistribution of records that include external contributions remain a legal validation item. [3] [5]
- Feed refresh intervals are approximate. A successful metadata request and its checksum establish the observed metadata object, not that a feed will be refreshed on every scheduled interval. [1] [2]
- NIST’s current API documentation identifies the CVE endpoint as `https://services.nvd.nist.gov/rest/json/cves/2.0`; no API endpoint needs to be used for an offline-only read path. [4]

## References

[1]: https://nvd.nist.gov/vuln/data-feeds "NVD Data Feeds"
[2]: https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta "NVD modified-feed metadata"
[3]: https://nvd.nist.gov/developers/start-here "NVD Getting Started"
[4]: https://nvd.nist.gov/developers/vulnerabilities "NVD Vulnerabilities API documentation"
[5]: https://nvd.nist.gov/developers/request-an-api-key "NVD API Key Request and Terms of Use"
[6]: https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema "NVD JSON 2.0 CVE schema"
