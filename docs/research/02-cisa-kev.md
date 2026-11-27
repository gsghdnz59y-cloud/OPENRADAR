# CISA Known Exploited Vulnerabilities Catalog (KEV)

**Stable ID:** `cisa-kev`
**Verified:** 2026-11-27
**Recommendation:** **Integrate** as a primary, versioned offline snapshot source; retain source timestamps and validate each import.

CISA describes KEV as its authoritative catalog of vulnerabilities exploited in the wild and provides static CSV and JSON downloads directly from the catalog page. The JSON feed is a complete snapshot, not a documented query API: on verification it declared `catalogVersion` `2026.11.25`, `dateReleased` `2026-11-25T19:48:12.4344Z`, and `count` 1805. The corresponding JSON Schema is published alongside the feed. [1] [2] [3]

## Access, format, and limits

The direct JSON download is `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`; CISA also publishes CSV at `https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv`. Both are public static files and were retrievable over HTTPS during this review without supplying credentials. CISA’s pages do not document an API, authentication scheme, or an API contract; treat these URLs as downloadable files, not as a guaranteed service API. No published quota or rate limit was found in the official catalog, schema, license, or KEV data-repository documentation. That absence is not evidence of unlimited access. [1] [2] [3] [4]

The JSON is an object with catalog metadata (`catalogVersion`, `dateReleased`, `count`) and a `vulnerabilities` array. Entries include a CVE identifier, vendor/project, product, name, date added, description, required action, and due date; additional fields include ransomware-use status, notes, CWE codes, and—for entries where present—`forensicTriage`. The schema requires a subset of the entry fields, so an importer should tolerate optional/new fields rather than assume every field is always present. The CSV is an alternative flattened export. [2] [3]

## Reuse and refresh

CISA’s KEV-specific license says the database is distributed under **CC0 1.0** and may be used in any legal manner. It cautions that third-party links embedded in records remain subject to those third parties’ policies and licenses, and that reuse does not grant permission to use the CISA logo or DHS seal or imply endorsement. Thus reuse and redistribution of the KEV data itself are expressly permitted under the stated license; separately retrieved linked content is outside that grant. [4]

CISA’s official `cisagov/kev-data` repository says it mirrors the CISA source and is updated shortly after the canonical catalog, typically on weekdays during normal U.S. Eastern business hours **when there are new or updated entries**; it says the two sources should synchronize within minutes. This is a conditional, observed/expected practice, not a fixed publication SLA or promise of daily changes. The repository says the schema changes much less often, perhaps a few times a year. The direct feed’s observed release date was November 25, two calendar days before this verification. [2] [5]

## Offline import assessment

**Robust offline import is feasible.** Download and retain the entire JSON snapshot, validate its envelope and entries against the published schema (with forward-compatible handling of optional fields), and check that `count` agrees with the parsed array length. Record `catalogVersion`, `dateReleased`, retrieval time, and a content hash; store snapshots atomically so the previous usable dataset remains available if a later download or parse fails. This supports reproducibility and offline operation without depending on a live query service. The official repository additionally describes Git history as useful for observing changes, but the canonical static JSON alone is sufficient for periodic full-snapshot ingestion. [2] [3] [5]

## Unknowns and caveats

CISA does not publish a request quota/rate limit or a formal API/authentication specification in the reviewed materials. Anonymous retrieval worked during verification, but no long-term availability or rate guarantee is documented. The refresh description comes from the official mirror repository and is conditional rather than an explicit CISA service-level commitment. The schema permits non-required fields, so consumers should expect records and schema details to evolve. [1] [2] [3] [5]

## References

[1]: https://www.cisa.gov/known-exploited-vulnerabilities-catalog "CISA Known Exploited Vulnerabilities Catalog"
[2]: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json "CISA KEV JSON feed"
[3]: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json "CISA KEV JSON schema"
[4]: https://www.cisa.gov/sites/default/files/licenses/kev/license.txt "CISA KEV CC0 license"
[5]: https://raw.githubusercontent.com/cisagov/kev-data/develop/README.md "CISA kev-data repository README"
[6]: https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv "CISA KEV CSV feed"
