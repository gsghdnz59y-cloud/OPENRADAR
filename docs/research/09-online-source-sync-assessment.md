# OPENRADAR: Online Source Sync Assessment

**Assessment basis:** provider research notes were checked 2026-11-27; the official FIRST EPSS lookup response and OSV query/schema documentation were checked 2026-11-28 while implementing the targeted adapters. **Failed assessments: none reported.**

> **Implementation status:** Current code integrates the official NVD CVE API, CISA KEV snapshot, RIPE NCC IQ allocation snapshot, FIRST EPSS exact-CVE lookup, and a one-shot OSV package/version query. EPSS is on-demand only with a local 24-hour cache; OSV query output is not persisted. Bulk synchronization and redistribution are not implemented. CVE List V5, GitHub Advisory Database, vendor/CERT sources, and detection-content indexing remain unimplemented. Asset-linked package inventory and cross-source matching are still future work.

## Future-state recommendation

Build a small, provenance-preserving SQLite ingestion layer around first-party publisher data. Start with the official CVE Program List V5 for the CVE record corpus, then enrich it with NVD’s CVSS/CPE analysis and CISA’s KEV membership, and add FIRST EPSS only as a separately attributed daily enrichment after reuse terms are resolved. The sources overlap, but none should be treated as a universal substitute for the others: CVE V5 is the official CVE record catalog; NVD adds optional analysis; KEV records CISA’s curated known-exploited designation; EPSS is a probability forecast, not confirmed exploitation. [1][2][3][4]

Add GitHub Advisory Database and OSV in a later package/ecosystem-focused phase. Keep MSRC as a useful conditional source for Microsoft-specific coverage, gated on rights review before republishing. Keep Nuclei templates in a separate, inert detection-content index—not the advisory ingestion pipeline. Defer CERT/CC, dbu.gs, and CVEFeed ingestion unless the stated reuse constraints are cleared. [5][6][7][8][9][10][42][43]

## Candidate future integration sequence for a local SQLite CLI

1. **Bootstrap CVE identity and record history from CVE List V5.** Clone the official repository and use `git pull` for incremental file changes; alternatively use the full archive for bootstrap and only apply hourly deltas according to their baseline-relative semantics. Do not use the beta Search API to construct or synchronize the full corpus. Upsert by CVE ID, retain `dataVersion`, source/container attribution and raw JSON, and periodically reconcile from a full baseline. [1][12]
2. **Enrich with NVD.** Use the official CVE API for an initial paginated load, then checkpoint `lastModStartDate`/`lastModEndDate`, overlap the watermark, and perform idempotent upserts. Observe the documented two-hour update-cycle recommendation and spacing/rate limits. Keep absent CVSS, CWE, CPE, and KEV values unknown—not false or zero. NVD’s recent/modified feeds are an eight-day recovery aid, not a durable checkpoint. [2][13][14][15]
3. **Sync CISA KEV as a validated whole snapshot.** Fetch its official JSON on a modest schedule (for example, every six hours), validate schema/count/metadata, diff by `cveID`, then replace atomically. This schedule is an OPENRADAR choice, not a CISA quota or SLA. Treat membership and its remediation fields as CISA KEV data, not as severity, EPSS, or proof every listed issue is currently being exploited. [3][16][17][18]
4. **Use EPSS only for on-demand exact-CVE enrichment until rights are clarified.** OPENRADAR implements FIRST’s small-query API with strict CVE/value/date validation, one-second pacing, bounded retries/response size, source provenance, and a 24-hour local cache. Do not bulk-sync or expose a redistributed feed until reuse terms are clarified. Keep probability and percentile separate from CVSS and KEV. [4][19][20][21]
5. **Expand package-oriented integration only after data handling and rights review.** OPENRADAR now has a one-shot OSV package/version query; OSV also supports batch queries and bulk snapshots plus modified-ID lists. GitHub Advisory Database supports `modified` polling and cursor pagination. Any persistence or sharing must preserve record-level source/license provenance and withdrawal state. GitHub and OSV both aggregate mixed-origin material, so neither should overwrite source attribution or be treated as a universal exploitation authority. [5][6][22][23][24]

**SQLite operating pattern:** maintain provider-specific raw payloads and normalized tables, with `source_id`, source record ID, fetched-at, provider publication/update time, source revision/version, license/provenance, and a payload hash. Use a unique key per `(source_id, source_record_id)` and transactional `INSERT ... ON CONFLICT DO UPDATE`; stage and validate full snapshots before atomic promotion. Keep provider-specific watermarks and overlap windows, retry with backoff, and log run status/counts. These are implementation recommendations, not provider guarantees. Do not collapse absence into a negative assertion; expose source disagreements and unknowns.

## Provider assessments

### Core and near-term sources

- **CVE Program CVE List V5 — core identity/source record.** The CVE Program publishes the official CVE List; individual records are federated from CNAs and may contain separately attributed ADP enrichment. Records can include affected products/versions, references, optional CVSS/CWE, exploit descriptions and other containers. Git history offers a practical incremental path, with approximately seven-minute refresh described by the repository but no SLA; use repository sync rather than Search API corpus reconstruction. CVE data terms permit broad reproduction and redistribution subject to reproducing MITRE’s copyright designation and license. [1][12][44] **Value/limit:** best starting corpus, but not every record has complete severity/product/exploit fields, and EPSS is not a schema field. [1]
- **NVD — core analysis enrichment.** NIST’s NVD publishes the CVE API, CPE APIs, and JSON feeds. Useful fields include optional CVSS, CWE, CPE applicability/version bounds and source-attributed analysis; fields and analysis are not universal. Delta sync is supported through last-modified dates; documented limits are 5 requests/30 seconds without a key and 50/30 seconds with a key, with six-second spacing and no more than one automated last-modified cycle every two hours recommended. NIST content is public domain, but observe the API terms, attribution/non-endorsement statement, and linked third-party material constraints. Do not hardcode or expose an API key; if used, keep it in local secret configuration and never commit it. [2][13][14][15] **Value/limit:** valuable for analysis and product matching, but do not infer EPSS, confirmed exploit status, or complete KEV coverage from NVD.
- **CISA KEV — core exploitation-priority flag.** CISA is the authoritative publisher of its JSON/CSV catalog; its schema carries CVE, product, date added, action/due date and some ransomware/triage/CWE fields. It is a full snapshot without a delta cursor, so validate and diff snapshots. CISA aims to update within 24 hours but publishes no feed quota or guaranteed SLA. Dataset-specific CC0 allows reuse; linked third-party material, CISA/DHS marks and warranty are not covered by that grant. KEV inclusion is a prioritization signal, not a CVSS score or generalized live-state claim. [3][16][17][18]
- **FIRST EPSS — enrichment, not a core record.** The implemented adapter performs exact-CVE API lookups only; it retains score, percentile, score date, retrieval time, source URL, and FIRST attribution. Public API documentation states 1,000 requests/minute and warns of 429/blocking, but no EPSS-specific quota or explicit dataset redistribution license was found. Bulk snapshots remain deferred pending reuse clarification. EPSS estimates probability of exploitation activity in the next 30 days and is not severity, confirmed exploitation, KEV membership, or asset-specific risk. [4][19][20][21]

### Later-stage package/ecosystem sources

- **GitHub Advisory Database — strong next integration for package matching.** GitHub’s official REST endpoint and OSV-format repository provide GHSA/CVE identifiers, affected package/ecosystem ranges, severity, CVSS, CWE, withdrawals, and EPSS sourced from FIRST. Use `modified` overlap polling, cursor pagination and GHSA-keyed upserts; account for type filters, generic REST limits and backoff. CC BY 4.0 reuse requires attribution; link to GitHub/record and identify modifications. Reviewed, unreviewed and malware records have different scope/origin; references are not an exploit-confirmation field. [5][22][25][26]
- **OSV — useful package/version and commit matching, with license provenance.** OSV’s official API supports batch matching; bulk snapshots and `modified_id.csv` support local use. Its API states no current rate limit and a 15-minute/99.5% freshness SLO, not a per-record SLA. Preserve withdrawn status and periodically reconcile because modified-ID/deletion semantics are not a universal tombstone protocol. OSV aggregates/enriches multiple upstream sources and has no single blanket downstream dataset license; review record-level source licenses before redistribution. [6][23][27][28]

### Conditional, enrichment-only, or deferred sources

- **MSRC — valuable Microsoft-specific enrichment, rights-gated.** The unauthenticated CVRF API offers release summaries and monthly documents containing Microsoft product status, CVSS, exploited/publicly-disclosed fields, exploitability ratings and mitigations. Poll date-filtered summaries conservatively, then re-fetch recent revised documents; no numeric quota or SLA is documented. Microsoft’s general API terms raise a material restriction on redistributing API data/building copies, and no separate advisory-data grant was found. Keep this out of a shared redistributed mirror until Microsoft/legal confirms permitted scope; do not map MSRC exploited status to KEV or EPSS. [7][29][30][31]
- **Nuclei templates — optional detection-content enrichment only.** The official repository is community-contributed scanner templates; a generated CVE index and YAML metadata can supply IDs, names, severity and occasional CVSS/CWE, but product fields are uneven and there is no normalized exploit-status field. Git commits enable change processing; no publisher API or fixed sync SLA is documented. Repository MIT license permits reuse with notices. **Treat detection templates as inert data: never execute them as part of sync, indexing, or ordinary advisory handling.** If a separate scanning feature is later authorized, require explicit target authorization and isolate that execution path. [8][32][33][34]
- **CERT/CC Vulnerability Notes — defer ingestion pending permission.** CERT/CC is a focused publisher with public JSON/Atom interfaces and useful notes, vendor statements and CVE links, but explicitly non-comprehensive coverage and no documented sync cursor, quota or SLA. The archive license permits certain internal or unmodified free external reproductions but requires SEI permission for other external/commercial reuse; no API-specific redistribution grant was found. Until written permission, link to canonical notes rather than cache or republish them. [9][35][36][37]
- **dbu.gs — defer automated sync.** Positive Technologies’ service is a secondary aggregator with useful human-facing CVE/product/CVSS/exploitability/fix context, but no documented machine API, schema, delta method or quota. Its terms restrict technical collection/processing and redistribution absent written consent; public browsing/sitemaps are not a data API. Use link-out only unless permission and a supported interface are obtained. [10][38]
- **CVEFeed — defer ingestion pending rights and sync contract.** The publisher offers public paginated JSON and short RSS feeds, with useful aggregated CVE, KEV and EPSS-related display fields; its RSS is only the latest 25, and no complete snapshot/delta contract or explicit data redistribution license was found. Its terms limit service use to internal business contexts and prohibit competing-product/replication behavior; OPENRADAR should obtain written authorization before ingesting or redistributing. Treat reported EPSS/KEV/exploit enrichment as attributed upstream data, not CVEFeed-origin authoritative determinations. [10][40][41][42][43]

## Cross-provider safety and data-handling rules

- **GitHub detection templates are inert data. Never execute them** during synchronization or analysis. Their YAML contains scanner instructions and heterogeneous protocol/request/matcher content. [8][32]
- **RIR records are not live-host evidence.** If OPENRADAR later imports registry/RIR data, treat it only as registry attribution/context—not proof that an IP is currently active, reachable, hosted by a named party, or vulnerable. (No RIR provider assessment was supplied.)
- **No API key may be hardcoded.** In particular, NVD keys are optional but must be secured and must not be shared beyond the original requestor; the repository, SQLite database, logs and client-side code are not secret stores. [14][15]
- Preserve source attribution, provider timestamps, license provenance, and raw-source identity. Do not conflate missing values with negative findings, aggregate publisher fields with app-derived conclusions, or linked third-party content with the provider’s dataset license.

## Failed assessments

No provider assessment was reported as failed. This does not imply that every provider is approved for integration; see the explicit reuse gates and deferrals above.

## References

[1]: https://github.com/CVEProject/cvelistV5 "CVEProject/cvelistV5 — Official CVE List V5 repository README"
[2]: https://nvd.nist.gov/developers/vulnerabilities "NVD Developers: Vulnerability APIs"
[3]: https://www.cisa.gov/resources-tools/resources/kev-catalog "The KEV Catalog — CISA"
[4]: https://www.first.org/epss/data.html "FIRST EPSS — Get the Data"
[5]: https://docs.github.com/en/rest/security-advisories/global-advisories "GitHub REST API — Global security advisories"
[6]: https://google.github.io/osv.dev/data/ "OSV — Data sources"
[7]: https://www.microsoft.com/en-us/msrc/faqs-security-update-guide "Security Update Guide FAQs — Microsoft MSRC"
[8]: https://github.com/projectdiscovery/nuclei-templates "ProjectDiscovery nuclei-templates repository"
[9]: https://kb.cert.org/vuls/ "CERT/CC Vulnerability Notes Database (publisher homepage)"
[10]: https://dbu.gs/documents/TermsOfUse.pdf "dbugs Terms of Use (official linked PDF; last updated 2025-07-07)"
[12]: https://cveproject.github.io/search-api-responsible-use "CVE Search API Responsible Use Guidelines (Beta) — CVE Program project documentation"
[13]: https://nvd.nist.gov/developers/start-here "NVD Developers: Getting Started"
[14]: https://nvd.nist.gov/developers/request-an-api-key "NVD API Key Request and Terms of Use"
[15]: https://nvd.nist.gov/vuln/data-feeds "NVD Data Feeds"
[16]: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json "CISA Catalog of Known Exploited Vulnerabilities — JSON Schema"
[17]: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk "BOD 26-04 Implementation Guidance — CISA"
[18]: https://www.cisa.gov/sites/default/files/licenses/kev/license.txt "KEV Database License — CISA"
[19]: https://api.first.org/epss/ "FIRST API — GET /epss"
[20]: https://api.first.org/ "FIRST API v1 Documentation"
[21]: https://www.first.org/epss/faq.html "FIRST EPSS — Frequently Asked Questions"
[22]: https://docs.github.com/en/code-security/security-advisories/working-with-global-security-advisories-from-the-github-advisory-database/about-the-github-advisory-database "About the GitHub Advisory Database"
[23]: https://google.github.io/osv.dev/post-v1-querybatch/ "OSV API — POST /v1/querybatch"
[24]: https://github.com/google/osv.dev/issues/6218 "OSV.dev issue #6218 — Clarify licenses of aggregated data"
[25]: https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api "GitHub REST API — Rate limits"
[26]: https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features "GitHub Terms for Additional Products and Features — Advisory Database"
[27]: https://google.github.io/osv.dev/faq/ "OSV — Frequently Asked Questions"
[28]: https://github.com/google/osv.dev/blob/master/docs/new_source.md "OSV.dev — Contributing a New Data Source / Data Licensing"
[29]: https://www.microsoft.com/en-us/msrc/blog/2021/02/continuing-to-listen-good-news-about-the-security-update-guide-api "Continuing to Listen: Good News about the Security Update Guide API! — Microsoft MSRC"
[30]: https://raw.githubusercontent.com/microsoft/MSRC-Microsoft-Security-Updates-API/main/docs/swagger.json "MSRC CVRF API OpenAPI specification — Microsoft GitHub"
[31]: https://learn.microsoft.com/en-us/legal/microsoft-apis/terms-of-use "Microsoft APIs Terms of Use — Microsoft Learn (updated October 2025)"
[32]: https://docs.projectdiscovery.io/templates/structure "Nuclei Template Structure — ProjectDiscovery documentation"
[33]: https://github.com/projectdiscovery/nuclei-templates/blob/main/LICENSE.md "LICENSE.md — projectdiscovery/nuclei-templates"
[34]: https://docs.projectdiscovery.io/opensource/nuclei/running "Running Nuclei — ProjectDiscovery documentation"
[35]: https://certcc.github.io/VINCE-docs/Vulnerability-Note-API/ "CERT VINCE — Vulnerability Note API"
[36]: https://www.kb.cert.org/vuls/html/fieldhelp/ "CERT/CC Vulnerability Notes Database Field Help"
[37]: https://github.com/CERTCC/Vulnerability-Data-Archive/blob/main/LICENSE.md "CERTCC/Vulnerability-Data-Archive — LICENSE.md"
[38]: https://dbu.gs/about "Why dbugs? (official publisher About page)"
[40]: https://docs.cvefeed.io/api/ "CVEFeed.io API Overview"
[41]: https://docs.cvefeed.io/integrations/rss-feeds/ "CVEFeed.io Documentation: RSS Feeds"
[42]: https://cvefeed.io/terms-of-service/ "CVEFeed.io Terms of Service (effective 2026-05-28)"
[43]: https://cvefeed.io/about/ "About & Contact — CVEFeed.io"
[44]: https://www.cve.org/Legal/TermsOfUse "CVE Program Terms of Use"
