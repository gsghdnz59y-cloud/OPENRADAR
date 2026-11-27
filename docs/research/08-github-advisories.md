# GitHub Advisory Database (`github-advisories`)

**Verified:** 2026-11-27

## Findings

GitHub’s Advisory Database provides vulnerability and malware records across supported package ecosystems, including Rust. GitHub’s documentation says advisories are published as JSON in the Open Source Vulnerability (OSV) format. [1] The official `github/advisory-database` repository describes itself as a mirror, with acknowledged advisories stored as individual files; its README says the records use OSV format. The repository warns that its organization may change incompatibly and that some `database_specific` fields are internal and may change without notice. [2]

The documented API is `GET https://api.github.com/advisories` for listing and `GET https://api.github.com/advisories/{ghsa_id}` for an individual record. Responses are JSON. The list endpoint supports ecosystem and `updated`/`modified` filters, cursor pagination, and up to 100 results per page. Its default returns reviewed, non-malware advisories; callers must request `type=unreviewed` or `type=malware` to include those categories. [3] These are usable public endpoints, not an undocumented bulk-download API.

**Access and limits.** The list endpoint can be used without authentication for public resources. [3] GitHub documents a general unauthenticated REST API primary limit of **60 requests per hour per originating IP**, plus secondary throttles; authenticated requests have different limits. [4] The advisory endpoint’s documentation also returns `429` for too many requests. [3] These limits do not establish an unlimited API or a separate bulk-download entitlement. I found no specific documented quota for cloning/downloading the public advisory repository.

**Reuse.** The repository identifies its license as Creative Commons Attribution 4.0 International (CC BY 4.0). [2] GitHub’s terms for the Advisory Database confirm CC BY 4.0 and state that attribution may be fulfilled by linking to the database or the individual records used. [5] Redistribution therefore needs to retain the required attribution and license notice and indicate modifications as applicable; do not imply GitHub endorsement. [6]

**Cadence.** GitHub exposes advisory `published_at`/`updated_at` timestamps and API filters for updated records, which can support incremental polling. [3] GitHub does **not** document a database-wide refresh interval, delivery SLA, or guarantee that every change is immediately reflected. The docs’ daily synchronization statement applies specifically to EPSS data, not the entire advisory database. [1]

## Offline import assessment and recommendation

**Robust offline import is feasible.** Preferred bootstrap: clone or download the public `github/advisory-database` repository and ingest its individual OSV JSON records, preserving a source snapshot/revision and attribution. For ongoing refresh, fetch repository changes and periodically reconcile against a fresh snapshot; alternatively, poll the REST API’s update filters while respecting pagination, the 60/hour unauthenticated limit, and secondary throttles. Validate OSV records and tolerate schema/layout evolution, withdrawals, and changed GitHub-specific fields. The repository’s explicit warning about possible incompatible layout changes makes a resilient importer necessary. [2] The public repository is a more suitable complete offline snapshot source than trying to page the API under its unauthenticated quota; GitHub does not publish a synchronization SLA.

**Recommendation: integrate.** Use this as an important source, especially for RustSec-linked GitHub-reviewed advisories, while keeping raw source records and update provenance. Treat coverage, refresh freshness, and API/repository availability as source characteristics rather than guarantees. Include CC BY 4.0 attribution in redistributed data or product documentation.

## References

[1]: https://docs.github.com/en/code-security/concepts/vulnerability-reporting-and-management/github-advisory-database "About the GitHub Advisory Database"
[2]: https://github.com/github/advisory-database "GitHub Advisory Database repository and README"
[3]: https://docs.github.com/en/rest/security-advisories/global-advisories "REST API endpoints for global security advisories"
[4]: https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api "Rate limits for the REST API"
[5]: https://docs.github.com/en/github/site-policy/github-terms-for-additional-products-and-features "GitHub terms for additional products and features"
[6]: https://github.com/github/advisory-database/blob/main/LICENSE.md "GitHub Advisory Database CC BY 4.0 license text"
