# FIRST EPSS (`epss`)

**Verified:** 2026-11-27. **Recommendation:** Integrate as a local/bulk import source, with attribution; do not redistribute the dataset until reuse rights are clarified.

## Findings

FIRST describes EPSS as a daily 0–1 estimate of the probability a published CVE will be exploited in the next 30 days. The official data page says the API is for individual/small-batch lookups, not bulk synchronization; daily CSV or the historical repository is the intended route for a local copy. [1] [2]

**Access, endpoint, format, and authentication.** The stable current-file URL is `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`. FIRST documents it as a redirecting gzip-compressed CSV with `cve`, `epss`, and `percentile` columns. [1] On 2026-11-27, following the redirect returned a gzip file (2,866,690 bytes compressed) containing a leading model/date comment, then the three-column CSV header and rows; this snapshot was dated 2026-11-26. The importer must tolerate the optional `#model_version:...,score_date:...` comment before the header. [1]

The documented lookup endpoint is `https://api.first.org/data/v1/epss`; `https://api.first.org/epss/` is its method reference. EPSS API responses are JSON by default and include a data array with CVE, score, percentile, and date. FIRST API documentation says its API does not support authentication; a live EPSS query on 2026-11-27 returned HTTP-success JSON without credentials. The EPSS API has filtering, historical-date and 30-day time-series query modes, but is explicitly not intended for bulk acquisition. [2] [3]

**Rate limits.** FIRST’s general API documentation publishes a limit of 1,000 requests per minute for public unauthenticated endpoints, and warns abusive behavior may be temporarily blocked. This is a general API policy, not a separate EPSS-specific quota. No separate CSV-download quota or rate limit is documented on the EPSS data page. [3] Do not treat public access as unlimited.

**Reuse and legal terms.** FIRST says scores are published freely, without registration, and requests attribution when EPSS data is used in publications or products. [1] [4] The reviewed FIRST EPSS data/FAQ pages do not name a data license or specify redistribution permissions. The linked official archive’s GitHub repository metadata reported no license (`license: null`) on 2026-11-27. [5] Therefore, free access and an attribution request are documented, but an explicit license/permission to redistribute the scores is not established by these sources. Preserve attribution and obtain clarification before redistributing EPSS data bundled with the tool or its outputs.

**Cadence and offline import.** FIRST says scores are generated daily and are typically published within a minute or two after 13:30 UTC; the current-file snapshot observed on the verification date was dated 2026-11-26, before that day’s expected publication window. [1] The complete historical archive is available through the linked repository back to 2021-04-14. [1] A robust offline import is practical: download the full compressed CSV periodically when online, follow redirects, decompress and parse the CSV (skipping the optional comment line), then retain it locally with its score date/model version for offline lookup. The dataset represents a dated snapshot, so offline operation cannot provide scores newer than the latest successfully imported file. Model-version transitions can produce score shifts, which matters for historical comparisons. [1]

## References

[1]: https://www.first.org/epss/data "FIRST EPSS Get the Data"
[2]: https://api.first.org/epss/ "FIRST EPSS API reference"
[3]: https://api.first.org/ "FIRST API overview and rate limits"
[4]: https://www.first.org/epss/faq "FIRST EPSS FAQ"
[5]: https://github.com/empiricalsec/epss_scores "Empirical Security EPSS score archive"
