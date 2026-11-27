# dbu.gs trending endpoint (dbu-gs)

Verified 2026-11-27. **Recommendation: do not integrate pending validation and written permission.** The exact route is reachable without credentials and returns JSON, but it has no discoverable API contract, and the publisher’s Terms of Use prohibit technical collection and reuse absent express authorization. Public reachability is not a reuse license.

## Findings

- **Endpoint and format.** `GET https://dbu.gs/v1/trending` returned HTTP 200 with `Content-Type: application/json` and a declared `Content-Length: 772968` bytes in a read-only unauthenticated request. The response begins as a JSON object with `count` and `rows`; the live response showed `count: 30`. Row examples contain nested `twitter_timeline` activity (date-keyed tweet/audience/retweet metrics and recent posts) and `vulnerability` information. This is observed response shape, not a published schema or compatibility guarantee. [1]
- **Authentication.** No key or login was required for the tested GET. No official API documentation was found to establish whether this is intended as a supported public API, whether other routes require authentication, or whether access may change. [1] [2]
- **Quota/rate limits.** **Not specified** in the endpoint response or the official pages reviewed. Do not infer unlimited or unrestricted access from an unauthenticated request. [1] [2] [3]
- **License and reuse terms.** The official Terms of Use prohibit using technical means to collect/process website information and restrict reproducing, publishing, distributing, creating derivatives from, or commercially using website content unless otherwise expressly provided/authorized. They state materials may only be used with the Company’s express written consent; third-party content can have additional restrictions. Thus, the “open and free access” language on About does not establish an open-data license or override the ToU for bulk collection/redistribution. Obtain written permission and clarify downstream redistribution, attribution, third-party data, and caching rights before integrating. [2] [3]
- **Update cadence.** About claims “Daily updates” for the service’s aggregated vulnerability data. This is a publisher statement, not a documented endpoint-specific refresh SLA; no schedule, delay guarantee, change feed, or historical snapshot policy was found. [2]
- **Offline import.** A local snapshot is technically plausible because the endpoint returns a finite JSON response of roughly 773 KB, with 30 trend rows in the observed result. However, no documented pagination, schema versioning, incremental cursor, bulk archive, or checksum was found. A direct raw body read in this verification received fewer bytes than the server-declared length and failed with an incomplete-read error, while the web extraction showed JSON content. This could be transient or client-specific, but full-body reliability needs validation with retry, length/JSON integrity checks, and atomic snapshot replacement. More importantly, the ToU presently makes automated harvesting/reuse a legal-policy blocker absent express consent. [1] [3]

## Unknowns / caveats

No API reference, formal schema, published quota, authentication policy, bulk download facility, endpoint-specific update guarantee, open license, or redistribution permission was located. The service About page advertises API access for teams as “Forever free” under “What’s coming next,” but supplies no terms, quota, or documentation; that is not evidence of unlimited access or a permission to scrape the current route. [2]

## References

[1]: https://dbu.gs/v1/trending "dbu.gs trending endpoint"
[2]: https://dbu.gs/about "dbugs About"
[3]: https://dbu.gs/documents/TermsOfUse.pdf "dbugs Terms of Use"
