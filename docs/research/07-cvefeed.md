# CVEfeed high-severity RSS

**Stable ID:** `cvefeed`
**Verified:** 2026-11-27
**Recommendation:** **Do not integrate pending validation** of reuse/redistribution rights. If permission is confirmed, consider it only as a supplementary, best-effort import source—not a complete vulnerability archive.

## Endpoint and access

The requested URL, [https://cvefeed.io/rssfeed/severity/high.xml](https://cvefeed.io/rssfeed/severity/high.xml), was reachable without credentials on the verification date and returned HTTP 200 with `Content-Type: application/rss+xml; charset=utf-8`. Direct inspection found an RSS 2.0 document containing 25 `<item>` elements. Items expose title, link, HTML-formatted description, `pubDate`, and a `guid` whose value is the CVE detail URL. A CVE identifier is present in the title and description, so an importer can key records on the CVE ID rather than relying on URL changes. The feed identifies itself as “Latest High/Critical Vulnerabilitiy Feed”; despite the supplied `high.xml` path, it includes both high and critical entries. [1]

CVEfeed's official RSS documentation says RSS and Atom feeds are public and require no account or login. The publisher's RSS landing page independently lists the high-and-critical RSS/Atom feed. This is an unauthenticated feed endpoint, not the same as the separate REST API. [2] [3] The API docs say most API calls require a bearer token; public API endpoint quotas listed there do not document or establish a quota for RSS. [4]

## Limits and freshness

CVEfeed's RSS documentation and landing page state that the high/critical feed contains the latest 25 items and is updated every 15 minutes. [2] [3] The fetched response on 2026-11-27 had 25 items and `lastBuildDate` of `Fri, 27 Nov 2026 10:17:30 +0000`, consistent with the observed newest item's publication time. The same response advertised `Cache-Control: max-age=14400` (four hours) and was served with `Age: 1266`; therefore a client or intermediary may see older content despite the stated 15-minute publisher update cadence. This is observed HTTP behavior, not a guaranteed cache policy or freshness SLA. [1]

**Published RSS quota/rate limit:** not specified in the RSS page or RSS documentation. “Free” and “public” describe access, not unlimited requests. The publisher's API docs specify tiered API quotas and anonymous IP limits for listed API endpoint groups, but those apply to the API, not this RSS URL. [2] [4]

## Reuse and licensing

The official RSS guide describes feeds as free and public to subscribe to, but does not state an open-data license or grant permission to retain, republish, redistribute, or embed feed contents in another product. [2] CVEfeed's Terms of Service grant customers a limited, non-exclusive, non-transferable right to use the Service during an active subscription for internal business purposes and prohibit sharing/reselling access and using the Service to build a competing product. They do not specifically explain whether public RSS subscriptions or locally stored feed entries are governed differently, nor do they expressly grant redistribution rights for vulnerability content. [5] No data-download or feed-specific license granting reuse was located in the official sources reviewed. Treat the permission boundary as unresolved; obtain written clarification or other legal validation before integrating if the tool will distribute imported records or offer them to users. This is a source review, not legal advice.

## Offline import assessment

A technically robust *best-effort* importer is feasible: make unauthenticated HTTPS GET requests, parse RSS 2.0 XML, validate required fields, normalize CVE IDs, deduplicate by CVE ID, and persist the response/records locally. The current response size (31,846 bytes) and stable CVE-key availability are modest and practical for an offline-first local database. [1]

It is not robust as a sole or archival feed. The publisher exposes only the latest 25 high/critical items; if an importer is offline long enough for more than 25 qualifying items to appear, older entries can roll out before collection. The four-hour HTTP cache lifetime observed at verification also weakens the nominal 15-minute update expectation. The publisher does not document RSS-specific request limits, delivery guarantees, retention, backfill, or a freshness SLA. Use conditional requests only if validators are provided; preserve last successful snapshot and ingestion time, handle stale responses, and do not claim complete coverage based on this feed. [1] [2] [3]

## References

[1]: https://cvefeed.io/rssfeed/severity/high.xml "CVEfeed high and critical severity RSS endpoint"
[2]: https://docs.cvefeed.io/integrations/rss-feeds/ "CVEfeed RSS Feeds documentation"
[3]: https://cvefeed.io/rssfeed/ "CVEfeed RSS Feed page"
[4]: https://docs.cvefeed.io/api/ "CVEfeed API Overview"
[5]: https://cvefeed.io/terms-of-service/ "CVEfeed Terms of Service"
