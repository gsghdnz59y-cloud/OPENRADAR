# RIPE NCC delegated statistics for Iraq allocations

**Verified 2026-11-28.** This note covers only the RIPE NCC delegated-statistics source used for Iraq allocation records. It does not authorize collection or redistribution of the RIPE Database, contact information, or a full regional dataset.

## Source and coverage

RIPE NCC's country-code page maps Iraq (`IQ`, `IRQ`) to the RIPE NCC service region.[1] The machine-readable source is the official `delegated-ripencc-extended-latest` file, available over HTTPS at `https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest`; the exchange standard documents the common `/stats/<registry>/` location and gives the equivalent RIPE path.[2][3] The source should be filtered to records with `registry=ripencc` and `cc=IQ`, not supplemented or replaced by APNIC-issued rows.

The exchange standard says each RIR produces a current-state snapshot daily, with records current through 23:59:59 local time and files lodged within three local business days; the `-latest` path is specifically intended for automatic retrieval. A detached `.md5` file is published with the snapshot.[2] On 2026-11-28, the official HTTPS endpoint reported `Last-Modified: Fri, 27 Nov 2026 23:11:53 GMT` and `Content-Length: 18147168`; these are observed response headers, not a guaranteed service level. The standard describes IPv4 rows as start address plus address count and IPv6 rows as prefix plus prefix length. The extended format adds an opaque holder identifier that is unique only within one file series and is explicitly not guaranteed stable between versions.[2] It must not be used as a permanent organization ID.

The `cc` field denotes the country where the resource holder is legally based; the standard says it is not necessarily where addresses are used and is not a reliable IP-geolocation signal.[2] The RIPE directory README also cautions that registration country is not an authoritative statement of current use.[4] Accordingly, OPENRADAR can label IQ as the registered-holder country, but must not represent an allocated address as located in Iraq, routed, reachable, or an active host. The exchange standard calls the snapshot a state summary with no transactional history and says records in successive files may overlap during transfers.[2]

## Terms and operational limits

The exchange standard says the files are publicly visible and need no access control. RIPE NCC's statistics README says `.md5` files contain the checksum of the original uncompressed file; the referenced statistics README does not state an explicit open-data license, reuse grant, request quota, or availability SLA.[2][3] Therefore, this implementation should retain the source URL, snapshot version/time, and checksum locally; fetch only the official source using conservative conditional requests; and not publish or bundle the full snapshot or bulk records to a third party without clarified permission. No numeric download quota was found, so avoid polling more often than daily.

RIPE Database terms are a separate regime. They restrict use of the RIPE Database data and prohibit re-packaging, downloading, compiling, redistribution, or reuse of all or a substantial part absent permission.[5] This milestone does not query the RIPE Database or import its contact-rich object dumps. It uses the official delegated-statistics file and stores only the IQ-filtered allocation snapshot and derived change records.

## Parsing and history rules

The parser must accept the standard header/comments and extended record fields. It must validate the snapshot's declared record count before activation, keep IPv4 inclusive ranges and IPv6 prefixes within address bounds, filter `registry=ripencc` and `cc=IQ`, and reject a truncated or structurally invalid snapshot without replacing the last valid one. The published exchange standard lists `allocated` and `assigned` as statuses, but the verified 2026-11-27 RIPE file also contained `reserved` and `available` rows with blank country/date fields; the parser accepts these only in that observed unassigned form, validates their resource ranges, and never treats them as country-specific allocations. Snapshot rows and metadata should activate atomically. History should compare verified snapshots and report added, removed, and changed allocation records; changes indicate differences between registry snapshots, not proof of real-world asset changes. The holder opaque ID may be retained as an observed per-snapshot value, but its changes must not alone imply an organization identity change.

## References

[1]: https://www.ripe.net/community/internet-governance/internet-technical-community/the-rir-system/list-of-country-codes-and-rirs/ "List of Country Codes and RIRs"
[2]: https://ftp.ripe.net/ripe/stats/RIR-Statistics-Exchange-Format.txt "RIR Statistics Exchange Format"
[3]: https://ftp.ripe.net/ripe/stats/_README-ripe-stats.txt "RIPE NCC Statistics Directory README"
[4]: https://ftp.ripe.net/pub/stats/ripencc/_README "RIPE NCC Statistics README"
[5]: https://docs.db.ripe.net/HTML-Terms-And-Conditions/ "RIPE Database Terms and Conditions"
