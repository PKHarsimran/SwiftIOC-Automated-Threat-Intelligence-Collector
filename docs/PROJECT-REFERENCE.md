# Collection and evidence reference

This reference contains operational and evidence details for [SwiftIOC](../README.md). For setup and a quick overview, start with the README.

## Published snapshots and provider enrichment

The dashboard pins its data to the generation in `snapshot.json`. Each immutable generation contains a SHA-256 manifest, its own feeds and enrichment files, and signatures created before deployment. The freshness strip shows the core-feed date separately from the provider evidence date; use **Load latest publication** to move the tab to a newer generation. Three recent generations are retained when the publication cache is available.

The retained feed reserves 20% of its capacity for strong candidates across indicator types/reporting publishers while preserving recently checked KEV records. Eligible observations outside the cap are searchable in `iocs/archive.jsonl.gz`; the archive is generated for the current collection, not a permanent historical catalog. The evidence distribution distinguishes KEV, multiple reports, a single report, vulnerability metadata, and context; numeric relevance is not severity or local exposure. NVD-only CVEs are excluded from the review export. The scheduled NVD collector requires complete pagination and supports an optional `NVD_API_KEY` secret.

The core collector and site work without a PRO key. If you have permission to use and publish derived ransomware.live data, store the key in the repository secret `RANSOMWARE_LIVE_API_KEY`; never place it in source files or browser code. The collector caches provider responses for at least 24 hours, rechecks SwiftIOC membership between provider refreshes, and publishes only normalized associations and aggregate context. Browser views use those static sidecars and make **zero PRO API calls**. The group collector also has a hard cap on groups to prevent an unexpectedly large request burst.

Provider failures are recorded in `diagnostics/ransomware-provider.json`. Both collectors share persistent cooldowns, respect `Retry-After`, and keep the last successful evidence. A 429 is reported as rate limiting; it does not establish that the monthly allowance is exhausted. A configurable local limit (`RANSOMWARE_MONTHLY_CALL_LIMIT`, default 25,000 measured attempts/month) provides an additional guard below the account allowance. Counters start when this receipt is first deployed and do not replace the provider's quota figures. Completed group requests are checkpointed privately for 24 hours so interrupted refreshes can resume without repeating them. Provider-confirmation dates advance only after a complete refresh; local feed checks have separate dates.

Provider associations are research leads. Unmatched provider IOCs are labeled **research candidates**, not silently added to scores or blocklists. See [Ransomware intelligence](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Ransomware-Intelligence) for data flow, call-budget behavior, UI meanings, and limitations.

The Groups page distinguishes exact feed overlap, records collected outside the top-feed cutoff, and missing collection evidence. CVE details show reported associations alongside separate CISA/NVD evidence and observation receipts. Group CVE views include readable vulnerability titles and separate CISA/NVD evidence. “Reporting publishers” identifies feed providers, while ransomware groups remain labeled as reported associations. Technique views include ATT&CK names, tactics, platform context, and reference material. Official CVE details retain their own retrieval dates when refreshed data is unavailable. The separate EPSS, CVE, and ATT&CK sidecars use public sources and consume **zero ransomware.live PRO calls**.

## Trust and project boundaries

Ransomware.live requests are paced at 1.2 seconds between request starts by default, in addition to the daily cache and monthly guard. Increase `RANSOMWARE_REQUEST_INTERVAL` if the provider enforces a lower burst rate. After a key/configuration repair, the manual Collect input **reset_local_provider_backoff** clears locally imposed backoff while preserving a recorded provider `Retry-After`. Normal scheduled runs leave cooldowns intact.

- A high score ranks review relevance, not a probability of maliciousness. Multiple source IDs may come from one provider; graph aliases do not change the score.
- CISA KEV is evidence of known exploitation, not evidence that your asset is exposed. NVD applicability data can be incomplete or conditional.
- A missing record, empty search, or removed Delta event does not prove safety. The retained feed is bounded by lookback, filtering, decay, and capacity.
- Detection files and SPL are drafts. Validate mappings, syntax, false positives, cost, and local policy before use.
- Provider terms and attribution still apply. See [Security and privacy](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Security-and-Privacy) and [SECURITY.md](../SECURITY.md).

## Operations and evidence

For setup, tests, contribution guidelines, and the documentation index, see the [README](../README.md).

### Publish a frontend-only change

Run **Publish site without collecting** from GitHub Actions on `main` when only the homepage, group page, or assets change. It downloads the latest successful collection artifact, verifies its snapshot and signature, overlays the current site files, then deploys without querying feed providers. Artifacts expire after three days: if the latest one is unavailable, run **Collect – SwiftIOC** first. This workflow does not apply changes to collection logic or generated data; those require a fresh collection. Check the workflow's run summary for the collection run it reused. Only deploy frontend changes compatible with that snapshot's data schema.

Collection runs include a **Correlation lookup usage** summary with attempted requests and due-at-start counts. Ransomware.live provider health is reported separately, and the Actions step list shows execution time. These are local measurements, not authoritative provider quota balances.

### IOC evidence correlations

The collector publishes these metadata exports under `collections/`.

- `source-observations.json` preserves retained public IOC reports before cross-feed merging, including source, reference, context, tags, and available same-file hashes. Parser timestamps retain the underlying feed's semantics.
- `ioc-correlations.json` contains a hash audit, URLhaus URL-to-file observations, per-URL check receipts (including checks with no results), delayed group matches, RIPEstat routing observations, and lookup coverage. Exact hashes and provider-backed aliases are distinguished. Ambiguous aliases are excluded.
- `host-relationships.json` indexes exact URL hostnames across retained and eligible archive records, with feed membership, source names, last collected or reported dates, per-host caps, and truncation metadata. It does not establish common ownership.
- `indicator-warnings.json` matches retained IPs against selected MISP shared-infrastructure lists. Matches warn about potential collateral effects; they do not prove an address is benign. Each list includes its check date and current or stale status.

Source history distinguishes feeds collected in this run from earlier receipts; an unavailable or incomplete source has unknown current status. Dates may be source-reported or collector timestamps, depending on the adapter. A feed removal means only that a record left the retained set. When the current eligible archive still contains it, the change view says so. Neither a score nor multiple publishers proves independent observations.

The advisory collector checks the latest reviewed GitHub advisories and at most 12 targeted CVEs per run, with a 45-second targeted batch limit and seven-day positive and negative caching. Half the batch is reserved for group-linked CVEs when available; remaining slots rotate through other CVEs. Group-linked EPSS history accumulates from daily downloads, up to 30 score dates, with model changes kept explicit. No additional EPSS requests are made for history.

The job uses the existing ransomware.live snapshot. Each collection makes at most 12 MalwareBazaar hash lookups, 24 URLhaus metadata requests, and 12 RIPEstat requests. Up to one third of the URLhaus batch is reserved for group-related URL priorities when available. Remaining capacity is split between retained and eligible archived URLs, with unused capacity reused. The total request limit is unchanged. Successful responses, including empty results, are cached for seven days. A provider error stops that provider's batch and is reported in coverage. Historical feed sightings, aliases, and lookup results are retained for up to 90 days in the workflow cache. A cold cache resets historical coverage. A routing prefix describes the network at lookup time and a returned payload hash describes observed content. Neither establishes ransomware attribution.

### Following connections

**Files reported at multiple URLs** groups checked URLhaus observations by SHA-256. Indicator lookup also shows a bounded exact-host list spanning the retained feed and the current eligible archive. Each entry identifies its source and scope. URL-to-file, same-file hash aliases, and ransomware-group reports are separate evidence steps; they do not establish that a group operated a URL. Shared hosts or files do not prove common ownership.

CVE evidence timelines include up to five saved EPSS forecasts alongside NVD, CISA and group-reporting dates. Separately reported group techniques link to MITRE ATT&CK context and do not imply those techniques were used through the CVE. No extra ransomware.live calls are made for these browser views.
