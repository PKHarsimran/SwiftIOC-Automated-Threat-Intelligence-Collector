# SwiftIOC

**Browse threat intelligence with sources, dates, and evidence attached.**

SwiftIOC is an open-source Python collector and static web dashboard. It gathers indicators of compromise (IOCs) and vulnerability reports from configured sources, normalizes them, publishes downloadable feeds, and presents the evidence in a read-only intelligence site. You can [use the live dashboard](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/) without installing anything or creating an account.

An **IOC** is a value to look for in telemetry, such as an IP address, domain, URL, or file hash. A **CVE** identifies a vulnerability in software. A CVE is not automatically an IOC, and neither kind of record proves that your environment is compromised.

[![CI](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/actions/workflows/ci.yml)
[![Collection](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/actions/workflows/collect.yml/badge.svg?branch=main)](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/actions/workflows/collect.yml)
[![CodeQL](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/actions/workflows/codeql.yml)
[![License](https://img.shields.io/github/license/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector)](LICENSE)
[![Retained snapshot and collection time](https://img.shields.io/endpoint?url=https%3A%2F%2Fharsim.ca%2FSwiftIOC-Automated-Threat-Intelligence-Collector%2Fbadge.json&label=Snapshot&cacheSeconds=3600)](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/diagnostics/run.json)

Badges can be cached; the linked diagnostics give the actual collection time and source status. Counts describe the **retained snapshot**, not a complete upstream catalog.

## Choose your starting point

| I want to… | Start here |
| --- | --- |
| Check an IP, domain, URL, or hash | [IOC lookup](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/#ioc-lookup) to read sources, observation dates, and reported group associations. |
| Review exploited vulnerabilities | [CVE intelligence](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/#vulnerabilities) to read exploitation evidence, severity, remediation, and group associations. |
| Research ransomware-group reporting | [Groups](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/groups.html) for reported IOCs, CVEs, techniques, history, and evidence maps. |
| Use data in another tool | [Feed map](#published-files) and [integration guide](integrations/README.md). |
| Run or change the collector | [Local setup](#run-it-locally) and the [wiki installation guide](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Installation). |

New to the project? Read the wiki's [How it works](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/How-It-Works) for a record-by-record walkthrough, or use the [wiki home](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki) to choose an analyst, maintainer, or developer path.

## How the pieces fit

```mermaid
flowchart LR
  A[Configured public feeds] --> B[Python collection and normalization]
  B --> C[Quality checks, scoring, and retention]
  C --> D[Published static files]
  D --> E[Browser dashboard]
  D --> F[Your SIEM or other tools]
  G[Optional permitted ransomware.live PRO data] --> H[Cached group/context sidecars]
  H --> E
```

1. **Collect.** YAML configuration selects feeds and parsers. The collector fetches them, records source failures, normalizes values, filters configured false positives, and merges identical `(type, indicator)` records while retaining provenance.
2. **Decide what to publish.** Quality gates can reject a bad collection without replacing the previous feed. With `--persist-feed`, prior records can carry forward, age, and be rescored. Score and retention settings bound the published set.
3. **Write files.** The collector produces separate observable and CVE collections, compatibility feeds, a one-run change feed, detection drafts, and diagnostics. GitHub Actions normally collects every four hours and deploys the resulting `public/` tree. A schedule is not a freshness guarantee; check [run diagnostics](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/diagnostics/summary.html).
4. **Browse the intelligence.** The static site reads published files. The latest intelligence summary appears automatically; lookup, filters, CVE details, group pages, and graphs are available directly. Browsing requires no account, personal setup, file imports, or upstream API calls.

The same CVE may contain separate CISA KEV and NVD reports. Different CVE IDs remain different records even when they name the same product. Publisher-group counts and scores help order review; they are **not** proof of independent corroboration, attack attribution, or compromise. Shipped aliases from one publisher count once, and aggregate/context lists add no corroboration bonus.

## What the site shows

| Area | Information available |
| --- | --- |
| **Latest intelligence** | Automatic summaries of retained known exploited CVEs and group associations. Expand the ransomware reporting sample for sector, country, group and daily breakdowns, with explicit sample coverage. |
| **Group directory** | Browse groups by partial name, CVE, product, or technique. Filter by available evidence and open matching records directly. |
| **IOC feed and lookup** | Raw or defanged values, source evidence, relevance scores, observation dates, exact archive matches, and group links. |
| **Vulnerabilities** | CISA exploitation evidence, NVD severity, official CVE details, EPSS forecasts, remediation text, and group-linked CVE filters. |
| **Groups and graphs** | Reported IOC/CVE/ATT&CK associations, collection coverage, evidence timelines, and interactive relationship maps. |
| **Downloads** | Published feed formats, filtered evidence exports, and integration reference material. |

All information is available without completing tasks or supplying files. Filters change what you see; they do not alter the published intelligence. A match or group association does not prove local compromise or current exploitation by a named actor.

## Run it locally

You need Git and **Python 3.10+**. Browsing the [hosted site](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/) needs neither. These commands collect your own snapshot and then serve the existing frontend over HTTP.

### macOS or Linux

```bash
git clone https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector.git
cd SwiftIOC-Automated-Threat-Intelligence-Collector
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
cp sources.example.yml sources.yml
python -m swiftioc --self-test
python -m swiftioc --sources sources.yml --out-dir public --persist-feed --max-age-days 30 --max-store 10000
python -m http.server 8765 --directory public
```

### Windows PowerShell

```powershell
git clone https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector.git
Set-Location SwiftIOC-Automated-Threat-Intelligence-Collector
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
Copy-Item sources.example.yml sources.yml
.\.venv\Scripts\python.exe -m swiftioc --self-test
.\.venv\Scripts\python.exe -m swiftioc --sources sources.yml --out-dir public --persist-feed --max-age-days 30 --max-store 10000
.\.venv\Scripts\python.exe -m http.server 8765 --directory public
```

Open [http://localhost:8765](http://localhost:8765). The collection step makes network requests and can take time; the self-test does not. Generated `public/collections/` files may be absent from a fresh clone until collection runs. Do not open `index.html` directly as a local file. Read `public/diagnostics/REPORT.md` and `public/diagnostics/run.json` if data is missing. For Docker, fork deployment, and detailed recovery steps, use [Installation](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Installation) and [Operations](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Operations-and-Troubleshooting).

## Published files

The paths below are relative to `public/` locally or the [published site](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/). The compact dashboard preview is **not** the full retained feed.

| Path | Use |
| --- | --- |
| [`collections/observables.jsonl`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/collections/observables.jsonl) | Non-CVE values for telemetry matching. |
| [`collections/vulnerabilities.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/collections/vulnerabilities.json) | One retained record per CVE, with separate provider reports. |
| [`iocs/latest.jsonl`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/iocs/latest.jsonl) | Full retained compatibility snapshot, including CVEs. CSV/TSV/JSON variants are also written. |
| [`iocs/delta.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/iocs/delta.json) | Changes against the last validated snapshot; one collection interval, not a permanent event queue. |
| [`iocs/high_confidence.jsonl`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/iocs/high_confidence.jsonl) | Score-threshold or multi-source subset for review, not automatic blocking. |
| [`group_evidence.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/group_evidence.json) / [`ransomware_context.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/ransomware_context.json) | Derived group associations and aggregate context when permitted PRO enrichment is configured. |
| [`cve_signals.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/cve_signals.json) | Cached daily FIRST EPSS lookup for retained/group CVEs and bounded official CVE/CISA SSVC details for group-linked CVEs. No PRO calls. |
| [`attack_guidance.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/attack_guidance.json) | Bounded MITRE ATT&CK technique-to-detection-strategy and analytic references, refreshed at most weekly. No PRO calls. |
| `detections/`, `misp/`, `iocs/stix2.json`, `feed.xml` | Draft detections and interoperability outputs; validate before deployment. |
| [`diagnostics/run.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/diagnostics/run.json) / `diagnostics/collection-attempt.json` | Published run and latest quality-check attempt; compare timestamps and status. |

Start with a full snapshot, then consume Delta only while its previous-generation checkpoint matches yours. If you miss an interval, reconcile with the full snapshot. `removed_from_feed` means absent from SwiftIOC's retained set, **not** benign. See [SPL and integrations](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/SPL-and-Integrations), [Detection packs](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Detection-Packs), and the [complete output map](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Reference-and-Glossary).

The scheduled URLhaus, MalwareBazaar, and ThreatFox collections require a free abuse.ch Auth-Key in the repository secret `ABUSECH_AUTH_KEY` (or the same environment variable for local runs). Obtain it from the [abuse.ch Authentication Portal](https://auth.abuse.ch/). This is separate from `RANSOMWARE_LIVE_API_KEY`. The two CSV exports use authenticated URLs, so the collector redacts those URLs from diagnostics and errors; never paste the key into YAML, logs, or browser code. If this secret is absent, the scheduled collector stops before fetching feeds and preserves the last published snapshot.

## Optional ransomware.live enrichment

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
- Provider terms and attribution still apply. See [Security and privacy](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Security-and-Privacy) and [SECURITY.md](SECURITY.md).

## Documentation and development

The [wiki](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki) is the detailed handbook: [How it works](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/How-It-Works), [Analyst workflow](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Analyst-Workflow), [CVE and exposure](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/CVE-and-Exposure), [Ransomware intelligence](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Ransomware-Intelligence), [Operations](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Operations-and-Troubleshooting), and the [CLI/glossary](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Reference-and-Glossary). Reviewable wiki source copies live in [`docs/wiki/`](docs/wiki/); the GitHub wiki is a separate repository and must also be published when those files change.

The Python code is in [`swiftioc/`](swiftioc/), the static site and generated files are in [`public/`](public/), and offline tests are in [`tests/`](tests/). Run `python -m swiftioc --help` for current CLI flags. To check a development environment:

```bash
python -m pip install -r requirements-dev.txt
python -m swiftioc --self-test
python -m pytest -q
node --test public/assets/dashboard-core.test.js public/assets/group-intel-core.test.js public/assets/group-intel-loader.test.js public/assets/snapshot-loader.test.js public/assets/activity-core.test.js
```

Browser tests use Playwright with synthetic snapshots; see [Development and testing](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Development-and-Testing). Read [CONTRIBUTING.md](CONTRIBUTING.md) before contributing. SwiftIOC is MIT-licensed; upstream feed rights remain with their providers.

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
