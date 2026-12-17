> **Local reference only.** This page describes the earlier full dashboard or optional integrations. The [public site](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/) now publishes only CISA KEV statistics. Historical deployment, credential and feed instructions are retired. Check [current permissions and operations](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/blob/main/PUBLICATION.md) before enabling any source.

# Ransomware intelligence: what is reported, not what is proven

SwiftIOC can add **optional** ransomware.live PRO context when the project has permission to use and publish derived data. The core IOC/CVE collector does not require this key. The provider's group associations are kept separate from CISA exploitation evidence, NVD product applicability, and SwiftIOC's own retained feed.

## The data path and API budget

```mermaid
flowchart LR
  A[Permitted PRO API] --> B[Collector-side 24-hour cache]
  B --> C[group_evidence.json]
  B --> D[ransomware_context.json]
  E[Latest SwiftIOC feed] --> F[Exact-match membership check]
  F --> C
  C --> G[Groups, CVE details, Latest intelligence]
  D --> G
```

Set `RANSOMWARE_LIVE_API_KEY` as a GitHub Actions repository secret or a local environment variable. Never put its value in committed YAML, a frontend file, a URL, or a wiki page. Confirm the provider permission covers publication of the derived sidecars and keep source attribution.

Group CVE tables and map inspectors show exact-ID vulnerability titles, vendor/product context, CISA KEV evidence, and NVD severity when those reports are present. Group-only records remain visible when descriptions are unavailable. CVEs with retained KEV evidence appear first, with recent catalog additions ahead of older ones. Context never changes the reported group association or feed-match status. Optional descriptions load independently, so a slow sidecar cannot block the group explorer.

Technique tables can be searched by ID, name, or tactic. Expand technique context for a bounded MITRE description, platforms, and detection-strategy references; the same information appears in the map inspector. ATT&CK describes the technique and does not independently corroborate a group association.

The group collector reads group profiles and IOC collections, normalizes IOC/CVE/ATT&CK values, and writes `group_evidence.json`. It first checks `/groups` and the IOC-group index so it can skip IOC endpoints for groups without a collection. It refuses an empty or unexpectedly large group listing; the hard cap is 500 groups and no more than 1,002 requests in one full group refresh. The separate context collector reads seven documented PRO endpoints and publishes **aggregate counts and availability**, not raw responses, in `ransomware_context.json`.

Both sidecars have a 24-hour provider refresh interval. A scheduled four-hour collection inside that window reuses the provider snapshot with **zero PRO calls** for that sidecar; group membership against SwiftIOC's latest feed can still be rechecked. A full refresh uses calls, so do not use `--force-refresh` routinely. If the key is absent or an API call fails, the core feed still runs and the previous good sidecar is retained when available. Check the collection log and sidecar `generated_at` instead of assuming the browser view is live provider data.

The browser fetches only published JSON. Searching, filtering, graphing, and reading reporting breakdowns make **no PRO API calls**. This is why adding more browser views does not consume the provider quota.

Under **Latest intelligence**, expand **Explore the reporting sample** to compare sectors, countries, and reported groups, or read the daily report counts. Country codes are expanded to readable names where supported. Category bars show a share of the complete sample; daily bars scale to the largest displayed day. Each view states its coverage. These are independent aggregates: choosing a sector does not filter countries or groups, and no cross-category relationship is inferred. Group links appear only when the same name exists in the evidence explorer. The latest day can be incomplete, missing dates are not filled with zeroes, and this bounded sample cannot establish a global trend or prevalence.

Both collectors share the persistent cooldown and local attempt budget in `diagnostics/ransomware-provider.json`. A 429 retains the last good evidence, records rate limiting, and delays subsequent requests across both components; `Retry-After` can extend that pause. The default local cap is 25,000 measured attempts/month, configurable with `RANSOMWARE_MONTHLY_CALL_LIMIT`; the counter begins at first deployment and is not the provider's billing total. Completed group responses are checkpointed for 24 hours in the private Actions cache, avoiding repeated requests after an interrupted refresh. The freshness strip exposes stale evidence even when core collection succeeds.

Receipts separate `provider_confirmed_at` from `last_match_checked_at`. Cached membership checks update only local-check dates. Legacy dates inflated by those checks are bounded by the retained provider snapshot. Read evidence directly in the browser; no local decision, task completion, or upload is required.

The Groups page lists reported IOCs with their exact collection status: retained in the top feed, collected outside the top-feed cutoff, not collected, or not checked in an older snapshot. Missing IOC collections are labeled as unknown coverage. Evidence receipts remain readable directly; no decision or task completion is required.

Separate public-source sidecars add CVE signals and detection guidance: `cve_signals.json` uses FIRST's daily EPSS CSV and bounded official CVE lookups; `attack_guidance.json` uses MITRE ATT&CK STIX at most weekly to connect group-level techniques with published detection strategies, analytics, platforms, and log-source examples. Neither sidecar calls ransomware.live. These sources describe different claims and should not be treated as independent confirmation of a named-group association.

## Interpret a group association

Requests start at most once every 1.2 seconds by default to avoid minute-level burst limits; `RANSOMWARE_REQUEST_INTERVAL` can increase that spacing. For deliberate recovery after a configuration/key change, manual Collect runs can reset local backoff with `reset_local_provider_backoff`; a recorded provider retry time is still enforced.

| Label or field | Meaning | What it cannot establish |
| --- | --- | --- |
| **Reported group** | The provider associates a group with a CVE, IOC, or group-level technique. | That the group is using it now, that your organization is targeted, or that two groups collaborate. |
| **In SwiftIOC** | An exact type/value match exists in SwiftIOC's retained feed. | Independent corroboration; the two datasets may share upstream reporting. |
| **Research candidate** | Provider evidence has no exact retained-feed match. | That the record is malicious enough for scoring or blocking. It is not auto-promoted. |
| **First observed locally / last local check** | When SwiftIOC first recorded or last checked an association. | The date of exploitation or an incident. |
| **ATT&CK technique** | Reported group-level behavior. | That every IOC linked to the group demonstrates that technique. |

For CVEs, CISA KEV says exploitation is known in general; ransomware.live supplies a **named-group association**; NVD supplies severity/applicability data. Those are different claims. The CVE detail drawer keeps them separate, and multiple reports about a CVE do not by themselves confirm a named-group claim.

## Choose the right page

The **Groups → Overview** directory browses every published group, six at a time. Search a partial group name, CVE ID, product/vendor, or ATT&CK technique name/ID. A matching evidence link explains the result and opens that record in its group's view. Structured CVE and technique IDs use exact matches. Filter by available CVEs, IOCs, techniques, or reported CVEs that also have retained CISA KEV evidence; the KEV filter becomes available after vulnerability context loads. Sort alphabetically or by record counts. Counts describe published coverage, not group activity or risk. Empty groups and unavailable IOC collections remain labeled, and **All groups** returns to the directory. These controls only read published files and use no PRO API calls.

| Question | Page and action |
| --- | --- |
| “What has this group been reported with?” | [Groups](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/groups.html): choose a group, then inspect CVEs, IOCs, techniques, receipts, and the evidence map. |
| “Did a reported CVE also appear in the retained vulnerability collection?” | Follow **Review CVE** to the [CVE intelligence](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/#vulnerabilities) and compare provider reports. |
| “What changed since SwiftIOC last checked?” | Groups → **Changes**. A baseline on first collection avoids calling every old association new. Removals mean absent from the snapshot, not safe. |

### Read the group evidence map

In **Groups → Evidence map**, choose CVEs, IOCs, or ATT&CK techniques. The map draws direct reported group-to-record links, with distinct styling for exact SwiftIOC feed matches and research candidates; techniques are labeled as group-level behavior rather than feed candidates. The summary cards show how much of the snapshot is mapped, exact feed matches or other mapped groups, and either shared records or direct technique links. Click a record for a structured evidence card with local tracking dates and mapped groups, or click a group to pivot. Selected CVEs may also show a short product/description excerpt from the separately published official CVE signal file. That context does not validate the named-group report or determine whether your assets are affected. Switch between evidence lanes and a constellation, drag to pan or untangle nodes, and use the zoom/fit controls. On small screens the map opens near the selected record; pan to explore the rest.

The view intentionally shows at most 12 records and 10 other groups at once. Its status line gives the full totals; search can bring a specific record outside the initial sample into the map. Dense maps show focus-group and selected-record links by default; hover a node to trace its links or turn on **All links**. **Export map data** writes all direct links among the currently displayed nodes, even if some lines are visually hidden to reduce clutter, with snapshot and scope labels. The expandable connection list supports reading the same displayed evidence without the canvas. Visual distance, shared records, and line crossings are not scores or evidence that groups collaborate. The graph is rendered locally from the published snapshot, so interacting with it uses no additional PRO calls.

The Latest intelligence reporting summary is an **aggregate reporting sample**, not a prevalence estimate or forecast. `ransomware_context.json` does not publish victim names, victim domains, screenshots, press records, ransom notes, negotiation chats, or raw API responses. Sector counts describe the reporting sample, not product applicability or future targeting.

## What stays private

The site reads published group/context files. Readers do not submit files, decisions, or telemetry. Browsing and filtering cost zero PRO calls. Optional filtered downloads contain public evidence and source dates.

Next: [How SwiftIOC works](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/How-It-Works), [CVE intelligence](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/CVE-and-Exposure), [Security and privacy](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Security-and-Privacy), and [Operations](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Operations-and-Troubleshooting).
