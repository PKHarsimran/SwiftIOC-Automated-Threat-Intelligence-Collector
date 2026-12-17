> **Local reference only.** This page describes the earlier full dashboard or optional integrations. The [public site](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/) now publishes only CISA KEV statistics. Historical deployment, credential and feed instructions are retired. Check [current permissions and operations](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/blob/main/PUBLICATION.md) before enabling any source.

# Browse the intelligence

SwiftIOC is a read-only intelligence site. Start with a topic or a value; the evidence is available immediately without setup or file imports.

Indicator lookup sits directly below the homepage introduction. The briefing uses large counts for a quick scan; expand **Evidence & dates** on a card for its source timestamp and interpretation notes. On the vulnerability view, secondary controls live in **Filters & group evidence**, while search, applied filters, and results remain easy to reach.

## Choose a view

| Question | Where to look |
| --- | --- |
| What is in the latest publication? | **Latest intelligence** shows known exploited CVEs, group coverage, and an aggregate ransomware reporting sample. |
| Is an IP, domain, URL, hash, or CVE present? | **Lookup** accepts raw or defanged values and checks retained and eligible archived observations. |
| Which vulnerabilities have exploitation evidence? | **Vulnerabilities → Known exploited** shows CISA KEV records. Open details for descriptions, dates, severity, remediation, and provider references. |
| Which CVEs are linked to reported ransomware groups? | **Group-linked CVEs**, with an optional group filter. Group reporting and known exploitation remain separate claims. |
| What is reported about a group? | **Groups** shows IOCs, CVEs, techniques, observation changes, and an evidence map. |
| How are records connected? | Explore the relationship graph or group evidence map. An edge represents shared reporting, not established attribution. |
| Can I reuse the published information? | Use **Downloads**, copy a value, or export the filtered evidence. |

## Browse the IOC feed

Use **Previous** and **Next** to browse the full set of matches in the compact preview. The range above the table shows your position. Open **Filters & view options** to change the page size, narrow the results, share the current view, or download every matching row as CSV. For an exact check across the wider archive, use **Lookup**.

## Explore IPs, domains and malware

Open **IPs, domains & malware** under Discover. Choose a reported label to see its source, indicator types, latest observations and changes since the previous comparable publication. **Collection view** switches between current records and records that entered or left retention. A removal can reflect feed capacity or expiry.

Open an indicator and expand **Reporting history & related indicators**. Feed receipts show when SwiftIOC retrieved the value during its tracked retention period. Carried-forward rows keep their previous receipt dates. Historical snapshots can supply an earlier first appearance. Domain relationships use exact URL hostnames, and IP relationships use containment in published network ranges. Each match includes the feed source.

## Read a result

1. Check the source and snapshot date.
2. Open the record's details to read the evidence and its limitations.
3. Follow provider references for the underlying report.

Search, filters, card/table layouts, and graph pivots only change the displayed view. They do not submit decisions or modify intelligence. Browsing uses published static files and makes no ransomware.live PRO calls.

## Share a view

Feed filter links, IOC links, and CVE links can open the same information directly. Review a shared URL because it can contain the search value. Downloads contain public evidence from the displayed publication.

See [CVE intelligence](CVE-and-Exposure) for exploitation/severity distinctions and [Ransomware intelligence](Ransomware-Intelligence) for reported group associations.

---
[Wiki home](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki) · [Documentation map](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Reference-and-Glossary)


### Reading collection and warning evidence

**Reporting history & related indicators** separates sources collected in the current run from earlier receipts. Collection dates do not establish when an attack occurred. A source with incomplete coverage has unknown current status. For selected IP addresses, MISP shared-infrastructure warnings show the list and check date; a match does not establish that an address is safe.

Changes to the retained feed can reflect its size limit. When a removed indicator is still in the eligible archive, the change view says so. The archive describes the current collection and is not a permanent record. URLhaus coverage distinguishes a recorded check returning no payloads from a URL that has not been checked.
