# SwiftIOC

**Open-source threat intelligence software and a free public security briefing.**

[Public briefing](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/) · [Ransomware trends](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/groups.html) · [Privacy, terms and corrections](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/policy.html)

## [Search indicators on your device](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/ioc.html)

Check the Zen Morro Scanner List, PhishDestroy primary domains, emth361h honeypot hashes and twelve historical Infoblox and ESET files. Visitors aged 16 or older can opt into Phishunt and TweetFeed separately. Select **Ransomware & malware research** before loading to check recent Cisco Talos and Huntress files alongside nine earlier ransomware studies and three WithSecure Labs reports. Search the **Combined network** by IP, domain, URL, SHA-256, malware or group name. Search uses every loaded report. Above 32 nodes, the graph groups connections by type. Open **Browse all connections** to filter individual entries or select a new center. **Show overview** restores your layer choices. The **Combined network** overview shows one example per available connection type. Toggle types independently, step through sets, or tap a node to expand its neighborhood. Use **Browse one type** or a **Find connections** card to browse exact matches across studies or publishers, repeated mentions, and URLs sharing a host. A file and URL mentioned together can lead to a separate host listing, but this does not establish file delivery. Counts overlap and depend on your source choices. Follow a path from top to bottom on mobile or left to right on desktop. Tap any step to see its evidence. Use Back to return to the same path. Explore the Embargo and RansomHub reports by file hash. A file appearing in research does not identify its operator. Follow exact URL hosts or indicators mentioned together in a public post. SwiftIOC checks historical file digests and rolling feed dates, then searches locally. Reload for newer data. A host match does not mean a particular URL was reported. See [source permissions](PUBLICATION.md).

### Remember optional sources

For hands-free visits, open **Explore reports** or **Edit sources**, select your sources and turn on **Load these reports automatically on the homepage**. This saves your choices for 90 days and starts a local comparison on the first complete load. Subsequent visits show changed discoveries first. Switching sources starts a new comparison. Turn off automatic loading above the globe to keep loading manually, or stop and clear history below it. **Remember choices** alone keeps loading manual. Each age-restricted source needs its own agreement. Avoid saving settings on shared devices.

Only a visible homepage with no section link starts a request automatically. Rapid visits within one minute leave the manual load button available. SwiftIOC never polls in the background. Reports and search terms stay out of storage.

### Discoveries on the globe

Choose **Explore reports → Load reports**. When entries overlap, the globe and graph open on the same finding. Use the arrows or the **Discoveries** menu to switch findings. **Timeline & sources** shows available dates for the displayed entries. **See in graph** opens the whole finding.

- **Shared files and addresses** use exact entries. Overlap is the number of shared entries divided by the number of unique entries across both reports. It measures similarity. It cannot tell you who used a file.
- **Research + recent list** shows an older report alongside a loaded list with the same entry. A snapshot date alone cannot establish ongoing activity.
- **Website connections** group distinct URLs by their exact host. Many unrelated sites can share an address.
- **Products to watch** uses the same on-demand CISA download as the catalog. It groups exact vendor and product names with multiple flaws added in the 30 days ending on the catalog release date. Products listed on more distinct days appear first.

### Follow changes

- **My watchlist** filters the CISA catalog to exact vendor and product pairs. Open a result and choose **Watch product**. Remove it from the watchlist to clear it from this browser.
- **Weekly additions** compares the latest four weeks with the preceding four. Overview and Ransomware use published totals. Products ranks the selected week by number of catalog additions. Recurrence shows products listed in at least two of the eight weeks. Select a product or a numbered square to see matching flaws. Both views use the same in-browser CISA download as search.
- **Groups & malware** matches reviewed advisories and automated ATT&CK references by exact CVE ID in your browser. Mint dots mark matching weeks. Open the source or follow the CVE to the globe. All dates includes older catalog entries. The ransomware view only includes CISA-flagged flaws. An association applies to the cited flaw, never every flaw in the product.
- **First listed** means that exact vendor and product pair first appears in the catalog that week. Returning products can have earlier entries outside the eight displayed weeks. Rows without both names count toward flaws but are excluded from product counts.
- **Unusual rise** flags a rise when the latest count is at least twice the prior seven-week median and exceeds it by at least five. This measures catalog listings. It cannot tell you how many attacks took place.
- **Source health** shows the latest dates and coverage available from each loaded feed. A verified historical file is a fixed reference.
- **Remember connections** saves fingerprints of indicator connections locally. The next complete load with the same choices opens a changed discovery first. Gold rings and New labels show additions since your last check, which can include historical research. Use Next discovery to cycle through changed reports. Changing sources pauses manual comparison. Automatic loading starts a fresh baseline for the new selection. Partial loads are skipped. Use **Clear history** to stop tracking. Comparisons expire after 90 days.
- **30-day report changes** appear in the three existing cards after two complete saved checks. Each card compares its unique entries with the first check in the last 30 UTC calendar days. New entries were absent at the start. Gone counts entries from that first check missing now. Every check counts entries present throughout the saved checks. Returned entries appeared at the start and came back after a gap. Click a card to filter present entries. Only counts are available for missing entries. The first and latest complete checks per day are used. Unchecked days do not count and rotating reports can change the totals.

### Follow a named advisory

**IP map** shows estimated locations for IPv4 addresses listed in loaded reports. The combined IP map shows up to nine reports per set (six on phones) and samples up to four new IPs per report (three on phones), prioritizing shared addresses. Tap a numbered marker to zoom in and inspect each IP’s report links. Nearby pins separate as you zoom. Addresses at the same estimated location stay individually selectable in the list. The tour opens with up to two cluster close-ups per set, prioritizing exact IP matches across reports. **Inspect IPs** pauses the tour and shows the reports for each address. Proximity alone never links an IP to a group. The globe pulls back before advancing to individual highlights. Use the arrows below the globe to revisit a highlight, including across sets. **See links** opens its graph. Tap to pause or use Play to resume. Reduced motion starts paused. Select a report to highlight its connections, tap an IP to center it, or use the count arrow for the full report. Diamonds stand for reports. A shared listing does not locate an operator or establish ownership. [DB-IP City Lite](https://db-ip.com) estimates are rounded and updated monthly under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Only this view requests local map files by first address number. Full addresses stay in your browser.

The globe shows several discoveries together. A caption explains the current match. The tour starts with connections new to this browser since its last complete check. Within each set it favors recent research, cross-publisher matches, shared files and reviewed advisory links. Dates refer to research folders, URL reports or catalog additions. A list refresh alone does not make an entry new. Tour order does not measure risk. In Discoveries, it moves to the next finding every eight seconds and loops through the full list. Click, tap, drag or select a report to pause until you press Play. The tour starts paused if your device requests reduced motion. It favors exact overlaps with the selected page, new findings and distinct sources. The number on screen depends on available evidence and display size. Hover over a line or point for a preview, or tap it to pin the details. Choose another discovery from the menu to bring it to the front. Outside IP map, all positions are illustrative.

In **Discoveries → Advisories & indicators**, choose a report to see the CVEs, malware or actors it names alongside the indicators it lists. Search by CVE in the graph to find a matching report. With optional research enabled, each load checks the current Talos and Huntress indexes. The browser reads CVE IDs from report titles and explicit references from Talos reports. Separate publications are joined only through reviewed links, currently Akira and RansomHub. The graph shows report membership, and cannot tell you which file exploited a flaw. Coverage is sampled and can change as files rotate.

On **Ransomware**, choose a CVE in a named advisory to open that exact report on the globe. If two advisories cite the same flaw, the globe shows both sources. A shared flaw does not establish cooperation between groups. The catalog totals include many flaws outside these sources.

### Relationship graph

Select a study or publisher in the graph and choose **See matches** to inspect all direct matches for the current filters. Load the reports, then choose **Explore an example** or enter an indicator. Select a host or a related item to move through the graph. **Back** restores the previous filter and page. A source node jumps to its local evidence card. The separate original report link opens an external site. The graph uses the reports already in this tab and saves no search history to storage.

## How advisory links update

The daily Pages job runs `scripts/attack_links.py`. It checks the [MITRE ATT&CK® license](https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt) and Enterprise and Mobile STIX data at the same revision. It looks for a named group or malware as the subject of a cited exploitation or malware delivery statement with explicit CVE IDs. This conservative parser can miss links or misinterpret text. **Auto** means machine-matched. **Reviewed** means an individually checked advisory. Both link back to their sources.

**New links** highlight a group or malware name paired with an exact CVE for seven UTC calendar days, starting on the first published check. Gold marks these links on the CVE globe. The date describes when SwiftIOC found the connection, not when an attack occurred. The daily job compares digests of public name and CVE pairs with the last published link-history.json and retains dates across temporary feed outages. It stores no visitor history. **Agency feeds** includes automatic links from [CISA](https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml) and [FBI IC3](https://www.ic3.gov/CSA/RSS). The daily job checks a limited set of advisory titles and explicit statements. It skips ambiguous mentions, unmarked FBI PDFs and image-only reports. Known links keep their original date when another source is added. Check the cited passage before relying on an automatic match. Newer evidence may concern older CVEs. Select **Groups & malware → All dates → Agency feeds** to find those connections.

The published index contains names and identifiers, no advisory text or CISA rows. The required notice is bundled with the index and in `attack-license.txt`. If the MITRE license changes or its download fails, that build omits automated ATT&CK links. The advisory total counts all indexed pairs. The weekly view only counts matches to the in-browser CISA catalog. A ransomware group's history alone does not establish ransomware use of a specific flaw.


## Public site

SwiftIOC counts vulnerabilities in the [CISA Known Exploited Vulnerabilities catalog](https://github.com/cisagov/kev-data), calculates rolling comparisons and shows ransomware campaign overlap. The daily build fetches one CC0 catalog. The homepage separates the catalog release from the time SwiftIOC checked it. Select a week or switch to **Ransomware only** to browse matching entries. Search by product, vendor or CVE to see CISA guidance in the same catalog. The browser downloads it from GitHub on demand. No search terms are sent by the tool.

The public site no longer distributes third-party threat feeds, group records, raw indicators, historical snapshots or detection packs. Former download links are retired. Earlier commits can contain previously published material that is **not covered by the code license**. Older documentation and wiki examples describing the previous publishing model are historical.

## Run the collector locally

Use Python 3.11 in a virtual environment. Start in a clean checkout, without data from past runs.

```sh
python -m pip install -r requirements.txt
python -m swiftioc --sources sources.example.yml --skip-rss --out-dir _private/local
```

The starter uses only CISA KEV. Review the terms for every additional integration before enabling it, even for local calculations. Separate permission may be necessary for automated access, retention, analysis, public display and derivatives. Configure only authorized feeds in an untracked sources.yml. Keep raw files and secrets private.

The original dashboard source in public/ is for local development. It expects additional datasets and some panels will be unavailable without authorized inputs. Never serve the repository root or upload public/ to Pages.

## Build the aggregate site

Run `python scripts/public_briefing.py` in a checkout without an existing _site directory. Preview with `python -m http.server 8080 --directory _site --bind 127.0.0.1`. Only _site is suitable for deployment. See [publication controls](PUBLICATION.md).

## Development

Install requirements-dev.txt and run `python -m pytest` and `node --test public/assets/*.test.js`. Report security issues through [private vulnerability reporting](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/security/advisories/new).

## License

Original SwiftIOC software is [MIT licensed](LICENSE). Data, external content and bundled third-party libraries retain their own licenses. Neither an API key nor TLP:CLEAR grants redistribution rights.
