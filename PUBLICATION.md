# Publication controls

## Active permissions

The [source register](briefing/policy.json) and [isolated renderer](scripts/public_briefing.py) allow one server-side data source. [CISA KEV](https://github.com/cisagov/kev-data/blob/main/LICENSE) is CC0 1.0. No rights are assumed for linked vendor material. Only numeric counts and validated dates leave the build. The site does not use account secrets. Lookup runs in a visitor's browser on request and fetches a fixed URL.

The separate IOC page uses fixed browser-only reports. [Infoblox](https://github.com/infobloxopen/threat-intelligence/blob/0139e81e4633c21c8ac0b21a985f13a61f650432/README.md) permits sharing and adaptation under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). [ESET](https://github.com/eset/malware-ioc/tree/b32ec0c4fba9c45421d72749fe09ae8b703d318f) provides indicators under its [BSD license](briefing/eset-license.txt). Attribution and normalization notices are on the lookup page. Only report paths and file checksums ship with the site. Visitors load twelve historical files and the latest IP, domain and hash lists directly from GitHub. Phishunt and TweetFeed each require a separate opt-in before loading. A visitor can choose to remember those selections locally for 90 days. Update sourceVersion in briefing/ioc.js after a terms or source change to invalidate previous choices. No raw indicators, query strings or per-visitor results are sent to the build or stored by the app.

Rolling sources are separate from the pinned historical set. [Zen Morro’s Scanner List](https://github.com/zenmorro/Scanner-List) is MIT licensed. Keep its full notice in briefing/scanner-license.txt. The [Phishunt mirror](https://github.com/0xDanielLopez/phishunt-feed) is CC0. Its [terms](https://phishunt.io/tos/) require lawful use, age 16 or older and no claims of confirmed phishing based on a listing alone. Use only the URL, date and verdict for matching. Never treat the host or hosting IP as malicious based on a URL. Verify current licenses on review. The browser requests each selected file once per load without retries, excludes stale rolling inputs and never contacts listed hosts.

Additional browser-only feeds are [PhishDestroy primary DNS-active](https://github.com/phishdestroy/destroylist) and [emth361h honeypot file hashes](https://github.com/emth361h/honeypot-iocs). Retain both MIT notices, use for defensive research and reject missing, inconsistent or old snapshot metadata. File presence does not imply maliciousness. The honeypot publisher stamps its snapshot at the end of its reporting day.

[TweetFeed](https://tweetfeed.live/tos/) weekly indicators are CC0. Require separate 16+ opt-in, attribute the publisher, link to original posts without copying their text, and never present community reports as confirmed findings. Only group records with the same numeric post ID. Neither a shared post nor a host match establishes file delivery or network ownership. All connections are computed in the tab, without querying DNS or opening reported URLs.

When updating the historical selection, review the upstream license and file scope, pin each Git commit and SHA-256 file digest, and check the parsing and counts. Only published indicator CSVs and plain-text SHA-256 lists are eligible. Never add malware binaries. A partial download must be labeled incomplete.

Everything else is excluded from hosted collection, processing and publication. Adding a name to the register cannot enable a new provider. Both policy and code must be reviewed. Do not use aggregation to bypass restrictions. Record written permissions, applicable terms, expiration, attribution, data fields, retention and deletion rules before any expansion. Review terms at each change and quarterly.

## Exclusions and notices for maintainers

- [RIPEstat](https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions/), [OpenPhish](https://www.openphish.com/terms.html), [AbuseIPDB](https://www.abuseipdb.com/legal) and [abuse.ch](https://abuse.ch/terms-of-use/) integrations are excluded. Even the Feodo and SSLBL CC0 exceptions are outside this release.
- Ransomware.live PRO is excluded pending confirmation of the exact scope of permission. The site links to the original service. No credentials are needed for the public project.
- [Spamhaus](https://www.spamhaus.org/faqs/do-not-route-or-peer-drop/) requires credit and preservation of original date and copyright text. [SANS Technology Institute, Internet Storm Center](https://isc.sans.edu/feeds_doc.html) requires attribution and prohibits resale.
- [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt) requires the appropriate license and copyright notice. [GitHub advisories](https://github.com/github/advisory-database) and [CERT-EU](https://www.cert.europa.eu/legal-notice) require review of CC BY attribution, notices, modifications and exceptions. Credit [FIRST EPSS](https://www.first.org/epss/faq) if authorized in future.
- For all remaining sources in the register, do not assume a permission to aggregate or redistribute. No third-party feed is licensed by this repository's MIT license.

## Operating checklist

- Only publish-site.yml can deploy the briefing. Use a standard public runner, daily schedule, six-minute timeout, one-day Pages artifact retention, no data caches and no generated Git commits. Never redeploy pre-transition workflows, snapshots or release files. Failed builds leave the last successful briefing online. Check its catalog date.
- Set owner-level GitHub budgets with hard stops where supported and review actual usage. Check provider subscriptions separately. Revoke unused provider keys at their issuers. Deleting GitHub secrets alone cannot cancel subscriptions. Keep permission evidence in private storage.
- On a correction request, acknowledge receipt, identify affected fields and output paths, pause publication if necessary, rebuild only from approved inputs, check old URLs, and respond with the outcome. For old commits, forks, indexing and provider accounts, coordinate with affected owners. Never rewrite repository history without a recovery plan and owner approval.

## Permission request template

SwiftIOC is a free open-source project. May we retrieve your data automatically, calculate statistics in memory, discard records after processing and publish only aggregate counts on a public website? Please specify permitted fields, minimum aggregation thresholds, frequency, retention, required attribution, downstream use, charges and withdrawal instructions. We will not treat silence as approval.

### Optional research in the browser

[Cisco Talos](https://github.com/Cisco-Talos/IOCs) (CC0) and [Huntress](https://github.com/huntresslabs/threat-intel) ([MIT notice](briefing/huntress-license.txt)) are opt-in. Check one repository tree per publisher, require the reviewed license blob, then read at most eight historical Talos studies, one historical Huntress study and four recent files per publisher. Skip changed licenses pending review. The same opt-in covers three fixed [WithSecure Labs research files](https://github.com/WithSecureLabs/iocs/tree/1a8384468dd292c6d2c5114c32e42dc0da1f5ae1) under the [BSD-2-Clause notice](briefing/withsecure-license.txt). Pin the revision and verify each file digest before using only reviewed SHA-256 fields. This option makes at most 22 requests. Group exact indicators with CVE IDs from report titles and explicit Talos report references to CVEs, malware and actors. Never infer exploitation from a shared report. Separate publications require a reviewed mapping. Recheck the source indexes on each opted-in load. No hosted copies, automatic refresh, follow-up search requests or group attribution.
