# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-11-29T19:56:43Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-11-29T19:56:43Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 3123 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 859 |
| Score (min / avg / max) | 60 / 78.9 / 96 |
| High-score indicators (≥80) | 9092 |
| 2+ reporting groups | 859 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-11-29T19:56:31Z |

## Top indicators by score

| Indicator | Score / corroboration |
| --- | ---: |
| ipv4: `103[.]248[.]120[.]6` | score 96, 4 reporting groups |
| ipv4: `109[.]160[.]32[.]110` | score 96, 4 reporting groups |
| ipv4: `109[.]160[.]32[.]131` | score 96, 4 reporting groups |
| ipv4: `211[.]230[.]3[.]71` | score 96, 4 reporting groups |
| ipv4: `80[.]94[.]92[.]179` | score 96, 4 reporting groups |
| ipv4: `109[.]160[.]32[.]136` | score 96, 3 reporting groups |
| ipv4: `109[.]160[.]32[.]163` | score 96, 3 reporting groups |
| ipv4: `115[.]191[.]79[.]153` | score 96, 3 reporting groups |
| ipv4: `154[.]116[.]254[.]157` | score 96, 3 reporting groups |
| ipv4: `165[.]154[.]162[.]74` | score 96, 3 reporting groups |

## Per-source totals

| Source | Indicators |
| --- | ---: |
| ci_army_list | 15000 |
| blocklist_de_ssh | 4256 |
| threatfox_export_json | 4245 |
| ipsum_level5 | 2495 |
| greensnow_blocklist | 2448 |
| urlhaus_recent_urls | 2403 |
| cisa_kev | 1808 |
| spamhaus_drop | 1727 |
| tor_exit_nodes | 1261 |
| malwarebazaar_recent | 725 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| url | 2245 |
| sha256 | 2096 |
| cve | 1959 |
| ipv4_cidr | 1756 |
| ipv4 | 1145 |
| domain | 364 |
| md5 | 158 |
| sha1 | 158 |
| ja3 | 97 |
| ipv6 | 22 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| threatfox | 3026 |
| malware | 2555 |
| malware_download | 1972 |
| cve | 1959 |
| exploited-in-the-wild | 1808 |
| drop | 1726 |
| spamhaus | 1726 |
| SnoopyTriage | 1154 |
| heyiwei | 1139 |
| botnetdomain | 1138 |

## Multi-group reporting overlaps

| Indicator | Sources |
| --- | --- |
| ipv4: 77[.]239[.]124[.]181 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 103[.]248[.]120[.]6 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]110 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]131 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 211[.]230[.]3[.]71 | blocklist_de_ssh, ci_army_list, et_compromised, ipsum_level5, threatfox_export_json |
| ipv4: 80[.]94[.]92[.]179 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 102[.]220[.]161[.]85 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 103[.]159[.]199[.]43 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 109[.]160[.]32[.]136 | blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]163 | blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |

For more detail see [diagnostics/REPORT.md](diagnostics/REPORT.md) and the machine-readable feeds in [iocs/](iocs/).
