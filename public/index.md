# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-12-08T23:59:55Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-12-08T23:59:55Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 4731 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 878 |
| Score (min / avg / max) | 55 / 79.0 / 96 |
| High-score indicators (≥80) | 9071 |
| 2+ reporting groups | 878 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-12-08T23:59:21Z |

## Top indicators by score

| Indicator | Score / corroboration |
| --- | ---: |
| ipv4: `195[.]178[.]110[.]78` | score 96, 5 reporting groups |
| ipv4: `103[.]248[.]120[.]6` | score 96, 4 reporting groups |
| ipv4: `109[.]160[.]32[.]131` | score 96, 4 reporting groups |
| ipv4: `154[.]116[.]254[.]157` | score 96, 4 reporting groups |
| ipv4: `165[.]154[.]162[.]74` | score 96, 4 reporting groups |
| ipv4: `165[.]154[.]227[.]8` | score 96, 4 reporting groups |
| ipv4: `195[.]178[.]110[.]26` | score 96, 4 reporting groups |
| ipv4: `211[.]230[.]3[.]71` | score 96, 4 reporting groups |
| ipv4: `216[.]155[.]93[.]75` | score 96, 4 reporting groups |
| ipv4: `77[.]90[.]185[.]34` | score 96, 4 reporting groups |

## Per-source totals

| Source | Indicators |
| --- | ---: |
| urlhaus_recent_urls | 45503 |
| ci_army_list | 15000 |
| threatfox_export_json | 5961 |
| nist_nvd_recent | 5330 |
| blocklist_de_ssh | 5145 |
| ipsum_level5 | 2947 |
| malwarebazaar_recent | 2253 |
| cisa_kev | 1815 |
| greensnow_blocklist | 1768 |
| spamhaus_drop | 1757 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| url | 3616 |
| cve | 2821 |
| ipv4_cidr | 1796 |
| ipv4 | 840 |
| sha256 | 420 |
| domain | 120 |
| md5 | 120 |
| sha1 | 120 |
| ja3 | 97 |
| ipv6 | 50 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| malware | 3647 |
| malware_download | 3474 |
| github | 3391 |
| DEVPOPPER | 3383 |
| js | 3383 |
| cve | 2821 |
| TxDataHiding | 2650 |
| exploited-in-the-wild | 1815 |
| drop | 1756 |
| spamhaus | 1756 |

## Multi-group reporting overlaps

| Indicator | Sources |
| --- | --- |
| ipv4: 109[.]205[.]211[.]34 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 167[.]71[.]8[.]90 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]152 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]153 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 195[.]178[.]110[.]78 | binarydefense_banlist, blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 103[.]248[.]120[.]6 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]131 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 154[.]116[.]254[.]157 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 165[.]154[.]162[.]74 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 165[.]154[.]227[.]8 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |

For more detail see [diagnostics/REPORT.md](diagnostics/REPORT.md) and the machine-readable feeds in [iocs/](iocs/).
