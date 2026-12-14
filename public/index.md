# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-12-14T20:24:25Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-12-14T20:24:25Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 5238 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 912 |
| Score (min / avg / max) | 55 / 79.1 / 96 |
| High-score indicators (≥80) | 9030 |
| 2+ reporting groups | 912 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-12-14T20:19:58Z |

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
| ipv4: `54[.]86[.]87[.]30` | score 96, 4 reporting groups |

## Per-source totals

| Source | Indicators |
| --- | ---: |
| urlhaus_recent_urls | 15056 |
| ci_army_list | 15000 |
| threatfox_export_json | 4191 |
| blocklist_de_ssh | 4013 |
| ipsum_level5 | 3595 |
| greensnow_blocklist | 2066 |
| cisa_kev | 1826 |
| malwarebazaar_recent | 1805 |
| et_compromised | 1801 |
| spamhaus_drop | 1756 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| url | 3806 |
| cve | 2190 |
| ipv4_cidr | 1525 |
| ipv4 | 1058 |
| sha256 | 876 |
| domain | 181 |
| md5 | 121 |
| sha1 | 121 |
| ja3 | 97 |
| ipv6 | 25 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| malware | 4129 |
| malware_download | 3616 |
| DEVPOPPER | 2900 |
| github | 2834 |
| TxDataHiding | 2301 |
| cve | 2190 |
| exploited-in-the-wild | 1826 |
| js | 1813 |
| drop | 1487 |
| spamhaus | 1487 |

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
