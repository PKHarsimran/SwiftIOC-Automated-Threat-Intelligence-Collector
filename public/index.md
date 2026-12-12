# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-12-12T05:02:28Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-12-12T05:02:28Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 5167 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 908 |
| Score (min / avg / max) | 55 / 79.1 / 96 |
| High-score indicators (≥80) | 9084 |
| 2+ reporting groups | 908 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-12-12T04:59:07Z |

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
| ci_army_list | 15000 |
| threatfox_export_json | 4555 |
| blocklist_de_ssh | 4441 |
| urlhaus_recent_urls | 3935 |
| nist_nvd_recent | 3398 |
| ipsum_level5 | 3175 |
| greensnow_blocklist | 2393 |
| malwarebazaar_recent | 2176 |
| cisa_kev | 1826 |
| et_compromised | 1801 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| cve | 2812 |
| sha256 | 2108 |
| ipv4_cidr | 1797 |
| ipv4 | 1789 |
| url | 937 |
| domain | 194 |
| md5 | 121 |
| sha1 | 121 |
| ja3 | 97 |
| ipv6 | 24 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| cve | 2812 |
| threatfox | 2442 |
| malware | 2205 |
| exploited-in-the-wild | 1826 |
| drop | 1756 |
| spamhaus | 1756 |
| nvd | 1467 |
| blocklist | 794 |
| malware_download | 649 |
| Mirai | 623 |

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
