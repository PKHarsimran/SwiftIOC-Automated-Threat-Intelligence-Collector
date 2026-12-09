# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-12-09T09:14:09Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-12-09T09:14:09Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 5027 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 880 |
| Score (min / avg / max) | 55 / 79.1 / 96 |
| High-score indicators (≥80) | 9077 |
| 2+ reporting groups | 880 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-12-09T09:13:27Z |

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
| urlhaus_recent_urls | 41975 |
| ci_army_list | 15000 |
| threatfox_export_json | 5441 |
| nist_nvd_recent | 5029 |
| blocklist_de_ssh | 5019 |
| ipsum_level5 | 3238 |
| malwarebazaar_recent | 2313 |
| greensnow_blocklist | 2309 |
| cisa_kev | 1815 |
| spamhaus_drop | 1757 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| url | 5440 |
| cve | 1936 |
| ipv4 | 981 |
| sha256 | 605 |
| ipv4_cidr | 545 |
| domain | 121 |
| md5 | 121 |
| sha1 | 120 |
| ja3 | 97 |
| ipv6 | 34 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| malware | 5648 |
| malware_download | 5290 |
| github | 5154 |
| js | 5147 |
| DEVPOPPER | 5100 |
| TxDataHiding | 3907 |
| cve | 1936 |
| exploited-in-the-wild | 1815 |
| VSCode | 1277 |
| threatfox | 906 |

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
