# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-12-16T20:43:00Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-12-16T20:43:00Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 4509 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 938 |
| Score (min / avg / max) | 55 / 79.1 / 96 |
| High-score indicators (≥80) | 9092 |
| 2+ reporting groups | 938 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-12-16T20:42:30Z |

## Top indicators by score

| Indicator | Score / corroboration |
| --- | ---: |
| ipv4: `195[.]178[.]110[.]78` | score 96, 5 reporting groups |
| ipv4: `103[.]248[.]120[.]6` | score 96, 4 reporting groups |
| ipv4: `154[.]116[.]254[.]157` | score 96, 4 reporting groups |
| ipv4: `165[.]154[.]162[.]74` | score 96, 4 reporting groups |
| ipv4: `165[.]154[.]227[.]8` | score 96, 4 reporting groups |
| ipv4: `195[.]178[.]110[.]26` | score 96, 4 reporting groups |
| ipv4: `211[.]230[.]3[.]71` | score 96, 4 reporting groups |
| ipv4: `216[.]155[.]93[.]75` | score 96, 4 reporting groups |
| ipv4: `54[.]86[.]87[.]30` | score 96, 4 reporting groups |
| ipv4: `66[.]132[.]172[.]134` | score 96, 4 reporting groups |

## Per-source totals

| Source | Indicators |
| --- | ---: |
| ci_army_list | 15000 |
| urlhaus_recent_urls | 12110 |
| malwarebazaar_recent | 4271 |
| nist_nvd_recent | 4069 |
| blocklist_de_ssh | 4066 |
| threatfox_export_json | 3906 |
| ipsum_level5 | 3640 |
| greensnow_blocklist | 2393 |
| cisa_kev | 1849 |
| et_compromised | 1787 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| url | 2689 |
| cve | 2372 |
| sha256 | 1885 |
| ipv4_cidr | 1516 |
| ipv4 | 1056 |
| domain | 123 |
| md5 | 122 |
| sha1 | 122 |
| ja3 | 97 |
| ipv6 | 18 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| malware | 4266 |
| malware_download | 2388 |
| cve | 2372 |
| exploited-in-the-wild | 1849 |
| DEVPOPPER | 1750 |
| js | 1714 |
| github | 1710 |
| drop | 1484 |
| spamhaus | 1484 |
| Remus | 1472 |

## Multi-group reporting overlaps

| Indicator | Sources |
| --- | --- |
| ipv4: 109[.]205[.]211[.]34 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 167[.]71[.]8[.]90 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]149 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]152 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]153 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 195[.]178[.]110[.]78 | binarydefense_banlist, blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 103[.]248[.]120[.]6 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 150[.]107[.]38[.]251 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5 |
| ipv4: 154[.]116[.]254[.]157 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 165[.]154[.]162[.]74 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |

For more detail see [diagnostics/REPORT.md](diagnostics/REPORT.md) and the machine-readable feeds in [iocs/](iocs/).
