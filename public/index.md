# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-12-03T14:42:42Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-12-03T14:42:42Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 4012 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 880 |
| Score (min / avg / max) | 55 / 79.0 / 96 |
| High-score indicators (≥80) | 9084 |
| 2+ reporting groups | 880 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-12-03T14:42:22Z |

## Top indicators by score

| Indicator | Score / corroboration |
| --- | ---: |
| ipv4: `195[.]178[.]110[.]78` | score 96, 5 reporting groups |
| ipv4: `103[.]248[.]120[.]6` | score 96, 4 reporting groups |
| ipv4: `211[.]230[.]3[.]71` | score 96, 4 reporting groups |
| ipv4: `77[.]90[.]185[.]34` | score 96, 4 reporting groups |
| ipv4: `80[.]94[.]92[.]179` | score 96, 4 reporting groups |
| ipv4: `109[.]160[.]32[.]136` | score 96, 3 reporting groups |
| ipv4: `115[.]191[.]79[.]153` | score 96, 3 reporting groups |
| ipv4: `154[.]116[.]254[.]157` | score 96, 3 reporting groups |
| ipv4: `165[.]154[.]162[.]74` | score 96, 3 reporting groups |
| ipv4: `165[.]154[.]227[.]8` | score 96, 3 reporting groups |

## Per-source totals

| Source | Indicators |
| --- | ---: |
| ci_army_list | 15000 |
| threatfox_export_json | 4816 |
| nist_nvd_recent | 4452 |
| blocklist_de_ssh | 4187 |
| ipsum_level5 | 2764 |
| urlhaus_recent_urls | 2110 |
| greensnow_blocklist | 2053 |
| cisa_kev | 1810 |
| spamhaus_drop | 1759 |
| malwarebazaar_recent | 1491 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| cve | 3349 |
| ipv4_cidr | 1801 |
| url | 1617 |
| sha256 | 1566 |
| ipv4 | 1154 |
| domain | 152 |
| md5 | 121 |
| sha1 | 121 |
| ja3 | 97 |
| ipv6 | 22 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| cve | 3349 |
| malware | 2394 |
| nvd | 1997 |
| threatfox | 1912 |
| exploited-in-the-wild | 1810 |
| drop | 1758 |
| spamhaus | 1758 |
| malware_download | 1422 |
| blocklist | 786 |
| github | 534 |

## Multi-group reporting overlaps

| Indicator | Sources |
| --- | --- |
| ipv4: 109[.]205[.]211[.]34 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]153 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 195[.]178[.]110[.]78 | binarydefense_banlist, blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 103[.]248[.]120[.]6 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]110 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]131 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 18[.]218[.]118[.]203 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]32[.]162[.]15 | binarydefense_banlist, blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]152 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]69 | blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |

For more detail see [diagnostics/REPORT.md](diagnostics/REPORT.md) and the machine-readable feeds in [iocs/](iocs/).
