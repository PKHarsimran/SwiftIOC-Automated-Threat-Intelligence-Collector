# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-11-30T20:45:57Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-11-30T20:45:57Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 3223 |
| Sources reporting | 16 |
| Indicator types | 10 |
| Multi-group overlaps | 876 |
| Score (min / avg / max) | 55 / 78.9 / 96 |
| High-score indicators (≥80) | 9086 |
| 2+ reporting groups | 876 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-11-30T20:44:28Z |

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
| threatfox_export_json | 4554 |
| blocklist_de_ssh | 4360 |
| nist_nvd_recent | 3029 |
| ipsum_level5 | 2682 |
| greensnow_blocklist | 2316 |
| urlhaus_recent_urls | 1945 |
| cisa_kev | 1810 |
| spamhaus_drop | 1727 |
| tor_exit_nodes | 1259 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| cve | 3607 |
| url | 1934 |
| ipv4_cidr | 1759 |
| ipv4 | 1248 |
| sha256 | 594 |
| domain | 473 |
| md5 | 130 |
| sha1 | 130 |
| ja3 | 97 |
| ipv6 | 28 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| cve | 3607 |
| nvd | 2250 |
| malware | 2147 |
| exploited-in-the-wild | 1810 |
| drop | 1726 |
| spamhaus | 1726 |
| threatfox | 1684 |
| malware_download | 1683 |
| github | 1293 |
| VSCode | 901 |

## Multi-group reporting overlaps

| Indicator | Sources |
| --- | --- |
| ipv4: 103[.]248[.]120[.]6 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]110 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]131 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]205[.]211[.]34 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5 |
| ipv4: 18[.]218[.]118[.]203 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]152 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]153 | blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 211[.]230[.]3[.]71 | blocklist_de_ssh, ci_army_list, et_compromised, ipsum_level5, threatfox_export_json |
| ipv4: 35[.]206[.]163[.]19 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, ipsum_level5 |
| ipv4: 80[.]94[.]92[.]179 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |

For more detail see [diagnostics/REPORT.md](diagnostics/REPORT.md) and the machine-readable feeds in [iocs/](iocs/).
