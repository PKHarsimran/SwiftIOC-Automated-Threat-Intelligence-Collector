# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-11-30T14:52:27Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-11-30T14:52:27Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 3470 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 867 |
| Score (min / avg / max) | 56 / 78.9 / 96 |
| High-score indicators (≥80) | 9089 |
| 2+ reporting groups | 867 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-11-30T14:52:17Z |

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
| blocklist_de_ssh | 4260 |
| threatfox_export_json | 4161 |
| ipsum_level5 | 2682 |
| greensnow_blocklist | 2281 |
| nist_nvd_recent | 1930 |
| cisa_kev | 1808 |
| spamhaus_drop | 1726 |
| tor_exit_nodes | 1258 |
| urlhaus_recent_urls | 1227 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| cve | 3567 |
| ipv4_cidr | 1758 |
| sha256 | 1477 |
| url | 1353 |
| ipv4 | 1187 |
| domain | 255 |
| md5 | 141 |
| sha1 | 141 |
| ja3 | 97 |
| ipv6 | 24 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| cve | 3567 |
| threatfox | 2281 |
| nvd | 2203 |
| exploited-in-the-wild | 1808 |
| drop | 1725 |
| spamhaus | 1725 |
| malware | 1646 |
| malware_download | 1148 |
| blocklist | 793 |
| github | 649 |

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
