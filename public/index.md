# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-11-29T01:00:52Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-11-29T01:00:52Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 3826 |
| Sources reporting | 17 |
| Indicator types | 8 |
| Multi-group overlaps | 499 |
| Score (min / avg / max) | 80 / 80.4 / 96 |
| High-score indicators (≥80) | 10000 |
| 2+ reporting groups | 499 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-11-29T00:47:09Z |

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
| blocklist_de_ssh | 4179 |
| threatfox_export_json | 3564 |
| ipsum_level5 | 3084 |
| greensnow_blocklist | 2829 |
| urlhaus_recent_urls | 2720 |
| cisa_kev | 1808 |
| spamhaus_drop | 1727 |
| tor_exit_nodes | 1262 |
| malwarebazaar_recent | 907 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| url | 2881 |
| cve | 2278 |
| ipv4_cidr | 1726 |
| sha256 | 1217 |
| ipv4 | 1081 |
| domain | 472 |
| sha1 | 173 |
| md5 | 172 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| malware | 3715 |
| malware_download | 2736 |
| threatfox | 2618 |
| cve | 2278 |
| exploited-in-the-wild | 1808 |
| drop | 1726 |
| spamhaus | 1726 |
| heyiwei | 1238 |
| botnetdomain | 1137 |
| nvd | 914 |

## Multi-group reporting overlaps

| Indicator | Sources |
| --- | --- |
| ipv4: 77[.]239[.]124[.]181 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 103[.]248[.]120[.]6 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]110 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]131 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 211[.]230[.]3[.]71 | blocklist_de_ssh, ci_army_list, et_compromised, ipsum_level5, threatfox_export_json |
| ipv4: 80[.]94[.]92[.]179 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]136 | blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]163 | blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 120[.]193[.]9[.]169 | blocklist_de_ssh, et_compromised, ipsum_level5, threatfox_export_json |
| ipv4: 154[.]116[.]254[.]157 | blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |

For more detail see [diagnostics/REPORT.md](diagnostics/REPORT.md) and the machine-readable feeds in [iocs/](iocs/).
