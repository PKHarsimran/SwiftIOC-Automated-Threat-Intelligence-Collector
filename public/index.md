# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-12-04T20:13:45Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-12-04T20:13:45Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 4643 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 874 |
| Score (min / avg / max) | 56 / 79.0 / 96 |
| High-score indicators (≥80) | 9084 |
| 2+ reporting groups | 874 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-12-04T20:13:23Z |

## Top indicators by score

| Indicator | Score / corroboration |
| --- | ---: |
| ipv4: `195[.]178[.]110[.]78` | score 96, 5 reporting groups |
| ipv4: `103[.]248[.]120[.]6` | score 96, 4 reporting groups |
| ipv4: `109[.]160[.]32[.]131` | score 96, 4 reporting groups |
| ipv4: `211[.]230[.]3[.]71` | score 96, 4 reporting groups |
| ipv4: `77[.]90[.]185[.]34` | score 96, 4 reporting groups |
| ipv4: `80[.]94[.]92[.]179` | score 96, 4 reporting groups |
| ipv4: `109[.]160[.]32[.]136` | score 96, 3 reporting groups |
| ipv4: `115[.]191[.]79[.]153` | score 96, 3 reporting groups |
| ipv4: `154[.]116[.]254[.]157` | score 96, 3 reporting groups |
| ipv4: `165[.]154[.]162[.]74` | score 96, 3 reporting groups |

## Per-source totals

| Source | Indicators |
| --- | ---: |
| ci_army_list | 15000 |
| threatfox_export_json | 6141 |
| blocklist_de_ssh | 4366 |
| nist_nvd_recent | 4212 |
| urlhaus_recent_urls | 3644 |
| malwarebazaar_recent | 2839 |
| ipsum_level5 | 2436 |
| greensnow_blocklist | 1890 |
| cisa_kev | 1814 |
| spamhaus_drop | 1758 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| url | 3252 |
| sha256 | 2136 |
| cve | 2129 |
| ipv4_cidr | 1009 |
| ipv4 | 984 |
| domain | 122 |
| md5 | 121 |
| sha1 | 121 |
| ja3 | 97 |
| ipv6 | 29 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| malware | 4341 |
| threatfox | 3213 |
| malware_download | 2428 |
| cve | 2129 |
| exploited-in-the-wild | 1814 |
| Vshell | 1460 |
| elf | 1345 |
| vshell | 1195 |
| drop | 971 |
| spamhaus | 971 |

## Multi-group reporting overlaps

| Indicator | Sources |
| --- | --- |
| ipv4: 109[.]205[.]211[.]34 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]152 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]153 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 195[.]178[.]110[.]78 | binarydefense_banlist, blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 103[.]248[.]120[.]6 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]131 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 167[.]94[.]146[.]57 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5 |
| ipv4: 18[.]116[.]101[.]220 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5 |
| ipv4: 18[.]218[.]118[.]203 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]32[.]162[.]15 | binarydefense_banlist, blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5 |

For more detail see [diagnostics/REPORT.md](diagnostics/REPORT.md) and the machine-readable feeds in [iocs/](iocs/).
