# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-12-06T20:33:01Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-12-06T20:33:01Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 3752 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 875 |
| Score (min / avg / max) | 55 / 79.1 / 96 |
| High-score indicators (≥80) | 9089 |
| 2+ reporting groups | 875 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-12-06T20:32:46Z |

## Top indicators by score

| Indicator | Score / corroboration |
| --- | ---: |
| ipv4: `195[.]178[.]110[.]78` | score 96, 5 reporting groups |
| ipv4: `103[.]248[.]120[.]6` | score 96, 4 reporting groups |
| ipv4: `109[.]160[.]32[.]131` | score 96, 4 reporting groups |
| ipv4: `211[.]230[.]3[.]71` | score 96, 4 reporting groups |
| ipv4: `77[.]90[.]185[.]34` | score 96, 4 reporting groups |
| ipv4: `80[.]94[.]92[.]179` | score 96, 4 reporting groups |
| ipv4: `92[.]118[.]39[.]50` | score 96, 4 reporting groups |
| ipv4: `92[.]118[.]39[.]71` | score 96, 4 reporting groups |
| ipv4: `109[.]160[.]32[.]136` | score 96, 3 reporting groups |
| ipv4: `154[.]116[.]254[.]157` | score 96, 3 reporting groups |

## Per-source totals

| Source | Indicators |
| --- | ---: |
| urlhaus_recent_urls | 23139 |
| ci_army_list | 15000 |
| threatfox_export_json | 5662 |
| blocklist_de_ssh | 4520 |
| ipsum_level5 | 2610 |
| malwarebazaar_recent | 2312 |
| greensnow_blocklist | 1856 |
| cisa_kev | 1814 |
| spamhaus_drop | 1759 |
| nist_nvd_recent | 1647 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| url | 4527 |
| cve | 1936 |
| ipv4_cidr | 1793 |
| ipv4 | 854 |
| sha256 | 349 |
| domain | 178 |
| md5 | 122 |
| sha1 | 122 |
| ja3 | 97 |
| ipv6 | 22 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| malware | 4580 |
| malware_download | 4278 |
| github | 4142 |
| DEVPOPPER | 4141 |
| js | 4140 |
| TxDataHiding | 2732 |
| cve | 1936 |
| exploited-in-the-wild | 1814 |
| drop | 1758 |
| spamhaus | 1758 |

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
