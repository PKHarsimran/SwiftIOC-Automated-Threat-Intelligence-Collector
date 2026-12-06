# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-12-06T12:50:30Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-12-06T12:50:30Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 3817 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 876 |
| Score (min / avg / max) | 55 / 79.0 / 96 |
| High-score indicators (≥80) | 9079 |
| 2+ reporting groups | 876 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-12-06T12:50:05Z |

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
| ci_army_list | 15000 |
| urlhaus_recent_urls | 10366 |
| threatfox_export_json | 5213 |
| blocklist_de_ssh | 4395 |
| nist_nvd_recent | 2855 |
| ipsum_level5 | 2610 |
| malwarebazaar_recent | 2510 |
| cisa_kev | 1814 |
| spamhaus_drop | 1759 |
| greensnow_blocklist | 1741 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| url | 5851 |
| cve | 1936 |
| ipv4 | 854 |
| sha256 | 453 |
| ipv4_cidr | 419 |
| domain | 122 |
| md5 | 121 |
| sha1 | 121 |
| ja3 | 97 |
| ipv6 | 26 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| malware | 5919 |
| malware_download | 5663 |
| DEVPOPPER | 5290 |
| github | 5251 |
| js | 5112 |
| TxDataHiding | 4460 |
| cve | 1936 |
| exploited-in-the-wild | 1814 |
| blocklist | 783 |
| threatfox | 779 |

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
