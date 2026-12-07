# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-12-07T21:19:12Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-12-07T21:19:12Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 3520 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 873 |
| Score (min / avg / max) | 55 / 79.0 / 96 |
| High-score indicators (≥80) | 9076 |
| 2+ reporting groups | 873 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-12-07T21:18:54Z |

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
| urlhaus_recent_urls | 45558 |
| ci_army_list | 15000 |
| threatfox_export_json | 5938 |
| blocklist_de_ssh | 5085 |
| ipsum_level5 | 2525 |
| nist_nvd_recent | 2235 |
| greensnow_blocklist | 2035 |
| malwarebazaar_recent | 1949 |
| cisa_kev | 1815 |
| spamhaus_drop | 1758 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| url | 6296 |
| cve | 1965 |
| ipv4 | 843 |
| sha256 | 219 |
| ipv4_cidr | 175 |
| domain | 121 |
| md5 | 120 |
| sha1 | 120 |
| ja3 | 97 |
| ipv6 | 44 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| malware | 6260 |
| malware_download | 6168 |
| github | 6105 |
| DEVPOPPER | 6068 |
| js | 6068 |
| TxDataHiding | 4942 |
| cve | 1965 |
| exploited-in-the-wild | 1815 |
| VSCode | 1126 |
| blocklist | 792 |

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
| ipv4: 167[.]94[.]146[.]58 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5 |
| ipv4: 18[.]116[.]101[.]220 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5 |
| ipv4: 18[.]218[.]118[.]203 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5 |

For more detail see [diagnostics/REPORT.md](diagnostics/REPORT.md) and the machine-readable feeds in [iocs/](iocs/).
