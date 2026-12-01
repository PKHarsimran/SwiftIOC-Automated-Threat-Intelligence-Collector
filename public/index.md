# SwiftIOC Threat Intelligence Snapshot

This site is generated automatically from the latest SwiftIOC collection run.

_Generated 2026-12-01T13:54:39Z_

## Highlights

| Metric | Value |
| --- | ---: |
| Generated | 2026-12-01T13:54:39Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 3193 |
| Sources reporting | 17 |
| Indicator types | 10 |
| Multi-group overlaps | 876 |
| Score (min / avg / max) | 55 / 79.0 / 96 |
| High-score indicators (≥80) | 9090 |
| 2+ reporting groups | 876 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-12-01T13:54:23Z |

## Top indicators by score

| Indicator | Score / corroboration |
| --- | ---: |
| ipv4: `195[.]178[.]110[.]78` | score 96, 5 reporting groups |
| ipv4: `103[.]248[.]120[.]6` | score 96, 4 reporting groups |
| ipv4: `109[.]160[.]32[.]110` | score 96, 4 reporting groups |
| ipv4: `109[.]160[.]32[.]131` | score 96, 4 reporting groups |
| ipv4: `211[.]230[.]3[.]71` | score 96, 4 reporting groups |
| ipv4: `77[.]90[.]185[.]34` | score 96, 4 reporting groups |
| ipv4: `80[.]94[.]92[.]179` | score 96, 4 reporting groups |
| ipv4: `109[.]160[.]32[.]136` | score 96, 3 reporting groups |
| ipv4: `109[.]160[.]32[.]163` | score 96, 3 reporting groups |
| ipv4: `115[.]191[.]79[.]153` | score 96, 3 reporting groups |

## Per-source totals

| Source | Indicators |
| --- | ---: |
| ci_army_list | 15000 |
| blocklist_de_ssh | 4414 |
| nist_nvd_recent | 3539 |
| urlhaus_recent_urls | 3342 |
| threatfox_export_json | 3229 |
| ipsum_level5 | 2454 |
| greensnow_blocklist | 2339 |
| cisa_kev | 1810 |
| spamhaus_drop | 1755 |
| tor_exit_nodes | 1265 |

## Indicator types

| Type | Indicators |
| --- | ---: |
| cve | 3541 |
| url | 3239 |
| ipv4 | 1392 |
| sha256 | 791 |
| domain | 502 |
| ipv4_cidr | 173 |
| md5 | 122 |
| sha1 | 122 |
| ja3 | 97 |
| ipv6 | 21 |

## Top tags

| Tag | Indicators |
| --- | ---: |
| malware | 3575 |
| cve | 3541 |
| malware_download | 2923 |
| github | 2386 |
| nvd | 2185 |
| js | 1944 |
| VSCode | 1939 |
| threatfox | 1863 |
| exploited-in-the-wild | 1810 |
| blocklist | 788 |

## Multi-group reporting overlaps

| Indicator | Sources |
| --- | --- |
| ipv4: 109[.]205[.]211[.]34 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 195[.]178[.]110[.]78 | binarydefense_banlist, blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 103[.]248[.]120[.]6 | blocklist_de_ssh, et_compromised, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]110 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 109[.]160[.]32[.]131 | binarydefense_banlist, blocklist_de_ssh, greensnow_blocklist, ipsum_level5, threatfox_export_json |
| ipv4: 18[.]218[.]118[.]203 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]152 | binarydefense_banlist, blocklist_de_ssh, ci_army_list, et_compromised, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]153 | blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 193[.]47[.]62[.]69 | blocklist_de_ssh, ci_army_list, et_compromised, greensnow_blocklist, ipsum_level5 |
| ipv4: 211[.]230[.]3[.]71 | blocklist_de_ssh, ci_army_list, et_compromised, ipsum_level5, threatfox_export_json |

For more detail see [diagnostics/REPORT.md](diagnostics/REPORT.md) and the machine-readable feeds in [iocs/](iocs/).
