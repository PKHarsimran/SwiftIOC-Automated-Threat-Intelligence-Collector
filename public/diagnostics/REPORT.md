# SwiftIOC Run Report

## Overview

| Metric | Value |
| --- | ---: |
| Generated | 2026-12-14T03:10:11Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 4850 |
| Carried forward | 3327 |
| Expired (score < 20) | 0 |
| Aged out (> 30d) | 0 |
| Pruned over cap (10000) | 38329 |
| Stored | 10000 |
| Score (min / avg / max) | 55 / 79.2 / 96 |
| High-confidence indicators | 9322 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-12-14T03:05:49Z |

## Per-source coverage

Collected means records returned in the configured window, not a guarantee of complete upstream coverage.

| Source | Indicators | State |
| --- | ---: | --- |
| binarydefense_banlist | 1727 | collected |
| blocklist_de_ssh | 4066 | collected |
| ci_army_list | 15000 | collected |
| cisa_kev | 1826 | collected |
| dshield_block | 20 | collected |
| et_compromised | 1801 | collected |
| feodo_ipblocklist | 5 | collected |
| greensnow_blocklist | 0 | failed |
| ipsum_level5 | 3595 | collected |
| malwarebazaar_recent | 1789 | collected |
| nist_nvd_recent | 458 | collected |
| openphish_feed | 300 | collected |
| spamhaus_drop | 1757 | collected |
| sslbl_ja3 | 97 | collected |
| threatfox_export_json | 3754 | collected |
| tor_exit_nodes | 1341 | collected |
| urlhaus_recent_urls | 12316 | collected |

## Indicator types

| Type | Indicators |
| --- | ---: |
| url | 5170 |
| cve | 1957 |
| sha256 | 990 |
| ipv4 | 855 |
| ipv4_cidr | 543 |
| domain | 131 |
| md5 | 121 |
| sha1 | 121 |
| ja3 | 97 |
| ipv6 | 15 |

## Issues

- ⚠️ **greensnow_blocklist**: 503 Server Error: Service Unavailable for url: https://blocklist.greensnow.co/greensnow.txt
- ⚠️ **greensnow_blocklist** returned zero indicators
