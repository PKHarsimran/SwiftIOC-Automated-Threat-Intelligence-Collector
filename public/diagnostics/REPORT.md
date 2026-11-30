# SwiftIOC Run Report

## Overview

| Metric | Value |
| --- | ---: |
| Generated | 2026-11-30T20:45:57Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 3223 |
| Carried forward | 134 |
| Expired (score < 20) | 0 |
| Aged out (> 30d) | 0 |
| Pruned over cap (10000) | 28132 |
| Stored | 10000 |
| Score (min / avg / max) | 55 / 78.9 / 96 |
| High-confidence indicators | 7659 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-11-30T20:44:28Z |

## Per-source coverage

Collected means records returned in the configured window, not a guarantee of complete upstream coverage.

| Source | Indicators | State |
| --- | ---: | --- |
| binarydefense_banlist | 929 | collected |
| blocklist_de_ssh | 4360 | collected |
| ci_army_list | 15000 | collected |
| cisa_kev | 1810 | collected |
| dshield_block | 20 | collected |
| et_compromised | 577 | collected |
| feodo_ipblocklist | 5 | collected |
| greensnow_blocklist | 2316 | collected |
| ipsum_level5 | 2682 | collected |
| malwarebazaar_recent | 708 | collected |
| nist_nvd_recent | 3029 | collected |
| openphish_feed | 300 | collected |
| spamhaus_drop | 1727 | collected |
| sslbl_ja3 | 0 | failed |
| threatfox_export_json | 4554 | collected |
| tor_exit_nodes | 1259 | collected |
| urlhaus_recent_urls | 1945 | collected |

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

## Issues

- ⚠️ **sslbl_ja3**: HTTPSConnectionPool(host='sslbl.abuse.ch', port=443): Max retries exceeded with url: /blacklist/ja3_fingerprints.csv (Caused by ReadTimeoutError("HTTPSConnectionPool(host='sslbl.abuse.ch', port=443): Read timed out. (read timeout=20)"))
- ⚠️ **sslbl_ja3** returned zero indicators
