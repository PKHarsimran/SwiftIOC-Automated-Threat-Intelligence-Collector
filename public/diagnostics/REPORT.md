# SwiftIOC Run Report

## Overview

| Metric | Value |
| --- | ---: |
| Generated | 2026-11-29T12:53:42Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 3134 |
| Carried forward | 1966 |
| Expired (score < 20) | 0 |
| Aged out (> 30d) | 0 |
| Pruned over cap (10000) | 27335 |
| Stored | 10000 |
| Score (min / avg / max) | 80 / 80.4 / 96 |
| High-confidence indicators | 10000 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-11-29T12:42:04Z |

## Per-source coverage

Collected means records returned in the configured window, not a guarantee of complete upstream coverage.

| Source | Indicators | State |
| --- | ---: | --- |
| binarydefense_banlist | 509 | collected |
| blocklist_de_ssh | 4206 | collected |
| ci_army_list | 15000 | collected |
| cisa_kev | 1808 | collected |
| dshield_block | 20 | collected |
| et_compromised | 577 | collected |
| feodo_ipblocklist | 5 | collected |
| greensnow_blocklist | 2446 | collected |
| ipsum_level5 | 2495 | collected |
| malwarebazaar_recent | 698 | collected |
| nist_nvd_recent | 720 | collected |
| openphish_feed | 300 | collected |
| spamhaus_drop | 1727 | collected |
| sslbl_ja3 | 97 | collected |
| threatfox_export_json | 4223 | collected |
| tor_exit_nodes | 1262 | collected |
| urlhaus_recent_urls | 2410 | collected |

## Indicator types

| Type | Indicators |
| --- | ---: |
| url | 2593 |
| sha256 | 2581 |
| cve | 2215 |
| ipv4_cidr | 1194 |
| ipv4 | 734 |
| domain | 439 |
| md5 | 122 |
| sha1 | 122 |
