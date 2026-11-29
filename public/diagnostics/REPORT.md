# SwiftIOC Run Report

## Overview

| Metric | Value |
| --- | ---: |
| Generated | 2026-11-29T01:00:52Z |
| Window (hours) | 48 |
| Total indicators | 10000 |
| Duplicates removed | 3826 |
| Carried forward | 1973 |
| Expired (score < 20) | 0 |
| Aged out (> 30d) | 0 |
| Pruned over cap (10000) | 27540 |
| Stored | 10000 |
| Score (min / avg / max) | 80 / 80.4 / 96 |
| High-confidence indicators | 10000 |
| Earliest first_seen | 2008-09-18T20:00:00Z |
| Newest first_seen | 2026-11-29T00:47:09Z |

## Per-source coverage

Collected means records returned in the configured window, not a guarantee of complete upstream coverage.

| Source | Indicators | State |
| --- | ---: | --- |
| binarydefense_banlist | 509 | collected |
| blocklist_de_ssh | 4179 | collected |
| ci_army_list | 15000 | collected |
| cisa_kev | 1808 | collected |
| dshield_block | 20 | collected |
| et_compromised | 577 | collected |
| feodo_ipblocklist | 5 | collected |
| greensnow_blocklist | 2829 | collected |
| ipsum_level5 | 3084 | collected |
| malwarebazaar_recent | 907 | collected |
| nist_nvd_recent | 805 | collected |
| openphish_feed | 300 | collected |
| spamhaus_drop | 1727 | collected |
| sslbl_ja3 | 97 | collected |
| threatfox_export_json | 3564 | collected |
| tor_exit_nodes | 1262 | collected |
| urlhaus_recent_urls | 2720 | collected |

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
