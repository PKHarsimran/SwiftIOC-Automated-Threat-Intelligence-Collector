import json
from dataclasses import replace

from swiftioc.models import Indicator
from swiftioc.observable_evidence import relationships, write_observable_evidence


def indicator(value, kind):
    return Indicator(value, kind, "threatfox_export_json", "", "", "high", "CLEAR", "Family", "", "Family")


def test_exact_relationships():
    rows = [indicator("EXAMPLE[.]org", "domain"), indicator("hxxps://example[.]org/a", "url"),
            indicator("hxxps://sub.example[.]org/a", "url"), indicator("2001:db8::1", "ipv6"),
            indicator("2001:db8::/64", "ipv6_cidr"), indicator("2001:db9::/64", "ipv6_cidr")]
    assert relationships(rows) == {"domain:EXAMPLE[.]org": ["hxxps://example[.]org/a"],
                                   "ipv6:2001:db8::1": ["2001:db8::/64"]}


def test_membership_and_fresh_collection_receipts(tmp_path):
    a, b = indicator("a.example", "domain"), indicator("b.example", "domain")
    write_observable_evidence(tmp_path, [a, b], [], {a.key(): ["first"]}, "day1", None)
    assert not json.loads((tmp_path / "collections/observable-evidence.json").read_text())["changes"]
    c = replace(a, indicator="c.example")
    write_observable_evidence(tmp_path, [a, c], [a, b], {a.key(): ["second"]}, "day2", "day1")
    changes = json.loads((tmp_path / "collections/observable-evidence.json").read_text())["changes"]
    assert [(e["event"], e["indicator"]) for e in changes] == [("Entered", "c.example"), ("Left", "b.example")]
    receipts = json.loads((tmp_path / "iocs/observable-history.json").read_text())["items"]
    assert receipts["domain:a.example"] == {"first": ["day1", "day1"], "second": ["day2", "day2"]}


def test_changes_distinguish_retention_cutoff_and_record_current_sources(tmp_path):
    a, b = indicator("a.example", "domain"), indicator("b.example", "domain")
    write_observable_evidence(tmp_path, [a], [], {a.key(): ["first"]}, "day1", None)
    write_observable_evidence(tmp_path, [b], [a], {b.key(): ["second"]}, "day2", "day1",
                              eligible_keys={a.key(), b.key()}, source_coverage={"first": {"state": "failed"}})
    evidence = json.loads((tmp_path / "collections/observable-evidence.json").read_text(encoding="utf-8"))
    assert next(x for x in evidence["changes"] if x["event"] == "Left")["membership_reason"] == "outside_main_feed"
    history = json.loads((tmp_path / "iocs/observable-history.json").read_text(encoding="utf-8"))
    assert history["current_sources"]["domain:b.example"] == ["second"]
    assert history["source_coverage"]["first"]["state"] == "failed"


def test_score_comparison_is_relative_to_previous_retained_snapshot(tmp_path):
    previous = replace(indicator("a.example", "domain"), score=60)
    current = replace(previous, score=80)
    write_observable_evidence(tmp_path, [current], [previous], {}, "day2", "day1")
    evidence = json.loads((tmp_path / "collections/observable-evidence.json").read_text(encoding="utf-8"))
    assert evidence["score_changes"]["domain:a.example"] == {"before": 60, "after": 80}
