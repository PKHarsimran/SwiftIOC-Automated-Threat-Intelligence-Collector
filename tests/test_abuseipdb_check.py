import json
from unittest.mock import patch

import pytest
import requests

from swiftioc.abuseipdb_check import check, local_matches


def test_check_validates_input_and_provider_identity():
    with pytest.raises(ValueError):
        check("127.0.0.1", "secret")
    with patch("swiftioc.abuseipdb_check.requests.get") as get:
        get.return_value.json.return_value = {"data": {"ipAddress": "198.51.100.4"}}
        with pytest.raises(ValueError):
            check("8.8.8.8", "secret")
        assert get.call_args.kwargs["allow_redirects"] is False
        get.return_value.json.return_value = {"data": {"ipAddress": "8.8.8.8"}}
        assert check("8[.]8[.]8[.]8", "secret")["ipAddress"] == "8.8.8.8"


def test_provider_error_propagates():
    with patch("swiftioc.abuseipdb_check.requests.get", side_effect=requests.Timeout):
        with pytest.raises(requests.Timeout):
            check("8.8.8.8", "secret")


def test_local_matches_distinguishes_exact_and_containing_ranges(tmp_path):
    path = tmp_path / "feed.jsonl"
    rows = [
        {"indicator": "8[.]8[.]8[.]8", "type": "ipv4", "source": "a"},
        {"indicator": "8[.]8[.]8[.]0/24", "type": "ipv4_cidr", "source": "b"},
        {"indicator": "8[.]8[.]4[.]0/24", "type": "ipv4_cidr", "source": "c"},
    ]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf8")
    result = local_matches("8.8.8.8", path)
    assert [row["source"] for row in result["exact"]] == ["a"]
    assert [row["source"] for row in result["ranges"]] == ["b"]
    assert not local_matches("8.8.8.8", tmp_path / "missing")["available"]


def test_group_batch_deduplicates_and_keeps_group_evidence(tmp_path, monkeypatch):
    from swiftioc.abuseipdb_check import main

    public = tmp_path / "public"
    public.mkdir()
    (public / "group_evidence.json").write_text(json.dumps({
        "generated_at": "snapshot",
        "iocs": [
            {"type": "ipv4", "indicator": "8.8.8.8", "groups": ["alpha"]},
            {"type": "ipv4", "indicator": "8[.]8[.]8[.]8", "groups": ["beta"]},
            {"type": "ipv4", "indicator": "127.0.0.1", "groups": ["ignored"]},
            {"type": "ipv4", "indicator": "9.9.9.9", "groups": ["gamma"]},
        ],
    }), encoding="utf8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "secret")
    monkeypatch.setattr("sys.argv", ["check", "group-ips", "--limit", "1", "--output", "result.json"])
    with patch("swiftioc.abuseipdb_check.check", side_effect=lambda ip, *_: {"ipAddress": ip}) as api:
        assert main() == 0
    result = json.loads((tmp_path / "result.json").read_text())
    assert result["eligible"] == 2
    assert result["checked"] == 1
    assert result["results"][0]["reported_groups"] == ["alpha", "beta"]
    assert api.call_count == 1


def test_top_candidates_deduplicate_rank_and_rotate(tmp_path):
    from swiftioc.abuseipdb_check import daily_candidates, top_ip_candidates
    feed = tmp_path / "feed.jsonl"
    rows = [
        {"type": "ipv4", "indicator": "8.8.8.8", "score": 90},
        {"type": "ipv4", "indicator": "9.9.9.9", "score": 80},
        {"type": "ipv4", "indicator": "8[.]8[.]8[.]8", "score": 70},
        {"type": "ipv4", "indicator": "127.0.0.1", "score": 100},
    ]
    feed.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf8")
    candidates = top_ip_candidates(feed, {"iocs": [
        {"type": "ipv4", "indicator": "8.8.8.8", "groups": ["example"]}
    ]})
    assert [item["ip"] for item in candidates] == ["8.8.8.8", "9.9.9.9"]
    assert candidates[0]["reported_groups"] == ["example"]
    assert daily_candidates(candidates, 0, 1)[0]["ip"] == "8.8.8.8"
    assert daily_candidates(candidates, 1, 1)[0]["ip"] == "9.9.9.9"
    assert daily_candidates([], 0, 25) == []


def test_private_evidence_summary_separates_provider_and_local_context():
    from swiftioc.abuseipdb_check import enrich_result
    provider = {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 40,
                "totalReports": 3, "lastReportedAt": "2026-12-01T00:00:00Z"}
    local = {"available": True, "exact": [{"source": "feed"}], "ranges": [{"source": "network"}]}
    result = enrich_result(provider, local, ["example"], 30)
    summary = result["evidence_summary"]
    assert summary["abuseipdb"]["total_reports"] == 3
    assert summary["abuseipdb"]["distinct_reporters"] is None
    assert summary["exact_feed_matches"] == summary["containing_network_matches"] == 1
    assert summary["reported_ransomware_groups"] == ["example"]
    assert result["abuseipdb"] is provider
