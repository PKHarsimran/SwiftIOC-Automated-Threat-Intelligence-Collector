import requests

from swiftioc.correlations import hash_audit, refresh, refresh_url_batch


def test_alias_audit_distinguishes_collisions_and_distinct_files():
    a, b = "1"*64, "2"*64
    a_md5, shared = "a"*32, "b"*32
    links = {a: {"aliases": {"md5": [a_md5, shared]}}, b: {"aliases": {"md5": [shared]}}}
    groups = [{"type": "md5", "indicator": h, "groups": ["Example"]} for h in (a_md5, shared)]
    result = hash_audit(groups, links, {"sha256:"+a})
    assert result["unique_matched_files"] == result["new_via_alias"] == 1
    assert result["ambiguous_excluded"] == 1
    assert [r["sha256"] for r in result["links"]] == [a]


def test_lookup_budget_and_cache_reuse():
    cache = {}
    stamp = "2026-10-01T12:00:00Z"
    assert refresh(cache, ["a", "a", "b"], str.upper, stamp, 1)["requests"] == 1
    assert refresh(cache, ["a", "b"], str.upper, stamp, 1)["requests"] == 1
    assert refresh(cache, ["a", "b"], str.upper, stamp, 1)["requests"] == 0
    assert cache["b"]["result"] == "B"


def test_url_batches_prioritize_without_starving_and_report_original_due():
    cache = {}
    status = refresh_url_batch(cache, ["a", "b", "c", "d"], {"d"}, str.upper,
                               "2026-10-01T12:00:00Z", 2)
    assert set(cache) == {"a", "d"}
    assert status == {"eligible": 4, "due": 4, "requests": 2}


def test_url_batch_stops_immediately_on_provider_error():
    calls = []
    def fail(value):
        calls.append(value)
        raise requests.Timeout()
    status = refresh_url_batch({}, ["a", "b"], {"b"}, fail, "2026-10-01T12:00:00Z", 4)
    assert calls == ["b"]
    assert status["requests"] == 1
    assert status.get("error") == "Timeout"


def test_scoped_url_budget_includes_archived_and_retained():
    from swiftioc.correlations import refresh_scoped_url_batch
    cache = {}
    result = refresh_scoped_url_batch(cache, {"r1", "r2", "a1", "a2"}, set(), {"r1", "r2"},
                                      str.upper, "2026-10-01T12:00:00Z", 2)
    assert result["requests"] == 2
    assert any(x.startswith("r") for x in cache)
    assert any(x.startswith("a") for x in cache)


def test_scoped_url_stops_on_provider_error():
    from swiftioc.correlations import refresh_scoped_url_batch
    calls = []
    def fail(value):
        calls.append(value)
        raise requests.Timeout()
    result = refresh_scoped_url_batch({}, {"r", "a"}, set(), {"r"}, fail, "2026-10-01T12:00:00Z", 2)
    assert result["requests"] == 1 and result.get("error") == "Timeout"
    assert len(calls) == 1


def test_archive_url_and_file_evidence_survive_main_feed_cutoff(tmp_path, monkeypatch):
    import gzip
    import json
    from swiftioc.correlations import build
    folder = tmp_path / "collections"
    iocs = tmp_path / "iocs"
    cache = tmp_path / "cache"
    folder.mkdir()
    iocs.mkdir()
    cache.mkdir()
    stamp = "2026-10-01T12:00:00Z"
    url, sha = "hxxps://example[.]org/file", "a" * 64
    (folder / "source-observations.json").write_text(json.dumps({"generated_at": stamp, "items": []}), encoding="utf-8")
    (folder / "observables.jsonl").write_text("", encoding="utf-8")
    (tmp_path / "group_evidence.json").write_text(json.dumps({"iocs": [], "evidence_history": {}}), encoding="utf-8")
    (iocs / "archive-manifest.json").write_text(json.dumps({"generated_at": stamp}), encoding="utf-8")
    with gzip.open(iocs / "archive.jsonl.gz", "wt", encoding="utf-8") as stream:
        for row in [{"type": "url", "indicator": url, "source": "urlhaus_recent_urls"},
                    {"type": "sha256", "indicator": sha, "source": "malwarebazaar_recent"}]:
            stream.write(json.dumps(row) + "\n")
    (cache / "state.json").write_text(json.dumps({"urls": {url: {"checked_at": stamp, "result": [{"sha256": sha}]}}}), encoding="utf-8")
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    build(tmp_path, cache, url_budget=0, network_budget=0, sample_budget=0)
    output = json.loads((folder / "ioc-correlations.json").read_text(encoding="utf-8"))
    assert output["coverage"]["urlhaus"]["archive_status"] == "available"
    assert output["delivery"][0]["url_scope"] == "archive"
    assert output["delivery"][0]["file_scope"] == "archive"
    assert output["url_checks"][url]["matches"] == 1


def test_hash_lookup_keeps_only_named_signatures():
    from swiftioc.correlations import lookup_sample
    from unittest.mock import Mock
    sha = "a" * 64
    session = Mock()
    for name, expected in [(" Example ", "Example"), (None, None), ("unknown", None), ("n/a", None)]:
        session.post.return_value.json.return_value = {
            "query_status": "ok", "data": [{"sha256_hash": sha, "signature": name}]}
        assert lookup_sample(session, "sha256:" + sha, "test") == [{"sha256": sha, "signature": expected}]


def test_backfill_uses_existing_budget_and_preserves_file_identity(tmp_path, monkeypatch):
    import json
    from swiftioc import correlations

    folder = tmp_path / "collections"
    cache = tmp_path / "cache"
    folder.mkdir()
    cache.mkdir()
    stamp = "2026-10-01T12:00:00Z"
    (folder / "source-observations.json").write_text(json.dumps({"generated_at": stamp, "items": []}))
    (folder / "observables.jsonl").write_text("")
    aliases = {str(i)*64: {"at": stamp, "aliases": {"md5": [str(i)*32]}} for i in range(10)}
    (cache / "state.json").write_text(json.dumps({"aliases": aliases}))
    groups = [{"type": "md5", "indicator": str(i)*32, "groups": ["Example"]} for i in range(10)]
    groups.extend({"type": "sha256", "indicator": f"{i:064x}", "groups": ["Example"]} for i in range(20))
    (tmp_path / "group_evidence.json").write_text(json.dumps({"iocs": groups}))
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "fixture")
    calls = []

    def lookup(session, value, key):
        calls.append(value)
        return [{"sha256": value.split(":")[1], "signature": "Example" if value.endswith("0"*64) else None}]

    monkeypatch.setattr(correlations, "lookup_sample", lookup)
    correlations.build(tmp_path, cache)
    assert len(calls) == 12
    assert calls[:9] == ["sha256:" + str(i)*64 for i in range(9)]
    audit = json.loads((folder / "ioc-correlations.json").read_text())["hash_audit"]
    assert audit["labeled_files"] == 1
    assert audit["unique_resolved_files"] == 13
    assert audit["resolved_group_hashes"] == 14
    assert sum("malware_label" in link for link in audit["links"]) == 2
    assert not any(link["currently_retained"] for link in audit["links"])
    state = json.loads((cache / "state.json").read_text())
    assert "signature" not in state["aliases"]["0"*64]["aliases"]
    calls.clear()

    def fail(session, value, key):
        calls.append(value)
        raise requests.Timeout()

    monkeypatch.setattr(correlations, "lookup_sample", fail)
    correlations.build(tmp_path, cache)
    assert calls == ["sha256:" + "9"*64]
    result = json.loads((folder / "ioc-correlations.json").read_text())
    assert result["coverage"]["malwarebazaar"]["requests"] == 1
    assert result["hash_audit"]["labeled_files"] == 1
