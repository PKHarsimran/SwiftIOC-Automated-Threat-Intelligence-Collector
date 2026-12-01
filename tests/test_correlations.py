from swiftioc.correlations import hash_audit, refresh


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
