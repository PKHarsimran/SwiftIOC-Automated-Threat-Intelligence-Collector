import json
from datetime import datetime, timezone
from swiftioc import indicator_warnings as w


class Response:
    def raise_for_status(self): pass
    def iter_content(self, size):
        yield json.dumps({"type": "cidr", "category": "known", "version": 1, "list": ["8.8.8.0/24"]}).encode()


class Session:
    def __init__(self): self.calls = 0
    def get(self, *args, **kwargs):
        self.calls += 1
        return Response()


def test_warning_lists_match_only_addresses_and_use_cached_results(tmp_path, monkeypatch):
    monkeypatch.setattr(w, "LISTS", {"example": "https://example.test/list.json"})
    folder = tmp_path / "collections"
    folder.mkdir()
    (folder / "observables.jsonl").write_text('\n'.join(json.dumps(x) for x in [
        {"type": "ipv4", "indicator": "8[.]8[.]8[.]8"},
        {"type": "ipv4", "indicator": "1[.]1[.]1[.]1"},
        {"type": "domain", "indicator": "example.org"}]), encoding="utf-8")
    session = Session()
    now = datetime(2026, 12, 7, tzinfo=timezone.utc)
    w.build(tmp_path, tmp_path / "cache", session=session, now=now)
    result = json.loads((folder / "indicator-warnings.json").read_text(encoding="utf-8"))
    assert result["items"] == {"ipv4:8[.]8[.]8[.]8": ["example"]}
    w.build(tmp_path, tmp_path / "cache", session=session, now=now)
    assert session.calls == 1


def test_warning_lists_keep_stale_cache_on_failure(tmp_path, monkeypatch):
    import requests
    monkeypatch.setattr(w, "LISTS", {"example": "https://example.test/list.json"})
    folder = tmp_path / "collections"
    folder.mkdir()
    (folder / "observables.jsonl").write_text(json.dumps({"type": "ipv4", "indicator": "8[.]8[.]8[.]8"}), encoding="utf-8")
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "warninglists.json").write_text(json.dumps({"example": {"checked_at": "2026-01-01T00:00:00+00:00", "networks": ["8.8.8.0/24"]}}), encoding="utf-8")
    class Failed:
        def get(self, *args, **kwargs): raise requests.Timeout()
    w.build(tmp_path, cache, session=Failed(), now=datetime(2026, 12, 7, tzinfo=timezone.utc))
    result = json.loads((folder / "indicator-warnings.json").read_text(encoding="utf-8"))
    assert result["sources"]["example"]["status"] == "stale"
    assert result["items"]["ipv4:8[.]8[.]8[.]8"] == ["example"]
