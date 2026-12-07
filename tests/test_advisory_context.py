from datetime import datetime, timezone
import requests
from swiftioc.advisory_context import targeted_advisories


class Response:
    def raise_for_status(self): pass
    def json(self): return []


class Session:
    def __init__(self): self.cves = []
    def get(self, url, params, headers, timeout):
        self.cves.append(params["cve_id"])
        return Response()


def test_targeted_advisories_budget_cache_negative_and_prioritize():
    now = datetime(2026, 12, 7, tzinfo=timezone.utc)
    cache, session = {}, Session()
    wanted = {f"CVE-2026-{number}" for number in (1000, 1001, 1002, 1003)}
    coverage = targeted_advisories(session, {}, wanted, {"CVE-2026-1003"}, cache, now, budget=2)
    assert coverage["requests"] == 2
    assert "CVE-2026-1003" in session.cves
    assert all(entry["record"] is None for entry in cache.values())
    targeted_advisories(session, {}, wanted, set(), cache, now, budget=2)
    assert len(set(session.cves)) == 4


def test_targeted_advisories_stop_on_failure_without_negative_cache():
    class Failing(Session):
        def get(self, url, params, headers, timeout):
            self.cves.append(params["cve_id"])
            raise requests.Timeout()
    cache, session = {}, Failing()
    result = targeted_advisories(session, {}, {"CVE-2026-1000", "CVE-2026-1001"}, set(), cache,
                                 datetime(2026, 12, 7, tzinfo=timezone.utc), budget=2)
    assert result["requests"] == 1
    assert result["error"] == "Timeout"
    assert cache == {}
