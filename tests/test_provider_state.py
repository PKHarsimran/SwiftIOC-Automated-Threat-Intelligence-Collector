"""Persistent provider cooldowns must prevent waste across both collectors."""
import json
from datetime import datetime, timedelta, timezone

import pytest
import requests

from swiftioc.provider_state import ProviderPaused, ProviderSession


def test_rate_limit_persists_retry_after_and_blocks_other_component(tmp_path, monkeypatch):
    calls = []

    def get(_self, url, **kwargs):
        calls.append(url)
        response = requests.Response()
        response.status_code = 429
        response.headers["Retry-After"] = "7200"
        response._content = b'{"error":"monthly quota exceeded"}'
        return response

    monkeypatch.setattr(requests.Session, "get", get)
    path = tmp_path / "provider.json"
    groups = ProviderSession(path, "groups")
    groups.get("https://api-pro.ransomware.live/groups", headers={"X-API-KEY": "secret"})
    state = json.loads(path.read_text())
    assert state["calls_this_month"] == 1
    assert state["components"]["groups"]["rate_limit_kind"] == "quota"
    assert datetime.fromisoformat(state["retry_at"]) > datetime.now(timezone.utc) + timedelta(minutes=119)
    with pytest.raises(ProviderPaused):
        ProviderSession(path, "context").get("https://api-pro.ransomware.live/stats")
    assert len(calls) == 1
    assert "secret" not in path.read_text() and "monthly quota exceeded" not in path.read_text()


def test_completed_group_requests_are_reused_after_partial_refresh(tmp_path, monkeypatch):
    calls = []

    def get(_self, url, **kwargs):
        calls.append(url)
        response = requests.Response()
        response.status_code = 200
        response._content = b'{"ttps":["T1486"]}'
        return response

    monkeypatch.setattr(requests.Session, "get", get)
    path, cache = tmp_path / "state.json", tmp_path / "private"
    first = ProviderSession(path, "groups", checkpoint_dir=cache)
    first.get("https://api-pro.ransomware.live/groups/example")
    next_run = ProviderSession(path, "groups", checkpoint_dir=cache)
    assert next_run.get("https://api-pro.ransomware.live/groups/example").json() == {"ttps": ["T1486"]}
    assert len(calls) == 1 and next_run.calls == 0
    assert json.loads(path.read_text())["calls_this_month"] == 1


def test_budget_stops_requests_before_they_are_made(tmp_path, monkeypatch):
    monkeypatch.setenv("RANSOMWARE_MONTHLY_CALL_LIMIT", "0")
    monkeypatch.setattr(requests.Session, "get", lambda *a, **k: pytest.fail("Budget should prevent request"))
    session = ProviderSession(tmp_path / "state.json", "groups")
    with pytest.raises(ProviderPaused):
        session.get("https://api-pro.ransomware.live/groups")
    assert session.state["components"]["groups"]["status"] == "budget_paused"


def test_requests_are_paced_before_a_second_call(tmp_path, monkeypatch):
    clock = [100.0]
    sleeps = []
    monkeypatch.setattr("swiftioc.provider_state.time.monotonic", lambda: clock[0])
    monkeypatch.setattr("swiftioc.provider_state.time.sleep", lambda value: sleeps.append(value))
    def get(*args, **kwargs):
        response = requests.Response()
        response.status_code = 200
        response._content = b"{}"
        return response
    monkeypatch.setattr(requests.Session, "get", get)
    session = ProviderSession(tmp_path / "state.json", "groups")
    session.get("https://api-pro.ransomware.live/groups")
    clock[0] += 0.2
    session.get("https://api-pro.ransomware.live/iocs")
    assert sleeps[0] >= 0.9


def test_operator_reset_never_overrides_recorded_provider_retry(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    retry = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    path.write_text(json.dumps({"schema_version": 1, "retry_at": retry, "provider_retry_at": retry}))
    monkeypatch.setenv("RANSOMWARE_RESET_LOCAL_BACKOFF", "1")
    session = ProviderSession(path, "groups")
    with pytest.raises(ProviderPaused):
        session.check()


def test_completed_but_uncommitted_publication_recovers_measured_calls(tmp_path):
    from swiftioc.snapshot import publish
    public = tmp_path / "public"
    (public / "diagnostics").mkdir(parents=True)
    now = datetime.now(timezone.utc)
    (public / "diagnostics/run.json").write_text(json.dumps({"ts": now.isoformat()}))
    path = public / "diagnostics/ransomware-provider.json"
    path.write_text(json.dumps({"schema_version": 1, "month": now.strftime("%Y-%m"),
                                "calls_this_month": 579, "updated_at": now.isoformat(), "components": {}}))
    publish(public)
    path.write_text('{"schema_version":1,"month":"2000-01","calls_this_month":9999}')
    session = ProviderSession(path, "groups")
    assert session.state["calls_this_month"] == 579
