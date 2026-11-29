"""Persistent, secret-free ransomware.live retry and call-budget receipts."""
from __future__ import annotations

import json
import hashlib
import os
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlparse

import requests

from .writers import write_json_document


class ProviderPaused(requests.RequestException):
    """No request was made because the shared provider cooldown is active."""


def _date(value: object) -> datetime | None:
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return stamp.astimezone(timezone.utc) if stamp.tzinfo else None
    except ValueError:
        return None


class ProviderSession(requests.Session):
    """Account for every attempted call, including failed refreshes.

    Counters start at the first deployment of this receipt and are a local
    estimate, not the provider's authoritative billing/quota counter.
    """
    def __init__(self, path: Path, component: str, *, checkpoint_dir: Path | None = None):
        super().__init__()
        self.path, self.component = path, component
        self.checkpoint_dir = checkpoint_dir
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
            self.state = state if isinstance(state, dict) and state.get("schema_version") == 1 else {}
        except (OSError, ValueError):
            self.state = {}
        self.now = datetime.now(timezone.utc)
        # A collection may finish and cache its complete generation but fail
        # later while pushing/deploying. Recover measured calls from that
        # immutable receipt instead of rolling the budget counter back.
        for directory in (path.parent.parent / "snapshots").glob("*"):
            if not directory.is_dir() or len(directory.name) != 64:
                continue
            try:
                raw = (directory / "manifest.json").read_bytes()
                if hashlib.sha256(raw).hexdigest() != directory.name:
                    continue
                entry = json.loads(raw)["files"]["diagnostics/ransomware-provider.json"]
                receipt_bytes = (directory / "diagnostics/ransomware-provider.json").read_bytes()
                if hashlib.sha256(receipt_bytes).hexdigest() != entry["sha256"]:
                    continue
                recovered = json.loads(receipt_bytes)
                if recovered.get("month") != self.now.strftime("%Y-%m"):
                    continue
                current_calls = int(self.state.get("calls_this_month", 0)) if self.state.get("month") == recovered["month"] else 0
                calls = max(current_calls, int(recovered.get("calls_this_month", 0)))
                if (_date(recovered.get("updated_at")) or datetime.min.replace(tzinfo=timezone.utc)) > (
                    _date(self.state.get("updated_at")) or datetime.min.replace(tzinfo=timezone.utc)
                ):
                    self.state = recovered
                self.state["calls_this_month"] = calls
            except (OSError, ValueError, KeyError, TypeError):
                continue
        if self.state.get("month") != self.now.strftime("%Y-%m"):
            self.state.update(month=self.now.strftime("%Y-%m"), calls_this_month=0)
        self.state.update(schema_version=1, counter_scope="Locally measured attempts; provider usage may be higher")
        self.state.setdefault("components", {})
        self.calls = 0
        self.last_request_at: float | None = None
        self.interval = max(1.1, float(os.environ.get("RANSOMWARE_REQUEST_INTERVAL", "1.2")))
        self.response_dates: list[datetime] = []
        self.limit = int(os.environ.get("RANSOMWARE_MONTHLY_CALL_LIMIT", "25000"))
        if os.environ.get("RANSOMWARE_RESET_LOCAL_BACKOFF") == "1":
            # Operator-requested recovery after an implementation/key change.
            # A recorded provider Retry-After always takes precedence.
            server_retry = _date(self.state.get("provider_retry_at"))
            if not server_retry or server_retry <= self.now:
                self.state.pop("retry_at", None)
                self.save()

    def save(self) -> None:
        self.state["updated_at"] = datetime.now(timezone.utc).isoformat()
        write_json_document(self.path, self.state)

    def check(self) -> None:
        now = datetime.now(timezone.utc)
        retry = _date(self.state.get("retry_at"))
        if retry and now < retry:
            raise ProviderPaused(f"Provider cooldown until {retry.isoformat()}; 0 requests")
        if self.calls >= 1002 or self.state["calls_this_month"] >= self.limit:
            self.state["components"].setdefault(self.component, {}).update(status="budget_paused", reason="local_budget")
            self.save()
            raise ProviderPaused("Configured ransomware.live call budget reached")

    def get(self, url, **kwargs):
        checkpoint = None
        if self.checkpoint_dir and re_cacheable(url):
            checkpoint = self.checkpoint_dir / (hashlib.sha256(url.encode()).hexdigest() + ".json")
            try:
                item = json.loads(checkpoint.read_text(encoding="utf-8"))
                stamp = _date(item.get("saved_at"))
                age = datetime.now(timezone.utc) - stamp if stamp else timedelta(days=2)
                if stamp is not None and timedelta(0) <= age < timedelta(hours=24):
                    self.response_dates.append(stamp)
                    response = requests.Response()
                    response.status_code = 200
                    response._content = json.dumps(item["payload"]).encode()
                    response.encoding = "utf-8"
                    return response
            except (OSError, ValueError, KeyError):
                pass
        self.check()
        if self.last_request_at is not None:
            time.sleep(max(0, self.interval - (time.monotonic() - self.last_request_at)))
        self.last_request_at = time.monotonic()
        self.calls += 1
        self.state["calls_this_month"] += 1
        receipt = self.state["components"].setdefault(self.component, {})
        receipt.update(last_attempt_at=datetime.now(timezone.utc).isoformat(), status="refreshing")
        self.save()
        try:
            response = super().get(url, **kwargs)
        except requests.RequestException:
            self.failed("network_error")
            raise
        receipt["http_status"] = response.status_code
        if response.status_code == 429:
            self.failed("rate_limited", response)
        elif response.status_code in (401, 403):
            self.failed("access_denied", response)
        elif response.status_code >= 500:
            self.failed("provider_error", response)
        if response.status_code == 429 and len(response.content) < 10000:
            # Only a category is saved, never provider text or credentials.
            message = response.text.lower()
            receipt["rate_limit_kind"] = "quota" if any(word in message for word in ("quota", "monthly", "credits")) else "unspecified"
        if checkpoint and 200 <= response.status_code < 300 and len(response.content) <= 5_000_000:
            write_json_document(checkpoint, {"saved_at": datetime.now(timezone.utc).isoformat(), "payload": response.json()})
        if 200 <= response.status_code < 300:
            self.response_dates.append(datetime.now(timezone.utc))
        # Preserve only endpoint category, never query strings or request headers.
        receipt["endpoint"] = urlparse(url).path.strip("/").split("/")[0][:40]
        self.save()
        return response

    def failed(self, reason: str, response=None) -> None:
        now = datetime.now(timezone.utc)
        receipt = self.state["components"].setdefault(self.component, {})
        failures = min(int(receipt.get("consecutive_failures", 0)) + 1, 10)
        delay = timedelta(hours=24) if reason == "access_denied" else timedelta(minutes=min(1440, 5 * 2 ** (failures - 1)))
        retry = now + delay
        if response is not None:
            value = response.headers.get("Retry-After", "")
            try:
                advertised = now + timedelta(seconds=max(0, int(value)))
            except (ValueError, TypeError):
                try:
                    advertised = parsedate_to_datetime(value)
                    if advertised.tzinfo is None:
                        advertised = advertised.replace(tzinfo=timezone.utc)
                except (ValueError, TypeError):
                    advertised = now
            retry = max(retry, advertised)
            if advertised > now:
                self.state["provider_retry_at"] = advertised.isoformat()
        receipt.update(status="degraded", reason=reason, consecutive_failures=failures,
                       attempt_calls=self.calls, next_retry_at=retry.isoformat())
        self.state["retry_at"] = retry.isoformat()
        self.save()
    def succeeded(self, snapshot_at: str) -> None:
        self.state["components"][self.component] = {
            "status": "current", "last_attempt_at": datetime.now(timezone.utc).isoformat(),
            "last_success_at": datetime.now(timezone.utc).isoformat(), "provider_snapshot_at": snapshot_at,
            "attempt_calls": self.calls, "consecutive_failures": 0,
        }
        self.state.pop("retry_at", None)
        self.state.pop("provider_retry_at", None)
        self.save()


def re_cacheable(url: str) -> bool:
    path = urlparse(url).path
    return path in ("/groups", "/iocs") or path.startswith(("/groups/", "/iocs/"))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Print the secret-free provider attempt receipt")
    parser.add_argument("--state", type=Path, default=Path("public/diagnostics/ransomware-provider.json"))
    args = parser.parse_args()
    try:
        state = json.loads(args.state.read_text(encoding="utf-8"))
        print("### Ransomware.live provider health\n")
        print(f"Local measured attempts this month: {state.get('calls_this_month', 0)} (not authoritative provider quota).")
        for name, receipt in state.get("components", {}).items():
            print(f"- {name}: {receipt.get('status', 'unknown')}; reason: {receipt.get('reason', 'none')}; "
                  f"last completed refresh: {receipt.get('last_success_at', 'not recorded')}")
        if state.get("retry_at"):
            print(f"- Shared provider retry after: {state['retry_at']}")
    except (OSError, ValueError):
        print("Provider receipt unavailable; consult each sidecar's generated_at.")
