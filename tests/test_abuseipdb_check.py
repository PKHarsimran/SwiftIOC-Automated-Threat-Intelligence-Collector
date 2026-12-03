from unittest.mock import patch

import pytest
import requests

from swiftioc.abuseipdb_check import check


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
import json
from swiftioc.abuseipdb_check import local_matches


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
