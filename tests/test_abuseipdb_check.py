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
