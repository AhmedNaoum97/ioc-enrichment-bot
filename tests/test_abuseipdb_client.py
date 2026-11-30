import pytest
import requests

from ioc_bot import abuseipdb_client
from ioc_bot.errors import RateLimitError
from tests.fakes import FakeResponse


@pytest.fixture(autouse=True)
def api_key(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")


def test_200_returns_summary(monkeypatch):
    payload = {
        "data": {
            "abuseConfidenceScore": 90,
            "totalReports": 42,
            "countryCode": "NL",
            "isp": "Example ISP",
        }
    }
    monkeypatch.setattr(requests, "get", lambda *a, **kw: FakeResponse(200, payload))

    assert abuseipdb_client.lookup_abuseipdb("1.2.3.4") == {
        "abuse_confidence": 90,
        "total_reports": 42,
        "country": "NL",
        "isp": "Example ISP",
    }


def test_sends_ip_key_and_timeout(monkeypatch):
    calls = {}

    def fake_get(url, headers, params, timeout):
        calls["headers"] = headers
        calls["params"] = params
        calls["timeout"] = timeout
        return FakeResponse(404)

    monkeypatch.setattr(requests, "get", fake_get)
    abuseipdb_client.lookup_abuseipdb("1.2.3.4")

    assert calls["params"]["ipAddress"] == "1.2.3.4"
    assert calls["headers"]["Key"] == "test-key"
    assert calls["timeout"] == 10


def test_404_returns_none(monkeypatch):
    monkeypatch.setattr(requests, "get", lambda *a, **kw: FakeResponse(404))

    assert abuseipdb_client.lookup_abuseipdb("1.2.3.4") is None


def test_429_raises_rate_limit_error(monkeypatch):
    monkeypatch.setattr(requests, "get", lambda *a, **kw: FakeResponse(429))

    with pytest.raises(RateLimitError):
        abuseipdb_client.lookup_abuseipdb("1.2.3.4")


def test_500_raises_http_error(monkeypatch):
    monkeypatch.setattr(requests, "get", lambda *a, **kw: FakeResponse(500))

    with pytest.raises(requests.HTTPError):
        abuseipdb_client.lookup_abuseipdb("1.2.3.4")


def test_missing_key_raises_value_error(monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)

    with pytest.raises(ValueError):
        abuseipdb_client.lookup_abuseipdb("1.2.3.4")