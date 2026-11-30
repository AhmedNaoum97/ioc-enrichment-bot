import pytest
import requests

from ioc_bot import vt_client
from ioc_bot.errors import RateLimitError
from tests.fakes import FakeResponse

STATS = {"malicious": 3, "suspicious": 1, "harmless": 60, "undetected": 10}


@pytest.fixture(autouse=True)
def api_key(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "test-key")


def test_200_returns_stats(monkeypatch):
    payload = {"data": {"attributes": {"last_analysis_stats": STATS}}}
    monkeypatch.setattr(requests, "get", lambda *a, **kw: FakeResponse(200, payload))

    assert vt_client.lookup_virustotal("evil.com", "domain") == STATS


def test_builds_correct_url_header_and_timeout(monkeypatch):
    calls = {}

    def fake_get(url, headers, timeout):
        calls["url"] = url
        calls["headers"] = headers
        calls["timeout"] = timeout
        return FakeResponse(404)

    monkeypatch.setattr(requests, "get", fake_get)
    vt_client.lookup_virustotal("evil.com", "domain")

    assert calls["url"].endswith("/domains/evil.com")
    assert calls["headers"]["x-apikey"] == "test-key"
    assert calls["timeout"] == 10


def test_404_returns_none(monkeypatch):
    monkeypatch.setattr(requests, "get", lambda *a, **kw: FakeResponse(404))

    assert vt_client.lookup_virustotal("8.8.8.8", "ip") is None


def test_429_raises_rate_limit_error(monkeypatch):
    monkeypatch.setattr(requests, "get", lambda *a, **kw: FakeResponse(429))

    with pytest.raises(RateLimitError):
        vt_client.lookup_virustotal("8.8.8.8", "ip")


def test_500_raises_http_error(monkeypatch):
    monkeypatch.setattr(requests, "get", lambda *a, **kw: FakeResponse(500))

    with pytest.raises(requests.HTTPError):
        vt_client.lookup_virustotal("8.8.8.8", "ip")


def test_missing_key_raises_value_error(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)

    with pytest.raises(ValueError):
        vt_client.lookup_virustotal("8.8.8.8", "ip")


def test_unsupported_type_raises_value_error():
    with pytest.raises(ValueError):
        vt_client.lookup_virustotal("whatever", "unknown")