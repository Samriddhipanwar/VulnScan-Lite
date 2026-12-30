import httpx
import pytest
from scanner.live_fetcher import fetch_live_observation


def test_fetch_live_observation_success(monkeypatch):
    fake_result = {
        "url": "https://remix-skillbridge-5773.ai.studio",
        "status_code": 200,
        "headers": {"content-type": "text/html"},
        "body": b"<html><title>Test</title></html>",
    }

    def fake_safe_fetch(url, client, allowed_hosts=None):
        return fake_result

    monkeypatch.setattr(
        "scanner.live_fetcher.safe_fetch",
        fake_safe_fetch,
    )

    result = fetch_live_observation("https://remix-skillbridge-5773.ai.studio")

    assert result["url"] == "https://remix-skillbridge-5773.ai.studio"
    assert result["status"] == 200
    assert result["headers"]["content-type"] == "text/html"
    assert "<title>Test</title>" in result["html"]
    assert result["tls"] is None
    assert result["fetch_error"] is None


def test_fetch_live_observation_handles_safe_fetch_error(monkeypatch):
    from scanner.safe_fetcher import SafeFetchError

    def fake_safe_fetch(url, client, allowed_hosts=None):
        raise SafeFetchError("Blocked URL")

    monkeypatch.setattr(
        "scanner.live_fetcher.safe_fetch",
        fake_safe_fetch,
    )

    result = fetch_live_observation("https://remix-skillbridge-5773.ai.studio")

    assert result["status"] is None
    assert result["headers"] == {}
    assert result["html"] == ""
    assert result["tls"] is None
    assert result["fetch_error"] == "Live website fetch failed."


def test_fetch_live_observation_handles_http_error(monkeypatch):
    def fake_safe_fetch(url, client, allowed_hosts=None):
        raise httpx.ConnectError("Connection failed")

    monkeypatch.setattr(
        "scanner.live_fetcher.safe_fetch",
        fake_safe_fetch,
    )

    result = fetch_live_observation("https://remix-skillbridge-5773.ai.studio")

    assert result["status"] is None
    assert result["fetch_error"] == "Live website fetch failed."


@pytest.mark.parametrize(
    "url",
    [
        "http://remix-skillbridge-5773.ai.studio",
        "https://remix-skillbridge-5773.ai.studio:8443",
        "https://remix-skillbridge-5773.ai.studio/login",
        "https://example.com",
    ],
)
def test_fetch_live_observation_rejects_unauthorized_urls(url):
    result = fetch_live_observation(url)

    assert result["status"] is None
    assert result["headers"] == {}
    assert result["html"] == ""
    assert result["fetch_error"] == "Live website fetch failed."