import httpx

from scanner.live_fetcher import fetch_live_observation


def test_fetch_live_observation_success(monkeypatch):
    fake_result = {
        "url": "https://example.test",
        "status_code": 200,
        "headers": {"content-type": "text/html"},
        "body": b"<html><title>Test</title></html>",
    }

    def fake_safe_fetch(url, client):
        return fake_result

    monkeypatch.setattr(
        "scanner.live_fetcher.safe_fetch",
        fake_safe_fetch,
    )

    result = fetch_live_observation("https://example.test")

    assert result["url"] == "https://example.test"
    assert result["status"] == 200
    assert result["headers"]["content-type"] == "text/html"
    assert "<title>Test</title>" in result["html"]
    assert result["tls"] is None
    assert result["fetch_error"] is None


def test_fetch_live_observation_handles_safe_fetch_error(monkeypatch):
    from scanner.safe_fetcher import SafeFetchError

    def fake_safe_fetch(url, client):
        raise SafeFetchError("Blocked URL")

    monkeypatch.setattr(
        "scanner.live_fetcher.safe_fetch",
        fake_safe_fetch,
    )

    result = fetch_live_observation("https://example.test")

    assert result["status"] is None
    assert result["headers"] == {}
    assert result["html"] == ""
    assert result["tls"] is None
    assert result["fetch_error"] == "Live website fetch failed."


def test_fetch_live_observation_handles_http_error(monkeypatch):
    def fake_safe_fetch(url, client):
        raise httpx.ConnectError("Connection failed")

    monkeypatch.setattr(
        "scanner.live_fetcher.safe_fetch",
        fake_safe_fetch,
    )

    result = fetch_live_observation("https://example.test")

    assert result["status"] is None
    assert result["fetch_error"] == "Live website fetch failed."
