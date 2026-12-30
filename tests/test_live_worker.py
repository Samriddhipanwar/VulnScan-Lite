
from api.tasks import process_scan


def test_process_scan_handles_live_observation():
    record = {
        "url": "https://example.test",
        "status": 200,
        "headers": {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Frame-Options": "DENY",
        },
        "html": "<html><title>Demo</title></html>",
        "tls": None,
        "fetch_error": None,
    }

    report = process_scan(record)

    assert report["url"] == "https://example.test"
    assert report["http_status"] == 200
    assert report["tls"]["status"] == "unknown"
    assert report["security_score"]["score"] == 100
    assert report["recommendations"] == []


def test_process_scan_handles_live_fetch_failure():
    record = {
        "url": "https://example.test",
        "status": None,
        "headers": {},
        "html": "",
        "tls": None,
        "fetch_error": "Live website fetch failed.",
    }

    report = process_scan(record)

    assert report["fetch_error"] == "Live website fetch failed."
    assert report["tls"]["status"] == "unknown"
    assert report["security_score"]["score"] is None
    assert report["security_score"]["rating"] == "Not Assessed"
    assert report["security_score"]["coverage"] == 0
    assert report["recommendations"] == []
