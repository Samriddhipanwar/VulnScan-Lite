from unittest.mock import patch

from fastapi.testclient import TestClient

from api.main import app


client = TestClient(app)


@patch("api.main.get_scan")
def test_failed_scan_does_not_expose_internal_error(mock_get_scan):

    mock_get_scan.return_value = {
        "status": "failed",
        "error": "Internal database connection password details"
    }

    response = client.get(
        "/api/scan/123e4567-e89b-42d3-a456-426614174000/result"
    )

    assert response.status_code == 500

    assert response.json()["detail"] == (
        "Scan processing failed. Please try again later."
    )

    assert "password" not in response.text
    assert "database connection" not in response.text