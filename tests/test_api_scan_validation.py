from unittest.mock import patch

from fastapi.testclient import TestClient

from api.main import app


client = TestClient(app)


def test_invalid_scan_id_returns_400():
    endpoints = [
        "/api/scan/not-a-uuid/status",
        "/api/scan/not-a-uuid/result",
        "/api/scan/not-a-uuid/pdf",
    ]

    for endpoint in endpoints:
        response = client.get(endpoint)

        assert response.status_code == 400
        assert response.json()["detail"] == (
            "Invalid scan ID format"
        )


@patch("api.main.get_scan")
def test_valid_uuid_reaches_database(mock_get_scan):
    mock_get_scan.return_value = None

    response = client.get(
        "/api/scan/123e4567-e89b-42d3-a456-426614174000/status"
    )

    assert response.status_code == 404
    mock_get_scan.assert_called_once()