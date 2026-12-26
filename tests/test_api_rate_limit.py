from unittest.mock import MagicMock, patch

import redis
from fastapi.testclient import TestClient

from api.main import app


client = TestClient(app)

TEST_URL = "https://secure.example.test"


@patch("api.main.run_scan.delay")
@patch("api.main.save_scan")
@patch("api.rate_limiter.redis_client.eval")
def test_scan_endpoint_allows_request(
    mock_eval,
    mock_save,
    mock_delay
):
    mock_eval.return_value = 1
    mock_delay.return_value = MagicMock(id="test-task-123")

    response = client.post(
        "/api/scan",
        json={"url": TEST_URL}
    )

    assert response.status_code == 200
    assert response.json()["status"] == "pending"
    mock_save.assert_called_once()
    mock_delay.assert_called_once()


@patch("api.rate_limiter.redis_client.eval")
def test_scan_endpoint_rejects_excess_requests(mock_eval):
    mock_eval.return_value = 6

    response = client.post(
        "/api/scan",
        json={"url": TEST_URL}
    )

    assert response.status_code == 429


@patch("api.rate_limiter.redis_client.eval")
def test_scan_endpoint_returns_503_when_redis_fails(mock_eval):
    mock_eval.side_effect = redis.RedisError(
        "Redis unavailable"
    )

    response = client.post(
        "/api/scan",
        json={"url": TEST_URL}
    )

    assert response.status_code == 503
 
