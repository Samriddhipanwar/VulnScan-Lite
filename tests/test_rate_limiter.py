
from unittest.mock import MagicMock, patch

import pytest
import redis
from fastapi import HTTPException

from api.rate_limiter import check_rate_limit


def test_allows_request_within_limit():
    request = MagicMock()
    request.client.host = "127.0.0.1"

    with patch("api.rate_limiter.redis_client") as mock_redis:
        mock_redis.eval.return_value = 1

        check_rate_limit(request)

        mock_redis.eval.assert_called_once()


def test_rejects_request_over_limit():
    request = MagicMock()
    request.client.host = "127.0.0.1"

    with patch("api.rate_limiter.redis_client") as mock_redis:
        mock_redis.eval.return_value = 6

        with pytest.raises(HTTPException) as error:
            check_rate_limit(request)

        assert error.value.status_code == 429


def test_redis_failure_returns_503():
    request = MagicMock()
    request.client.host = "127.0.0.1"

    with patch("api.rate_limiter.redis_client") as mock_redis:
        mock_redis.eval.side_effect = redis.RedisError(
            "Redis unavailable"
        )

        with pytest.raises(HTTPException) as error:
            check_rate_limit(request)

        assert error.value.status_code == 503

def test_redis_timeout_returns_503():
    request = MagicMock()
    request.client.host = "127.0.0.1"

    with patch("api.rate_limiter.redis_client") as mock_redis:
        mock_redis.eval.side_effect = redis.TimeoutError(
            "Redis timed out"
        )

        with pytest.raises(HTTPException) as error:
            check_rate_limit(request)

        assert error.value.status_code == 503
