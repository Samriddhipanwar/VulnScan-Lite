
import os
import redis
from fastapi import HTTPException, Request


RATE_LIMIT = 5
RATE_WINDOW = 60

RATE_LIMIT_SCRIPT = """
local current_count = redis.call("INCR", KEYS[1])

if current_count == 1 then
    redis.call("EXPIRE", KEYS[1], ARGV[1])
end

return current_count
"""

redis_url = os.getenv("REDIS_URL")

if redis_url:
    redis_client = redis.Redis.from_url(
        redis_url,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=2,
        health_check_interval=30
    )
else:
    redis_client = redis.Redis(
        host="localhost",
        port=6379,
        db=2,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=2,
        health_check_interval=30
    )

def check_rate_limit(request: Request):
    client_ip = request.client.host if request.client else "unknown"
    key = f"rate_limit:scan:{client_ip}"

    try:
        current_count = redis_client.eval(
            RATE_LIMIT_SCRIPT,
            1,
            key,
            RATE_WINDOW
        )

    except redis.RedisError as error:
        raise HTTPException(
            status_code=503,
            detail="Rate limiting service unavailable"
        ) from error

    if current_count > RATE_LIMIT:
        raise HTTPException(
            status_code=429,
            detail="Too many scan requests. Please try again later."
        )
