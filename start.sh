#!/bin/sh
set -e

redis-server --daemonize yes

celery -A api.celery_app:celery_app worker \
    --loglevel=info \
    --concurrency=1 &

exec uvicorn api.main:app --host 0.0.0.0 --port "${PORT:-10000}"
