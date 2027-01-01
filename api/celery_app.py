import os
from celery import Celery

redis_url = os.getenv("REDIS_URL")

celery_app = Celery(
    "vulnscan",
    broker=os.getenv(
        "CELERY_BROKER_URL",
        redis_url or "redis://localhost:6379/0"
    ),
    backend=os.getenv(
        "CELERY_RESULT_BACKEND",
        redis_url or "redis://localhost:6379/1"
    ),
    include=["api.tasks"]
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="Asia/Kolkata",
    enable_utc=True
)
