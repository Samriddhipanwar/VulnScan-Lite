from api.celery_app import celery_app

from scanner.core import process_record
from scanner.scoring import calculate_security_score
from scanner.recommendations import generate_recommendations
from scanner.live_fetcher import fetch_live_observation
from api.database import update_scan


def process_scan(record):
    report = process_record(record)

    security_score = calculate_security_score(report)
    report["security_score"] = security_score

    recommendations = generate_recommendations(report)
    report["recommendations"] = recommendations

    return report


@celery_app.task(name="api.tasks.test_task")
def test_task():
    return "Celery is working with VulnScan Lite!"


@celery_app.task(name="api.tasks.run_scan")
def run_scan(scan_id, record=None, live_url=None):

    update_scan(scan_id, "running")

    try:
        if live_url is not None:
            record = fetch_live_observation(live_url)

        if not isinstance(record, dict):
            raise ValueError("Invalid scan observation.")

        result = process_scan(record)

        update_scan(
            scan_id,
            "completed",
            result=result
        )

        return result

    except Exception as error:
        update_scan(
            scan_id,
            "failed",
            error=str(error)
        )
        raise
