
from uuid import uuid4
from api.job_queue import JobQueue

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, HttpUrl

from scanner.core import process_record
from scanner.fetcher import load_observations
from scanner.scoring import calculate_security_score
from scanner.recommendations import generate_recommendations

app = FastAPI(
    title="VulnScan Lite",
    description="A passive website security health scanner",
    version="1.0.0"
)
job_queue = JobQueue(worker_count=1)



# Load offline fixtures
observations = load_observations()

def process_scan(record):
    # Generate the security report
    report = process_record(record)

    # Calculate security score
    security_score = calculate_security_score(report)
    report["security_score"] = security_score

    # Generate recommendations
    recommendations = generate_recommendations(report)
    report["recommendations"] = recommendations

    return report


class ScanRequest(BaseModel):
    url: HttpUrl


@app.get("/")
def home():
    return {
        "message": "Welcome to VulnScan Lite!",
        "status": "API is running"
    }



@app.post("/api/scan")
def create_scan(request: ScanRequest):
    submitted_url = str(request.url).rstrip("/")

    # Find a matching offline fixture
    record = next(
        (
            item for item in observations
            if item.get("url", "").rstrip("/") == submitted_url
        ),
        None
    )

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="No offline fixture found for this URL"
        )

    scan_id = str(uuid4())

    # Add scan to background queue
    job_queue.add_job(
        scan_id,
        {
            "processor": process_scan,
            "record": record
        }
    )

    return {
        "message": "Scan job submitted successfully",
        "scan_id": scan_id,
        "url": submitted_url,
        "status": "pending"
    }



@app.get("/api/scan/{scan_id}/status")
def get_scan_status(scan_id: str):

    job = job_queue.get_job(scan_id)

    if job is None:
        raise HTTPException(
            status_code=404,
            detail="Scan ID not found"
        )

    return {
        "scan_id": scan_id,
        "status": job["status"]
    }




@app.get("/api/scan/{scan_id}/result")
def get_scan_result(scan_id: str):

    job = job_queue.get_job(scan_id)

    if job is None:
        raise HTTPException(
            status_code=404,
            detail="Scan ID not found"
        )

    if job["status"] in ["pending", "running"]:
        raise HTTPException(
            status_code=202,
            detail="Scan is still processing"
        )

    if job["status"] == "failed":
        raise HTTPException(
            status_code=500,
            detail=job["error"]
        )

    return {
        "scan_id": scan_id,
        "status": job["status"],
        "result": job["result"]
    }
