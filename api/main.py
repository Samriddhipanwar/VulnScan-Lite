
from uuid import uuid4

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

# Temporary in-memory storage
scans = {}

# Load offline fixtures
observations = load_observations()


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

    # Generate report using the scanner core
    report = process_record(record)
     # Calculate the security score
    security_score = calculate_security_score(report)

    # Attach score to the report
    report["security_score"] = security_score

    # Generate security recommendations
    recommendations = generate_recommendations(report)

    # Attach recommendations to the report
    report["recommendations"] = recommendations

    scans[scan_id] = {
        "url": submitted_url,
        "status": "completed",
        "result": report
    }

    return {
        "message": "Offline scan completed successfully",
        "scan_id": scan_id,
        "url": submitted_url,
        "status": "completed"
    }


@app.get("/api/scan/{scan_id}/status")
def get_scan_status(scan_id: str):
    scan = scans.get(scan_id)

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan ID not found"
        )

    return {
        "scan_id": scan_id,
        "url": scan["url"],
        "status": scan["status"]
    }


@app.get("/api/scan/{scan_id}/result")
def get_scan_result(scan_id: str):
    scan = scans.get(scan_id)

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan ID not found"
        )

    if scan["status"] != "completed":
        raise HTTPException(
            status_code=400,
            detail="Scan is not completed yet"
        )

    return {
        "scan_id": scan_id,
        "url": scan["url"],
        "result": scan["result"]
    }
