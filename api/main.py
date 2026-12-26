
from fastapi.responses import StreamingResponse
from api.pdf_report import generate_pdf_report
from fastapi.responses import FileResponse
from pathlib import Path
from fastapi.staticfiles import StaticFiles
from uuid import uuid4
from api.tasks import run_scan
from api.rate_limiter import check_rate_limit
from api.database import (
    init_db,
    create_scan as save_scan,
    update_scan,
    get_scan,
    get_all_scans,
)
from fastapi import FastAPI, HTTPException, Depends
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
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

app.mount(
    "/static",
    StaticFiles(directory=FRONTEND_DIR),
    name="static"
)
# Initialize persistent database
init_db()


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
@app.get("/dashboard")
def dashboard():
    return FileResponse(FRONTEND_DIR / "index.html")

@app.get("/report")
def report_page():
    return FileResponse(FRONTEND_DIR / "report.html")


@app.post("/api/scan")
def create_scan(
    request: ScanRequest,
    _: None = Depends(check_rate_limit)
):
    submitted_url = str(request.url).rstrip("/")

    record = next(
        (item for item in observations
         if item.get("url", "").rstrip("/") == submitted_url),
        None
    )

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="No offline fixture found for this URL"
        )

    scan_id = str(uuid4())

    save_scan(scan_id, submitted_url)

    try:
        task = run_scan.delay(scan_id, record)

    except Exception as error:
        update_scan(
            scan_id,
            "failed",
            error=f"Could not queue scan: {error}"
        )

        raise HTTPException(
            status_code=503,
            detail="Scan queue is unavailable"
        ) from error

    return {
        "message": "Scan job submitted successfully",
        "scan_id": scan_id,
        "task_id": task.id,
        "url": submitted_url,
        "status": "pending"
    }




@app.get("/api/scan/{scan_id}/status")
def get_scan_status(scan_id: str):

    scan = get_scan(scan_id)

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan ID not found"
        )

    return {
        "scan_id": scan_id,
        "status": scan["status"]
    }

@app.get("/api/scan/{scan_id}/result")
def get_scan_result(scan_id: str):

    scan = get_scan(scan_id)

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan ID not found"
        )

    if scan["status"] in ["pending", "running"]:
        raise HTTPException(
            status_code=202,
            detail="Scan is still processing"
        )

    if scan["status"] == "failed":
        raise HTTPException(
            status_code=500,
            detail=scan["error"]
        )

    return {
        "scan_id": scan_id,
        "status": scan["status"],
        "result": scan["result"]
    }


@app.get("/api/scan/{scan_id}/pdf")
def download_scan_pdf(scan_id: str):

    scan = get_scan(scan_id)

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan not found"
        )

    if scan["status"] != "completed":
        raise HTTPException(
            status_code=409,
            detail="Scan is not completed yet"
        )

    pdf_buffer = generate_pdf_report(scan["result"])

    return StreamingResponse(
        pdf_buffer,
        media_type="application/pdf",
        headers={
            "Content-Disposition":
                f'attachment; filename="vulnscan-report-{scan_id}.pdf"'
        }
    )



@app.get("/api/scans")
def get_scan_history():

    scans = get_all_scans()

    return {
        "total_scans": len(scans),
        "scans": scans
    }