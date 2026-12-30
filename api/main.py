
from fastapi.responses import StreamingResponse
from api.pdf_report import generate_pdf_report
from fastapi.responses import FileResponse
from pathlib import Path
from fastapi.staticfiles import StaticFiles
from uuid import UUID, uuid4
from urllib.parse import urlparse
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
from scanner.fetcher import load_observations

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
LIVE_ALLOWED_HOST = "remix-skillbridge-5773.ai.studio"

class ScanRequest(BaseModel):
    url: HttpUrl

def validate_scan_id(scan_id: str):
    try:
        UUID(scan_id)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid scan ID format"
        )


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
        (
            item for item in observations
            if item.get("url", "").rstrip("/") == submitted_url
        ),
        None
    )

    live_scan = False

    if record is None:
        parsed = urlparse(submitted_url)

        try:
            port = parsed.port
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="Invalid URL port."
            )

        if (
            parsed.hostname != LIVE_ALLOWED_HOST
            or parsed.scheme.lower() != "https"
            or port not in (None, 443)
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise HTTPException(
                status_code=403,
                detail="Live scanning is restricted to the approved SkillBridge homepage over HTTPS."
            )

        live_scan = True

    scan_id = str(uuid4())

    save_scan(scan_id, submitted_url)

    try:
        if live_scan:
            task = run_scan.delay(
                scan_id,
                live_url=submitted_url
            )
        else:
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

    validate_scan_id(scan_id)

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

    validate_scan_id(scan_id)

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
            detail="Scan processing failed. Please try again later."
        )

    return {
        "scan_id": scan_id,
        "status": scan["status"],
        "result": scan["result"]
    }


@app.get("/api/scan/{scan_id}/pdf")
def download_scan_pdf(scan_id: str):
    
    validate_scan_id(scan_id)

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
