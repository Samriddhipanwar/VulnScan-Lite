
# VulnScan Lite

### Passive Website Security Health Scanner

VulnScan Lite is a web-based educational security assessment tool that analyzes website security observations and generates an easy-to-understand security report.

It evaluates security headers, TLS observations, website information and security recommendations. Users can view scan results through a dashboard, track scan history and download PDF reports.

> **Current implementation:** Scans use bundled offline fixtures. Live remote website scanning is not enabled.

## Features

- Security header analysis
- TLS security observation analysis
- Website information and CMS hints
- Educational security scoring (0–100)
- Automated security recommendations
- Asynchronous scan processing using Celery and Redis
- Scan status tracking
- SQLite-based scan history
- PDF security report generation
- Redis-based API rate limiting
- Safe-fetching foundation with URL validation, public IP checks, IP pinning, redirect validation and response limits

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Frontend | HTML, CSS, JavaScript |
| Background jobs | Celery |
| Message broker and task backend | Redis |
| Database | SQLite |
| HTML parsing | BeautifulSoup4 |
| HTTP client | HTTPX |
| PDF generation | ReportLab |
| Testing | Pytest |

## Project Architecture

```mermaid
flowchart TD
    A[User] --> B[Frontend Dashboard]
    B --> C[FastAPI]
    C --> D[URL and Rate Limit Validation]
    D --> E[Offline Fixture Loader]
    E --> F[Celery Task Queue]
    F --> G[Redis]
    F --> H[Scanner Engine]
    H --> I[Security Header Analysis]
    H --> J[TLS Observation Analysis]
    H --> K[Website Information]
    I --> L[Scoring and Recommendations]
    J --> L
    K --> L
    L --> M[SQLite Database]
    M --> N[Dashboard and Report]
    N --> O[PDF Export]
```

## How It Works

1. The user submits a URL through the dashboard.
2. FastAPI validates the request and checks the rate limit.
3. The application looks for a matching offline fixture.
4. Celery processes the scan asynchronously using Redis.
5. The scanner analyzes the available observations.
6. The scoring engine calculates a security score.
7. Recommendations are generated.
8. Results and scan history are stored in SQLite.
9. Users can view the report and download a PDF.

## Security Scoring

The educational scoring system starts with 100 points.

| Check | Deduction |
|---|---:|
| Each failed security header | 15 points |
| Failed TLS observation | 25 points |

The final score is restricted to the range 0–100.

| Score | Rating |
|---|---|
| 90–100 | Excellent |
| 75–89 | Good |
| 50–74 | Needs Improvement |
| Below 50 | Poor |

This is a simplified educational score, not a comprehensive security certification. Unknown observations do not incur deductions, so the score should be interpreted alongside the individual findings.

## Project Structure

```text
VulnScan-Lite/
├── api/
│   ├── main.py
│   ├── celery_app.py
│   ├── tasks.py
│   ├── database.py
│   ├── rate_limiter.py
│   ├── job_queue.py
│   └── pdf_report.py
├── scanner/
│   ├── core.py
│   ├── fetcher.py
│   ├── safe_fetcher.py
│   ├── headers.py
│   ├── tls.py
│   ├── html_parser.py
│   ├── scoring.py
│   └── recommendations.py
├── frontend/
│   ├── index.html
│   ├── report.html
│   ├── script.js
│   ├── report.js
│   └── style.css
├── fixtures/
│   ├── http_observations.json
│   └── url_cases.json
├── tests/
├── reports/
├── requirements.txt
└── README.md
```

## Installation and Setup

### Prerequisites

- Python 3.10 or later
- Redis Server
- Git
- WSL Ubuntu or another supported Linux environment

### 1. Clone the repository

```bash
git clone https://github.com/Samriddhipanwar/VulnScan-Lite.git
cd VulnScan-Lite
```

### 2. Create and activate a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Start Redis

On Ubuntu:

```bash
sudo service redis-server start
```

Verify Redis:

```bash
redis-cli ping
```

Expected response:

```text
PONG
```

## Running the Application

Use three separate terminals.

**Terminal 1 — Redis**

Make sure Redis is running.

**Terminal 2 — FastAPI server**

Activate your virtual environment and run:

```bash
python -m uvicorn api.main:app --reload
```

**Terminal 3 — Celery worker**

Activate the same virtual environment and run:

```bash
celery -A api.celery_app.celery_app worker --loglevel=info
```

Open the dashboard:

http://127.0.0.1:8000/dashboard

API documentation:

http://127.0.0.1:8000/docs

## Available API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | API health/status |
| GET | `/dashboard` | Dashboard |
| GET | `/report` | Report page |
| POST | `/api/scan` | Submit a scan |
| GET | `/api/scan/{scan_id}/status` | Check scan status |
| GET | `/api/scan/{scan_id}/result` | Retrieve scan results |
| GET | `/api/scan/{scan_id}/pdf` | Download PDF report |
| GET | `/api/scans` | Retrieve scan history |

## Running Tests

Run the automated test suite:

```bash
python -m pytest -q
```

The project has previously passed 93 automated tests.

## Current Limitations

- Scan results currently come from bundled offline fixtures.
- Only URLs matching available fixtures can be scanned through the API.
- Live remote website scanning is not enabled.
- The safe-fetching module is implemented as a foundation but is not connected to live API scanning.
- The scoring system is educational and does not replace a professional security audit.
- CMS identification is based on available observations and should be treated as a hint.

## Responsible Use

VulnScan Lite is designed for passive, educational website security assessment.

Only assess websites you own or have explicit permission to test. Do not use this project for unauthorized security testing.

## Author

**Samriddhi Panwar**

B.Tech – Computer Science and Engineering
Cyber Security Specialization

GitHub: https://github.com/Samriddhipanwar/VulnScan-Lite
