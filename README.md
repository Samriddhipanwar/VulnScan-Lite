# VulnScan Lite

### Passive Website Security Health Scanner

VulnScan Lite is a web-based educational security assessment tool designed to analyze website security observations and generate easy-to-understand security reports.

It evaluates HTTP security headers, available TLS observations, website information and security recommendations. Users can view scan results through an interactive dashboard, track scan history and download PDF reports.

The application supports offline fixture-based scanning and a restricted live-scanning workflow with multiple safety protections.

## Features

- HTTP security header analysis
- TLS security observation analysis
- Website information and basic CMS hints
- Educational security scoring (0–100)
- Assessment coverage calculation
- Automated security recommendations
- Asynchronous scan processing using Celery and Redis
- Scan status tracking
- SQLite-based scan history
- PDF security report generation
- Redis-based API rate limiting
- URL validation and live-scanning restrictions
- Safe-fetching protections, including public IP validation, IP pinning, redirect validation and response size limits
- Automated testing using Pytest

## Screenshots

### 1. Main Dashboard

The dashboard displays scan statistics, website assessment controls and scan history.

![VulnScan Lite Dashboard](screenshots/01-dashboard.png)

### 2. Security Assessment Report

The report displays security findings, assessment coverage, scoring and recommendations.

![Security Assessment Report](screenshots/02-security-report.png)

### 3. PDF Report

VulnScan Lite also generates downloadable PDF security reports.

![PDF Security Report](screenshots/03-pdf-report.png)

---

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Frontend | HTML, CSS, JavaScript |
| Background task processing | Celery |
| Message broker | Redis |
| Task result backend | Redis |
| Database | SQLite |
| HTML parsing | BeautifulSoup4 |
| HTTP client | HTTPX |
| PDF generation | ReportLab |
| Image support | Pillow |
| Testing | Pytest |

## Project Architecture

```mermaid
flowchart TD
    A[User] --> B[Frontend Dashboard]
    B --> C[FastAPI]
    C --> D[URL Validation and Rate Limiting]

    D --> E{Matching Offline Fixture?}

    E -->|Yes| F[Offline Fixture]
    E -->|No| G[Restricted Live URL Validation]

    G --> H[Safe Fetcher]
    H --> I[Approved Live Homepage]

    F --> J[Celery Task Queue]
    I --> J

    J --> K[Redis]
    J --> L[Scanner Engine]

    L --> M[Security Header Analysis]
    L --> N[TLS Observations]
    L --> O[Website Information]

    M --> P[Scoring and Recommendations]
    N --> P
    O --> P

    P --> Q[SQLite Database]
    Q --> R[Dashboard and Report]
    R --> S[PDF Export]
```

## How It Works

1. The user submits a website URL through the dashboard.
2. FastAPI validates the submitted URL and checks API rate limits.
3. The application checks whether the URL matches an available offline fixture.
4. If a fixture exists, the corresponding observations are passed to the background task.
5. If no fixture exists, the application checks the restricted live-scanning allowlist.
6. Approved live requests are processed through the safe-fetching implementation.
7. Celery processes the scan asynchronously using Redis.
8. The scanner analyzes available security observations.
9. The scoring engine calculates the security score and assessment coverage.
10. Recommendations are generated based on identified findings.
11. Results and scan history are stored in SQLite.
12. Users can view scan results and download PDF reports.

## Scanning Logic and Detection Methods

VulnScan Lite uses passive observations collected from supported website responses.

### 1. HTTP Security Header Checks

The scanner checks the presence of three HTTP security headers:

| Header | Purpose |
|---|---|
| Content-Security-Policy (CSP) | Helps control which resources a browser can load. |
| Strict-Transport-Security (HSTS) | Instructs browsers to use HTTPS for future requests. |
| X-Frame-Options | Helps protect against clickjacking. |

Detection method:
- Header names are normalized to lowercase.
- A non-empty header value is marked as `pass`.
- A missing or empty header is marked as `fail`.
- HSTS is marked `unknown` for HTTP responses because it is evaluated on HTTPS responses.
- If a request fails, header checks are marked `unknown`.

The scanner checks header presence, not the quality of individual header policies.

### 2. Website Information and CMS Hints

The HTML parser uses BeautifulSoup to extract:

- Page title from the HTML `<title>` element.
- Meta description from `<meta name="description">`.
- Possible CMS information from `<meta name="generator">`.

These are informational observations, not confirmation of a particular CMS.

### 3. TLS Certificate Checks

The TLS module evaluates available certificate information:

- Certificate verification status.
- Availability and validity of the expiry date.
- Whether the certificate has expired.

Results are classified as `pass`, `fail` or `unknown`, depending on the available information.

TLS cipher strength and certificate expiry extraction from live connections are not currently implemented.

### 4. Result Classification

Each security observation uses one of three statuses:

| Status | Meaning |
|---|---|
| Pass | The implemented check succeeded. |
| Fail | The implemented check identified a failure. |
| Unknown | The check could not be reliably assessed. |

Unknown results are not treated as successful checks.

## Security Scoring

VulnScan Lite uses a simplified educational scoring system.

The scoring process starts with 100 points.

| Check | Deduction |
|---|---:|
| Each failed security header | 15 points |
| Failed TLS observation | 25 points |

The final score is restricted to the range 0–100.

### Security Ratings

| Score | Rating |
|---|---|
| 90–100 | Excellent |
| 75–89 | Good |
| 50–74 | Needs Improvement |
| Below 50 | Poor |

### Assessment Coverage

Assessment coverage represents the proportion of checks that produced an assessed result (`pass` or `fail`).

- Passed checks do not reduce the score.
- Failed checks apply the corresponding deduction.
- Unknown checks are not treated as passed checks.
- If no checks can be assessed, the score is reported as `Not Assessed`.

The score should always be interpreted alongside assessment coverage and individual findings.

This scoring system is educational and does not represent a comprehensive security certification.

## Safe Fetching and Security Protections

The live-fetching implementation includes several safeguards:

- HTTPS-only live scanning.
- Exact hostname allowlisting.
- URL and port validation.
- DNS resolution and public IP address validation.
- IP pinning to reduce DNS rebinding risks.
- TLS certificate verification.
- Manual redirect validation.
- Redirect count limits.
- Connection and response timeouts.
- Maximum response size limits.
- Environment proxy usage disabled for safe HTTP requests.

Live scanning is currently restricted to one explicitly configured homepage. It is not an unrestricted website scanner or a port-scanning tool.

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
│
├── scanner/
│   ├── core.py
│   ├── fetcher.py
│   ├── safe_fetcher.py
│   ├── live_fetcher.py
│   ├── headers.py
│   ├── tls.py
│   ├── html_parser.py
│   ├── scoring.py
│   └── recommendations.py
│
├── frontend/
│   ├── index.html
│   ├── report.html
│   ├── script.js
│   ├── report.js
│   └── style.css
│
├── fixtures/
│   ├── http_observations.json
│   └── url_cases.json
│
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

The application requires Redis, FastAPI and a Celery worker.

Use three separate terminals.

**Terminal 1 — Redis**

Make sure Redis is running:

```bash
sudo service redis-server start
```

**Terminal 2 — FastAPI server**

Activate your virtual environment and run:

```bash
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000 --reload
```

**Terminal 3 — Celery worker**

Activate the same virtual environment and run:

```bash
celery -A api.celery_app.celery_app worker --loglevel=info
```

### Access the Application

Dashboard:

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

The latest verified test run completed with:

- 119 tests passed.
- 1 dependency deprecation warning.

The warning relates to the Starlette TestClient and HTTPX integration and does not represent a failed test.

## Current Limitations

- Live scanning is restricted to one explicitly configured HTTPS homepage.
- The application does not support unrestricted live website scanning.
- TLS expiry and detailed cipher extraction are not yet implemented in the live-fetching workflow.
- CMS identification is based on available observations and should be treated as a hint.
- Security scoring is simplified and educational.
- Assessment coverage should be considered when interpreting security scores.
- The application is not a replacement for a professional security audit.

## Responsible Use

VulnScan Lite is designed for passive, educational website security assessment.

Only scan websites that you own or for which you have explicit authorization.

The live-scanning restrictions should not be bypassed or disabled. Do not use this project for unauthorized security testing, exploitation or disruptive activity.

## Author

**Samriddhi Panwar**

B.Tech – Computer Science and Engineering
Cyber Security Specialization

GitHub: https://github.com/Samriddhipanwar/VulnScan-Lite