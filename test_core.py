
import json
from pathlib import Path

from scanner.core import process_record
from scanner.fetcher import load_observations

# Load offline observations
records = load_observations()

all_reports = []

# Process every observation
for record in records:
    report = process_record(record)
    all_reports.append(report)

# Verify the number of reports
assert len(all_reports) == len(records)

# Verify report structure
for report in all_reports:
    assert "url" in report
    assert "security_headers" in report
    assert "tls" in report
    assert "html_analysis" in report

# Verify timeout handling
timeout_report = next(
    report for report in all_reports
    if report["fetch_error"] == "timeout"
)

assert timeout_report["tls"]["status"] == "unknown"

for finding in timeout_report["security_headers"]:
    assert finding["status"] == "unknown"

# Create reports folder
reports_folder = Path("reports")
reports_folder.mkdir(exist_ok=True)

# Save JSON report
output_file = reports_folder / "scan_report.json"

output_file.write_text(
    json.dumps(all_reports, indent=4),
    encoding="utf-8"
)

# Verify saved report
saved_reports = json.loads(
    output_file.read_text(encoding="utf-8")
)

assert len(saved_reports) == len(records)

print("All core tests passed!")
print("Total websites processed:", len(all_reports))
print("JSON report saved at:", output_file)
