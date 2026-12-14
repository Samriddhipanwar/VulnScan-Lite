
import json
from pathlib import Path

from scanner.core import process_record
from scanner.fetcher import load_observations

# Load observations through fetcher.py
records = load_observations()

all_reports = []

# Process every observation
for record in records:
    report = process_record(record)
    all_reports.append(report)

# Create reports folder if needed
reports_folder = Path("reports")
reports_folder.mkdir(exist_ok=True)

# Save JSON report
output_file = reports_folder / "scan_report.json"

output_file.write_text(
    json.dumps(all_reports, indent=4),
    encoding="utf-8"
)

print("Scan completed successfully!")
print("Total websites processed:", len(all_reports))
print("Report saved at:", output_file)
