
import json
from pathlib import Path
from scanner.tls import check_tls

# Load our sample website observations
fixture_path = Path("fixtures/http_observations.json")

records = json.loads(
    fixture_path.read_text(encoding="utf-8")
)

# Test TLS information for each sample
for record in records:
    result = check_tls(record.get("tls"))

    print("\nWebsite:", record["url"])
    print("Result:", result)
