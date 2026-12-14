
from scanner.headers import check_security_headers, REQUIRED_HEADERS
from scanner.tls import check_tls
from scanner.html_parser import parse_html


def process_record(record):

    if not isinstance(record, dict):
        record = {}

    # Check whether the request failed
    if record.get("fetch_error"):

        header_results = [
            {
                "header": header,
                "status": "unknown",
                "evidence": "Request failed; headers could not be checked"
            }
            for header in REQUIRED_HEADERS
        ]

        tls_result = {
            "check_id": "tls_certificate",
            "status": "unknown",
            "evidence": "Request failed; TLS could not be checked"
        }

        html_result = parse_html(None)

    else:
        header_results = check_security_headers(
            record.get("headers", {})
        )

        # HSTS is evaluated on HTTPS responses
        url = record.get("url", "")

        if isinstance(url, str) and url.lower().startswith("http://"):
            for finding in header_results:
                if finding["header"] == "Strict-Transport-Security":
                    finding["status"] = "unknown"
                    finding["evidence"] = (
                        "HSTS is evaluated on HTTPS responses"
                    )

        tls_result = check_tls(record.get("tls"))

        html_result = parse_html(record.get("html", ""))

    report = {
        "url": record.get("url"),
        "http_status": record.get("status"),
        "fetch_error": record.get("fetch_error"),
        "security_headers": header_results,
        "tls": tls_result,
        "html_analysis": html_result
    }

    return report
