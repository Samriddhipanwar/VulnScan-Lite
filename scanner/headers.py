
REQUIRED_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options"
]


def check_security_headers(headers):
    findings = []

    if not isinstance(headers, dict):
        headers = {}

    normalized_headers = {
        name.lower(): value.strip()
        for name, value in headers.items()
        if isinstance(value, str)
    }

    for header in REQUIRED_HEADERS:
        value = normalized_headers.get(header.lower())

        if value:
            status = "pass"
            evidence = "Header is present with a non-empty value"
        else:
            status = "fail"
            evidence = "Header is missing or empty"

        findings.append({
            "header": header,
            "status": status,
            "evidence": evidence
        })

    return findings
