def calculate_security_score(report):

    score = 100
    deductions = []
    assessed_checks = 0
    total_checks = 0

    headers = report.get("security_headers", [])

    for header in headers:
        total_checks += 1
        status = header.get("status")

        if status in ("pass", "fail"):
            assessed_checks += 1

        if status == "fail":
            score -= 15
            deductions.append({
                "issue": header.get("header"),
                "deduction": 15
            })

    tls = report.get("tls", {})

    if tls:
        total_checks += 1
        tls_status = tls.get("status")

        if tls_status in ("pass", "fail"):
            assessed_checks += 1

        if tls_status == "fail":
            score -= 25
            deductions.append({
                "issue": "TLS certificate",
                "deduction": 25
            })

    coverage = (
        round((assessed_checks / total_checks) * 100)
        if total_checks else 0
    )

    if assessed_checks == 0:
        return {
            "score": None,
            "rating": "Not Assessed",
            "deductions": [],
            "coverage": coverage
        }

    score = max(0, min(score, 100))

    if score >= 90:
        rating = "Excellent"
    elif score >= 75:
        rating = "Good"
    elif score >= 50:
        rating = "Needs Improvement"
    else:
        rating = "Poor"

    return {
        "score": score,
        "rating": rating,
        "deductions": deductions,
        "coverage": coverage
    }
