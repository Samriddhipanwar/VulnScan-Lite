
def calculate_security_score(report):

    score = 100
    deductions = []

    # Check security headers
    headers = report.get("security_headers", [])

    for header in headers:
        if header.get("status") == "fail":
            score -= 15
            deductions.append({
                "issue": header.get("header"),
                "deduction": 15
            })

    # Check TLS certificate
    tls = report.get("tls", {})

    if tls.get("status") == "fail":
        score -= 25
        deductions.append({
            "issue": "TLS certificate",
            "deduction": 25
        })

    # Keep score within valid range
    score = max(0, min(score, 100))

    # Determine security rating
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
        "deductions": deductions
    }
