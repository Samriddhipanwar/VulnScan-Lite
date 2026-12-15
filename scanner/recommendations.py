
HEADER_RECOMMENDATIONS = {
    "Content-Security-Policy": (
        "Configure a Content Security Policy (CSP) "
        "to help control which resources the browser can load."
    ),
    "Strict-Transport-Security": (
        "Configure HTTP Strict Transport Security (HSTS) "
        "on your HTTPS website."
    ),
    "X-Frame-Options": (
        "Configure X-Frame-Options to help prevent "
        "unauthorized framing of your website."
    )
}


def generate_recommendations(report):

    recommendations = []

    # Check security headers
    headers = report.get("security_headers", [])

    for header in headers:
        if header.get("status") == "fail":

            header_name = header.get("header")

            recommendations.append({
                "issue": header_name,
                "priority": "High",
                "recommendation": HEADER_RECOMMENDATIONS.get(
                    header_name,
                    "Review this missing security header."
                )
            })

    # Check TLS certificate
    tls = report.get("tls", {})

    if tls.get("status") == "fail":
        recommendations.append({
            "issue": "TLS certificate",
            "priority": "High",
            "recommendation": (
                "Review the TLS certificate and ensure "
                "it is valid, trusted and not expired."
            )
        })

    return recommendations
