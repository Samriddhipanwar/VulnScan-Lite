from datetime import datetime, timezone


def unknown_result(message):
    return {
        "check_id": "tls_certificate",
        "status": "unknown",
        "evidence": message
    }


def check_tls(tls_info):

    if not isinstance(tls_info, dict):
        return unknown_result("TLS information is unavailable")

    if not tls_info.get("verified", False):
        return {
            "check_id": "tls_certificate",
            "status": "fail",
            "evidence": "Certificate verification failed"
        }

    expires_at = tls_info.get("expires_at")

    if not isinstance(expires_at, str) or not expires_at:
        return unknown_result("Certificate expiry date is unavailable")

    try:
        expiry_date = datetime.fromisoformat(
            expires_at.replace("Z", "+00:00")
        )

        # Reject dates without timezone information
        if expiry_date.tzinfo is None:
            return unknown_result(
                "Certificate expiry date has no timezone information"
            )

    except ValueError:
        return unknown_result("Invalid certificate expiry date")

    current_date = datetime.now(timezone.utc)

    if expiry_date <= current_date:
        return {
            "check_id": "tls_certificate",
            "status": "fail",
            "evidence": "Certificate has expired"
        }

    return {
        "check_id": "tls_certificate",
        "status": "pass",
        "evidence": "Certificate is verified and has not expired"
    }