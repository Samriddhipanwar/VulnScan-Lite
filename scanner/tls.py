
from datetime import datetime, timezone


def check_tls(tls_info):
    if tls_info is None:
        return {
            "check_id": "tls_certificate",
            "status": "unknown",
            "evidence": "TLS information is unavailable"
        }

    if not tls_info.get("verified", False):
        return {
            "check_id": "tls_certificate",
            "status": "fail",
            "evidence": "Certificate verification failed"
        }

    expiry_date = datetime.fromisoformat(
        tls_info["expires_at"].replace("Z", "+00:00")
    )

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
