
from scanner.scoring import calculate_security_score
from scanner.recommendations import generate_recommendations


def test_secure_report():

    report = {
        "security_headers": [
            {"header": "Content-Security-Policy", "status": "pass"},
            {"header": "Strict-Transport-Security", "status": "pass"},
            {"header": "X-Frame-Options", "status": "pass"}
        ],
        "tls": {"status": "pass"}
    }

    result = calculate_security_score(report)

    assert result["score"] == 100
    assert result["rating"] == "Excellent"
    assert result["deductions"] == []


def test_missing_headers():

    report = {
        "security_headers": [
            {"header": "Content-Security-Policy", "status": "fail"},
            {"header": "Strict-Transport-Security", "status": "unknown"},
            {"header": "X-Frame-Options", "status": "fail"}
        ],
        "tls": {"status": "unknown"}
    }

    result = calculate_security_score(report)

    assert result["score"] == 70
    assert result["rating"] == "Needs Improvement"

def test_unknown_findings():

    report = {
        "security_headers": [
            {"header": "Content-Security-Policy", "status": "unknown"}
        ],
        "tls": {"status": "unknown"}
    }

    result = calculate_security_score(report)

    assert result["score"] is None
    assert result["rating"] == "Not Assessed"
    assert result["coverage"] == 0

def test_recommendations():

    report = {
        "security_headers": [
            {"header": "Content-Security-Policy", "status": "fail"},
            {"header": "X-Frame-Options", "status": "pass"}
        ],
        "tls": {"status": "pass"}
    }

    result = generate_recommendations(report)

    assert len(result) == 1
    assert result[0]["issue"] == "Content-Security-Policy"
    assert result[0]["priority"] == "High"


def test_no_recommendations():

    report = {
        "security_headers": [
            {"header": "Content-Security-Policy", "status": "pass"}
        ],
        "tls": {"status": "pass"}
    }

    result = generate_recommendations(report)

    assert result == []
