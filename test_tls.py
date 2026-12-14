
from scanner.tls import check_tls


# Test 1: Valid certificate
valid_tls = {
    "verified": True,
    "expires_at": "2027-01-01T00:00:00Z"
}

result = check_tls(valid_tls)

assert result["status"] == "pass"
print("TEST 1: Valid certificate - PASSED")


# Test 2: Certificate verification failed
failed_tls = {
    "verified": False,
    "expires_at": "2027-01-01T00:00:00Z"
}

result = check_tls(failed_tls)

assert result["status"] == "fail"
print("TEST 2: Failed verification - PASSED")


# Test 3: TLS information unavailable
result = check_tls(None)

assert result["status"] == "unknown"
print("TEST 3: Missing TLS information - PASSED")


# Test 4: Missing expiry date
missing_expiry = {
    "verified": True
}

result = check_tls(missing_expiry)

assert result["status"] == "unknown"
print("TEST 4: Missing expiry date - PASSED")


# Test 5: Invalid expiry date
invalid_expiry = {
    "verified": True,
    "expires_at": "invalid-date"
}

result = check_tls(invalid_expiry)

assert result["status"] == "unknown"
print("TEST 5: Invalid expiry date - PASSED")


# Test 6: Expired certificate
expired_tls = {
    "verified": True,
    "expires_at": "2020-01-01T00:00:00Z"
}

result = check_tls(expired_tls)

assert result["status"] == "fail"
print("TEST 6: Expired certificate - PASSED")


print("\nAll TLS tests completed!")
