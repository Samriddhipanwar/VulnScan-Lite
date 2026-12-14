
from scanner.headers import check_security_headers


# Test 1: Normal headers
sample_headers = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY"
}

results = check_security_headers(sample_headers)

print("TEST 1: Normal headers")
for result in results:
    print(result)


# Test 2: Lowercase header names
lowercase_headers = {
    "content-security-policy": "default-src 'self'",
    "strict-transport-security": "max-age=31536000",
    "x-frame-options": "DENY"
}

results = check_security_headers(lowercase_headers)

assert all(item["status"] == "pass" for item in results)

print("\nTEST 2: Lowercase headers - PASSED")


# Test 3: Empty header value
empty_headers = {
    "Content-Security-Policy": ""
}

results = check_security_headers(empty_headers)

csp_result = next(
    item for item in results
    if item["header"] == "Content-Security-Policy"
)

assert csp_result["status"] == "fail"

print("TEST 3: Empty header value - PASSED")


# Test 4: Invalid input
results = check_security_headers(None)

assert all(item["status"] == "fail" for item in results)

print("TEST 4: Invalid input - PASSED")


print("\nAll header tests completed!")
