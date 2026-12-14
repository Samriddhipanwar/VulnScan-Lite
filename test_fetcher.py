
from scanner.fetcher import validate_url, load_observations


# Test 1: Invalid URL formats
invalid_urls = [
    "file:///C:/Windows",
    "ftp://example.com",
    "http://localhost",
    "http://127.0.0.1",
    "not-a-valid-url",
    "",
    None
]

for url in invalid_urls:
    assert validate_url(url) is False

print("TEST 1: Invalid URLs rejected - PASSED")


# Test 2: URLs containing credentials
credential_url = "https://user:password@example.com"

assert validate_url(credential_url) is False

print("TEST 2: Embedded credentials rejected - PASSED")


# Test 3: Invalid port
invalid_port = "https://example.com:99999"

assert validate_url(invalid_port) is False

print("TEST 3: Invalid port rejected - PASSED")


# Test 4: Load offline observations
observations = load_observations()

assert isinstance(observations, list)
assert len(observations) == 3

print("TEST 4: Offline observations loaded - PASSED")


# Test 5: Check observation structure
for item in observations:
    assert "url" in item
    assert "headers" in item or "fetch_error" in item
    assert "tls" in item or "fetch_error" in item

print("TEST 5: Observation structure - PASSED")


print("\nAll fetcher tests completed!")
