
from scanner.fetcher import validate_url, load_observations

# Test URL validation
test_urls = [
    "file:///C:/Windows",
    "ftp://example.com",
    "http://localhost",
    "http://127.0.0.1",
    "not-a-valid-url"
]

print("URL VALIDATION TESTS")

for url in test_urls:
    print(url, "->", validate_url(url))


# Test offline observation loading
print("\nOFFLINE OBSERVATION TEST")

observations = load_observations()

print("Number of observations:", len(observations))

for item in observations:
    print("Website:", item["url"])
