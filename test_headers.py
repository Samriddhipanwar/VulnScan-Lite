
from scanner.headers import check_security_headers

# Sample website response headers
sample_headers = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY"
}

# Run our security checker
results = check_security_headers(sample_headers)

# Display the results
for result in results:
    print(result)
