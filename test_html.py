
from scanner.html_parser import parse_html


# Test 1: Normal HTML
sample_html = """
<html>
<head>
    <title>My Demo Website</title>
    <meta name="description" content="This is a sample website">
    <meta name="generator" content="WordPress 6.0">
</head>
<body>
    <h1>Welcome!</h1>
</body>
</html>
"""

result = parse_html(sample_html)

assert result["title"] == "My Demo Website"
assert result["description"] == "This is a sample website"
assert result["cms_hint"] == "WordPress 6.0"

print("TEST 1: Normal HTML - PASSED")


# Test 2: Missing metadata
result = parse_html("<html><body><h1>Hello</h1></body></html>")

assert result["title"] is None
assert result["description"] is None
assert result["cms_hint"] is None

print("TEST 2: Missing metadata - PASSED")


# Test 3: Empty HTML
result = parse_html("")

assert result["title"] is None
assert result["description"] is None
assert result["cms_hint"] is None

print("TEST 3: Empty HTML - PASSED")


# Test 4: Invalid input
result = parse_html(None)

assert result["title"] is None
assert result["description"] is None
assert result["cms_hint"] is None

print("TEST 4: Invalid input - PASSED")


# Test 5: Empty metadata values
empty_html = """
<html>
<head>
    <title></title>
    <meta name="description" content="">
    <meta name="generator" content="">
</head>
</html>
"""

result = parse_html(empty_html)

assert result["description"] is None
assert result["cms_hint"] is None

print("TEST 5: Empty metadata - PASSED")


print("\nAll HTML tests completed!")
