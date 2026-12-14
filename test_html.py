
from scanner.html_parser import parse_html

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

print("HTML Analysis Result:")
print(result)
