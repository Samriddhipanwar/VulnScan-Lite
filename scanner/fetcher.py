
import json
import ipaddress
import socket

from pathlib import Path
from urllib.parse import urlparse


def validate_url(url):

    # Reject invalid input types
    if not isinstance(url, str) or not url.strip():
        return False

    try:
        cleaned_url = url.strip()

        # Reject whitespace and control characters
        if any(ord(char) <= 32 or ord(char) == 127 for char in cleaned_url):
            return False

        parsed = urlparse(cleaned_url)
        # Reject URLs containing fragments
        if parsed.fragment:
            return False

        # Allow only HTTP and HTTPS
        if parsed.scheme.lower() not in ("http", "https"):
            return False

        # Require a valid hostname
        if not parsed.hostname:
            return False

        # Reject embedded credentials
        if parsed.username or parsed.password:
            return False

        # Validate port number
        port = parsed.port

        if port is not None and not (1 <= port <= 65535):
            return False

        port = port or (
            443 if parsed.scheme.lower() == "https" else 80
        )

        # Normalize IP-literal hostnames
        try:
            ipaddress.ip_address(parsed.hostname)
        except ValueError:
            pass

        # Resolve hostname
        addresses = socket.getaddrinfo(
            parsed.hostname,
            port,
            type=socket.SOCK_STREAM
        )

        if not addresses:
            return False

        # Reject non-public IP addresses
        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False

        return True

    except (ValueError, OSError, TypeError):
        return False


def load_observations():

    fixture_path = (
        Path(__file__).resolve().parents[1]
        / "fixtures"
        / "http_observations.json"
    )

    with fixture_path.open("r", encoding="utf-8") as file:
        observations = json.load(file)

    return observations
