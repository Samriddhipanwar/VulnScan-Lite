
from urllib.parse import urlparse
import ipaddress
import socket


def validate_url(url):
    try:
        parsed = urlparse(url)

        # Allow only HTTP and HTTPS
        if parsed.scheme not in ("http", "https"):
            return False

        if not parsed.hostname:
            return False

        # Reject credentials embedded in URLs
        if parsed.username or parsed.password:
            return False

        # Resolve the hostname and reject non-public IP addresses
        addresses = socket.getaddrinfo(
            parsed.hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False

        return True

    except (ValueError, OSError, socket.gaierror):
        return False


import json
from pathlib import Path


def load_observations():
    fixture_path = (
        Path(__file__).resolve().parents[1]
        / "fixtures"
        / "http_observations.json"
    )

    with fixture_path.open("r", encoding="utf-8") as file:
        observations = json.load(file)

    return observations
