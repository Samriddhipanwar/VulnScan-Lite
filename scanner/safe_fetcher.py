import httpx
from urllib.parse import urlparse
import ipaddress
import socket

# Safe fetching limits
CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 10.0
MAX_RESPONSE_BYTES = 1_000_000
MAX_REDIRECTS = 3

class SafeFetchError(Exception):
    """Raised when a safe fetching check fails."""
    pass

def is_public_ip(address):

    try:
        ip = ipaddress.ip_address(address)

        return ip.is_global

    except ValueError:
        return False

def resolve_public_addresses(hostname, port):

    try:
        results = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM
        )

        addresses = set()
        if not results:
            raise SafeFetchError("DNS returned no addresses.")

        for result in results:
            address = result[4][0]

            if not is_public_ip(address):
                raise SafeFetchError(
                    "Hostname resolved to a non-public IP address."
                )

            addresses.add(address)

        if not addresses:
            raise SafeFetchError(
                "No IP addresses found."
            )

        return addresses

    except socket.gaierror as error:
        raise SafeFetchError(
            "Hostname could not be resolved."
        ) from error

def validate_redirect_url(url):

    try:
        parsed = urlparse(url)

        if parsed.scheme.lower() not in ("http", "https"):
            raise SafeFetchError("Unsupported redirect scheme.")

        if not parsed.hostname:
            raise SafeFetchError("Redirect has no hostname.")

        if parsed.username or parsed.password:
            raise SafeFetchError("Redirect contains credentials.")

        port = parsed.port or (
            443 if parsed.scheme.lower() == "https" else 80
        )

        resolve_public_addresses(parsed.hostname, port)

        return True

    except (ValueError, TypeError) as error:
        raise SafeFetchError("Invalid redirect URL.") from error

def create_http_client(transport):
    return httpx.Client(
        transport=transport,
        verify=True,
        follow_redirects=False,
        trust_env=False,
        timeout=httpx.Timeout(
            connect=CONNECT_TIMEOUT,
            read=READ_TIMEOUT,
            write=5.0,
            pool=5.0
        ),
        limits=httpx.Limits(
            max_connections=5,
            max_keepalive_connections=2
        )
    )