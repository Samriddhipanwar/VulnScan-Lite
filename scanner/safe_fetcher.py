import httpx
import ssl
from urllib.parse import urlparse, urljoin
import ipaddress
import socket
import idna

# Safe fetching limits
CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 10.0
MAX_RESPONSE_BYTES = 1_000_000
MAX_REDIRECTS = 3
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}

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

    except OSError as error:
        raise SafeFetchError(
            "Hostname could not be resolved."
        ) from error

def validate_allowed_host(url, allowed_hosts):
    if allowed_hosts is None:
        return

    if not isinstance(allowed_hosts, (set, list, tuple)):
        raise SafeFetchError("Invalid allowed-host configuration.")

    try:
        parsed = urlparse(url)

        if (
            parsed.scheme.lower() != "https"
            or not parsed.hostname
            or parsed.port not in (None, 443)
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise SafeFetchError("URL is outside the approved scope.")

        hostname = idna.encode(
            parsed.hostname,
            uts46=False,
            std3_rules=True
        ).decode("ascii").lower()

        normalized_hosts = {
            idna.encode(
                host,
                uts46=False,
                std3_rules=True
            ).decode("ascii").lower()
            for host in allowed_hosts
        }

        if hostname not in normalized_hosts:
            raise SafeFetchError("Hostname is not authorized.")

    except (ValueError, TypeError, idna.IDNAError) as error:
        raise SafeFetchError("Invalid hostname.") from error

def validate_redirect_url(url):

    try:
        if not isinstance(url, str) or not url.strip():
            raise SafeFetchError("Invalid redirect URL.")

        if any(char.isspace() or ord(char) < 32 for char in url):
            raise SafeFetchError("Redirect URL contains invalid characters.")

        parsed = urlparse(url)

        if parsed.scheme.lower() not in ("http", "https"):
            raise SafeFetchError("Unsupported redirect scheme.")

        if not parsed.hostname:
            raise SafeFetchError("Redirect has no hostname.")

        if parsed.username or parsed.password:
            raise SafeFetchError("Redirect contains credentials.")

        if parsed.fragment:
            raise SafeFetchError("Redirect URL contains a fragment.")

        port = parsed.port

        if port is None:
            port = 443 if parsed.scheme.lower() == "https" else 80

        if port == 0:
            raise SafeFetchError("Invalid port.")

        hostname = idna.encode(
            parsed.hostname,
            uts46=False,
            std3_rules=True
        ).decode("ascii").lower()

        approved_addresses = resolve_public_addresses(
            hostname,
            port
        )

        return approved_addresses

    except (ValueError, TypeError) as error:
        raise SafeFetchError("Invalid redirect URL.") from error

def get_redirect_target(response, current_url, allowed_hosts=None):
    if response.status_code not in REDIRECT_STATUS_CODES:
        return None

    location = response.headers.get("location")

    if not location:
        raise SafeFetchError("Redirect response has no Location header.")

    redirect_url = urljoin(current_url, location)
    validate_allowed_host(redirect_url, allowed_hosts)

    approved_addresses = validate_redirect_url(redirect_url)

    if not approved_addresses:
        raise SafeFetchError("No approved redirect addresses found.")

    return redirect_url, approved_addresses

def create_safe_transport():
    ssl_context = ssl.create_default_context()

    return httpx.HTTPTransport(
        verify=ssl_context,
        trust_env=False,
        http1=True,
        http2=False,
        limits=httpx.Limits(
            max_connections=5,
            max_keepalive_connections=2
        ),
        proxy=None,
        retries=0
    )

def create_http_client(transport):
    return httpx.Client(
        transport=transport,
        follow_redirects=False,
        timeout=httpx.Timeout(
            connect=CONNECT_TIMEOUT,
            read=READ_TIMEOUT,
            write=5.0,
            pool=5.0
        )
    )

def build_pinned_request(url, address, approved_addresses):
    if not isinstance(url, str) or not url.strip():
        raise SafeFetchError("Invalid URL.")

    parsed = urlparse(url)

    if parsed.scheme.lower() not in ("http", "https"):
        raise SafeFetchError("Unsupported URL scheme.")

    if not parsed.hostname:
        raise SafeFetchError("Missing hostname.")

    if parsed.username or parsed.password or parsed.fragment:
        raise SafeFetchError("Invalid URL.")

    if any(char.isspace() for char in url):
        raise SafeFetchError("URL contains whitespace.")

    try:
        ip = ipaddress.ip_address(address)

        if not ip.is_global:
            raise SafeFetchError("IP address is not public.")
        try:
            approved_ips = {
                ipaddress.ip_address(item).compressed
                for item in approved_addresses
            }
        except ValueError as error:
            raise SafeFetchError("Invalid approved IP address.") from error

        if ip.compressed not in approved_ips:
            raise SafeFetchError(
                "IP address was not in the validated DNS results."
            )
        hostname = idna.encode(
            parsed.hostname,
            uts46=False,
            std3_rules=True
        ).decode("ascii").lower()
        port = parsed.port
        if port == 0:
            raise SafeFetchError("Invalid port.")

        ip_host = f"[{ip.compressed}]" if ip.version == 6 else str(ip)

        netloc = ip_host
        if port is not None:
            netloc += f":{port}"

        pinned_url = parsed._replace(
            netloc=netloc,
            path=parsed.path or "/",
            fragment=""
        ).geturl()

        host_header = hostname
        if port is not None:
            host_header += f":{port}"

        headers = {"Host": host_header}

        extensions = {}
        if parsed.scheme.lower() == "https":
            extensions["sni_hostname"] = hostname

        return pinned_url, headers, extensions

    except (ValueError, TypeError, idna.IDNAError) as error:
        raise SafeFetchError("Invalid pinned request.") from error

def read_limited_response(response):
    content = bytearray()

    for chunk in response.iter_bytes(chunk_size=8192):
        if len(content) + len(chunk) > MAX_RESPONSE_BYTES:
            raise SafeFetchError(
                "Response exceeds the maximum allowed size."
            )

        content.extend(chunk)

    return bytes(content)

def build_fetch_result(final_url, response, response_body):
    return {
        "url": final_url,
        "status_code": response.status_code,
        "headers": dict(response.headers),
        "body": response_body
    }

def safe_fetch(url, client, allowed_hosts=None):
    current_url = url
    redirect_count = 0

    validate_allowed_host(current_url, allowed_hosts)
    approved_addresses = validate_redirect_url(current_url)

    while True:
        if not approved_addresses:
            raise SafeFetchError("No approved IP addresses found.")

        ipv4_addresses = sorted(
            address
            for address in approved_addresses
            if ipaddress.ip_address(address).version == 4
        )
        address = (
            ipv4_addresses[0]
            if ipv4_addresses
            else sorted(approved_addresses)[0]
        )

        pinned_url, headers, extensions = build_pinned_request(
            current_url,
            address,
            approved_addresses
        )

        request = client.build_request(
            "GET",
            pinned_url,
            headers=headers
        )

        request.extensions.update(extensions)

        response = client.send(
            request,
            follow_redirects=False,
            stream=True
        )

        if response.status_code in REDIRECT_STATUS_CODES:
            try:
                if redirect_count >= MAX_REDIRECTS:
                    raise SafeFetchError(
                        "Maximum redirect limit exceeded."
                    )

                redirect_url, approved_addresses = get_redirect_target(
                    response,
                    current_url,
                    allowed_hosts
                )
            finally:
                response.close()

            redirect_count += 1
            current_url = redirect_url
            continue

        try:
            response_body = read_limited_response(response)
        finally:
            response.close()

        return build_fetch_result(
            current_url,
            response,
            response_body
        )
