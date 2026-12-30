import httpx
import socket
import pytest
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from httpx import HTTPTransport
from scanner.safe_fetcher import safe_fetch

from scanner.safe_fetcher import (
    create_http_client,
    build_pinned_request,
    build_fetch_result,
    is_public_ip,
    resolve_public_addresses,
    validate_redirect_url,
    validate_allowed_host,
    read_limited_response,
    get_redirect_target,
    create_safe_transport,
    SafeFetchError,
)

def test_public_ip():
    assert is_public_ip("8.8.8.8") is True


def test_private_ip():
    assert is_public_ip("192.168.1.1") is False


def test_loopback_ip():
    assert is_public_ip("127.0.0.1") is False


def test_invalid_ip():
    assert is_public_ip("not-an-ip") is False

def test_resolve_public_address(monkeypatch):

    fake_result = (
        socket.AF_INET,
        socket.SOCK_STREAM,
        6,
        "",
        ("8.8.8.8", 443)
    )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [fake_result]
    )

    result = resolve_public_addresses("example.test", 443)

    assert result == {"8.8.8.8"}


def test_reject_private_dns_result(monkeypatch):

    fake_result = (
        socket.AF_INET,
        socket.SOCK_STREAM,
        6,
        "",
        ("192.168.1.1", 443)
    )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [fake_result]
    )

    with pytest.raises(SafeFetchError):
        resolve_public_addresses("example.test", 443)


def test_reject_mixed_public_and_private_dns_results(monkeypatch):

    fake_results = [
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            ("8.8.8.8", 443)
        ),
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            ("192.168.1.1", 443)
        )
    ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: fake_results
    )

    with pytest.raises(SafeFetchError):
        resolve_public_addresses("example.test", 443)

def test_empty_dns_response(monkeypatch):

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: []
    )

    with pytest.raises(SafeFetchError):
        resolve_public_addresses("example.test", 443)

def test_resolve_public_addresses_handles_os_error(monkeypatch):
    def raise_os_error(*args, **kwargs):
        raise OSError("DNS system error")

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        raise_os_error
    )

    with pytest.raises(SafeFetchError):
        resolve_public_addresses("example.test", 443)

def test_reject_private_redirect(monkeypatch):

    fake_result = (
        socket.AF_INET,
        socket.SOCK_STREAM,
        6,
        "",
        ("192.168.1.1", 80)
    )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [fake_result]
    )

    with pytest.raises(SafeFetchError):
        validate_redirect_url("http://example.test")


def test_validate_public_redirect_returns_approved_ips(monkeypatch):
    fake_result = (
        socket.AF_INET,
        socket.SOCK_STREAM,
        6,
        "",
        ("8.8.8.8", 443)
    )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [fake_result]
    )

    result = validate_redirect_url("https://example.test")

    assert result == {"8.8.8.8"}

def test_validate_redirect_url_rejects_fragment():
    with pytest.raises(SafeFetchError):
        validate_redirect_url(
            "https://example.com/page#section"
        )

def test_reject_unsupported_redirect():
    with pytest.raises(SafeFetchError):
        validate_redirect_url("ftp://example.test")

def test_create_safe_transport_uses_verified_tls():
    transport = create_safe_transport()

    try:
        assert isinstance(transport, httpx.HTTPTransport)
        assert transport._pool._ssl_context.verify_mode == ssl.CERT_REQUIRED
        assert transport._pool._ssl_context.check_hostname is True
    finally:
        transport.close()

def test_create_http_client_uses_mock_transport():
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"message": "Mock response"}
        )
    )

    with create_http_client(transport) as client:
        response = client.get("https://example.test")

    assert response.status_code == 200
    assert response.json() == {"message": "Mock response"}

def test_client_does_not_follow_redirects():
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            302,
            headers={"Location": "https://other.example.test"}
        )
    )

    with create_http_client(transport) as client:
        response = client.get("https://example.test")

    assert response.status_code == 302
    assert response.headers["Location"] == "https://other.example.test"

def test_ip_pinning_metadata_is_preserved():
    captured = {}

    def handler(request):
        captured["ip"] = request.url.host
        captured["host"] = request.headers["host"]
        captured["sni"] = request.extensions.get("sni_hostname")

        return httpx.Response(200)

    transport = httpx.MockTransport(handler)

    with create_http_client(transport) as client:
        client.get(
            "https://8.8.8.8/",
            headers={"Host": "example.test"},
            extensions={"sni_hostname": "example.test"}
        )

    assert captured["ip"] == "8.8.8.8"
    assert captured["host"] == "example.test"
    assert captured["sni"] == "example.test"

def test_build_pinned_request_accepts_approved_ip():
    url, headers, extensions = build_pinned_request(
        "https://example.test/page",
        "8.8.8.8",
        {"8.8.8.8"}
    )

    assert url == "https://8.8.8.8/page"
    assert headers["Host"] == "example.test"
    assert extensions["sni_hostname"] == "example.test"


def test_build_pinned_request_rejects_unapproved_ip():
    with pytest.raises(SafeFetchError):
        build_pinned_request(
            "https://example.test",
            "1.1.1.1",
            {"8.8.8.8"}
        )

def test_build_pinned_request_supports_ipv6():
    url, headers, extensions = build_pinned_request(
        "https://example.test/page",
        "2001:4860:4860::8888",
        {"2001:4860:4860::8888"}
    )

    assert url == "https://[2001:4860:4860::8888]/page"
    assert headers["Host"] == "example.test"
    assert extensions["sni_hostname"] == "example.test"


def test_build_pinned_request_rejects_invalid_ip():
    with pytest.raises(SafeFetchError):
        build_pinned_request(
            "https://example.test",
            "not-an-ip",
            {"not-an-ip"}
        )

def test_build_pinned_request_rejects_non_string_url():
    with pytest.raises(SafeFetchError):
        build_pinned_request(None, "8.8.8.8", {"8.8.8.8"})


def test_build_pinned_request_rejects_empty_hostname():
    with pytest.raises(SafeFetchError):
        build_pinned_request(
            "https:///example.com",
            "8.8.8.8",
            {"8.8.8.8"}
        )


def test_build_pinned_request_normalizes_hostname():
    pinned_url, headers, extensions = build_pinned_request(
        "https://EXAMPLE.COM",
        "8.8.8.8",
        {"8.8.8.8"}
    )

    assert headers["Host"] == "example.com"
    assert extensions["sni_hostname"] == "example.com"

def test_build_pinned_request_rejects_invalid_idna_hostname():
    with pytest.raises(SafeFetchError):
        build_pinned_request(
            "https://invalid\u200b.example",
            "8.8.8.8",
            {"8.8.8.8"}
        )

def test_mock_transport_receives_pinned_request():
    pinned_url, headers, extensions = build_pinned_request(
        "https://example.com",
        "8.8.8.8",
        {"8.8.8.8"}
    )

    captured = {}

    def handler(request):
        captured["url"] = str(request.url)
        captured["host"] = request.headers["host"]
        captured["extensions"] = request.extensions

        return httpx.Response(200, json={"status": "ok"})

    transport = httpx.MockTransport(handler)

    with create_http_client(transport) as client:
        response = client.get(
            pinned_url,
            headers=headers,
            extensions=extensions
        )

    assert response.status_code == 200
    assert captured["url"].startswith("https://8.8.8.8")
    assert captured["host"] == "example.com"
    assert captured["extensions"]["sni_hostname"] == "example.com"

def test_read_limited_response_accepts_small_response():
    response = httpx.Response(200, content=b"Hello")

    result = read_limited_response(response)

    assert result == b"Hello"


def test_read_limited_response_rejects_large_response(monkeypatch):
    import scanner.safe_fetcher as safe_fetcher

    monkeypatch.setattr(
        safe_fetcher,
        "MAX_RESPONSE_BYTES",
        5
    )

    response = httpx.Response(200, content=b"123456")

    with pytest.raises(SafeFetchError):
        read_limited_response(response)

def test_read_limited_response_stops_after_size_limit(monkeypatch):
    import scanner.safe_fetcher as safe_fetcher

    monkeypatch.setattr(
        safe_fetcher,
        "MAX_RESPONSE_BYTES",
        5
    )

    class TrackingStream(httpx.SyncByteStream):
        def __init__(self):
            self.second_chunk_read = False

        def __iter__(self):
            yield b"x" * 8192
            self.second_chunk_read = True
            yield b"y"

    stream = TrackingStream()
    response = httpx.Response(200, stream=stream)

    with pytest.raises(SafeFetchError):
        read_limited_response(response)

    assert stream.second_chunk_read is False

def test_build_pinned_request_rejects_credentials():
    with pytest.raises(SafeFetchError):
        build_pinned_request(
            "https://user:pass@example.com",
            "8.8.8.8",
            {"8.8.8.8"}
        )


def test_build_pinned_request_rejects_fragment():
    with pytest.raises(SafeFetchError):
        build_pinned_request(
            "https://example.com/page#section",
            "8.8.8.8",
            {"8.8.8.8"}
        )


def test_build_pinned_request_rejects_invalid_port():
    with pytest.raises(SafeFetchError):
        build_pinned_request(
            "https://example.com:99999",
            "8.8.8.8",
            {"8.8.8.8"}
        )

def test_build_pinned_request_rejects_port_zero():
    with pytest.raises(SafeFetchError):
        build_pinned_request(
            "https://example.com:0",
            "8.8.8.8",
            {"8.8.8.8"}
        )

def test_redirect_status_codes():
    from scanner.safe_fetcher import REDIRECT_STATUS_CODES

    assert REDIRECT_STATUS_CODES == {301, 302, 303, 307, 308}

from urllib.parse import urljoin


def test_relative_redirect_url_resolution():
    base_url = "https://example.com/account/"
    redirect_location = "/login"

    result = urljoin(base_url, redirect_location)

    assert result == "https://example.com/login"

def test_absolute_redirect_url_resolution():
    base_url = "https://example.com/account/"
    redirect_location = "https://example.org/login"

    result = urljoin(base_url, redirect_location)

    assert result == "https://example.org/login"

def test_max_redirects_limit():
    from scanner.safe_fetcher import MAX_REDIRECTS

    assert MAX_REDIRECTS == 3

def test_redirect_location_header():
    response = httpx.Response(
        302,
        headers={"Location": "/login"}
    )

    assert response.headers["location"] == "/login"

def test_redirect_missing_location_header():
    response = httpx.Response(302)

    assert response.headers.get("location") is None

def test_missing_redirect_location_is_not_resolved():
    response = httpx.Response(302)

    location = response.headers.get("location")

    assert location is None

def test_get_redirect_target_resolves_relative_url(monkeypatch):
    from scanner import safe_fetcher

    monkeypatch.setattr(
        safe_fetcher,
        "resolve_public_addresses",
        lambda hostname, port: {"93.184.216.34"}
    )

    response = httpx.Response(
        302,
        headers={"Location": "/login"}
    )

    result = safe_fetcher.get_redirect_target(
        response,
        "https://example.com/account/"
    )

    assert result == (
        "https://example.com/login",
        {"93.184.216.34"}
    )

def test_get_redirect_target_rejects_missing_location():
    from scanner.safe_fetcher import get_redirect_target

    response = httpx.Response(302)

    with pytest.raises(SafeFetchError):
        get_redirect_target(
            response,
            "https://example.com/"
        )

def test_get_redirect_target_returns_none_for_normal_response(monkeypatch):
    from scanner import safe_fetcher

    def unexpected_dns_call(hostname, port):
        raise AssertionError("DNS should not be called for a normal response.")

    monkeypatch.setattr(
        safe_fetcher,
        "resolve_public_addresses",
        unexpected_dns_call
    )

    response = httpx.Response(200)

    result = safe_fetcher.get_redirect_target(
        response,
        "https://example.com/"
    )

    assert result is None

def test_validate_redirect_url_rejects_whitespace():
    from scanner.safe_fetcher import validate_redirect_url

    with pytest.raises(SafeFetchError):
        validate_redirect_url("https://example.com/test path")

def test_validate_redirect_url_rejects_port_zero(monkeypatch):
    from scanner import safe_fetcher

    def unexpected_dns_call(hostname, port):
        raise AssertionError("DNS should not be called for port zero.")

    monkeypatch.setattr(
        safe_fetcher,
        "resolve_public_addresses",
        unexpected_dns_call
    )

    with pytest.raises(SafeFetchError):
        safe_fetcher.validate_redirect_url(
            "https://example.com:0/"
        )

def test_validate_redirect_url_rejects_non_string():
    from scanner.safe_fetcher import validate_redirect_url

    with pytest.raises(SafeFetchError):
        validate_redirect_url(None)

def test_validate_redirect_url_rejects_control_characters():
    from scanner.safe_fetcher import validate_redirect_url

    with pytest.raises(SafeFetchError):
        validate_redirect_url("https://example.com/\nlogin")

def test_validate_redirect_url_normalizes_idna_hostname(monkeypatch):
    from scanner import safe_fetcher

    captured = {}

    def fake_resolve(hostname, port):
        captured["hostname"] = hostname
        captured["port"] = port
        return {"93.184.216.34"}

    monkeypatch.setattr(
        safe_fetcher,
        "resolve_public_addresses",
        fake_resolve
    )

    result = safe_fetcher.validate_redirect_url(
        "https://bücher.example/"
    )

    assert captured["hostname"] == "xn--bcher-kva.example"
    assert captured["port"] == 443
    assert result == {"93.184.216.34"}

def test_validate_redirect_url_rejects_invalid_idna_hostname(monkeypatch):
    from scanner import safe_fetcher

    def unexpected_dns_call(hostname, port):
        raise AssertionError("DNS should not be called for invalid IDNA.")

    monkeypatch.setattr(
        safe_fetcher,
        "resolve_public_addresses",
        unexpected_dns_call
    )

    with pytest.raises(SafeFetchError):
        safe_fetcher.validate_redirect_url(
            "https://invalid\u200b.example/"
        )

def run_local_tls_server():
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(
        certfile="tests/certs/test-cert.pem",
        keyfile="tests/certs/test-key.pem"
    )

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    port = listener.getsockname()[1]

    def handle_client():
        try:
            connection, _ = listener.accept()
            with server_context.wrap_socket(connection, server_side=True):
                pass
        except (ssl.SSLError, ConnectionAbortedError, OSError):
            pass
        finally:
            listener.close()

    thread = threading.Thread(target=handle_client, daemon=True)
    thread.start()

    return port, thread

def test_local_certificate_hostname_verification():
    port, server_thread = run_local_tls_server()

    context = ssl.create_default_context(
        cafile="tests/certs/test-cert.pem"
    )

    # Correct hostname should be accepted.
    with socket.create_connection(("127.0.0.1", port), timeout=2) as raw_socket:
        with context.wrap_socket(
            raw_socket,
            server_hostname="localhost"
        ):
            pass

    server_thread.join(timeout=2)
    assert not server_thread.is_alive()

def test_local_certificate_rejects_wrong_hostname():
    port, server_thread = run_local_tls_server()

    context = ssl.create_default_context(
        cafile="tests/certs/test-cert.pem"
    )

    with socket.create_connection(("127.0.0.1", port), timeout=2) as raw_socket:
        with pytest.raises(ssl.SSLCertVerificationError):
            context.wrap_socket(
                raw_socket,
                server_hostname="wrong.example"
            )

    server_thread.join(timeout=2)
    assert not server_thread.is_alive()

class LocalTLSHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"TLS test successful")

    def log_message(self, format, *args):
        pass

def start_local_https_server():
    server = HTTPServer(("127.0.0.1", 0), LocalTLSHandler)

    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(
        "tests/certs/test-cert.pem",
        "tests/certs/test-key.pem"
    )

    server.socket = server_context.wrap_socket(
        server.socket,
        server_side=True
    )

    thread = threading.Thread(
        target=server.serve_forever,
        daemon=True
    )
    thread.start()

    return server, thread

def test_httpx_verifies_hostname_when_connecting_to_ip():
    server, thread = start_local_https_server()

    context = ssl.create_default_context(
        cafile="tests/certs/test-cert.pem"
    )

    transport = HTTPTransport(
        verify=context,
        trust_env=False
    )

    try:
        port = server.server_address[1]

        with httpx.Client(transport=transport) as client:
            request = client.build_request(
                "GET",
                f"https://127.0.0.1:{port}",
                extensions={"sni_hostname": "localhost"}
            )

            response = client.send(request)

            assert response.status_code == 200
            assert response.content == b"TLS test successful"

    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

def test_httpx_rejects_wrong_hostname_when_connecting_to_ip():
    server, thread = start_local_https_server()

    context = ssl.create_default_context(
        cafile="tests/certs/test-cert.pem"
    )

    transport = HTTPTransport(
        verify=context,
        trust_env=False
    )

    try:
        port = server.server_address[1]

        with httpx.Client(transport=transport) as client:
            request = client.build_request(
                "GET",
                f"https://127.0.0.1:{port}",
                extensions={"sni_hostname": "wrong.example"}
            )

            with pytest.raises(httpx.TransportError):
                client.send(request)

    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

def test_safe_fetch_builds_pinned_request(monkeypatch):
    captured = {}

    monkeypatch.setattr(
        "scanner.safe_fetcher.validate_redirect_url",
        lambda url: {"93.184.216.34"}
    )

    def fake_build_pinned_request(url, address, approved_addresses):
        captured["url"] = url
        captured["address"] = address
        captured["approved_addresses"] = approved_addresses

        return (
            "https://93.184.216.34/",
            {"Host": "example.test"},
            {"sni_hostname": "example.test"}
        )

    monkeypatch.setattr(
        "scanner.safe_fetcher.build_pinned_request",
        fake_build_pinned_request
    )

    mock_transport = httpx.MockTransport(
        lambda request: httpx.Response(200, content=b"Test")
    )

    with httpx.Client(transport=mock_transport) as client:
        safe_fetch("https://example.test", client=client)

    assert captured["url"] == "https://example.test"
    assert captured["address"] == "93.184.216.34"
    assert captured["approved_addresses"] == {"93.184.216.34"}

def test_safe_fetch_prefers_ipv4_when_both_are_available(monkeypatch):
    from scanner import safe_fetcher

    captured = {}

    monkeypatch.setattr(
        safe_fetcher,
        "validate_redirect_url",
        lambda url: {
            "2600:1900:4242:200::",
            "34.143.75.2",
        }
    )

    def fake_build_pinned_request(url, address, approved_addresses):
        captured["address"] = address

        return (
            "https://34.143.75.2/",
            {"Host": "example.test"},
            {"sni_hostname": "example.test"}
        )

    monkeypatch.setattr(
        safe_fetcher,
        "build_pinned_request",
        fake_build_pinned_request
    )

    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, content=b"Test")
    )

    with httpx.Client(transport=transport) as client:
        safe_fetcher.safe_fetch(
            "https://example.test",
            client
        )

    assert captured["address"] == "34.143.75.2"

def test_build_fetch_result():
    response = httpx.Response(
        200,
        headers={"content-type": "text/html"}
    )

    result = build_fetch_result(
        "https://example.test",
        response,
        b"Test response"
    )

    assert result["url"] == "https://example.test"
    assert result["status_code"] == 200
    assert result["headers"]["content-type"] == "text/html"
    assert result["body"] == b"Test response"

def test_safe_fetch_returns_response_result(monkeypatch):
    monkeypatch.setattr(
        "scanner.safe_fetcher.validate_redirect_url",
        lambda url: {"93.184.216.34"}
    )

    monkeypatch.setattr(
        "scanner.safe_fetcher.build_pinned_request",
        lambda url, address, approved_addresses: (
            "https://93.184.216.34/",
            {"Host": "example.test"},
            {"sni_hostname": "example.test"}
        )
    )

    mock_transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            headers={"content-type": "text/html"},
            content=b"Mock website response"
        )
    )

    with httpx.Client(transport=mock_transport) as client:
        result = safe_fetch(
            "https://example.test",
            client
        )

    assert result["url"] == "https://example.test"
    assert result["status_code"] == 200
    assert result["headers"]["content-type"] == "text/html"
    assert result["body"] == b"Mock website response"

def test_safe_fetch_propagates_transport_error(monkeypatch):
    from scanner import safe_fetcher

    monkeypatch.setattr(
        safe_fetcher,
        "validate_redirect_url",
        lambda url: {"93.184.216.34"}
    )

    monkeypatch.setattr(
        safe_fetcher,
        "build_pinned_request",
        lambda url, address, approved_addresses: (
            "https://93.184.216.34/",
            {"Host": "example.test"},
            {"sni_hostname": "example.test"}
        )
    )

    def failing_handler(request):
        raise httpx.ConnectError(
            "Test connection failure",
            request=request
        )

    transport = httpx.MockTransport(failing_handler)

    with httpx.Client(transport=transport) as client:
        with pytest.raises(httpx.ConnectError):
            safe_fetcher.safe_fetch(
                "https://example.test",
                client
            )

def test_safe_fetch_closes_response_when_size_limit_exceeded(monkeypatch):
    from scanner import safe_fetcher

    class TrackingStream(httpx.SyncByteStream):
        def __init__(self):
            self.closed = False

        def __iter__(self):
            yield b"x" * (safe_fetcher.MAX_RESPONSE_BYTES + 1)

        def close(self):
            self.closed = True

    stream = TrackingStream()

    monkeypatch.setattr(
        safe_fetcher,
        "validate_redirect_url",
        lambda url: {"93.184.216.34"}
    )

    monkeypatch.setattr(
        safe_fetcher,
        "build_pinned_request",
        lambda url, address, approved: (
            "https://93.184.216.34/",
            {"Host": "example.test"},
            {"sni_hostname": "example.test"}
        )
    )

    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            stream=stream
        )
    )

    with httpx.Client(transport=transport) as client:
        with pytest.raises(
            safe_fetcher.SafeFetchError,
            match="maximum allowed size"
        ):
            safe_fetcher.safe_fetch(
                "https://example.test",
                client
            )

    assert stream.closed is True

def test_get_redirect_target_validates_resolved_destination(monkeypatch):
    from scanner import safe_fetcher

    captured = {}

    def fake_validate(url):
        captured["url"] = url
        return {"93.184.216.34"}

    monkeypatch.setattr(
        safe_fetcher,
        "validate_redirect_url",
        fake_validate
    )

    response = httpx.Response(
        302,
        headers={"Location": "/login"}
    )

    safe_fetcher.get_redirect_target(
        response,
        "https://example.com/account/"
    )

    assert captured["url"] == "https://example.com/login"

def test_safe_fetch_follows_valid_redirect(monkeypatch):
    from scanner import safe_fetcher

    validated_urls = []

    def fake_validate(url):
        validated_urls.append(url)
        return {"93.184.216.34"}

    def fake_build(url, address, approved_addresses):
        pinned_url = url.replace(
            "example.test",
            "93.184.216.34"
        )

        return (
            pinned_url,
            {"Host": "example.test"},
            {"sni_hostname": "example.test"}
        )

    monkeypatch.setattr(
        safe_fetcher,
        "validate_redirect_url",
        fake_validate
    )

    monkeypatch.setattr(
        safe_fetcher,
        "build_pinned_request",
        fake_build
    )

    def mock_response(request):
        if request.url.path == "/start":
            return httpx.Response(
                302,
                headers={"Location": "/final"}
            )

        return httpx.Response(
            200,
            content=b"Final response"
        )

    transport = httpx.MockTransport(mock_response)

    with httpx.Client(transport=transport) as client:
        result = safe_fetcher.safe_fetch(
            "https://example.test/start",
            client
        )

    assert len(validated_urls) == 2
    assert validated_urls[1] == "https://example.test/final"
    assert result["url"] == "https://example.test/final"
    assert result["status_code"] == 200
    assert result["body"] == b"Final response"

def test_safe_fetch_allows_exactly_three_redirects(monkeypatch):
    from scanner import safe_fetcher

    request_count = 0

    monkeypatch.setattr(
        safe_fetcher,
        "validate_redirect_url",
        lambda url: {"93.184.216.34"}
    )

    monkeypatch.setattr(
        safe_fetcher,
        "build_pinned_request",
        lambda url, address, approved: (
            url.replace("example.test", "93.184.216.34"),
            {"Host": "example.test"},
            {"sni_hostname": "example.test"}
        )
    )

    def mock_response(request):
        nonlocal request_count
        request_count += 1

        if request_count <= 3:
            return httpx.Response(
                302,
                headers={"Location": "/next"}
            )

        return httpx.Response(
            200,
            content=b"Final response"
        )

    transport = httpx.MockTransport(mock_response)

    with httpx.Client(transport=transport) as client:
        result = safe_fetcher.safe_fetch(
            "https://example.test/start",
            client
        )

    assert request_count == 4
    assert result["status_code"] == 200
    assert result["body"] == b"Final response"

def test_safe_fetch_rejects_too_many_redirects(monkeypatch):
    from scanner import safe_fetcher

    monkeypatch.setattr(
        safe_fetcher,
        "validate_redirect_url",
        lambda url: {"93.184.216.34"}
    )

    monkeypatch.setattr(
        safe_fetcher,
        "build_pinned_request",
        lambda url, address, approved: (
            url.replace("example.test", "93.184.216.34"),
            {"Host": "example.test"},
            {"sni_hostname": "example.test"}
        )
    )

    def mock_response(request):
        return httpx.Response(
            302,
            headers={"Location": "/next"}
        )

    transport = httpx.MockTransport(mock_response)

    with httpx.Client(transport=transport) as client:
        with pytest.raises(
            safe_fetcher.SafeFetchError,
            match="Maximum redirect limit exceeded"
        ):
            safe_fetcher.safe_fetch(
                "https://example.test/start",
                client
            )

def test_safe_fetch_rejects_invalid_redirect(monkeypatch):
    from scanner import safe_fetcher

    monkeypatch.setattr(
        safe_fetcher,
        "resolve_public_addresses",
        lambda hostname, port: {"93.184.216.34"}
    )

    monkeypatch.setattr(
        safe_fetcher,
        "build_pinned_request",
        lambda url, address, approved: (
            "https://93.184.216.34/",
            {"Host": "example.test"},
            {"sni_hostname": "example.test"}
        )
    )

    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            302,
            headers={"Location": "ftp://example.test/file"}
        )
    )

    with httpx.Client(transport=transport) as client:
        with pytest.raises(
            safe_fetcher.SafeFetchError,
            match="Unsupported redirect scheme"
        ):
            safe_fetcher.safe_fetch(
                "https://example.test/start",
                client
            )

def test_validate_allowed_host_accepts_exact_hostname():
    validate_allowed_host(
        "https://remix-skillbridge-5773.ai.studio/",
        {"remix-skillbridge-5773.ai.studio"}
    )


def test_validate_allowed_host_rejects_different_hostname():
    with pytest.raises(SafeFetchError, match="not authorized"):
        validate_allowed_host(
            "https://example.com/",
            {"remix-skillbridge-5773.ai.studio"}
        )


def test_validate_allowed_host_rejects_similar_hostname():
    with pytest.raises(SafeFetchError, match="not authorized"):
        validate_allowed_host(
            "https://remix-skillbridge-5773.ai.studio.example.com/",
            {"remix-skillbridge-5773.ai.studio"}
        )


def test_validate_allowed_host_is_case_insensitive():
    validate_allowed_host(
        "https://REMIX-SKILLBRIDGE-5773.AI.STUDIO/",
        {"remix-skillbridge-5773.ai.studio"}
    )


def test_validate_allowed_host_rejects_invalid_configuration():
    with pytest.raises(SafeFetchError, match="Invalid allowed-host"):
        validate_allowed_host(
            "https://remix-skillbridge-5773.ai.studio/",
            "remix-skillbridge-5773.ai.studio"
        )

def test_get_redirect_target_rejects_different_hostname():
    response = httpx.Response(
        302,
        headers={
            "Location": "https://example.com/redirect"
        }
    )

    with pytest.raises(SafeFetchError, match="outside the approved scope"):
        get_redirect_target(
            response,
            "https://remix-skillbridge-5773.ai.studio/",
            {"remix-skillbridge-5773.ai.studio"}
        )


def test_get_redirect_target_allows_same_hostname(monkeypatch):
    from scanner import safe_fetcher

    monkeypatch.setattr(
        safe_fetcher,
        "resolve_public_addresses",
        lambda hostname, port: {"93.184.216.34"}
    )

    response = httpx.Response(
        302,
        headers={"Location": "/"}
    )

    result = get_redirect_target(
        response,
        "https://remix-skillbridge-5773.ai.studio/",
        {"remix-skillbridge-5773.ai.studio"}
    )

    assert result == (
        "https://remix-skillbridge-5773.ai.studio/",
        {"93.184.216.34"}
    )

def test_safe_fetch_rejects_unauthorized_initial_hostname(monkeypatch):
    from scanner import safe_fetcher

    def unexpected_dns_call(hostname, port):
        raise AssertionError("DNS must not run for unauthorized host.")

    monkeypatch.setattr(
        safe_fetcher,
        "resolve_public_addresses",
        unexpected_dns_call
    )

    with httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200)
        )
    ) as client:
        with pytest.raises(SafeFetchError, match="not authorized"):
            safe_fetch(
                "https://example.com/",
                client,
                allowed_hosts={"remix-skillbridge-5773.ai.studio"}
            )

def test_get_redirect_target_rejects_same_host_subpath():
    response = httpx.Response(
        302,
        headers={"Location": "/login"}
    )

    with pytest.raises(SafeFetchError):
        get_redirect_target(
            response,
            "https://remix-skillbridge-5773.ai.studio/",
            {"remix-skillbridge-5773.ai.studio"}
        )