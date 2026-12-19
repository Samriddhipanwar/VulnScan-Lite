import httpx
from scanner.safe_fetcher import create_http_client
import socket
import pytest

from scanner.safe_fetcher import (
    is_public_ip,
    resolve_public_addresses,
    validate_redirect_url,
    SafeFetchError
)
from scanner.safe_fetcher import is_public_ip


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

def test_empty_dns_response(monkeypatch):

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: []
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


def test_reject_unsupported_redirect():
    with pytest.raises(SafeFetchError):
        validate_redirect_url("ftp://example.test")    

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