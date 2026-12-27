import pytest

from scanner.fetcher import validate_url, load_observations


@pytest.mark.parametrize(
    "url",
    [
        "file:///C:/Windows",
        "ftp://example.com",
        "http://localhost",
        "http://127.0.0.1",
        "not-a-valid-url",
        "",
        None,
    ],
)
def test_invalid_urls_are_rejected(url):
    assert validate_url(url) is False


def test_embedded_credentials_are_rejected():
    url = "https://user:password@example.com"

    assert validate_url(url) is False


def test_invalid_port_is_rejected():
    url = "https://example.com:99999"

    assert validate_url(url) is False


def test_offline_observations_load():
    observations = load_observations()

    assert isinstance(observations, list)
    assert len(observations) == 3


def test_observation_structure():
    observations = load_observations()

    for item in observations:
        assert "url" in item
        assert "headers" in item or "fetch_error" in item
        assert "tls" in item or "fetch_error" in item
