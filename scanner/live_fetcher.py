import httpx
from scanner.safe_fetcher import (
    safe_fetch,
    create_safe_transport,
    create_http_client,
    SafeFetchError,
)


def fetch_live_observation(url):
    """
    Fetch a live website observation using the safe fetcher.

    TLS expiry remains unknown until certificate-expiry
    extraction is implemented and verified.
    """

    try:
        transport = create_safe_transport()

        with create_http_client(transport) as client:
            result = safe_fetch(url, client)

        body = result.get("body", b"")

        if not isinstance(body, bytes):
            raise SafeFetchError("Invalid response body.")

        html = body.decode("utf-8", errors="replace")

        return {
            "url": result.get("url", url),
            "status": result.get("status_code"),
            "headers": result.get("headers", {}),
            "html": html,
            "tls": None,
            "fetch_error": None,
        }

    except (SafeFetchError, httpx.HTTPError, OSError):
        return {
            "url": url,
            "status": None,
            "headers": {},
            "html": "",
            "tls": None,
            "fetch_error": "Live website fetch failed.",
        }
