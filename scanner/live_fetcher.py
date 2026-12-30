import logging
import httpx
from urllib.parse import urlparse

from scanner.safe_fetcher import (
    safe_fetch,
    create_safe_transport,
    create_http_client,
    SafeFetchError,
)

logger = logging.getLogger(__name__)

def fetch_live_observation(url):
    """
    Fetch a live website observation using the safe fetcher.

    TLS expiry remains unknown until certificate-expiry
    extraction is implemented and verified.
    """

    try:
        parsed = urlparse(url)

        try:
            port = parsed.port
        except ValueError as error:
            raise SafeFetchError("Invalid URL port.") from error

        if (
            parsed.scheme.lower() != "https"
            or parsed.hostname != "remix-skillbridge-5773.ai.studio"
            or port not in (None, 443)
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise SafeFetchError("URL is not authorized for live scanning.")
        transport = create_safe_transport()

        with create_http_client(transport) as client:
            result = safe_fetch(
                url,
                client,
                allowed_hosts={"remix-skillbridge-5773.ai.studio"}
            )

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

    except (SafeFetchError, httpx.HTTPError, OSError) as error:
        logger.exception(
            "Live homepage fetch failed (%s): %s",
            type(error).__name__,
            error
        )
        return {
            "url": url,
            "status": None,
            "headers": {},
            "html": "",
            "tls": None,
            "fetch_error": "Live website fetch failed.",
        }
