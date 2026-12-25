"""Fetch response headers and transport metadata in the same request."""

import ssl
import time

import httpx

from .connection import inspect_connection
from .utils import normalize_url


def fetch_headers(url: str, method="GET", follow_redirects=True, timeout=10):
    try:
        with httpx.Client(
            http2=True,
            timeout=timeout,
            follow_redirects=follow_redirects,
            headers={"User-Agent": "Argus-Header"},
        ) as client:
            for attempt in range(4):
                try:
                    with client.stream(method, normalize_url(url)) as response:
                        if (
                            response.status_code not in (429, 500, 502, 503, 504)
                            or attempt == 3
                        ):
                            connection = inspect_connection(response)
                            return {
                                "success": True,
                                "url": str(response.url),
                                "status_code": response.status_code,
                                "headers": dict(response.headers),
                                "set_cookie_headers": response.headers.get_list(
                                    "set-cookie"
                                ),
                                "http_version": connection["http_version"],
                                "connection": connection,
                            }
                        retry_after = response.headers.get("retry-after")
                        if retry_after:
                            if (
                                not retry_after.isdecimal()
                                or len(retry_after) > 5
                                or int(retry_after) > timeout
                            ):
                                return {
                                    "success": False,
                                    "error": "Server requested a later retry.",
                                }
                            time.sleep(int(retry_after))
                            continue
                except httpx.ConnectError as exc:
                    if isinstance(
                        exc.__cause__, ssl.SSLCertVerificationError
                    ) or "CERTIFICATE_VERIFY_FAILED" in str(exc):
                        return {
                            "success": False,
                            "error": "TLS certificate verification failed. Check the hostname, validity dates and trust chain.",
                        }
                    if attempt == 3:
                        raise
                time.sleep(2**attempt)
    except httpx.TimeoutException:
        return {"success": False, "error": "Request timed out."}
    except httpx.TooManyRedirects:
        return {"success": False, "error": "Too many redirects."}
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, OSError) as exc:
        return {"success": False, "error": f"Request failed: {exc}"}
    return {"success": False, "error": "Request failed."}
