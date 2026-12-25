"""Connection metadata and error handling without external network access."""

from datetime import datetime, timezone
from unittest.mock import Mock

import httpx
import pytest

from argus_header.connection import certificate_details, inspect_connection
from argus_header.markdown import render_markdown
from argus_header.output.html_report import render_html
from argus_header.scanner import scan_target

URL = "https://example.test/"
CERT = {
    "subject": ((("commonName", "example.test"),),),
    "issuer": ((("organizationName", "Example <Authority>"),),),
    "subjectAltName": (("DNS", "example.test"), ("IP Address", "192.0.2.1")),
    "notBefore": "Jan  1 00:00:00 2026 GMT",
    "notAfter": "Mar  1 00:00:00 2026 GMT",
}


@pytest.mark.parametrize(
    "date,status,days",
    [
        ("2025-12-31", "not yet valid", 60),
        ("2026-01-01", "valid", 59),
        ("2026-01-30", "expires soon", 30),
        ("2026-03-01", "expired", 0),
    ],
)
def test_validity(date, status, days):
    now = datetime.fromisoformat(date).replace(tzinfo=timezone.utc)
    data = certificate_details(CERT, now)
    assert data["days_remaining"] == days
    assert data["status"] == status
    assert data["names"] == ["example.test", "192.0.2.1"]
    assert data["issuer"] == "organizationName=Example <Authority>"


def test_unknown_expiry():
    assert (
        certificate_details({"notAfter": "invalid"}, datetime.now(timezone.utc))[
            "status"
        ]
        == "unknown"
    )


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_no_socket_metadata(scheme):
    response = httpx.Response(
        200, request=httpx.Request("GET", f"{scheme}://example.test")
    )
    info = inspect_connection(response)
    assert info["https"] is (scheme == "https")
    assert info["tls"] is None and info["certificate"] is None
    assert info["http_version"] == "HTTP/1.1" and not info["http2"]


def test_final_response(monkeypatch):
    stream = Mock()
    tls = stream.get_extra_info.return_value
    tls.version.return_value = "TLSv1.3"
    tls.cipher.return_value = ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)
    tls.selected_alpn_protocol.return_value = "h2"
    tls.getpeercert.return_value = CERT

    def respond(request):
        if request.url.scheme == "http":
            return httpx.Response(302, headers={"location": URL})
        return httpx.Response(
            200,
            headers=[("set-cookie", "a=1"), ("set-cookie", "b=2")],
            extensions={"network_stream": stream, "http_version": b"HTTP/2"},
        )

    client = httpx.Client

    def factory(**kwargs):
        assert kwargs["http2"] and "verify" not in kwargs
        return client(transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(httpx, "Client", factory)
    report = scan_target("http://example.test/")
    assert report["scan"]["final_url"] == URL
    info = report["connection"]
    assert info["http2"] and info["tls"]["alpn"] == "h2"
    assert info["tls"]["cipher"] == "TLS_AES_128_GCM_SHA256"
    assert info["certificate"]["subject"] == "commonName=example.test"
    assert "TLSv1.3" in render_markdown(report)
    assert "Example &lt;Authority&gt;" in render_html(report)


def test_untrusted_certificate_stops(monkeypatch):
    stub = Mock(side_effect=httpx.ConnectError("CERTIFICATE_VERIFY_FAILED"))
    monkeypatch.setattr(httpx.Client, "stream", stub)
    report = scan_target(URL)
    assert "verification failed" in report["error"]
    stub.assert_called_once()
    assert "connection" not in report


def test_optional_api_reports_connection(monkeypatch):
    pytest.importorskip("fastapi")
    import api

    info = {"http_version": "HTTP/2", "http2": True}
    monkeypatch.setattr(api, "validate_public_http_url", lambda url: None)
    monkeypatch.setattr(
        "argus_header.scanner.fetch_headers",
        lambda *args, **kwargs: {
            "success": True,
            "status_code": 200,
            "headers": {},
            "connection": info,
        },
    )
    response = api.analyze_url(URL)
    assert response.connection == info
    assert response.analysis
    for severity in ("critical", "high", "medium", "low"):
        assert getattr(response.summary, severity) == sum(
            item.severity == severity.upper() for item in response.analysis
        )
