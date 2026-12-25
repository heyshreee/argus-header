"""Exercise the local server, its assets and its boundary with the scanner."""

import sys
from threading import Thread
from unittest.mock import Mock

import httpx
import pytest

from argus_header import cli, web


@pytest.fixture
def browser():
    with web.ThreadingHTTPServer(("127.0.0.1", 0), web.Handler) as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            with httpx.Client(
                base_url=origin, trust_env=False, headers={"Origin": origin}
            ) as client:
                yield client
        finally:
            server.shutdown()
            thread.join()


def test_assets(browser):
    for path in ["/", "/app.js", "/style.css"]:
        response = browser.get(path)
        assert response.status_code == 200 and response.content
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert browser.get("/pyproject.toml").status_code == 404
    assert browser.get("/", headers={"Host": "example.test"}).status_code == 403


def test_review(browser, monkeypatch):
    validate = Mock()
    monkeypatch.setattr(web, "validate_public_http_url", validate)
    fetch = Mock(
        return_value={
            "success": True,
            "headers": {"access-control-allow-origin": "*"},
            "status_code": 200,
            "connection": {"http_version": "HTTP/2"},
        }
    )
    monkeypatch.setattr("argus_header.scanner.fetch_headers", fetch)
    response = browser.post("/review", json="example.test")
    assert response.status_code == 200
    validate.assert_called_once_with("https://example.test")
    assert not fetch.call_args.kwargs["follow_redirects"]
    data = response.json()
    assert data["connection"]["http_version"] == "HTTP/2"
    assert data["summary"]["total_findings"] and "_response" not in data


@pytest.mark.parametrize(
    "value", ["http://127.0.0.1/", "file:///tmp", None, "", "a" * 8200]
)
def test_blocked(browser, monkeypatch, value):
    fetch = Mock()
    monkeypatch.setattr("argus_header.scanner.fetch_headers", fetch)
    assert browser.post("/review", json=value).status_code == 400
    fetch.assert_not_called()


def test_foreign_origin(browser):
    assert (
        browser.post(
            "/review", headers={"Origin": "https://example.test"}, json="example.test"
        ).status_code
        == 403
    )


@pytest.mark.parametrize(
    "args,expected",
    [([], (0, True)), (["--no-browser", "--port", "8080"], (8080, False))],
)
def test_launch(monkeypatch, args, expected):
    server = Mock()
    monkeypatch.setattr(web, "serve", server)
    monkeypatch.setattr(sys, "argv", ["argus-header", "--web", *args])
    cli.main()
    server.assert_called_once_with(*expected)


def test_auto_open(monkeypatch):
    opened = Mock()
    monkeypatch.setattr(web.webbrowser, "open", opened)
    monkeypatch.setattr(web.ThreadingHTTPServer, "serve_forever", lambda self: None)
    web.serve(0, True)
    assert opened.call_args.args[0].startswith("http://127.0.0.1:")
