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
    "value",
    [
        "http://127.0.0.1/",
        "file:///tmp",
        None,
        "",
        pytest.param("a" * 8200, id="oversize"),
    ],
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


def sample(name, count=1):
    return {
        "scan": {"target": name},
        "score": {"value": 90},
        "findings": [
            {
                "id": "R1",
                "category": "Cookies",
                "severity": "HIGH",
                "title": "<b>text</b>",
                "evidence": "one",
            }
            for _ in range(count)
        ],
    }


def post_pair(browser, before, after, **limits):
    import json

    first = json.dumps(before).encode()
    return browser.post(
        "/compare",
        content=first + json.dumps(after).encode(),
        headers={
            "Content-Type": "application/octet-stream",
            "X-Baseline-Bytes": str(len(first)),
            **limits,
        },
    )


def test_saved_and_comparison_parity(browser, monkeypatch):
    from argus_header.diff.scanner_diff import compare_reports

    monkeypatch.setattr(web, "review", lambda *_: pytest.fail("unexpected live scan"))
    target = "https://one.example"
    before = [sample(target), sample("two"), sample("gone")]
    after = [sample("two", 0), sample(target, 2), sample("extra")]
    for data in [before, after, after[0]]:
        response = browser.post("/reports", json=data)
        assert response.json()["reports"] == (
            data if isinstance(data, list) else [data]
        )
        assert response.headers["cache-control"] == "no-store"
    data = post_pair(browser, before, after).json()
    assert data["comparison"] == compare_reports(before, after)
    assert data["details"][0]["unchanged"] == 1
    assert data["details"][0]["new"] == [sample(target)["findings"][0]]
    assert len(data["details"][1]["fixed"]) == 1
    assert post_pair(browser, sample("one"), sample("two")).status_code == 400


@pytest.mark.parametrize(
    "data",
    [
        [],
        [sample("a"), sample("a")],
        dict(sample("a"), error="timeout"),
        {"not": "report"},
        dict(sample("a"), connection=1),
    ],
)
def test_invalid_saved_files(browser, data):
    assert browser.post("/reports", json=data).status_code == 400


@pytest.mark.parametrize("path", ["/reports", "/compare"])
def test_reject_foreign_reports(browser, path):
    assert (
        browser.post(
            path, json={}, headers={"Origin": "https://elsewhere.example"}
        ).status_code
        == 403
    )


def test_file_limits(browser, monkeypatch):
    monkeypatch.setattr(web, "MAX_FILE", 256)
    assert post_pair(browser, sample("a"), sample("a")).status_code == 200
    assert post_pair(browser, sample("a" * 300), sample("a")).status_code == 400
    assert browser.post("/reports", json=sample("a" * 300)).status_code == 400
    assert (
        browser.post(
            "/reports", content=b"{", headers={"Content-Type": "application/json"}
        ).status_code
        == 400
    )


@pytest.mark.parametrize(
    "score,count,passed", [(85, 1, True), (84, 1, False), (90, 2, False)]
)
def test_policy_preview(browser, score, count, passed):
    from argus_header.diff.scanner_diff import compare_reports

    before, after = sample("a"), sample("a", count)
    after["score"]["value"] = score
    limits = {"X-Fail-On-New": "high", "X-Max-Score-Drop": "5"}
    response = post_pair(browser, before, after, **limits)
    assert response.status_code == 200
    result = response.json()["comparison"]
    assert result == compare_reports(before, after, "high", 5)
    assert result["passed"] is passed
    assert result["policy"] == {"fail_on_new": "high", "max_score_drop": 5}


@pytest.mark.parametrize(
    "limits",
    [
        {"X-Fail-On-New": "none"},
        {"X-Fail-On-New": "bad"},
        {"X-Max-Score-Drop": "-1"},
        {"X-Max-Score-Drop": "101"},
        {"X-Max-Score-Drop": "5.2"},
    ],
)
def test_invalid_preview(browser, limits):
    assert post_pair(browser, sample("a"), sample("a"), **limits).status_code == 400


def test_preview_requires_identical_targets(browser):
    before = [sample("a"), sample("b")]
    after = sample("a")
    assert (
        post_pair(browser, before, after, **{"X-Max-Score-Drop": "0"}).status_code
        == 400
    )
    assert post_pair(browser, before, after).json()["comparison"]["policy"] is None
