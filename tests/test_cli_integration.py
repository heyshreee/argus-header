"""Exercise argument parsing, scanning, policy and output with HTTP mocked."""

import json
import sys
from unittest.mock import Mock

import pytest

from argus_header import cli

FIRST = "https://one.example"
SECOND = "https://two.example"


@pytest.fixture
def fetch(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    stub = Mock(return_value={"success": True, "status_code": 200, "headers": {}})
    monkeypatch.setattr("argus_header.scanner.fetch_headers", stub)
    return stub


def invoke(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["argus-header", *args])
    with pytest.raises(SystemExit) as result:
        cli.main()
    return result.value.code


def test_disable_severity(fetch, monkeypatch, capsys):
    assert (
        invoke(monkeypatch, FIRST, "--fail-on", "none", "--min-score", "0", "--json")
        == 0
    )
    assert json.loads(capsys.readouterr().out)["findings"]


def test_score_only_policy(fetch, tmp_path, monkeypatch, capsys):
    (tmp_path / ".argus.yml").write_text("policy: {fail_on: none, minimum_score: 100}")
    assert invoke(monkeypatch, FIRST, "--json") == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["score"]["value"] < 100
    assert "below the minimum" in captured.err


def test_cli_overrides_config(fetch, monkeypatch, tmp_path):
    (tmp_path / ".argus.yml").write_text(
        "target: {method: GET, redirects: true, timeout: 15}\npolicy: {fail_on: none}"
    )
    assert (
        invoke(
            monkeypatch, FIRST, "--method", "HEAD", "--timeout", "3", "--no-redirect"
        )
        == 0
    )
    fetch.assert_called_once_with(
        FIRST, method="HEAD", follow_redirects=False, timeout=3
    )


def test_config_fallback(fetch, monkeypatch, tmp_path):
    (tmp_path / ".argus.yml").write_text(
        "target: {method: HEAD, redirects: false, timeout: 7}\npolicy: {fail_on: none}"
    )
    assert invoke(monkeypatch, FIRST) == 0
    fetch.assert_called_once_with(
        FIRST, method="HEAD", follow_redirects=False, timeout=7
    )


@pytest.mark.parametrize("option", ["--json", "--sarif"])
@pytest.mark.parametrize("urls", [(FIRST,), (FIRST, SECOND)])
def test_stdout_document(fetch, monkeypatch, capsys, option, urls):
    assert invoke(monkeypatch, *urls, "--parallel", option) == 0
    data = json.loads(capsys.readouterr().out)
    if option == "--json":
        reports = data if len(urls) > 1 else [data]
        assert [r["scan"]["target"] for r in reports] == list(urls)
    else:
        assert data["version"] == "2.1.0"
        assert [r["invocations"][0]["commandLine"] for r in data["runs"]] == [
            f"argus-header {url}" for url in urls
        ]


@pytest.mark.parametrize(
    "option,ext",
    [
        ("--json", "json"),
        ("--sarif", "sarif"),
        ("--report", "html"),
        ("--html", "html"),
        ("--markdown", "md"),
    ],
)
def test_separate_reports(fetch, monkeypatch, tmp_path, option, ext):
    assert invoke(monkeypatch, FIRST, SECOND, option, f"out.{ext}") == 0
    for index, url in enumerate([FIRST, SECOND], 1):
        assert url in (tmp_path / f"out-{index}.{ext}").read_text(encoding="utf8")


def test_reject_ambiguous_stdout(fetch, monkeypatch):
    assert invoke(monkeypatch, FIRST, "--json", "--sarif") == 2
    fetch.assert_not_called()


@pytest.mark.parametrize("option", ["--json", "--sarif"])
def test_failure_keeps_stdout_parseable(fetch, monkeypatch, capsys, option):
    fetch.side_effect = [fetch.return_value, {"success": False, "error": "timeout"}]
    assert invoke(monkeypatch, FIRST, SECOND, option) == 1
    captured = capsys.readouterr()
    assert "timeout" in captured.err
    data = json.loads(captured.out)
    if option == "--json":
        assert data[1]["error"] == "timeout"
    else:
        assert not data["runs"][1]["invocations"][0]["executionSuccessful"]


def test_compare_exported_batches_offline(fetch, monkeypatch, capsys, tmp_path):
    for path, targets in (
        ("before.json", (FIRST, SECOND)),
        ("after.json", (SECOND, FIRST)),
    ):
        assert invoke(monkeypatch, *targets, "--json") == 0
        (tmp_path / path).write_text(capsys.readouterr().out, encoding="utf8")
    fetch.reset_mock()
    assert (
        invoke(
            monkeypatch,
            "diff",
            "before.json",
            "after.json",
            "--json",
            "--fail-on-new",
            "low",
            "--max-score-drop",
            "0",
        )
        == 0
    )
    fetch.assert_not_called()
    result = json.loads(capsys.readouterr().out)
    assert result["passed"]
    assert [item["target"] for item in result["comparisons"]] == [FIRST, SECOND]
    assert all(not item["new"] and not item["fixed"] for item in result["comparisons"])
