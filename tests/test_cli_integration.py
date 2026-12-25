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


def test_terminal_detail_switches(fetch, monkeypatch, capsys):
    fetch.return_value["headers"] = {"x-test": "example"}
    assert invoke(monkeypatch, FIRST) == 0
    normal = capsys.readouterr().out
    assert "Score:" in normal and "ARGUS SECURITY SCORE" not in normal
    assert "Request details" not in normal
    assert invoke(monkeypatch, FIRST, "--score") == 0
    score = capsys.readouterr().out
    assert "ARGUS SECURITY SCORE" in score and "Request details" not in score
    assert (
        invoke(
            monkeypatch,
            FIRST,
            "--verbose",
            "--timeout",
            "4",
            "--no-redirect",
            "--method",
            "HEAD",
        )
        == 0
    )
    verbose = capsys.readouterr().out
    for part in (
        "Request details",
        "Timeout: 4s",
        "Follow redirects: False",
        "Method: HEAD",
        "Duration:",
        "x-test: example",
    ):
        assert part in verbose
    assert "ARGUS SECURITY SCORE" not in verbose
    assert invoke(monkeypatch, FIRST, "--verbose", "--score") == 0
    both = capsys.readouterr().out
    assert "ARGUS SECURITY SCORE" in both and "Request details" in both


@pytest.mark.parametrize("option", ["--json", "--sarif"])
def test_detail_machine_output(fetch, monkeypatch, capsys, option):
    assert invoke(monkeypatch, FIRST, "--verbose", "--score", option) == 0
    assert json.loads(capsys.readouterr().out)


@pytest.mark.parametrize(
    "text",
    [
        "bad: true",
        "rules: {typo: false}",
        'rules: {csp: "false"}',
        "target: {method: PUT}",
        "target: {redirects: 0}",
        "target: {timeout: -1}",
        "target: {timeout: true}",
        "rules: null",
        "policy: {fail_on: null}",
        "policy: {fail_on: hi}",
        "policy: {minimum_score: 101}",
        "policy: {minimum_score: false}",
        "policy: {minimum_score: -1}",
        "rules: []",
        "target: {timeout: 1, timeout: 2}",
        "rules: [",
        "null",
        "[]",
        "policy: {rules: {cors: true}}",
    ],
)
def test_invalid_config_stops_before_scan(fetch, monkeypatch, tmp_path, capsys, text):
    (tmp_path / ".argus.yml").write_text(text)
    assert invoke(monkeypatch, FIRST, "--json") == 2
    captured = capsys.readouterr()
    assert not captured.out and ".argus.yml" in captured.err
    assert invoke(monkeypatch, "check-config") == 2
    fetch.assert_not_called()


def test_check_config_offline(fetch, monkeypatch, tmp_path, capsys):
    assert invoke(monkeypatch, "check-config") == 2
    path = tmp_path / ".argus.json"
    path.write_text('{"rules":{"cors":false},"target":{"method":"head"}}')
    assert invoke(monkeypatch, "check-config") == 0
    assert "Configuration valid" in capsys.readouterr().out
    path.write_text('{"target":{},"target":{}}')
    assert invoke(monkeypatch, "check-config", str(path)) == 2
    path.write_text("rules: {cors: true}")
    assert invoke(monkeypatch, "check-config", str(path)) == 2
    fetch.assert_not_called()


@pytest.mark.parametrize(
    "args", [("--timeout", "0"), ("--min-score", "-1"), ("--min-score", "101")]
)
def test_cli_numeric_limits(fetch, monkeypatch, args):
    assert invoke(monkeypatch, FIRST, *args) == 2
    fetch.assert_not_called()
