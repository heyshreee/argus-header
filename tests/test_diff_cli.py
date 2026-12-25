"""Offline CLI comparisons using saved reports only."""

import json
import sys

import pytest

from argus_header import cli


def report(target="one", score=90, levels=()):
    return {
        "scan": {"target": target},
        "score": {"value": score},
        "headers": {"secret": "never-export"},
        "findings": [
            {
                "id": "RULE-" + level,
                "title": "Example [title]",
                "severity": level,
                "evidence": "test",
            }
            for level in levels
        ],
    }


@pytest.fixture
def compare(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli, "scan_target", lambda *args, **kwargs: pytest.fail("Unexpected scan")
    )

    def run(before, after, *args):
        for filename, data in (("before.json", before), ("after.json", after)):
            (tmp_path / filename).write_text(json.dumps(data), encoding="utf8")
        monkeypatch.setattr(
            sys, "argv", ["argus-header", "diff", "before.json", "after.json", *args]
        )
        with pytest.raises(SystemExit) as error:
            cli.main()
        captured = capsys.readouterr()
        return error.value.code, captured.out, captured.err

    return run


def test_plain_diff_informational(compare):
    code, out, err = compare(report(), report(score=20, levels=["HIGH"]))
    assert code == 0 and not err
    assert "DEGRADED" in out and "RULE-HIGH" in out and "[title]" in out


def test_batch_pairing(compare):
    old = [report("b"), report("a"), report("gone")]
    new = [report("a", 80), report("b", 95), report("extra")]
    code, out, err = compare(old, new, "--json")
    assert code == 0 and not err and "never-export" not in out
    data = json.loads(out)
    assert data["added_targets"] == ["extra"]
    assert data["removed_targets"] == ["gone"]
    assert [(c["target"], c["score_delta"]) for c in data["comparisons"]] == [
        ("b", 5),
        ("a", -10),
    ]


@pytest.mark.parametrize(
    "level,code", [("CRITICAL", 1), ("HIGH", 1), ("MEDIUM", 0), ("LOW", 0)]
)
def test_new_only(compare, level, code):
    status, out, _ = compare(
        report(levels=["HIGH"]),
        [report(levels=["HIGH", level])],
        "--fail-on-new",
        "high",
        "--json",
    )
    assert status == code
    result = json.loads(out)
    assert result["passed"] is (code == 0)
    assert len(result["comparisons"][0]["new"]) == 1


@pytest.mark.parametrize("drop,code", [(0, 0), (5, 0), (6, 1)])
def test_score_per_target(compare, drop, code):
    status, out, _ = compare(
        [report(), report("b", 1)],
        [report("b", 99), report(score=90 - drop)],
        "--max-score-drop",
        "5",
        "--json",
    )
    assert status == code
    assert bool(json.loads(out)["comparisons"][0]["violations"]) == bool(code)


def test_both_gates_and_json_file(compare, tmp_path):
    status, out, err = compare(
        report(levels=["LOW"]),
        report(score=89, levels=["HIGH"]),
        "--json",
        "changes.json",
        "--max-score-drop",
        "0",
        "--fail-on-new",
        "medium",
    )
    assert status == 1 and "FIXED" in out and "Score dropped" in err
    change = json.loads((tmp_path / "changes.json").read_text())["comparisons"][0]
    assert len(change["violations"]) == 2
    assert change["fixed"][0]["severity"] == "LOW"


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        [],
        {},
        [report(), report()],
        report("other"),
        report(score=True),
        report(score=101),
        report(levels=["BAD"]),
        dict(report(), error="timeout"),
        dict(report(), findings=[{}]),
    ],
)
def test_invalid_inputs(compare, invalid):
    code, out, err = compare(report(), invalid, "--json")
    assert code == 2 and not out and "Diff error" in err


def test_incomplete_gate(compare):
    status, out, err = compare(
        report(), [report(), report("other")], "--max-score-drop", "0", "--json"
    )
    assert status == 2 and not out and "identical" in err


def test_reject_input_overwrite(compare, tmp_path):
    status, _, _ = compare(report(), report(), "--json", "before.json")
    assert status == 2
    assert json.loads((tmp_path / "before.json").read_text()) == report()


@pytest.mark.parametrize("limit", ["-1", "101", "bad"])
def test_invalid_gate(compare, limit):
    code, out, err = compare(report(), report(), "--max-score-drop", limit, "--json")
    assert code == 2 and not out and err


def test_context_by_target(compare):
    a = dict(
        report("a"),
        tool={"version": "1.2.0"},
        config={"rules": {"cors": True, "hsts": False, "secret": "never-export"}},
    )
    a["scan"]["method"] = "GET"
    b = dict(
        report("a"),
        tool={"version": "1.3.0"},
        config={"rules": {"cors": False, "hsts": False, "csp": "never-export"}},
    )
    b["scan"]["method"] = "HEAD"
    status, out, err = compare(
        [a, report("b")], [report("b"), b], "--json", "--max-score-drop", "0"
    )
    assert status == 0 and not err and "never-export" not in out
    first, second = json.loads(out)["comparisons"]
    context = first["context"]
    assert context["method"] == {"status": "changed", "before": "GET", "after": "HEAD"}
    assert context["version"]["status"] == "changed"
    assert context["rules"]["cors"] == {
        "status": "changed",
        "before": True,
        "after": False,
    }
    assert context["rules"]["hsts"]["status"] == "matching"
    assert context["rules"]["csp"]["status"] == "unavailable"
    assert second["context"]["version"]["status"] == "unavailable"
    assert not first["new"] and not first["fixed"] and first["score_delta"] == 0
    status, out, _ = compare(a, b)
    assert (
        status == 0
        and "cors: True -> False" in " ".join(out.split())
        and "never-export" not in out
    )


def test_optional_metadata_is_not_required(compare):
    old = dict(report(), tool=None, config={"rules": []})
    new = dict(report(), tool={"version": "[red]never-export"}, config=None)
    code, out, _ = compare(old, new, "--json")
    assert code == 0 and "never-export" not in out
    assert (
        json.loads(out)["comparisons"][0]["context"]["rules"]["cors"]["status"]
        == "unavailable"
    )
