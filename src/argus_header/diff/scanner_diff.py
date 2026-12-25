"""Comparison mode: diff two scan reports.

Loads two prior JSON reports (before/after) and summarises the change in
security posture: score delta, findings that were fixed (present in the
before report but not the after) and findings that are new.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from typing import Any

from argus_header.engine.policy import FAIL_ON_INDEX, SEVERITY_ORDER
from argus_header.models.configuration import KNOWN_RULES


def _recorded(report: Mapping[str, Any], *path: str) -> Any:
    value: Any = report
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    if path[0] == "config":
        return value if isinstance(value, bool) else None
    if path[0] == "scan":
        return value if value in ("GET", "HEAD") else None
    if isinstance(value, str) and re.fullmatch(r"[0-9][0-9a-zA-Z.+_-]{0,63}", value):
        return value
    return None


def comparison_context(before: dict, after: dict) -> dict:
    """Only compare known, recorded fields. Never infer defaults for old files."""

    def pair(*path: str) -> dict:
        old, new = _recorded(before, *path), _recorded(after, *path)
        status = (
            "unavailable"
            if old is None or new is None
            else ("matching" if old == new else "changed")
        )
        return {"before": old, "after": new, "status": status}

    return {
        "method": pair("scan", "method"),
        "version": pair("tool", "version"),
        "rules": {key: pair("config", "rules", key) for key in KNOWN_RULES},
    }


def _findings_of(report: Mapping[str, Any]) -> list[dict]:
    return list(report.get("findings", []) or [])


def _score_of(report: Mapping[str, Any]) -> int:
    return int(report.get("score", {}).get("value", 0))


def _finding_key(f: Mapping[str, Any]) -> tuple[str, str]:
    # Two findings are considered the same rule instance when they share
    # a rule id and the same substantive evidence.
    rule_id = str(f.get("id", ""))
    evidence = str(f.get("evidence", "") or f.get("issue", "") or f.get("title", ""))
    return rule_id, evidence


def unmatched_findings(items: list[dict], other: list[dict]) -> list[dict]:
    """Cancel matching instances one at a time, preserving input order."""
    remaining = Counter(_finding_key(f) for f in other)
    changes = []
    for item in items:
        key = _finding_key(item)
        if remaining[key]:
            remaining[key] -= 1
            continue
        changes.append(item)
    return changes


def _summary(item: dict) -> dict:
    return {
        "id": item["id"],
        "title": item.get("title") or item.get("issue") or item["id"],
        "severity": item.get("severity"),
    }


def scan_diff(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, Any]:
    """Compare a before/after report pair and return a diff summary."""
    before_findings = _findings_of(before)
    after_findings = _findings_of(after)

    fixed = [
        _summary(item) for item in unmatched_findings(before_findings, after_findings)
    ]
    new = [
        _summary(item) for item in unmatched_findings(after_findings, before_findings)
    ]

    score_before = _score_of(before)
    score_after = _score_of(after)
    delta = score_after - score_before

    if delta > 0:
        posture = "IMPROVED"
    elif delta < 0:
        posture = "DEGRADED"
    else:
        posture = "UNCHANGED"

    return {
        "score_before": score_before,
        "score_after": score_after,
        "score_delta": delta,
        "fixed": fixed,
        "new": new,
        "posture": posture,
    }


def index_reports(data: object, side: str) -> dict[str, dict]:
    reports = data if isinstance(data, list) else [data]
    if not reports:
        raise ValueError(f"{side} has no reports.")
    result: dict[str, dict] = {}
    for index, report in enumerate(reports, 1):
        label = f"{side} report {index}"
        if not isinstance(report, dict) or report.get("error"):
            raise ValueError(f"{label} is invalid or contains a failed scan.")
        scan = report.get("scan")
        target = scan.get("target") if isinstance(scan, dict) else None
        if not isinstance(target, str) or not target.strip():
            raise ValueError(f"{label} is missing scan.target.")
        if target in result:
            raise ValueError(f"{label} repeats a target.")
        score = report.get("score")
        value = score.get("value") if isinstance(score, dict) else None
        if type(value) is not int or not 0 <= value <= 100:
            raise ValueError(f"{label} needs an integer score.value from 0 to 100.")
        findings = report.get("findings")
        if not isinstance(findings, list):
            raise TypeError(f"{label} needs a findings array.")
        for item in findings:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("id"), str)
                or not item["id"].strip()
                or item.get("severity") not in SEVERITY_ORDER
                or any(
                    not isinstance(item.get(key, ""), str)
                    for key in ("title", "issue", "evidence")
                )
            ):
                raise ValueError(f"{label} contains an invalid finding.")
        result[target] = report
    return result


def compare_reports(
    before: object,
    after: object,
    fail_on_new: str | None = None,
    max_score_drop: int | None = None,
) -> dict[str, Any]:
    """Compare saved reports without fetching targets or recomputing scores."""
    if fail_on_new is not None and fail_on_new not in [
        s.lower() for s in SEVERITY_ORDER
    ]:
        raise ValueError("--fail-on-new requires critical, high, medium or low.")
    if max_score_drop is not None and (
        type(max_score_drop) is not int or not 0 <= max_score_drop <= 100
    ):
        raise ValueError("--max-score-drop must be an integer from 0 to 100.")
    old = index_reports(before, "Baseline")
    current = index_reports(after, "Current")
    if old.keys().isdisjoint(current):
        raise ValueError("No shared scan targets.")
    gated = fail_on_new is not None or max_score_drop is not None
    if gated and old.keys() != current.keys():
        raise ValueError("Gated comparisons require identical target sets.")

    comparisons = []
    for target in old:
        if target not in current:
            continue
        diff = scan_diff(old[target], current[target])
        diff["context"] = comparison_context(old[target], current[target])
        violations = []
        if max_score_drop is not None and -diff["score_delta"] > max_score_drop:
            violations.append(
                f"Score dropped by {-diff['score_delta']} (limit {max_score_drop})."
            )
        if fail_on_new is not None:
            threshold = FAIL_ON_INDEX[fail_on_new]
            count = sum(
                SEVERITY_ORDER.index(item["severity"]) < threshold
                for item in diff["new"]
            )
            if count:
                violations.append(f"{count} new finding(s) at {fail_on_new} or higher.")
        comparisons.append({"target": target, **diff, "violations": violations})

    return {
        "comparisons": comparisons,
        "policy": (
            {"fail_on_new": fail_on_new, "max_score_drop": max_score_drop}
            if gated
            else None
        ),
        "added_targets": [target for target in current if target not in old],
        "removed_targets": [target for target in old if target not in current],
        "passed": not any(change["violations"] for change in comparisons),
    }
