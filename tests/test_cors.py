"""Tests for the deep CORS analyzer."""

from argus_header.analyzers.cors import analyze_cors


def test_no_cors_headers_no_findings():
    findings = analyze_cors({})
    assert findings == []


def test_wildcard_origin_flagged():
    findings = analyze_cors({"access-control-allow-origin": "*"})
    assert any(f["id"] == "ARGUS-CORS-001" for f in findings)


def test_wildcard_with_credentials_is_high():
    findings = analyze_cors(
        {
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
        }
    )
    cors = [f for f in findings if f["id"] == "ARGUS-CORS-001"]
    assert cors and cors[0]["severity"] == "HIGH"


def test_wildcard_without_credentials_is_medium():
    findings = analyze_cors({"access-control-allow-origin": "*"})
    cors = [f for f in findings if f["id"] == "ARGUS-CORS-001"]
    assert cors and cors[0]["severity"] == "MEDIUM"


def test_credentials_with_fixed_explicit_origin_is_not_flagged():
    findings = analyze_cors(
        {
            "access-control-allow-origin": "https://evil.example",
            "access-control-allow-credentials": "true",
        }
    )
    assert not any(f["id"] in {"ARGUS-CORS-002", "ARGUS-CORS-003"} for f in findings)


def test_null_origin_blocked():
    findings = analyze_cors({"access-control-allow-origin": "null"})
    assert any(f["id"] == "ARGUS-CORS-004" for f in findings)


def test_trace_method_flagged():
    findings = analyze_cors(
        {
            "access-control-allow-origin": "https://trusted.example",
            "access-control-allow-methods": "GET, POST, TRACE",
        }
    )
    assert any(f["id"] == "ARGUS-CORS-005" for f in findings)


def test_references_present():
    findings = analyze_cors({"access-control-allow-origin": "*"})
    assert findings[0]["references"]


def test_malformed_origins():
    for value in [
        "https://a.test, https://b.test",
        "https://a.test/path",
        "https://a.test:invalid",
        "",
    ]:
        assert "ARGUS-CORS-008" in {
            f["id"] for f in analyze_cors({"access-control-allow-origin": value})
        }
    assert not analyze_cors({"access-control-allow-origin": "https://[::1]:8080"})


def test_credentials_case_sensitive():
    findings = analyze_cors({"access-control-allow-credentials": "True"})
    assert [f["id"] for f in findings] == ["ARGUS-CORS-007"]


def test_credentialed_wildcard_directives():
    headers = {
        "access-control-allow-origin": "https://a.test",
        "access-control-allow-credentials": "true",
        "access-control-allow-methods": "*",
        "access-control-allow-headers": "*",
        "access-control-expose-headers": "*, Set-Cookie",
    }
    ids = [f["id"] for f in analyze_cors(headers)]
    assert ids.count("ARGUS-CORS-009") == 3
    assert "ARGUS-CORS-010" in ids
    del headers["access-control-allow-credentials"]
    assert [f["id"] for f in analyze_cors(headers)] == ["ARGUS-CORS-010"]
