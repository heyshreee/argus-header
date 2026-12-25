"""Cross-Origin Resource Sharing (CORS) deep analysis.

Identifies dangerous configurations such as wildcard origins combined
with credentials, and inspects methods, headers, exposed headers and
max-age.
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import urlsplit

from argus_header.engine.findings import make_finding
from argus_header.engine.references import references_for


def analyze_cors(headers: Mapping[str, str]) -> list[dict]:
    """Analyze CORS headers and return a list of finding dicts."""
    findings: list[dict] = []

    origin = headers.get("access-control-allow-origin")
    credentials = headers.get("access-control-allow-credentials")
    methods = headers.get("access-control-allow-methods")
    max_age = headers.get("access-control-max-age")

    allow_credentials = credentials is not None and credentials.strip() == "true"
    if credentials is not None and not allow_credentials:
        findings.append(
            cis_finding(
                "ARGUS-CORS-007",
                "Invalid credential directive",
                f"Access-Control-Allow-Credentials: {credentials}",
                "LOW",
                "Only the case-sensitive value true enables credentialed CORS.",
                "Use true for intended credentialed access or omit the header.",
            )
        )
    if origin is None:
        return findings
    if origin.strip() not in ("*", "null") and not _single_origin(origin.strip()):
        findings.append(
            cis_finding(
                "ARGUS-CORS-008",
                "Invalid allow-origin value",
                f"Access-Control-Allow-Origin: {origin}",
                "LOW",
                "A list, path or malformed origin will not match a browser origin.",
                "Return one serialized origin, including scheme and optional port.",
            )
        )
    if allow_credentials:
        for key in (
            "access-control-allow-headers",
            "access-control-expose-headers",
            "access-control-allow-methods",
        ):
            value = headers.get(key, "")
            if "*" in [item.strip() for item in value.split(",")]:
                findings.append(
                    cis_finding(
                        "ARGUS-CORS-009",
                        "Wildcard treated as a literal with credentials",
                        f"{key}: {value}",
                        "LOW",
                        "Credentialed requests treat this asterisk as a literal token.",
                        "List the intended methods or header names explicitly.",
                    )
                )
    exposed = headers.get("access-control-expose-headers", "")
    if any(
        item.strip().lower() in ("set-cookie", "set-cookie2")
        for item in exposed.split(",")
    ):
        findings.append(
            cis_finding(
                "ARGUS-CORS-010",
                "Cookie response headers cannot be exposed",
                f"Access-Control-Expose-Headers: {exposed}",
                "LOW",
                "Browsers filter these headers even when explicitly listed.",
                "Remove cookie response headers from the exposure list.",
            )
        )

    if origin.strip() == "*":
        findings.append(
            cis_finding(
                "ARGUS-CORS-001",
                "Wildcard CORS origin",
                evidence=f"Access-Control-Allow-Origin: {origin}",
                severity="HIGH" if allow_credentials else "MEDIUM",
                impact=(
                    "The wildcard permits non-credentialed reads. Browsers "
                    "reject credentialed reads with a wildcard origin."
                ),
                recommendation=(
                    "Restrict Access-Control-Allow-Origin to a specific set of "
                    "trusted origins. Avoid '*' when credentials is true."
                ),
            )
        )
    # A single response cannot establish whether an explicit origin was
    # reflected from the request or came from a fixed allowlist. Do not turn
    # that ambiguity into a vulnerability finding. Reflection requires an
    # active, multi-Origin probe and is intentionally left to a future rule.

    if origin.strip() == "null":
        findings.append(
            cis_finding(
                "ARGUS-CORS-004",
                "Null CORS origin allowed",
                evidence="Access-Control-Allow-Origin: null",
                severity="MEDIUM",
                impact=(
                    "The literal 'null' origin can be produced from sandboxed "
                    "pages and file:// contexts, enabling cross-origin access "
                    "from unexpected sources."
                ),
                recommendation="Remove the 'null' origin from the allow list.",
            )
        )

    if methods:
        dangerous = [
            m for m in methods.split(",") if m.strip().upper() in ("TRACE", "CONNECT")
        ]
        if dangerous:
            findings.append(
                cis_finding(
                    "ARGUS-CORS-005",
                    "Dangerous CORS method allowed",
                    evidence=f"Access-Control-Allow-Methods: {methods}",
                    severity="MEDIUM",
                    impact=(
                        "Browsers forbid these methods even when listed. "
                        "The policy advertises unsupported behavior."
                    ),
                    recommendation=(
                        "Restrict allowed methods to those actually used, "
                        "excluding TRACE and CONNECT."
                    ),
                )
            )

    if (
        max_age
        and max_age.strip().isdecimal()
        and (len(max_age.strip().lstrip("0")) > 3 or int(max_age.strip()[-3:]) > 600)
    ):
        findings.append(
            cis_finding(
                "ARGUS-CORS-006",
                "Long CORS preflight cache",
                evidence=f"Access-Control-Max-Age: {max_age}",
                severity="LOW",
                impact=(
                    "A very long preflight cache can delay enforcement of "
                    "tightened server policies."
                ),
                recommendation="Keep Access-Control-Max-Age modest (<=600).",
            )
        )

    return findings


def _single_origin(value: str) -> bool:
    try:
        parsed = urlsplit(value)
        return bool(
            parsed.scheme
            and parsed.hostname
            and parsed.username is None
            and not any(c.isspace() or c in ",?#\\" for c in value)
            and not parsed.path
            and not parsed.netloc.endswith(":")
            and (parsed.port is None or 0 <= parsed.port <= 65535)
        )
    except ValueError:
        return False


def cis_finding(
    rule_id: str,
    title: str,
    evidence: str,
    severity: str,
    impact: str,
    recommendation: str,
) -> dict:
    """Build a CORS finding dict with category metadata and references."""
    return make_finding(
        id=rule_id,
        category="CORS",
        severity=severity,
        title=title,
        description=impact,
        evidence=evidence,
        impact=impact,
        recommendation=recommendation,
        risk=impact,
        references=references_for("cors"),
    ).to_dict()
