"""Metadata from the verified connection that returned the final headers."""

from __future__ import annotations

import ssl
from datetime import datetime, timezone
from typing import Any

import httpx


def certificate_details(cert: dict, now: datetime) -> dict:
    def name(key):
        return ", ".join(f"{k}={v}" for row in cert.get(key, ()) for k, v in row)

    result = {
        "subject": name("subject"),
        "issuer": name("issuer"),
        "names": [
            v for k, v in cert.get("subjectAltName", ()) if k in ("DNS", "IP Address")
        ],
        "status": "unknown",
    }
    for source, field in (("notBefore", "valid_from"), ("notAfter", "valid_until")):
        if not cert.get(source):
            continue
        try:
            stamp = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(cert[source]), timezone.utc
            )
        except (ValueError, OverflowError, OSError):
            continue
        result[field] = stamp.isoformat()
        if source == "notBefore" and now < stamp:
            result["status"] = "not yet valid"
        if source == "notAfter":
            remaining = stamp - now
            result["days_remaining"] = remaining.days
            if result["status"] == "unknown":
                result["status"] = (
                    "expired"
                    if stamp <= now
                    else (
                        "expires soon"
                        if remaining.total_seconds() <= 30 * 86400
                        else "valid"
                    )
                )
    return result


def inspect_connection(response: httpx.Response) -> dict[str, Any]:
    version = response.http_version
    info: dict[str, Any] = {
        "http_version": version,
        "http2": version in ("HTTP/2", "HTTP/2.0"),
        "https": response.url.scheme == "https",
        "tls": None,
        "certificate": None,
    }
    stream = response.extensions.get("network_stream")
    if not info["https"] or stream is None:
        return info
    try:
        session = stream.get_extra_info("ssl_object")
        if session:
            cipher = session.cipher()
            info["tls"] = {
                "version": session.version(),
                "cipher": cipher[0] if cipher else None,
                "alpn": session.selected_alpn_protocol(),
            }
            cert = session.getpeercert()
            if cert:
                info["certificate"] = certificate_details(
                    cert, datetime.now(timezone.utc)
                )
    except (OSError, ValueError, AttributeError):
        # A backend may close its socket before metadata becomes available.
        pass
    return info


def connection_lines(info: dict) -> list[str]:
    if not info:
        return []
    lines = [info["http_version"]]
    tls = info.get("tls")
    if tls:
        lines.append(
            f"{tls['version']} · {tls['cipher']} · ALPN {tls['alpn'] or 'unknown'}"
        )
    else:
        lines.append("TLS details unavailable" if info["https"] else "Plain HTTP")
    cert = info.get("certificate")
    if cert:
        lines.extend(
            [
                f"Subject: {cert['subject']}",
                f"Issuer: {cert['issuer']}",
                f"Expiry: {cert.get('valid_until', 'unknown')} ({cert['status']}, {cert.get('days_remaining', '?')} days left)",
            ]
        )
    return lines
