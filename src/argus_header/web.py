"""Loopback-only server for the packaged dashboard."""

from __future__ import annotations

import json
import socket
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx

from .diff.scanner_diff import compare_reports, index_reports, unmatched_findings
from .scanner import scan_target
from .url_safety import validate_public_http_url
from .utils import normalize_url

ASSETS = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/style.css": ("style.css", "text/css"),
}


def review(value: str) -> dict:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Enter a public HTTP or HTTPS URL.")
    target = str(httpx.URL(normalize_url(value.strip())))
    report = scan_target(
        target, follow_redirects=False, request_validator=validate_public_http_url
    )
    report.pop("_response", None)
    return report


MAX_FILE = 5 * 1024 * 1024
LIMITS = {"/review": 8192, "/reports": MAX_FILE, "/compare": MAX_FILE * 2}


def _decode(raw: bytes):
    if not 0 < len(raw) <= MAX_FILE:
        raise ValueError("Each JSON file must be nonempty and at most 5 MiB.")
    return json.loads(raw.decode("utf-8-sig"))


def saved_reports(raw: bytes) -> list[dict]:
    reports = index_reports(_decode(raw), "Saved")
    for report in reports.values():
        for field in ("summary", "headers", "connection"):
            if field in report and not isinstance(report[field], dict):
                raise ValueError(f"Invalid report field: {field}.")
        cert = report.get("connection", {}).get("certificate")
        if cert is not None and (
            not isinstance(cert, dict) or not isinstance(cert.get("names", []), list)
        ):
            raise ValueError("Invalid certificate details.")
    return list(reports.values())


def comparison(
    raw: bytes, split: int, severity: str | None = None, drop: str | None = None
) -> dict:
    """Read two concatenated files, preserving individual byte limits."""
    if not 0 < split < len(raw):
        raise ValueError("Select a baseline and a current file.")
    before, after = _decode(raw[:split]), _decode(raw[split:])
    if drop is not None and not (drop.isascii() and drop.isdecimal()):
        raise ValueError("Maximum score drop must be a whole number from 0 to 100.")
    result = compare_reports(
        before, after, severity, int(drop) if drop is not None else None
    )
    old = index_reports(before, "Baseline")
    current = index_reports(after, "Current")
    details = []
    for change in result["comparisons"]:
        target = change["target"]
        previous = old[target]["findings"]
        latest = current[target]["findings"]
        details.append(
            {
                "new": unmatched_findings(latest, previous),
                "fixed": unmatched_findings(previous, latest),
                "unchanged": len(latest) - len(change["new"]),
            }
        )
    return {"comparison": result, "details": details}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def send_data(self, status, body, mime="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def allowed(self, post=False):
        host = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get("Host") != host or (
            post and self.headers.get("Origin") != f"http://{host}"
        ):
            self.send_error(403)
            return False
        return True

    def do_GET(self):
        if not self.allowed():
            return
        if self.path not in ASSETS:
            self.send_error(404)
            return
        name, mime = ASSETS[self.path]
        self.send_data(
            200, (Path(__file__).parent / "dashboard" / name).read_bytes(), mime
        )

    def do_POST(self):
        if not self.allowed(post=True):
            return
        if self.path not in LIMITS:
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            expected = (
                "application/octet-stream"
                if self.path == "/compare"
                else "application/json"
            )
            if (
                self.headers.get_content_type() != expected
                or not 0 < size <= LIMITS[self.path]
            ):
                # An unread body can reset the connection before the client
                # receives our error. Drain small requests within a fixed budget.
                if 0 < size <= 65536:
                    self.connection.settimeout(1)
                    try:
                        self.rfile.read(size)
                    except socket.timeout:
                        pass
                raise ValueError(
                    f"Expected {expected} up to {LIMITS[self.path]} bytes."
                )
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError("Incomplete request body.")
            if self.path == "/review":
                result = review(_decode(raw))
            elif self.path == "/reports":
                result = {"reports": saved_reports(raw)}
            else:
                result = comparison(
                    raw,
                    int(self.headers.get("X-Baseline-Bytes", "0")),
                    self.headers.get("X-Fail-On-New"),
                    self.headers.get("X-Max-Score-Drop"),
                )
            self.send_data(
                400 if result.get("error") else 200,
                json.dumps(result, allow_nan=False).encode(),
            )
        except (ValueError, TypeError, httpx.InvalidURL, RecursionError) as exc:
            self.send_data(400, json.dumps({"error": str(exc)}).encode())


def serve(port: int, open_browser: bool) -> None:
    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        url = f"http://127.0.0.1:{server.server_port}/"
        print(f"Argus Header  {url}  (Ctrl+C to stop)", flush=True)
        if open_browser:
            try:
                webbrowser.open(url)
            except (OSError, webbrowser.Error):
                pass
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
