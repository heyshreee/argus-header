"""Loopback-only server for the packaged dashboard."""

from __future__ import annotations

import json
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx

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
        if self.path != "/review":
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if (
                self.headers.get_content_type() != "application/json"
                or not 0 < size <= 8192
            ):
                raise ValueError("Expected a JSON URL string up to 8192 bytes.")
            value = json.loads(self.rfile.read(size))
            result = review(value)
            self.send_data(
                400 if result.get("error") else 200, json.dumps(result).encode()
            )
        except (ValueError, httpx.InvalidURL, RecursionError) as exc:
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
