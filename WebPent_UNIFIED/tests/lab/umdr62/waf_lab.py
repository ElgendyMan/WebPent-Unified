"""UM-DR-62 WP-5 — the WAF lab pair (test fixtures, never pinned).

Two live loopback servers:

- ``WafServer`` — models a ruleset in front: the benign baseline
  passes (200); the class-specific probe (``?q=1' OR '1=1``) is
  answered with 403 and a challenge body carrying an explicit
  marker, plus a vendor-ish server header.
- ``PlainServer`` — no ruleset: both the baseline and the probe
  answer 200 like any passthrough.

Both record the request paths they saw so the tests can prove the
probe actually reached the server (observed, not assumed).
"""
from __future__ import annotations

import http.server
import threading


class _Recorder:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.paths: list[str] = []

    def saw(self, path: str) -> None:
        with self._lock:
            self.paths.append(path)

    def snapshot(self) -> list[str]:
        with self._lock:
            return list(self.paths)


class WafServer(http.server.BaseHTTPRequestHandler):
    """A ruleset in front: baseline passes, the class probe is blocked."""

    protocol_version = "HTTP/1.1"
    recorder: _Recorder

    def do_GET(self) -> None:  # noqa: N802 — http.server API
        self.recorder.saw(self.path)
        from urllib.parse import unquote
        decoded = unquote(self.path)
        if "OR" in decoded.upper() and "'1=1" in decoded:
            payload = b"request blocked: attention required (challenge)"
            self.send_response(403)
            self.send_header("Server", "we ruleset (WAF)")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        payload = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt: str, *args: object) -> None:  # silence
        return


class PlainServer(http.server.BaseHTTPRequestHandler):
    """A passthrough: every shape answers 200."""

    protocol_version = "HTTP/1.1"
    recorder: _Recorder

    def do_GET(self) -> None:  # noqa: N802 — http.server API
        self.recorder.saw(self.path)
        payload = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt: str, *args: object) -> None:  # silence
        return


def start_lab(kind: str) -> tuple[http.server.ThreadingHTTPServer, _Recorder, int]:
    recorder = _Recorder()
    handler = WafServer if kind == "waf" else PlainServer
    handler.recorder = recorder
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, recorder, httpd.server_address[1]
