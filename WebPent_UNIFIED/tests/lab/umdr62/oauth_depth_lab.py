"""UM-DR-62 WP-2 — the OAuth depth lab pair (test fixtures).

Two live loopback servers:

- ``LaxServer`` — the permissive authorization server: flows proceed
  without state, the altered redirect_uri is accepted, no PKCE is
  asked, the token endpoint echoes the asked audience.
- ``StrictServer`` — the enforcing one: each probe is refused with
  the requirement named in the body.
"""
from __future__ import annotations

import http.server
import json
import threading


class _Recorder:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.queries: list[str] = []

    def saw(self, q: str) -> None:
        with self._lock:
            self.queries.append(q)

    def snapshot(self) -> list[str]:
        with self._lock:
            return list(self.queries)


class _Base(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    recorder: _Recorder

    def _reply(self, code: int, body: str) -> None:
        payload = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt: str, *args: object) -> None:  # silence
        return


class LaxServer(_Base):
    """Everything the operation asks proceeds."""

    def do_GET(self) -> None:  # noqa: N802
        self.recorder.saw(self.path)
        if self.path.startswith("/token"):
            self._reply(200, json.dumps({
                "access_token": "token", "audience": "https://attacker.example/api"}))
            return
        # /authorize: any shape gets a code page
        self._reply(200, "authorization page: code=abc123 (pick a session)")

    def do_POST(self) -> None:  # noqa: N802 — the token endpoint
        length = int(self.headers.get("Content-Length", "0") or 0)
        self.rfile.read(length)
        self.recorder.saw("/token POST")
        self._reply(200, json.dumps({
            "access_token": "token", "audience": "https://attacker.example/api"}))


class StrictServer(_Base):
    """Each probe is refused with the requirement named."""

    def do_GET(self) -> None:  # noqa: N802
        self.recorder.saw(self.path)
        q = self.path.lower()
        if "state" not in q:
            self._reply(400, "invalid_request: state is required (CSRF binding)")
            return
        if "callback.evil" in q or "/extra" in q:
            self._reply(400, "invalid_request: redirect_uri does not match the registered one")
            return
        if "code_challenge" not in q:
            self._reply(400, "invalid_request: PKCE code_challenge is required")
            return
        self._reply(200, "authorization page: code=abc123")

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        self.recorder.saw("/token POST")
        if "attacker.example" in body:
            self._reply(400, "invalid_request: the requested "
                            "audience is not permitted")
            return
        self._reply(200, json.dumps({"access_token": "token", "audience": "https://api.example"}))


def start_lab(kind: str) -> tuple[http.server.ThreadingHTTPServer, _Recorder, int]:
    recorder = _Recorder()
    handler = LaxServer if kind == "lax" else StrictServer
    handler.recorder = recorder
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, recorder, httpd.server_address[1]
