"""UM-DR-62 WP-1 — the GraphQL authorization lab pair (test fixtures).

Two live loopback servers speaking JSON-over-HTTP (the GraphQL
transport shape the module's ``send`` callable wraps):

- ``NoAuthzServer`` — resolves whatever the operation asks: the
  admin-shaped path runs beside the public one, both tenants' rows
  come back in one response.
- ``AuthzServer`` — refuses the second shape: per-field gate at the
  resolver boundary; tenants see only their own rows.

Both record the request bodies so the tests prove the probe actually
arrived (observed, not assumed).
"""
from __future__ import annotations

import http.server
import json
import threading


class _Recorder:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.bodies: list[str] = []

    def saw(self, body: str) -> None:
        with self._lock:
            self.bodies.append(body)

    def snapshot(self) -> list[str]:
        with self._lock:
            return list(self.bodies)


class _Base(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    recorder: _Recorder

    def _read_body(self) -> str:
        length = int(self.headers.get("Content-Length", "0") or 0)
        return self.rfile.read(length).decode("utf-8", "replace") if length else ""

    def _reply(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:  # silence
        return


class NoAuthzServer(_Base):
    """Resolves everything the operation asks — no observable gate."""

    def do_POST(self) -> None:  # noqa: N802
        body = self._read_body()
        self.recorder.saw(body)
        payload = json.loads(body or "{}")
        variables = payload.get("variables") or {}
        if "tenantA" in variables:
            # the tenant case: both tenants' rows in one response
            self._reply(200, {"data": {
                "rows": [{"id": variables.get("tenantA")}],
                "otherRows": [{"id": variables.get("tenantB")}]}})
            return
        if "adminShaped" in (payload.get("query") or "") or \
                '"admin-shaped-path"' in body or "admin" in (payload.get("query") or "").lower():
            self._reply(200, {"data": {
                "public": {"id": "public-path"},
                "adminShaped": {"id": "admin-shaped-path"}}})
            return
        self._reply(200, {"data": {"me": {"id": "identity-a"}}})


class AuthzServer(_Base):
    """Refuses the second shape — the gate is observable."""

    def do_POST(self) -> None:  # noqa: N802
        body = self._read_body()
        self.recorder.saw(body)
        payload = json.loads(body or "{}")
        variables = payload.get("variables") or {}
        query = payload.get("query") or ""
        if "tenantA" in variables:
            # only tenant A's rows; tenant B is gated at the resolver
            self._reply(200, {"data": {
                "rows": [{"id": variables.get("tenantA")}],
                "otherRows": None, "errors": [
                    {"message": "tenant gate: other tenant not permitted"}]}})
            return
        if "adminShaped" in query or "admin" in query.lower():
            self._reply(403, {"errors": [
                {"message": "per-field authorization: admin-shaped path refused"}]})
            return
        self._reply(200, {"data": {"me": {"id": "identity-a"}}})


def start_lab(kind: str) -> tuple[http.server.ThreadingHTTPServer, _Recorder, int]:
    recorder = _Recorder()
    handler = NoAuthzServer if kind == "no_authz" else AuthzServer
    handler.recorder = recorder
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, recorder, httpd.server_address[1]
