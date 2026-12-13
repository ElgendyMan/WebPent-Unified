"""UM-DR-62 WP-4 — the smuggling lab pair (test fixtures, never pinned).

Two REAL socket servers, each speaking plain HTTP/1.1 over a bound
loopback port:

- ``VulnerableSplitServer`` — the CL.TE lab target. The front-end
  layer honors Content-Length and slices the body; the back-end layer
  honors Transfer-Encoding and reads chunked, so the bytes after the
  terminating ``0\\r\\n\\r\\n`` are interpreted as the next request on
  the same connection (connection poisoning). The smuggled request is
  an innocent ``GET /smuggled-mirror`` that echoes a fixed canary line
  in its response — an observable effect channel with no destructive
  action, per the master plan's lab-controls clause.

- ``CleanServer`` — the negative control. One parser only; a request
  with BOTH Content-Length and Transfer-Encoding is rejected with 400
  at the front door, and no second request is ever read from the
  connection. Every normal request answers 200 with a stable body.

Both servers record every request line they saw, so the tests can
prove the vulnerable pair actually smuggled (the back-end saw the
canary request) and the clean pair never did.
"""
from __future__ import annotations

import http.server
import threading

CANARY_PATH = "/smuggled-mirror"
CANARY_LINE = "webpent-umdr62-smuggling-lab-canary"


class _Recorder:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests: list[str] = []

    def saw(self, line: str) -> None:
        with self._lock:
            self.requests.append(line)

    def snapshot(self) -> list[str]:
        with self._lock:
            return list(self.requests)


class VulnerableSplitServer(http.server.BaseHTTPRequestHandler):
    """Front-end honors CL, back-end honors TE — the CL.TE desync.

    Implemented as one handler with two parser layers over the same
    socket: ``do_POST`` measures the body with Content-Length (front
    end), then re-reads the same stream as chunked (back end). The
    remainder after the chunk terminator is dispatched as a new
    request — exactly the desync shape the agent's CL.TE probe sends.
    """

    protocol_version = "HTTP/1.1"
    recorder: _Recorder  # set by serve()

    # -- front door ---------------------------------------------------
    def do_POST(self) -> None:  # noqa: N802 — http.server API
        # The FRONT layer honors the DECLARED Content-Length literally
        # (as a real front-end does): it slices that many bytes off the
        # connection and hands the slice to the back end.
        declared = int(self.headers.get("Content-Length", "0") or 0)
        declared_body = self.rfile.read(declared) if declared else b""

        # The BACK layer honors Transfer-Encoding over the SAME slice:
        # within it "0\r\n\r\n" is a complete empty chunk, so the back
        # end finishes the request believing it consumed the body — and
        # any bytes the front ALREADY read past the terminator inside
        # the slice, plus whatever follows on the connection, form the
        # poisoned next request (the smuggling window).
        if "chunked" in (self.headers.get("Transfer-Encoding", "") or ""):
            stream = declared_body
            pos = 0
            while True:
                nl = stream.find(b"\r\n", pos)
                if nl < 0:
                    return self._close(400, "back dropped")
                size_line = stream[pos:nl]
                try:
                    size = int(size_line.split(b";")[0].strip() or b"0", 16)
                except ValueError:
                    return self._close(400, "bad chunk")
                pos = nl + 2
                if size == 0:
                    if stream[pos:pos + 2] != b"\r\n":
                        return self._close(400, "bad terminator")
                    pos += 2
                    break
                pos += size + 2  # chunk data + trailing CRLF
            overflow = stream[pos:]  # bytes the front read past the chunk end

            # --- the poisoned remainder: overflow from the front slice
            # plus the next line still on the connection is, to the back
            # end, a brand-new request (connection poisoning).
            smuggled = b""
            if overflow:
                smuggled = overflow
                nl = self.rfile.readline(256)  # the rest of that line
                smuggled += nl
            else:
                smuggled = self.rfile.readline(256)
            if smuggled:
                # A real CL.TE desync produces TWO responses on ONE
                # connection: the front answers the POST it understood
                # (200), and the back answers the poisoned request it
                # saw on the same connection (4xx). That second status
                # line — a 4xx the clean baseline never emits — is the
                # observable effect channel the probe's oracle requires.
                self.recorder.saw(smuggled.decode("latin-1").strip())
                # Both responses carry Content-Length: 0 so the second
                # status line starts cleanly on the wire — the framing a
                # real desync presents to a status-line scanner. The
                # canary rides the 400's body (bodies don't frame).
                self._respond(200, "")
                self._respond(400, f"{CANARY_LINE}")
                return
        self._respond(200, "front ok")

    def do_GET(self) -> None:  # noqa: N802 — http.server API
        self.recorder.saw(self.requestline)
        if CANARY_PATH in self.path:
            self._respond(200, f"{CANARY_LINE}")
            return
        self._respond(200, "clean get")

    # -- plumbing ------------------------------------------------------
    def _respond(self, code: int, body: str) -> None:
        payload = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _close(self, code: int, body: str) -> None:
        try:
            self._respond(code, body)
        finally:
            self.close_connection = True

    def log_message(self, fmt: str, *args: object) -> None:  # silence
        return


class CleanServer(http.server.BaseHTTPRequestHandler):
    """One parser; both-headers requests are rejected at the front door."""

    protocol_version = "HTTP/1.1"
    recorder: _Recorder

    def _reject_ambiguity(self) -> bool:
        has_cl = "Content-Length" in self.headers
        has_te = "chunked" in (self.headers.get("Transfer-Encoding", "") or "")
        if has_cl and has_te:
            self._respond(400, "ambiguous framing rejected")
            self.close_connection = True
            return True
        return False

    def do_POST(self) -> None:  # noqa: N802
        if self._reject_ambiguity():
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length:
            self.rfile.read(length)
        self._respond(200, "clean post")

    def do_GET(self) -> None:  # noqa: N802
        if self._reject_ambiguity():
            return
        self.recorder.saw(self.requestline)
        self._respond(200, "clean get")

    def _respond(self, code: int, body: str) -> None:
        payload = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt: str, *args: object) -> None:  # silence
        return


def start_lab(kind: str) -> tuple[http.server.ThreadingHTTPServer, _Recorder, int]:
    """Start the named lab on a free loopback port.

    kind: "vulnerable" or "clean".
    """
    recorder = _Recorder()
    handler = VulnerableSplitServer if kind == "vulnerable" else CleanServer
    handler.recorder = recorder
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, recorder, httpd.server_address[1]
