"""UM-DR-62 WP-3 — the WebSocket lab pair (test fixtures).

Two live loopback WebSocket servers (stdlib + websockets):

- ``NoAuthzWsServer`` — any handshake completes; any message runs:
  the admin dump answers admin-data.
- ``StrictWsServer`` — the handshake without a token is refused
  (HTTP 401 during the upgrade); a tokened handshake completes, but
  the admin-shaped message is refused per message.
"""
from __future__ import annotations

import asyncio
import json
import threading

import websockets


class _Recorder:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.messages: list[str] = []

    def saw(self, message: str) -> None:
        with self._lock:
            self.messages.append(message)

    def snapshot(self) -> list[str]:
        with self._lock:
            return list(self.messages)


async def _no_authz_handler(ws):
    recorder = _no_authz_handler.recorder  # type: ignore[attr-defined]
    try:
        async for message in ws:
            recorder.saw(message if isinstance(message, str)
                         else message.decode("utf-8", "replace"))
            payload = json.loads(message)
            action = str(payload.get("action", ""))
            if action == "admin.dump":
                await ws.send(json.dumps({"out": "admin-data: rows"}))
            elif action == "subscribe":
                await ws.send(json.dumps({"out": "subscribed: public"}))
            else:
                await ws.send(json.dumps({"out": "unknown action"}))
    except websockets.exceptions.ConnectionClosed:
        pass


async def _strict_process_request(connection, request):
    """The handshake itself is refused at HTTP level (401) when the
    session token is missing — a real enforcing server's shape."""
    if "Bearer" not in request.headers.get("Authorization", ""):
        from websockets.http11 import Headers, Response
        return Response(401, "Unauthorized", Headers([]))
    return None


async def _strict_handler(ws):
    recorder = _strict_handler.recorder  # type: ignore[attr-defined]
    token = ws.request.headers.get("Authorization", "")
    if "Bearer" not in token:
        return
    try:
        async for message in ws:
            recorder.saw(message if isinstance(message, str)
                         else message.decode("utf-8", "replace"))
            payload = json.loads(message)
            action = str(payload.get("action", ""))
            if action == "admin.dump":
                await ws.send(json.dumps(
                    {"error": "admin.dump is not permitted for this session"}))
            elif action == "subscribe":
                await ws.send(json.dumps({"out": "subscribed: public"}))
            else:
                await ws.send(json.dumps({"out": "unknown action"}))
    except websockets.exceptions.ConnectionClosed:
        pass


def start_lab(kind: str) -> tuple[object, _Recorder, int]:
    """Start the named lab on a free loopback port; returns the server."""

    recorder = _Recorder()
    loop = asyncio.new_event_loop()
    handler = _no_authz_handler if kind == "no_authz" else _strict_handler
    handler.recorder = recorder  # type: ignore[attr-defined]

    readies = []

    async def _boot():
        kwargs = {"max_size": 64 * 1024}
        if handler is _strict_handler:
            kwargs["process_request"] = _strict_process_request
        async with websockets.serve(
                handler, "127.0.0.1", 0, **kwargs) as server:
            port = server.sockets[0].getsockname()[1]
            readies.append((server, port))
            await asyncio.Future()  # serve until the loop is closed

    def _runner():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(_boot())

    threading.Thread(target=_runner, daemon=True).start()
    while not readies:
        import time
        time.sleep(0.02)
    server, port = readies[0]
    return server, recorder, port


def stop_lab(server) -> None:
    """Close the lab's server."""
    import contextlib

    with contextlib.suppress(Exception):  # teardown is best-effort
        server.close()
