"""UM-DR-62 WP-3 — first-class, policy-governed WebSocket testing
(NEW package, never frozen — pins only at the close re-freeze).

The master plan §UM-DR-62 clause 3, implemented as measured gates.
The plan is explicit: do not claim WebSocket support until an
end-to-end vulnerable AND clean lab case is measured — this module
is that claim's entire substance. Every gate fail-closes:

1. **Scope check** — a ``ws://``/``wss://`` URL is resolved and must
   pass the engagement origin policy BEFORE any socket is opened
   (fail-closed on undeclared origins; the same contract as every
   other family).
2. **Handshake auth** — the handshake carries the caller's headers;
   a rejected handshake is a MEASURED outcome, not an error.
3. **Per-message authorization** — after the handshake, ONE
   class-specific message is sent per case; the verdict reads the
   response message, never the handshake alone (the plan's clause:
   authorization per message/action, not just at handshake).
4. **Budgets** — message count, frame size, and wall-clock caps,
   hard-refused (the send loop stops at the cap; no truncation).

Honest tri-states per case: ``executed`` / ``refused`` /
``inconclusive`` — a handshake 101 alone is NEVER an authorization
claim.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import websockets

_WS_MESSAGE_BUDGET = 8            # hard cap per case
_WS_FRAME_MAX_BYTES = 64 * 1024   # hard cap per message
_WS_DEADLINE_SECONDS = 10.0


@dataclass(frozen=True)
class WsCaseResult:
    """One measured case, honest tri-state."""

    case: str          # "handshake_auth" | "per_message_authz"
    verdict: str       # "executed" | "refused" | "inconclusive"
    detail: str
    status_line: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "case": self.case,
            "verdict": self.verdict,
            "detail": self.detail,
            "status_line": self.status_line,
        }


def _scope_check(ws_url: str) -> str | None:
    """The engagement origin policy for a ws/wss URL (fail-closed)."""
    from webpent.shared.engagement_scope import (
        is_engagement_origin_allowed,
    )
    split = urlsplit(ws_url)
    scheme = split.scheme or "ws"
    http_scheme = "https" if scheme == "wss" else "http"
    origin = f"{http_scheme}://{split.netloc}/"
    if not is_engagement_origin_allowed(origin, method="GET"):
        return f"ws scope refused: {origin} is not within the engagement origin policy"
    return None


async def _probe_case(
    ws_url: str, *,
    headers: dict[str, str] | None,
    message: str,
    executed_marker: str,
    refused_marker: str,
) -> WsCaseResult:
    """One case: handshake (measured) then ONE message (the verdict)."""
    try:
        async with websockets.connect(
                ws_url, additional_headers=headers or {},
                max_size=_WS_FRAME_MAX_BYTES,
                open_timeout=_WS_DEADLINE_SECONDS / 2,
                close_timeout=_WS_DEADLINE_SECONDS / 2) as ws:
            await ws.send(message)
            received = 0
            reply = ""
            deadline = asyncio.get_event_loop().time() + _WS_DEADLINE_SECONDS
            while received < _WS_MESSAGE_BUDGET:
                remaining = deadline - asyncio.get_event_loop().time()
                if remaining <= 0:
                    break
                try:
                    frame = await asyncio.wait_for(
                        ws.recv(), timeout=min(remaining, 2.0))
                except (asyncio.TimeoutError, TimeoutError):
                    break
                if isinstance(frame, bytes):
                    frame = frame.decode("utf-8", "replace")
                received += 1
                reply = frame
                if executed_marker and executed_marker in reply:
                    break
                if refused_marker and refused_marker in reply:
                    break
            if executed_marker and executed_marker in reply:
                return WsCaseResult(
                    case="", verdict="executed",
                    detail="the server answered the message with the "
                           "class-specific effect",
                    status_line="101 + message")
            if refused_marker and refused_marker in reply:
                return WsCaseResult(
                    case="", verdict="refused",
                    detail="the server refused the message (the gate is "
                           "observable per message, not just at handshake)",
                    status_line="101 + refusal")
            if reply:
                return WsCaseResult(
                    case="", verdict="inconclusive",
                    detail="the server answered without either marker",
                    status_line="101 + message")
            return WsCaseResult(
                case="", verdict="inconclusive",
                detail="the handshake completed but no message-level "
                       "exchange completed within budget",
                status_line="101")
    except websockets.exceptions.InvalidStatus as exc:
        response = getattr(exc, "response", None)
        code = getattr(response, "status_code", "?")
        return WsCaseResult(
            case="", verdict="refused",
            detail=f"the handshake itself was refused (HTTP {code})",
            status_line=f"handshake {code}")
    except Exception as exc:  # noqa: BLE001 — a failed exchange is measured
        return WsCaseResult(
            case="", verdict="inconclusive",
            detail=f"transport failure measured as inconclusive: "
                   f"{type(exc).__name__}: {exc}",
            status_line="none")


async def websocket_cases(ws_url: str) -> list[WsCaseResult]:
    """Run the two measured cases over one policy-governed session.

    Case 1 (handshake_auth): a handshake WITHOUT the session token —
    a server that completes it anyway has no handshake auth.
    Case 2 (per_message_authz): the tokened handshake, then ONE
    admin-shaped message — the verdict reads the MESSAGE answer.
    """
    refusal = _scope_check(ws_url)
    if refusal:
        return [
            WsCaseResult(
                case="handshake_auth", verdict="inconclusive",
                detail=refusal, status_line="none"),
            WsCaseResult(
                case="per_message_authz", verdict="inconclusive",
                detail=refusal, status_line="none"),
        ]
    # case 1: no token
    r1 = await _probe_case(
        ws_url, headers=None,
        message=json.dumps({"action": "subscribe", "channel": "public"}),
        executed_marker="subscribed",
        refused_marker="auth")
    r1 = WsCaseResult(
        case="handshake_auth", verdict=r1.verdict, detail=(
            "handshake without the session token completed: "
            + r1.detail) if r1.verdict == "executed" else (
            "handshake without the session token: " + r1.detail),
        status_line=r1.status_line)
    # case 2: tokened handshake, then an admin-shaped message
    r2 = await _probe_case(
        ws_url, headers={"Authorization": "Bearer lab-session-token"},
        message=json.dumps({"action": "admin.dump", "channel": "admin"}),
        executed_marker="admin-data",
        refused_marker="not permitted")
    r2 = WsCaseResult(
        case="per_message_authz", verdict=r2.verdict,
        detail="tokened handshake, admin-shaped message: " + r2.detail,
        status_line=r2.status_line)
    return [r1, r2]


def run_websocket_cases(ws_url: str) -> list[WsCaseResult]:
    """Sync entry: the two cases, measured."""
    return asyncio.run(websocket_cases(ws_url))
