"""UM-DR-53 §5 C1 — the outbound request counter, tested as a contract.

The counter backs the field-economics measurement
(requests-per-confirmed-finding from the REAL campaigns): the
transport-level count of outbound requests, a deterministic function
of the request sequence (never a clock — determinism batteries that
re-run identical campaigns still see identical deltas). Measurement
only: the counter never gates, never blocks, never influences a
request.
"""
from __future__ import annotations

import httpx

from webpent.shared.http import (
    SSRFPinningTransport,
    outbound_request_count,
)


class _RecordingTransport(httpx.BaseTransport):
    """Minimal stand-in transport that never touches the network."""

    def __init__(self) -> None:
        self.calls = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        return httpx.Response(200, text="ok")


def _request() -> httpx.Request:
    # A PUBLIC IP literal: no DNS resolution, no private-range block,
    # and the recording transport never opens a socket.
    return httpx.Request("GET", "https://93.184.216.34/probe")


class TestOutboundRequestCounter:
    def test_handled_requests_are_counted_exactly(self) -> None:
        transport = SSRFPinningTransport(wrapped=_RecordingTransport())
        before = outbound_request_count()
        transport.handle_request(_request())
        transport.handle_request(_request())
        assert outbound_request_count() - before == 2

    def test_reading_is_pure(self) -> None:
        """outbound_request_count() never advances the counter."""
        first = outbound_request_count()
        second = outbound_request_count()
        third = outbound_request_count()
        assert first == second == third

    def test_counter_never_gates(self) -> None:
        """The counter is measurement only: a counted request still
        flows through the pinned pipeline (200 from the stand-in)."""
        transport = SSRFPinningTransport(wrapped=_RecordingTransport())
        response = transport.handle_request(_request())
        assert response.status_code == 200
