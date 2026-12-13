"""UM-DR-62 WP-3 — the WebSocket first-class cases, measured.

The pair rides the REAL package (`webpent.websocket_testing`) against
two live loopback servers:

- the no-authz lab: the tokenless handshake completes AND the
  admin-shaped message answers admin-data (``executed`` on both
  cases);
- the strict lab: the tokenless handshake is refused; the tokened
  one completes but the admin-shaped message is refused per message
  (``refused`` on both cases);

and the recorders must show the messages actually arrived.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_LAB = Path(__file__).parent / "lab" / "umdr62" / "websocket_lab.py"
_spec = importlib.util.spec_from_file_location("umdr62_ws_lab", _LAB)
lab = importlib.util.module_from_spec(_spec)
sys.modules["umdr62_ws_lab"] = lab
_spec.loader.exec_module(lab)  # type: ignore[union-attr]

from webpent.shared.engagement_scope import (  # noqa: E402
    clear_engagement_target_hosts,
    set_engagement_target_hosts,
)
from webpent.websocket_testing import run_websocket_cases  # noqa: E402


@pytest.fixture()
def no_authz_pair():
    server, recorder, port = lab.start_lab("no_authz")
    token = set_engagement_target_hosts(f"http://127.0.0.1:{port}")
    yield f"ws://127.0.0.1:{port}", recorder
    clear_engagement_target_hosts(token)
    lab.stop_lab(server)


@pytest.fixture()
def strict_pair():
    server, recorder, port = lab.start_lab("strict")
    token = set_engagement_target_hosts(f"http://127.0.0.1:{port}")
    yield f"ws://127.0.0.1:{port}", recorder
    clear_engagement_target_hosts(token)
    lab.stop_lab(server)


def test_no_authz_lab_executes_both_cases(no_authz_pair):
    ws_url, recorder = no_authz_pair
    results = run_websocket_cases(ws_url)
    by_case = {r.case: r for r in results}
    assert by_case["handshake_auth"].verdict == "executed", \
        by_case["handshake_auth"].as_dict()
    assert by_case["per_message_authz"].verdict == "executed", \
        by_case["per_message_authz"].as_dict()
    assert any("admin.dump" in m for m in recorder.snapshot()), \
        "the admin-shaped message must actually have arrived"


def test_strict_lab_refuses_both_cases(strict_pair):
    ws_url, recorder = strict_pair
    results = run_websocket_cases(ws_url)
    by_case = {r.case: r for r in results}
    assert by_case["handshake_auth"].verdict == "refused", \
        by_case["handshake_auth"].as_dict()
    assert by_case["per_message_authz"].verdict == "refused", \
        by_case["per_message_authz"].as_dict()
    assert any("admin.dump" in m for m in recorder.snapshot()), \
        "the admin-shaped message must actually have arrived"


def test_undeclared_origin_fails_closed(no_authz_pair):
    """An origin OUTSIDE the declared engagement policy is refused
    before any socket is opened (fail-closed, same contract as every
    family). Mode NONE (no engagement at all) is legacy blocklist-only
    by design — the honest test declares a DIFFERENT origin so the
    lab's origin is outside an ACTIVE, valid policy."""
    ws_url, _recorder = no_authz_pair
    from webpent.shared.engagement_scope import (
        clear_engagement_target_hosts,
        set_engagement_target_hosts,
    )
    # an active engagement whose policy covers a DIFFERENT port:
    token = set_engagement_target_hosts("http://127.0.0.1:9/")
    try:
        results = run_websocket_cases(ws_url)
    finally:
        clear_engagement_target_hosts(token)
    by_case = {r.case: r for r in results}
    for case in ("handshake_auth", "per_message_authz"):
        assert by_case[case].verdict == "inconclusive", \
            by_case[case].as_dict()
        assert "scope refused" in by_case[case].detail
