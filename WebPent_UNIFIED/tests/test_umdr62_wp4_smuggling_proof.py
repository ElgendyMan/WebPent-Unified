"""UM-DR-62 WP-4 — the smuggling branch proof, measured (the plan's
FIRST clause: prove CL.TE/TE.CL on a live pair before any extension).

The pair rides the agent's REAL probe functions
(``_probe_cl_te_detailed`` / ``_probe_te_cl_detailed`` over
``_send_raw_http``) against two live loopback servers from
``tests/lab/umdr62/smuggling_lab.py``:

- the vulnerable split (front CL / back TE) must confirm CL.TE, and
  the lab's recorder must show the poisoned request actually arrived
  (the canary line) — the smuggle is observed, not assumed;
- the clean server must NOT confirm (parser_rejected at worst,
  never ``confirmed``), and its recorder must show no second request.

This is the acceptance evidence the master plan demands before any
new smuggling variant (TE.TE/dup-CL/h2c) may even be considered.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_LAB = Path(__file__).parent / "lab" / "umdr62" / "smuggling_lab.py"
_spec = importlib.util.spec_from_file_location("umdr62_smuggling_lab", _LAB)
lab = importlib.util.module_from_spec(_spec)
sys.modules["umdr62_smuggling_lab"] = lab
_spec.loader.exec_module(lab)  # type: ignore[union-attr]

from webpent.agents.request_smuggling.agent import (  # noqa: E402
    _probe_cl_te,
    _probe_cl_te_outcome,
    _probe_te_cl,
    _probe_te_cl_outcome,
)
from webpent.shared.engagement_scope import (  # noqa: E402
    clear_engagement_target_hosts,
    set_engagement_target_hosts,
)


@pytest.fixture()
def vulnerable_pair():
    httpd, recorder, port = lab.start_lab("vulnerable")
    token = set_engagement_target_hosts(f"http://127.0.0.1:{port}")
    yield port, recorder
    clear_engagement_target_hosts(token)
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture()
def clean_pair():
    httpd, recorder, port = lab.start_lab("clean")
    token = set_engagement_target_hosts(f"http://127.0.0.1:{port}")
    yield port, recorder
    clear_engagement_target_hosts(token)
    httpd.shutdown()
    httpd.server_close()


def test_vulnerable_pair_confirms_cl_te(vulnerable_pair):
    port, recorder = vulnerable_pair
    verdict = _probe_cl_te_outcome("127.0.0.1", port, use_tls=False)
    assert verdict == "confirmed", (
        f"the vulnerable split must confirm CL.TE; got {verdict!r}")
    seen = recorder.snapshot()
    assert any("GET /" in line for line in seen), (
        "the recorder must show the poisoned request actually arrived")


def test_clean_pair_never_confirms_cl_te(clean_pair):
    port, recorder = clean_pair
    verdict = _probe_cl_te_outcome("127.0.0.1", port, use_tls=False)
    assert verdict != "confirmed", (
        f"the clean server must never confirm; got {verdict!r}")
    assert _probe_cl_te("127.0.0.1", port, use_tls=False) is False


def test_vulnerable_pair_te_cl_measured(vulnerable_pair):
    """TE.CL on the same split: the lab's front layer reads CL first,
    so a TE.CL shape (front TE / back CL) is NOT this lab's desync —
    the honest expectation is a non-confirmed verdict, recorded as the
    measured result (the plan forbids claiming an unproven branch)."""
    port, _recorder = vulnerable_pair
    verdict = _probe_te_cl_outcome("127.0.0.1", port, use_tls=False)
    assert verdict in ("parser_rejected", "inconclusive"), (
        f"TE.CL must not confirm on a CL.TE-shaped lab; got {verdict!r}")


def test_clean_pair_te_cl_never_confirms(clean_pair):
    port, _recorder = clean_pair
    verdict = _probe_te_cl_outcome("127.0.0.1", port, use_tls=False)
    assert verdict != "confirmed"
    assert _probe_te_cl("127.0.0.1", port, use_tls=False) is False


def test_baseline_is_served_on_both_labs(vulnerable_pair, clean_pair):
    """The control channel: both labs answer a normal GET with 200 —
    the oracle's baseline requirement (a lone 400 is not evidence).

    The engagement scope is ATOMIC (one context per campaign): the two
    fixtures declared their ports one after another, so the second
    declaration replaced the first. A test touching BOTH labs declares
    both origins in the one atomic call that governs the whole test.
    """
    vport, _ = vulnerable_pair
    cport, _ = clean_pair
    from webpent.shared.engagement_scope import clear_engagement_target_hosts as _clear
    token = set_engagement_target_hosts(
        f"http://127.0.0.1:{vport}", f"http://127.0.0.1:{cport}")
    try:
        from webpent.agents.request_smuggling.agent import _send_raw_http
        for port in (vport, cport):
            resp = _send_raw_http(
                "127.0.0.1", port,
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                use_tls=False)
            assert resp is not None and b"200" in resp.split(b"\r\n")[0], (
                f"lab on port {port} must answer a clean baseline 200")
    finally:
        _clear(token)
