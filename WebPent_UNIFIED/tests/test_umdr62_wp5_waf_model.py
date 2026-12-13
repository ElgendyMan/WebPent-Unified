"""UM-DR-62 WP-5 — the deterministic WAF model, measured on a live pair.

The pair rides the REAL model (``webpent.production.waf_model.
assess_waf`` over the hardened httpx client) against two live loopback
servers from ``tests/lab/umdr62/waf_lab.py``:

- the WAF server must yield ``present`` (probe blocked 403 with a
  challenge body while the benign baseline passed), and its recorder
  must show the probe actually arrived;
- the plain server must yield ``not_observed`` (the probe answered
  like the baseline) — a measurement about the pair, never an
  assertion of absence against shapes not yet probed.

The scope: the hardened client fail-closes on undeclared origins, so
each fixture declares its lab origin (the engagement scope is atomic
per campaign — one declaration per test governs the whole test).
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_LAB = Path(__file__).parent / "lab" / "umdr62" / "waf_lab.py"
_spec = importlib.util.spec_from_file_location("umdr62_waf_lab", _LAB)
lab = importlib.util.module_from_spec(_spec)
sys.modules["umdr62_waf_lab"] = lab
_spec.loader.exec_module(lab)  # type: ignore[union-attr]

from webpent.production.waf_model import assess_waf  # noqa: E402
from webpent.shared.engagement_scope import (  # noqa: E402
    clear_engagement_target_hosts,
    set_engagement_target_hosts,
)


@pytest.fixture()
def waf_pair():
    httpd, recorder, port = lab.start_lab("waf")
    token = set_engagement_target_hosts(f"http://127.0.0.1:{port}")
    yield f"http://127.0.0.1:{port}", recorder
    clear_engagement_target_hosts(token)
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture()
def plain_pair():
    httpd, recorder, port = lab.start_lab("plain")
    token = set_engagement_target_hosts(f"http://127.0.0.1:{port}")
    yield f"http://127.0.0.1:{port}", recorder
    clear_engagement_target_hosts(token)
    httpd.shutdown()
    httpd.server_close()


def test_waf_pair_reports_present(waf_pair):
    base_url, recorder = waf_pair
    assessment = assess_waf(base_url)
    assert assessment.status == "present", (
        f"the WAF lab must report present; got {assessment.status!r} "
        f"({assessment.as_dict()})")
    from urllib.parse import unquote
    paths = [unquote(p) for p in recorder.snapshot()]
    assert any("'1=1" in p for p in paths), (
        "the recorder must show the class-specific probe actually arrived")
    assert assessment.baseline.status_code == 200
    assert assessment.probe.status_code == 403


def test_plain_pair_reports_not_observed(plain_pair):
    base_url, recorder = plain_pair
    assessment = assess_waf(base_url)
    assert assessment.status == "not_observed", (
        f"the plain lab must report not_observed; got "
        f"{assessment.status!r} ({assessment.as_dict()})")
    assert assessment.baseline.status_code == 200
    assert assessment.probe.status_code == 200
    from urllib.parse import unquote
    paths = [unquote(p) for p in recorder.snapshot()]
    assert any("'1=1" in p for p in paths), (
        "the recorder must show the probe reached the plain server too")


def test_the_record_is_the_structured_authority(waf_pair):
    """The graph consumes the structured record, not prose (the V10
    P3-6 residual corrected): ``as_dict`` carries the full provenance."""
    base_url, _ = waf_pair
    record = assess_waf(base_url).as_dict()
    assert record["status"] == "present"
    assert set(record) >= {
        "status", "vendor", "confidence", "signals",
        "baseline", "probe", "notes"}
    assert record["baseline"]["status_code"] == 200
    assert record["probe"]["status_code"] == 403


def test_the_node_emits_the_structured_record(waf_pair):
    """The graph node consumes the model and emits ``waf_assessment``:
    the V10 P3-6 residual (informational-only) corrected end-to-end."""
    from types import SimpleNamespace

    from webpent.agents.waf_detector.agent import waf_detector_node

    base_url, recorder = waf_pair
    state = {
        "target": SimpleNamespace(url=base_url),
        "crawled_data": {},
        "messages": [],
    }
    out = waf_detector_node(state)
    record = out.get("waf_assessment")
    assert isinstance(record, dict) and record["status"] == "present", (
        f"the node must emit the structured record; got {record!r}")
    assert record["probe"]["status_code"] == 403
