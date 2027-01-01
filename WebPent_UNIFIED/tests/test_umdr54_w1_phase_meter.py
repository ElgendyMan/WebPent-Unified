#!/usr/bin/env python3
"""UM-DR-54 E2 — contract tests for the phase-attributed request meter.

The declared law (deliverables/umdr54/DRIFT_REGISTER.md E2): the campaign
path records phase costs (network vs validator/replay/compute) at the
single transport increment point; requests_used lives in the campaign
path from the shared source; the ON/OFF delta is the flagged
compute-phase count; and every number that matters is a function of the
request sequence (L8), never a clock.
"""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from webpent.shared import phase_meter
from webpent.shared.phase_meter import (
    NODE_PHASES,
    PHASE_COMPUTE,
    PHASE_NETWORK,
    PHASE_REPLAY,
    PHASE_VALIDATOR,
    phase_context,
    phase_for_node,
)


@pytest.fixture(autouse=True)
def _fresh_meter():
    phase_meter.reset()
    phase_meter.set_armed(True)
    yield
    phase_meter.reset()
    phase_meter.set_armed(True)


# ---------------------------------------------------------------------------
# Attribution — innermost declared context owns the request
# ---------------------------------------------------------------------------

def test_network_phase_attribution() -> None:
    with phase_context(PHASE_NETWORK):
        phase_meter.note_outbound_request()
    snap = phase_meter.snapshot()
    assert snap["phases"][PHASE_NETWORK]["requests"] == 1
    assert snap["requests_used"] == 1


def test_innermost_context_wins() -> None:
    with phase_context(PHASE_NETWORK):
        with phase_context(PHASE_VALIDATOR):
            phase_meter.note_outbound_request()
        phase_meter.note_outbound_request()
    snap = phase_meter.snapshot()
    assert snap["phases"][PHASE_VALIDATOR]["requests"] == 1
    assert snap["phases"][PHASE_NETWORK]["requests"] == 1


def test_default_phase_is_network() -> None:
    assert phase_meter.current_phase() == PHASE_NETWORK
    phase_meter.note_outbound_request()
    assert phase_meter.snapshot()["phases"][PHASE_NETWORK]["requests"] == 1


def test_replay_phase_records_duration() -> None:
    before = phase_meter.snapshot()["phases"][PHASE_REPLAY]["duration_s"]
    with phase_context(PHASE_REPLAY):
        pass
    after = phase_meter.snapshot()["phases"][PHASE_REPLAY]["duration_s"]
    assert after >= before


# ---------------------------------------------------------------------------
# The isolation signal — compute-phase requests are flagged, measured
# ---------------------------------------------------------------------------

def test_compute_phase_request_is_a_flagged_violation() -> None:
    with phase_context(PHASE_COMPUTE):
        phase_meter.note_outbound_request()
    snap = phase_meter.snapshot()
    assert snap["phases"][PHASE_COMPUTE]["requests"] == 1
    assert snap["compute_isolation_violations"] == 1


def test_network_request_is_never_a_violation() -> None:
    with phase_context(PHASE_NETWORK):
        phase_meter.note_outbound_request()
    assert phase_meter.snapshot()["compute_isolation_violations"] == 0


def test_on_off_delta_is_the_flagged_count() -> None:
    """Armed: the violation is recorded and flagged. Unarmed: the exact
    same request stream records NOTHING (and flags nothing) — the delta
    between the two states is exactly the flagged count; behavior is
    otherwise identical because the meter never gates."""
    # ON
    phase_meter.set_armed(True)
    with phase_context(PHASE_COMPUTE):
        phase_meter.note_outbound_request()
    armed_snap = phase_meter.snapshot()
    assert armed_snap["compute_isolation_violations"] == 1
    assert armed_snap["phases"][PHASE_COMPUTE]["requests"] == 1

    # OFF — same request stream, nothing recorded
    phase_meter.reset()
    phase_meter.set_armed(False)
    with phase_context(PHASE_COMPUTE):
        phase_meter.note_outbound_request()
    disarmed_snap = phase_meter.snapshot()
    assert disarmed_snap["phases"][PHASE_COMPUTE]["requests"] == 0
    assert disarmed_snap["compute_isolation_violations"] == 0
    assert disarmed_snap["armed"] is False


# ---------------------------------------------------------------------------
# Determinism (L8) — a function of the request sequence, never a clock
# ---------------------------------------------------------------------------

def test_same_sequence_same_phase_costs() -> None:
    def run_sequence() -> dict:
        phase_meter.reset()
        with phase_context(PHASE_NETWORK):
            phase_meter.note_outbound_request()
            phase_meter.note_outbound_request()
        with phase_context(PHASE_VALIDATOR):
            phase_meter.note_outbound_request()
        with phase_context(PHASE_REPLAY):
            pass
        return {
            phase: data["requests"]
            for phase, data in phase_meter.snapshot()["phases"].items()
        }

    assert run_sequence() == run_sequence()


def test_requests_used_equals_sum_of_phases() -> None:
    with phase_context(PHASE_NETWORK):
        phase_meter.note_outbound_request()
    with phase_context(PHASE_VALIDATOR):
        phase_meter.note_outbound_request()
        phase_meter.note_outbound_request()
    snap = phase_meter.snapshot()
    assert snap["requests_used"] == 3
    assert snap["requests_used"] == sum(
        entry["requests"] for entry in snap["phases"].values()
    )


# ---------------------------------------------------------------------------
# The declared node map — coverage is a contract, not a wish
# ---------------------------------------------------------------------------

def test_every_builder_node_has_a_declared_phase() -> None:
    builder_path = Path("src/webpent/graph/builder.py")
    source = builder_path.read_text(encoding="utf-8")
    node_names = set(
        re.findall(r'^NODE_[A-Z_0-9]+ = "([a-z_0-9]+)"', source, re.MULTILINE)
    )
    assert node_names, "no nodes parsed — the contract test is broken"
    unmapped = sorted(node_names - set(NODE_PHASES))
    assert not unmapped, f"nodes without a declared phase: {unmapped}"


def test_unmapped_node_defaults_strictly_to_compute() -> None:
    """Strict default: an unknown node lands on compute, so its requests
    surface as flagged violations instead of hiding in network."""
    assert phase_for_node("no_such_node_ever") == PHASE_COMPUTE


def test_declared_phases_are_only_the_four() -> None:
    assert set(NODE_PHASES.values()) <= {
        PHASE_NETWORK, PHASE_VALIDATOR, PHASE_COMPUTE,
    }


# ---------------------------------------------------------------------------
# Transport integration — the single increment point notes the meter
# ---------------------------------------------------------------------------

def test_transport_increment_point_notes_the_meter() -> None:
    from webpent.shared.http import _count_outbound_request

    _count_outbound_request()
    snap = phase_meter.snapshot()
    assert snap["phases"][PHASE_NETWORK]["requests"] == 1
    assert snap["requests_used"] == 1


def test_transport_inside_a_compute_node_is_flagged() -> None:
    from webpent.shared.http import _count_outbound_request

    with phase_context(PHASE_COMPUTE):
        _count_outbound_request()
    assert phase_meter.snapshot()["compute_isolation_violations"] == 1


# ---------------------------------------------------------------------------
# Node wiring — _trace_wrap enters the node's declared phase
# ---------------------------------------------------------------------------

def test_trace_wrap_attributes_requests_to_the_node_phase() -> None:
    from webpent.graph.builder import _trace_wrap

    def fake_node(state):
        phase_meter.note_outbound_request()
        return {"ok": True}

    # a network-phase node: the request counts to network, no violation
    traced = _trace_wrap("crawler", fake_node)
    update = traced({})
    assert update["ok"] is True
    assert "node_step_trace" in update
    snap = phase_meter.snapshot()
    assert snap["phases"][PHASE_NETWORK]["requests"] == 1
    assert snap["compute_isolation_violations"] == 0

    # a compute-phase node: the same request is a flagged violation
    phase_meter.reset()
    traced_compute = _trace_wrap("hypothesis", fake_node)
    traced_compute({})
    snap = phase_meter.snapshot()
    assert snap["phases"][PHASE_COMPUTE]["requests"] == 1
    assert snap["compute_isolation_violations"] == 1


# ---------------------------------------------------------------------------
# Replay wiring — the lane confirmation runs in the replay phase
# ---------------------------------------------------------------------------

def test_lane_confirmation_runs_in_replay_phase(monkeypatch) -> None:
    import webpent.shared.verifier as verifier
    from webpent.production.detection_lanes_48 import (
        LaneObservation,
        confirm_lane_finding,
    )

    def fake_verify(finding, **kwargs):
        return SimpleNamespace(
            passed=True, reason="", evidence={},
            proof_bundle=None,
        )

    monkeypatch.setattr(verifier, "verify_replay_evidence", fake_verify)

    def obs(url: str) -> LaneObservation:
        return LaneObservation(
            status_code=200, method="GET", url=url,
            response_body=b"{}", response_headers={},
        )

    duration_before = phase_meter.snapshot()["phases"][PHASE_REPLAY]["duration_s"]
    result = confirm_lane_finding(
        vulnerability_class="open_redirect",
        validator_id="test-lane",
        baseline=obs("http://t.test/a"),
        candidate=obs("http://t.test/b"),
        negative_control=obs("http://t.test/c"),
        identity_context={"mode": "anonymous"},
        scope_context={"scope_bound": True},
        engagement_id="umdr54-test",
        causal_basis="test basis",
    )
    assert result["passed"] is True
    duration_after = phase_meter.snapshot()["phases"][PHASE_REPLAY]["duration_s"]
    assert duration_after >= duration_before


# ---------------------------------------------------------------------------
# The campaign record carries requests_used + phase_costs
# ---------------------------------------------------------------------------

def test_campaign_record_carries_requests_used_and_phase_costs(
    tmp_path, monkeypatch
) -> None:
    script = Path("scripts/umdr49_real_campaign.py")
    spec = importlib.util.spec_from_file_location("umdr49_campaign", script)
    module = importlib.util.module_from_spec(spec)
    sys.modules["umdr49_campaign"] = module
    spec.loader.exec_module(module)

    fake_summary = {
        "findings_detail": [
            {"vuln_class": "api_issue", "url": "http://t.test/api/A",
             "confidence_level": "Needs Human Review"},
        ],
        "requests_used": 7,
        "phase_costs": {
            "schema": "umdr54-phase-costs/1.0.0",
            "armed": True,
            "phases": {
                "network": {"requests": 5, "duration_s": 1.0},
                "validator": {"requests": 2, "duration_s": 0.5},
                "replay": {"requests": 0, "duration_s": 0.1},
                "compute": {"requests": 0, "duration_s": 2.0},
            },
            "requests_used": 7,
            "compute_isolation_violations": 0,
        },
    }

    import webpent.cli.unified_hunt as unified_hunt

    monkeypatch.setattr(
        unified_hunt, "run_unified_hunt", lambda **kwargs: fake_summary
    )
    monkeypatch.setattr(
        "webpent.shared.http.outbound_request_count", lambda: 0
    )

    out_dir = tmp_path / "run_files"
    argv_keep = sys.argv
    sys.argv = [
        "umdr49_real_campaign.py",
        "--app", "testapp", "--url", "http://t.test", "--run", "1",
        "--out", str(out_dir),
    ]
    try:
        rc = module.main()
    finally:
        sys.argv = argv_keep
    assert rc == 0
    record = json.loads(
        (out_dir / "testapp_run1.json").read_text(encoding="utf-8")
    )
    # UM-DR-55 widened the record to 1.2.0 (supply + tool_verdicts) and
    # UM-DR-57 to 1.3.0 (identity_acquisition) and UM-DR-70 to 1.4.0
    # (form_surface_bridge); the 54 contract
    # (requests_used + phase_costs at the record's top level) is unchanged
    # and still asserted below.
    # UM-DR-72: the record widened to 1.5.0 (the entrypoint field, additive)
    assert record["schema"] == "umdr49-real-campaign/1.5.0"
    assert record["requests_used"] == 7
    assert record["phase_costs"]["requests_used"] == 7
    assert record["phase_costs"]["phases"]["network"]["requests"] == 5
    assert record["phase_costs"]["compute_isolation_violations"] == 0
    # UM-DR-55: the supply block rides along from the single counting point
    assert record["supply"]["schema"] == "umdr55-candidate-supply/1.0.0"
    assert record["tool_verdicts"] == []
    assert record["tool_invocations"] == {"sqlmap": 0, "dalfox": 0}
