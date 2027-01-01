"""UM-DR-57 (W1/E4, the field-measured round 2) — the acquisition record's
three seats.

Battery #25 (run 47036009386) measured a campaign record without any
identity-acquisition evidence while the tools answered 401 with the named
cause ``no_observed_session``: LangGraph 1.2.10 silently drops an update
key the state schema does not declare, and the hunt summary is a fixed
projection. These contracts pin the declared state seat, the summary carry
and the campaign record's export — paths, field names, status codes and
request counts only.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import get_type_hints

RECORD = {
    "schema": "umdr57-identity-acquisition/1.0.0",
    "status": "BLOCKED",
    "cause": "login_endpoint_not_discovered",
    "requests": {"registration": 1, "login": 0, "verification": 0},
    "registration": {
        "registration_path": "/api/Users",
        "field_names": ["email", "password"],
    },
}


def test_state_schema_declares_the_acquisition_seat() -> None:
    from webpent.state.reducers import merge_dicts
    from webpent.state.state import PentestState

    hints = get_type_hints(PentestState, include_extras=True)
    annotation = hints["identity_acquisition"]
    assert getattr(annotation, "__metadata__", ()) == (merge_dicts,), (
        "the record merges like the other declared identity channels"
    )


def test_the_real_state_schema_keeps_the_record() -> None:
    """The measured LangGraph behavior, reversed by the declared seat: a
    node update carrying the key survives into the final state."""
    from langgraph.graph import END, START, StateGraph
    from langgraph.graph.state import CompiledStateGraph

    from webpent.state.state import PentestState

    def identity_node(state):
        # the shape the identity node returns on a blocked acquisition
        return {
            "identity_provisioning_status": "blocked",
            "identity_acquisition": dict(RECORD),
        }

    builder = StateGraph(PentestState)
    builder.add_node("identity_provisioning", identity_node)
    builder.add_edge(START, "identity_provisioning")
    builder.add_edge("identity_provisioning", END)
    graph = builder.compile()
    assert isinstance(graph, CompiledStateGraph)
    final = graph.invoke({"target_url": "http://lab.test"})
    assert final["identity_acquisition"] == RECORD
    assert final["identity_provisioning_status"] == "blocked"


def _hunt_summary(monkeypatch, final_state: dict) -> dict:
    import webpent.cli.unified_hunt as uh
    import webpent.graph.builder as gb

    monkeypatch.setattr(uh, "get_checkpointer", lambda: None)
    monkeypatch.setattr(gb, "build_graph", lambda *a, **k: object())
    monkeypatch.setattr(uh, "_invoke_with_progress", lambda graph, *a, **k: final_state)
    return uh.run_unified_hunt(
        url="http://127.0.0.1:9", mode="standard",
        authorization="umdr57-authorized-test",
        auto_approve=True, no_llm=True, progress=False,
        engagement_id="umdr57-record-carry",
    )


def test_hunt_summary_carries_the_record(monkeypatch) -> None:
    summary = _hunt_summary(monkeypatch, {"findings": [], "identity_acquisition": dict(RECORD)})
    assert summary["identity_acquisition"] == RECORD


def test_hunt_summary_names_the_absent_record(monkeypatch) -> None:
    summary = _hunt_summary(monkeypatch, {"findings": []})
    assert summary["identity_acquisition"] == {}


def _campaign_record(tmp_path, monkeypatch, summary: dict) -> dict:
    script = Path(__file__).resolve().parents[1] / "scripts" / "umdr49_real_campaign.py"
    spec = importlib.util.spec_from_file_location("umdr57_campaign", script)
    module = importlib.util.module_from_spec(spec)
    sys.modules["umdr57_campaign"] = module
    spec.loader.exec_module(module)

    import webpent.cli.unified_hunt as unified_hunt

    monkeypatch.setattr(unified_hunt, "run_unified_hunt", lambda **kwargs: summary)
    monkeypatch.setattr("webpent.shared.http.outbound_request_count", lambda: 0)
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
    return json.loads((out_dir / "testapp_run1.json").read_text(encoding="utf-8"))


def test_campaign_record_exports_the_acquisition_record(tmp_path, monkeypatch) -> None:
    record = _campaign_record(
        tmp_path, monkeypatch,
        {"findings_detail": [], "identity_acquisition": dict(RECORD)},
    )
    # UM-DR-70 widened the record to 1.4.0 (form_surface_bridge);
    # UM-DR-72 widened it to 1.5.0 (the entrypoint field, additive)
    assert record["schema"] == "umdr49-real-campaign/1.5.0"
    assert record["identity_acquisition"] == RECORD


def test_campaign_record_names_the_absent_record(tmp_path, monkeypatch) -> None:
    record = _campaign_record(tmp_path, monkeypatch, {"findings_detail": []})
    assert record["identity_acquisition"] is None
