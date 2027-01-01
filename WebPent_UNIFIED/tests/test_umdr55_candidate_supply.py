"""UM-DR-55 — candidate supply: the ledger, the widened transformer, the
JSON body path to the tools, the validator wiring and the campaign record.

Contract (deliverables/umdr55/DRIFT_REGISTER.md): the ledger is a passive
measurement of the campaign's own traffic; the transformer only widens
WHAT the 54 rules see; a candidate is never a claim; the tools' verdicts
are recorded independently of the promotion outcome.
"""
from __future__ import annotations

import importlib.util
import json
import logging
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from webpent.agents.validator.api_class_transformer import (
    DERIVATION_NAMESPACE,
    MAX_DERIVED_PARAMS_PER_FINDING,
    bullet_identity,
    transform_api_issue,
)
from webpent.models.findings import Finding, Severity, VulnClass
from webpent.shared import candidate_supply as cs

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _clean_ledger():
    cs.reset()
    yield
    cs.reset()


def _api_finding(url: str, *, method: str = "GET", body=None, evidence=None) -> Finding:
    return Finding(
        id=uuid.uuid4(), title="API surface candidate", severity=Severity.MEDIUM,
        description="api_issue candidate for tests", tool_name="recon", url=url,
        request_method=method, request_data=dict(body or {}),
        vuln_class=VulnClass.API_ISSUE, confidence="tentative",
        confidence_level="Pending", evidence=dict(evidence or {}))


def _b(text) -> bytes | None:
    return None if text is None else text.encode()


def _exchange(url, *, method="GET", body=None, content_type=None, status=200,
              response='{"ok": true}', response_type="application/json", target_host=True):
    """One recorded exchange (bodies as bytes, exactly as the transport holds them)."""
    headers = [("content-type", content_type)] if content_type else []
    return cs.observe_exchange(
        method=method, url=url, request_headers=headers, request_body=_b(body),
        status_code=status, response_headers=[("content-type", response_type)],
        response_body=_b(response), target_host=target_host)


def _reflect(url: str) -> None:
    _exchange(url, response="<p>hello-world</p>", response_type="text/html")


# ---------------------------------------------------------------------------
# the ledger
# ---------------------------------------------------------------------------
def test_hook_adapter_records_query_reflection(monkeypatch) -> None:
    """The response hook's adapter: a target exchange is captured passively."""
    monkeypatch.setattr(
        "webpent.shared.engagement_scope.is_engagement_target_host", lambda host: True)
    url = "http://t.test/api/Things/?q=hello-world"
    response = httpx.Response(
        200, text="<p>hello-world</p>", request=httpx.Request("GET", url),
        headers={"content-type": "text/html"})
    cs.observe_response(response)
    points = cs.derivable_points("/api/Things")
    assert [(p["param"], p["location"], p["source"]) for p in points] == [
        ("q", "query", "reflected_value")]
    assert points[0]["reflected"] == "html_text"
    snap = cs.snapshot()
    assert snap["exchanges_observed"] == 1 and snap["reflections_recorded"] == 1
    assert snap["by_location"]["query"] == 1


def test_json_schema_infers_post_body_points_and_excludes_server_fields() -> None:
    body = json.dumps({"id": 7, "comment": "nice one", "rating": 4,
                       "created_at": "2026-01-01", "password": "x"})
    assert _exchange("http://t.test/api/Feedbacks", response=body)
    points = cs.derivable_points("/api/Feedbacks")
    assert [(p["param"], p["method"], p["content_type"]) for p in points] == [
        ("comment", "POST", "application/json"), ("rating", "POST", "application/json")]
    assert points[0]["body_template"]["comment"] == "nice one"
    snap = cs.snapshot()
    assert snap["by_source"] == {"json_response_schema": 2}
    assert snap["injection_points_recorded"] == 2


def test_request_bodies_form_and_json_are_recorded() -> None:
    assert _exchange("http://t.test/api/Login", method="POST",
                     body='{"email": "a@b.co", "password": "secret"}',
                     content_type="application/json")
    assert _exchange("http://t.test/api/Feedbacks", method="POST",
                     body="comment=hi&rating=5",
                     content_type="application/x-www-form-urlencoded")
    login = cs.derivable_points("/api/Login")
    assert [(p["param"], p["source"]) for p in login] == [("email", "request_body")]
    feedback = cs.derivable_points("/api/Feedbacks")
    assert [(p["param"], p["content_type"]) for p in feedback] == [
        ("comment", "application/x-www-form-urlencoded"),
        ("rating", "application/x-www-form-urlencoded")]


def test_non_target_traffic_is_never_supply(monkeypatch) -> None:
    """Fail-closed scope: without a declared engagement host nothing counts."""
    monkeypatch.setattr(
        "webpent.shared.engagement_scope.is_engagement_target_host", lambda host: False)
    assert _exchange("http://t.test/api/Things/?q=hello-world",
                     target_host=None) is False
    assert cs.derivable_points("/api/Things") == []
    assert cs.snapshot()["exchanges_outside_target"] == 1


def test_probe_without_acknowledgement_is_counted_not_derived() -> None:
    cs.note_probe_discoveries([{"param": "debug", "url": "http://t.test/api/Things",
                                "evidence": "behavioural differential"}])
    cs.note_exposed_urls(["http://t.test/api/Things/?q=1"])
    names = [p["param"] for p in cs.derivable_points("/api/Things")]
    assert "q" in names


def test_snapshot_is_deterministic_and_sorted() -> None:
    _reflect("http://t.test/api/Things/?q=hello-world")
    cs.note_candidate(True)
    cs.note_candidate(False)
    cs.note_tool_invocation("sqlmap")
    cs.note_tool_invocation("dalfox")
    cs.note_tool_verdict({"finding_id": "b", "tool": "sqlmap", "deterministic_marker": False})
    cs.note_tool_verdict({"finding_id": "a", "tool": "dalfox", "deterministic_marker": True})
    cs.note_tool_verdict({"finding_id": "b", "tool": "sqlmap", "deterministic_marker": True})
    first, second = cs.snapshot(), cs.snapshot()
    assert first == second
    assert [v["finding_id"] for v in first["tool_verdicts"]] == ["a", "b"]
    assert first["tool_verdicts"][1]["deterministic_marker"] is True  # last verdict wins
    assert first["tool_invocations"] == {"sqlmap": 1, "dalfox": 1}
    assert first["candidates"] == {"seen": 2, "with_injection_points": 1,
                                   "without_injection_point": 1}


# ---------------------------------------------------------------------------
# the transformer — same rules, wider supply
# ---------------------------------------------------------------------------
def test_empty_ledger_keeps_the_54_contract() -> None:
    f = _api_finding("http://t.test/api/search?q=apple")
    res = transform_api_issue(f)
    assert [str(c.id) for c in res.sqli_candidates] == [
        str(uuid.uuid5(DERIVATION_NAMESPACE, f"{f.id}:GET:q"))]
    assert res.xss_candidates == [] and res.reasons == ["no_reflection_evidence"]
    assert cs.snapshot()["candidates"]["with_injection_points"] == 1


def test_ledger_supply_merges_under_the_declared_bound() -> None:
    _reflect("http://t.test/api/Things/?q=hello-world")
    _exchange("http://t.test/api/Things/", response=json.dumps(
        {"id": 1, "comment": "nice", "rating": 3}))
    f = _api_finding("http://t.test/api/Things/?other=1")
    res = transform_api_issue(f)
    assert [(c.target_param, c.request_method) for c in res.sqli_candidates] == [
        ("other", "GET"), ("q", "GET"), ("comment", "POST")]
    assert "bound_applied:4->3" in res.reasons and "supply_ledger:3" in res.reasons
    q = res.sqli_candidates[1]
    assert q.url == "http://t.test/api/Things/?q=hello-world&other=1"
    comment = res.sqli_candidates[2]
    assert comment.evidence["body_content_type"] == "application/json"
    assert comment.request_data["comment"] == "nice"
    assert comment.evidence["api_class_transformer"]["supply"]["source"] == "json_response_schema"
    # Rule X from the ledger's reflection: ONE xss candidate, distinct id,
    # the canonical canary payload so Stage 0 can run.
    assert len(res.xss_candidates) == 1
    xss = res.xss_candidates[0]
    assert str(xss.id) == str(uuid.uuid5(DERIVATION_NAMESPACE, f"{f.id}:GET:q:xss"))
    assert xss.payload == f'<svg/onload=alert("{xss.canary_token}")>'
    assert xss.vuln_class == VulnClass.XSS and xss.confidence_level == "Pending"
    assert xss.url == "http://t.test/api/Things/?q=hello-world&other=1"
    # the original is untouched
    assert f.vuln_class == VulnClass.API_ISSUE and "supply" not in (f.evidence or {})


def test_bullet_identity_is_class_method_path_param_body() -> None:
    a = _api_finding("http://t.test/api/Challenges")
    b = _api_finding("http://t.test/api/Challenges/?key=x")
    assert bullet_identity(a) == bullet_identity(b)
    c = _api_finding("http://t.test/api/Challenges", method="POST", body={"k": "v"})
    assert bullet_identity(c) != bullet_identity(a)
    xss_twin = transform_api_issue(a)  # not needed for the identity — sanity only
    assert MAX_DERIVED_PARAMS_PER_FINDING == 3 and xss_twin.derived_count >= 0


# ---------------------------------------------------------------------------
# the wrappers — JSON body on the wire, one tick per real invocation,
# raw output logged in both verdicts
# ---------------------------------------------------------------------------
def test_sqlmap_json_argv_is_raw_with_content_type() -> None:
    from webpent.tools.exploitation.sqlmap import _build_sqlmap_cmd
    cmd = _build_sqlmap_cmd("http://t.test/api/Feedbacks", request_data={"comment": "a b"},
                            target_param="comment", body_is_json=True)
    assert cmd[cmd.index("--data") + 1] == '{"comment": "a b"}'
    assert cmd[cmd.index("--headers") + 1] == "Content-Type: application/json"
    assert cmd[cmd.index("--method") + 1] == "POST" and "-p" in cmd
    form = _build_sqlmap_cmd("http://t.test/api/Feedbacks", request_data={"comment": "a b"})
    assert form[form.index("--data") + 1] == "comment=a+b" and "--headers" not in form


@pytest.mark.parametrize("tool, text", [
    ("sqlmap", "all tested parameters do not appear to be injectable"),
    ("sqlmap", "Parameter: comment is vulnerable\nType: boolean-based"),
    ("dalfox", "[]"),
    ("dalfox", '[{"type":"V","msg":"Triggered XSS Payload"}]'),
])
def test_wrappers_count_once_and_log_raw_output_in_both_verdicts(
        monkeypatch, caplog, tool, text) -> None:
    monkeypatch.setattr(
        "webpent.shared.engagement_scope.is_engagement_target_host", lambda host: True)
    seen: list[list[str]] = []

    def fake_run(cmd, timeout=None):
        seen.append(list(cmd))
        return text

    monkeypatch.setattr(f"webpent.tools.exploitation.{tool}.run_command", fake_run)
    with caplog.at_level(logging.WARNING, logger=f"webpent.tools.exploitation.{tool}"):
        if tool == "sqlmap":
            from webpent.tools.exploitation.sqlmap import run_sqlmap
            run_sqlmap("http://t.test/api/Feedbacks", request_data={"comment": "x"},
                       target_param="comment", body_is_json=True)
            assert seen[0][seen[0].index("--data") + 1] == '{"comment": "x"}'
        else:
            from webpent.tools.exploitation.dalfox import run_dalfox
            run_dalfox("http://t.test/api/Things/?q=1", request_data={"comment": "x"},
                       target_param="comment", body_is_json=True)
            assert seen[0][seen[0].index("--data") + 1] == '{"comment": "x"}'
            assert "Content-Type: application/json" in seen[0]
    assert cs.snapshot()["tool_invocations"][tool] == 1
    assert ("sqlmap FULL OUTPUT" if tool == "sqlmap" else "dalfox RAW OUTPUT") in caplog.text
    assert text.splitlines()[0] in caplog.text


def test_denied_invocation_is_not_counted(monkeypatch) -> None:
    from webpent.shared.exceptions import ToolExecutionError
    monkeypatch.setattr(
        "webpent.shared.engagement_scope.is_engagement_target_host", lambda host: False)
    monkeypatch.setattr("webpent.tools.exploitation.sqlmap.run_command",
                        lambda cmd, timeout=None: "x")
    from webpent.tools.exploitation.sqlmap import run_sqlmap
    with pytest.raises(ToolExecutionError):
        run_sqlmap("http://evil.test/api")
    assert cs.snapshot()["tool_invocations"]["sqlmap"] == 0


# ---------------------------------------------------------------------------
# validator wiring
# ---------------------------------------------------------------------------
def _state(findings):
    return {"findings": findings, "hypotheses": [], "evidence_ledger": [],
            "payloads_to_test": {}, "optimization_retries": {},
            "optimization_attempt_fingerprints": {}}


def _negative_sqlmap(url, **kwargs):
    return "all tested parameters do not appear to be injectable"


def _wire(monkeypatch, tool_impl):
    import webpent.agents.validator.agent as vagent
    monkeypatch.setattr(vagent, "get_tool",
                        lambda name: SimpleNamespace(func=tool_impl[name]) if name in tool_impl
                        else None)
    bundle = SimpleNamespace(model_dump=lambda mode="json": {"schema_version": 1})
    monkeypatch.setattr(vagent, "verify_replay_evidence", lambda *a, **kw: SimpleNamespace(
        passed=False, reason="stub", proof_bundle=bundle, evidence={}))
    monkeypatch.setattr(vagent, "_persist_finding_incrementally",
                        lambda finding, thread_id=None: True)
    return vagent


def test_validator_derives_xss_from_reflection_with_the_canonical_payload(
        monkeypatch) -> None:
    _reflect("http://t.test/api/search?q=hello-world")
    vagent = _wire(monkeypatch, {"sqlmap": _negative_sqlmap})
    original = _api_finding("http://t.test/api/search?q=hello-world")
    update = vagent.validator_node(_state([original]))
    derived_xss = [f for f in update["findings"]
                   if f.vuln_class == VulnClass.XSS.value]
    assert len(derived_xss) == 1
    assert derived_xss[0].payload.startswith("<svg/onload=alert(")
    assert derived_xss[0].target_param == "q"
    assert derived_xss[0].evidence["api_class_transformer"]["rule"] == "ledger_reflection"
    # Whether dalfox then fires on this sandbox (Stage 0 needs a reachable
    # target) is a FIELD measurement (battery record tool_invocations),
    # not a unit assertion — the candidate is in the xss lane by construction.


def test_validator_passes_json_body_flag_and_dedupes_bullets(monkeypatch) -> None:
    _exchange("http://t.test/api/Feedbacks", response=json.dumps({"id": 1, "comment": "nice"}))
    calls = []

    def sqlmap(url, **kwargs):
        calls.append((kwargs.get("body_is_json"), kwargs.get("target_param")))
        return "all tested parameters do not appear to be injectable"

    vagent = _wire(monkeypatch, {"sqlmap": sqlmap})
    a = _api_finding("http://t.test/api/Feedbacks")
    b = _api_finding("http://t.test/api/Feedbacks/?key=x")
    update = vagent.validator_node(_state([a, b]))
    sqli = [f for f in update["findings"]
            if f.vuln_class == VulnClass.SQLI.value and f.request_method == "POST"]
    assert len(sqli) == 1            # one bullet, one shot
    assert (True, "comment") in calls  # the JSON flag reached the wrapper
    assert sqli[0].evidence["body_content_type"] == "application/json"


def test_validator_unknown_request_kwarg_is_contained_by_the_loop(monkeypatch) -> None:
    """The validator loop already contains a wrapper TypeError: it never
    crashes the node and the original finding keeps its honest path."""
    _exchange("http://t.test/api/Feedbacks", response=json.dumps({"id": 1, "comment": "nice"}))

    def legacy(url, **kwargs):
        raise TypeError("legacy() got an unexpected keyword argument 'body_is_json'")

    vagent = _wire(monkeypatch, {"sqlmap": legacy})
    original = _api_finding("http://t.test/api/Feedbacks")
    update = vagent.validator_node(_state([original]))
    assert any(str(f.id) == str(original.id) for f in update["findings"])


# ---------------------------------------------------------------------------
# the campaign record
# ---------------------------------------------------------------------------
def test_campaign_record_carries_supply_and_verdicts(tmp_path, monkeypatch) -> None:
    spec = importlib.util.spec_from_file_location(
        "umdr49_campaign", REPO / "scripts" / "umdr49_real_campaign.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    import webpent.cli.unified_hunt as hunt

    def fake_hunt(**kwargs):
        cs.note_tool_invocation("sqlmap")
        cs.note_tool_verdict({"finding_id": "f1", "tool": "sqlmap",
                              "deterministic_marker": False, "vuln_class": "sqli"})
        return {"findings_detail": [{"vuln_class": "api_issue",
                                     "url": "http://t.test/api/Things",
                                     "confidence_level": "Needs Human Review"}],
                "requests_used": 3, "phase_costs": {}}

    monkeypatch.setattr(hunt, "run_unified_hunt", fake_hunt)
    monkeypatch.setattr(sys, "argv", ["prog", "--app", "lab", "--url", "http://127.0.0.1:1",
                                      "--run", "9", "--out", str(tmp_path)])
    assert mod.main() == 0
    record = json.loads((tmp_path / "lab_run9.json").read_text())
    # UM-DR-57 widened the record to 1.3.0 (identity_acquisition) and
    # UM-DR-70 to 1.4.0 (form_surface_bridge)
    # UM-DR-72: the record widened to 1.5.0 (the entrypoint field, additive)
    assert record["schema"] == "umdr49-real-campaign/1.5.0"
    assert record["tool_invocations"] == {"sqlmap": 1, "dalfox": 0}
    assert record["tool_verdicts"][0]["finding_id"] == "f1"
    assert record["supply"]["schema"] == cs.SCHEMA
    assert record["candidates_with_injection_points"] == 0
