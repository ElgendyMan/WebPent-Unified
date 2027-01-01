#!/usr/bin/env python3
"""UM-DR-70 — contract tests for the general form bridge.

The declared law (DRIFT_REGISTER.md, the UM-DR-70 opening entry —
registered BEFORE the implementation): a recorded form surface that the
campaign's authenticated session reached, whose own inputs the ledger
acknowledges, yields — through the EXISTING transformer, by its own
rules and bound — Pending candidates carrying ``(url, param, method,
request_data)``; every rule that does not apply is recorded by name;
the blind campaign forms nothing; the ledger, the transformer and every
original are untouched; no session value and no application literal
enters the module. Every test below pins one clause of that law.
"""
from __future__ import annotations

import copy
import inspect
import json
import logging
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from webpent.agents.validator import form_surface_bridge as fb
from webpent.agents.validator.api_class_transformer import (
    DERIVATION_NAMESPACE,
    TRANSFORMER_NAME,
)
from webpent.models.findings import Finding, Severity, VulnClass
from webpent.shared import candidate_supply as cs

REPO = Path(__file__).resolve().parents[1]
ORIGIN = "http://wall.test"
#: session values that must never reach a record
PAGE_COOKIE = "page-" + "x" * 40
STATE_COOKIE = "state-" + "y" * 40


@pytest.fixture(autouse=True)
def _clean_counts():
    cs.reset()
    fb.reset()
    yield
    cs.reset()
    fb.reset()


def _page(path: str) -> str:
    return ORIGIN + path


def _exchange(url, *, method="GET", body=None, content_type=None, status=200,
              response="ok", response_type="text/html", cookies=None,
              auth_header=None):
    headers = [("content-type", content_type)] if content_type else []
    if cookies:
        headers.append(("cookie", cookies))
    if auth_header:
        headers.append(("authorization", auth_header))
    return cs.observe_exchange(
        method=method, url=url, request_headers=headers,
        request_body=None if body is None else body.encode(),
        status_code=status, response_headers=[("content-type", response_type)],
        response_body=response.encode(), target_host=True)


def _post_form(*, path="/search", source="/home", fields=None) -> dict:
    """A recorded form surface exactly in the crawl's own shape."""
    return {
        "action": _page(path),
        "method": "POST",
        "data": dict(fields or {"term": "a", "note": "b", "page": "1", "sort": "x"}),
        "source_url": _page(source),
    }


def _behind_the_wall(form, *, cookies=PAGE_COOKIE) -> None:
    """The crawl's evidence sits in the ledger and the session reached the page."""
    cs.note_exposed_forms([form])
    _exchange(form["source_url"], cookies=f"session={cookies}")


def _api_finding(url: str) -> Finding:
    return Finding(
        id=uuid.uuid4(), title="API surface observed", severity=Severity.LOW,
        description="api_issue candidate for the test", tool_name="api_testing",
        url=url, request_method="GET", request_data={},
        vuln_class=VulnClass.API_ISSUE, confidence="tentative",
        confidence_level="Pending", evidence={},
    )


def _outcomes(result) -> list[str]:
    return [o.outcome for o in result.surfaces]


# ---------------------------------------------------------------------------
# the rules, each with its named rejection
# ---------------------------------------------------------------------------

def test_no_recorded_form_is_a_named_rejection() -> None:
    result = fb.bridge_form_surfaces({"forms": []}, [], campaign_has_session=True)
    assert result.pass_reason == fb.REASON_NO_FORM
    assert result.candidates == [] and result.carriers == []
    assert fb.snapshot()["reasons"] == {fb.REASON_NO_FORM: 1}
    assert fb.recorded_form_surfaces(None) == []
    assert fb.recorded_form_surfaces({"endpoints": ["http://x.test/"]}) == []


def test_post_form_behind_the_session_forms_pending_sqli_candidates() -> None:
    form = _post_form()
    _behind_the_wall(form)
    before = copy.deepcopy(form)

    result = fb.bridge_form_surfaces({"forms": [form]}, [], campaign_has_session=True)

    assert _outcomes(result) == [fb.OUTCOME_CANDIDATES]
    # the transformer's own declared bound decides: the first three parameters
    assert [c.target_param for c in result.candidates] == ["term", "note", "page"]
    (carrier,) = result.carriers
    assert str(carrier.id) == str(uuid.uuid5(
        fb.CARRIER_NAMESPACE,
        json.dumps(["POST", "/search", ["note", "page", "sort", "term"]]),
    ))
    for candidate in result.candidates:
        # Pending evidence, never a claim — only a lane can say otherwise
        assert str(candidate.vuln_class) == "sqli"
        assert candidate.confidence_level == "Pending"
        assert candidate.tool_name == TRANSFORMER_NAME
        # (url, param, method, request_data) — the deterministic path's input
        assert candidate.url == form["action"]
        assert candidate.request_method == "POST"
        assert candidate.request_data == {"term": "a", "note": "b", "page": "1", "sort": "x"}
        # the transformer's uuid5 identity, derived from the carrier
        assert candidate.id == uuid.uuid5(
            DERIVATION_NAMESPACE, f"{carrier.id}:POST:{candidate.target_param}")
        assert candidate.title.startswith("Form injection candidate: ")
        provenance = candidate.evidence[fb.EVIDENCE_KEY]
        assert provenance["carrier"] == str(carrier.id)
        assert provenance["action_path"] == "/search"
        assert provenance["method"] == "POST"
        assert provenance["source_path"] == "/home"
        assert provenance["acknowledged_fields"] == ["term", "note", "page", "sort"]
        # the transformer's own reasons: its bound, and Rule X's honest
        # refusal (no reflection was recorded on this surface)
        assert provenance["transformer_reasons"] == [
            "bound_applied:4->3", "no_reflection_evidence"]
        assert candidate.evidence["api_class_transformer"]["derived_from"] == str(carrier.id)
        assert candidate.evidence["api_class_transformer"]["rule"] == "recorded_injection_point"
    assert PAGE_COOKIE not in json.dumps([c.evidence for c in result.candidates])
    # the recorded form itself is never modified
    assert form == before
    # the transformer's own counting point saw the carrier — once
    assert cs.snapshot()["candidates"] == {
        "seen": 1, "with_injection_points": 1, "without_injection_point": 0}
    measured = fb.snapshot()
    assert (measured["passes"], measured["surfaces"], measured["carriers"]) == (1, 1, 1)
    assert (measured["sqli"], measured["xss"]) == (3, 0)
    assert measured["reasons"] == {fb.OUTCOME_CANDIDATES: 1}
    assert measured["bound"] == fb.MAX_FORM_CARRIERS == 6
    assert measured["transformer_bound"] == 3


def test_an_excluded_field_is_never_supply() -> None:
    """The ledger's exclusion law decides: a credential or server-managed
    field is not supply, and its recorded value never rides the carrier."""
    only_excluded = _post_form(fields={"password": "hunter2", "user_id": "7"})
    _behind_the_wall(only_excluded)
    result = fb.bridge_form_surfaces({"forms": [only_excluded]}, [], campaign_has_session=True)
    assert _outcomes(result) == [fb.REASON_NO_POINT]
    assert result.surfaces[0].acknowledged_fields == 0
    assert result.carriers == [] and result.candidates == []

    mixed = _post_form(path="/mixed", source="/mixed-page",
                       fields={"password": "hunter2", "term": "a"})
    _behind_the_wall(mixed)
    result = fb.bridge_form_surfaces({"forms": [mixed]}, [], campaign_has_session=True)
    (candidate,) = result.candidates
    assert candidate.target_param == "term"
    assert candidate.request_data == {"term": "a"}
    assert "hunter2" not in json.dumps(candidate.evidence)


def test_blind_campaign_forms_nothing() -> None:
    """Battery 66's shape: the points are recorded, no session exists, and
    the transformer is never handed a carrier."""
    form = _post_form()
    cs.note_exposed_forms([form])
    result = fb.bridge_form_surfaces({"forms": [form]}, [], campaign_has_session=False)
    assert result.pass_reason == fb.REASON_NO_SESSION
    assert result.candidates == [] and result.carriers == []
    assert fb.snapshot()["reasons"] == {fb.REASON_NO_SESSION: 1}
    assert cs.snapshot()["candidates"]["seen"] == 0
    # the ledger's own record stands untouched
    assert sorted(p["param"] for p in cs.derivable_points("/search")) == [
        "note", "page", "sort", "term"]


def test_a_surface_the_session_never_reached_is_not_observed() -> None:
    form = _post_form()
    cs.note_exposed_forms([form])
    _exchange(_page("/elsewhere"), cookies="session=other")  # a session elsewhere
    _exchange(form["source_url"])  # the page itself was fetched anonymously
    result = fb.bridge_form_surfaces({"forms": [form]}, [], campaign_has_session=True)
    assert _outcomes(result) == [fb.REASON_NOT_OBSERVED]
    assert result.carriers == [] and result.candidates == []


def test_an_authorization_header_is_a_session_too() -> None:
    """A token-based session reaches the page as an Authorization header."""
    form = _post_form(path="/token", source="/token-page", fields={"term": "a"})
    cs.note_exposed_forms([form])
    _exchange(form["source_url"], auth_header="Bearer " + "z" * 24)
    result = fb.bridge_form_surfaces({"forms": [form]}, [], campaign_has_session=True)
    assert _outcomes(result) == [fb.OUTCOME_CANDIDATES]
    assert [c.target_param for c in result.candidates] == ["term"]
    assert "zzzz" not in json.dumps(fb.snapshot())


def test_get_form_forms_a_query_candidate() -> None:
    """A non-POST form follows the ledger's law for it: its inputs are QUERY
    supply, so the candidate is a query bullet carrying no body."""
    form = {"action": _page("/lookup"), "method": "GET",
            "data": {"word": "x"}, "source_url": _page("/home")}
    _behind_the_wall(form)
    result = fb.bridge_form_surfaces({"forms": [form]}, [], campaign_has_session=True)
    (candidate,) = result.candidates
    assert candidate.url == "http://wall.test/lookup?word=x"
    assert candidate.request_method == "GET"
    assert candidate.request_data == {}
    assert candidate.target_param == "word"
    assert result.surfaces[0].transformer_reasons == (
        "supply_ledger:1", "no_reflection_evidence")


def test_a_relative_action_resolves_against_its_page() -> None:
    form = {"action": "/lookup", "method": "POST",
            "data": {"term": "a"}, "source_url": _page("/home")}
    _behind_the_wall(form)
    (surface,) = fb.recorded_form_surfaces({"forms": [form]})
    assert surface.action == "http://wall.test/lookup"
    assert surface.identity == '["POST", "/lookup", ["term"]]'
    # the same surface recorded twice is one surface
    assert len(fb.recorded_form_surfaces({"forms": [form, dict(form)]})) == 1


def test_a_record_without_a_resolvable_action_is_named() -> None:
    orphan = {"action": "", "method": "POST", "data": {"term": "a"}, "source_url": ""}
    result = fb.bridge_form_surfaces(
        {"forms": [orphan, "not a record"]}, [], campaign_has_session=True)
    assert result.pass_reason == fb.REASON_NO_FORM
    assert result.unusable_records == 2
    assert fb.snapshot()["reasons"] == {
        fb.REASON_NO_FORM: 1, fb.REASON_FORM_UNUSABLE: 1}


# ---------------------------------------------------------------------------
# the range — already carried, bounded, counted once
# ---------------------------------------------------------------------------

def test_a_path_with_an_api_issue_finding_is_already_carried() -> None:
    form = _post_form()
    _behind_the_wall(form)
    original = _api_finding(_page("/search/"))  # the same normalized path
    result = fb.bridge_form_surfaces({"forms": [form]}, [original], campaign_has_session=True)
    assert _outcomes(result) == [fb.REASON_CARRIED]
    assert result.carriers == [] and result.candidates == []


def test_a_revalidation_counts_the_surface_once() -> None:
    form = _post_form()
    _behind_the_wall(form)
    first = fb.bridge_form_surfaces({"forms": [form]}, [], campaign_has_session=True)
    second = fb.bridge_form_surfaces(
        {"forms": [form]}, first.candidates, campaign_has_session=True)
    assert _outcomes(second) == [fb.REASON_CARRIED]
    assert second.carriers == [] and second.candidates == []
    # the transformer saw the carrier exactly once across both passes
    assert cs.snapshot()["candidates"]["seen"] == 1


def test_a_candidate_already_on_the_range_is_not_doubled() -> None:
    first_form = _post_form(path="/one", source="/one", fields={"term": "a"})
    twin_form = _post_form(path="/one", source="/two",
                           fields={"term": "a", "extra": "e"})
    _behind_the_wall(first_form)
    _behind_the_wall(twin_form)
    result = fb.bridge_form_surfaces(
        {"forms": [first_form, twin_form]}, [], campaign_has_session=True)
    assert len(result.carriers) == 2
    # one bullet, one shot: the two carriers' `term` candidates carry
    # different recorded bodies (two bullets), while `extra` is the same
    # (param, method, path, body) from both — joined once
    assert [(c.target_param, dict(c.request_data)) for c in result.candidates] == [
        ("term", {"term": "a"}),
        ("extra", {"term": "a", "extra": "e"}),
        ("term", {"term": "a", "extra": "e"}),
    ]
    assert result.merged_bullets == 1
    assert fb.snapshot()["merged_bullets"] == 1


def test_the_carrier_bound_is_enforced_and_recorded() -> None:
    forms = [_post_form(path=f"/p{n}", source=f"/s{n}", fields={"term": "a"})
             for n in range(8)]
    for form in forms:
        _behind_the_wall(form)
    result = fb.bridge_form_surfaces({"forms": forms}, [], campaign_has_session=True)
    assert len(result.carriers) == fb.MAX_FORM_CARRIERS == 6
    assert len(result.candidates) == 6
    assert _outcomes(result)[:6] == [fb.OUTCOME_CANDIDATES] * 6
    assert _outcomes(result)[6:] == ["bound_applied:8->6"] * 2
    assert fb.snapshot()["reasons"]["bound_applied:8->6"] == 2


# ---------------------------------------------------------------------------
# the laws: pure, deterministic, no secrets, no application knowledge
# ---------------------------------------------------------------------------

def test_the_pass_is_pure_and_deterministic() -> None:
    form = _post_form()
    _behind_the_wall(form)
    original = _api_finding(_page("/api/Things"))
    findings = [original]
    frozen_findings = copy.deepcopy(findings)
    crawled = {"forms": [form]}
    frozen_crawled = copy.deepcopy(crawled)
    points_before = cs.derivable_points("/search")

    first = fb.bridge_form_surfaces(crawled, findings, campaign_has_session=True)
    second = fb.bridge_form_surfaces(crawled, findings, campaign_has_session=True)

    def shape(run: fb.BridgeResult) -> list[tuple]:
        return [(str(c.id), c.title, c.target_param, c.url,
                 dict(c.request_data)) for c in run.candidates]

    assert shape(first) == shape(second)
    # the carrier itself is never a candidate and never joins the range
    assert all(c.id != carrier.id for c in first.candidates for carrier in first.carriers)
    assert all(c.tool_name != fb.BRIDGE_NAME for c in first.candidates)
    # the inputs are untouched
    assert findings == frozen_findings
    assert crawled == frozen_crawled
    assert cs.derivable_points("/search") == points_before
    # the carrier is transient api_issue-shaped Pending input, carrying the body
    (carrier,) = first.carriers
    assert str(carrier.vuln_class) == fb.CARRIER_CLASS
    assert carrier.confidence_level == "Pending"
    assert carrier.tool_name == fb.BRIDGE_NAME


def test_no_session_value_reaches_any_record() -> None:
    form = _post_form()
    _behind_the_wall(form)
    result = fb.bridge_form_surfaces({"forms": [form]}, [], campaign_has_session=True)
    records = json.dumps({
        "snapshot": fb.snapshot(),
        "carrier": result.carriers[0].model_dump(mode="json"),
        "candidates": [c.model_dump(mode="json") for c in result.candidates],
        "outcomes": [vars(o) for o in result.surfaces],
    }, default=str)
    assert PAGE_COOKIE not in records
    assert "/search" not in json.dumps(fb.snapshot())  # the snapshot counts only


def test_the_module_receives_the_session_as_a_boolean_only() -> None:
    params = inspect.signature(fb.bridge_form_surfaces).parameters
    assert list(params) == ["crawled_data", "findings", "campaign_has_session"]
    assert params["campaign_has_session"].kind is inspect.Parameter.KEYWORD_ONLY
    assert params["campaign_has_session"].annotation in (bool, "bool")


def test_xss_twin_needs_a_recorded_reflection() -> None:
    """Rule X is the transformer's, unchanged: no recorded reflection, no xss."""
    form = _post_form(fields={"term": "needle-77"})
    _behind_the_wall(form)
    plain = fb.bridge_form_surfaces({"forms": [form]}, [], campaign_has_session=True)
    assert [str(c.vuln_class) for c in plain.candidates] == ["sqli"]
    assert plain.surfaces[0].transformer_reasons == ("no_reflection_evidence",)

    # the campaign's own exchange reflected the value verbatim
    _exchange(form["action"], method="POST", body="term=needle-77",
              content_type="application/x-www-form-urlencoded",
              response="<p>needle-77</p>")
    reflected = fb.bridge_form_surfaces({"forms": [form]}, [], campaign_has_session=True)
    assert sorted(str(c.vuln_class) for c in reflected.candidates) == ["sqli", "xss"]
    (carrier,) = reflected.carriers
    (xss,) = [c for c in reflected.candidates if str(c.vuln_class) == "xss"]
    assert xss.id == uuid.uuid5(
        DERIVATION_NAMESPACE, f"{carrier.id}:POST:term:xss")
    assert xss.payload and xss.canary_token  # Stage 0's material, as every derived twin
    assert xss.title.startswith("Form reflection candidate: ")
    assert reflected.surfaces[0].transformer_reasons == ()


def test_zero_knowledge_no_app_literals() -> None:
    source = Path(
        "src/webpent/agents/validator/form_surface_bridge.py"
    ).read_text(encoding="utf-8").lower()
    for literal in ("juice", "webgoat", "dvwa", "127.0.0.1", "localhost:3000"):
        assert literal not in source, f"app literal leaked: {literal}"


# ---------------------------------------------------------------------------
# Wiring — validator_node joins the candidates and dispatches through the
# SAME lanes
# ---------------------------------------------------------------------------

def _state(findings, **extra) -> dict:
    state = {"findings": findings, "hypotheses": [], "evidence_ledger": [],
             "payloads_to_test": {}, "optimization_retries": {},
             "optimization_attempt_fingerprints": {}}
    state.update(extra)
    return state


def _wire(monkeypatch, tool_impl):
    import webpent.agents.validator.agent as vagent

    monkeypatch.setattr(vagent, "get_tool",
                        lambda name: SimpleNamespace(func=tool_impl[name])
                        if name in tool_impl else None)
    bundle = SimpleNamespace(model_dump=lambda mode="json": {"schema_version": 1})
    monkeypatch.setattr(vagent, "verify_replay_evidence", lambda *a, **kw: SimpleNamespace(
        passed=False, reason="stub", proof_bundle=bundle, evidence={}))
    monkeypatch.setattr(vagent, "_persist_finding_incrementally",
                        lambda finding, thread_id=None: True)
    return vagent


def _bridged(findings) -> list:
    return [f for f in findings if fb.EVIDENCE_KEY in (f.evidence or {})]


def test_validator_node_bridges_the_form_surface_and_dispatches_to_sqlmap(monkeypatch) -> None:
    form = _post_form()
    _behind_the_wall(form)
    calls: list[tuple] = []

    def sqlmap(url, **kwargs):
        calls.append((url, kwargs.get("target_param"), kwargs.get("request_data"),
                      kwargs.get("session_cookies")))
        return "all tested parameters do not appear to be injectable"

    vagent = _wire(monkeypatch, {"sqlmap": sqlmap})
    original = _api_finding(_page("/api/Things"))
    update = vagent.validator_node(_state(
        [original], crawled_data={"forms": [form]},
        session_cookies={"session": STATE_COOKIE}))

    # the derived Pending candidates joined the range, and nothing else did
    assert [c.target_param for c in _bridged(update["findings"])] == ["term", "note", "page"]
    assert not any(f.tool_name == fb.BRIDGE_NAME for f in update["findings"])
    # each went down the SAME sqli lane: sqlmap got the url, the parameter,
    # the recorded body and the campaign's session (the page's observed
    # session is the source for the page; the action path was never fetched,
    # so the state session is the fallback — the two-source law unchanged)
    assert calls == [
        ("http://wall.test/search", param, form["data"], {"session": STATE_COOKIE})
        for param in ("term", "note", "page")]
    # the original api_issue finding is still there, still api_issue
    assert str(original.id) in {str(f.id) for f in update["findings"]}
    out_original = next(f for f in update["findings"] if str(f.id) == str(original.id))
    assert str(out_original.vuln_class) == "api_issue"


def test_validator_node_blind_campaign_forms_nothing(monkeypatch, caplog) -> None:
    form = _post_form()
    calls: list[tuple] = []

    def sqlmap(url, **kwargs):
        calls.append((url, kwargs.get("target_param")))
        return "all tested parameters do not appear to be injectable"

    vagent = _wire(monkeypatch, {"sqlmap": sqlmap})
    caplog.set_level(logging.INFO, logger="webpent.agents.validator.agent")
    with caplog.at_level(logging.INFO, logger="webpent.agents.validator.agent"):
        update = vagent.validator_node(_state([], crawled_data={"forms": [form]}))
    assert update["findings"] == []
    assert calls == []
    # the points were recorded by the validator's own feed; the refusal is named
    assert cs.snapshot()["injection_points_recorded"] == 4
    assert "no_authenticated_campaign_session" in caplog.text


def test_validator_bridge_is_idempotent_across_passes(monkeypatch) -> None:
    form = _post_form()
    _behind_the_wall(form)
    calls: list[tuple] = []

    def sqlmap(url, **kwargs):
        calls.append((url, kwargs.get("target_param")))
        return "all tested parameters do not appear to be injectable"

    vagent = _wire(monkeypatch, {"sqlmap": sqlmap})
    crawled = {"forms": [form]}
    session = {"session": STATE_COOKIE}
    first = vagent.validator_node(_state([], crawled_data=crawled, session_cookies=session))
    count_before = len(calls)
    second = vagent.validator_node(
        _state(list(first["findings"]), crawled_data=crawled, session_cookies=session))
    assert sorted(str(f.id) for f in second["findings"]) == sorted(
        str(f.id) for f in first["findings"])
    # the surface was carried by the first pass's candidates: nothing re-fired
    # (the lanes' terminal skip stands; the bridge adds no candidate, so no
    # lane runs again)
    assert len(_bridged(second["findings"])) == 3
    assert len(calls) == count_before


def test_validator_bridge_is_fail_soft(monkeypatch, caplog) -> None:
    """Without the bridge the pre-window behavior stands: validation runs,
    no candidate forms, nothing breaks."""
    import sys

    form = _post_form()
    _behind_the_wall(form)
    monkeypatch.setitem(sys.modules, "webpent.agents.validator.form_surface_bridge", None)
    vagent = _wire(monkeypatch, {"sqlmap": lambda url, **kw: "not injectable"})
    with caplog.at_level(logging.WARNING, logger="webpent.agents.validator.agent"):
        update = vagent.validator_node(_state(
            [], crawled_data={"forms": [form]}, session_cookies={"session": STATE_COOKIE}))
    assert update["findings"] == []
    assert "form_surface_bridge unavailable (non-fatal, pre-window behavior stands)" in caplog.text


def test_campaign_record_carries_the_bridge_measurement(tmp_path, monkeypatch) -> None:
    """The battery's record measures the bridge beside the supply (schema 1.4.0)."""
    import importlib.util
    import sys

    spec = importlib.util.spec_from_file_location(
        "umdr49_campaign_70", REPO / "scripts" / "umdr49_real_campaign.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    import webpent.cli.unified_hunt as hunt

    def fake_hunt(**kwargs):
        cs.note_candidate(has_points=False)
        form = _post_form()
        cs.note_exposed_forms([form])
        fb.bridge_form_surfaces({"forms": [form]}, [], campaign_has_session=False)
        return {"findings_detail": [], "requests_used": 0, "phase_costs": {}}

    monkeypatch.setattr(hunt, "run_unified_hunt", fake_hunt)
    monkeypatch.setattr(sys, "argv", ["prog", "--app", "wall", "--url", ORIGIN,
                                      "--run", "7", "--out", str(tmp_path)])
    assert mod.main() == 0
    record = json.loads((tmp_path / "wall_run7.json").read_text())
    # UM-DR-72: the record widened to 1.5.0 (the entrypoint field, additive)
    assert record["schema"] == "umdr49-real-campaign/1.5.0"
    bridge = record["form_surface_bridge"]
    assert bridge["schema"] == fb.SCHEMA
    assert bridge["passes"] == 1
    assert bridge["reasons"] == {fb.REASON_NO_SESSION: 1}
    # counts only: no path and no value rides the committed record
    assert "/search" not in json.dumps(bridge)
