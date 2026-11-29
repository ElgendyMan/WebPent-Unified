#!/usr/bin/env python3
"""UM-DR-54 E1 — contract tests for the deterministic api-class transformer.

The declared path (A) law (deliverables/umdr54/DRIFT_REGISTER.md, registered
BEFORE the implementation): an api_issue candidate carrying a RECORDED
injection point derives one Pending sqli candidate per parameter
(uuid5-deterministic, bounded), sqlmap alone adjudicates, the original is
never mutated, and no xss candidate exists without recorded reflection
evidence. Every test below pins one clause of that law.
"""
from __future__ import annotations

import copy
import uuid
from pathlib import Path
from types import SimpleNamespace

from webpent.agents.validator.api_class_transformer import (
    DERIVATION_NAMESPACE,
    MAX_DERIVED_PARAMS_PER_FINDING,
    REFLECTION_EVIDENCE_KEY,
    TRANSFORMER_NAME,
    derive_sqli_candidates,
    transform_api_issue,
)
from webpent.models.findings import Confidence, Finding, Severity, VulnClass


def _api_finding(
    url: str = "http://target.test/api/Things",
    *,
    method: str = "GET",
    request_data: dict | None = None,
    target_param: str | None = None,
    evidence: dict | None = None,
    confidence_level: str = "Pending",
) -> Finding:
    return Finding(
        id=uuid.UUID("11111111-1111-4111-8111-111111111111"),
        title="API surface observed",
        severity=Severity.LOW.value,
        description="api_issue candidate for the test",
        tool_name="api_testing",
        url=url,
        request_method=method,
        request_data=request_data or {},
        target_param=target_param,
        confidence=Confidence.TENTATIVE.value,
        confidence_level=confidence_level,
        vuln_class=VulnClass.API_ISSUE.value,
        evidence=evidence,
    )


# ---------------------------------------------------------------------------
# Rule S — the deterministic sqli derivation
# ---------------------------------------------------------------------------

def test_derivation_is_deterministic() -> None:
    """Same recorded input -> same candidate identities and routing."""
    f = _api_finding("http://target.test/api/search?q=apple&lang=en")
    r1 = transform_api_issue(f)
    r2 = transform_api_issue(f)
    assert [str(c.id) for c in r1.sqli_candidates] == [
        str(c.id) for c in r2.sqli_candidates
    ]
    assert [(c.target_param, c.request_method) for c in r1.sqli_candidates] == [
        (c.target_param, c.request_method) for c in r2.sqli_candidates
    ]
    # identity is the declared uuid5 of (finding, method, param)
    expected = uuid.uuid5(DERIVATION_NAMESPACE, f"{f.id}:GET:q")
    assert r1.sqli_candidates[0].id == expected


def test_no_params_no_candidates_reason_recorded() -> None:
    """Fail-closed: a bare API surface derives nothing, with the reason."""
    r = transform_api_issue(_api_finding("http://target.test/api/Things"))
    assert r.sqli_candidates == []
    assert r.xss_candidates == []
    assert "no_injection_point_recorded" in r.reasons


def test_query_params_derive_one_sqli_candidate_per_param() -> None:
    f = _api_finding("http://target.test/api/search?q=apple&lang=en")
    r = transform_api_issue(f)
    assert [c.target_param for c in r.sqli_candidates] == ["q", "lang"]
    assert all(c.vuln_class == VulnClass.SQLI.value for c in r.sqli_candidates)
    assert all(c.url == f.url for c in r.sqli_candidates)
    assert all(c.request_method == "GET" for c in r.sqli_candidates)


def test_declared_bound_is_enforced_and_recorded() -> None:
    url = "http://target.test/api/search?a=1&b=2&c=3&d=4&e=5"
    r = transform_api_issue(_api_finding(url))
    assert len(r.sqli_candidates) == MAX_DERIVED_PARAMS_PER_FINDING
    assert any(reason.startswith("bound_applied:") for reason in r.reasons)


def test_post_body_fields_derive_post_candidates() -> None:
    f = _api_finding(
        "http://target.test/rest/login",
        method="POST",
        request_data={"email": "a@b.test", "password": "x"},
    )
    r = transform_api_issue(f)
    assert [c.target_param for c in r.sqli_candidates] == ["email", "password"]
    assert all(c.request_method == "POST" for c in r.sqli_candidates)
    assert all(c.request_data == {"email": "a@b.test", "password": "x"}
               for c in r.sqli_candidates)


def test_target_param_unobservable_in_any_channel_derives_nothing() -> None:
    """A declared target_param with no recorded channel is not evidence."""
    f = _api_finding("http://target.test/api/Things", target_param="q")
    r = transform_api_issue(f)
    assert r.sqli_candidates == []
    assert "no_injection_point_recorded" in r.reasons


def test_not_api_issue_is_a_noop_with_reason() -> None:
    sqli = _api_finding("http://target.test/api/search?q=1")
    sqli = sqli.model_copy(update={"vuln_class": VulnClass.SQLI.value})
    r = transform_api_issue(sqli)
    assert r.derived_count == 0
    assert "not_api_issue" in r.reasons


# ---------------------------------------------------------------------------
# Rule X — xss requires RECORDED reflection evidence
# ---------------------------------------------------------------------------

def test_xss_requires_recorded_reflection() -> None:
    f = _api_finding(
        "http://target.test/api/search?q=apple",
        evidence={REFLECTION_EVIDENCE_KEY: ["q"]},
    )
    r = transform_api_issue(f)
    assert [c.vuln_class for c in r.xss_candidates] == [VulnClass.XSS.value]
    assert r.xss_candidates[0].evidence["api_class_transformer"]["rule"] == (
        "recorded_reflection"
    )
    # the sqli derivation is independent of the reflection channel
    assert [c.target_param for c in r.sqli_candidates] == ["q"]


def test_no_reflection_evidence_means_no_xss_candidates() -> None:
    r = transform_api_issue(_api_finding("http://target.test/api/search?q=1"))
    assert r.xss_candidates == []
    assert "no_reflection_evidence" in r.reasons


# ---------------------------------------------------------------------------
# Honesty contract — Pending candidate, provenance, original untouched
# ---------------------------------------------------------------------------

def test_derived_candidate_is_pending_never_a_claim() -> None:
    r = transform_api_issue(_api_finding("http://target.test/api/search?q=1"))
    c = r.sqli_candidates[0]
    assert c.confidence_level == "Pending"
    assert c.confidence == Confidence.TENTATIVE.value
    prov = c.evidence["api_class_transformer"]
    assert prov["derived_from"] == "11111111-1111-4111-8111-111111111111"
    assert prov["original_vuln_class"] == "api_issue"
    assert prov["rule"] == "recorded_injection_point"
    assert prov["param"] == "q"
    assert prov["window"] == "UM-DR-54"
    assert c.tool_name == TRANSFORMER_NAME


def test_original_finding_is_never_mutated() -> None:
    f = _api_finding("http://target.test/api/search?q=apple&lang=en")
    before = copy.deepcopy(f.model_dump(mode="json"))
    transform_api_issue(f)
    assert f.model_dump(mode="json") == before


# ---------------------------------------------------------------------------
# Zero prior knowledge — no app literals in the transformer
# ---------------------------------------------------------------------------

def test_zero_knowledge_no_app_literals() -> None:
    source = Path(
        "src/webpent/agents/validator/api_class_transformer.py"
    ).read_text(encoding="utf-8").lower()
    for literal in ("juice", "webgoat", "dvwa", "127.0.0.1", "localhost:3000"):
        assert literal not in source, f"app literal leaked: {literal}"


# ---------------------------------------------------------------------------
# Wiring — validator_node derives and dispatches through the sqli lane
# ---------------------------------------------------------------------------

def _validator_state(findings: list[Finding]) -> dict:
    return {
        "findings": findings,
        "hypotheses": [],
        "evidence_ledger": [],
        "payloads_to_test": {},
        "optimization_retries": {},
        "optimization_attempt_fingerprints": {},
    }


def test_validator_node_derives_and_dispatches_to_sqlmap(monkeypatch) -> None:
    """The derived candidate enters the SAME sqli lane: sqlmap receives the
    derived url and parameter, and the original api_issue finding keeps its
    own honest path in the same update."""
    import webpent.agents.validator.agent as vagent

    calls: list[tuple[str, str | None]] = []

    def fake_run_sqlmap(url, **kwargs):
        calls.append((url, kwargs.get("target_param")))
        return "sqlmap identified the following injection point\nParameter: q\nis vulnerable"

    monkeypatch.setattr(
        vagent, "get_tool",
        lambda name: SimpleNamespace(func=fake_run_sqlmap)
        if name == "sqlmap" else None,
    )
    fake_bundle = SimpleNamespace(
        model_dump=lambda mode="json": {"schema_version": 1, "stub": True}
    )
    monkeypatch.setattr(
        vagent, "verify_replay_evidence",
        lambda *a, **kw: SimpleNamespace(
            passed=True, reason="", proof_bundle=fake_bundle, evidence={}
        ),
    )
    monkeypatch.setattr(
        vagent, "_persist_finding_incrementally",
        lambda finding, thread_id=None: True,
    )

    original = _api_finding("http://target.test/api/search?q=apple")
    update = vagent.validator_node(_validator_state([original]))
    out_ids = {str(f.id) for f in update["findings"]}

    # the deterministic derived candidate joined the channel...
    derived_id = str(
        uuid.uuid5(DERIVATION_NAMESPACE, f"{original.id}:GET:q")
    )
    assert derived_id in out_ids
    derived = next(
        f for f in update["findings"] if str(f.id) == derived_id
    )
    assert derived.vuln_class == VulnClass.SQLI.value
    # ...and sqlmap was invoked with the derived routing (url + param)
    assert ("http://target.test/api/search?q=apple", "q") in calls
    # the ORIGINAL api_issue finding is still there, still api_issue
    assert str(original.id) in out_ids
    out_original = next(
        f for f in update["findings"] if str(f.id) == str(original.id)
    )
    assert out_original.vuln_class == VulnClass.API_ISSUE.value


def test_validator_node_does_not_rederive_terminal_originals() -> None:
    """A terminal (Needs Human Review) api_issue finding never re-derives."""
    from webpent.agents.validator.agent import validator_node

    terminal = _api_finding(
        "http://target.test/api/search?q=apple",
        confidence_level="Needs Human Review",
    )
    update = validator_node(_validator_state([terminal]))
    assert len(update["findings"]) == 1


def test_validator_node_derivation_is_idempotent_across_passes() -> None:
    """Re-entering with the first pass's output adds no duplicates."""
    from webpent.agents.validator.agent import validator_node

    original = _api_finding("http://target.test/api/search?q=apple")
    first = validator_node(_validator_state([original]))
    second = validator_node(_validator_state(list(first["findings"])))
    assert len(second["findings"]) == len(first["findings"])
    ids_first = [str(f.id) for f in first["findings"]]
    ids_second = [str(f.id) for f in second["findings"]]
    assert sorted(ids_first) == sorted(ids_second)


def test_derive_sqli_candidates_alias_matches_transform() -> None:
    f = _api_finding("http://target.test/api/search?q=1")
    assert derive_sqli_candidates(f).derived_count == (
        transform_api_issue(f).derived_count
    )
