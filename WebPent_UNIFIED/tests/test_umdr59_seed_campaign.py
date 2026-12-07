"""UM-DR-59 WP-5 — the seeded engineering verification, end to end on the seed lab.

The path under test is the production path: every supplied hypothesis goes
through one real AVI decision (authorized HTTP execution, the family's
deterministic validator, CausalGuard, the sealed ProofBundle, replay and the
promotion gates) and every PROMOTED decision through the UM-DR-58 report gate.
The expected numbers are the frozen seed manifest's, fixed before any run.
"""
from __future__ import annotations

import json
import re

import pytest

from benchmarks.umdr59_seed_lab import umdr59_seed_target as lab
from scripts.umdr59_discovery_recall import _matches, discover
from scripts.umdr59_seed_campaign import (
    TYPED_FAMILY,
    _decision_traces,
    _run_campaign,
    gate_reports,
    principal_bindings,
    score_campaign,
)


def test_template_matcher_and_trace_grouping() -> None:
    assert _matches("/api/orders/{id}", "/api/orders/o-alice-1")
    assert not _matches("/api/orders/{id}", "/api/orders")
    assert not _matches("/api/orders/{id}", "/api/orders/o-alice-1/items")
    campaign = {"trace_records": [
        {"stage": "research_loop_step", "proof": {"decision_number": 1}},
        {"stage": "causal_guard_adjudication", "proof": {"verdict": "CONFIRMED"}},
        {"stage": "research_loop_step", "proof": {"decision_number": 2}},
        {"stage": "causal_guard_adjudication", "proof": {"executed": False}},
        {"stage": "causal_guard_adjudication", "proof": {"verdict": "CLEAN"}},
    ]}
    groups = _decision_traces(campaign)
    assert [len(group) for group in groups] == [2, 3]
    assert groups[1][-1]["proof"]["verdict"] == "CLEAN"


def test_principal_bindings_are_the_distinct_named_pairs() -> None:
    hypotheses = lab.build_seed_hypotheses(defective=lab.ALL_DEFECTS)
    bindings = principal_bindings(hypotheses)
    assert bindings == sorted(set(bindings))
    assert ("alice", "owner") in bindings and ("bob", "foreign-user") in bindings
    assert all(alias in lab.USERS for alias, _ in bindings)
    assert {family.value for family in TYPED_FAMILY.values()} <= {
        "idor", "csv_sqli", "jwt_key_confusion", "stored_xss"}


@pytest.mark.parametrize("twin,defective,expected", [
    ("vulnerable", lab.ALL_DEFECTS, {"TP": 9, "FN": 1, "FP": 0, "TN": 0}),
    ("clean", frozenset(), {"TP": 0, "FN": 0, "FP": 0, "TN": 10}),
])
def test_seeded_campaign_matches_the_frozen_ground_truth(
        twin: str, defective: frozenset[str], expected: dict[str, int]) -> None:
    server, base = lab.start_seed_server(defective)
    try:
        run = _run_campaign(base, defective, f"test-{twin}", None)
    finally:
        lab.stop_seed_server(server)
    scored = score_campaign(run)
    assert scored["counts"] == expected
    # every validator outcome is the one the frozen manifest declared for this twin
    assert scored["validator_matches_expected_outcome"] == 10
    assert scored["strict_promotion_recall"] == (0.9 if twin == "vulnerable" else None)
    rows = {row["hypothesis_id"]: row for row in scored["rows"]}
    if twin == "vulnerable":
        miss = rows["seed-xss-reflected-greet"]
        assert miss["outcome_class"] == "FN"
        assert miss["validator_outcome"] == "INCONCLUSIVE"
        assert "browser_execution_evidence_absent" in str(miss["identity_bound_reason"])
        assert all(row["causal_guard_verdict"] == "CONFIRMED" for row in rows.values()
                   if row["promoted"])
        reports = gate_reports(run)
        assert len(reports) == 9
        assert all(report.get("verifier_passed") for report in reports), reports
        assert all(report["readiness"] == "human_review_required" for report in reports)
        assert all(report["reasons"] == ["human_review_not_recorded"] for report in reports)
        assert all(report["checks"] for report in reports)
        # a gated report is written from measured values only: no bare None, the
        # submitted request fields and the served identity are named, and a
        # fixture request is not called unauthenticated
        claims = {report["hypothesis_id"]: report["claim"]["actual"] for report in reports}
        assert not any("None" in text for text in claims.values()), claims
        assert "quantity=-5 (the baseline request's quantity was 2)" in claims[
            "seed-state-invariant-negative-quantity"]
        assert re.search(r"serving identity '\S+'", claims["seed-jwt-validation-flow"])
        assert "unauthenticated" not in json.dumps(reports)
    else:
        assert all(row["causal_guard_verdict"] != "CONFIRMED" for row in rows.values())


def test_discovery_recall_is_measured_against_the_frozen_corpus() -> None:
    server, base = lab.start_seed_server(lab.ALL_DEFECTS)
    try:
        templates, report = discover(server, base)
    finally:
        lab.stop_seed_server(server)
    assert len(templates) == 19
    assert report["route_count"] == 19
    assert report["discovery_recall"] == 1.0
    assert report["schema_channel_recall"] == 1.0
    assert sum(report["states"].values()) == 19
    # the read-only GET channel cannot exercise the nine non-GET routes
    assert report["states"]["not_applicable"] == 9
    assert report["states"]["not_discovered"] == 0
    assert report["secondary_metrics"]["requests_total"] == len(report["request_log"])
    assert report["secondary_metrics"]["coverage_cells"] > 0
    assert not any("password" in entry or "token" in str(entry)
                   for entry in report["request_log"])
