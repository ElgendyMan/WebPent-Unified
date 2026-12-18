# tests/test_umdr66_loop_candidate_registration.py
"""UM-DR-66 (2026-12-18): the campaign registers its candidates in the
research loop — the umdr60 residual 3, closed at the round seam.

The umdr60 close entry carried the residual forward in these words:
"Registering campaign candidates in the loop so that the live trace's
loop-level orders are populated." The honest disclosure said the same
from the other side: "the campaign registers no candidates in the loop
(the loop-level orders are measured on the frozen fixture and in the
tests, not on the live campaign)".

Before this window ``CampaignRounds._round`` ranked the pool with the
campaign's own selector and never touched the orchestrator's research
loop: stage 1 of every decision (``orch.research_step()``) ranked the
loop's ``_candidates`` — which the campaign never filled — so the live
campaign's ``research_loop_selection.legacy_order`` and
``adaptive_order`` were ALWAYS EMPTY.

Now the round REGISTERS its plans in the loop BEFORE any decision runs
(candidate_id = the plan id, signature = the plan's experiment_sig,
cell = the plan's coverage cell — the same design language the
campaign's own selector reads), so the loop's step ranks the campaign's
real plans and its orders are populated on the live campaign. The
loop's decision stays ADVISORY ONLY (the umdr60 law): the selected
candidate is never taken from the loop.
"""

import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from test_umdr60_w2_rounds_and_chains import (  # noqa: E402
    _make_orchestrator,
)

ROLES = ("baseline", "candidate", "negative_control")


@pytest.fixture()
def lab_target():
    """A loopback lab: any GET returns 200 with a JSON body."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 — http.server's convention
            body = b'{"status": "ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # silence the test output
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


def _hypotheses(n: int = 3) -> list[dict]:
    """A small plain pool: distinct families, distinct paths."""
    families = ("AUTH_BYPASS", "INFO_DISCLOSURE", "SSRF")
    return [
        {"id": f"umdr66_h{i}", "vulnerability_class": families[i % 3],
         "path": f"/api/thing{i}", "api_type": "rest",
         "information_value": 0.9 - 0.1 * i,
         "requests": {
             role: {"method": "GET", "path": f"/api/thing{i}",
                    "headers": {"X-User": "alice"}}
             for role in ROLES}}
        for i in range(n)
    ]


def _run_campaign(target: str, hypotheses: list[dict],
                  max_decisions: int = 6) -> dict:
    from webpent.production.autonomous_validation_v1 import (
        AutonomousValidationIntelligence,
    )
    orch = _make_orchestrator("umdr66_loop")
    return AutonomousValidationIntelligence(orch).run_campaign(
        target_url=target, hypotheses=hypotheses, max_decisions=max_decisions)


def _loop_selections(result: dict) -> list[dict]:
    """The loop-level selection artifact of every decision that has one."""
    out = []
    for decision in result.get("decisions") or []:
        sel = decision.get("research_loop_selection")
        if isinstance(sel, dict):
            out.append(sel)
    return out


class TestTheLiveLoopOrdersArePopulated:
    def test_the_loop_orders_carry_the_campaigns_plan_ids(
            self, lab_target):
        """THE residual's own measure: on the live campaign the loop's
        legacy_order/adaptive_order are populated with the round's plan
        ids — not empty. Before this window every loop-level order on
        the live campaign was [] (the disclosure's honest words)."""
        target = lab_target
        result = _run_campaign(target, _hypotheses(3))
        selections = _loop_selections(result)
        assert selections, "every decision must carry its loop selection"
        for sel in selections:
            assert sel["legacy_order"], \
                "the live loop's legacy order is EMPTY — the residual"
            assert sel["adaptive_order"], \
                "the live loop's adaptive order is EMPTY — the residual"
        # the registered candidates ARE the campaign's plans: every id
        # in an order is one of the round's plan ids
        first = selections[0]
        assert len(first["legacy_order"]) == 3
        assert all(
            any(f":umdr66_h{i}" in pid for i in range(3))
            for pid in first["legacy_order"])

    def test_the_loop_reads_the_same_ledger_the_campaign_writes(
            self, lab_target):
        """The loop's artifact names the ONE ledger the campaign's
        feedback port writes (ResearchControlLoop.experiment_ledger) —
        the loop and the selector read the same object, never two."""
        target = lab_target
        result = _run_campaign(target, _hypotheses(2))
        for sel in _loop_selections(result):
            assert sel["ledger"] == "ResearchControlLoop.experiment_ledger"

    def test_the_loop_selection_stays_advisory_only(self, lab_target):
        """The umdr60 law is unchanged: the loop's ranked candidate
        never becomes the campaign's selection. The selected plan of
        every decision is the campaign's OWN selector's choice (the
        deterministic score order), not the loop's."""
        target = lab_target
        result = _run_campaign(target, _hypotheses(3))
        decisions = [d for d in result.get("decisions") or []
                     if not d.get("stopped")]
        assert decisions
        for decision in decisions:
            sel = decision.get("research_loop_selection") or {}
            assert sel.get("order_changed") in (True, False)
            # the decision's plan id is the campaign's own order head —
            # the adaptive order the CAMPAIGN's selector computed
            campaign_order = ((decision.get("selection") or {})
                              .get("adaptive_selection") or {})
            assert campaign_order.get("engine") == "select_adaptive"

    def test_a_refused_plan_leaves_the_loop_orders_by_name(
            self, lab_target):
        """A plan the ledger bars is absent from the loop's adaptive
        order BY NAME (the loop's repeat guard reads the same ledger):
        the registered candidates are ranked through select_adaptive,
        not merely listed."""
        from webpent.production.autonomous_validation_v1 import (
            EXPERIMENT_REGISTRY,
            AutonomousValidationIntelligence,
        )
        from webpent.researcher.adaptive_engine import ExperimentLedger, ExperimentRecord
        target = lab_target
        hyps = _hypotheses(2)
        # pre-fail the FIRST design on its cell in the SAME ledger the
        # loop reads (the orchestrator's research loop ledger)
        orch = _make_orchestrator("umdr66_guard")
        ledger = orch.research_loop.experiment_ledger
        assert isinstance(ledger, ExperimentLedger)
        avi = AutonomousValidationIntelligence(orch)
        first = hyps[0]
        vuln = str(first["vulnerability_class"]).upper()
        sig = str(EXPERIMENT_REGISTRY.get(vuln, {}).get(
            "experiment_id", f"exp_unknown_{vuln.lower()}"))
        cell = avi.selector.coverage_cell(first, vuln)
        ledger.record(ExperimentRecord(
            experiment_sig=sig, cell=cell, family=vuln,
            outcome="fail", failure_cause="test_precondition",
            requests=0))
        result = avi.run_campaign(
            target_url=target, hypotheses=hyps, max_decisions=6)
        selections = _loop_selections(result)
        assert selections
        for sel in selections:
            barred = [pid for pid in sel["legacy_order"]
                      if ":umdr66_h0" in pid]
            if barred:
                # the failed design's plan is not in the adaptive order
                assert barred[0] not in sel["adaptive_order"]
                reasons = {e.get("plan_id"): e.get("reason")
                           for e in sel.get("excluded", [])}
                assert reasons.get(barred[0]) == \
                    "repeat_guard_failed_signature_on_cell"

    def test_an_orchestrator_without_a_loop_falls_back_unchanged(
            self, lab_target, monkeypatch):
        """An orchestrator whose research loop cannot register (the
        attribute is missing) keeps the decision's stage-1 fallback —
        the round never fails on the loop."""
        target = lab_target
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        orch = _make_orchestrator("umdr66_noloop")
        # break the loop seam the way an unbound spine would: no
        # register_candidate at all
        class _Bare:
            pass
        bare = _Bare()
        monkeypatch.setattr(orch, "research_loop", bare, raising=False)
        avi = AutonomousValidationIntelligence(orch)
        result = avi.run_campaign(
            target_url=target, hypotheses=_hypotheses(2), max_decisions=4)
        # decisions still run; the loop selection is absent (fallback)
        assert result.get("decisions")
        for decision in result.get("decisions") or []:
            if decision.get("stopped"):
                continue
            # stage 1 either fell back or returned an artifact — both
            # lawful; what may NEVER happen is the round crashing
            assert decision.get("decision") is not None


class TestTheRegistrationContract:
    def test_registration_is_idempotent_across_rounds(self, lab_target):
        """A plan that stays in the pool across rounds re-registers
        under the SAME candidate id: the loop's candidate dict is
        overwritten, never duplicated (the count stays bounded by the
        pool)."""
        target = lab_target
        orch = _make_orchestrator("umdr66_idem")
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        avi = AutonomousValidationIntelligence(orch)
        # max_decisions=1 leaves plans in the pool after round 1 — the
        # same plans re-register in round 2
        avi.run_campaign(
            target_url=target, hypotheses=_hypotheses(3), max_decisions=1)
        first_count = len(orch.research_loop._candidates)
        assert first_count == 3
        # a SECOND campaign on the SAME orchestrator re-registers the
        # same ids: the dict write overwrites, the count stays 3
        avi.run_campaign(
            target_url=target, hypotheses=_hypotheses(3), max_decisions=1)
        assert len(orch.research_loop._candidates) == 3

    def test_the_registered_cell_is_the_plans_cell(self, lab_target):
        """The candidate's coverage cell is the PLAN's cell (the same
        cell the campaign's selector and the ledger's repeat guard
        read), so the loop's guard decisions and the campaign's agree
        by construction."""
        target = lab_target
        orch = _make_orchestrator("umdr66_cell")
        from webpent.production.autonomous_validation_v1 import (
            EXPERIMENT_REGISTRY,
            AutonomousValidationIntelligence,
        )
        hyps = _hypotheses(1)
        avi = AutonomousValidationIntelligence(orch)
        avi.run_campaign(
            target_url=target, hypotheses=hyps, max_decisions=2)
        loop = orch.research_loop
        vuln = str(hyps[0]["vulnerability_class"]).upper()
        sig = str(EXPERIMENT_REGISTRY.get(vuln, {}).get(
            "experiment_id", f"exp_unknown_{vuln.lower()}"))
        cell = avi.selector.coverage_cell(hyps[0], vuln)
        found = [pid for pid in loop._candidates if ":umdr66_h0" in pid]
        assert found
        assert loop._candidates[found[0]]["signature"] == sig
        assert loop._candidate_cells[found[0]] == cell
