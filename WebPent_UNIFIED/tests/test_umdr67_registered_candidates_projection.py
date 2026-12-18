# tests/test_umdr67_registered_candidates_projection.py
"""UM-DR-67 (2026-12-18): the registered candidates' semantics join the
loop's LLM context projection — the umdr66 close's named candidate.

The umdr66 close carried it forward in these words: "The loop's LLM
context projection is not extended with the candidates' semantics (the
registration carries the plan ids, signatures and cells; enriching the
projection is a separate, brain-path decision)."

Before this window ``ResearchControlLoop.llm_context_projection``
carried the graph's hypotheses, open questions and the portfolio state
— but NOT the registered candidates: an advisory reader saw the
evidence graph yet not WHAT the campaign registered or what the ledger
allows. Since UM-DR-66 the campaign registers its plans in the loop
(``CampaignRounds._round``); this window makes that registration
VISIBLE in the bounded advisory context: every registered candidate
with its signature, coverage cell and the LEDGER's own eligibility
verdicts (repeat guard + clean-negative cell).

The law that does not change: the projection is ADVISORY ONLY — the
selection stays the loop's own adaptive order over the same ledger,
never taken from the projection.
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
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


def _hypotheses(n: int = 3) -> list[dict]:
    families = ("AUTH_BYPASS", "INFO_DISCLOSURE", "SSRF")
    return [
        {"id": f"umdr67_h{i}", "vulnerability_class": families[i % 3],
         "path": f"/api/thing{i}", "api_type": "rest",
         "information_value": 0.9 - 0.1 * i,
         "requests": {
             role: {"method": "GET", "path": f"/api/thing{i}",
                    "headers": {"X-User": "alice"}}
             for role in ROLES}}
        for i in range(n)
    ]


def _run_campaign(target: str, hypotheses: list[dict],
                  max_decisions: int = 6) -> tuple:
    from webpent.production.autonomous_validation_v1 import (
        AutonomousValidationIntelligence,
    )
    orch = _make_orchestrator("umdr67_proj")
    result = AutonomousValidationIntelligence(orch).run_campaign(
        target_url=target, hypotheses=hypotheses, max_decisions=max_decisions)
    return orch, result


class TestTheProjectionCarriesTheRegistration:
    def test_the_live_campaigns_projection_carries_the_plans(
            self, lab_target):
        """THE residual's own measure: after a live campaign the loop's
        projection carries a registered_candidates block with the
        campaign's plan ids — the registration is now VISIBLE to the
        advisory reader, not only to the loop's internals."""
        orch, result = _run_campaign(lab_target, _hypotheses(3))
        assert result.get("decisions")
        proj = orch.research_loop.llm_context_projection()
        registered = proj.get("registered_candidates")
        assert isinstance(registered, list) and registered
        ids = {r["candidate_id"] for r in registered}
        assert any(f":umdr67_h{i}" in cid for cid in ids for i in range(3))
        # every entry carries the semantics named by the umdr66 close
        for entry in registered:
            assert entry["signature"]
            assert entry["coverage_cell"]
            assert isinstance(entry["repeat_allowed"], bool)
            assert isinstance(entry["cell_closed_by_clean_negative"], bool)

    def test_the_projection_is_bounded_by_max_entries(self, lab_target):
        """The block is bounded by MAX_LLM_CONTEXT_ENTRIES like every
        other block — no unbounded growth with the pool."""
        from webpent.live_hunter.research_loop import ResearchControlLoop
        orch, _ = _run_campaign(lab_target, _hypotheses(3))
        loop = orch.research_loop
        assert isinstance(loop, ResearchControlLoop)
        # register MORE than the bound: the projection lists only the
        # first MAX, and the count field states the true total
        for i in range(loop.MAX_LLM_CONTEXT_ENTRIES + 5):
            loop.register_candidate(f"extra:{i}", [f"x{i}"], f"sig_extra_{i}")
        proj = loop.llm_context_projection()
        assert len(proj["registered_candidates"]) == \
            loop.MAX_LLM_CONTEXT_ENTRIES
        assert proj["registered_candidates_bounded_by"] == \
            loop.MAX_LLM_CONTEXT_ENTRIES
        assert proj["registered_candidates_count"] == \
            loop.MAX_LLM_CONTEXT_ENTRIES + 8  # 3 plans + 35 extras

    def test_nothing_registered_means_an_empty_block(self):
        """A fresh loop with nothing registered projects an EMPTY list —
        never a missing key (the reader's contract is stable)."""
        from webpent.live_hunter.research_loop import ResearchControlLoop
        loop = ResearchControlLoop(engagement_id="umdr67_empty")
        proj = loop.llm_context_projection()
        assert proj["registered_candidates"] == []
        assert proj["registered_candidates_count"] == 0

    def test_the_ledger_verdicts_flow_into_the_projection(self):
        """The eligibility verdicts are the LEDGER's own reads: a design
        that failed on its cell shows repeat_allowed=False, and a cell
        closed by a clean negative shows cell_closed_by_clean_negative
        =True — the advisory context states what the evidence allows."""
        from webpent.live_hunter.research_loop import ResearchControlLoop
        from webpent.researcher.adaptive_engine import ExperimentRecord
        loop = ResearchControlLoop(engagement_id="umdr67_verdicts")
        loop.register_candidate("c:fail", ["h1"], "sig_fail",
                                coverage_cell="FAM|res|/ep")
        loop.experiment_ledger.record(ExperimentRecord(
            experiment_sig="sig_fail", cell="FAM|res|/ep", family="FAM",
            outcome="fail", failure_cause="test_precondition", requests=1))
        loop.register_candidate("c:clean", ["h2"], "sig_clean",
                                coverage_cell="FAM2|res|/ep2")
        loop.experiment_ledger.record(ExperimentRecord(
            experiment_sig="sig_other", cell="FAM2|res|/ep2", family="FAM2",
            outcome="discriminated", resolution="refuted", requests=1))
        proj = loop.llm_context_projection()
        by_id = {r["candidate_id"]: r for r in proj["registered_candidates"]}
        assert by_id["c:fail"]["repeat_allowed"] is False
        assert by_id["c:fail"]["cell_closed_by_clean_negative"] is False
        assert by_id["c:clean"]["repeat_allowed"] is True
        assert by_id["c:clean"]["cell_closed_by_clean_negative"] is True

    def test_the_projection_stays_advisory_only(self, lab_target):
        """The umdr60/umdr66 law unchanged: the loop's own decision
        (stage 1, advisory) selects from its adaptive order — never
        from the projection — and the campaign's decision carries that
        artifact as its research_loop_selection. The projection
        informs; it does not steer."""
        orch, result = _run_campaign(lab_target, _hypotheses(3))
        decisions = [d for d in result.get("decisions") or []
                     if not d.get("stopped")]
        assert decisions
        # the loop's OWN decision (research_step) states the law on
        # itself: llm_advisory_only True, and its selected candidate —
        # when the hint is absent — is its adaptive order head
        loop_decision = orch.research_loop._decision_log[-1]
        assert loop_decision["llm_advisory_only"] is True
        if loop_decision["selected_candidate"] is not None:
            sel = loop_decision["adaptive_selection"]
            assert loop_decision["selected_candidate"] in \
                set(sel["adaptive_order"])
        # and the campaign's decisions carry the same artifact
        for decision in decisions:
            sel = decision.get("research_loop_selection") or {}
            if sel.get("adaptive_order"):
                assert decision.get("selection", {}).get("selected") is True

    def test_the_projection_carries_no_secret_material(self, lab_target):
        """The block carries ids, signatures, cells and booleans only —
        no payload text, no headers, no target bodies: the projection's
        secrets-redacted contract holds for the new block too."""
        import re
        orch, _ = _run_campaign(lab_target, _hypotheses(2))
        proj = orch.research_loop.llm_context_projection()
        block = proj["registered_candidates"]
        text = repr(block)
        assert "X-User" not in text and "alice" not in text
        assert re.search(r"(?i)(api[_-]?key|secret|password|bearer)", text) \
            is None
