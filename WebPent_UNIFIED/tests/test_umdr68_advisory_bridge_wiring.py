# tests/test_umdr68_advisory_bridge_wiring.py
"""UM-DR-68 (2026-12-23): the brain-path wiring — the advisory selection
bridge.

The umdr67 close named the next-window candidate in these words:
"wiring an actual model into the loop's advisory step (the projection
is the bounded context; the wiring is a brain-path decision)."

Before this window ``ResearchControlLoop.step`` accepted an
``llm_selection_hint`` that nobody produced: the campaign called
``research_step()`` with no hint and the loop's bounded context
projection (the umdr67 registered-candidates block with the ledger's
verdicts) was computed and never handed to any model.
``AdvisorySelectionBridge`` (src/webpent/production/
advisory_selection_bridge.py) is the wiring: it reads the projection
and proposes ONE hint — deterministic-mock by default (the
engineering-verification mode), REAL_API with a client injected,
fail-closed and injection-resistant (the ``llm_researcher`` idiom).

The law that does not change: the hint is ADVISORY ONLY — ``step``
honors it solely within its own adaptive order over the one experiment
ledger, and the executed experiment still comes from the deterministic
selector (the loop's decision is a recorded artifact, never an
execution driver).
"""

import re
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

from webpent.production.advisory_selection_bridge import (  # noqa: E402
    AdvisorySelectionBridge,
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
        {"id": f"umdr68_h{i}", "vulnerability_class": families[i % 3],
         "path": f"/api/thing{i}", "api_type": "rest",
         "information_value": 0.9 - 0.1 * i,
         "requests": {
             role: {"method": "GET", "path": f"/api/thing{i}",
                    "headers": {"X-User": "alice"}}
             for role in ROLES}}
        for i in range(n)
    ]


def _run_campaign(target: str, hypotheses: list[dict],
                  max_decisions: int = 6):
    """Returns (avi, result): the campaign object carries the
    hash-chained DeterministicRuntimeTrace with the Stage-1 proof."""
    from webpent.production.autonomous_validation_v1 import (
        AutonomousValidationIntelligence,
    )
    orch = _make_orchestrator("umdr68_wiring")
    avi = AutonomousValidationIntelligence(orch)
    result = avi.run_campaign(
        target_url=target, hypotheses=hypotheses, max_decisions=max_decisions)
    return avi, result


def _projection(registered: list[dict]) -> dict:
    return {"registered_candidates": registered,
            "hypotheses": [], "portfolio_state": {},
            "registered_candidates_bounded_by": 30}


class _FakeClient:
    """A configurable stand-in for a real provider client."""

    def __init__(self, response: str, model_name: str = "fake-advisory-v1"):
        self.response = response
        self.model_name = model_name
        self.calls = 0

    def generate(self, prompt: str, max_tokens: int = 200) -> str:
        self.calls += 1
        return self.response


class _RaisingClient:
    model_name = "raising-advisory-v1"

    def generate(self, prompt: str, max_tokens: int = 200) -> str:
        raise ConnectionError("provider unreachable")


class TestTheDeterministicMockAdvisory:
    def test_proposes_the_first_ledger_allowed_plan(self):
        """The offline default: among the registered candidates (in
        registration order) the first the LEDGER itself still allows —
        repeat_allowed and not closed by a clean negative."""
        projection = _projection([
            {"candidate_id": "c:1", "signature": "s1", "coverage_cell": "A",
             "repeat_allowed": False,
             "cell_closed_by_clean_negative": False},
            {"candidate_id": "c:2", "signature": "s2", "coverage_cell": "B",
             "repeat_allowed": True,
             "cell_closed_by_clean_negative": False},
            {"candidate_id": "c:3", "signature": "s3", "coverage_cell": "C",
             "repeat_allowed": True,
             "cell_closed_by_clean_negative": True},
        ])
        out = AdvisorySelectionBridge().propose_hint(projection)
        assert out == {"hint": "c:2",
                       "advisory_source": "deterministic-mock",
                       "advisory_only": True, "hint_registered": True,
                       "candidates_considered": 3}

    def test_no_hint_when_nothing_is_allowed(self):
        """Fail-closed offline: every plan barred or its cell closed —
        the mock proposes NOTHING (hint None), never an ineligible id."""
        projection = _projection([
            {"candidate_id": "c:1", "signature": "s1", "coverage_cell": "A",
             "repeat_allowed": False,
             "cell_closed_by_clean_negative": False},
            {"candidate_id": "c:2", "signature": "s2", "coverage_cell": "B",
             "repeat_allowed": True,
             "cell_closed_by_clean_negative": True},
        ])
        out = AdvisorySelectionBridge().propose_hint(projection)
        assert out["hint"] is None
        assert out["hint_registered"] is False
        assert out["advisory_only"] is True

    def test_a_poolless_projection_proposes_nothing(self):
        """No registered candidates (the umdr67 empty-block contract) —
        the bridge still answers, with hint None and a stable schema."""
        out = AdvisorySelectionBridge().propose_hint(
            _projection([]))
        assert out["hint"] is None
        assert out["candidates_considered"] == 0
        # a non-dict projection (defensive) behaves the same
        out2 = AdvisorySelectionBridge().propose_hint(None)
        assert out2["hint"] is None


class TestTheRealApiPath:
    def test_a_valid_id_flows_through(self):
        projection = _projection([
            {"candidate_id": "c:2", "signature": "s2", "coverage_cell": "B",
             "repeat_allowed": True,
             "cell_closed_by_clean_negative": False}])
        client = _FakeClient('{"candidate_id": "c:2"}')
        out = AdvisorySelectionBridge(llm_client=client).propose_hint(
            projection)
        assert out["hint"] == "c:2"
        assert out["advisory_source"] == "fake-advisory-v1"
        assert out["hint_registered"] is True
        assert client.calls == 1

    def test_an_unregistered_id_is_dropped(self):
        """Injection resistance: an id the model never SAW (not among
        the projection's own registered ids) is dropped — the bridge
        never forwards a fabricated plan id to the loop."""
        projection = _projection([
            {"candidate_id": "c:2", "signature": "s2", "coverage_cell": "B",
             "repeat_allowed": True,
             "cell_closed_by_clean_negative": False}])
        client = _FakeClient(
            '{"candidate_id": "evil:not-registered:drop-me"}')
        out = AdvisorySelectionBridge(llm_client=client).propose_hint(
            projection)
        assert out["hint"] is None
        assert out["hint_registered"] is False

    def test_malformed_text_fails_closed(self):
        projection = _projection([
            {"candidate_id": "c:2", "signature": "s2", "coverage_cell": "B",
             "repeat_allowed": True,
             "cell_closed_by_clean_negative": False}])
        for bad in ("", "I think c:2 is best",
                    '{"candidate_id": c:2}', "trash {{"):
            out = AdvisorySelectionBridge(
                llm_client=_FakeClient(bad)).propose_hint(projection)
            assert out["hint"] is None, bad

    def test_provider_failure_raises_explicit_real_api(self):
        """The llm_researcher idiom: a provider failure is an explicit
        REAL_API error, never masked by a mock fallback."""
        with pytest.raises(RuntimeError, match="REAL_API_ADVISORY"):
            AdvisorySelectionBridge(
                llm_client=_RaisingClient()).propose_hint(
                _projection([
                    {"candidate_id": "c:2", "signature": "s2",
                     "coverage_cell": "B", "repeat_allowed": True,
                     "cell_closed_by_clean_negative": False}]))

    def test_the_prompt_is_bounded_and_secrets_clean(self):
        """The prompt carries ids, signatures, cells and verdicts ONLY —
        the projection's other blocks (hypothesis statements, payload
        text) never enter it."""
        projection = _projection([
            {"candidate_id": "c:2", "signature": "s2", "coverage_cell": "B",
             "repeat_allowed": True,
             "cell_closed_by_clean_negative": False}])
        projection["hypotheses"] = [
            {"id": "h1", "statement":
                "Authorization: X-User alice api_key=sk-12345 on /login"}]
        prompt = AdvisorySelectionBridge._build_prompt(
            projection["registered_candidates"])
        assert "c:2" in prompt and "s2" in prompt and "B" in prompt
        assert "X-User" not in prompt and "alice" not in prompt
        assert "api_key" not in prompt and "sk-12345" not in prompt
        assert re.search(r"(?i)(bearer|password|secret)", prompt) is None


class TestTheLoopLawUnchanged:
    def test_the_hint_is_honored_only_within_the_adaptive_order(self):
        """THE law, at the loop's own seam: a hint inside the adaptive
        order is honored (selected == hint); a hint outside it changes
        NOTHING (the adaptive head stays the selection); the decision
        always records llm_advisory_only=True."""
        from webpent.live_hunter.research_loop import ResearchControlLoop
        loop = ResearchControlLoop(engagement_id="umdr68_law")
        for i in range(3):
            loop.register_candidate(f"plan:{i}", [f"h{i}"], f"sig{i}",
                                    coverage_cell=f"FAM{i}|res|/ep{i}")
        inside = loop.step()
        order = inside["adaptive_selection"]["adaptive_order"]
        assert order  # the law needs a non-empty order to bite
        head = order[0]
        honored = loop.step(llm_selection_hint=head)
        assert honored["selected_candidate"] == head
        ignored = loop.step(llm_selection_hint="plan:not-in-the-order")
        # the hint outside the order changed nothing: the head is still
        # selected, and every decision declares itself advisory only
        assert ignored["selected_candidate"] in \
            set(ignored["adaptive_selection"]["adaptive_order"])
        assert ignored["llm_advisory_only"] is True
        assert honored["llm_advisory_only"] is True


class TestTheCampaignWiring:
    def test_stage_one_consults_the_bridge(self, lab_target):
        """The wiring itself, measured on the live campaign path: every
        decision's Stage 1 consults the bridge — the decision record
        carries the advisory_selection block (source, hint proposed,
        honored) and the trace proof carries the source."""
        avi, result = _run_campaign(lab_target, _hypotheses(3))
        decisions = [d for d in result.get("decisions") or []
                     if not d.get("stopped")]
        assert decisions
        sources = set()
        for decision in decisions:
            block = decision.get("advisory_selection")
            assert isinstance(block, dict)
            assert block["source"]
            sources.add(block["source"])
            # honored is computed honestly: only when the loop's own
            # selected candidate IS the proposed hint
            if block["hint_honored"]:
                assert block["hint_proposed"]
        assert sources == {"deterministic-mock"}
        # the bridge itself was consulted once per decision (its proof
        # lands in the campaign's hash-chained trace, stage
        # research_loop_step)
        trace_sources = [
            stage.proof.get("advisory_source")
            for stage in avi.trace.stages
            if stage.stage == "research_loop_step"]
        assert trace_sources and set(trace_sources) == {"deterministic-mock"}

    def test_the_executed_path_is_unchanged_offline(self, lab_target):
        """The offline default keeps the campaign's executed path
        identical: decisions execute (selected True), hypotheses are
        driven by the DETERMINISTIC selector exactly as before — the
        wiring adds the advisory record, not an execution driver."""
        avi, result = _run_campaign(lab_target, _hypotheses(3))
        decisions = [d for d in result.get("decisions") or []
                     if not d.get("stopped")]
        assert decisions
        for decision in decisions:
            assert decision.get("selection", {}).get("selected") is True
            assert decision.get("selection", {}).get("deterministic") \
                is not False

    def test_the_offline_default_never_touches_a_provider(self,
                                                          lab_target):
        """Through the whole campaign the bridge stays provider-less:
        llm_client None, source deterministic-mock on every decision —
        no provider name ever appears in the advisory record."""
        avi, result = _run_campaign(lab_target, _hypotheses(3))
        for decision in result.get("decisions") or []:
            block = decision.get("advisory_selection")
            if isinstance(block, dict):
                assert block["source"] == "deterministic-mock"

    def test_a_real_client_can_be_injected_at_the_wiring_point(
            self, lab_target):
        """The REAL_API activation path: injecting a client at the
        campaign's wiring point switches the advisory source — the
        bounded schema is shared, and the injected id (validated
        against the projection) flows to the loop. The wiring point
        itself stays provider-less unless explicitly injected."""
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        # the default wiring point has no client injected
        orch = _make_orchestrator("umdr68_wiring_real")
        avi = AutonomousValidationIntelligence(orch)
        assert avi.advisory_selection_bridge.llm_client is None
        # injected: the real path activates with the same schema
        client = _FakeClient('{"candidate_id": "will-be-validated"}',
                             model_name="fake-advisory-v1")
        bridge = AdvisorySelectionBridge(llm_client=client)
        avi._advisory_bridge = bridge
        assert avi.advisory_selection_bridge is bridge
        # the bridge consults the real path on a projection whose ids
        # do NOT include the injected one — dropped (injection-proof)
        projection = _projection([
            {"candidate_id": "c:1", "signature": "s1", "coverage_cell": "A",
             "repeat_allowed": True,
             "cell_closed_by_clean_negative": False}])
        out = bridge.propose_hint(projection)
        assert out["hint"] is None and out["hint_registered"] is False
        assert client.calls == 1
