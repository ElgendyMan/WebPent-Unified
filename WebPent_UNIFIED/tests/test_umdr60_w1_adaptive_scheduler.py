# tests/test_umdr60_w1_adaptive_scheduler.py
"""UM-DR-60 W1 — the adaptive scheduler governs the OFFICIAL path (E2E).

The owner's window decision: the adaptive engine and the composite chains
must GOVERN the official campaign path — a green test in an isolated unit
while the official path stays as it was means the window is NOT done.
This suite proves the wiring on the real production dispatch path:

* WP-1 — the experiment ledger is campaign state of the official loop:
  ``ModernOrchestrator.record_outcome`` (the lawful feedback port) writes
  the SAME ledger object the selection reads. No second ledger exists.
* WP-2 — ``select_adaptive`` runs in the REAL selection
  (``AutonomousExperimentSelector.select``), and the legacy-vs-adaptive
  difference is a NAMED artifact (orders, values, exclusions).
* WP-7 — a clean negative closes ONLY the tested cell: other cells'
  candidates stay ranked.
* Exit (c) — the Repeat Guard is a hard guard in the real selection,
  measured in ``step()`` and in the selector.
* Exit (a) — a frozen fixture: changing the evidence changes the next
  selected experiment (before/after), through the official campaign.
"""
import json
import os

import pytest

from webpent.researcher.adaptive_engine import ExperimentRecord

os.environ.setdefault(
    "WEBPENT_AUDIT_SECRET_KEY", "test_key_32_chars_minimum_required_1234567890"
)


def _make_orchestrator(engagement_id):
    from webpent.live_hunter.profile import AuthorizedLabProfile
    from webpent.live_hunter.tool_scope import ScopeLaw
    from webpent.production.modern_spine import ModernOrchestrator
    profile = AuthorizedLabProfile(
        authorized_targets=("127.0.0.1", "localhost"),
        engagement_id=engagement_id,
        operator_approval_at="2026-09-15T00:00:00Z",
        knowledge_ready=True, lab_fixture_mode=True,
    )
    return ModernOrchestrator(
        engagement_id=engagement_id,
        scope_law=ScopeLaw(profile=profile, engagement_id=engagement_id),
    )


def _hypotheses():
    """A frozen campaign input set: one family, three REST modes."""
    return [
        {"id": "w1_confirm_ssrf", "vulnerability_class": "SSRF",
         "path": "/confirm/ssrf", "api_type": "rest",
         "information_value": 0.90},
        {"id": "w1_refute_ssrf", "vulnerability_class": "SSRF",
         "path": "/refute/ssrf", "api_type": "rest",
         "information_value": 0.80},
        {"id": "w1_confirm_info", "vulnerability_class": "INFO_DISCLOSURE",
         "path": "/confirm/info_disclosure", "api_type": "rest",
         "information_value": 0.70},
    ]


def _run_campaign(orch, target, hyps, max_decisions=6):
    from webpent.production.autonomous_validation_v1 import (
        AutonomousValidationIntelligence,
    )
    avi = AutonomousValidationIntelligence(orch)
    return avi, avi.run_campaign(target_url=target, hypotheses=hyps,
                                 max_decisions=max_decisions)


# ---------------------------------------------------------------------------
# WP-1 — the ONE ledger: the feedback port writes what selection reads
# ---------------------------------------------------------------------------

class TestOneLedgerInTheOfficialPath:
    def test_record_outcome_writes_the_loop_ledger(self):
        """record_outcome (the lawful port) writes the SAME object the
        selector reads — never a second ledger."""
        orch = _make_orchestrator("w1_ledger")
        ledger = orch.research_loop.experiment_ledger
        assert len(ledger.records) == 0
        orch.record_outcome(
            experiment_signature="exp_ssrf_v1", outcome_class="refuted",
            information_value=0.5,
            plan_id="w1:plan", coverage_cell="SSRF|res|/x",
            family="SSRF", requests=3, resolution="refuted")
        assert len(ledger.records) == 1
        rec = ledger.records[0]
        assert rec.plan_id == "w1:plan"
        assert rec.cell == "SSRF|res|/x"
        assert rec.outcome == "discriminated"
        assert rec.resolution == "refuted"
        # the SAME object: the selector bound by AVI reads this record
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        avi = AutonomousValidationIntelligence(orch)
        assert avi.selector._ledger is ledger
        assert avi.chain_ledger.experiments is ledger

    def test_campaign_decisions_all_feed_the_ledger(self, target_lab):
        """Every executed decision of the official campaign wrote its plan,
        cell and outcome class into the ONE ledger under a CAMPAIGN-scoped
        plan id (the transport probes carry their own bounded-plan records;
        the campaign record is the one keyed by the campaign id)."""
        orch = _make_orchestrator("w1_feed")
        avi, result = _run_campaign(orch, target_lab, _hypotheses())
        ledger = orch.research_loop.experiment_ledger
        executed = [d for d in result["decisions"] if not d.get("stopped")]
        assert executed, "campaign executed nothing"
        campaign_prefix = f"{result['campaign_id']}:"
        campaign_records = [r for r in ledger.records
                            if r.plan_id and r.plan_id.startswith(campaign_prefix)]
        # one campaign record per executed decision, on the SAME ledger
        assert len(campaign_records) == len(executed)
        by_hyp = {r.plan_id.rsplit(":", 1)[-1]: r
                  for r in campaign_records}
        for decision in executed:
            rec = by_hyp[str(decision["hypothesis_id"])]
            assert rec.experiment_sig == decision["experiment_id"]
            assert rec.family == decision["vulnerability_class"]
            assert rec.outcome in ("discriminated", "inconclusive", "fail")
            assert rec.requests >= 0
        # coverage is the ledger's own view over the SAME records
        coverage = result["coverage"]
        assert coverage["schema"] == "umdr60-coverage/1.0.0"
        assert coverage["rule"] == \
            "a clean negative closes only the tested cell"
        covered = sum(fam["experiments"] for fam in
                      coverage["families"].values())
        assert covered == len(ledger.records)


# ---------------------------------------------------------------------------
# WP-2 — select_adaptive in the REAL selection + the named artifact
# ---------------------------------------------------------------------------

class TestAdaptiveSelectionInTheRealSelector:
    def test_selector_selects_through_select_adaptive(self, target_lab):
        """The selector's own record names the engine and the ledger."""
        orch = _make_orchestrator("w1_sel")
        from webpent.production.autonomous_validation_v1 import (
            AutonomousExperimentSelector,
        )
        selector = AutonomousExperimentSelector(
            orch.research_loop.experiment_ledger)
        selection = selector.select(_hypotheses())
        assert selection["selected"] is True
        record = selection["adaptive_selection"]
        assert record["engine"] == "select_adaptive"
        assert record["ledger"] == "ResearchControlLoop.experiment_ledger"
        # the legacy order (score order) is preserved and NAMED
        assert record["legacy_order"][0] == "w1_confirm_ssrf"
        assert record["adaptive_order"][0] == "w1_confirm_ssrf"
        assert record["excluded"] == []
        assert record["order_changed"] is False

    def test_step_names_legacy_vs_adaptive_orders(self):
        """The loop's own step() carries the named artifact."""
        orch = _make_orchestrator("w1_step")
        orch.run_deep_recon(target_url="http://127.0.0.1:9", observed=[])
        loop = orch.research_loop
        loop.register_candidate("w1_confirm_ssrf", ("w1_confirm_ssrf",),
                                "exp_ssrf_v1", coverage_cell="SSRF|/a")
        loop.register_candidate("w1_confirm_info", ("w1_confirm_info",),
                                "exp_info_v1", coverage_cell="INFO|/b")
        decision = loop.step()
        adaptive = decision.get("adaptive_selection")
        assert adaptive, "step() decision carries the adaptive artifact"
        assert adaptive["engine"] == "select_adaptive"
        assert set(adaptive["legacy_order"]) == {
            "w1_confirm_ssrf", "w1_confirm_info"}

    def test_legacy_vs_adaptive_named_artifact(self, target_lab):
        """A barred top plan changes the ADAPTIVE order while the LEGACY
        order stays — and both orders plus the exclusion are named."""
        orch = _make_orchestrator("w1_artifact")
        ledger = orch.research_loop.experiment_ledger
        # a failed SSRF experiment on the top plan's cell — the repeat
        # guard bars exactly that design+cell
        ledger.record(ExperimentRecord(
            experiment_sig="exp_ssrf_v1", cell="SSRF||/confirm/ssrf",
            family="SSRF", outcome="fail", info_gained=0.0, requests=3,
            failure_cause="candidate:no_real_response"))
        from webpent.production.autonomous_validation_v1 import (
            AutonomousExperimentSelector,
        )
        selector = AutonomousExperimentSelector(ledger)
        selection = selector.select(_hypotheses())
        record = selection["adaptive_selection"]
        assert record["legacy_order"][0] == "w1_confirm_ssrf"
        assert record["adaptive_order"][0] != "w1_confirm_ssrf"
        assert record["order_changed"] is True
        excluded = [e for e in record["excluded"]
                    if e["plan_id"] == "w1_confirm_ssrf"]
        assert excluded and excluded[0]["reason"] == \
            "repeat_guard_failed_signature_on_cell"
        # the SELECTED hypothesis is the next ELIGIBLE plan, not the next
        # scored one — and its own record names it
        assert selection["hypothesis_id"] == record["adaptive_order"][0]
        assert selection["hypothesis_id"] != "w1_confirm_ssrf"


# ---------------------------------------------------------------------------
# Exit (c) — the Repeat Guard as a HARD guard in the real selection
# ---------------------------------------------------------------------------

class TestRepeatGuardHardInRealSelection:
    def test_failed_design_cannot_repeat_on_its_cell(self, target_lab):
        """The same failed design on the same cell is not selectable again
        through the official campaign — the campaign moves on."""
        orch = _make_orchestrator("w1_repeat")
        hyps = _hypotheses()
        # seed the exact repeat condition through the LAWFUL port: the
        # top plan's design FAILED on its own cell (a transport refusal)
        orch.record_outcome(
            experiment_signature="exp_ssrf_v1",
            outcome_class="execution_failed", information_value=0.0,
            plan_id="w1_repeat:seed", coverage_cell="SSRF||/confirm/ssrf",
            family="SSRF", requests=0,
            failure_cause="candidate:not_authorized")
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        avi = AutonomousValidationIntelligence(orch)
        ranking = avi.selector.rank(hyps)
        record = ranking["record"]
        assert record["order_changed"] is True
        assert "w1_confirm_ssrf" not in record["adaptive_order"]
        excluded = {e["plan_id"]: e["reason"]
                    for e in record["excluded"]}
        assert excluded["w1_confirm_ssrf"] == \
            "repeat_guard_failed_signature_on_cell"
        # the campaign's own selection refuses it too — the next round
        # runs the next ELIGIBLE plan instead
        selection = avi.selector.select(hyps)
        assert selection["selected"] is True
        assert selection["hypothesis_id"] != "w1_confirm_ssrf"
        assert selection["hypothesis_id"] == record["adaptive_order"][0]

    def test_step_refuses_a_failed_design_by_name(self):
        """Exit (c) in the loop's OWN step(): a design that failed on its
        cell, written through the lawful port, is never selected — the
        legacy order still ranks it first, the adaptive order bars it BY
        NAME, and an LLM hint naming it cannot bring it back. A failure on
        another cell bars nothing (the guard is cell-scoped)."""
        orch = _make_orchestrator("w1_step_guard")
        orch.run_deep_recon(target_url="http://127.0.0.1:9", observed=[])
        loop = orch.research_loop
        loop.register_candidate("w1_confirm_ssrf", ("w1_confirm_ssrf",),
                                "exp_ssrf_v1", coverage_cell="SSRF|/a")
        loop.register_candidate("w1_confirm_info", ("w1_confirm_info",),
                                "exp_info_v1", coverage_cell="INFO|/b")
        # the top plan's design FAILED on its own cell — the lawful port
        orch.record_outcome(
            experiment_signature="exp_ssrf_v1",
            outcome_class="execution_failed", information_value=0.0,
            plan_id="w1_step_guard:seed", coverage_cell="SSRF|/a",
            family="SSRF", requests=0,
            failure_cause="candidate:not_authorized")
        decision = loop.step()
        adaptive = decision["adaptive_selection"]
        assert adaptive["legacy_order"] == ["w1_confirm_ssrf",
                                            "w1_confirm_info"]
        assert adaptive["adaptive_order"] == ["w1_confirm_info"]
        assert adaptive["excluded"] == [{
            "plan_id": "w1_confirm_ssrf", "experiment_sig": "exp_ssrf_v1",
            "coverage_cell": "SSRF|/a",
            "reason": "repeat_guard_failed_signature_on_cell"}]
        assert decision["selected_candidate"] == "w1_confirm_info"
        # the hint is advisory: it may only choose among ELIGIBLE plans
        hinted = loop.step(llm_selection_hint="w1_confirm_ssrf")
        assert hinted["selected_candidate"] == "w1_confirm_info"
        assert hinted["adaptive_selection"]["excluded"][0]["plan_id"] == \
            "w1_confirm_ssrf"

    def test_step_bars_nothing_for_a_failure_on_another_cell(self):
        """The control of the step()-level refusal: the same failed design
        recorded on ANOTHER cell leaves this cell's plan selectable — the
        refusal is cell-scoped, never a blanket one."""
        orch = _make_orchestrator("w1_step_other_cell")
        orch.run_deep_recon(target_url="http://127.0.0.1:9", observed=[])
        loop = orch.research_loop
        loop.register_candidate("w1_confirm_ssrf", ("w1_confirm_ssrf",),
                                "exp_ssrf_v1", coverage_cell="SSRF|/a")
        loop.register_candidate("w1_confirm_info", ("w1_confirm_info",),
                                "exp_info_v1", coverage_cell="INFO|/b")
        orch.record_outcome(
            experiment_signature="exp_ssrf_v1",
            outcome_class="execution_failed", information_value=0.0,
            plan_id="w1_step_other_cell:seed", coverage_cell="SSRF|/other",
            family="SSRF", requests=0,
            failure_cause="candidate:not_authorized")
        decision = loop.step()
        adaptive = decision["adaptive_selection"]
        assert adaptive["legacy_order"] == adaptive["adaptive_order"]
        assert adaptive["excluded"] == []
        assert decision["selected_candidate"] == "w1_confirm_ssrf"

    def test_new_evidence_reopens_the_guard_by_declaration(self):
        """A plan DECLARING new evidence passes the guard — the caller
        states it, the ledger never assumes it."""
        orch = _make_orchestrator("w1_newev")
        ledger = orch.research_loop.experiment_ledger
        ledger.record(ExperimentRecord(
            experiment_sig="exp_ssrf_v1", cell="SSRF||/x",
            family="SSRF", outcome="fail", info_gained=0.0, requests=3,
            failure_cause="candidate:no_real_response"))
        from webpent.production.autonomous_validation_v1 import (
            AutonomousExperimentSelector,
        )
        selector = AutonomousExperimentSelector(ledger)
        hyps = [{"id": "w1_newev_ssrf", "vulnerability_class": "SSRF",
                 "path": "/x", "api_type": "rest",
                 "information_value": 0.9, "new_evidence": True}]
        selection = selector.select(hyps)
        assert selection["selected"] is True
        assert selection["hypothesis_id"] == "w1_newev_ssrf"


# ---------------------------------------------------------------------------
# WP-7 — a clean negative closes ONLY the tested cell
# ---------------------------------------------------------------------------

class TestCleanNegativeClosesOnlyItsCell:
    def test_other_cells_candidates_stay_ranked(self):
        """A refuted (clean negative) design on ONE cell closes that cell
        only: the OTHER cells' candidates keep their rank — the family is
        never closed, the wider cell is never closed."""
        orch = _make_orchestrator("w1_cell")
        ledger = orch.research_loop.experiment_ledger
        ledger.record(ExperimentRecord(
            experiment_sig="exp_ssrf_v1", cell="SSRF||/confirm/ssrf",
            family="SSRF", outcome="discriminated", info_gained=0.9,
            requests=3, resolution="refuted"))
        from webpent.production.autonomous_validation_v1 import (
            AutonomousExperimentSelector,
        )
        selector = AutonomousExperimentSelector(ledger)
        hyps = [
            # same FAMILY, DIFFERENT endpoint cell — must stay ranked
            {"id": "w1_other_endpoint", "vulnerability_class": "SSRF",
             "path": "/other/ssrf", "api_type": "rest",
             "information_value": 0.80},
            # a DIFFERENT family entirely — must stay ranked
            {"id": "w1_other_family", "vulnerability_class":
             "INFO_DISCLOSURE", "path": "/confirm/ssrf", "api_type": "rest",
             "information_value": 0.70},
            # the closed cell itself, same design — must be excluded BY NAME
            {"id": "w1_closed_cell", "vulnerability_class": "SSRF",
             "path": "/confirm/ssrf", "api_type": "rest",
             "information_value": 0.95},
        ]
        ranking = selector.rank(hyps)
        record = ranking["record"]
        assert record["adaptive_order"] == [
            "w1_other_endpoint", "w1_other_family"]
        reasons = {e["plan_id"]: e["reason"] for e in record["excluded"]}
        assert reasons["w1_closed_cell"] == "closed_cell_clean_negative"
        # the family is NOT closed: another SSRF endpoint stays selectable
        selection = selector.select(hyps)
        assert selection["hypothesis_id"] == "w1_other_endpoint"

    def test_live_campaign_negative_feeds_next_round(self, target_lab):
        """On the live path: the campaign's refute-mode endpoint is tested,
        its cell closes, and the NEXT round still runs the same family's
        other endpoint (the negative fed coverage, not a family ban)."""
        orch = _make_orchestrator("w1_live_cell")
        hyps = [
            {"id": "w1_live_refute", "vulnerability_class": "SSRF",
             "path": "/refute/ssrf", "api_type": "rest",
             "information_value": 0.9},
            {"id": "w1_live_confirm", "vulnerability_class": "SSRF",
             "path": "/confirm/ssrf", "api_type": "rest",
             "information_value": 0.8},
        ]
        avi, result = _run_campaign(orch, target_lab, hyps, max_decisions=4)
        assert result["decisions_executed"] >= 2
        families = {d["vulnerability_class"] for d in result["decisions"]
                    if d.get("vulnerability_class")}
        assert families == {"SSRF"}  # both cells of the family ran
        refuted_cells = {
            r.cell for r in orch.research_loop.experiment_ledger.records
            if r.resolution == "refuted"}
        assert refuted_cells, "the refute-mode cell was never adjudicated"
        # the refute cell closed ONLY itself: the confirm cell still ran
        cells = {r.cell for r in
                 orch.research_loop.experiment_ledger.records}
        assert any("/confirm/ssrf" in c for c in cells)


# ---------------------------------------------------------------------------
# Exit (a) — frozen fixture: evidence changes the next selected experiment
# ---------------------------------------------------------------------------

class TestEvidenceChangesSelection:
    FROZEN_INPUTS = [
        {"id": "w1_fix_a", "vulnerability_class": "SSRF",
         "path": "/confirm/ssrf", "api_type": "rest",
         "information_value": 0.9},
        {"id": "w1_fix_b", "vulnerability_class": "SSRF",
         "path": "/refute/ssrf", "api_type": "rest",
         "information_value": 0.8},
        {"id": "w1_fix_c", "vulnerability_class": "INFO_DISCLOSURE",
         "path": "/confirm/info_disclosure", "api_type": "rest",
         "information_value": 0.7},
    ]

    def _selection_with_evidence(self, evidence_records):
        """Frozen inputs + frozen evidence -> the official selector's choice."""
        orch = _make_orchestrator("w1_frozen")
        ledger = orch.research_loop.experiment_ledger
        for rec in evidence_records:
            ledger.record(rec)
        from webpent.production.autonomous_validation_v1 import (
            AutonomousExperimentSelector,
        )
        selector = AutonomousExperimentSelector(ledger)
        selection = selector.select(self.FROZEN_INPUTS)
        return selection

    def test_before_after_named_in_one_artifact(self):
        from webpent.researcher.adaptive_engine import ExperimentRecord
        before = self._selection_with_evidence([])
        assert before["hypothesis_id"] == "w1_fix_a"
        # EVIDENCE CHANGE: w1_fix_a's design failed on ITS cell
        after = self._selection_with_evidence([ExperimentRecord(
            experiment_sig="exp_ssrf_v1", cell="SSRF||/confirm/ssrf",
            family="SSRF", outcome="fail", info_gained=0.1, requests=3,
            failure_cause="candidate:no_real_response")])
        assert after["hypothesis_id"] != "w1_fix_a"
        artifact = {
            "fixture": "umdr60_w1_frozen_inputs_v1",
            "inputs": [dict(h) for h in self.FROZEN_INPUTS],
            "before": {
                "selected": before["hypothesis_id"],
                "adaptive_selection": before["adaptive_selection"],
            },
            "evidence_change": {
                "experiment_sig": "exp_ssrf_v1",
                "cell": "SSRF||/confirm/ssrf",
                "outcome": "fail",
                "failure_cause": "candidate:no_real_response",
            },
            "after": {
                "selected": after["hypothesis_id"],
                "adaptive_selection": after["adaptive_selection"],
            },
        }
        assert artifact["before"]["selected"] != artifact["after"]["selected"]
        json.dumps(artifact, default=str)  # JSON-native, persistable


# ---------------------------------------------------------------------------
# WP-6 — competing hypotheses + their discriminating experiment
# ---------------------------------------------------------------------------

class TestCompetingHypotheses:
    def test_every_high_priority_hypothesis_gets_an_alternative(self, target_lab):
        """The campaign plans ONE alternative per high-priority hypothesis
        and records the discriminating experiment in the ONE ledger, with
        its relation to BOTH hypotheses."""
        orch = _make_orchestrator("w1_competing")
        _h, result = _run_campaign(orch, target_lab, _hypotheses())
        competing = result["competing_hypotheses"]
        assert competing, "no competing pair was planned"
        for pair in competing:
            assert pair["hypothesis_id"]
            assert pair["alternative"]["hypothesis_id"]
            assert pair["alternative"]["hypothesis_id"] != \
                pair["hypothesis_id"]
            assert pair["alternative"]["basis"]
            assert pair["alternatives_considered"], "no ladder recorded"
            # the discriminating experiment names BOTH hypotheses (the
            # ledger's own key is ``discriminates``) and the control role
            # the alternative predicts will differ
            experiment = pair["discriminating_experiment"]
            assert set(experiment["discriminates"]) == {
                pair["hypothesis_id"],
                str(pair["alternative"]["hypothesis_id"])}
            assert experiment["control_role"] in (
                "baseline", "negative_control")
            assert experiment["basis"]
        # the executed experiment's ledger record carries the pair
        discriminates_seen = False
        for decision in result["decisions"]:
            record = decision.get("ledger_record") or {}
            if record.get("discriminates"):
                assert len(record["discriminates"]) == 2
                discriminates_seen = True
        assert discriminates_seen, \
            "no executed experiment recorded its competing pair"

    def test_discrimination_plan_is_in_the_ledger(self, target_lab):
        """plan_discrimination wrote the pair into the SAME ledger the
        selection reads (the ledger's own discrimination_plans view)."""
        orch = _make_orchestrator("w1_discrimination")
        _avi, result = _run_campaign(orch, target_lab, _hypotheses())
        ledger = orch.research_loop.experiment_ledger
        planned = {p["plan_id"]: p for p in ledger.discrimination_plans()}
        assert planned, "the ledger holds no discrimination plan"
        for pair in result["competing_hypotheses"]:
            plan_id = pair["discriminating_experiment"]["plan_id"]
            assert plan_id in planned
            assert list(planned[plan_id]["discriminates"]) == list(
                pair["discriminating_experiment"]["discriminates"])

    def test_in_set_competitors_use_the_loops_own_predicate(self):
        """Two campaign hypotheses whose statements overlap are marked
        competing by the REAL research-loop predicate (not a copy)."""
        from webpent.production.campaign_rounds import CampaignRounds
        hyps = [
            {"id": "w1_stmt_a", "vulnerability_class": "SSRF",
             "path": "/x", "api_type": "rest",
             "statement": "the fetch endpoint reaches internal metadata "
                          "from the candidate parameter"},
            {"id": "w1_stmt_b", "vulnerability_class": "SSRF",
             "path": "/y", "api_type": "rest",
             "statement": "the fetch endpoint reaches internal metadata "
                          "by design for every caller"},
            {"id": "w1_stmt_c", "vulnerability_class": "INFO_DISCLOSURE",
             "path": "/z", "api_type": "rest",
             "statement": "the error page leaks a stack trace with "
                          "secret tokens"},
        ]
        pairs = CampaignRounds._in_set_competitors(hyps)
        assert pairs.get("w1_stmt_a") == ["w1_stmt_b"]
        assert pairs.get("w1_stmt_b") == ["w1_stmt_a"]
        assert "w1_stmt_c" not in pairs

    def test_model_competitors_via_evolution_when_model_supplied(self):
        """With an application model, the alternatives come from the
        EXISTING evolution.competing_hypotheses (SKG-grounded). The model
        is the appmodel's own object; a model without a matching resource
        yields the NAMED cause — never a fabricated competitor."""
        from webpent.production.campaign_rounds import CampaignRounds
        rounds = CampaignRounds.__new__(CampaignRounds)  # no AVI needed
        from webpent.appmodel.models import ApplicationModel
        empty_model = ApplicationModel()
        alternatives, cause = rounds._model_competitors(
            {"id": "w1_m1", "vulnerability_class": "SSRF", "path": "/x",
             "statement": "the fetch endpoint reaches internal metadata"},
            "http://127.0.0.1:9", empty_model)
        # an empty model has no resource entity matching the statement —
        # the cause is named, nothing is fabricated
        assert alternatives == []
        assert cause in ("model_has_no_alternative",
                         "hypothesis_not_modelable:resource not found")

    def test_null_alternative_when_no_model(self, target_lab):
        """Without an application model, the recorded cause is named and
        the null alternative is the pair's basis."""
        orch = _make_orchestrator("w1_null")
        _avi, result = _run_campaign(orch, target_lab, _hypotheses())
        pair = result["competing_hypotheses"][0]
        causes = [item for item in pair["alternatives_considered"]
                  if item["source"] != "evolution.competing_hypotheses"]
        assert causes  # the ladder's lower rungs recorded, by name
        # the null alternative is ALWAYS considered (the last rung)
        assert pair["alternatives_considered"][-1]["basis"] == \
            "null_alternative"




@pytest.fixture(scope="module")
def target_lab():
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _respond(self, status, body):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?")[0]
            role = "baseline"
            if "variant=candidate" in self.path:
                role = "candidate"
            if "nonexistent_control" in path:
                role = "negative_control"
            parts = [p for p in path.split("/") if p]
            mode = parts[0] if parts and parts[0] in (
                "confirm", "refute", "inconclusive") else "confirm"
            family = parts[1].upper() if len(parts) > 1 else "SSRF"
            if family == "SSRF":
                if role == "negative_control":
                    return self._respond(400, b'{"error":"bad url scheme"}')
                if mode == "confirm":
                    if role == "candidate":
                        return self._respond(
                            200, b'{"fetched":"metadata iam token secret"}')
                    return self._respond(200, b'{"fetched":"normal_data"}')
                if mode == "refute":
                    return self._respond(
                        200, b'{"fetched":"metadata iam token secret"}')
                return self._respond(200, b'{"fetched":"normal_data"}')
            if family == "INFO_DISCLOSURE":
                if role == "negative_control":
                    return self._respond(404, b'{"error":"not_found"}')
                if role == "candidate" and mode == "confirm":
                    return self._respond(
                        200, b'{"stack":"password secret token api_key"}')
                return self._respond(200, b'{"public":"clean"}')
            return self._respond(200, b'{"ok":true}')

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.2)
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
