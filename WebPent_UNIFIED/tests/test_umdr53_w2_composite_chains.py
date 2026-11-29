"""UM-DR-53 §4 B1 — the composite chain engine, tested as a contract.

The mission's Phase B1: SKG ``attack_chains`` become EXECUTABLE chain
hypotheses — every step carries its own preconditions, principal and
permissions, discriminating experiment and success criterion; the chain
carries a composite criterion and the identity matrix; entry into the
pool is the legal path ONLY; and the composite verdict is honest by
construction (a failed step is recorded WITH its analyzed cause and
feeds the ledger; partial success is never a confirmation; the
repeat-guard QC extends to chains — B3).

Lab fixture: the UM-DR-46 Phase D fixture verbatim (its planted
compositions — invoices:900 info+authz, the workflow skip, the
cross-surface diff — ground truth declared: exactly 3 chains).
"""
from __future__ import annotations

import json
from typing import Any

from webpent.researcher.composite_chain_engine import (
    CompositeChainLedger,
    StepOutcome,
    chain_repeat_allowed,
    composite_chain_hypotheses,
    executable_chains,
)

BASE = "https://shop.example"


def _chain_state() -> dict[str, Any]:
    from tests.test_umdr46_phase_b_brain import _brain_state

    return _brain_state()


def _model_of(state: dict[str, Any]) -> Any:
    from webpent.appmodel.skg import build_security_knowledge_graph

    return build_security_knowledge_graph(state)


def _specs() -> list[Any]:
    return executable_chains(_model_of(_chain_state()))


def _confirmed(spec: Any, index: int, **kw: Any) -> StepOutcome:
    return StepOutcome(step_index=index, status="confirmed",
                       causal_guard_verdict="CONFIRMED", **kw)


class TestExecutableSpecs:
    """Every step is executable: principal, preconditions, experiment."""

    def test_every_step_carries_the_full_executable_contract(self) -> None:
        specs = _specs()
        assert len(specs) == 3
        for spec in specs:
            assert spec.advisory_only is True
            assert spec.composite_success_criterion.strip()
            assert spec.identity_matrix, "chain without an identity matrix"
            for step in spec.steps:
                assert step.principal in spec.identity_matrix
                assert step.permissions, "step without permissions"
                assert step.preconditions, "step without preconditions"
                assert step.discriminating_experiment.strip()
                assert step.success_criterion.strip()
                assert step.negative_control.strip()
                assert step.evidence_refs, "step without evidence"

    def test_step_preconditions_reference_the_prior_step_and_session(self) -> None:
        specs = {s.kind: s for s in _specs()}
        for spec in specs.values():
            for step in spec.steps[1:]:
                assert any("step:" in p or "step " in p
                          for p in step.preconditions), (
                    "a later step must declare its dependence on the "
                    "earlier confirmed step")
            for step in spec.steps:
                assert any(p.startswith("session:")
                           for p in step.preconditions), (
                    "every step must name its session (cross-session "
                    "reasoning is carried by the matrix)")

    def test_info_authz_identity_matrix_is_cross_role(self) -> None:
        spec = next(s for s in _specs()
                    if s.kind == "info_authz_composition")
        assert set(spec.identity_matrix) >= {"foreign", "owner"}

    def test_specs_are_deterministic_and_json_safe(self) -> None:
        first = [s.to_dict() for s in _specs()]
        second = [s.to_dict() for s in _specs()]
        assert first == second
        for d in first:
            json.dumps(d)


class TestLegalPoolEntry:
    """The executable form enters ONLY via the canonical pool path."""

    def test_hypotheses_canonical_and_deduplicable(self) -> None:
        from webpent.state.reducers import merge_hypotheses

        model = _model_of(_chain_state())
        hyps = composite_chain_hypotheses(model, BASE)
        assert len(hyps) == 3
        for hyp in hyps:
            for f in ("statement", "vuln_class", "origin", "origin_detail",
                      "expected_behavior", "negative_control", "target_url"):
                assert str(getattr(hyp, f) or "").strip(), f
        first = merge_hypotheses([], hyps)
        second = merge_hypotheses(
            first, composite_chain_hypotheses(model, BASE))
        assert len(second) == 3, "re-emission must dedupe"

    def test_same_ids_as_phase_d_upgrade(self) -> None:
        from webpent.researcher.attack_chains import chain_hypotheses

        old = {str(h.id)
               for h in chain_hypotheses(_model_of(_chain_state()), BASE)}
        new = {str(h.id)
               for h in composite_chain_hypotheses(_model_of(_chain_state()), BASE)}
        assert old == new, "the composite is an upgrade of the SAME hypothesis"

    def test_contract_carries_steps_and_composite_criterion(self) -> None:
        for hyp in composite_chain_hypotheses(_model_of(_chain_state()), BASE):
            contract = hyp.evidence_contract or {}
            assert contract.get("engine") == "composite_chain/1.0.0"
            steps = contract.get("steps") or []
            assert len(steps) == contract.get("step_count")
            assert len(steps) >= 2
            assert contract.get("composite_success_criterion")
            for step in steps:
                for key in ("principal", "permissions", "preconditions",
                            "discriminating_experiment", "success_criterion",
                            "negative_control"):
                    assert step.get(key), f"step field missing: {key}"

    def test_node_emits_the_executable_form(self) -> None:
        from webpent.production.attack_chains_node import attack_chain_node

        update = attack_chain_node(_chain_state())
        assert len(update["hypotheses"]) == 3
        assert update["attack_chain_summary"]["composite_engine"] == (
            "composite_chain/1.0.0")
        json.dumps(update["attack_chain_summary"])
        for hyp in update["hypotheses"]:
            assert (hyp.evidence_contract or {}).get("engine")


class TestHonestCompositeVerdicts:
    """الجكم المركب الصادق — partial success is NEVER a confirmation."""

    def _spec(self) -> Any:
        return next(s for s in _specs()
                    if s.kind == "info_authz_composition")

    def test_all_steps_confirmed_by_guard_yields_composite_confirmed(self) -> None:
        ledger = CompositeChainLedger()
        spec = self._spec()
        verdict = ledger.adjudicate(spec, [
            _confirmed(spec, 0),
            _confirmed(spec, 1),
        ])
        assert verdict.composite_status == "multi_step_chain_confirmed"
        assert verdict.confirmed is True
        assert verdict.first_failure is None
        assert ledger.confirmed_chains() == [spec.chain_id]

    def test_verdict_for_looks_up_the_recorded_verdict(self) -> None:
        ledger = CompositeChainLedger()
        spec = self._spec()
        recorded = ledger.adjudicate(spec, [
            _confirmed(spec, 0),
            StepOutcome(step_index=1, status="failed",
                        failure_cause="foreign write rejected 403"),
        ])
        looked_up = ledger.verdict_for(spec.chain_id)
        assert looked_up is recorded
        assert looked_up.composite_status == "failed_at_step_2"
        assert ledger.verdict_for("chain:unknown") is None

    def test_failed_step_names_itself_and_stops_the_chain(self) -> None:
        ledger = CompositeChainLedger()
        spec = self._spec()
        verdict = ledger.adjudicate(spec, [
            _confirmed(spec, 0),
            StepOutcome(step_index=1, status="failed",
                        failure_cause="foreign write rejected 403 — the "
                        "ownership change requires the owner session"),
        ])
        assert verdict.composite_status == "failed_at_step_2"
        assert "step 2" in (verdict.first_failure or "")
        assert "403" in (verdict.first_failure or "")
        assert verdict.confirmed is False
        assert ledger.confirmed_chains() == []

    def test_partial_success_is_never_a_confirmation(self) -> None:
        ledger = CompositeChainLedger()
        spec = self._spec()
        verdict = ledger.adjudicate(spec, [
            _confirmed(spec, 0),
            StepOutcome(step_index=1, status="not_reached"),
        ])
        assert verdict.composite_status == "not_reached_at_step_2"
        assert verdict.confirmed is False

    def test_denied_leg_is_honest_not_confirmed(self) -> None:
        ledger = CompositeChainLedger()
        spec = self._spec()
        verdict = ledger.adjudicate(spec, [
            StepOutcome(step_index=0, status="denied",
                        causal_guard_verdict="CONFIRMED",
                        failure_cause="foreign read enforced — the target "
                        "denied the non-owner"),
            StepOutcome(step_index=1, status="not_reached"),
        ])
        assert verdict.composite_status == "denied_at_step_1"
        assert verdict.confirmed is False

    def test_confirmed_without_causal_guard_is_refused(self) -> None:
        ledger = CompositeChainLedger()
        spec = self._spec()
        try:
            ledger.adjudicate(spec, [
                StepOutcome(step_index=0, status="confirmed"),
                _confirmed(spec, 1),
            ])
        except ValueError as exc:
            assert "CausalGuard" in str(exc)
        else:  # pragma: no cover
            raise AssertionError("a step confirmed without the guard must "
                                 "be refused")

    def test_failed_without_analyzed_cause_is_refused(self) -> None:
        ledger = CompositeChainLedger()
        spec = self._spec()
        try:
            ledger.adjudicate(spec, [
                _confirmed(spec, 0),
                StepOutcome(step_index=1, status="failed"),
            ])
        except ValueError as exc:
            assert "cause" in str(exc)
        else:  # pragma: no cover
            raise AssertionError("a failure without an analyzed cause must "
                                 "be refused")

    def test_unknown_status_and_missing_steps_are_refused(self) -> None:
        ledger = CompositeChainLedger()
        spec = self._spec()
        try:
            ledger.adjudicate(spec, [
                StepOutcome(step_index=0, status="maybe"),
            ])
        except ValueError:
            pass
        else:  # pragma: no cover
            raise AssertionError("unknown status must be refused")
        try:
            ledger.adjudicate(spec, [_confirmed(spec, 0)])
        except ValueError:
            pass
        else:  # pragma: no cover
            raise AssertionError("outcomes must cover every step")


class TestRepeatGuardForChains:
    """B3 — the repeat-guard QC extends to chains."""

    def test_failed_chain_step_blocks_the_identical_rerun(self) -> None:
        ledger = CompositeChainLedger()
        spec = next(s for s in _specs()
                    if s.kind == "workflow_bypass_chain")
        ledger.adjudicate(spec, [
            _confirmed(spec, 0),
            StepOutcome(step_index=1, status="failed",
                        failure_cause="role-scoped action rejected the "
                        "bypass-landed state"),
        ])
        assert chain_repeat_allowed(ledger, spec) is False

    def test_new_evidence_reopens_the_chain(self) -> None:
        ledger = CompositeChainLedger()
        spec = next(s for s in _specs()
                    if s.kind == "workflow_bypass_chain")
        ledger.adjudicate(spec, [
            _confirmed(spec, 0),
            StepOutcome(step_index=1, status="failed",
                        failure_cause="role-scoped action rejected the "
                        "bypass-landed state"),
        ])
        assert chain_repeat_allowed(ledger, spec, new_evidence=True) is True

    def test_a_denied_chain_does_not_block_reruns(self) -> None:
        ledger = CompositeChainLedger()
        spec = next(s for s in _specs()
                    if s.kind == "cross_surface_chain")
        ledger.adjudicate(spec, [
            StepOutcome(step_index=0, status="denied",
                        causal_guard_verdict="CONFIRMED",
                        failure_cause="both surfaces enforce"),
            StepOutcome(step_index=1, status="denied",
                        causal_guard_verdict="CONFIRMED",
                        failure_cause="every object id enforced"),
        ])
        assert chain_repeat_allowed(ledger, spec) is True, (
            "a denied (control-worked) chain discriminated — it is not a "
            "silent failure and must not block re-runs")

    def test_chain_lessons_carry_the_cause_and_the_guard(self) -> None:
        ledger = CompositeChainLedger()
        spec = next(s for s in _specs()
                    if s.kind == "workflow_bypass_chain")
        ledger.adjudicate(spec, [
            _confirmed(spec, 0),
            StepOutcome(step_index=1, status="failed",
                        failure_cause="role-scoped action rejected the "
                        "bypass-landed state"),
        ])
        lessons = ledger.lessons()
        assert len(lessons) == 1
        lesson = lessons[0]
        assert lesson["failure_cause"].startswith("role-scoped")
        assert lesson["repeat_blocked_without_new_evidence"] is True
        assert lesson["experiment_sig"] == (
            f"chain:{spec.chain_id}:step:1")
        assert lesson["family"] == "workflow_bypass_chain"
