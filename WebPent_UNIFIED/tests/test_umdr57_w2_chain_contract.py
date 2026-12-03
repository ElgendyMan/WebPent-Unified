"""UM-DR-57 (W2) — §6's nine-field composite chain contract, and the
planner's evaluation under actual execution conditions.

The engine (researcher/composite_chain_engine.py) already carried the
per-step proof triple (discriminating experiment, success criterion,
negative control) and the identity matrix; this suite pins the W2
completion of the contract: initial conditions, explicit step
dependencies (a DAG), identity requirements, resource dependencies,
required evidence, composite security impact, negative alternative and
safe stop conditions — plus the four-name stop law
(``prerequisite_refuted`` / ``authorization_lost`` / ``scope_changed`` /
``risk_exceeded``) consulted before EVERY step.

Lab fixture: the UM-DR-46 Phase D fixture verbatim (exactly 3 chains —
ground truth declared by the window-53 suite, reused here unchanged).
"""
from __future__ import annotations

from typing import Any

import pytest

from webpent.researcher.composite_chain_engine import (
    CompositeChainSpec,
    ExecutionConditions,
    StepOutcome,
    plan_chain_execution,
)

BASE = "https://shop.example"


def _chain_state() -> dict[str, Any]:
    from tests.test_umdr46_phase_b_brain import _brain_state

    return _brain_state()


def _model() -> Any:
    from webpent.appmodel.skg import build_security_knowledge_graph

    return build_security_knowledge_graph(_chain_state())


def _specs(target_url: str = BASE) -> list[Any]:
    from webpent.researcher.composite_chain_engine import executable_chains

    return executable_chains(_model(), target_url)


def _confirmed(spec: Any, index: int) -> StepOutcome:
    return StepOutcome(step_index=index, status="confirmed",
                       causal_guard_verdict="CONFIRMED")


def _spec_kwargs(spec: Any, **overrides: Any) -> dict[str, Any]:
    """The spec's full constructor kwargs as a literal (override-ready)."""
    kwargs: dict[str, Any] = {
        "chain_id": spec.chain_id,
        "kind": spec.kind,
        "statement": spec.statement,
        "steps": spec.steps,
        "identity_matrix": dict(spec.identity_matrix),
        "composite_success_criterion": spec.composite_success_criterion,
        "evidence_refs": spec.evidence_refs,
        "target_url": spec.target_url,
        "initial_conditions": spec.initial_conditions,
        "identity_requirements": spec.identity_requirements,
        "resource_dependencies": spec.resource_dependencies,
        "required_evidence": spec.required_evidence,
        "composite_security_impact": spec.composite_security_impact,
        "negative_alternative": spec.negative_alternative,
        "safe_stop_conditions": spec.safe_stop_conditions,
    }
    kwargs.update(overrides)
    return kwargs


def _restep(spec: Any, **overrides: Any) -> tuple:
    """The spec's steps rebuilt with the per-step overrides."""
    return tuple(
        s.__class__(**{**s.__dict__, **overrides}) for s in spec.steps)


class TestTheNineFieldContract:
    def test_every_chain_carries_all_nine_fields(self) -> None:
        specs = _specs()
        assert len(specs) == 3
        for spec in specs:
            assert spec.target_url == BASE
            assert spec.initial_conditions, "no initial conditions"
            assert spec.identity_requirements, "no identity requirements"
            assert spec.resource_dependencies, "no resource dependencies"
            assert spec.required_evidence, "no required evidence"
            assert spec.composite_security_impact.strip()
            assert spec.negative_alternative.strip()
            assert len(spec.safe_stop_conditions) == 4
            for name in ("prerequisite_refuted", "authorization_lost",
                         "scope_changed", "risk_exceeded"):
                assert any(c.startswith(name) for c in spec.safe_stop_conditions), (
                    f"stop law missing {name}")
            for step in spec.steps:
                assert step.resource_dependencies, "step without resources"
                assert step.required_evidence, "step without required evidence"

    def test_identity_requirements_are_derived_from_the_steps_own_sessions(self) -> None:
        for spec in _specs():
            from_steps = {
                p for s in spec.steps for p in s.preconditions
                if p.startswith("session:")
            }
            assert set(spec.identity_requirements) == from_steps

    def test_step_dependencies_form_a_dag_over_earlier_steps(self) -> None:
        for spec in _specs():
            for step in spec.steps[1:]:
                assert step.depends_on == (step.step_index - 1,), (
                    "a later step must declare its dependence on the earlier one")
            assert spec.steps[0].depends_on == ()

    def test_no_chain_is_created_without_the_nine(self) -> None:
        spec = _specs()[0]
        for missing in ("initial_conditions", "identity_requirements",
                        "composite_security_impact", "negative_alternative",
                        "safe_stop_conditions"):
            with pytest.raises(ValueError, match=missing):
                empty = "" if missing in (
                    "composite_security_impact", "negative_alternative") else ()
                CompositeChainSpec(**_spec_kwargs(spec, **{missing: empty}))
        # resource_dependencies and required_evidence are the union of the
        # chain-level and step-level halves: empty BOTH to prove the gate
        for missing in ("resource_dependencies", "required_evidence"):
            with pytest.raises(ValueError, match=missing):
                CompositeChainSpec(**_spec_kwargs(
                    spec, **{missing: (), "steps": _restep(spec, **{missing: ()})}))
        # the step-level half of the contract, by name
        with pytest.raises(ValueError, match="step_dependencies"):
            CompositeChainSpec(**_spec_kwargs(
                spec, steps=_restep(spec, depends_on=())))
        with pytest.raises(ValueError, match="required_evidence"):
            CompositeChainSpec(**_spec_kwargs(
                spec, required_evidence=(),
                steps=_restep(spec, required_evidence=())))

    def test_a_forward_dependency_edge_is_refused(self) -> None:
        spec = _specs()[0]
        steps = tuple(
            s.__class__(**{**s.__dict__, "depends_on": (1,)})
            for s in spec.steps[:1]) + spec.steps[1:]
        with pytest.raises(ValueError, match="EARLIER steps"):
            CompositeChainSpec(**_spec_kwargs(spec, steps=steps))

    def test_the_emission_carries_the_nine_in_its_evidence_contract(self) -> None:
        from webpent.researcher.composite_chain_engine import (
            composite_chain_hypotheses,
        )

        hyps = composite_chain_hypotheses(_model(), BASE)
        assert len(hyps) == 3
        for hyp in hyps:
            contract = hyp.evidence_contract
            for key in ("target_url", "initial_conditions",
                        "identity_requirements", "resource_dependencies",
                        "required_evidence", "composite_security_impact",
                        "negative_alternative", "safe_stop_conditions"):
                assert contract.get(key), f"evidence contract missing {key}"
            for step in contract["steps"]:
                assert step.get("depends_on") is not None
                assert step.get("resource_dependencies")
                assert step.get("required_evidence")


class TestEvaluationUnderExecutionConditions:
    """The four-name stop law, consulted before every step."""

    def test_the_planner_proceeds_when_conditions_hold(self) -> None:
        spec = _specs()[0]
        plan = plan_chain_execution(
            spec, ExecutionConditions(BASE, "authorized", 2), ())
        assert plan.decision == "proceed" and plan.next_step_index == 0
        assert plan.stop_cause is None

    def test_the_planner_stops_on_changed_scope(self) -> None:
        spec = _specs()[0]
        plan = plan_chain_execution(
            spec, ExecutionConditions("https://other.example", "authorized", 2), ())
        assert plan.stopped and plan.stop_cause == "scope_changed"

    def test_the_planner_stops_on_a_scopeless_chain(self) -> None:
        # fail-closed: a chain composed without a target may not run at all
        spec = _specs(target_url="")[0]
        plan = plan_chain_execution(
            spec, ExecutionConditions(BASE, "authorized", 2), ())
        assert plan.stopped and plan.stop_cause == "scope_changed"

    def test_the_planner_stops_on_lost_authorization(self) -> None:
        spec = _specs()[0]
        for lost in ("lost", "", "revoked", "unknown"):
            plan = plan_chain_execution(
                spec, ExecutionConditions(BASE, lost, 2), ())
            assert plan.stopped and plan.stop_cause == "authorization_lost", lost

    def test_the_planner_stops_on_a_refuted_prerequisite(self) -> None:
        spec = _specs()[0]
        denied = StepOutcome(step_index=0, status="denied",
                             causal_guard_verdict="REFUTED")
        plan = plan_chain_execution(
            spec, ExecutionConditions(BASE, "authorized", 2), (denied,))
        assert plan.stopped
        assert plan.stop_cause.startswith("prerequisite_refuted")
        assert "step 1" in plan.stop_cause

    def test_the_planner_schedules_an_unrun_dependency_first(self) -> None:
        spec = _specs()[0]
        # no outcomes at all: step 0 is the frontier AND step 1's dependency
        plan = plan_chain_execution(
            spec, ExecutionConditions(BASE, "authorized", 2), ())
        assert plan.next_step_index == 0

    def test_the_planner_stops_when_risk_exceeds_the_permitted_budget(self) -> None:
        spec = _specs()[0]
        confirmed = _confirmed(spec, 0)
        plan = plan_chain_execution(
            spec, ExecutionConditions(BASE, "authorized", 0), (confirmed,))
        assert plan.stopped and plan.stop_cause == "risk_exceeded"

    def test_the_planner_declares_the_chain_complete(self) -> None:
        spec = _specs()[0]
        outcomes = (_confirmed(spec, 0), _confirmed(spec, 1))
        plan = plan_chain_execution(
            spec, ExecutionConditions(BASE, "authorized", 2), outcomes)
        assert plan.stopped and plan.stop_cause == "chain_complete"

    def test_a_confirmed_dependency_lets_the_chain_reach_the_next_step(self) -> None:
        spec = _specs()[0]
        plan = plan_chain_execution(
            spec, ExecutionConditions(BASE, "authorized", 2), (_confirmed(spec, 0),))
        assert plan.decision == "proceed" and plan.next_step_index == 1


class TestNoConfirmationFromLabels:
    """§E2: no chain is confirmed merely because its steps are labelled."""

    def test_a_labelled_confirmed_step_without_causal_guard_is_refused(self) -> None:
        from webpent.researcher.composite_chain_engine import (
            CompositeChainLedger,
        )

        spec = _specs()[0]
        labelled = StepOutcome(step_index=0, status="confirmed",
                               causal_guard_verdict=None)
        ledger = CompositeChainLedger()
        with pytest.raises(ValueError, match="CausalGuard"):
            ledger.adjudicate(spec, [labelled, _confirmed(spec, 1)])

    def test_a_stopped_chain_records_not_reached_never_success(self) -> None:
        from webpent.researcher.composite_chain_engine import (
            CompositeChainLedger,
        )

        spec = _specs()[0]
        denied = StepOutcome(step_index=0, status="denied",
                             causal_guard_verdict="REFUTED")
        not_reached = StepOutcome(step_index=1, status="not_reached")
        ledger = CompositeChainLedger()
        verdict = ledger.adjudicate(spec, [denied, not_reached])
        assert not verdict.confirmed
        assert verdict.composite_status == "denied_at_step_1"
        assert verdict.steps[1].status == "not_reached"
        assert ledger.confirmed_chains() == []
