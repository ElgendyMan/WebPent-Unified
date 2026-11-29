"""UM-DR-53 §4 Phase B1 — the composite chain engine.

Upgrades the SKG's chain candidates (researcher/attack_chains.py, the
UM-DR-46 Phase D pre-finding composer) into EXECUTABLE composite chain
hypotheses: every step of a chain carries its own preconditions, the
principal and permissions that execute it, its OWN discriminating
experiment, and its own success criterion — and the chain carries a
composite success criterion plus the identity matrix of the
roles/sessions involved (cross-role and cross-session reasoning is
carried by the matrix, not by prose).

The composite verdict is honest by construction (§4 B1):

* a step that fails is recorded WITH its analyzed failure cause and
  feeds the experiment ledger — the repeat-guard QC extends to chains:
  a failed chain step may not re-run on the same cell without new
  evidence (B3);
* the chain NEVER declares a partial run a confirmation — only
  every-step-confirmed, each step adjudicated CONFIRMED by CausalGuard,
  yields ``multi_step_chain_confirmed``; any other terminal state names
  the first non-confirmed step and its cause (``failed_at_step_N``,
  ``denied_at_step_N``, ``inconclusive_at_step_N``, ``blocked_at_step_N``);
  steps after the stopping step are recorded ``not_reached``.

Advisory only, like every chain layer before it: the engine composes
hypotheses through the legal pool path (canonical_hypothesis +
merge_hypotheses via the attack_chain node); it never confirms,
never authorizes, never bypasses CausalGuard / ProofBundle / Replay.

Scope, stated honestly: the deterministic SKG compositors today are
the three evidence-backed kinds (info_authz_composition,
workflow_bypass_chain, cross_surface_chain). The mission's wider
taxonomy (cross-endpoint, cross-role, cross-session, workflow abuse,
chained authorization flaws, state-dependent) is carried by the
per-step identity matrix and session preconditions of THESE kinds; a
new kind requires new SKG evidence kinds, not a template entry.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from webpent.appmodel.models import ApplicationModel
from webpent.researcher.adaptive_engine import ExperimentLedger, ExperimentRecord
from webpent.researcher.attack_chains import compose_attack_chains

__all__ = [
    "CompositeChainLedger",
    "CompositeChainSpec",
    "CompositeVerdict",
    "ChainStepSpec",
    "StepVerdict",
    "chain_repeat_allowed",
    "composite_chain_hypotheses",
    "executable_chains",
]

ENGINE = "composite_chain/1.0.0"

# ---------------------------------------------------------------------------
# Executable step specs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainStepSpec:
    """One executable step of a composite chain.

    The mission's per-step contract (§4 B1): the step's order, its
    preconditions, the principal/permissions that execute it, ITS OWN
    discriminating experiment, and its success criterion.
    """

    step_index: int
    kind: str
    action: str                    # the path/endpoint the step replays
    principal: str                 # who executes the step (identity matrix)
    permissions: tuple[str, ...]   # the permission(s) the step exercises
    preconditions: tuple[str, ...] # per-step, machine-checkable where possible
    discriminating_experiment: str
    success_criterion: str
    negative_control: str
    evidence_refs: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "kind": self.kind,
            "action": self.action,
            "principal": self.principal,
            "permissions": list(self.permissions),
            "preconditions": list(self.preconditions),
            "discriminating_experiment": self.discriminating_experiment,
            "success_criterion": self.success_criterion,
            "negative_control": self.negative_control,
            "evidence_refs": list(self.evidence_refs),
        }


@dataclass(frozen=True)
class CompositeChainSpec:
    """A chain upgraded to an executable composite hypothesis body."""

    chain_id: str
    kind: str
    statement: str
    steps: tuple[ChainStepSpec, ...]
    identity_matrix: dict[str, str]      # principal -> required session
    composite_success_criterion: str
    advisory_only: bool = True
    evidence_refs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "kind": self.kind,
            "statement": self.statement,
            "steps": [s.to_dict() for s in self.steps],
            "step_count": len(self.steps),
            "identity_matrix": dict(self.identity_matrix),
            "composite_success_criterion": self.composite_success_criterion,
            "advisory_only": self.advisory_only,
            "evidence_refs": list(self.evidence_refs),
            "engine": ENGINE,
        }


# per-kind executable templates: each step spec derives from the chain's
# raw step dicts — deterministic, evidence-carrying.
def _info_authz_steps(chain: dict[str, Any]) -> list[ChainStepSpec]:
    info, authz = chain["steps"][0], chain["steps"][1]
    return [
        ChainStepSpec(
            step_index=0,
            kind="info_leg",
            action=str(info["path"]),
            principal="foreign",
            permissions=("read:resource",),
            preconditions=(
                "session:foreign principal authenticated",
                f"read access to {info['resource_labels'][0]} observed",
            ),
            discriminating_experiment=(
                "replay the read as the foreign principal with the "
                "owner-scoped object id, then as the owner — the marker "
                "absence on the read is the differential"
            ),
            success_criterion=(
                "the foreign read returns the object while the owner read "
                "is the sealed control (CausalGuard CONFIRMED)"
            ),
            negative_control="owner read succeeds; unrelated-principal read denied",
            evidence_refs=tuple(info["evidence_refs"]),
        ),
        ChainStepSpec(
            step_index=1,
            kind="authz_leg_ownership_change",
            action=str(authz["path"]),
            principal="foreign",
            permissions=("write:ownership",),
            preconditions=(
                "session:foreign principal authenticated",
                "step:0 confirmed — the foreign principal holds the read "
                "object id it must act on",
            ),
            discriminating_experiment=(
                "replay the ownership change as the foreign principal on "
                "the SAME object id the info leg exposed — the composition "
                "is the write on the foreign-readable object"
            ),
            success_criterion=(
                "the foreign write changes ownership while the owner write "
                "is the sealed control (CausalGuard CONFIRMED)"
            ),
            negative_control="owner write succeeds; foreign write denied",
            evidence_refs=tuple(authz["evidence_refs"]),
        ),
    ]


def _workflow_bypass_steps(chain: dict[str, Any]) -> list[ChainStepSpec]:
    bypass, gated = chain["steps"][0], chain["steps"][1]
    return [
        ChainStepSpec(
            step_index=0,
            kind="bypass_leg",
            action=str(bypass["path"]),
            principal="low_privilege",
            permissions=(
                f"transition:{bypass['from_state']}->{bypass['to_state']}",),
            preconditions=(
                "session:low_privilege principal authenticated",
                "workflow transition observed reachable",
            ),
            discriminating_experiment=(
                "replay the unmarked shortcut as the low-privilege "
                "principal, skipping the gated intermediate states — the "
                "landing state is the differential"
            ),
            success_criterion=(
                "the shortcut lands the object in a state only the "
                "role-scoped transition should produce (CausalGuard "
                "CONFIRMED against the gated control)"
            ),
            negative_control="the gated path still succeeds for the authorized role",
            evidence_refs=tuple(bypass["evidence_refs"]),
        ),
        ChainStepSpec(
            step_index=1,
            kind="gated_target",
            action=str(gated["path"]),
            principal="authorized_role",
            permissions=("role_scoped:transition",),
            preconditions=(
                "session:authorized_role principal authenticated",
                "step:0 confirmed — the shortcut landed the object in the "
                "gated state to act on",
            ),
            discriminating_experiment=(
                "replay the role-scoped action on the bypass-landed object "
                "as the low-privilege principal — privilege on a state it "
                "never legitimately reached is the composition"
            ),
            success_criterion=(
                "the low-privilege principal executes the role-scoped "
                "action on the bypass-landed object (CausalGuard CONFIRMED; "
                "the authorized-role execution is the control)"
            ),
            negative_control=(
                "the authorized role executes; the low-privilege replay "
                "is denied"),
            evidence_refs=tuple(gated.get("evidence_refs") or []),
        ),
    ]


def _cross_surface_steps(chain: dict[str, Any]) -> list[ChainStepSpec]:
    diff, variance = chain["steps"][0], chain["steps"][1]
    values = list(variance.get("values_observed") or [])
    return [
        ChainStepSpec(
            step_index=0,
            kind="surface_marker_diff",
            action=str(diff["api_path"]),
            principal="foreign",
            permissions=("read:object",),
            preconditions=(
                "session:foreign principal authenticated",
                f"UI surface {diff['ui_path']} and API surface "
                f"{diff['api_path']} both observed reachable",
            ),
            discriminating_experiment=(
                "replay the unmarked surface read as the foreign principal "
                "on the marked surface's object family — the marker "
                "disagreement is the differential"
            ),
            success_criterion=(
                "the unmarked surface returns the marked surface's object "
                "for the foreign principal (CausalGuard CONFIRMED; the "
                "marked-surface denial is the control)"
            ),
            negative_control="both surfaces deny the foreign principal",
            evidence_refs=tuple(diff["evidence_refs"]),
        ),
        ChainStepSpec(
            step_index=1,
            kind="parameter_variance",
            action=str(variance.get("pattern") or diff["api_path"]),
            principal="foreign",
            permissions=("read:object",),
            preconditions=(
                "session:foreign principal authenticated",
                "step:0 confirmed — the unmarked surface served one "
                "varying object id",
            ),
            discriminating_experiment=(
                "sweep the observed object ids "
                f"({', '.join(values[:3]) or 'observed values'}) through "
                "the unmarked surface as the foreign principal — "
                "cross-object access on the unmarked surface is the "
                "composition"
            ),
            success_criterion=(
                "the unmarked surface serves object ids the marked surface "
                "denies for the same principal (CausalGuard CONFIRMED)"
            ),
            negative_control="the marked surface enforces for every object id",
            evidence_refs=tuple(variance["evidence_refs"]),
        ),
    ]


_STEP_TEMPLATES = {
    "info_authz_composition": _info_authz_steps,
    "workflow_bypass_chain": _workflow_bypass_steps,
    "cross_surface_chain": _cross_surface_steps,
}

_IDENTITY_MATRIX = {
    "info_authz_composition": {
        "foreign": "session:foreign", "owner": "session:owner",
    },
    "workflow_bypass_chain": {
        "low_privilege": "session:low_privilege",
        "authorized_role": "session:authorized_role",
    },
    "cross_surface_chain": {"foreign": "session:foreign", "owner": "session:owner"},
}

_COMPOSITE_CRITERION = (
    "every step adjudicated CONFIRMED by CausalGuard under its own "
    "discriminating experiment, with the sealed negative control — a "
    "single failed, denied, inconclusive or blocked step makes the "
    "composite the honest state of that step, never a confirmation"
)


def executable_chains(model: ApplicationModel) -> list[CompositeChainSpec]:
    """The SKG chain candidates upgraded to executable composites."""
    out: list[CompositeChainSpec] = []
    for chain in compose_attack_chains(model):
        kind = str(chain["kind"])
        template = _STEP_TEMPLATES.get(kind)
        if template is None:
            continue  # unknown kind: no executable spec without evidence
        steps = template(chain)
        out.append(CompositeChainSpec(
            chain_id=str(chain["chain_id"]),
            kind=kind,
            statement=str(chain["statement"]),
            steps=tuple(steps),
            identity_matrix=dict(_IDENTITY_MATRIX[kind]),
            composite_success_criterion=_COMPOSITE_CRITERION,
            evidence_refs=tuple(chain["evidence_refs"]),
        ))
    return out


# ---------------------------------------------------------------------------
# Legal pool emission (canonical, same deterministic ids as Phase D)
# ---------------------------------------------------------------------------


def composite_chain_hypotheses(
    model: ApplicationModel,
    target_url: str = "",
) -> list[Any]:
    """One canonical executable hypothesis per chain.

    Same deterministic ids as the Phase D emission (the pool upgrade is
    an upgrade of the SAME hypothesis, so re-emission dedupes) — the
    evidence contract now carries the per-step executable specs and the
    composite criterion.
    """
    from webpent.production.hypothesis_adapter import canonical_hypothesis

    hyps: list[Any] = []
    for spec in executable_chains(model):
        chain = spec.to_dict()
        hyps.append(canonical_hypothesis(
            id=uuid5(NAMESPACE_URL, f"webpent:umdr46d:{spec.chain_id}"),
            statement=(
                f"{spec.statement} — executable composite: {len(spec.steps)} "
                f"steps, each with its own discriminating experiment"
            ),
            vuln_class={"info_authz_composition": "idor"}.get(
                spec.kind, "auth_bypass"),
            origin="researcher_brain",
            origin_detail=(
                f"UM-DR-53 §4 B1 composite chain engine {ENGINE} on "
                f"{spec.kind} {spec.chain_id}"
            ),
            target_url=str(target_url or ""),
            expected_behavior=spec.composite_success_criterion,
            negative_control=(
                "the identity matrix's authorized principal succeeds at "
                "every step; each step's own control is sealed with it"
            ),
            deterministic_match=True,
            preconditions=[p for s in spec.steps for p in s.preconditions],
            evidence_contract=chain,
        ))
    return hyps


# ---------------------------------------------------------------------------
# Honest composite verdicts
# ---------------------------------------------------------------------------

#: a step is ONLY confirmed by CausalGuard's CONFIRMED verdict
_STEP_STATUSES = ("confirmed", "denied", "inconclusive", "blocked", "failed",
                  "not_reached")
#: honest composite states — partial success is never among them
_COMPOSITE_CONFIRMED = "multi_step_chain_confirmed"


@dataclass(frozen=True)
class StepOutcome:
    """What one step's discriminating experiment produced."""

    step_index: int
    status: str                     # _STEP_STATUSES
    causal_guard_verdict: str | None = None   # required for "confirmed"
    failure_cause: str | None = None           # required for "failed"
    evidence_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class StepVerdict:
    chain_id: str
    step_index: int
    kind: str
    status: str
    causal_guard_verdict: str | None
    failure_cause: str | None
    evidence_refs: tuple[str, ...]


@dataclass(frozen=True)
class CompositeVerdict:
    chain_id: str
    kind: str
    steps: tuple[StepVerdict, ...]
    composite_status: str
    first_failure: str | None       # names the step + cause, when not confirmed
    recorded_at: str

    @property
    def confirmed(self) -> bool:
        return self.composite_status == _COMPOSITE_CONFIRMED


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


class CompositeChainLedger:
    """Adjudicates and records composite chain verdicts, honestly.

    Fail-closed on every dishonest shape: an unknown step status, a
    confirmed step without CausalGuard's CONFIRMED verdict, a failed
    step without an analyzed cause, an outcome set that does not cover
    the chain's steps. Failed steps feed the experiment ledger (the
    repeat-guard QC extends to chains); a composite that stopped at a
    failed step records the rest as ``not_reached``, never as success.
    """

    def __init__(self, experiment_ledger: ExperimentLedger | None = None) -> None:
        self.experiments = experiment_ledger or ExperimentLedger()
        self._verdicts: dict[str, CompositeVerdict] = {}

    def adjudicate(
        self, spec: CompositeChainSpec, outcomes: list[StepOutcome],
    ) -> CompositeVerdict:
        by_index = {o.step_index: o for o in outcomes}
        _require(
            set(by_index) == {s.step_index for s in spec.steps},
            f"outcomes must cover exactly the chain's steps: "
            f"{sorted(set(by_index))} vs {[s.step_index for s in spec.steps]}",
        )
        verdicts: list[StepVerdict] = []
        for step in spec.steps:
            o = by_index[step.step_index]
            _require(o.status in _STEP_STATUSES,
                     f"unknown step status: {o.status!r}")
            _require(not (o.status == "confirmed"
                          and o.causal_guard_verdict != "CONFIRMED"),
                     f"step {step.step_index} confirmed without CausalGuard "
                     f"CONFIRMED (got {o.causal_guard_verdict!r}) — a step is "
                     f"only ever confirmed by the guard")
            _require(not (o.status == "failed"
                          and not (o.failure_cause or "").strip()),
                     f"step {step.step_index} failed without an analyzed "
                     f"failure cause — analysis precedes recording")
            verdicts.append(StepVerdict(
                chain_id=spec.chain_id,
                step_index=step.step_index,
                kind=step.kind,
                status=o.status,
                causal_guard_verdict=o.causal_guard_verdict,
                failure_cause=o.failure_cause,
                evidence_refs=tuple(o.evidence_refs),
            ))
            # the repeat-guard QC extends to chains: failed steps enter
            # the experiment ledger under their chain-step signature
            if o.status in ("confirmed", "denied"):
                outcome = "discriminated"
            elif o.status == "failed":
                outcome = "fail"
            else:
                outcome = "inconclusive"
            if outcome != "inconclusive":
                self.experiments.record(ExperimentRecord(
                    experiment_sig=f"chain:{spec.chain_id}:step:{step.step_index}",
                    cell=f"chain:{spec.chain_id}",
                    family=spec.kind,
                    outcome=outcome,
                    failure_cause=o.failure_cause if outcome == "fail" else None,
                    evidence_refs=list(o.evidence_refs),
                ))
        composite, first_failure = self._composite(spec, verdicts)
        verdict = CompositeVerdict(
            chain_id=spec.chain_id,
            kind=spec.kind,
            steps=tuple(verdicts),
            composite_status=composite,
            first_failure=first_failure,
            recorded_at=datetime.now(timezone.utc).isoformat(),
        )
        self._verdicts[spec.chain_id] = verdict
        return verdict

    @staticmethod
    def _composite(
        spec: CompositeChainSpec, verdicts: list[StepVerdict],
    ) -> tuple[str, str | None]:
        for v in verdicts:
            if v.status != "confirmed":
                cause = v.failure_cause or v.causal_guard_verdict or v.status
                return (
                    f"{v.status}_at_step_{v.step_index + 1}",
                    f"step {v.step_index + 1} ({v.kind}) {v.status}: {cause}",
                )
        return _COMPOSITE_CONFIRMED, None

    def verdict_for(self, chain_id: str) -> CompositeVerdict | None:
        return self._verdicts.get(chain_id)

    def confirmed_chains(self) -> list[str]:
        return [cid for cid, v in self._verdicts.items() if v.confirmed]

    def lessons(self) -> list[dict[str, Any]]:
        """The failed-step lessons — B3's field learning for chains."""
        return self.experiments.lessons()


def chain_repeat_allowed(
    ledger: CompositeChainLedger, spec: CompositeChainSpec,
    new_evidence: bool = False,
) -> bool:
    """The chain-level repeat guard: a chain whose step failed on its
    cell may not re-run identically without new evidence (§4 B3 — the
    QC repeat-guard extended to chains)."""
    return all(
        ledger.experiments.repeat_allowed(
            f"chain:{spec.chain_id}:step:{s.step_index}",
            f"chain:{spec.chain_id}",
            new_evidence=new_evidence,
        )
        for s in spec.steps
    )
