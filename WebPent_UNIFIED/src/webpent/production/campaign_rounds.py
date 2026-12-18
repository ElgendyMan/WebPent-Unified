"""UM-DR-60 — the adaptive round scheduler of the official campaign path.

The adaptive engine and the composite chain engine USED to be proven only
in isolation: ``select_adaptive`` and ``partition_safe_parallel`` had no
call site in the official scheduler, and ``plan_chain_execution`` never
planned a step of a real campaign. This module is that missing call site.
``AutonomousValidationIntelligence.run_campaign`` hands the campaign to
:class:`CampaignRounds`, which schedules every plan — a plain hypothesis,
an independent parallel batch, a composite chain — through the SAME
11-stage decision (``_run_one_decision``) over the SAME governed ports
and the ONE experiment ledger of the research loop.

What the rounds add, and nothing more:

* **selection** — every round ranks the remaining plans through
  ``AutonomousExperimentSelector.rank`` (the legacy score order and the
  ``select_adaptive`` order, both named). A plan the ledger bars never
  runs; the round's lead is the first ELIGIBLE plan.
* **safe parallelism (WP-3)** — the eligible plain plans are partitioned
  by ``partition_safe_parallel``. Only the REQUEST phase of an
  independent batch runs concurrently; each request still goes through
  ``execute_real_request`` (ToolBoundary + ScopeLaw) and every decision
  is adjudicated sequentially on the campaign thread. Plans sharing a
  session or a principal never share a batch; an unknown session is
  serial by name.
* **composite chains (WP-4/WP-5)** — a chain hypothesis declared through
  its ``evidence_contract`` is rebuilt by the engine's own constructor,
  planned by ``plan_chain_execution`` before EVERY step under the live
  conditions, executed step by step as ordinary decisions, and
  adjudicated by ``CompositeChainLedger`` bound to the campaign's ledger.
  A dependent step never opens before its predecessor holds a terminal
  adjudication.
* **competing hypotheses (WP-6)** — every high-priority hypothesis gets
  one alternative through the existing ladders (``evolution`` when an
  application model is supplied, the research loop's own competing
  predicate over the campaign's set, and always the null alternative),
  and the discriminating experiment is planned in the SAME ledger.

Advisory throughout: the rounds choose WHEN a plan runs; they never
authorize a request (ScopeLaw + ToolBoundary do), never confirm (the
CausalGuard confirmation adapter does) and never promote (the
PromotionPipeline does).
"""
from __future__ import annotations

import contextvars
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlsplit

from webpent.production.autonomous_validation_v1 import (
    _M4_PRINCIPAL_FAMILIES,
    ROLES,
)
from webpent.researcher.adaptive_engine import partition_safe_parallel
from webpent.researcher.composite_chain_engine import (
    ExecutionConditions,
    StepOutcome,
    chain_vuln_class,
    plan_chain_execution,
)

__all__ = [
    "CampaignRounds",
    "CHAIN_TRACE_STAGE",
    "MAX_COMPETING_PLANS",
    "MAX_PARALLEL_WORKERS",
    "MAX_ROUND_PLANS",
    "ROUNDS_VERSION",
]

ROUNDS_VERSION = "campaign_rounds/1.0.0"
#: plans one round may execute (a wider batch is split over later rounds)
MAX_ROUND_PLANS = 5
#: high-priority hypotheses (the legacy order's head) that get an alternative
MAX_COMPETING_PLANS = 5
#: workers of an independent batch's request phase
MAX_PARALLEL_WORKERS = 4
#: the AVI trace stage of a chain's composite adjudication
CHAIN_TRACE_STAGE = "composite_chain_adjudicated"
#: the AVI trace stage of a finished round (recorded AFTER its decisions)
ROUND_TRACE_STAGE = "campaign_round_scheduled"

_STOP_MAX_DECISIONS = "max_decisions"
_STOP_POOL_EMPTY = "no_available_hypotheses"
_STOP_NONE_ELIGIBLE = "no_eligible_hypothesis"
_STOP_NO_REQUESTS = "no_requests_executed"
_STOP_NO_PROGRESS = "round_made_no_progress"

_NULL_ALTERNATIVE = "null_alternative"
_EVOLUTION_SOURCE = "evolution.competing_hypotheses"
_LOOP_SOURCE = "research_loop._hypotheses_compete"


class CampaignRounds:
    """The adaptive round scheduler of one campaign (UM-DR-60).

    Built per campaign by ``AutonomousValidationIntelligence.run_campaign``
    around the campaign's own selector, chain ledger and ledger — it holds
    no ledger of its own and executes nothing by itself.
    """

    def __init__(self, avi: Any, *, application_model: Any = None) -> None:
        self.avi = avi
        self.application_model = application_model
        self.target_url = ""
        self.max_decisions = 0

    # ------------------------------------------------------------------
    # The schedule
    # ------------------------------------------------------------------

    def run(self, *, target_url: str, hypotheses: list[dict[str, Any]],
            max_decisions: int) -> str:
        """Schedule the whole campaign; returns the named stop reason."""
        self.target_url = target_url
        self.max_decisions = max_decisions
        avi = self.avi
        pool: list[dict[str, Any]] = list(hypotheses)
        self._plan_competing(pool)
        stop_reason = _STOP_MAX_DECISIONS
        while len(avi.decisions) < max_decisions:
            record = self._round(target_url, pool)
            if record.get("stop_reason"):
                stop_reason = record["stop_reason"]
                break
        return stop_reason

    def _round(self, target_url: str, pool: list[dict[str, Any]]) -> dict[str, Any]:
        """One round: rank the pool, choose what runs, run it, record it."""
        avi = self.avi
        ranking = avi.selector.rank(pool, plan_prefix=avi.campaign_id)
        by_id = ranking["by_id"]
        artifact = ranking["record"]
        # UM-DR-66 (2026-12-18, the umdr60 residual 3): the round
        # REGISTERS its candidates in the research loop BEFORE any
        # decision runs, so the loop's own step — stage 1 of every
        # decision, advisory only — ranks the campaign's real plans and
        # its loop-level orders (legacy_order/adaptive_order) are
        # POPULATED on the live campaign instead of empty. The
        # candidate_id is the plan id (the loop's vocabulary), the
        # signature the plan's experiment_sig and the cell its coverage
        # cell, so the loop's repeat guard and clean-negative rule read
        # the same design language the campaign's own selector reads.
        # Re-registration of an id the loop already carries is idempotent
        # (the dict write overwrites the same key); an orchestrator
        # without a research loop is left untouched (the decision's
        # stage-1 fallback stays as it was).
        research_loop = getattr(avi.orch, "research_loop", None)
        if research_loop is not None and hasattr(
                research_loop, "register_candidate"):
            for pid in artifact["legacy_order"]:
                plan = by_id[pid][0]
                hypothesis = by_id[pid][1]
                try:
                    research_loop.register_candidate(
                        pid, [str(hypothesis.get("id", pid))],
                        plan["experiment_sig"],
                        coverage_cell=plan["coverage_cell"],
                        distinct_actor=bool(hypothesis.get("principal_id")),
                        distinct_parameter=bool(hypothesis.get("parameter")),
                        independent_negative_control=True,
                        addresses_open_question=False)
                except (AttributeError, KeyError, TypeError, ValueError):
                    # a candidate that cannot register is skipped by
                    # name — the round itself never fails on the loop
                    continue
        bare = {pid: by_id[pid][0]["hypothesis_id"] for pid in by_id}
        record: dict[str, Any] = {
            "round": len(avi.campaign_rounds) + 1,
            "rounds_version": ROUNDS_VERSION,
            "kind": None,
            "legacy_order": [bare[pid] for pid in artifact["legacy_order"]],
            "adaptive_order": [bare[pid] for pid in artifact["adaptive_order"]],
            "excluded": [dict(item) for item in artifact["excluded"]],
            "batches": None,
            "executed_batch": None,
            "request_phase": None,
            "request_phase_reason": None,
            "not_executed": None,
            "decisions": [],
            "refused": [],
            "prefetch_failed": [],
            "ledger_records": len(avi.campaign_ledger.records),
        }
        decisions_before = len(avi.decisions)
        eligible = list(artifact["adaptive_order"])
        if not eligible:
            self._nothing_eligible(target_url, pool, record)
        else:
            lead = eligible[0]
            if by_id[lead][0]["chain_id"] is not None:
                self._chain_round(target_url, pool, ranking, record, lead, bare)
            else:
                self._plain_round(target_url, pool, ranking, record, bare)
        record["ledger_records"] = len(avi.campaign_ledger.records)
        # the round's trace record is appended AFTER its decisions — the
        # campaign's first trace record is always the first decision's
        # own research-loop step
        if len(avi.decisions) > decisions_before or avi.decisions:
            avi.trace.record(
                stage=ROUND_TRACE_STAGE, component="CampaignRounds",
                proof={"round": record["round"], "kind": record["kind"],
                       "request_phase": record["request_phase"],
                       "executed_batch": record["executed_batch"],
                       "decisions": list(record["decisions"]),
                       "not_executed": len(record["not_executed"] or []),
                       "excluded": len(record["excluded"])})
        avi.campaign_rounds.append(record)
        return record

    def _nothing_eligible(self, target_url: str, pool: list[dict[str, Any]],
                          record: dict[str, Any]) -> None:
        """No plan is eligible. An empty pool simply ends the campaign; a
        non-empty pool whose every plan the ledger barred ends it with a
        NAMED stopped decision, so the report shows candidates remained."""
        avi = self.avi
        record["kind"] = "none_eligible"
        if not pool:
            record["stop_reason"] = _STOP_POOL_EMPTY
            return
        marker = avi._run_one_decision(
            target_url=target_url, hypotheses=pool,
            decision_number=len(avi.decisions) + 1)
        avi.decisions.append(marker)
        record["decisions"].append(marker["decision"])
        record["stop_reason"] = marker.get("reason") or _STOP_NONE_ELIGIBLE

    # ------------------------------------------------------------------
    # Plain plans: single, or an independent parallel batch
    # ------------------------------------------------------------------

    def _plain_round(self, target_url: str, pool: list[dict[str, Any]],
                     ranking: dict[str, Any], record: dict[str, Any],
                     bare: dict[str, str]) -> None:
        avi = self.avi
        by_id = ranking["by_id"]
        artifact = ranking["record"]
        # a chain leads its OWN round; the other chains of this round wait
        # for it (named), and the plain plans are partitioned
        waiting_chains = [pid for pid in artifact["adaptive_order"]
                          if by_id[pid][0]["chain_id"] is not None]
        plain = [pid for pid in artifact["adaptive_order"]
                 if by_id[pid][0]["chain_id"] is None]
        batches = partition_safe_parallel([by_id[pid][0] for pid in plain])
        batch_ids = [[by_id[p["plan_id"]][0]["hypothesis_id"] for p in batch]
                     for batch in batches]
        record["batches"] = batch_ids
        budget = self.max_decisions - len(avi.decisions)
        executed_batch = batches[0][:min(MAX_ROUND_PLANS, budget)]
        executed = [p["plan_id"] for p in executed_batch]
        record["executed_batch"] = [by_id[pid][0]["hypothesis_id"] for pid in executed]
        record["kind"] = "single" if len(executed) == 1 else "parallel_batch"
        concurrent, reason = self._request_phase(executed_batch)
        record["request_phase"] = "concurrent" if concurrent else "sequential"
        record["request_phase_reason"] = reason
        triples: dict[str, dict[str, Any]] = {}
        errors: dict[str, str] = {}
        if concurrent and len(executed) > 1:
            triples, errors = self._prefetch(target_url, executed_batch, by_id)
        for pid in executed:
            plan, hypothesis = by_id[pid]
            if pid in errors:
                # the request phase could not produce the triple: the plan
                # leaves the pool and nothing is adjudicated for it
                record["prefetch_failed"].append(
                    {"plan_id": bare[pid], "reason": errors[pid]})
                self._leave_pool(pool, hypothesis)
                continue
            selection = avi.selector.selection_for(
                hypothesis, plan_id=pid, preselected_by=(
                    "parallel_batch" if concurrent else "adaptive_order"))
            if not selection.get("selected"):
                record["refused"].append(
                    {"plan_id": bare[pid],
                     "reason": selection.get("reason") or "not_eligible"})
                self._leave_pool(pool, hypothesis)
                continue
            decision = self._decide(
                target_url=target_url, pool=pool, hypothesis=hypothesis,
                selection=selection, raw_triple=triples.get(pid),
                plan_id=pid, coverage_cell=plan["coverage_cell"])
            record["decisions"].append(decision["decision"])
        # the round record names plans by their bare hypothesis id (the
        # legacy/adaptive orders' vocabulary); the executed plans are not
        # repeated in the left-out list
        executed_bare = {bare[pid] for pid in executed}
        record["not_executed"] = [
            item for item in self._not_executed(
                [by_id[pid][0] for pid in plain], batches, executed, name_of=bare)
            if item["plan_id"] not in executed_bare]
        record["not_executed"].extend(
            {"plan_id": bare[pid], "reason": "deferred_chain_round"}
            for pid in waiting_chains)
        if not record["decisions"] and pool:
            # every plan of the batch failed its request phase or was
            # refused: nothing ran, and the campaign says so instead of
            # looping over a pool it cannot execute
            record["stop_reason"] = _STOP_NO_REQUESTS
        elif not record["decisions"]:
            record["stop_reason"] = _STOP_NO_PROGRESS

    def _request_phase(self, batch: list[dict[str, Any]]) -> tuple[bool, str]:
        """May this batch's REQUEST phase run concurrently, and why.

        Only an independent batch whose every plan uses the explicit-spec
        stateless port may overlap: the legacy bounded port is not
        re-entrant, and the M4 principal families bind a vault principal
        per request and stay serial by name.
        """
        if len(batch) <= 1:
            return False, "single_plan"
        if not all(plan.get("explicit_specs") for plan in batch):
            return False, "legacy_bounded_port_is_serial"
        if any(plan["family"] in _M4_PRINCIPAL_FAMILIES for plan in batch):
            return False, "m4_principal_family_is_serial"
        return True, "independent_sessions_distinct_principals"

    def _prefetch(self, target_url: str, batch: list[dict[str, Any]],
                  by_id: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
        """The concurrent REQUEST phase of an independent batch.

        Each plan's triple is fetched by the campaign's own
        ``_execute_real_triple`` in a worker running under a COPY of the
        campaign's context (the engagement boundaries travel with the
        work — a bare worker thread would start with an empty context).
        Every request still crosses ToolBoundary + ScopeLaw. The triples
        are returned raw: the adjudication runs on the campaign thread.
        """
        contexts = [contextvars.copy_context() for _ in batch]
        triples: dict[str, dict[str, Any]] = {}
        errors: dict[str, str] = {}
        workers = min(MAX_PARALLEL_WORKERS, len(batch))

        def _fetch(plan: dict[str, Any], hypothesis: dict[str, Any],
                   context: contextvars.Context) -> tuple[str, Any]:
            return plan["plan_id"], context.run(
                self.avi._execute_real_triple,
                target_url=target_url, hypothesis=hypothesis,
                vuln_class=plan["family"])

        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [
                executor.submit(_fetch, plan, by_id[plan["plan_id"]][1], context)
                for plan, context in zip(batch, contexts, strict=True)]
            for future in futures:
                try:
                    plan_id, triple = future.result()
                    triples[plan_id] = triple
                except (AttributeError, KeyError, RuntimeError, TypeError, ValueError):
                    pass
        # a failed fetch is named per plan below (the future carries no id
        # once it has raised), so re-walk the batch in order
        for plan in batch:
            pid = plan["plan_id"]
            if pid not in triples:
                errors[pid] = "request_phase_failed"
        return triples, errors

    @staticmethod
    def _not_executed(plans: list[dict[str, Any]],
                      batches: list[list[dict[str, Any]]],
                      executed: list[str],
                      name_of: dict[str, str] | None = None) -> list[dict[str, Any]]:
        """The named reason every non-executed plan did not run in this
        round — derived from the SAME partition the execution used.

        Order of the naming (fail-closed): a plan whose own session is
        unknown is serial, by name; a plan sharing a session with an
        EXECUTED plan is named after it; anything else sits in a batch
        this round did not reach. ``name_of`` maps a campaign plan id to
        the name the round record shows for it (its bare hypothesis id).
        """
        names = name_of or {}
        executed_set = set(executed)
        session_of_executed: dict[Any, str] = {}
        for plan in plans:
            if plan["plan_id"] in executed_set:
                session_of_executed.setdefault(
                    plan.get("session_id"), names.get(plan["plan_id"], plan["plan_id"]))
        batch_index = {
            plan["plan_id"]: index
            for index, batch in enumerate(batches) for plan in batch}
        left_out: list[dict[str, Any]] = []
        for plan in plans:
            pid = plan["plan_id"]
            if pid in executed_set:
                continue
            session = plan.get("session_id")
            if session is None:
                reason = "session_unknown"
            elif session in session_of_executed:
                reason = f"shared_session_with:{session_of_executed[session]}"
            else:
                reason = f"deferred_batch:{batch_index.get(pid, len(batches))}"
            left_out.append({"plan_id": names.get(pid, pid), "reason": reason})
        return left_out

    # ------------------------------------------------------------------
    # A composite chain round
    # ------------------------------------------------------------------

    def _chain_round(self, target_url: str, pool: list[dict[str, Any]],
                     ranking: dict[str, Any], record: dict[str, Any],
                     lead: str, bare: dict[str, str]) -> None:
        avi = self.avi
        plan, hypothesis = ranking["by_id"][lead]
        spec, _cause = avi.selector.chain_spec(hypothesis)
        chain_plan_id = lead
        chain: dict[str, Any] = {
            "chain_id": spec.chain_id,
            "chain_kind": spec.kind,
            "plans": [],
            "steps": [],
            "composite_status": None,
            "first_failure": None,
            "halt_reason": None,
            "decisions": [],
            "campaign_id": avi.campaign_id,
            "hypothesis_id": plan["hypothesis_id"],
            "plan_id": chain_plan_id,
            "contract": {"step_count": len(spec.steps), "advisory_only": True,
                         "engine": "composite_chain/1.0.0"},
        }
        outcomes: dict[int, StepOutcome] = {}
        while True:
            conditions = ExecutionConditions(
                target_url=target_url,
                authorization_state=self._authorization_state(target_url),
                risk_budget_remaining=self.max_decisions - len(avi.decisions))
            execution_plan = plan_chain_execution(spec, conditions, list(outcomes.values()))
            chain["plans"].append({
                "next_step_index": execution_plan.next_step_index,
                "decision": execution_plan.decision,
                "stop_cause": execution_plan.stop_cause,
                "risk_budget_remaining": conditions.risk_budget_remaining,
                "authorization_state": conditions.authorization_state,
            })
            if execution_plan.stopped:
                cause = execution_plan.stop_cause
                chain["halt_reason"] = None if cause == "chain_complete" else cause
                break
            index = execution_plan.next_step_index
            step = spec.steps[index]
            step_record = self._run_step(
                target_url=target_url, pool=pool, spec=spec, step=step,
                chain_hypothesis=hypothesis, chain_plan_id=chain_plan_id)
            chain["steps"].append(step_record)
            outcomes[index] = StepOutcome(
                step_index=index, status=step_record["status"],
                causal_guard_verdict=step_record["causal_guard_verdict"],
                failure_cause=step_record["failure_cause"],
                evidence_refs=tuple(step_record["evidence_refs"]),
                requests=int(step_record["requests_sent"] or 0),
                resolution=step_record["resolution"],
                outcome_class=step_record["outcome_class"],
                principal_id=step.principal,
                session_id=spec.identity_matrix.get(step.principal))
            if step_record["decision"] is not None:
                chain["decisions"].append(step_record["decision"])
                record["decisions"].append(step_record["decision"])
        for step in spec.steps:  # the steps the planner never opened
            if step.step_index not in outcomes:
                # EVERY unopened step is recorded not_reached with the
                # planner's own stop cause: the chain names the first
                # unconfirmed step AND its cause (budget, scope, authority
                # or a refuted prerequisite), the rest stay not_reached —
                # and each of them has its own step record
                cause = chain["halt_reason"]
                outcomes[step.step_index] = StepOutcome(
                    step_index=step.step_index, status="not_reached",
                    failure_cause=cause)
                chain["steps"].append(self._step_record(
                    spec, step, status="not_reached", decision=None,
                    guard=None, cause=cause, blocking_cause=None,
                    plan_id=None))
        chain["steps"].sort(key=lambda item: item["step_index"])
        verdict = avi.chain_ledger.adjudicate(spec, [outcomes[s.step_index] for s in spec.steps],
                                              plan_id=chain_plan_id)
        avi.chain_ledger.record_composite(
            spec, verdict, plan_id=chain_plan_id,
            attempted=any(item["decision"] is not None for item in chain["steps"]))
        chain["composite_status"] = verdict.composite_status
        chain["first_failure"] = verdict.first_failure
        avi.trace.record(
            stage=CHAIN_TRACE_STAGE, component="CompositeChainLedger",
            proof={"chain_id": spec.chain_id, "chain_kind": spec.kind,
                   "composite_status": verdict.composite_status,
                   "first_failure": verdict.first_failure,
                   "halt_reason": chain["halt_reason"],
                   "steps": [{"step_index": item["step_index"], "status": item["status"],
                              "causal_guard_verdict": item["causal_guard_verdict"]}
                             for item in chain["steps"]],
                   "decisions": list(chain["decisions"]),
                   "ledger": "ResearchControlLoop.experiment_ledger"})
        avi.composite_chains.append(chain)
        record["kind"] = "composite_chain"
        record["executed_batch"] = [bare[lead]]
        record["request_phase"] = "sequential"
        record["request_phase_reason"] = "chain_steps_depend_on_their_predecessor"
        record["chain_id"] = spec.chain_id
        record["composite_status"] = verdict.composite_status
        record["halt_reason"] = chain["halt_reason"]
        self._leave_pool(pool, hypothesis)
        record["not_executed"] = [
            {"plan_id": bare[pid], "reason": "deferred_chain_round"}
            for pid in ranking["record"]["adaptive_order"] if pid != lead]

    def _authorization_state(self, target_url: str) -> str:
        """The LIVE authority's answer for the campaign target (the same
        ScopeLaw + ToolBoundary the requests cross). Unknown is lost."""
        try:
            decision = self.avi.orch.authorize_execution(
                tool_name="httpx_bounded", target_url=target_url, arguments=())
        except (AttributeError, RuntimeError, TypeError, ValueError):
            return "lost"
        return "authorized" if bool(getattr(decision, "in_scope", False)) else "lost"

    def _step_hypothesis(self, spec: Any, step: Any,
                         chain_hypothesis: dict[str, Any]) -> dict[str, Any]:
        """The chain step as an ORDINARY hypothesis of the official path:
        the registry class the chain kind validates under, and the step's
        own executable binding as its explicit request specs."""
        candidate = step.request_spec("candidate") or {}
        # UM-DR-65: the step hypothesis carries the chain's DECLARED
        # header vocabulary (session_header + bypass_signal_headers) so
        # the plain-spec header bound admits exactly what the chain
        # declared — the same names the UM-DR-64 contract bound governs.
        vocabulary: dict[str, Any] = {}
        if getattr(spec, "session_header", None):
            vocabulary["session_header"] = spec.session_header
        if getattr(spec, "bypass_signal_headers", None):
            vocabulary["bypass_signal_headers"] = list(
                spec.bypass_signal_headers)
        return {
            "id": f"{chain_hypothesis.get('id')}#step{step.step_index}",
            "vulnerability_class": chain_vuln_class(spec.kind),
            "path": str(urlsplit(str(candidate.get("path", "/"))).path or "/"),
            "api_type": "rest",
            "information_value": chain_hypothesis.get("information_value", 0.5),
            "statement": step.discriminating_experiment,
            "session_id": spec.identity_matrix.get(step.principal),
            "principal_id": step.principal,
            "header_vocabulary": vocabulary,
            "requests": {role: step.request_spec(role) for role in ROLES},
        }

    @staticmethod
    def _step_binding(spec: Any, step: Any) -> tuple[dict[str, Any], str | None]:
        """The step's recorded binding and, when it cannot be dispatched,
        the exact cause. Nothing is synthesized in place of a missing or
        contradictory binding."""
        binding = {
            "endpoint": step.action,
            "actor": step.principal,
            "role": list(step.permissions),
            "resources": list(step.resource_dependencies),
            "preconditions": list(step.preconditions),
            "scope": spec.target_url,
            "session_requirement": spec.identity_matrix.get(step.principal),
        }
        if step.request_specs is None:
            return binding, "step_request_specs_missing"
        candidate = step.request_spec("candidate") or {}
        endpoint = str(urlsplit(str(candidate.get("path", "/"))).path or "/")
        declared = str(urlsplit(step.action).path or "/")
        if endpoint != declared:
            return binding, "step_endpoint_binding_mismatch"
        alias = candidate.get("principal_alias")
        if alias is not None and str(alias) != step.principal:
            return binding, "step_principal_binding_mismatch"
        return binding, None

    def _run_step(self, *, target_url: str, pool: list[dict[str, Any]],
                  spec: Any, step: Any, chain_hypothesis: dict[str, Any],
                  chain_plan_id: str) -> dict[str, Any]:
        """Open ONE chain step: check its binding, run it as an ordinary
        11-stage decision under the step's own plan id and cell."""
        avi = self.avi
        binding, blocking_cause = self._step_binding(spec, step)
        step_plan_id = f"{chain_plan_id}#step{step.step_index}"
        if blocking_cause is not None:
            # no request, no decision: the step is recorded blocked
            return self._step_record(
                spec, step, status="blocked", decision=None, guard=None,
                cause=blocking_cause, blocking_cause=blocking_cause,
                plan_id=step_plan_id)
        step_hypothesis = self._step_hypothesis(spec, step, chain_hypothesis)
        selection = avi.selector.selection_for(
            step_hypothesis, plan_id=step_plan_id,
            preselected_by=f"composite_chain:{spec.chain_id}")
        if not selection.get("selected"):
            cause = f"step_plan_not_eligible:{selection.get('reason')}"
            return self._step_record(
                spec, step, status="blocked", decision=None, guard=None,
                cause=cause, blocking_cause=cause, plan_id=step_plan_id)
        decision = self._decide(
            target_url=target_url, pool=pool, hypothesis=step_hypothesis,
            selection=selection, plan_id=step_plan_id,
            coverage_cell=f"chain:{spec.chain_id}:step:{step.step_index}",
            chain_step={"chain_id": spec.chain_id, "step_index": step.step_index,
                        "kind": step.kind, "principal": step.principal})
        status, cause = self._step_status(decision)
        return self._step_record(
            spec, step, status=status, decision=decision["decision"],
            guard=decision.get("causal_guard_verdict"), cause=cause,
            blocking_cause="execution_blocked" if status == "blocked" else None,
            plan_id=step_plan_id, decision_data=decision)

    @staticmethod
    def _step_status(decision: dict[str, Any]) -> tuple[str, str | None]:
        """The honest status of an EXECUTED step from its own decision.

        A step is confirmed ONLY when the CausalGuard adjudication is
        CONFIRMED and the promotion pipeline promoted it — never by a
        label count. The validator's clean REFUTED means the control held
        (denied); anything that did not really execute is an execution
        failure (blocked by policy, or failed in transport); the rest is
        inconclusive, with the promotion gates that refused it named.
        """
        guard = decision.get("causal_guard_verdict")
        promotion = str((decision.get("promotion") or {}).get("decision") or "")
        if decision.get("execution_failed"):
            if decision.get("execution_blocked_by_policy"):
                return "blocked", f"execution_blocked:{decision.get('execution_failure_cause')}"
            return "failed", f"execution_failed:{decision.get('execution_failure_cause')}"
        if guard == "CONFIRMED" and promotion == "PROMOTED":
            return "confirmed", None
        if decision.get("validator_outcome") == "REFUTED":
            return "denied", "validator_refuted:the control held"
        gates = (decision.get("promotion") or {}).get("gates_failed") or []
        failed = ",".join(map(str, gates)) or "none"
        return "inconclusive", f"promotion_{promotion or 'none'}:{failed}"

    def _step_record(self, spec: Any, step: Any, *, status: str,
                     decision: int | None, guard: str | None, cause: str | None,
                     blocking_cause: str | None, plan_id: str | None,
                     decision_data: dict[str, Any] | None = None) -> dict[str, Any]:
        """One step's record. ``failure_cause`` is the cause of EVERY status
        other than confirmed (the engine's own meaning of the field: the
        step and its cause, when not confirmed) — a step the promotion
        pipeline refused is recorded inconclusive WITH the refusal and its
        failed gates, never as a bare verdict next to "CONFIRMED"."""
        binding, _ = self._step_binding(spec, step)
        data = decision_data or {}
        return {
            "step_index": step.step_index,
            "kind": step.kind,
            "action": step.action,
            "principal": step.principal,
            "depends_on": list(step.depends_on),
            "decision": decision,
            "binding": binding,
            "status": status,
            "causal_guard_verdict": guard,
            "failure_cause": cause,
            "blocking_cause": blocking_cause,
            "validator_outcome": data.get("validator_outcome"),
            "promotion": (data.get("promotion") or {}).get("decision"),
            "proof_bundle_id": (data.get("proof_result") or {}).get("bundle_id"),
            "replay_verified": data.get("replay_verified"),
            "requests_sent": data.get("requests_sent", 0),
            "plan_id": plan_id,
            "evidence_refs": list((data.get("ledger_record") or {}).get("evidence_refs") or ()),
            "resolution": (data.get("ledger_record") or {}).get("resolution"),
            "outcome_class": (data.get("ledger_record") or {}).get("outcome_class"),
        }

    # ------------------------------------------------------------------
    # One decision, whatever kind of round opened it
    # ------------------------------------------------------------------

    def _decide(self, *, target_url: str, pool: list[dict[str, Any]],
                hypothesis: dict[str, Any], selection: dict[str, Any],
                plan_id: str, coverage_cell: str,
                raw_triple: dict[str, Any] | None = None,
                chain_step: dict[str, Any] | None = None) -> dict[str, Any]:
        """Run the 11-stage decision for a plan the round chose, then take
        the plan out of the pool. The competing pair the ledger planned
        for this plan rides with the decision into its ledger record."""
        avi = self.avi
        discriminates = avi.campaign_ledger.discriminates_for(plan_id)
        decision = avi._run_one_decision(
            target_url=target_url, hypotheses=pool,
            decision_number=len(avi.decisions) + 1,
            selection=selection, raw_triple=raw_triple,
            plan_id=plan_id, coverage_cell=coverage_cell,
            discriminates=discriminates, chain_step=chain_step,
            hypothesis=hypothesis)
        avi.decisions.append(decision)
        # a chain step is not a member of the pool; the chain hypothesis
        # itself leaves the pool when its round ends
        if chain_step is None:
            self._leave_pool(pool, hypothesis)
        return decision

    @staticmethod
    def _leave_pool(pool: list[dict[str, Any]], hypothesis: dict[str, Any]) -> None:
        """A plan that ran, was refused or failed its request phase leaves
        the campaign's pool for good (its ledger record governs any
        later re-selection)."""
        for index, item in enumerate(pool):
            if item is hypothesis:
                pool.pop(index)
                break

    # ------------------------------------------------------------------
    # Competing hypotheses (WP-6)
    # ------------------------------------------------------------------

    def _plan_competing(self, pool: list[dict[str, Any]]) -> None:
        """Plan ONE alternative for every high-priority hypothesis of the
        pool and record the discriminating experiment in the ONE ledger.

        The ladder, top rung first: the EXISTING
        ``evolution.competing_hypotheses`` (only when the caller supplied
        the engagement's application model), the research loop's own
        competing predicate over the campaign's own set, and — always —
        the null alternative (the behaviour is the target's intended,
        authorized behaviour). Every rung considered is recorded with its
        source; a rung that yields nothing records its cause.
        """
        avi = self.avi
        ranking = avi.selector.rank(pool, plan_prefix=avi.campaign_id)
        by_id = ranking["by_id"]
        in_set = self._in_set_competitors(pool)
        for pid in ranking["record"]["legacy_order"][:MAX_COMPETING_PLANS]:
            plan, hypothesis = by_id[pid]
            hid = plan["hypothesis_id"]
            considered: list[dict[str, Any]] = []
            alternative: dict[str, Any] | None = None
            model_alternatives, model_cause = self._model_competitors(
                hypothesis, self.target_url, self.application_model)
            if model_alternatives:
                alternative = dict(model_alternatives[0], source=_EVOLUTION_SOURCE)
                considered.append({"source": _EVOLUTION_SOURCE,
                                   "basis": alternative["basis"],
                                   "hypothesis_id": alternative["hypothesis_id"]})
            else:
                considered.append({"source": _EVOLUTION_SOURCE,
                                   "basis": model_cause, "hypothesis_id": None})
            if alternative is None:
                mates = in_set.get(hid) or []
                if mates:
                    alternative = {
                        "hypothesis_id": mates[0],
                        "basis": f"in_set_competing_statement:{mates[0]}",
                        "statement": str(next(
                            (h.get("statement") for h in pool
                             if str(h.get("id")) == mates[0]), "") or ""),
                        "source": _LOOP_SOURCE,
                    }
                considered.append({
                    "source": _LOOP_SOURCE,
                    "basis": (alternative["basis"] if alternative
                              else "no_in_set_competitor"),
                    "hypothesis_id": alternative["hypothesis_id"] if alternative else None})
            # the null alternative is ALWAYS considered — the ladder's floor
            null_id = f"{hid}::{_NULL_ALTERNATIVE}"
            considered.append({"source": _NULL_ALTERNATIVE, "basis": _NULL_ALTERNATIVE,
                               "hypothesis_id": null_id})
            if alternative is None:
                alternative = {
                    "hypothesis_id": null_id, "basis": _NULL_ALTERNATIVE,
                    "source": _NULL_ALTERNATIVE,
                    "statement": ("the observed behaviour is the target's "
                                  "intended, authorized behaviour"),
                }
            control_role = ("baseline" if plan["family"] in _M4_PRINCIPAL_FAMILIES
                            else "negative_control")
            experiment = {
                "plan_id": pid,
                "discriminates": [hid, alternative["hypothesis_id"]],
                "control_role": control_role,
                "basis": (f"the plan's own differential triple: the {control_role} "
                          "is the role the alternative predicts will not differ "
                          "from the candidate"),
            }
            avi.campaign_ledger.plan_discrimination({
                "plan_id": pid, "discriminates": experiment["discriminates"],
                "control_role": control_role, "basis": experiment["basis"],
                "alternative_basis": alternative["basis"]})
            avi.competing_hypotheses.append({
                "hypothesis_id": hid,
                "vulnerability_class": plan["family"],
                "alternative": {key: alternative[key] for key in
                                ("hypothesis_id", "basis", "statement", "source")},
                "alternatives_considered": considered,
                "discriminating_experiment": experiment,
            })

    @staticmethod
    def _in_set_competitors(hypotheses: list[dict[str, Any]]) -> dict[str, list[str]]:
        """Competing pairs inside the campaign's own set, marked by the
        REAL research-loop predicate (``_identify_competing_hypotheses``
        / ``_hypotheses_compete``) — not a copy of it. Only hypotheses
        that have a competitor appear as keys."""
        from webpent.llm_researcher.interface import Hypothesis as LoopHypothesis
        from webpent.llm_researcher.research_loop import ResearchLoop as LoopResearchLoop

        loop = LoopResearchLoop(None, None)
        wrapped = [LoopHypothesis(hypothesis_id=str(h.get("id", "")),
                                  description=str(h.get("statement") or ""))
                   for h in hypotheses]
        loop._identify_competing_hypotheses(wrapped)
        pairs: dict[str, list[str]] = {}
        for index, first in enumerate(wrapped):
            for second in wrapped[index + 1:]:
                if loop._hypotheses_compete(first, second):
                    pairs.setdefault(first.hypothesis_id, []).append(second.hypothesis_id)
                    pairs.setdefault(second.hypothesis_id, []).append(first.hypothesis_id)
        return pairs

    def _model_competitors(self, hypothesis: dict[str, Any], target_url: str,
                           model: Any) -> tuple[list[dict[str, Any]], str | None]:
        """Alternatives from the EXISTING ``evolution.competing_hypotheses``
        (SKG-grounded). Returns the alternatives, or the NAMED cause none
        was produced — a competitor is never fabricated."""
        if model is None:
            return [], "no_application_model"
        from webpent.production.hypothesis_adapter import canonical_hypothesis
        from webpent.researcher import evolution

        statement = str(hypothesis.get("statement") or "")
        vuln_class = str(hypothesis.get("vulnerability_class", "")).lower()
        resource = next(
            (entity for entity in getattr(model, "entities", {}).values()
             if str(entity.kind) == "resource"
             and str(entity.label).removeprefix("resource:") in statement),
            None)
        if resource is None:
            return [], "hypothesis_not_modelable:resource not found"
        try:
            evolved = evolution.competing_hypotheses(canonical_hypothesis(
                id=str(hypothesis.get("id", "")),
                statement=statement,
                vuln_class=vuln_class or "unknown",
                origin="researcher_brain",
                origin_detail="UM-DR-60 campaign competing-hypothesis ladder",
                target_url=str(target_url or ""),
                expected_behavior="the alternative explains the observation "
                                  "without an authorization failure",
                negative_control="the claimed differential must disappear "
                                 "when the alternative path is blocked",
            ), model)
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            return [], f"evolution_refused:{type(exc).__name__}"
        if not evolved:
            return [], "model_has_no_alternative"
        return [
            {"hypothesis_id": str(item.id),
             "basis": "evolution:" + str(
                 (getattr(item, "evidence_contract", None) or {}).get("competitor_basis")),
             "statement": str(getattr(item, "statement", "") or "")}
            for item in evolved], None
