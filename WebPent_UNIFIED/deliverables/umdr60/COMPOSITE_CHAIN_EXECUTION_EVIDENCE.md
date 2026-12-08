# UM-DR-60 — Composite Chain Execution Evidence (measured record)

- Window: UM-DR-60 (branch `umdr60-window`, base `main` @ `d182d40` / v0.57.0).
- Source ref: `src/webpent/production/campaign_rounds.py` (`_chain_round`,
  `_step_binding`, `_run_step`, trace stage `composite_chain_adjudicated`),
  `src/webpent/researcher/composite_chain_engine.py` (`CompositeChainLedger`,
  `plan_chain_execution`, `chain_spec_from_dict`),
  `src/webpent/production/autonomous_validation_v1.py` (`chain_spec`),
  `src/webpent/production/advisory_registration.py` (canonical form),
  `src/webpent/graph/builder.py` (the campaign node).
- Tested head: `bf67cdd` (2026-12-08) — WORK IN PROGRESS, not published.
- Evidence ref: `deliverables/umdr60/EVIDENCE/contract_suites.junit.xml`.
- Environment: as in `ADAPTIVE_SCHEDULER_E2E.md` (loopback labs, no external
  target, no LLM calls). Date: 2026-12-08.

## WP-4: the existing campaign path, no second execution path

A chain plan is scheduled by the same round scheduler as plain plans: it is
left out of a plain round with the reason `deferred_chain_round` and runs in a
round of kind `composite_chain`. Its steps share the campaign's ONE ledger
(`test_chain_steps_share_the_campaign_ledger`). No new graph, framework or
execution path was introduced; the compiled LangGraph graph is streamed as is
by `test_a_chain_contract_executes_through_the_compiled_graph`.

## WP-5: the per-chain contract

| Contract clause | Named test (green on the tested head) |
| --- | --- |
| planned, executed and adjudicated per step | `test_chain_planned_executed_adjudicated_per_step` |
| step binding checked at dispatch | `test_step_binding_checked_at_dispatch` |
| halt `authorization_lost` | `test_halt_authorization_lost` |
| halt `scope_changed` | `test_halt_scope_changed` |
| halt `risk_exceeded` | `test_halt_risk_exceeded` |
| halt `prerequisite_refuted` | `test_halt_prerequisite_refuted` |
| only a validated contract survives the canonical form | `test_validated_chain_contract_survives_the_canonical_form` |
| a declared chain that fails the contract is rejected by name | `test_a_declared_chain_that_fails_the_contract_is_rejected_by_name` (`forward_dag`, `missing_nine_field`, `foreign_engine`, `blank_step_principal`, `not_a_chain_at_all`) |
| plain hypotheses' whitelist unchanged | `test_the_whitelist_is_unchanged_for_plain_hypotheses` |

The canonical form carries a chain only as the engine's rebuilt export: the
declared contract is re-validated by `chain_spec_from_dict` and replaced by
`to_dict()`; a failing declaration is rejected with
`invalid_composite_chain_contract:<cause>`.

## The compiled-graph lane

With the R6 flag permitted in the lab, a chain contract (`w2_chain_lab`) runs
through the real graph: the campaign result names the SKG model as attached,
the first round is of kind `composite_chain`, and the evolution rung of the
competing-hypothesis record carries a basis other than
`no_application_model`. With the flag off the campaign is skipped with
`multi_principal_execution_flag_gated` and no execution is approved
(`test_a_chain_never_bypasses_the_multi_principal_gate`).

## Open items (NOT measured or NOT done on this head)

- Why the lab chain's second step receives promotion REJECTED although its
  guard step was CONFIRMED (the `gates_failed` cause) is not measured here.
- "No promotion by label count" has no separate named test in this head.
- The replay JSON of the first (lost) run under `EVIDENCE/` describes an older
  tree and was not regenerated.
- Threat-model review and adversarial regression for the touched trust
  boundaries (chain contracts carry request headers; the canonical-form carry;
  the R6 gate; context propagation in the concurrent request phase) are not
  written.
