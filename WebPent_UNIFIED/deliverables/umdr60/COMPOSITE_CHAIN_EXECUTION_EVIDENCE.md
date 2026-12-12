# UM-DR-60 — Composite Chain Execution Evidence (measured record)

This record measures whether a declared composite chain runs, halts and is adjudicated through the EXISTING campaign path — one ledger, `run_bounded_experiment`, CausalGuard — with no new graph, framework or second execution path. Rendered by `scripts/umdr60_render_documents.py` at head `fd9d214`; every number comes from `COMPOSITE_CHAIN_REPLAY.json`, `R6_GATE_AT_THE_SELECTION.json` and the junit record.

## Provenance

| field | value |
| --- | --- |
| Window | UM-DR-60 — the research-autonomy wiring window (`UMDR60_PROMPT.md`, sha256 b0b2aa0abf25ebe4) |
| Source reference | `ElgendyMan/WebPent-Unified`, branch `umdr60-window` over `main` @ `d182d40c1a90d7dc311103b2b06687c9cee44288` (the v0.57.0 publication record); the window's commits: `265835a`, `4685056`, `f8f22de`, `811f3ca`, `1d139a7`, `2a4ff3d`, `fc1ee64`, `8058fee`, `eacd3d5`, `d3d9f05`, `a71e0a4`, `ba9171d`, `719e8e9`, `2775daf`, `831065b`, `8c124b2`, `d75a5d6`, `eeda221`, `c1c89b7`, `a3e38d2`, `5bcf1bb`, `f7e8b75`, `2bfa434`, `9de730b`, `f24905d`, `50bd180`, `2a1033c`, `220577b`, `f181509`, `21b8de6`, `42b4571`, `fd9d214` |
| Tested head | `c1c89b7b1b3ea83604e6a89489763ea57d9d91e0` — the code bytes the contract suites and the raw evidence set were regenerated on; the full suite ran on `21b8de67d3440957abe84be6bd1ecdeb9d7203c3` — `src/` equals the code tip `c1c89b7` except the declared `__version__` line of `src/webpent/__init__.py` (`0.57.0` -> `0.58.0`, measured); 43 files differ from the tip in all (24 under deliverables/, 4 under scripts/, 1 under src/, 7 under tests/, 7 in the project root) |
| Evidence reference | `deliverables/umdr60/EVIDENCE/COMPOSITE_CHAIN_REPLAY.json`, `deliverables/umdr60/EVIDENCE/EVIDENCE_CHANGES_SELECTION_LIVE.json`, `deliverables/umdr60/EVIDENCE/IDENTITY_CONFLICT_NEVER_PARALLEL.json`, `deliverables/umdr60/EVIDENCE/LEGACY_VS_ADAPTIVE_SELECTION.json`, `deliverables/umdr60/EVIDENCE/LIVE_CAMPAIGN_TRACE.json`, `deliverables/umdr60/EVIDENCE/R6_GATE_AT_THE_SELECTION.json`, `deliverables/umdr60/EVIDENCE/contract_suites.junit.xml` |
| Environment | Python 3.12.16; Linux-5.10.134-013.15.kangaroo.al8.x86_64-x86_64-with-glibc2.41; package version 0.58.0 at the tested head; pytest serial (no xdist); loopback lab targets only (127.0.0.1, ephemeral ports); no external target, no credentials, no LLM calls |
| Tools | the production AVI decision path (CausalGuard, the ProofBundle seal, the ReplayVerifier); `select_adaptive` / `partition_safe_parallel` / `ExperimentLedger` (`researcher/adaptive_engine.py`); `plan_chain_execution` / `CompositeChainLedger` (`researcher/composite_chain_engine.py`); generator scripts (sha256, first 16): `umdr60_measure.py` `c87605e21241e98c`, `umdr60_evidence.py` `e3a3fbe03c167fca`, `umdr60_r6_evidence.py` `1b2913ed089d635a`, `umdr60_tmr_diag.py` `ef0e12149434e001`, `umdr60_render_documents.py` `d64fb3d92920dbbb` |
| Budget | 39.2 s for the 65 contract tests; 9 loopback requests in the plain campaign (3 decisions); 6 requests in the confirmed chain campaign; 6 fresh labs |
| Date | 2026-12-12T06:46:23+00:00 (this render) |
| Purpose | UM-DR-60 — Composite Chain Execution Evidence (measured record) |

## 1. What governs the official path (production file and line)

| law | production line | what happens there |
| --- | --- | --- |
| WP-4 the chain ledger | `src/webpent/production/autonomous_validation_v1.py:1304` | `CompositeChainLedger` bound to the ONE campaign ledger |
| WP-4 the planner | `src/webpent/production/campaign_rounds.py:398` | `plan_chain_execution` is consulted before EVERY step |
| WP-4 the adjudication | `src/webpent/production/campaign_rounds.py:445` | the composite verdict and its record ride the existing campaign path |
| WP-4 the execution | `src/webpent/production/autonomous_validation_v1.py:1607` | every step is an ordinary decision through `run_bounded_experiment`; no second execution path |
| WP-5 the contract | `src/webpent/researcher/composite_chain_engine.py:204` | nine fields, a valid DAG (`depends_on`), per-step binding |
| WP-5 the binding | `src/webpent/production/campaign_rounds.py:505` | actor, role, resource, endpoint, precondition and scope checked at dispatch |
| WP-5 the unopened steps | `src/webpent/production/campaign_rounds.py:438` | every step the planner never opened is recorded `not_reached` with the planner's own stop cause, and has its own step record |
| WP-5 no label count | `src/webpent/researcher/composite_chain_engine.py:836` | `multi_step_chain_confirmed` only when every step is CONFIRMED by CausalGuard |
| WP-5 the route in | `src/webpent/production/advisory_registration.py:353` | a declared chain is re-validated by the engine's own constructor; an invalid one is rejected by name |

## 2. The contract

tests/test_umdr60_w2_rounds_and_chains.py::_chain_hypothesis — the suite's own declared contract (chain_id w2_chain_lab) on the suite's own _WorkflowLab; one fresh lab per run

## 3. Exit artifact (e) — a two-step chain reaching per-step adjudication and replay

The planner was consulted before every step (3 plan entries for 2 steps: before step 1: proceed -> before step 2: proceed -> after the last step: stop (chain_complete)); the composite status is `multi_step_chain_confirmed` with no first failure (every step confirmed). The flaw really happened on the lab: 1 approval by the low-privilege session.

| step | kind | endpoint | actor | role | resources | precondition | host | depends on | guard / promotion | ProofBundle | replay verified | requests |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | workflow_bypass_chain | /workflow/approve?id=1 | low_privilege | workflow:approve | workflow:approve | the workflow object id=1 is in pending | 127.0.0.1 | none | CONFIRMED / PROMOTED | `proof_bundle_bbaea8f6299a418088a190894f2c3e93` | True | 3 |
| 2 | workflow_bypass_chain | /workflow/state?id=1 | authorized_role | workflow:read | workflow:approve | step 0 confirmed: the shortcut landed | 127.0.0.1 | 1 | CONFIRMED / PROMOTED | `proof_bundle_ef4f5319eb804e089582b3e47997bd28` | True | 3 |

Named tests: `test_chain_planned_executed_adjudicated_per_step`, `test_step_binding_checked_at_dispatch`, `test_chain_steps_share_the_campaign_ledger` (tests/test_umdr60_w2_rounds_and_chains.py).

## 4. The halt ladder — four reasons, each measured in its own run

| halt reason | recorded halt reason | composite status | step statuses | step causes | decisions opened | first failure |
| --- | --- | --- | --- | --- | --- | --- |
| `prerequisite_refuted` | `prerequisite_refuted: step 1 (denied)` | denied_at_step_1 | denied / not_reached | validator_refuted:the control held / prerequisite_refuted: step 1 (denied) | 1 / not opened | step 1 (workflow_bypass_chain) denied: validator_refuted:the control held |
| `authorization_lost` | `authorization_lost` | blocked_at_step_1 | blocked / not_reached | execution_blocked:authorization_denied:baseline:ScopeLaw / authorization_lost | 1 / not opened | step 1 (workflow_bypass_chain) blocked: execution_blocked:authorization_denied:baseline:ScopeLaw |
| `scope_changed` | `scope_changed` | not_reached_at_step_1 | not_reached / not_reached | scope_changed / scope_changed | not opened / not opened | step 1 (workflow_bypass_chain) not_reached: scope_changed |
| `risk_exceeded` | `risk_exceeded` | not_reached_at_step_2 | confirmed / not_reached | — / risk_exceeded | 1 / not opened | step 2 (workflow_bypass_chain) not_reached: risk_exceeded |

Named tests: `test_halt_prerequisite_refuted`, `test_halt_authorization_lost`, `test_halt_scope_changed`, `test_halt_risk_exceeded`, `test_an_inconclusive_step_names_the_promotion_refusal` (tests/test_umdr60_w2_rounds_and_chains.py). A dependent step is opened only after its predecessor holds a terminal `confirmed` outcome; otherwise the planner stops with `prerequisite_refuted` naming the step (1-based) and its status, and the step stays `not_reached` with no decision. In every run of the ladder every step of the contract has its own record, every step after the first unconfirmed one is `not_reached`, and a step the planner never opened carries the planner's own stop cause as its cause (the three record checks of `COMPOSITE_CHAIN_REPLAY.json` are true for all 5 measured runs).

## 5. No promotion by label count

The suite's own contract with the bypass signal removed from step 2's candidate request (`X-Forwarded-For=127.0.0.1`): step statuses confirmed / inconclusive, composite `inconclusive_at_step_2`, first failure `step 2 (workflow_bypass_chain) inconclusive: promotion_REJECTED:semantic_identity_bound`. The step that CausalGuard confirmed but the promotion pipeline refused is recorded inconclusive WITH the refusal and its failed gate; the chain is not confirmed.

## 6. R6 — the multi-principal gate at the selection

Flag `WEBPENT_MULTI_PRINCIPAL_EXECUTION_ENABLED`. Before the gate existed at the selection: 2 decisions, one chain `multi_step_chain_confirmed`. After: flag off → 0 decisions, stop `no_eligible_hypothesis`, exclusion `multi_principal_execution_flag_gated` (`flag_disabled_nothing_schedulable`); flag on → 1 chain `multi_step_chain_confirmed`. The gate sits at `rank()`, so the no-selection fallback cannot bypass it. Named tests: `test_a_chain_is_refused_by_name_while_the_flag_is_off`, `test_the_flag_is_refused_outside_a_lab_environment`, `test_nothing_a_contract_carries_can_open_the_gate`, `test_a_scheduler_without_a_gate_schedules_no_chain`, `test_a_chain_never_bypasses_the_multi_principal_gate` (tests/test_umdr60_w2_rounds_and_chains.py).

## 7. Honest notes

1. A chain is confirmed only when every step is CONFIRMED by CausalGuard; an inconclusive, denied, blocked or failed step names the first such step and its cause and every later step is `not_reached`.
2. The chain artifacts are measured on the suite's own contract and lab, one fresh lab per run; the first evidence draft re-declared the contract and shared one lab between runs — its numbers were discarded and are not reported.
3. A compiled-graph lane run obeys the same gate (`test_a_chain_contract_executes_through_the_compiled_graph`).
4. The first real chain anchor on an external target is not claimed: every chain measurement here is on a loopback lab.

## Raw evidence manifest

| file | sha256 | bytes |
| --- | --- | --- |
| COMPOSITE_CHAIN_REPLAY.json | `553006a69ad5898de1b61028b1f9689587d5699bf6125fbb667738ff2cbdf712` | 9160 |
| EVIDENCE_CHANGES_SELECTION_LIVE.json | `873e1f5853ea4311f5b8f68b4a4f131e0e301f1ce55e226ec4c271db9abd68b6` | 680 |
| IDENTITY_CONFLICT_NEVER_PARALLEL.json | `5e17359faf67b28a6fc5a6022dff40797cc9d0347cb305f6789c5adbcb9839b0` | 1567 |
| LEGACY_VS_ADAPTIVE_SELECTION.json | `01296addfb4bd4c48b816d67f94b935430823fd5e894f5485504c4b2bceabc00` | 5976 |
| LIVE_CAMPAIGN_TRACE.json | `4324e92150192c8abbce3c5df558166dee5afce285a63d86dc37cfbc328ac87c` | 11976 |
| R6_GATE_AT_THE_SELECTION.json | `4c3539ba4a430450c9384da046cbde674cb63f44528c0718b8e913846b491e16` | 1576 |
| contract_suites.junit.xml | `f15d82e240ac2659df39b4fa94135f53708058fbc0a78ff7c988e59efcae9660` | 11268 |
