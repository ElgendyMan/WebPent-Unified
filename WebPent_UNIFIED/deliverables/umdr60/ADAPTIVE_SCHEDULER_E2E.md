# UM-DR-60 — Adaptive Scheduler End-to-End (measured record)

This record measures whether the adaptive engine governs the OFFICIAL scheduler path — `ResearchControlLoop` inside `ModernOrchestrator` and `run_autonomous_validation_campaign` — rather than passing in an isolated unit. Every number below is rendered from a machine record by `scripts/umdr60_render_documents.py` (an operator script outside the repository; its sha256 is in Tools); the renderer asserts every cited production line against the source text and every named test against the junit record. Rendered at head `fd9d214`.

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
| Purpose | UM-DR-60 — Adaptive Scheduler End-to-End (measured record) |

## 1. What governs the official path (production file and line)

| law | production line | what happens there |
| --- | --- | --- |
| WP-1 one ledger | `src/webpent/live_hunter/research_loop.py:105` | the loop owns the ONE `ExperimentLedger` |
| WP-1 the write | `src/webpent/production/modern_spine.py:458` | `ModernOrchestrator.record_outcome` — the lawful feedback port |
| WP-1 the write | `src/webpent/production/modern_spine.py:518` | the port writes the loop's own ledger object |
| WP-1 the campaign record | `src/webpent/production/autonomous_validation_v1.py:2600` | Stage 11 records plan id, cell, family, principal, session, resources, requests, risk, outcome, cause, the pair discriminated |
| WP-2 the selection | `src/webpent/production/autonomous_validation_v1.py:472` | `AutonomousExperimentSelector` selects through `select_adaptive` |
| WP-2 in `step()` | `src/webpent/live_hunter/research_loop.py:134` | the loop's step passes its ranking through the same engine |
| WP-2 the hard guard | `src/webpent/live_hunter/research_loop.py:160` | the selected candidate is the first ELIGIBLE plan |
| WP-3 the partition | `src/webpent/production/campaign_rounds.py:212` | independent plans only; unknown session or principal = serial |
| WP-6 the ladders | `src/webpent/production/campaign_rounds.py:761`, `src/webpent/production/campaign_rounds.py:765`, `src/webpent/production/campaign_rounds.py:790` | the existing competing-hypothesis predicates and `evolution` |
| WP-7 the cell rule | `src/webpent/researcher/adaptive_engine.py:231` | a clean negative closes only the tested cell |

## 2. The work packages, measured

| requirement | named tests (all green) | measured result |
| --- | --- | --- |
| WP-1 one ledger in the official scheduler | `test_record_outcome_writes_the_loop_ledger`, `test_campaign_decisions_all_feed_the_ledger` (tests/test_umdr60_w1_adaptive_scheduler.py) | 3 campaign decisions, each with one plan record (plan id scoped to the campaign, cell, family, principal, session, resources, 3 requests, risk 0.2, outcome); the ledger grows 4 -> 12 records over 4 rounds |
| WP-2 `select_adaptive()` in the real selection | `test_selector_selects_through_select_adaptive`, `test_step_names_legacy_vs_adaptive_orders`, `test_legacy_vs_adaptive_named_artifact` (tests/test_umdr60_w1_adaptive_scheduler.py) | before the evidence change: selected `f01_ssrf_confirm`; after: selected `f02_ssrf_refute`; legacy order f01_ssrf_confirm -> f02_ssrf_refute -> f03_info_confirm -> f04_authbypass_confirm unchanged; adaptive order f02_ssrf_refute -> f03_info_confirm -> f04_authbypass_confirm |
| WP-3 `partition_safe_parallel` for independent plans only | `test_shared_session_never_same_batch`, `test_shared_principal_never_same_batch`, `test_unknown_session_is_serial_alone`, `test_unknown_session_drops_to_serial_by_name_in_round`, `test_independent_sessions_share_one_batch`, `test_independent_batch_requests_overlap_and_adjudication_serial`, `test_same_session_plans_never_parallel`, `test_unknown_session_plan_runs_serial_alone`, `test_a_request_task_sees_the_campaign_context_and_no_siblings_write` (tests/test_umdr60_w2_rounds_and_chains.py) | independent sessions: one `parallel_batch` of 2, server overlap 2; shared session: 2 `single` rounds, overlap 1 |
| WP-6 competing hypotheses through the existing ladders | `test_every_high_priority_hypothesis_gets_an_alternative`, `test_discrimination_plan_is_in_the_ledger`, `test_in_set_competitors_use_the_loops_own_predicate`, `test_model_competitors_via_evolution_when_model_supplied`, `test_null_alternative_when_no_model` (tests/test_umdr60_w1_adaptive_scheduler.py) | every high-priority hypothesis gets a discriminating plan recorded in the ledger with its relation to both hypotheses; the in-set rung uses the loop's own predicates, the model rung `evolution`, and no model yields the named null alternative |
| WP-7 a clean negative closes only the tested cell | `test_other_cells_candidates_stay_ranked`, `test_live_campaign_negative_feeds_next_round` (tests/test_umdr60_w1_adaptive_scheduler.py) | SSRF: 2 cells tested, 1 closed by a clean negative (SSRF\|\|/refute/ssrf); the other candidates stay ranked |

## 3. Exit artifact (a) — evidence alone flips the selected experiment

Frozen fixture `umdr60_frozen_campaign_inputs_v1`: `f01_ssrf_confirm` 0.9, `f02_ssrf_refute` 0.8, `f03_info_confirm` 0.7, `f04_authbypass_confirm` 0.6. The only change between the two selections is one record written through `ModernOrchestrator.record_outcome`: signature `exp_ssrf_v1`, class `execution_failed`, cell `SSRF||/confirm/ssrf`, cause `candidate:not_authorized`.

| | before | after |
| --- | --- | --- |
| selected | `f01_ssrf_confirm` | `f02_ssrf_refute` |
| legacy order | f01_ssrf_confirm -> f02_ssrf_refute -> f03_info_confirm -> f04_authbypass_confirm | f01_ssrf_confirm -> f02_ssrf_refute -> f03_info_confirm -> f04_authbypass_confirm |
| adaptive order | f01_ssrf_confirm -> f02_ssrf_refute -> f03_info_confirm -> f04_authbypass_confirm | f02_ssrf_refute -> f03_info_confirm -> f04_authbypass_confirm |
| values | f01_ssrf_confirm 1140, f02_ssrf_refute 1130, f03_info_confirm 1120, f04_authbypass_confirm 1110 | unchanged |
| excluded by name | none | f01_ssrf_confirm: repeat_guard_failed_signature_on_cell |
| ledger records | 0 | 1 |

The 10 measured checks of `LEGACY_VS_ADAPTIVE_SELECTION.json` are all true: before_equals_legacy, after_differs_from_legacy, selection_changed, top_plan_barred_by_name, next_eligible_selected, legacy_order_unchanged_by_evidence, step_before_equals_legacy, step_refuses_the_failed_design_by_name, step_ignores_a_hint_naming_the_barred_plan, step_and_selector_agree.

## 4. Exit artifact (c) — the Repeat Guard is hard in the real selection

The refusal is measured in the decisive selection, `AutonomousExperimentSelector.rank` and `.select` (`test_failed_design_cannot_repeat_on_its_cell`, `test_new_evidence_reopens_the_guard_by_declaration` (tests/test_umdr60_w1_adaptive_scheduler.py)): a design that failed on its cell is excluded by name with the reason `repeat_guard_failed_signature_on_cell`, the legacy order still ranks it first, and the campaign's next round runs the next ELIGIBLE plan. A declared new-evidence justification reopens the guard by declaration only.

The same refusal is measured in the loop's own `step()` (`test_step_refuses_a_failed_design_by_name`, `test_step_bars_nothing_for_a_failure_on_another_cell` (tests/test_umdr60_w1_adaptive_scheduler.py)), where the selected candidate is the first eligible plan (`src/webpent/live_hunter/research_loop.py:160`). On the frozen fixture and the same ledger, `step()` keeps the legacy order `f01_ssrf_confirm -> f02_ssrf_refute -> f03_info_confirm -> f04_authbypass_confirm`, removes `f01_ssrf_confirm` from its adaptive order by name (f01_ssrf_confirm: repeat_guard_failed_signature_on_cell) and selects `f02_ssrf_refute`; before the evidence change its two orders coincided (selected `f01_ssrf_confirm`). An LLM hint naming the barred plan leaves the selection unchanged (`f02_ssrf_refute`), and a failure recorded on another cell bars nothing. The selector and `step()` give the same adaptive order and the same selected plan on the same evidence.

## 5. Exit artifact (b) — the live campaign trace

Campaign `umdr60_art_plain:campaign_1` on a loopback lab, stop reason `no_available_hypotheses`, 3 decisions. Each row is one traceable record: the selected plan, the executed action, the observation, the verdicts and the ledger record.

| decision | selected plan | experiment | executed action | observation (status per role) | guard / validator / promotion | ledger outcome | cell |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | art_confirm_ssrf | exp_ssrf_v1 | GET /confirm/ssrf / GET /confirm/ssrf?variant=candidate&class=ssrf / GET /confirm/ssrf/nonexistent_control_99999 | baseline 200 / candidate 200 / negative_control 404 | CLEAN / INCONCLUSIVE / REJECTED | inconclusive | SSRF\|\|/confirm/ssrf |
| 2 | art_refute_ssrf | exp_ssrf_v1 | GET /refute/ssrf / GET /refute/ssrf?variant=candidate&class=ssrf / GET /refute/ssrf/nonexistent_control_99999 | baseline 200 / candidate 200 / negative_control 404 | CLEAN / REFUTED / REJECTED | discriminated | SSRF\|\|/refute/ssrf |
| 3 | art_confirm_info | exp_infodisc_v1 | GET /confirm/info_disclosure / GET /confirm/info_disclosure?variant=candidate&class=info_disclosure / GET /confirm/info_disclosure/nonexistent_control_99999 | baseline 200 / candidate 200 / negative_control 404 | CLEAN / INCONCLUSIVE / REJECTED | inconclusive | INFO_DISCLOSURE\|\|/confirm/info_disclosure |

Every round re-ranks the remaining plans through `select_adaptive` over the same ledger; both orders of every round are recorded. On this campaign the two orders coincide in every round: no design failed on its cell (the plan outcomes were inconclusive, discriminated, inconclusive), so the ledger barred no plan and the orders only shorten as executed plans leave the pool. An evidence-driven change of order — a plan removed by name while the legacy order keeps it first — is measured on the frozen fixture in sections 3 and 4.

| round | kind | legacy order | adaptive order | executed | request phase | reason | not executed | ledger records |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | single | art_confirm_ssrf -> art_refute_ssrf -> art_confirm_info | art_confirm_ssrf -> art_refute_ssrf -> art_confirm_info | art_confirm_ssrf | sequential | single_plan | art_refute_ssrf: session_unknown; art_confirm_info: session_unknown | 4 |
| 2 | single | art_refute_ssrf -> art_confirm_info | art_refute_ssrf -> art_confirm_info | art_refute_ssrf | sequential | single_plan | art_confirm_info: session_unknown | 8 |
| 3 | single | art_confirm_info | art_confirm_info | art_confirm_info | sequential | single_plan | — | 12 |
| 4 | none_eligible | — | — | — | — | — | — | 12 |

The trace has 46 stages, `full_coverage=True` and `chain_verified=True`.

## 6. Exit artifact (d) — identity-conflicting plans never parallelized

Independent sessions produce one `parallel_batch` (art_parallel_a, art_parallel_b) with a `concurrent` request phase and a measured server overlap of 2; a shared session produces `single` rounds with a `sequential` phase and overlap 1, the other plan recorded `not_executed` with the reason `shared_session_with:art_parallel_a`. On the live trace the plans carry no session, so the scheduler keeps them serial by name (`session_unknown`). A shared principal is barred from one batch by `test_shared_principal_never_same_batch`.

## 7. Threat-model review

- **R6 on the direct API path.** A composite chain is multi-principal by construction. Before the gate existed at the selection, a caller of `run_campaign` with the flag off executed 2 decisions and confirmed one chain (`multi_step_chain_confirmed`). Now the gate is bound once per campaign (`src/webpent/production/autonomous_validation_v1.py:2797`) and enforced at the selector's `rank()` (`src/webpent/production/autonomous_validation_v1.py:482`), the single choke point every selection crosses: flag off → 0 decisions, stop `no_eligible_hypothesis`, exclusion `multi_principal_execution_flag_gated` / `flag_disabled_nothing_schedulable`; flag on → 2 decisions, one chain `multi_step_chain_confirmed`, 1 approval by the low-privilege session.
- **Session material.** A declared contract's session headers travel to the target and never into the record (`test_session_headers_travel_to_the_target_but_never_into_the_record`); the canonical form carries no foreign contract key (`test_the_canonical_form_carries_no_foreign_contract_key`).
- **Concurrent request phase.** The adjudication is serial and a request task sees the campaign context while no sibling writes (`test_a_request_task_sees_the_campaign_context_and_no_siblings_write`).
- **Follow-up carried forward.** The step request specs are free-form headers: the contract validation does not bound which headers a declared step may carry beyond the session and the lab's bypass signal (residual 1 of the window register).

## 8. Honest notes

1. Stage 1 of each campaign decision (`self.orch.research_step()`) is advisory; Stage 2 (`self.selector.select`) is the real selection, or the round scheduler hands over a pre-chosen plan.
2. The campaign registers no candidates in the loop, so the live trace's `research_loop_selection` orders are empty; the loop-level orders are measured on the frozen fixture and in the W1 tests, not on the live campaign.
3. The live lab campaign pairs each hypothesis with the null alternative; the in-set and `evolution` rungs are measured by the W1 tests.
4. Per decision the ledger holds 3 transport records (family `httpx_bounded`) and 1 campaign plan record.
5. Chain steps are named 1-based in every halt reason.
6. 3 of 3 decisions of the plain campaign carry no ProofBundle and are not replay-verified (promotion REJECTED for each). The per-step replay is measured on the chain campaign, where every executed step is replay-verified (section 3 of `COMPOSITE_CHAIN_EXECUTION_EVIDENCE.md`).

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
