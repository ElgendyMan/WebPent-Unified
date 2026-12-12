# UM-DR-60 — window DRIFT REGISTER (the adaptive scheduler + the composite chains govern the official path)

Parent: the MAIN lineage register `WebPent_UNIFIED/DRIFT_REGISTER.md` (entry “UM-DR-60 — the research-autonomy wiring window”). The program's single state record is `deliverables/umdr58/PROGRAM_STATE.md`. Governing precedence on conflict: (1) `UMDR58_PROGRAM_ULTIMATE_COMPLETION.md`, (2) `WEBPENT_ULTIMATE_AUTONOMOUS_BUG_HUNTER_MASTER_PLAN.md`, (3) `UMDR60_PROMPT.md`.

Every number below is rendered from a machine record by `scripts/umdr60_render_documents.py`; this register is re-rendered, never hand-edited, at each evidence event of the window. The close evidence is `deliverables/umdr60/CLOSE_EVIDENCE.json` and the close entry is appended to the MAIN register's UM-DR-60 entry.

## D0 — opening (committed at `2026-12-08T04:12:10Z` in `265835a99dff`, before any code)

The opening entry was written in the MAIN register before any code and is quoted here from that file rather than retyped:

> UM-DR-60 نافذة **إثبات أن العقل يقود — بالربط لا بالبناء المنفصل**: كل مكونات الاستقلالية موجودة منذ نوافذ 52/53 ومعزولة عن مسار الإنتاج (`select_adaptive()`/`partition_safe_parallel()`/`ExperimentLedger` في `src/webpent/researcher/adaptive_engine.py`، و`CompositeChainLedger`/`plan_chain_execution()` في `src/webpent/researcher/composite_chain_engine.py`، و`_identify_competing_hypotheses` في `llm_researcher/research_loop.py`) — **والفجوة المقيسة أن المجدول الرسمي لمسار الحملة لا يستدعيها إطلاقًا**. هذه النافذة تجعل Adaptive وChain **يحكمان المجدول الرسمي** (حلقة `ResearchControlLoop` داخل `ModernOrchestrator` ومسار `run_autonomous_validation_campaign`) وتثبت ذلك E2E بأثر قطعي يقرؤه الفاحص: الدليل يغيّر القرار، والفاشل لا يتكرر، والمتضارب في الهوية لا يتوازى، والسلسلة لا تتقدم قبل حكم سابقتها. **اختبار أخضر في وحدة معزولة مع بقاء المسار الرسمي كما كان = النافذة لم تُنجز.**

## D1 — the declared thaws executed, and the frozen protocol

The diff column and the re-pin counts are read from git between the v0.57.0 publication record `d182d40` and the window's final code commit `c1c89b7`. The release round (the v0.58.0 publication) re-pins `src/webpent/__init__.py` for its one version byte; that row is read between the base and this render's head, the others between the base and `c1c89b7`.

| file | declared as (MAIN register) | role at the re-freeze | window diff | manifest digest |
| --- | --- | --- | --- | --- |
| `src/webpent/live_hunter/research_loop.py` | thaw | re-pinned twice | +54 / -3 | `da27ffab57f09fa0` |
| `src/webpent/production/modern_spine.py` | thaw | re-pinned twice | +186 / -19 | `4d16de0199df194d` |
| `src/webpent/production/autonomous_validation_v1.py` | thaw | re-pinned three times | +552 / -68 | `44a07cdbbf4a0ddd` |
| `src/webpent/production/advisory_registration.py` | thaw | re-pinned | +40 / -1 | `fc3020eda42a9d15` |
| `src/webpent/graph/builder.py` | conditional thaw (the edit was made) | re-pinned twice | +30 / -1 | `3aa1199420ba973c` |
| `src/webpent/production/campaign_rounds.py` | announced as `research_scheduler.py` | new pin, re-pinned three times | +811 / -0 | `dd13ce169e16fd8f` |
| `src/webpent/researcher/adaptive_engine.py` | free (unpinned) edit | not pinned (free edit) | +170 / -2 | — |
| `src/webpent/researcher/composite_chain_engine.py` | free (unpinned) edit | not pinned (free edit) | +291 / -13 | — |
| `src/webpent/__init__.py` | the v0.58.0 publication: the version SSOT re-bind | re-pinned once (the release round) | +1 / -1 | `2b944d92f222a94a` |

The frozen protocol was executed as declared: the manifest lists 668 entries (every pin matches the file on disk) and the digest bound in `BUILD_INFO.json` equals the sha256 of the manifest file (`e28511a4271ed087` is its first 16 hex digits). Deviations from the opening: the glue module is `campaign_rounds.py`, not the announced `research_scheduler.py`; the canonical dispatch form additionally carries a bounded `statement`; the conditional `graph/builder.py` edit was made.

## D2 — WP-1 to WP-7, measured

| work package | measured verdict |
| --- | --- |
| WP-1 one ledger in the official scheduler | 3 campaign decisions, each with one plan record (plan id scoped to the campaign, cell, family, principal, session, resources, 3 requests, risk 0.2, outcome); the ledger grows 4 -> 12 records over 4 rounds |
| WP-2 `select_adaptive()` in the real selection | before the evidence change: selected `f01_ssrf_confirm`; after: selected `f02_ssrf_refute`; legacy order f01_ssrf_confirm -> f02_ssrf_refute -> f03_info_confirm -> f04_authbypass_confirm unchanged; adaptive order f02_ssrf_refute -> f03_info_confirm -> f04_authbypass_confirm |
| WP-3 `partition_safe_parallel` | independent sessions: one `parallel_batch` of 2, server overlap 2; shared session: 2 `single` rounds, overlap 1 |
| WP-4 the chain ledger and planner on the campaign path | `multi_step_chain_confirmed` on the suite's own contract; see `COMPOSITE_CHAIN_EXECUTION_EVIDENCE.md` |
| WP-5 the per-chain contract and the halt ladder | four halt reasons each measured in its own run; in every halted run every step of the contract has its own record and every step the planner never opened is `not_reached` with the planner's own stop cause; no promotion by label count |
| WP-6 competing hypotheses | every high-priority hypothesis gets a discriminating plan recorded in the ledger with its relation to both hypotheses; the in-set rung uses the loop's own predicates, the model rung `evolution`, and no model yields the named null alternative |
| WP-7 a clean negative closes only its cell | SSRF: 2 cells tested, 1 closed by a clean negative (SSRF\|\|/refute/ssrf); the other candidates stay ranked |

## D3 — the directive's exit gates

| # | exit gate | verdict | evidence |
| --- | --- | --- | --- |
| a | frozen fixture before/after: evidence alone flips the selected experiment | MET | `f01_ssrf_confirm` -> `f02_ssrf_refute`; legacy order unchanged; `repeat_guard_failed_signature_on_cell` |
| b | live lab campaign trace in one record | MET | 3 decisions, 4 rounds, 46 trace stages (`LIVE_CAMPAIGN_TRACE.json`) |
| c | Repeat Guard hard in the real selection | MET | the refusal measured by named tests in `selector.rank` / `.select` and in `ResearchControlLoop.step()` itself; on the frozen fixture both select `f02_ssrf_refute` and exclude `f01_ssrf_confirm` by name (repeat_guard_failed_signature_on_cell) |
| d | identity-conflicting plans never parallelized | MET | overlap 2 independent vs 1 shared session |
| e | a multi-step chain reaching per-step adjudication and replay | MET | `multi_step_chain_confirmed`, both steps replay-verified; 4 halt reasons each measured, every step recorded in every run |
| 6 | full-suite record `accounting_consistent=true` on the exact tested head | MET | `src/` equals the code tip `c1c89b7` except the declared `__version__` line of `src/webpent/__init__.py` (`0.57.0` -> `0.58.0`, measured); 43 files differ from the tip in all (24 under deliverables/, 4 under scripts/, 1 under src/, 7 under tests/, 7 in the project root); head `21b8de67d344`: 10677 collected / 10677 started / 10668 passed / 0 failed, on the lock sha256 `4a6e3d7b190272a4` (the tree's `uv.lock`), accounting_consistent=true, tree_clean=true, coverage 78.33% |
| 7 | battery on the tree, number read from the API, zero regression on the 58 fields | MET | deliverables/umdr60/FIELD_CAMPAIGN_RECORDS/battery_run44/ (run_files + pipeline + the redacted job log; 0 regressions and 3 other field changes against battery 41, all identity-only (the same elements once the per-run identities are taken out: final_url on 1 list, finding_id on 2 lists), each named in BATTERY_COMPARE.json; the residue-allowlist entry rides the same commit) |
| 8 | two documents with source ref, tested head, evidence ref, environment, tools, budget, date, manifest | MET | both records carry a Provenance table and a raw-evidence manifest |

## D4 — honesty items

| id | statement |
| --- | --- |
| H1 | Stage 1 of each campaign decision is advisory; Stage 2 (`AutonomousExperimentSelector.select`) is the real selection, or the round scheduler hands over a pre-chosen plan. |
| H2 | The campaign registers no candidates in the loop, so the live trace's loop-level orders are empty; those orders are measured on the frozen fixture and in the W1 tests. |
| H3 | The Repeat Guard refusal is measured by named tests in the selector (`rank`, `select`) and, since re-freeze round 6, in `ResearchControlLoop.step()` itself. Before round 6 the `step()` path was shown by an operator probe and the step-level orders test only; the document review found the gap and closed it. |
| H4 | The full-suite record bound at this render has no failed test. An earlier run of this window (on the round-5 head `d75a5d6`) recorded one failed test — the stale `suite_count` re-bind gate itself — which the re-bind that followed satisfied. |
| H5 | The live lab campaign pairs each hypothesis with the null alternative; the in-set and `evolution` rungs of WP-6 are measured by the W1 tests. |
| H6 | Per decision the ledger holds 3 transport records (family `httpx_bounded`) and 1 campaign plan record; a reader counting records must count both. |
| H7 | The first evidence draft re-declared the chain contract and shared one lab between runs; its numbers were discarded. The chain evidence uses the suite's own contract and one fresh lab per run. |
| H8 | `evolution.learn_from_negative_evidence` decays every open hypothesis of a class; it is NOT wired into the campaign. WP-7's law is carried by the ledger's cell-scoped closure. |
| H9 | A step CausalGuard confirms but the promotion pipeline refuses is recorded inconclusive WITH the refusal and its failed gates (re-freeze round 4). |
| H10 | The local commit history was repaired before any push (BUILD_INFO re-binds moved into their own qualifying commits); nothing was pushed before the repair. |
| H11 | The ruff baseline was tightened 8125 -> 8123 (the window's own findings fixed at their lines); the dead-code count is unchanged at 148 (the ratchet's ceiling is 149). No test was weakened and no number was typed by hand; the only entries this window adds to the evidence allowlist are the battery job logs' own raw records (2: batteries 41, 44 — the 58/59 battery pattern), none to pass a gate. |
| H12 | The document review before the close found the record of a halted chain incomplete: a step the planner refused to open had no step record, the steps after the first unconfirmed one were not all `not_reached`, and a step the budget never reached repeated its status in place of a cause. Fixed in `campaign_rounds.py` (re-freeze round 6), the four halt tests strengthened, the evidence regenerated and the full suite re-run on the new head. |
| H13 | No raw transcript of the full-suite run is committed: the runner's transcript holds the whole pytest output and cannot pass the secrets gate without widening the allowlist, which the directive forbids. The machine record `FULL_SUITE_EVIDENCE.json` is the durable evidence; the runner's summary log is kept outside the repository. |

## D5 — the close evidence

Each row is rendered from the artifact it names and stays “not measured” until the artifact exists.

| item | verdict | evidence |
| --- | --- | --- |
| The full-suite record | MET | `src/` equals the code tip `c1c89b7` except the declared `__version__` line of `src/webpent/__init__.py` (`0.57.0` -> `0.58.0`, measured); 43 files differ from the tip in all (24 under deliverables/, 4 under scripts/, 1 under src/, 7 under tests/, 7 in the project root); head `21b8de67d344`: 10677 collected / 10677 started / 10668 passed / 0 failed, on the lock sha256 `4a6e3d7b190272a4` (the tree's `uv.lock`), accounting_consistent=true, tree_clean=true, coverage 78.33% |
| push | MET | the fail-closed ritual before the push (push_main_docs.log: RITUAL_EXIT=0); main read back from the API at the close: f7e8b750989b |
| ci | MET | CI run 48481750560 (number 206) on the documents head f7e8b750989b: completed / success, read from the API |
| The campaign-path battery | MET | deliverables/umdr60/FIELD_CAMPAIGN_RECORDS/battery_run44/ (run_files + pipeline + the redacted job log; 0 regressions and 3 other field changes against battery 41, all identity-only (the same elements once the per-run identities are taken out: final_url on 1 list, finding_id on 2 lists), each named in BATTERY_COMPARE.json; the residue-allowlist entry rides the same commit) |
| publication | NOT MET | CI runs 48873303052 (number 207) and 48873542125 (number 208) on f24905daa957: failure at the dependency CVE gate (`Dependency CVE gate (audited allowlist)`; the `if: always()` evidence steps after it fail for want of the test run); 4 blocked advisories on orjson 3.12.0 — PYSEC-2026-4403/4404/4405/4406 — no fixed release (the latest on PyPI is 3.13.0); orjson is not imported by src/webpent and is required by chromadb, langgraph-sdk, langsmith; no tag, no Release and no PUBLICATION.json were written; the owner's risk decision is required (the gate's own rule; the directive's no-allowlist-widening law) |

## D6 — residuals carried forward

1. Bounding the free-form headers a declared chain step may carry beyond its session and the target's declared bypass signal.
2. A first real chain anchor on an external target; every chain measurement of this window is on a loopback lab.
3. Registering campaign candidates in the loop so that the live trace's loop-level orders are populated.

Closed inside this window: the named refusal test for the Repeat Guard inside `ResearchControlLoop.step()` (re-freeze round 6; it was residual 2 before it).

## Provenance

| field | value |
| --- | --- |
| Window | UM-DR-60 — the research-autonomy wiring window (`UMDR60_PROMPT.md`, sha256 b0b2aa0abf25ebe4) |
| Source reference | `ElgendyMan/WebPent-Unified`, branch `umdr60-window` over `main` @ `d182d40c1a90d7dc311103b2b06687c9cee44288` (the v0.57.0 publication record); the window's commits: `265835a`, `4685056`, `f8f22de`, `811f3ca`, `1d139a7`, `2a4ff3d`, `fc1ee64`, `8058fee`, `eacd3d5`, `d3d9f05`, `a71e0a4`, `ba9171d`, `719e8e9`, `2775daf`, `831065b`, `8c124b2`, `d75a5d6`, `eeda221`, `c1c89b7`, `a3e38d2`, `5bcf1bb`, `f7e8b75`, `2bfa434`, `9de730b`, `f24905d`, `50bd180`, `2a1033c`, `220577b`, `f181509`, `21b8de6`, `42b4571` |
| Tested head | `c1c89b7b1b3ea83604e6a89489763ea57d9d91e0` — the code bytes the contract suites and the raw evidence set were regenerated on; the full suite ran on `21b8de67d3440957abe84be6bd1ecdeb9d7203c3` — `src/` equals the code tip `c1c89b7` except the declared `__version__` line of `src/webpent/__init__.py` (`0.57.0` -> `0.58.0`, measured); 43 files differ from the tip in all (24 under deliverables/, 4 under scripts/, 1 under src/, 7 under tests/, 7 in the project root) |
| Evidence reference | `deliverables/umdr60/EVIDENCE/COMPOSITE_CHAIN_REPLAY.json`, `deliverables/umdr60/EVIDENCE/EVIDENCE_CHANGES_SELECTION_LIVE.json`, `deliverables/umdr60/EVIDENCE/IDENTITY_CONFLICT_NEVER_PARALLEL.json`, `deliverables/umdr60/EVIDENCE/LEGACY_VS_ADAPTIVE_SELECTION.json`, `deliverables/umdr60/EVIDENCE/LIVE_CAMPAIGN_TRACE.json`, `deliverables/umdr60/EVIDENCE/R6_GATE_AT_THE_SELECTION.json`, `deliverables/umdr60/EVIDENCE/contract_suites.junit.xml` |
| Environment | Python 3.12.16; Linux-5.10.134-013.15.kangaroo.al8.x86_64-x86_64-with-glibc2.41; package version 0.58.0 at the tested head; pytest serial (no xdist); loopback lab targets only (127.0.0.1, ephemeral ports); no external target, no credentials, no LLM calls |
| Tools | the production AVI decision path (CausalGuard, the ProofBundle seal, the ReplayVerifier); `select_adaptive` / `partition_safe_parallel` / `ExperimentLedger` (`researcher/adaptive_engine.py`); `plan_chain_execution` / `CompositeChainLedger` (`researcher/composite_chain_engine.py`); generator scripts (sha256, first 16): `umdr60_measure.py` `c87605e21241e98c`, `umdr60_evidence.py` `e3a3fbe03c167fca`, `umdr60_r6_evidence.py` `1b2913ed089d635a`, `umdr60_tmr_diag.py` `ef0e12149434e001`, `umdr60_render_documents.py` `d64fb3d92920dbbb` |
| Budget | 39.2 s for the 65 contract tests; 9 loopback requests in the plain campaign (3 decisions); 6 requests in the confirmed chain campaign; 6 fresh labs |
| Date | 2026-12-12T06:17:27+00:00 (this render) |
| Purpose | UM-DR-60 — window DRIFT REGISTER (rendered record) |

Raw-evidence manifest (every file under `deliverables/umdr60/EVIDENCE/`):

| file | sha256 | bytes |
| --- | --- | --- |
| COMPOSITE_CHAIN_REPLAY.json | `553006a69ad5898de1b61028b1f9689587d5699bf6125fbb667738ff2cbdf712` | 9160 |
| EVIDENCE_CHANGES_SELECTION_LIVE.json | `873e1f5853ea4311f5b8f68b4a4f131e0e301f1ce55e226ec4c271db9abd68b6` | 680 |
| IDENTITY_CONFLICT_NEVER_PARALLEL.json | `5e17359faf67b28a6fc5a6022dff40797cc9d0347cb305f6789c5adbcb9839b0` | 1567 |
| LEGACY_VS_ADAPTIVE_SELECTION.json | `01296addfb4bd4c48b816d67f94b935430823fd5e894f5485504c4b2bceabc00` | 5976 |
| LIVE_CAMPAIGN_TRACE.json | `4324e92150192c8abbce3c5df558166dee5afce285a63d86dc37cfbc328ac87c` | 11976 |
| R6_GATE_AT_THE_SELECTION.json | `4c3539ba4a430450c9384da046cbde674cb63f44528c0718b8e913846b491e16` | 1576 |
| contract_suites.junit.xml | `f15d82e240ac2659df39b4fa94135f53708058fbc0a78ff7c988e59efcae9660` | 11268 |
