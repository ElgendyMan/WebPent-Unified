# UM-DR-60 — Adaptive Scheduler End-to-End (measured record)

- Window: UM-DR-60 (branch `umdr60-window`, base `main` @ `d182d40` / v0.57.0).
- Source ref: `src/webpent/production/campaign_rounds.py` (the round scheduler),
  `src/webpent/production/autonomous_validation_v1.py` (the selector, the one
  ledger, `_run_one_decision`), `src/webpent/production/modern_spine.py`
  (`run_autonomous_validation_campaign` / `run_research_campaign`),
  `src/webpent/live_hunter/research_loop.py` (`ExperimentLedger`).
- Tested head: `bf67cdd` (2026-12-08) — the tree the numbers below were measured
  on. It is a WORK-IN-PROGRESS head, not a published one.
- Evidence ref: `deliverables/umdr60/EVIDENCE/contract_suites.junit.xml`
  (pytest junit of the three suites named below, 54 items).
- Date: 2026-12-08.
- Status: contract suites green; local gates NOT fully green (one open item,
  named below); full-suite record, battery, close and publication NOT done.

## Environment

Linux 5.10 x86_64 sandbox; Python 3.12.16 in the repo `.venv`; pytest without
xdist (serial); loopback lab targets only (a REST lab and a GraphQL lab started
by the qualification harness on 127.0.0.1); no external target, no credentials,
no LLM calls. Budget: wall time of the three contract suites 35.42 s; the local
gates script's contract run 25.24 s.

## What governs the official path (as measured by the contract suites)

| Requirement | Named tests (all green on the tested head) |
| --- | --- |
| WP-1 one ledger: `record_outcome` writes the ledger selection reads | `TestOneLedgerInTheOfficialPath` (`tests/test_umdr60_w1_adaptive_scheduler.py`) |
| WP-2 `select_adaptive()` in the real selection | `TestAdaptiveSelectionInTheRealSelector`, `TestEvidenceChangesSelection` |
| WP-3 identity safety: shared session / shared principal never in one batch; unknown session serial by name | `test_shared_session_never_same_batch`, `test_shared_principal_never_same_batch`, `test_unknown_session_is_serial_alone`, `test_unknown_session_drops_to_serial_by_name_in_round`, `test_same_session_plans_never_parallel`, `test_independent_batch_requests_overlap_and_adjudication_serial` |
| WP-6 competing hypotheses through the existing predicates and `evolution` | `TestCompetingHypotheses` |
| WP-7 a clean negative closes only the tested cell | `TestCleanNegativeClosesOnlyItsCell` |
| Repeat Guard hard in the real selection | `TestRepeatGuardHardInRealSelection` |

Collected items: W1 15, W2 26 (22 functions, five parametrized contract
rejections), qualification 13 — 54 passed.

## Measured behaviour on the qualification harness

The lifecycle campaign (24 hypotheses built for four lab targets, all run
against the first one) executes 13 decisions; the remaining 11 hypotheses are
excluded by a NAMED ledger rule in the final round (`closed_cell_clean_negative`
or `repeat_guard_failed_signature_on_cell`), every one of them on a cell an
executed decision already covered; the campaign stops with
`no_eligible_hypothesis`. Before the window the same campaign re-ran every
duplicate cell (24 executed). The long-horizon campaign executes 100 decisions
out of 120 distinct cells (each variant names its own resource owner) with
deterministic replay verified.

## Deviations from the opening register entry (to be recorded at the close)

1. The glue module is `src/webpent/production/campaign_rounds.py`, not the
   announced `src/webpent/production/research_scheduler.py`.
2. The canonical dispatch form additionally carries a bounded `statement`
   (at most 512 characters) for the competing-hypothesis predicates.
3. The conditional `graph/builder.py` edit was made (guarded SKG build, the
   model handed to the campaign node; status written into the campaign result).
4. On the compiled-graph lane a chain contract obeys the same R6
   multi-principal gate as advisory candidates.

## Open items (NOT done on this head)

- `build_info_honesty`: `suite_count` 10459 lags the collected count 10666 by
  207 (limit 200). It is bound to the full-suite record and is re-frozen only
  by the final full-suite run — not run yet.
- The gates script exited `LOCAL_GATES_EXIT=1` for that reason alone in the
  measured run: contract suites 838 passed, frozen manifest verify OK (668
  entries), dead-code 149 <= 149, test-count floor 10666 >= 8115, markers 0,
  secrets 0.
- Full suite with `accounting_consistent=true`, L3 battery, threat-model
  review, both registers' verdict, lessons, and the v0.58.0 publication.
- The JSON evidence set of the lost first run under `EVIDENCE/` describes an
  older tree and was NOT regenerated for this head; only the junit record is
  current.
