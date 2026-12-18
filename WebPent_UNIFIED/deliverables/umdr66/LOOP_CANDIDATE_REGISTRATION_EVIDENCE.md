# UM-DR-66 — the loop-candidate registration: evidence (2026-12-18)

Window UM-DR-66 closes the residual UM-DR-60 carried forward in these
words: "Registering campaign candidates in the loop so that the live
trace's loop-level orders are populated." The honest disclosure said
the same from the other side: "the campaign registers no candidates in
the loop (the loop-level orders are measured on the frozen fixture and
in the tests, not on the live campaign)."

## 1. The gap, measured

Before this window ``CampaignRounds._round`` ranked the pool with the
campaign's own selector and never touched the orchestrator's research
loop. Stage 1 of every decision (``orch.research_step()``) ranked the
loop's ``_candidates`` — which the campaign never filled — so the live
campaign's ``research_loop_selection.legacy_order`` and
``adaptive_order`` were ALWAYS EMPTY.

Measured on the live campaign path (a real ``run_campaign`` against a
loopback lab; pool of 3 plain hypotheses; the "before" side is the same
tree with ``register_candidate`` neutralized at its own seam — the
exact pre-window state):

| measure | before | after |
| --- | --- | --- |
| decisions | 3 | 3 |
| decisions with populated loop orders | **0** | **3** |
| distinct plan ids in the loop orders | 0 | 3 |
| loop candidates registered | 0 | 3 |

## 2. The registration (one law, one seam)

The round REGISTERS its plans in the research loop BEFORE any decision
runs (``CampaignRounds._round``, right after the rank):

- **candidate_id** = the plan id (the loop's own vocabulary);
- **signature** = the plan's ``experiment_sig`` and **cell** = its
  ``coverage_cell`` — the same design language the campaign's own
  selector and the ledger's repeat guard read, so the loop's guard
  decisions and the campaign's agree by construction;
- registration is **idempotent** across rounds (a plan that stays in
  the pool re-registers under the same id; the dict write overwrites,
  never duplicates);
- an orchestrator **without a research loop is untouched** (the
  decision's stage-1 fallback stays as it was; the round never fails
  on the loop).

## 3. The law that does NOT change

The loop's decision stays **ADVISORY ONLY** (the umdr60 law): the
selected plan of every decision is the campaign's OWN selector's
choice — never taken from the loop. The registration populates the
loop's view; it does not hand the loop the steering wheel.

## 4. Tests

`tests/test_umdr66_loop_candidate_registration.py` — 7 tests on the
live campaign path:

1. the loop orders carry the campaign's plan ids (the residual's own
   measure — not empty);
2. the loop's artifact names the ONE ledger the campaign's feedback
   port writes;
3. the loop selection stays advisory (the decision's own selection
   remains the campaign's selector artifact);
4. a ledger-barred plan is absent from the loop's adaptive order BY
   NAME (the loop's repeat guard reads the same ledger);
5. an orchestrator without a registerable loop falls back unchanged;
6. registration is idempotent across rounds (3 candidates, never 6);
7. the registered cell IS the plan's cell (signature and cell agree
   with the selector's own computation).

The adjacent suites pass unchanged: umdr60 (rounds + chains),
umdr65 (the header bound), the push ritual's own contract tests — 92
tests together.

## 5. Declared thaws and gates

Declared thaw (same-commit re-pin): `campaign_rounds.py` (the
registration at the round seam). DR-009 regen +7/-6, all inside the
window's file, unapproved pin 31 unchanged; BUILD_INFO
`provenance.manifest_digest` re-bound. Local gates: see
worklogs/umdr66_gates.log. CI and the battery are read from the API
after the push and recorded in CLOSE_EVIDENCE.json.

## 6. What this window does not do

1. The loop's selection does not steer the campaign (advisory only —
   by law, unchanged).
2. The loop's LLM context projection is not extended with the
   candidates' semantics (the registration carries the plan ids,
   signatures and cells; enriching the projection is a separate,
   brain-path decision).
3. External-target campaigns behave identically to loopback ones at
   this seam: the registration is target-independent.
