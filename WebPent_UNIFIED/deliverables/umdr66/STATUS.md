# UM-DR-66 STATUS (2026-12-18)

## The window's state
- WP-1 `436d6b1`: battery 55 **success** (juiceshop 16/0 280.191s —
  zero result regressions vs battery 54's 16/0; elapsed INSIDE the
  historical band 219.9-340.9s over batteries 50-55, read from the
  API). CI 272 on the head was in progress at this write — the next
  session's first API read concludes it (fix-first if red).

## What the window delivered
The campaign's round now REGISTERS its plans in the research loop
before any decision runs (candidate_id = the plan id, signature = the
plan's experiment_sig, cell = its coverage_cell), so stage 1's
loop-level orders (legacy_order/adaptive_order) are POPULATED on the
live campaign — measured: before 0 of 3 decisions carried populated
orders; after 3 of 3, with 3 distinct plan ids and exactly 3 registered
candidates. The law unchanged: the loop's decision stays ADVISORY
ONLY — the selected plan of every decision is the campaign's OWN
selector's choice.

7 new tests on the live campaign path; 92 across the adjacent suites
(umdr60 rounds+chains, umdr65 header bound, the ritual's contract
tests). Declared thaw: campaign_rounds.py re-pinned in the same commit;
DR-009 regen +7/-6 (pin 31); BUILD_INFO manifest_digest re-bound.

## Evidence
LOOP_CANDIDATE_REGISTRATION_EVIDENCE.md +
EVIDENCE/loop_candidate_registration_matrix.{json,md};
CLOSE_EVIDENCE.json.
