# UM-DR-67 STATUS (2026-12-18)

## The window's state
- WP-1 `5ff41f7`: battery 57 **success** (juiceshop 16/0 239.851s —
  zero result regressions vs battery 56's 16/0; faster by 10.040s; the
  job-log scan clean: 0 refused/not_dispatched). CI 274 on the head was in progress at this write — the next session's first API read concludes it (fix-first if red).

## What the window delivered
The registered candidates' semantics joined the loop's LLM context
projection: every registered candidate with its candidate_id,
signature and coverage_cell plus the LEDGER's own eligibility verdicts
(repeat_allowed, cell_closed_by_clean_negative) read live from the one
experiment ledger — the advisory context states what is registered AND
what the evidence allows. Bounded by MAX_LLM_CONTEXT_ENTRIES; ids and
verdicts only (no payload text); ADVISORY ONLY — the selection stays
the loop's own adaptive order, never taken from the projection.

6 new tests on the live campaign path; 76 across the adjacent suites
(umdr66 registration, umdr60 rounds+chains, umdr65 header bound).
Declared thaw: research_loop.py re-pinned in the same commit; DR-009
regen +0/-0 (pin 31); BUILD_INFO manifest_digest re-bound.

## Evidence
REGISTERED_CANDIDATES_PROJECTION_EVIDENCE.md +
EVIDENCE/registered_candidates_projection_matrix.{json,md};
CLOSE_EVIDENCE.json.
