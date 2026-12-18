# UM-DR-67 — the registered-candidates projection: evidence (2026-12-18)

Window UM-DR-67 closes the candidate the umdr66 close named in these
words: "The loop's LLM context projection is not extended with the
candidates' semantics (the registration carries the plan ids,
signatures and cells; enriching the projection is a separate,
brain-path decision)."

## 1. The gap, measured

Before this window ``ResearchControlLoop.llm_context_projection``
carried the graph's hypotheses, open questions and the portfolio state
— but NOT the registered candidates: an advisory reader saw the
evidence graph yet not WHAT the campaign registered or what the ledger
allows. Since UM-DR-66 the campaign registers its plans in the loop;
this window makes that registration VISIBLE in the bounded advisory
context.

Measured on the live campaign path (a real ``run_campaign`` against a
loopback lab; pool of 3 plain hypotheses; the "before" side is the
same tree with the block stripped at its own seam — the exact
pre-window shape):

| measure | before | after |
| --- | --- | --- |
| decisions | 3 | 3 |
| projection has the registered_candidates block | **False** | **True** |
| registered entries visible | 0 | 3 |
| entries carry the ledger verdicts | False | True |
| loop candidates registered (unchanged seam) | 3 | 3 |

## 2. The block (one law, one seam)

Every registered candidate joins the projection with:

- **candidate_id / signature / coverage_cell** — the same design
  language the campaign's selector and the ledger's repeat guard read
  (the UM-DR-66 registration's own fields);
- **repeat_allowed** and **cell_closed_by_clean_negative** — the
  LEDGER's own eligibility verdicts, read live from the one experiment
  ledger the campaign's feedback port writes: the advisory context
  states what is registered AND what the evidence allows.

The block is bounded by ``MAX_LLM_CONTEXT_ENTRIES`` like every other
block (a pool larger than the bound lists the first MAX and the count
field states the true total); the values are ids, signatures, cells
and booleans only — no payload text, no headers, no target bodies. A
loop with nothing registered projects an EMPTY list, never a missing
key (the reader's contract is stable).

## 3. The law that does NOT change

The projection is **ADVISORY ONLY** (the umdr60/umdr66 law): the
selection stays the loop's own adaptive order over the same ledger —
never taken from the projection. The projection informs; it does not
steer.

## 4. Tests

`tests/test_umdr67_registered_candidates_projection.py` — 6 tests on
the live campaign path:

1. the live campaign's projection carries the plans (the residual's
   own measure) with signature, cell and both verdicts per entry;
2. the block is bounded by MAX_LLM_CONTEXT_ENTRIES (35 extras list 30,
   the count field states 38);
3. nothing registered means an empty block, never a missing key;
4. the ledger verdicts flow into the projection (a failed design shows
   repeat_allowed=False; a clean-negative cell shows
   cell_closed_by_clean_negative=True);
5. the loop's own decision stays advisory (llm_advisory_only True; the
   selected candidate is its adaptive order's head);
6. the block carries no secret material (no payload text, no headers,
   no credential-like strings).

The adjacent suites pass unchanged: umdr66 (the registration),
umdr60 (rounds + chains), umdr65 (the header bound) — 76 tests
together.

## 5. Declared thaws and gates

Declared thaw (same-commit re-pin): `research_loop.py` (the projection
block). DR-009 regen +0/-0 (the window's file changed no I/O surface;
the record set is identical; unapproved pin 31 unchanged); BUILD_INFO
`provenance.manifest_digest` re-bound. Local gates: see
worklogs/umdr67_gates.log — the ruff ratchet held at 8123 = 8123 (the
window's own new file linted clean; one new E702 in the frozen file
was fixed before the gates ran). CI and the battery are read from the
API after the push and recorded in CLOSE_EVIDENCE.json.

## 6. What this window does not do

1. The projection does not steer anything (advisory only — by law,
   unchanged).
2. No LLM call is added: the projection is the bounded context the
   advisory seam would hand a model; wiring an actual model into the
   loop's step is a brain-path decision outside this window.
3. External-target campaigns behave identically at this seam: the
   block carries ids and verdicts, never target material.
