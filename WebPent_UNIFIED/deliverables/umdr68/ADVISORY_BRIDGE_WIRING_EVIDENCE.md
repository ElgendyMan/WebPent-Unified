# UM-DR-68 — the advisory bridge wiring: evidence (2026-12-23)

Window UM-DR-68 closes the candidate the umdr67 close named in these
words: "wiring an actual model into the loop's advisory step (the
projection is the bounded context; the wiring is a brain-path
decision)."

## 1. The gap, measured

Before this window ``ResearchControlLoop.step`` accepted an
``llm_selection_hint`` that nobody produced: the campaign called
``research_step()`` with no hint, and the loop's bounded context
projection (carrying the registered candidates and the ledger's own
verdicts since UM-DR-67) was computed and never handed to any model.

Measured on the live campaign path (a real ``run_campaign`` against a
loopback lab; pool of 3 plain hypotheses; the "before" side is the
same tree with the wiring dormant at its own seam — the exact
pre-window shape):

| measure | before | after |
| --- | --- | --- |
| decisions | 3 | 3 |
| advisory consulted | **False** | **True** |
| advisory sources | ['pre-window-dormant'] | ['deterministic-mock'] |
| hint proposed (decisions) | 0 | 3 |
| hint honored (decisions) | 0 | 3 |
| executed selections (unchanged path) | 3 | 3 |
| bridge client configured | False | False |

## 2. The wiring (one module, one seam)

``AdvisorySelectionBridge``
(src/webpent/production/advisory_selection_bridge.py) reads the loop's
context projection at the campaign's Stage 1 and proposes ONE
selection hint for ``research_step``:

- **offline default (deterministic-mock):** with no LLM client
  configured — the engineering-verification mode, the gates' mode —
  the proposal is the first registered plan the LEDGER itself still
  allows (repeat_allowed and not closed by a clean negative). This is
  the ``llm_researcher`` idiom: the mock selection and the real
  selection share one bounded output schema;
- **REAL_API path:** with a client injected at the wiring point (the
  campaign's ``advisory_selection_bridge`` property) the same bounded
  schema goes to the real model. The prompt carries ids, signatures,
  cells and verdicts ONLY (never payload text, never hypothesis
  statements); the response is parsed fail-closed (malformed text
  yields no hint); the proposed id is validated against the
  projection's OWN registered ids — a hint the model never saw is
  dropped (injection-resistant); a provider failure raises an
  explicit ``REAL_API_ADVISORY_SELECTION_FAILED`` error, never masked
  by a mock fallback;
- the bridge's telemetry is structural only (hint, source, counters) —
  never the raw prompt or response.

## 3. The law that does NOT change

The hint is **ADVISORY ONLY**: ``step`` honors it solely within its own
adaptive order over the one experiment ledger — a hint outside that
order changes nothing (exit (c), the hard law). And the executed
experiment still comes from the deterministic selector (Stage 2): the
loop's decision is a recorded advisory artifact, never an execution
driver — which is why ``executed_selections`` is identical before and
after (3 = 3) and the battery path is
structurally unaffected.

## 4. Tests

`tests/test_umdr68_advisory_bridge_wiring.py` — 13 tests:

1. the deterministic mock proposes the first ledger-allowed plan
   (source, advisory_only and counters recorded);
2. nothing allowed means no hint (fail-closed offline);
3. a poolless projection still answers with a stable schema;
4. the REAL_API path flows a valid id through;
5. an unregistered id in the response is DROPPED (injection
   resistance);
6. malformed response text fails closed;
7. a provider failure raises the explicit REAL_API error;
8. the prompt is bounded and secrets-clean (hypothesis statements,
   headers and credential-like strings never enter it);
9. THE law at the loop's seam: a hint inside the adaptive order is
   honored; a hint outside it changes nothing; every decision records
   llm_advisory_only=True;
10. the live campaign's Stage 1 consults the bridge (the decision
    record carries the advisory_selection block; the campaign's
    hash-chained trace carries the source);
11. the executed path is unchanged offline (decisions execute, the
    deterministic selector drives them);
12. the offline default never touches a provider (source stays
    deterministic-mock on every decision);
13. a real client can be injected at the wiring point (the same
    bounded schema; the default wiring point stays provider-less).

The adjacent suites pass unchanged: umdr67 (the projection), umdr66
(the registration), umdr60 (rounds + chains), umdr65 (the header
bound) — 82 tests together.

## 5. Declared thaws and gates

Declared thaw (same-commit re-pin): `autonomous_validation_v1.py`
(the Stage-1 wiring, the advisory_selection record block and the lazy
bridge property). The new module
`src/webpent/production/advisory_selection_bridge.py` is a NEW file,
PINNED as a new manifest entry; its ONE broad handler (the REAL_API
advisory boundary) is registered in the broad-exceptions gate with the
rationale in docs/ACCEPTED_EXCEPTIONS_REGISTER.md (entry 17) — the
first local-gates run caught the unregistered handler (2 failures) and the
registration + pin closed it; the second run caught the undocumented
new manifest entry and the window's path joined the declared set in
tests/test_frozen_module_gate.py — the drift discipline held twice.
DR-009 regen
(`scripts/umdr68_regen_direct_io_inventory.py`: 1343 -> 1344 records,
+21/-20 — the thawed file's records re-stamped + the new module's
record; the window added no unapproved direct I/O: pin 31
unchanged); BUILD_INFO `provenance.manifest_digest` re-bound. Local
gates: see worklogs/umdr68_gates.log — the ruff ratchet held at
8123 = 8123 (the window's own new files linted clean; one I001 import
order auto-fixed). CI and the battery are read from the API after the
push and recorded in CLOSE_EVIDENCE.json.

## 6. What this window does not do

1. No real provider is configured by default: the offline
   deterministic-mock advisory is the shipped behavior; activating a
   real model is an injection at the wiring point (a deployment
   decision, not a code change).
2. The bridge never feeds the executed path: the deterministic
   selector drives execution exactly as before.
3. The loop's own selection logic is untouched (the adaptive order,
   the repeat guard and the clean-negative rule are the loop's own
   law, unchanged).
