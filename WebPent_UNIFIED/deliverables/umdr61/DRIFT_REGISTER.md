# UM-DR-61 window register (the window's own decisions and measured verdict)

The MAIN lineage register is `WebPent_UNIFIED/DRIFT_REGISTER.md` (the
opening entry there, `b227996`, carries the decision verbatim and the
expected thaws). This register records the window's own close.

## The work packages, measured

| WP | Contract | Measured result |
| --- | --- | --- |
| WP-1 | the class-specific blind orchestration layer over the existing stack — no second server/collector/authority | `src/webpent/production/blind_orchestrator.py` (NEW, never frozen — no thaw needed); consumes `OastVerificationBridge` + the existing local collector + `validate_blind_oob_confirmation`/`run_validator` + `guarded_causal_evaluate` |
| WP-2 | only families with a sound non-destructive proof contract; the rest named `not_implemented` | 6 implemented families measured live (SSRF, XXE, SQLi-OOB, SQLi-timing, blind XSS, command-injection detection-only); 3 named not-implemented with their reasons in the matrix |
| WP-3 | the nonce bound to engagement/target/identity/experiment/window together | `_nonce_for` MACs all seven parts; a moved window mints a different nonce; a binding without a window refuses arming fail-closed (`tests/oast/test_nonce_binding.py`, 12 tests) |
| WP-4 | a callback is an observation, never a proof | the state machine: a callback without a validator/guard confirmation lands in `callback_observed_unverified`; the guard demotes a validator-confirmed candidate when it sees no differential |
| WP-5 | the seven privacy controls, each with its named test | `tests/test_umdr61_blind_orchestrator.py::TestTheSevenPrivacyControls` — spoofing, cross-binding replay, expired windows, out-of-window callbacks, duplicates, shared DNS resolvers, polluted provider logs |
| WP-6 | the six states, exactly one per result, no mixing | each state produced by its own measured scenario; the mapping never produces a state outside the directive's six |
| WP-7 | local/operator OAST first; OAST-off is fail-closed with no side effects, prior graph shape | the layer arms nothing and sends nothing when arming is refused; `wire_oast_correlation` adds exactly the two prior edges (the direct edge untouched); the node's disabled status is the prior shape |

## The deliverables (§10 item 14 + this window's layout)

- `deliverables/umdr61/BLIND_OAST_FAMILY_MATRIX.md` — the matrix, every
  row read from the live measurement; the report header carries the
  source/tested/evidence revisions, environment, tools, budget, date
  and the raw evidence manifest digest.
- `deliverables/umdr61/BLIND_OAST_FAMILY_EVIDENCE.json` — the machine
  record of the live measurement (18 records: per family a vulnerable,
  a clean and an independent-replay run; digests only, no secrets).
- `deliverables/umdr61/FULL_SUITE_EVIDENCE.json` — the full-suite record
  on the exact tested head (written by the suite run, bound by the
  re-freeze).
- `deliverables/umdr61/FIELD_CAMPAIGN_RECORDS/battery_runNN/` — the
  battery record on the tree (its number read from the API at dispatch).

## Deviations from the opening, named

1. The opening declared a possible thaw of `shared/oob_provider.py`
   and/or `production/validators.py`. NEITHER was needed: the layer
   consumes the provider through the bridge and the existing validator
   registry keys (BLIND_SSRF/XXE_OOB/BLIND_SQLI/XSS/SQLI) as they are.
   The two pins are untouched — the frozen manifest still matches.
2. `bridge.py` is NOT pinned (the opening's survey measured that), so
   the WP-3 extension rode a normal edit + the DR-009 regen for the
   four shifted lines (same sites, no new site).
3. The XSS clean case reads `inconclusive` (not `validator_refuted`):
   the existing XSS validator does not fabricate a refutation without
   a reflection to deny — zero promotions holds either way; the matrix
   records the state honestly.
4. The control now carries its OWN nonce (`ctrl-<nonce>`): the canonical
   validator's `control_callback_fired` rule needs the control's own
   token to catch a self-phoning (noise) target — measured in the
   noise-target test.

## Residuals carried forward

1. A real-field blind case: every measurement of this window is on the
   loopback lab (the field windows are UM-DR-64A/B/C, by the program).
2. The blind families ride the layer through explicit probe contracts;
   wiring the layer's results into the live campaign trace (the
   Stage-1 advisory feed) is a later window's wiring, not this one's
   (this window's law was plumbing-to-coverage, measured E2E through
   the real collector).
3. `blind_template_injection` / `blind_deserialization` / `blind_ssti`
   stay not-implemented until a sound non-destructive proof contract
   exists for them — named in the matrix, never silently skipped.


## The close (2026-12-13 13:27Z)

**Verdict: CLOSED** on the measured records: 18 family records,
10717/10717/10708/
0 on `9cf2b306a82d` (tree_clean
TRUE), battery 46 green on main `379f6b67231b`
(zero regressions vs battery 44). The head this closes on: `dbe9347dccdb`.
