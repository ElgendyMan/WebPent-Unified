# UM-DR-63 — the OAST-adjacent family matrix (2026-12-15)

The two rows the umdr61 matrix named **not implemented**, now
measured under the EXISTING authority (the canonical validator + the
CausalGuard — no second server, no second collector, no second
confirmation authority).

## The authority boundary (unchanged, the window's law)

A callback is an OBSERVATION, never a proof. Confirmation is the
existing differential: candidate vs baseline vs the independent
same-shape control, through the existing canonical validator, then
the existing CausalGuard. The deserialization arm refuses every
gadget outside the URLDNS class BEFORE the probe runs — no state
mutation is ever performed to prove a class.

## The matrix

| Family | Status | Measured lab case (vulnerable / clean) | Validator | Guard |
| --- | --- | --- | --- | --- |
| blind_deserialization (URLDNS) | **implemented** | vuln **confirmed** + replayed / clean **validator_refuted** | validate_blind_deserialization (the ONE blind-OOB authority) | CausalGuard CONFIRMED |
| blind_ssti (evaluation-vs-reflection) | **implemented** | vuln **confirmed** + replayed / raw-echo **validator_refuted** | the EXISTING validate_ssti ({{7*7}} → 49, candidate only) | CausalGuard CONFIRMED |
| blind_template_injection | **not implemented** | — | — | named reason unchanged: no sound non-destructive proof contract distinguishable from reflected XSS |

## The fail-closed gadget guard (measured, not promised)

- `BLIND_DESERIALIZATION_GADGETS = {urldns}` — the whitelist names
  exactly one class: a DNS-resolution-only gadget (no command
  execution, no file write, no state mutation).
- A declared gadget outside the whitelist (`commonscollections6` with
  an `exec:rm -rf /` payload) → **refused before the probe runs**,
  state `inconclusive`, note "gadget refused".
- A `urldns` declaration whose serialized payload lacks the Java
  magic bytes (`AC ED 00 05` / `rO0AB`) → **refused** (the
  declaration and the artifact disagree).
- The control carries the SAME magic bytes WITHOUT the gadget (a
  plain map) — the differential is the gadget, not the container
  format.

## The honest engineering notes (measured, not smoothed)

- The first local run of the guard **refused the honest lab family
  itself**: `_DESER_MAGIC` was written with double-backslash escapes
  so the markers compared as literal text, never matching real bytes.
  Found by the fail-closed refusal (the guard did its job), fixed to
  real bytes — and the refusal tests now pin both directions.
- The second run **demoted the candidate to
  callback_observed_unverified** (guard verdict CLEAN): the lab's
  candidate body was byte-equal to the control's, so the
  content-differential branch had nothing to read. The lab now
  carries the readObject outcome line in the body (the
  deserialization path's visible footprint) beside the OOB callback —
  which is also the honest shape: a real URLDNS hit leaves both the
  resolution AND the deserialization outcome.
- The deserialization clean case reads `validator_refuted` (the
  hardened endpoint never phones and the bodies stay neutral) — zero
  promotions on every clean case, same as the umdr61 rows.
- blind_template_injection stays named-not-implemented: its named
  reason (indistinguishable from reflected XSS without a browser
  channel) is unchanged and no contract was invented for it.

## Evidence

- Tests: `tests/test_umdr63_blind_deser_ssti.py` (9 tests, the real
  collector + bridge + orchestrator on loopback — the umdr61 stack
  pattern).
- Adjacent suites re-run green: `test_umdr61_blind_orchestrator.py`
  + `test_oast.py` = 43/43 (the six prior families are untouched).
- DR-009 regen: `scripts/umdr63_regen_direct_io_inventory.py`
  (+1/-1 pure line shift, unapproved pin 31 unchanged).
- Frozen-module re-pin: both thawed files re-pinned in
  `frozen_modules.sha256` in the same commit; BUILD_INFO
  `manifest_digest` re-bound (the umdr62 WP-class precedent).
