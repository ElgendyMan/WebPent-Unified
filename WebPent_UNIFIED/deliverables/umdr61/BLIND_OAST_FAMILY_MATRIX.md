# BLIND_OAST_FAMILY_MATRIX — UM-DR-61

## Report header (§10 contract)

- **Source revision:** v0.58.0 base `fd9d2148c498` + window commits `b227996` (opening) → `cb4c79582c5e`
- **Tested revision:** `cb4c79582c5e` on `umdr61-window` (the tree the lab cases ran on)
- **Evidence revision:** the same head — the measurement ran on the working tree at `cb4c79582c5e`; the raw record is `deliverables/umdr61/BLIND_OAST_FAMILY_EVIDENCE.json` (schema `webpent.umdr61.blind-oast-matrix.v1`)
- **Generated (UTC):** 2026-12-12T18:37:28.845270+00:00
- **Environment:** python 3.12.16; webpent.oast.server.OastCollectorServer (loopback 127.0.0.1, zone oast.test); webpent.oast.bridge.OastVerificationBridge (seven-part nonces)
- **Validators (the only confirmation authorities):** webpent.production.oob_validator + webpent.production.validators (the existing canonical set)
- **Guard:** webpent.cqa_v2.causal_guard.guarded_causal_evaluate (the existing authority)
- **Orchestrator (this window's layer):** webpent.production.blind_orchestrator (this window's layer)
- **Budget:** {"per_case_requests": "1 candidate + 1 control + 1 baseline (bounded; no spray)", "poll_timeout_seconds": 3.0, "probe_delay_seconds": "1.2 (the timing lab's measured delay only)"}
- **Tools:** {"harness": "tests/test_umdr61_blind_orchestrator.py fixtures"}
- **Raw evidence manifest:** 18 records, sha256 `b74c42a89225241d7ea68dacebd66abb4e7f06c7f4f4fe8f1cfc9d10625a0f64` — digests only, no raw secrets (the collector stores `body_sha256_16` previews)
- **The seven privacy controls, all measured:** spoofing (nonce binding), cross-binding replay (a different binding mints a different nonce), windowed nonces (a moved window mints a different nonce), out-of-window callbacks (the canonical window matcher drops them), duplicate callbacks (evidence-digest dedupe), shared DNS resolvers (leading-label routing), polluted provider logs (digest-only records)

## The authority boundary (the window's law)

A callback is an OBSERVATION, never a proof. Confirmation is the existing
differential: the candidate versus the baseline versus the independent
same-shape control, through the existing canonical validator, then through
the existing CausalGuard — no second server, no second collector, no
second confirmation authority. Command injection is DETECTION ONLY (a
bounded non-destructive canary; destructive shapes are refused fail-closed
and nothing is executed).

## The matrix

| Family | Status | Measured lab case (vulnerable / clean / replay) | Validator | Guard | Controls | Protection declared |
| --- | --- | --- | --- | --- | --- | --- |
| Blind SSRF (DNS/HTTP callback correlation) | implemented | vuln **confirmed** / clean **validator_refuted** / replay **confirmed** (fresh nonce: true) | `BLIND_SSRF` → CONFIRMED | CONFIRMED (CONFIRMED_CONTENT_DIFFERENTIAL) | all seven, measured (see header) | internal-address protection declared: an internal address is never inferred; the callback carries the observed host only |
| XXE (safe parser-behavior demonstration) | implemented | vuln **confirmed** / clean **validator_refuted** / replay **confirmed** (fresh nonce: true) | `XXE_OOB` → CONFIRMED | CONFIRMED (CONFIRMED_CONTENT_DIFFERENTIAL) | all seven, measured (see header) | external entities resolve to the collector zone only; no file:// or internal-resource probing |
| Blind SQLi (out-of-band channel) | implemented | vuln **confirmed** / clean **validator_refuted** / replay **confirmed** (fresh nonce: true) | `BLIND_SQLI` → CONFIRMED | CONFIRMED (CONFIRMED_CONTENT_DIFFERENTIAL) | all seven, measured (see header) | bounded DNS-exfil markers only (the oob_probe_payloads shapes); the callback is an observation |
| Blind SQLi (time-based) | implemented | vuln **confirmed** / clean **validator_refuted** / replay **confirmed** (fresh nonce: true) | `SQLI` → CONFIRMED | CONFIRMED (CONFIRMED_CONTENT_DIFFERENTIAL) | all seven, measured (see header) | the timing differential is the evidence (candidate delay vs baseline/control); bounded per-probe delay |
| Blind XSS (isolated callback + browser-context correlation) | implemented | vuln **confirmed** / clean **inconclusive** / replay **confirmed** (fresh nonce: true) | `XSS` → CONFIRMED | CONFIRMED (CONFIRMED_CONTENT_DIFFERENTIAL) | all seven, measured (see header) | the beacon is an observation; the confirmation is the unencoded executable reflection (the existing XSS validator) |
| Command injection (DETECTION ONLY — bounded canary) | implemented | vuln **confirmed** / clean **validator_refuted** / replay **confirmed** (fresh nonce: true) | `BLIND_SSRF` → CONFIRMED | CONFIRMED (CONFIRMED_CONTENT_DIFFERENTIAL) | all seven, measured (see header) | detection only: a bounded non-destructive canary; no arbitrary execution, no persistence; destructive shapes refused fail-closed |
| blind_template_injection | **not implemented** | — | — | — | — | named reason: no sound non-destructive proof contract distinguishable from reflected XSS in this window; deferred to the protocol window |
| blind_deserialization | **not implemented** | — | — | — | — | named reason: gadget-chain proof would require state mutation; a callback alone is an observation (WP-4) and cannot confirm a class |
| blind_ssti | **not implemented** | — | — | — | — | named reason: rendered-output proof requires a parser channel the lab does not carry; refusing to claim it without a measured contract |

## The six states (exactly one per result, measured per family)

```
provider_unavailable → arm refused (no window / provider down): nothing sent, nothing armed
no_callback_observed   → the callback channel stayed silent and the validator did not refute on the differential
callback_observed_unverified → a callback arrived but the validator/guard did not confirm it: an observation, not a proof
validator_refuted      → the existing canonical validator refuted (no callback / the control fired / the differential failed)
confirmed              → the existing validator CONFIRMED and the existing CausalGuard CONFIRMED the differential
inconclusive           → the triple was incomplete, the canary shape was refused, or the guard stayed inconclusive
```

## Honest notes (measured, not smoothed)

- The blind-XSS **clean** case reads `inconclusive` (not `validator_refuted`):
  the existing XSS validator does not fabricate a refutation when there is
  no reflection to deny — with no reflection there is no negative evidence,
  and the state machine keeps it out of `confirmed` either way. Zero
  promotions on every clean case across all six families is the measured row.
- The timing lab's delay (1.2s) is the only deliberate latency in the run;
  everything else is sub-millisecond loopback.
- The `not_implemented` rows are honesty, not failure: no sound,
  non-destructive proof contract exists for them in this window, and the
  matrix names the reason instead of silently skipping them.

