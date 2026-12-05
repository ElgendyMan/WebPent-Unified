# UM-DR-58 — Report Proof Gate (P0-1) — specification and measured state

Status: IMPLEMENTED and verified locally on the working tree; NOT yet pushed
(the pinned `proof_bundle.py` thaw awaits this window's declared re-freeze
protocol and the push ritual). Honest label until that lands:
IMPLEMENTED_NOT_INTEGRATED into a pushed head.

## The law (program §3, P0-1)

`reporting/bounty_report.py::from_bundle()` must go through the legal path
(`validate_proof_bundle()` / `verify_seal()`); `proven` requires an APPLIED
CausalGuard `CONFIRMED` verdict bound to the same digests (a validator word
in conflict with CausalGuard is NOT proven or a refusal — never an OR); the
replay is executed under the same engagement/target/identity binding (never
inferred from a `deterministic` flag); everything fails closed on a missing
key, seal or binding; keys have a lifecycle; a detached Ed25519 attestation
lets an outside party verify without the HMAC secret; the claim is checked
semantically; and readiness distinguishes `evidence_complete` /
`human_review_required` / `submission_ready`.

## Modules

| Module | Role | Frozen? |
| --- | --- | --- |
| `src/webpent/utils/audit_keys.py` (NEW) | keyring parsing, seal/verify, trust labels, the legacy selection | free; enters the manifest at re-freeze |
| `src/webpent/models/proof_bundle.py` | `_compute_authenticity_tag` consults the ring first; `verify_seal` verifies with the key the bundle NAMES | PINNED — declared thaw (D2) |
| `src/webpent/reporting/proof_trust.py` (NEW) | the gate: seal → replay → authority → semantics → readiness → attestation | free |
| `src/webpent/reporting/bounty_report.py` | `from_bundle` delegates to the gate; the word-reading OR is deleted | free |
| `src/webpent/reporting/export.py` | every export carries the measured trust block + the full attestation | free |

`cryptography==50.0.0` is a DECLARED direct dependency (pyproject + the
lock's `webpent` entry, both the package list and `requires-dist`);
`uv lock --check` exits 0 with uv 0.13.12 (CI runs uv 0.13.9 — to be read
from the CI result of the pushed head).

## Gate order and reason codes (first failure wins)

1. `bundle_not_sealed` → 2. `seal_verification_failed` (SHA-256 integrity
   AND HMAC; a malformed keyring fails closed here) → 3. `bundle_not_usable`
   (no evidence references / digests) → 4. key trust:
   `keyring_misconfigured` / `development_key_untrusted` /
   `authenticity_key_unknown` → 5. `evidence_shape_invalid` (exactly the
   recorded triple) → 6. `replay_binding_incomplete` →
   7. `replay_binding_mismatch` (engagement, finding, target, scope,
   identity, seal digest) → 8. `replay_failed` (the payloads do not
   reproduce the sealed digests) → 9. `no_causal_guard_adjudication` →
   10. `adjudication_digest_mismatch` (the supplied evidence is not the
   evidence that was adjudicated) → 11. `causal_guard_not_confirmed`
   (sealed verdict, or the RE-ADJUDICATED verdict) →
   12. `validator_conflicts_with_causal_guard` (never OR) → 13. semantics:
   `placeholder_field`, `expected_actual_not_explicit`,
   `step_request_digest_unbound`, `step_target_mismatch`,
   `identity_role_ungrounded`, `remediation_not_root_cause_specific`,
   `severity_unjustified`.

An ABSENT validator decision is not a conflict: it caps readiness at
`human_review_required` and is named in the report (`validator_decision_not_recorded`).

## Readiness (measured)

- `evidence_complete`: steps 1–13 hold.
- `human_review_required`: plus `human_review_not_recorded` (no review, or
  a review without a reviewer id), `human_review_does_not_approve_this_claim`
  (decision ≠ `approved_for_submission`, or a digest ≠ this claim's content
  digest), `attestation_key_not_configured`, `validator_decision_not_recorded`.
- `submission_ready`: none of the above; the Ed25519 attestation is signed
  over the canonical binding digest with `WEBPENT_REPORT_SIGNING_KEY` — a key
  separate from the HMAC secret. `verify_attestation(binding, attestation,
  public_key_b64=...)` takes the PUBLISHED key as an explicit argument and
  never reads a key from the report; a forged report that ships its own
  key fails against the published key. The verify boundary catches exactly
  `(ValueError, TypeError, InvalidSignature)` — bad base64, wrong-length
  key, wrong types, failed signature — and NOTHING else: an unavailable
  attestation library raises `ReportRefusedError
  ("attestation_library_unavailable")` instead of quietly returning
  `False`, so an environment failure never reads as tampering.

## What the tests pin (`tests/test_umdr58_report_proof_gate.py`, 147 tests)

The fixture (`tests/umdr58_proof_fixture.py`) produces a REAL confirmed case
through production code (CausalGuard adjudication by `verify_replay_evidence`,
which builds and seals the bundle). Every refusal is produced by re-sealing
altered evidence or prose with the process's OWN audit key, so the seal and
the HMAC verify and only re-measurement can refuse:

- the exact pre-58 failure — validator word CONFIRMED, sealed CausalGuard
  verdict REFUTED — is refused (`causal_guard_not_confirmed`);
- the strongest shape — an audit-key holder recomputes the guard digests for
  the PATCHED target and seals a CONFIRMED verdict over them — is refused by
  the re-adjudication alone (`causal_guard_not_confirmed`);
- validator absence caps readiness; a validator conflict refuses;
- replay is executed: tampered evidence, a substituted negative control,
  another engagement's binding, an incomplete binding, a foreign identity
  context are each refused by name;
- key lifecycle: the active key id is written into the bundle, rotation keeps
  old bundles verifiable, revocation / expiry / an unknown id end
  authenticity, a malformed ring fails closed for sealing AND verification,
  the ring-less tag is byte-identical to the legacy selection;
- a bundle sealed with the public development key is refused
  (`development_key_untrusted`);
- every export (Markdown, HTML, JSON) carries the trust block and the
  attestation byte-for-byte, after the default redaction.

`tests/test_umdr57_w4_engagement_and_reporting.py` (20 tests) was re-bound to
this contract — STRENGTHENED, not weakened: its old fixture was a bundle that
merely said `sealed=True` with a made-up digest and produced a "proven"
report; every W4 assertion now runs on the real case and the old shapes are
refused by reason code.

Measured locally: 147 + 20 tests green; with the HMAC authority
(`team1_acceptance/test_hmac_proof_authority.py`), the confirmation authority
(`test_umdr35_confirmation_authority.py`), `test_engagement_report.py` and
the evidence-accounting suite: 229 passed. Ruff: 0 findings in every new or
changed free file.

## Corrected measurement (supersedes an earlier note)

Under pytest the suite's conftest key (56 characters) IS picked up: test
bundles carry `settings_audit_key_v1`. The PUBLIC development fallback key is
reached only when no operator key is configured at all (the out-of-the-box
dev/lab configuration) — pinned by two tests. The fallback passes every
length check; only the gate's trust label names it.

## Not done yet (named)

The re-freeze protocol (re-pin `proof_bundle.py`, pin `utils/audit_keys.py`,
DR-009 regeneration, the thaw set in `tests/test_frozen_module_gate.py`, the
`manifest_digest` re-bind), the ritual push, CI on this head, the battery,
and the BUILD_INFO re-bind. Until the push lands this package is not part of
any released head.
