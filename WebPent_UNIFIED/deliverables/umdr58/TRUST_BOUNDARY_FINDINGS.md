# UM-DR-58 — Trust Boundary Findings (the window's own audit register)

The window's mandate: audit the TRUST BOUNDARIES of the report path
and the campaign authority — and correct, with measurement, the
dev-key claim an outside reading of the code makes. Every row below is
measured against the current tree (post WP-b … WP-h) with the command
or file evidence named.

## The trust boundaries (as they stand after this window)

| Boundary | Secret material | Where it lives | Who verifies it | Measured state |
| --- | --- | --- | --- | --- |
| The bundle seal (HMAC) | the audit secret key (env `WEBPENT_AUDIT_SECRET_KEY` or settings) — now a VERSIONED RING (`WEBPENT_AUDIT_KEYRING`) | `utils/audit_keys.py` (manifest-pinned, env-only I/O) | `ProofBundle.verify_seal` with the key the BUNDLE names; key ids, rotation, revocation and windows enforced | WP-b: 147-test proof gate; the ring-less path is byte-for-byte the legacy behavior |
| The report attestation (Ed25519) | the report-signing seed (`WEBPENT_REPORT_SIGNING_KEY`) — SEPARATE from the HMAC secret | the operator's environment; never a tracked file | `proof_trust.verify_attestation` against the PUBLISHED key (an explicit argument — a forged report cannot ship its own key) | WP-b: detached attestation over the canonical binding digest; the verify boundary catches exactly `(ValueError, TypeError, InvalidSignature)` |
| The operator authorization (Ed25519) | the operator's signing seed (`WEBPENT_AUTHORIZATION_SEED_B64`, out of band) | the operator's environment | `operator_authorization.verify_operator_authorization` against the EXPLICIT public key; unsigned fields refused | WP-c: 63-test conformance suite; strict mode makes the bare-URL grant impossible |
| The engagement session | the acquired session artifact (headers/cookies) | the worker-only vault (`auth/reauth_vault.py`), encrypted, TTL-bound, never checkpointed | `lookup_bound_session`'s binding check (engagement + origin + freshness) BEFORE any release | WP-d: 13-test resume suite; the explicit `session_unavailable` reasons |
| The re-auth secret | the operator's password | the worker-only vault (sealed at launch, cleared at exit) | `unseal_reauth_secret` (unchanged) | pre-existing; `clear_reauth_secret` now revokes the bound session too |

## The corrected dev-key finding

**The claim an outside reading makes:** "the trust chain seals with a
hardcoded development key."

**The measured reality (the claim is TRUE in dev mode — and the
severity is the part that was misread):** with no operator key
configured, `utils/crypto.py:_get_audit_key` derives a stable,
deterministic, **publicly-known** dev key (its own docstring: sealing
"HMAC'd with a publicly-known key" — the runtime warning says the same
to the operator). That branch is reachable ONLY in dev mode: the
settings layer hard-stops at startup when `auth_enabled=True` or a
strict profile is active, so production either has a real key or
refused to start. And the key can never masquerade as authority:

- every tag it produces carries the LITERAL key version
  `development_fallback` (`DEVELOPMENT_FALLBACK`,
  `utils/audit_keys.py:52`) — the bundle names its own key family;
- `utils/audit_keys.seal_key_source`'s trust labels state the
  semantics: "a tag under a public key proves nothing to a third
  party, because anyone can compute it";
- WP-b's key RING (`WEBPENT_AUDIT_KEYRING`) makes the sealing key
  explicit, versioned, rotatable and revocable for every configured
  deployment, and `verify_seal` verifies with the key the BUNDLE names.

**The corrected verdict:** not "a leaked secret in code" but "a NAMED
PUBLIC dev-mode key, unreachable in production, labeled on every tag
it makes" — the honest correction of the finding's severity, with the
measured evidence: `grep -n "_get_audit_key" src/webpent/utils/crypto.py`
(the dev-branch docstring and its startup-guard reasoning) and
`seal_key_source`'s trust-label contract in `utils/audit_keys.py`.

## The residual boundaries (named, for the later windows)

- The vault's shared-store persistence (`WEBPENT_REAUTH_VAULT_SHARED_STORE`)
  is opt-in and outside this window's declared scope; the bound session
  is worker-memory only (a restart reports `session_unavailable:
  not_found` explicitly — the honest outcome).
- The CLI/spine/lane launch paths adopt the authorization binding in a
  LATER round (strict mode fails them closed at the setter meanwhile) —
  register D6's named deferral.
- The response-byte ceiling was measured not admissible on the current
  read path (register D12) — the LLM-side ceilings bound what reaches a
  provider context instead.
