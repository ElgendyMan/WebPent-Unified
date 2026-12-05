# UM-DR-58 — Authorization Authenticity Spec (P0-2, WP-c)

The engagement scope must be granted by an AUTHENTIC operator
authorization, not by a bare URL string typed at launch. Before this
window, `set_engagement_target_hosts(target.url, ...)` was the grant: any
code path that reached the chokepoint could widen the campaign's network
authority, and the grant carried no operator identity, no methods, no
exclusions, no validity window and no authenticity.

## The canonical manifest (`webpent.authorization.v1`)

```json
{
  "schema": "webpent.authorization.v1",
  "engagement_id": "eng-2026-12-05-001",
  "operator_id": "operator-1",
  "entries": [
    {
      "origin": "http://192.0.2.10/app",
      "methods": ["GET", "POST"],
      "exclusions": ["/app/admin"],
      "not_before": "2026-12-05T00:00:00Z",
      "not_after": "2026-12-06T00:00:00Z"
    }
  ],
  "attestation": {
    "algorithm": "ed25519",
    "key_id": "operator-key-1",
    "manifest_digest": "sha256:<64 hex>",
    "signature": "<base64, 64 bytes>"
  }
}
```

- `engagement_id` / `operator_id` / `attestation.key_id`:
  `^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`.
- `entries`: 1–8. Each `origin` is an absolute HTTP(S) URL — no
  userinfo, no query, no fragment, port 1–65535. `methods` (optional)
  are uppercase verbs from {GET, POST, PUT, PATCH, DELETE, HEAD,
  OPTIONS}; empty = all. `exclusions` (optional, ≤32) are absolute path
  prefixes. `not_before` / `not_after` are REQUIRED, strict ISO-8601 in
  UTC (naive or non-UTC offsets are refused), and the window is
  non-empty.
- **No unsigned field may ride along**: any key outside
  {schema, engagement_id, operator_id, entries, attestation} — or
  outside an entry's/attestation's declared keys — is refused. The
  attestation covers the canonical core only; a field the operator did
  not sign must never reach a consumer.
- The `attestation` is a DETACHED Ed25519 signature over the canonical
  core digest (`canonical_digest` from `utils/audit_keys.py` —
  sorted-key compact JSON). The public key is NEVER read from the
  manifest: a forged manifest cannot ship its own key.

## The signing flow (`scripts/sign_operator_authorization.py`)

The operator writes the unsigned core, then signs with their Ed25519
seed — which is read from `WEBPENT_AUTHORIZATION_SEED_B64` and never
appears on the command line (shell history is a secret sink). The
script validates the unsigned manifest fail-closed BEFORE signing,
prints the public key, and writes the signed manifest. The program
itself never holds the operator's signing seed at verification time.

## The binding environment (the worker's launch path)

| Variable | Meaning |
| --- | --- |
| `WEBPENT_AUTHORIZATION_MANIFEST` | a file path OR an inline JSON document |
| `WEBPENT_AUTHORIZATION_PUBKEY_B64` | the operator's Ed25519 public key (base64, 32 bytes) |
| `WEBPENT_AUTHORIZATION_REQUIRED` | strict mode ("1"/"true"/"yes"/"on"): the legacy bare-URL setter REFUSES |

A configured-but-invalid manifest ABORTS the engagement (fail-closed):
the worker's `_bind_launch_engagement` propagates the refusal. With no
manifest configured, today's bare-URL grant stands (or refuses in
strict mode). When a manifest is bound, it IS the authority: companion
origins and extra hosts from the launch call are NOT unioned in — they
belong IN the manifest, where the operator signed them.

## Failure modes (stable reason tokens, all fail-closed)

`authorization_schema_mismatch`, `authorization_unknown_field`,
`authorization_engagement_id_malformed`,
`authorization_operator_id_malformed`, `authorization_entries_required`,
`authorization_too_many_entries`, `authorization_entry_malformed`,
`authorization_origin_required|malformed|has_userinfo|
has_query_or_fragment|port_malformed|too_long|host_required`,
`authorization_methods_malformed`, `authorization_method_unknown`,
`authorization_exclusions_malformed`, `authorization_exclusion_malformed`,
`authorization_window_required|malformed|not_utc|empty`,
`authorization_attestation_required`,
`authorization_algorithm_unsupported`, `authorization_key_id_malformed`,
`authorization_digest_malformed`, `authorization_signature_required|
malformed`, `authorization_digest_mismatch`,
`authorization_public_key_required|malformed`,
`authorization_signature_invalid`, `authorization_library_unavailable`,
`authorization_not_currently_valid`, `authorization_clock_naive`,
`authorization_manifest_not_configured|unreadable|not_json`,
`authorization_public_key_not_configured`.

The verification boundary catches exactly
`(ValueError, TypeError, binascii.Error, InvalidSignature)` — the lazy
`_ed25519_verify_errors()` tuple; an unavailable attestation library
RAISES `authorization_library_unavailable` instead of quietly
verifying-as-false (the same law as the report proof gate's
`verify_attestation`).

## Measured state (this round)

`tests/test_umdr58_scope_transport_conformance.py`: 63 tests — real
Ed25519 sign/verify (no mocked verifiers), a tampered entry, a forged
signature, an unsigned riding field, window boundaries, an expired and
a not-yet-valid authorization, the explicit-public-key rule, and the
environment loading. All green.
