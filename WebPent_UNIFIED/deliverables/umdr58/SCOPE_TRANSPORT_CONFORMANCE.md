# UM-DR-58 — Scope→Transport Conformance (P0-2, WP-c)

One decision point, one authority. `shared/engagement_scope.py` is the
chokepoint every transport already consults
(`is_engagement_origin_allowed` — measured: 5 decision sites in
`shared/http.py`); this round the AUTHORITY behind that decision becomes
a verified operator authorization, and the subprocess tools preflight the
same decision.

## What every transport inherits (unchanged seams)

`is_engagement_origin_allowed(url, method=...)` — per egress mode:

- `ENGAGEMENT` (a bound authorization or legacy declaration): a valid
  policy set is REQUIRED (missing/corrupt denies — fail-closed). A
  request is allowed only when ONE policy matches exactly:
  scheme + host + effective port + path prefix (segment boundary),
  **minus the entry's exclusions** (segment boundary; `/` denies the
  whole origin), **inside the entry's window measured NOW** (a stale
  context denies), and the method (empty = all).
- `CONTROL_PLANE`: only the explicitly declared first-party
  destinations; campaign permissions never inherit.
- `NONE` with an engagement active ANYWHERE in the process: the context
  was LOST (a raw thread does not inherit contextvars) — deny.

No transport file was touched: the semantics land inside the chokepoint,
so the httpx transports, the Playwright route guard, the redirect guard
and the loopback exemption all enforce the manifest's exclusions,
methods and windows without knowing a manifest exists.

## The binding

`bind_operator_authorization(authorization, public_key_b64=...)`:
verify first (digest, signature, ≥1 currently-valid entry), then set the
atomic `EngagementContext` with `scope_fingerprint` = the manifest's
canonical core digest and `authorization_context_id` = its engagement id
— the two fields the context has carried empty since UM-DR-34. Nested
engagements restore exactly (the structured token). The manifest IS the
authority: launch-time companion origins are not unioned in.

Strict mode (`WEBPENT_AUTHORIZATION_REQUIRED`, default OFF) makes the
legacy bare-URL setter REFUSE (`engagement_strict_authorization_required`)
— no launch path can widen authority without a verified manifest. The
CLI/spine/lane launch paths do not call the binding yet: in strict mode
they fail closed AT THE SETTER (the measured behavior; adopting the
binding there is a later round's declared thaw if a battery measures the
need).

## The subprocess-tool preflight (`assert_scope_origin`)

sqlmap and dalfox ran their scope gate at the HOST level
(`is_engagement_target_host`) — an operator exclusion, a refused method
or a stale window was invisible to it, and a subprocess tool bypasses the
httpx transport entirely. Both wrappers now apply the FULL origin
decision (`assert_scope_origin(url)`) after the host gate, BEFORE any
subprocess is spawned, with the same `ToolExecutionError` refusal shape
(returncode 126, no scan performed). Refusal tokens:
`scope_origin_refused:invalid_context|out_of_scope|control_plane|
context_lost`.

Measured consequence (recorded, not silently absorbed): three legacy
dalfox fixtures declared a BARE host (`127.0.0.1`) while scanning a
non-default port (`http://127.0.0.1:9/x`) — the transport decision
would have denied that URL all along (UM-DR-34 §3.3: a bare host binds
to the default HTTP(S) ports only); the fixtures now declare the exact
origin they scan (`tests/test_e2e_dalfox_v3_url_flag.py`).

## The worker's launch binding

`pentest_worker._bind_launch_engagement(target_url, additional_origins,
extra_hosts)` — the ONE seam both the run path and the resume path call:
a configured manifest binds (verified, fail-closed on any refusal — the
engagement ABORTS); no manifest keeps today's behavior; strict mode
refuses. The worker's two `set_engagement_target_hosts` call sites were
replaced by this helper; nothing else in the launch flow changed.

## The conformance suite (`tests/test_umdr58_scope_transport_conformance.py`)

63 tests, every signature REAL (cryptography's Ed25519):

1. manifest parsing (17 tests — schema, ids, entries, origins,
   methods, exclusions, windows, attestation, unsigned fields),
2. attestation verification (8 — a tampered entry, a forged signature,
   the explicit public key, expiry, not-yet-valid, mixed windows),
3. policy semantics (7 — exclusion boundaries, the root exclusion,
   stale windows, methods, ambiguity, legacy parity),
4. the binding (7 — authority fields, the transport decision, tamper,
   no-union, nested restore, strict mode on/off),
5. the preflight (6 — in-scope, excluded, stale, context-lost, legacy
   posture, control plane),
6. the worker binding (4 — valid, invalid-aborts, legacy, strict),
7. the tool preflights (4 — sqlmap/dalfox reach the tool in scope;
   excluded paths and stale windows never spawn a subprocess),
8. the environment loading (4 — inline JSON, a file, a missing key, an
   unreadable manifest).

Regression net: the 39 engagement-scope-dependent suites re-run on this
tree — 1091 passed (the three dalfox fixtures above corrected); the
conformance suite itself 63 passed.
