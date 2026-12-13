# FAMILY_DEPTH_MATRIX — UM-DR-62 (the protocol-depth window)

## Report header (§10 contract)

- **Source revision:** v0.59.0 base `2326ebd6` + window commits
  `48b7aa8` (opening) → `d79fea5` (the closing head of
  `umdr62-window`).
- **Tested revision:** `d79fea5e` on `umdr62-window` — the tree every
  lab case and coverage measurement ran on.
- **Evidence revision:** the same head — the measurements ran on the
  working tree at `d79fea5` with zero uncommitted bytes (gates
  EXIT=0 before the push).
- **Generated (UTC):** 2026-12-14 (the close session).
- **Environment:** python 3.12.16 on the recycled sandbox (loopback
  127.0.0.1 fixtures; uv-managed venv, `--no-install-project
  --extra dev`, hardlink mode — the disk law: the post-recycle cache
  refill precedes any suite run).
- **Families' plumbing (the only transports used):**
  `webpent.shared.http.make_safe_httpx_client` (OAuth depth, WAF
  model, smuggling raw seam) — the hardened client; the WebSocket
  family speaks its own protocol library `websockets` 16.1.1 through
  `webpent.websocket_testing` (scope-checked before any socket).
- **Budget (the plan's clause, every family):** bounded exchanges —
  the probes send ONE class-shaped request/case/message (no spray);
  the WebSocket package caps messages at 8/case, frames at 64 KiB,
  deadline 10 s; the WAF model sends exactly one benign baseline +
  one bounded class-specific probe; the smuggling pair rides the
  existing differential; OAuth depth sends exactly one exchange per
  case.
- **Tools:** the lab pairs in `tests/lab/umdr62/`
  (`graphql_authz_lab.py`, `oauth_depth_lab.py`, `websocket_lab.py`,
  the smuggling and WAF labs from WP-4/WP-5) + the coverage
  measurement in `tests/test_umdr62_wp6_dom_xss_coverage.py`.
- **Raw evidence manifest:** `FAMILY_DEPTH_EVIDENCE.json` (this
  directory) — digests only, no secrets.
- **The window's authority boundary (from the opening):** every
  verdict is a tri-state read from the OBSERVED exchange; a 2xx / a
  101 handshake alone is NEVER an authorization or confirmation
  claim; LLM explanation only AFTER the deterministic observation.

## The matrix

| Family | Status | Measured case (vulnerable / clean) | Controls | Verdict vocabulary |
| --- | --- | --- | --- | --- |
| GraphQL authorization depth (per-field, cross-identity, tenant) | implemented | no-authz lab: all three cases `executed_both`; authz lab: per-field and tenant `refused_second` | scope checker fail-closed (`graphql_deep_out_of_scope`); ledger record per send; operator flag `graphql_deep_flag_off`; honest tri-state | `executed_both` / `refused_second` / `inconclusive` |
| OAuth/OIDC depth (state binding, exact redirect_uri, PKCE, audience) | implemented | lax lab: all four `accepted_lax`; strict lab: all four `refused_strict` | every exchange through the hardened httpx client (SSRF fail-closed); engagement-scope loopback trust declared per fixture; verdicts read the response BODY, a 2xx alone never sufficient | `accepted_lax` / `refused_strict` / `inconclusive` |
| WebSocket first-class (handshake auth, per-message authz) | implemented | no-authz lab: tokenless handshake completes AND admin-shaped message answered (`executed` ×2); strict lab: handshake refused at HTTP 401, tokened handshake then admin message refused per message (`refused` ×2) | engagement origin policy checked BEFORE any socket opens (fail-closed, `ws scope refused`); budgets (8 messages/case, 64 KiB frames, 10 s); a 101 alone is never an authz claim | `executed` / `refused` / `inconclusive` |
| Request smuggling (CL.TE / TE.CL) — WP-4 | implemented | vulnerable pair confirms CL.TE and TE.CL; clean pair never confirms on either variant; the baseline is served identically on both labs (the differential's own control) | live pair FIRST (the plan's first clause — no branch extension before proof); the raw-seam keep-alive fix carried its own declared thaw + re-pin | confirmed / never-confirmed (the differential), honest per variant |
| WAF deterministic model — WP-5 | implemented | WAF pair reports `present`; plain pair reports `not_observed`; the structured record (`waf_assessment` declared on `PentestState`) is the authority; the node emits it | exactly one benign baseline + one bounded class-specific probe; LLM explanation only AFTER the deterministic observation; provenance in the record | `present` / `not_observed` / `inconclusive` with provenance |
| DOM XSS taint coverage — WP-6 | measurement gate (the window's own law: no code before a named gap) | 15 registered-but-untested source/sink pairs measured on minimal snippets: ALL detected (the module was ahead of its tests); the named honest limit: taint INSIDE a string literal is invisible to AST analysis — a recorded non-defect | the coverage test (`tests/test_umdr62_wp6_dom_xss_coverage.py`) fails listing any undetected pair — the list is the only mandate for follow-up code | detected / undetected (per pair, measured) |

## The deviations this window named (at the close)

1. The sandbox recycled twice mid-window (the wt tree and the
   scripts directory were restored from earlier snapshots); the
   recovery law — re-clone from origin, `uv sync --no-install-project
   --extra dev` in hardlink mode, the disk checked before any suite
   run (a full suite died once on Errno 28) — is recorded in the
   window register.
2. CI 250 and 252 failed on heads whose own trees predated the
   repairs (the honesty rule broadened in `c36c6cf`; `websockets`
   added to the A-01 allowlist in `5f50c82`). Every head is judged by
   its own tree; no history rewrite was performed (the window's law).
3. WP-6 needed zero module code: the measurement named the gap and
   the gap was zero real defects — the law held.
