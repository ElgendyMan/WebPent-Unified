# UM-DR-62 window register (the window's own decisions and measured verdict)

The MAIN lineage register is `WebPent_UNIFIED/DRIFT_REGISTER.md` (the
opening entry there carries the decision verbatim, the measured base per
family, and the expected thaws). This register records the window's own
work packages and close.

## The work packages (opened 2026-12-13)

| WP | Contract | State |
| --- | --- | --- |
| WP-1 | GraphQL depth: per-operation/per-field authorization + cross-identity replay + tenant separation + query-cost probe, as measured lab cases over the existing modules | open |
| WP-2 | OAuth/OIDC depth: state binding, exact redirect_uri, PKCE enforcement, audience confusion — each an end-to-end lab pair through the existing analyzer/scenarios | open |
| WP-3 | WebSocket first-class: the new policy-governed package (scope-checked ws/wss, handshake auth, per-message authorization, budgets) with a measured vulnerable+clean pair before any support claim | open |
| WP-4 | Smuggling branch proof: CL.TE/TE.CL measured on a live pair FIRST (the plan's first clause); TE.TE/duplicate-CL/h2c only after the proof stands | open |
| WP-5 | WAF deterministic model: benign baseline + bounded class-specific probe + status record with provenance; LLM explanation only after the observations | open |
| WP-6 | DOM XSS: `gated_pending_measurement` — the coverage test names the missing source/sink patterns BEFORE any code | open |

Deviations from the opening will be named here at the close.
