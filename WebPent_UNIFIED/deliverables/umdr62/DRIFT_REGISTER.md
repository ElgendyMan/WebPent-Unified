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
| WP-4 | Smuggling branch proof: CL.TE/TE.CL measured on a live pair FIRST (the plan's first clause); TE.TE/duplicate-CL/h2c only after the proof stands | **proof stands** — 5/5 (see below) |
| WP-5 | WAF deterministic model: benign baseline + bounded class-specific probe + status record with provenance; LLM explanation only after the observations | open |
| WP-6 | DOM XSS: `gated_pending_measurement` — the coverage test names the missing source/sink patterns BEFORE any code | open |

Deviations from the opening will be named here at the close.

## WP-4 — the proof and its three measured lessons (2026-12-13)

The pair: `tests/lab/umdr62/smuggling_lab.py` (two live loopback
servers, never pinned — test fixtures) + `tests/test_umdr62_wp4_smuggling_proof.py`.
5/5 green:

- the vulnerable split (front CL / back TE) CONFIRMS CL.TE through the
  real `_probe_cl_te_outcome`, and the lab recorder shows the poisoned
  request actually arrived (observed, not assumed);
- the clean server never confirms (worst `parser_rejected`), on both
  vectors; boolean probes False;
- TE.CL honestly does NOT confirm on a CL.TE-shaped lab (a
  non-matching vector must not confirm) — recorded, not papered over.

**The proof found a real branch defect (the plan's first clause
working as designed):** `_send_raw_http` let a keep-alive idle
timeout escape to the outer handler and discarded every byte already
collected — every keep-alive target (the common case) read as empty.
Fixed in the same code commit with the declared thaw + DR-009 regen +
re-pin of `agents/request_smuggling/agent.py` (protocol 53).

Two lab-engineering lessons (both mine, recorded for the next pair):

1. A response body ending in a bare LF glues the NEXT status line into
   the same `split(b"\r\n")` element, so `_status_codes` skips it —
   the umdr44 B8 precedent (Content-Length: 0 framing) is the fix; the
   lab now frames both responses with empty bodies and the canary
   rides the 400's body.
2. The engagement scope is ATOMIC (one context per campaign): the
   second fixture's declaration replaced the first, so a test touching
   two labs declares both origins in the one atomic call.

## The CI 247/248 diagnosis (2026-12-14, after the sandbox recycle)

Both reds were MY pushes' defects, both fixed in the tree:

1. **CI 248 / state-contract law**: `waf_detector_node` writes
   `waf_assessment`, which was not declared on `PentestState` — the
   static law fails on undeclared node-written keys. FIXED: the field
   is declared (merge_dicts reducer, beside `waf_profile`), and the
   contract now passes locally.
2. **CI 247 / honesty gate**: chicken-and-egg — commit `447f041`
   (WP-4, carrying the manifest re-bind) PRECEDED the
   `check_build_info_honesty.py` rule class that qualifies
   "fix(umdrN): WP-x" engineering commits carrying declared thaws.
   The rule shipped in `1994007` (WP-5), so the gate at `447f041`'s
   own checkout had no rule for it. The rule IS in the tree from
   `1994007` on; verified PASS locally at that head.
3. **CI 248's evidence-upload failure** was a cascade: the contract
   step aborted the suite, so no evidence dir existed for the upload
   step. Not an independent defect.

The local full-suite at the recycled sandbox died on disk
(Errno 28: the post-recycle uv cache was empty, so the venv's
torch/nvidia/triton stack — 5.2G of LOCKED dependencies — became
real copies). Recovered with a hardlinked rebuild; the disk law (L18)
now records this: a recycled sandbox pays the cache rebuild before
any suite run.
