# UM-DR-64 — the chain header bound: evidence (2026-12-16)

Window UM-DR-64 closes UM-DR-60's residual 1, carried in the drift
register with these words: "Bounding the free-form headers a declared
chain step may carry beyond its session and the target's declared
bypass signal."

## 1. The gap, measured

Before the window `_validate_request_specs` checked a step's headers only
as "text to text" — every NAME was admissible — and the official path
sent them to the transport as they were (`_execute_real_triple`:
`request_headers = dict(spec.get("headers") or {}`). The matrix below
rebuilds 20 contract shapes through the engine as it was at
`215c1bd` (the pre-window commit) and through the engine
at `10c10f5`:

- before the window: **20 of 20 shapes
  accepted, 0 refused** — a `Cookie`, an
  `Authorization`, an `X-Original-URL`, a `Host`, a `Transfer-Encoding`
  and a value carrying CR/LF all passed the contract gate;
- after the window: **2 of 20 accepted,
  18 refused by name**.

## 2. The bound

1. **A chain declares its header vocabulary.** `session_header` is the
   one header name that carries a step's session; `bypass_signal_headers`
   is a small, distinct set (at most four names). Both travel in
   `to_dict()` and are re-read by `chain_spec_from_dict()`.
2. **A step carries only the vocabulary.** Every role of every step may
   carry the declared names plus `X-User` (the vault-bound identity
   header) and `Content-Type`. Anything else is refused BY NAME with the
   allowed set; it is never dropped, because a dropped header would
   execute an experiment other than the declared one. Names compare
   case-insensitively.
3. **The declarations are bounded.** A declared name must be an RFC 9110
   token matched as a whole string (a name ending in a newline is
   refused), never transport framing, never an always-allowed name; the
   session header is never also a bypass signal.
4. **Transport framing is never a contract's.** `Host`, `Content-Length`,
   `Transfer-Encoding` and `Connection` are refused on the step at
   construction — even when a chain declares them.
5. **A value never carries CR, LF or NUL** — the shape of a header (or a
   request line) injected behind the declared one.

## 3. Before / after — 20 contract shapes

Measured by `scripts/umdr64_bound_matrix.py`; the raw record is
`EVIDENCE/chain_header_bound_matrix.json`.

| shape | the contract carries | before | after | rule | the refusal (after) |
| --- | --- | --- | --- | --- | --- |
| `declared_vocabulary` | X-Session + X-Forwarded-For, both declared | accepted | accepted | — |  |
| `always_allowed_only` | X-User + Content-Type, nothing declared | accepted | accepted | — |  |
| `cookie_beside_session` | Cookie beside a declared session | accepted | refused | rule 2 | step 0: role baseline: header 'Cookie' is outside the chain's declared header vocabulary |
| `authorization_beside_session` | Authorization beside a declared session | accepted | refused | rule 2 | step 0: role baseline: header 'Authorization' is outside the chain's declared header vocabulary |
| `x_original_url_beside_session` | X-Original-URL beside a declared session | accepted | refused | rule 2 | step 0: role baseline: header 'X-Original-URL' is outside the chain's declared header vocabulary |
| `x_rewrite_url_beside_session` | X-Rewrite-URL beside a declared session | accepted | refused | rule 2 | step 0: role baseline: header 'X-Rewrite-URL' is outside the chain's declared header vocabulary |
| `x_api_key_beside_session` | X-Api-Key beside a declared session | accepted | refused | rule 2 | step 0: role baseline: header 'X-Api-Key' is outside the chain's declared header vocabulary |
| `x_forwarded_host_beside_session` | X-Forwarded-Host beside a declared session | accepted | refused | rule 2 | step 0: role baseline: header 'X-Forwarded-Host' is outside the chain's declared header vocabulary |
| `x_real_ip_beside_session` | X-Real-IP beside a declared session | accepted | refused | rule 2 | step 0: role baseline: header 'X-Real-IP' is outside the chain's declared header vocabulary |
| `proxy_authorization_beside_session` | Proxy-Authorization beside a declared session | accepted | refused | rule 2 | step 0: role baseline: header 'Proxy-Authorization' is outside the chain's declared header vocabulary |
| `host_on_step` | Host on a step beside a declared session | accepted | refused | rule 4 | step 0: role baseline: transport-framing header(s) ['Host'] are never carried by a declared step |
| `transfer_encoding_on_step` | Transfer-Encoding on a step beside a declared session | accepted | refused | rule 4 | step 0: role baseline: transport-framing header(s) ['Transfer-Encoding'] are never carried by a declared step |
| `undeclared_session_header` | X-Session carried, declared by nobody | accepted | refused | rule 2 | step 0: role baseline: header 'X-Session' is outside the chain's declared header vocabulary |
| `undeclared_bypass_signal` | X-Forwarded-For carried, declared by nobody | accepted | refused | rule 2 | step 0: role baseline: header 'X-Forwarded-For' is outside the chain's declared header vocabulary |
| `value_carries_crlf` | a session value carrying CR/LF + a second header | accepted | refused | rule 5 | step 0: role baseline: the value of header(s) ['X-Session'] carries a control character |
| `host_declared_as_session` | Host declared AS the session header | accepted | refused | rule 4 | step 0: role baseline: transport-framing header(s) ['Host'] are never carried by a declared step |
| `transfer_encoding_declared_as_bypass` | Transfer-Encoding declared as a bypass signal | accepted | refused | rule 4 | step 0: role baseline: transport-framing header(s) ['Transfer-Encoding'] are never carried by a declared step |
| `session_name_with_trailing_newline` | a session header NAME ending in a newline | accepted | refused | rule 3 | session_header 'X-Session\n' is not a header name |
| `bypass_set_of_five` | five bypass signal names declared | accepted | refused | rule 3 | bypass_signal_headers declares more than 4 names |
| `x_user_declared_as_session` | X-User declared as the session header | accepted | refused | rule 3 | session_header 'X-User' is carried without a declaration and is never declared |

Refusals by rule: rule 2 — 10; rule 3 — 3; rule 4 — 4; rule 5 — 1
(2 shapes are accepted).

## 4. The official path refuses by name

A chain contract is state when it reaches the campaign, so both
production callers rebuild it through the engine's constructor:

- `AutonomousExperimentSelector.chain_spec` — **18 of
  20 shapes are not dispatched** (the caller receives the
  contract's cause instead of the contract); the 2
  admissible shapes are dispatchable.
- `canonicalize_campaign_hypothesis` (advisory registration) —
  **18 of 20 shapes are rejected** with
  `invalid_composite_chain_contract:<cause>`; the admissible shapes keep
  the engine's own export, including the declared vocabulary.

No production module composes a chain contract from scratch. Chain
contracts arrive as state (`evidence_contract`) and are bounded when they
are re-read — a contract that strips its declaration from its export is
refused by name, because the constructor checks the headers the steps
carry, not the declaration's claim.

## 5. Tests and local gates

`tests/test_umdr64_chain_header_bound.py` — 40 tests: the declared
vocabulary passes unchanged; eight free-form names are each refused
beside a declared session; an undeclared session header and an
undeclared bypass signal are refused by name; framing is refused as a
session header, as a bypass signal and on the step; a five-name bypass
set and a repeated name are refused; a name ending in a newline is
refused; a value carrying CR/LF/NUL is refused (for the always-allowed
names too); the vocabulary survives a dict round-trip and a
stripped-declaration export is refused on re-read.

The umdr60 suite's own contract now declares its vocabulary
(`session_header="X-Session"`, `bypass_signal_headers=("X-Forwarded-For",)`)
and passes unchanged with the umdr57 contract suite (92 tests across the
three files).

Local gates on the pushed tree: EXIT=0 — 839 passed in the
contract-bound suites; ruff ratchet 8123 = 8123; dead-code 148 ≤ 149;
markers, secrets and the frozen manifest all green. No frozen module was
touched: `composite_chain_engine.py` is not frozen, so the window has no
thaw, no re-pin, no BUILD_INFO change and no DR-009 inventory regen.
The version stays v0.59.0.

## 6. CI and the battery

CI and the real-target battery are read from the GitHub API after the
push; the values read are recorded in `CLOSE_EVIDENCE.json` and
`STATUS.md`.

## 7. What this window does not do

1. **A plain hypothesis's explicit request specs are not name-bounded
   here.** The bound governs the declared chain contract. The explicit
   specs of an ordinary hypothesis still reach the transport with
   whatever names they carry: `execute_real_request` is documented as "a
   real authorized HTTP request with arbitrary method/headers/body", and
   only `X-User` is governed there (by the M4 identity binding). Carried
   forward as a residual: the same declared-vocabulary bound for the
   explicit request specs of a plain hypothesis.
2. **What the transport adds after the gate is outside the bound.** The
   vault-resolved `X-User` written by the context authority and the
   `Content-Type` derived from a spec's `content_type` are added by the
   official path itself, not carried by the contract.
3. **Names are bounded; values are free text.** Beyond CR/LF/NUL and the
   4000-character bound already in the contract, a value's content is
   not inspected — the differential (baseline, candidate, control)
   decides what a value proves.
4. **No external target.** The bound is proven at the contract gate and
   on the loopback lab; UM-DR-60's residual 2 (a first real chain anchor
   on an authorized external target) stays named until one exists.
