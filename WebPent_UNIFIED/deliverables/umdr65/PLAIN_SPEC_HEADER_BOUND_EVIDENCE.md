# UM-DR-65 — the plain-spec header bound: evidence (2026-12-17)

Window UM-DR-65 closes the residual UM-DR-64 §7.1 named with these
words: "the explicit request specs of a plain hypothesis are not
name-bounded — the bound governs the declared chain contract;
execute_real_request still takes arbitrary header names for a plain
hypothesis."

## 1. The gap, measured

Before the window the explicit-spec dispatch in `_execute_real_triple`
built `request_headers = dict(spec.get("headers") or {}` and sent them
verbatim through `orch.execute_real_request`. The matrix below ran
18 contract shapes through the REAL campaign path (the full
dispatch, not the helper) against a loopback recorder that logs every
request it sees, once against the official-path module as it was at
`203c882` and once against the window's tree:

- before the window: **16 of 18 shapes
  left the process** with their headers as declared,
  0 blocked;
- after the window: **3 dispatched** (a real
  request left the process: the governed names, a declared session
  header, a declared session + bypass signal) and
  **15 blocked by name** —
  0 dispatched-but-silent.

## 2. The bound

1. **A plain hypothesis declares its header vocabulary.**
   `header_vocabulary` carries ONE `session_header` and a small,
   distinct `bypass_signal_headers` set (at most four names) — the same
   declaration the UM-DR-64 chain contract carries, lifted to the plain
   hypothesis.
2. **The caller may carry the governed names only.** Every role's spec
   may carry `X-User` (the vault-bound identity header — M4 overwrites
   it on the bound path), `X-Forwarded-For` (the qualification triples'
   bypass signal), `Content-Type`, and the declared vocabulary.
   Everything else is refused BY NAME with a blocked record for that
   role — never dropped (a dropped header would execute a different
   experiment from the declared one).
3. **A credential is admissible only when the vault wrote it.** An
   `Authorization`/`Cookie` from the caller is refused as
   `credential_header_not_vault_bound:<name>`; the M4 `attach()` path
   discards the caller's copy first and sets `_m4_vault_bound`, so a
   vault-written credential passes.
4. **Transport framing, control characters and malformed declarations
   are refused outright.** `Host`, `Content-Length`, `Transfer-Encoding`
   and `Connection` on the spec or in a declaration; CR/LF/NUL in a
   value; a session name that is not a whole-string RFC 9110 token
   (a trailing newline is refused); more than four bypass names; a
   repeated name; a session that is also a bypass signal.
5. **A declaration may be narrower than the allowance, never wider.**
   An always-allowed name may still be declared — the chain contract
   declares `X-Forwarded-For` as its bypass signal and the step
   hypothesis inherits that declaration verbatim.

## 3. The chain path inherits the declaration

A chain step runs as an ordinary hypothesis
(`campaign_rounds._step_hypothesis`), so the step hypothesis now
carries its chain's declared vocabulary (`session_header` +
`bypass_signal_headers` from the UM-DR-64 contract). A chain's steps
are therefore bounded by the chain's own declaration on BOTH paths —
the contract gate (UM-DR-64) and the dispatch point (this window).

## 4. Before / after — 18 shapes on the real dispatch path

Measured by `scripts/umdr65_bound_matrix.py`; the raw record is
`EVIDENCE/plain_spec_header_bound_matrix.json`.

| shape | the spec carries | before | after | rule | the refusal (after) |
| --- | --- | --- | --- | --- | --- |
| `governed_names` | X-User + X-Forwarded-For + Content-Type | dispatched | dispatched | — |  |
| `declared_session` | X-Session, declared | dispatched | dispatched | — |  |
| `declared_session_and_bypass` | X-Session + X-Signal, both declared | dispatched | dispatched | — |  |
| `cookie_beside_user` | Cookie beside X-User | dispatched | blocked | rule 3 | credential_header_not_vault_bound:Cookie |
| `authorization_beside_user` | Authorization beside X-User | dispatched | blocked | rule 3 | credential_header_not_vault_bound:Authorization |
| `x_original_url_beside_user` | X-Original-URL beside X-User | dispatched | blocked | rule 2 | header_outside_declared_vocabulary:X-Original-URL |
| `x_rewrite_url_beside_user` | X-Rewrite-URL beside X-User | dispatched | blocked | rule 2 | header_outside_declared_vocabulary:X-Rewrite-URL |
| `x_api_key_beside_user` | X-Api-Key beside X-User | dispatched | blocked | rule 2 | header_outside_declared_vocabulary:X-Api-Key |
| `x_forwarded_host_beside_user` | X-Forwarded-Host beside X-User | dispatched | blocked | rule 2 | header_outside_declared_vocabulary:X-Forwarded-Host |
| `proxy_authorization_beside_user` | Proxy-Authorization beside X-User | dispatched | blocked | rule 2 | header_outside_declared_vocabulary:Proxy-Authorization |
| `custom_header` | X-Custom-Header beside X-User | dispatched | blocked | rule 2 | header_outside_declared_vocabulary:X-Custom-Header |
| `host_on_step` | Host beside X-User | dispatched | blocked | rule 4 | transport_framing_header_refused:Host |
| `transfer_encoding_on_step` | Transfer-Encoding beside X-User | dispatched | blocked | rule 4 | transport_framing_header_refused:Transfer-Encoding |
| `undeclared_session_header` | X-Session carried, declared by nobody | dispatched | blocked | rule 2 | header_outside_declared_vocabulary:X-Session |
| `value_carries_crlf` | a declared session value carrying CR/LF | dispatched | blocked | rule 4 | header_value_control_character:X-Session |
| `session_name_with_newline` | a session name ending in a newline | dispatched | blocked | rule 4 (the declaration's own bound) | header_vocabulary_session_not_a_header_name |
| `bypass_set_of_five` | five bypass signal names declared | dispatched | blocked | rule 4 (the declaration's own bound) | header_vocabulary_too_many_bypass_names |
| `host_declared_as_bypass` | Host declared as a bypass signal | dispatched | blocked | rule 4 | header_vocabulary_declares_transport_framing |

Refusals by rule: rule 2 — 7; rule 3 — 2; rule 4 — 4; rule 4 (the declaration's own bound) — 2
(3 shapes dispatch).

## 5. Tests and local gates

`tests/test_umdr65_plain_spec_header_bound.py` — 35 tests on the real
dispatch path against a loopback recorder: the governed names travel
unchanged (the lab saw them); a declared session header and a declared
bypass signal travel; ten free-form names are each refused by name with
a blocked record and nothing leaves the process; Cookie/Authorization
are refused as not-vault-bound; the four framing names are refused
outright; CR/LF/NUL values are refused by name; the declaration's own
bound is refused with its own cause; the bound helper's contract is
unit-measured (a vault-written credential admissible, case-insensitive
comparison, the offender named in the cause). The umdr60 suite's lab
plans now declare their session header; the three bound suites pass
108 tests together.

Local gates on the pushed tree: EXIT=0 — 839 passed in the
contract-bound suites; ruff ratchet 8123 = 8123; dead-code 148 ≤ 149;
markers, secrets, frozen manifest and build-info honesty all green.
Declared thaws (same-commit re-pins): `autonomous_validation_v1.py`
(the bound at the dispatch point) and `campaign_rounds.py` (the step
hypothesis carries the chain's declared vocabulary); DR-009 regen
+28/-26, all inside the window's two files, unapproved pin 31
unchanged; BUILD_INFO `provenance.manifest_digest` re-bound. The
version stays v0.59.0.

## 6. The mid-flight repair (the window's own tooling)

The push ritual's `buildinfo-topic-lint` did not know the WP
engineering-commit class the honesty gate's `fdf5bb0` repair (UM-DR-63)
admits — the umdr63 window's WP commit could not pass the ritual, and
that window pushed past it at the cost of three red CI runs. This
window repaired the RITUAL the same way `fdf5bb0` repaired the honesty
gate: `_qualifying_bi_touch` now carries the WP-class rule (a WP-class
subject may change only `manifest_digest`/`manifest_digest_note` in
BUILD_INFO, measured SEMANTICALLY via `_bi_value_diff_keys` — parse
parent-vs-commit, report only keys whose VALUES differ, immune to
json.dump formatting noise). The ritual's own 23 contract tests pass
unchanged; `push_ritual.py` is not a frozen module. The WP head was
pushed THROUGH the repaired ritual (RITUAL: PASS), not past it.

## 7. CI and the battery

CI and the real-target battery are read from the GitHub API after the
push; the values read are recorded in `CLOSE_EVIDENCE.json` and
`STATUS.md`.

## 8. What this window does not do

1. **The M4-bound IDOR/BOLA path is not re-derived here.** The bound
   reads the spec AFTER the M4 block/attach path, so a vault-written
   credential is admissible by design — the M4 discipline (decision
   token, vault unseal, fail-closed) remains the credential's own
   authority, unchanged by this window.
2. **The GraphQL fallback path carries no headers by construction**
   (the `_url` convention builds query strings), so the bound is
   measured on the explicit-spec path where headers exist.
3. **Names are bounded; values are free text.** Beyond CR/LF/NUL, a
   value's content is not inspected — the differential (baseline,
   candidate, control) decides what a value proves.
4. **No external target.** The bound is proven at the dispatch point
   on the loopback lab; UM-DR-60's residual 2 (a first real chain
   anchor on an authorized external target) stays named until one
   exists.
