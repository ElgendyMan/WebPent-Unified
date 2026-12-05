# UM-DR-58 — window DRIFT REGISTER (determinism + drift decisions)

Parent: the MAIN lineage register `WebPent_UNIFIED/DRIFT_REGISTER.md`
(entry "UM-DR-58 — the trust-boundary + reconciliation window"). The
program's single state record is `deliverables/umdr58/PROGRAM_STATE.md`.
Governing precedence on conflict: (1) `UMDR58_PROGRAM_ULTIMATE_COMPLETION.md`,
(2) `WEBPENT_ULTIMATE_AUTONOMOUS_BUG_HUNTER_MASTER_PLAN.md`, (3)
`UMDR58_PROMPT.md`.

## D0 — opening (2026-12-04, before any code)

**Facts read from the API (not assumed):** main head `8313497` (the
v0.55.0 publication record), tag `v0.55.0` → commit
`9ac2faf2eafd43ae3e1f7ace0c5a4e82e5443266`, Release `468915166`
(target `9ac2faf`), CI run `47299553462` on `9ac2faf` completed/success
and run `47304876729` on `8313497` completed/success.

**Baseline room on the fresh tree (`8313497`), before the first line:**
`df -h /` = 868M available (9.9G, 91% used — the venv carries 5.2G of
CUDA libraries the sandbox's CPU cannot use); the contract + manifest /
inventory-bound suites 812 passed; the honesty gate, the test-count
floor, the ruff/dead-code/marker/secrets ratchets and the byte-for-byte
frozen-manifest verify all green (log:
`scripts/umdr58_baseline.log`, outside the repo).

**Expected thaws — named before any code.** Each is re-pinned in the
code commit that touches it (protocol 53: re-pin + DR-009 regeneration +
declared re-freeze + `provenance.manifest_digest` re-bind):

| Pinned file | Why it must be touched |
| --- | --- |
| `src/webpent/models/proof_bundle.py` | the authenticity key lifecycle (key ids, rotation, historical verification, revocation) belongs to the canonical seal, not to a second verifier |
| `src/webpent/shared/engagement_scope.py` | the ONE transport decision point every transport already calls: bind the operator authorization (exclusions on every entry, methods, validity window, lost/stale context = deny) |
| `src/webpent/workers/pentest_worker.py` | the launch path binds the operator's authorization (fail-closed when required) |
| `src/webpent/shared/llm.py` | the cumulative per-run token ceiling and strict-cost mode stop BEFORE provider I/O |
| `src/webpent/config/settings.py` | the new ceiling / strict-cost / authorization settings |
| `src/webpent/auth/reauth_vault.py` | bound session records (client + engagement + origin + identity profile) |
| `src/webpent/shared/identity_provisioning.py` | seal an acquired session into the vault at acquisition time |
| `src/webpent/graph/checkpoints.py` | restore the bound session on resume, or report `session_unavailable` explicitly |
| `src/webpent/tools/utils/subprocess.py` | a default hard subprocess timeout (today `timeout=None`) |
| `src/webpent/tools/exploitation/sqlmap.py`, `src/webpent/tools/exploitation/dalfox.py`, `src/webpent/tools/recon/ffuf.py`, `src/webpent/tools/recon/nuclei.py` | the per-request transport decision at tool preflight (host-level checks become request-level) |
| `src/webpent/shared/http.py` | the response-byte ceiling (only if the existing read path admits it without a second transport) |
| `pyproject.toml`, `src/webpent/__init__.py`, `Dockerfile`, `uv.lock`, `CHANGELOG.md` | the v0.56.0 SSOT re-bind at close (the 0.55.0 shape) |

A named thaw that the window turns out not to need is recorded as
"named, not used" in the closing entry — never silently taken.

**Free files the window edits without thaws:** `src/webpent/reporting/`
(`bounty_report.py`, `export.py`, new `proof_trust.py`),
`src/webpent/engagement/scope.py`, `src/webpent/scope/authority.py`,
`scripts/*`, `tests/*`, `deliverables/umdr58/*`, both READMEs.

**Scope (the master plan's §UM-DR-58 work packages 1–10):** (1)
release/document reconciliation; (2) the v0.43 audit revalidation
register; (3) report trust repair (P0-1); (4) scope-to-transport
integration (P0-2); (5) operator authorization authenticity; (6)
identity vault / resume (P1-3); (7) canonical URL/origin identity;
(8) raw transport audit; (9) minimum hard guardrails; (10) the
type-check baseline (non-blocking).

**Acceptance (the program's exit gate for this window):** the
report-trust suites, the transport conformance suite per means, and the
identity-resume suite green on a clean head; no v0.43 item ambiguous;
the minimum ceilings enforced; README and release identity match; full
tests/lint/build green on the exact commit (CI, read from the API); the
full-suite evidence record carries `accounting_consistent = true`.

**Not opened here (named):** P1-4 Adaptive/Chain in production →
UM-DR-60; MCP; auto-submission to any bug-bounty platform; any campaign
on a real platform without a new authorization instrument; a parallel
scope-policy engine, a second OAST server, a second scheduler.

## D1 — work package (a), evidence accounting (commit `423f6ce`, pushed through the ritual)

**Root cause of the 10,206 / 10,207 record, removed at the source.** The
single collection-phase report was `tests/test_lessons_learning_loop.py`
— a reference-only module for the lessons subsystem deleted in 0.29.0 —
skipping itself at collection. A module-level skip is counted by pytest's
terminal summary as "skipped" but is not a collected item, so
`collected == executed + deselected` could never hold. The module moved
to `archive/legacy_tests/` (not deleted, not run: zero collected items
before and after). Collection now reads 10,244 collected with no
collection skip.

**The gate is hard, not explanatory.** `run_tests_with_evidence.py::
evidence_gate_ok` and `check_test_evidence.py::evaluate` reject any
collection-phase report, any equation disagreement, and any collected
item that never started; the "explained by the collection report"
acceptance of UM-DR-36.2 §3.6 is superseded (the owner's law 8). Three
contract tests that pinned the old acceptance now pin the strict one.

**The ritual caught a second consequence before anything was pushed**
(first attempt: `RITUAL: FAIL` at l7-gates — the law working as designed).
The UM-DR-42 dead-code ratchet counts references in `src/ + tests/ +
scripts/ + entry files` only, so retiring the reference module to
`archive/` left `LessonsLedger.retrieve_lessons`
(`src/webpent/brain/lessons.py`, unpinned) with no live caller: 150
candidates against the 149 baseline. The ratchet's first-named remedy
was applied, NOT a re-baseline: the seven-line method is deleted (its
only callers were the archived module). Candidates are back to 149 =
baseline; `tests/test_u15_lessons.py` 5/5 and the 674 tests that import
the lessons module or pin frozen files are green. No ratchet was widened.

**Deferred by design, named:** `check_build_info_honesty.py` still
accepts the stale window-57 mirror's "explained" disagreement; its
strictness lands in the SAME commit that re-binds BUILD_INFO to the first
coherent full-suite record (tightening it alone would turn the local
honesty gate red against a record this window has not yet replaced).

## D2 — work package (b), report trust (P0-1): thaws executed as named

- `src/webpent/models/proof_bundle.py` — thawed for the authenticity
  key lifecycle ONLY: `_compute_authenticity_tag` consults the keyring
  first (`WEBPENT_AUDIT_KEYRING`, a JSON document in the environment —
  never a tracked file) and `verify_seal` verifies with the key the
  bundle NAMES. The ring-less path is byte-for-byte the old behavior.
- `src/webpent/utils/audit_keys.py` — NEW free module (keyring parsing,
  seal/verify, trust labels, the legacy selection kept as one function);
  it enters the frozen manifest at this window's re-freeze.
- `pyproject.toml` + `uv.lock` — `cryptography` (already in the locked
  set as a transitive dependency, v50.0.0) becomes a DECLARED direct
  dependency: the Ed25519 report attestation imports it, and an import
  that rests on a transitive dependency is a latent import error. The
  lock's `webpent` entry is edited surgically (this dependency only).
- Free files edited: `src/webpent/reporting/bounty_report.py`
  (`from_bundle` is now the trusted entry), `src/webpent/reporting/
  proof_trust.py` (new), `src/webpent/reporting/export.py` (the trust
  header), `src/webpent/reporting/__init__.py`.

## D3 — work package (b), report trust (P0-1): measured state, NOT yet pushed

- Implemented and verified on the working tree: `utils/audit_keys.py`
  (keyring lifecycle), the thawed `proof_bundle.py` (ring-aware seal and
  verify), `reporting/proof_trust.py` (the gate), `from_bundle` delegating
  to it, the trust block in every export, `cryptography==50.0.0` declared
  direct (pyproject + the lock's `webpent` entry; `uv lock --check` = 0).
- Measured: `tests/test_umdr58_report_proof_gate.py` 147 green;
  `tests/test_umdr57_w4_engagement_and_reporting.py` 20 green; 229 green
  together with the HMAC authority, confirmation authority,
  engagement-report and evidence-accounting suites; ruff 0 findings in
  every new or changed free file.
- The 57-W4 suite was RE-BOUND, not weakened: its fixture was a bundle that
  said `sealed=True` with a made-up digest and printed "proven" from the
  bundle's own words. Every assertion now runs on a real CausalGuard-adjudicated,
  verifier-sealed case, and the old shapes are refused by reason code.
- Three gate defects found by its own suite and fixed before any commit:
  an ABSENT validator decision was treated as a conflict (it now caps
  readiness); a review without a reviewer id could reach `submission_ready`;
  reproduction steps were bound to evidence by position (now by digest).
- Corrected measurement: under pytest the conftest audit key (56 chars) IS
  picked up (`settings_audit_key_v1`). The PUBLIC development fallback is
  reached only with no operator key configured — pinned by two tests. An
  earlier note claiming every test-env bundle uses the fallback was wrong.
- CI run 47332226049 (#193) on the WP-a head `423f6ce` was read from the
  API: completed, conclusion SUCCESS.
- NOT done, by name: the re-freeze protocol (the frozen-files gate is red
  on this tree by declaration, exactly as D0/D2 state), the ritual push,
  CI on this head, the battery, the BUILD_INFO re-bind. No commit was made
  on a red frozen gate (commit-on-green). Specification:
  `deliverables/umdr58/REPORT_PROOF_GATE_SPEC.md`.

## D4 — re-freeze round 1 (WP-b) executed as declared; the environment event

- Environment event (measured, recorded because it touches provenance):
  across a sandbox recycle the `wt58` clone and its venv were not kept.
  Rebuilt by `scripts/umdr58_rebuild_worktree.sh` (outside the repo): a
  clone at `origin/main` = `423f6ce`, the patch backup
  `download/umdr58_wpb_uncommitted.patch` applied (13 files),
  `uv sync --locked --extra dev` (the CI command; exit 0), release tags
  fetched from origin. The six related suites re-measured on the rebuilt
  tree: 229 passed — the backup restored the work exactly.
- Protocol 53, round 1: `scripts/refreeze_manifest_umdr58.py` — 1 re-pin
  (`models/proof_bundle.py`: `2f429b3c` -> `4dea7b57`) + 1 NEW pin
  (`utils/audit_keys.py`); 664 -> 665 entries; byte-for-byte verify OK.
- DR-009: `scripts/umdr58_regen_direct_io_inventory.py` — 1316 -> 1317
  records; 5 removed / 6 added: FIVE line shifts of already-recorded
  benign identities (three in `models/proof_bundle.py`, one in
  `reporting/bounty_report.py`, one in `reporting/export.py` — all
  `dynamic_resolution` / `getattr`, `not_applicable`, `non_transport`) and
  ONE genuinely new benign identity (`reporting/proof_trust.py:368`,
  `getattr(claim, name)` over the claim's field names in the placeholder
  check). Unapproved pin 29 -> 29 UNCHANGED.
- Declared re-freeze in `tests/test_frozen_module_gate.py`:
  `models/proof_bundle.py` joins the documented drift union;
  `utils/audit_keys.py` joins the documented new-pin set. The inventory +
  frozen-gate suites: 671 passed.
- `provenance.manifest_digest` re-bound by
  `scripts/umdr55_bind_manifest_digest.py` (`5c9407c7` -> `510c2918`);
  `check_build_info_honesty.py`: PASS. It is committed as its own
  BUILD_INFO-only commit (the 57 convention).
- Dead-code ratchet: 149 candidates = the baseline (no new).
- NOT pinned, by name: `reporting/proof_trust.py` (the gate module itself)
  stays free in this window — a candidate for the manifest at the v0.60.0
  feature freeze.

- Amendment (same round, before the commit): the first full local-gates
  run measured the editable broad-exceptions gate RED — 154 broad
  handlers vs the registered 153: ONE new `except Exception` in the
  still-free `reporting/proof_trust.py` (`verify_attestation`'s verify
  boundary). NARROWED, not registered: the boundary now catches exactly
  `(ValueError, TypeError, InvalidSignature)` (the lazy
  `_ed25519_verify_errors()` tuple — bad base64, wrong-length key, wrong
  types, failed signature); an unavailable attestation library now RAISES
  `ReportRefusedError("attestation_library_unavailable")` instead of
  quietly returning `False`, so an environment failure never reads as
  tampering. Gate re-measured: 153 = 153 (3 passed). The spec's
  `verify_attestation` clause carries the exact tuple. DR-009 re-ran with
  the narrower handler: 1317 -> 1317, 0 added / 0 removed (the edit sits
  below the one recorded identity).

## D5 — the ritual's catch: the authority manifest joins the re-freeze checklist

- Measured: the first ritual run of this round (fail-closed, nothing
  pushed) failed its frozen-files check on ONE authority-manifest entry:
  `docs/integration/WEBPENT_AUTHORITY_MANIFEST.json` held
  `models/proof_bundle.py` = `2f429b3c` while the reviewed WP-b bytes
  hash `4dea7b57`. Protocol 53 as written in D0 re-pinned
  `frozen_modules.sha256` (the manifest CI verifies) but did not name the
  AUTHORITY manifest — the 13-file trust core that only the ritual
  verifies (`scripts/verify_frozen_manifest.py`; no CI gate runs it, the
  exact gap UM-DR-54's first catch documented).
- Fix (the `2c61dc6` precedent exactly):
  `scripts/umdr58_authority_manifest_repin.py` — the one entry re-pinned
  to the reviewed bytes (`2f429b3c` -> `4dea7b57`), a provenance note
  appended; measured after: `FROZEN MANIFEST: OK (13 files)`.
- Protocol 53, amended for every later round of this window and recorded
  here as the checklist: a thaw of an authority-listed file re-pins BOTH
  manifests in the same round (`frozen_modules.sha256` AND the authority
  manifest) and re-binds `provenance.manifest_digest`. The
  authority-listed set (the manifest's `files`, sorted, all under
  `src/webpent/`): `agents/validator/active_checks.py`,
  `cqa_v2/causal_guard.py`, `cqa_v2/replay_verifier.py`,
  `irta/v3/proof.py`, `live_hunter/profile.py`,
  `live_hunter/tool_scope.py`, `llm_researcher/tool_boundary.py`,
  `llm_researcher/world_model.py`, `models/proof_bundle.py`,
  `models/workflow_replay.py`, `shared/governed_artifacts.py`,
  `shared/proof_bundle_store.py`, `shared/workflow_replay.py` — any D0
  expected thaw that appears in this set carries the BOTH-manifests
  checklist entry automatically.

## D6 — WP-c (P0-2) declared before the code: the operator authorization at the scope chokepoint

- The problem (measured on the current tree): the engagement scope is
  granted by a BARE URL string at launch
  (`set_engagement_target_hosts(target.url, ...)` — 11 call sites), so
  any code path that reaches the chokepoint can widen the campaign's
  network authority, and the grant carries no operator identity, no
  methods, no exclusions, no validity window and no authenticity: the
  transports' `is_engagement_origin_allowed` decision trusts whoever
  called the setter. `EngagementContext.scope_fingerprint` and
  `.authorization_context_id` exist but are never written.
- The fix (the declared shape, each part measured before it is written):
  1. NEW free module `src/webpent/shared/operator_authorization.py`
     (scope completion, never frozen before): the canonical operator
     authorization manifest `webpent.authorization.v1` — engagement id,
     operator id, entries[] each an origin + methods + path-prefix
     EXCLUSIONS + a validity window (not_before/not_after, ISO-8601
     UTC), and a detached Ed25519 `attestation` over the canonical core
     digest (`canonical_digest` from `utils/audit_keys.py`). Fail-closed
     parse and verify with stable reason tokens; the public key is an
     EXPLICIT argument (never read from the manifest — a forged
     manifest cannot ship its own key); the operator's signing flow is
     `scripts/sign_operator_authorization.py`.
  2. DECLARED THAW `src/webpent/shared/engagement_scope.py` (the ONE
     decision point every transport already calls): `OriginPolicy`
     gains per-entry exclusions and the validity window, measured at
     DECISION time (a stale context denies); new
     `bind_operator_authorization(manifest, public_key_b64=...)` sets
     the atomic context with `scope_fingerprint` (the manifest digest)
     and `authorization_context_id` (the engagement id); and STRICT
     mode (`WEBPENT_AUTHORIZATION_REQUIRED=1`, default OFF, read from
     the environment — `config.settings` cannot be imported here, it
     imports this module) makes the legacy bare-URL setter REFUSE
     (fail-closed), so no launch path can widen authority without a
     verified manifest.
  3. DECLARED THAW `src/webpent/workers/pentest_worker.py`: the launch
     path binds the operator authorization when configured
     (`WEBPENT_AUTHORIZATION_MANIFEST` = a file path or inline JSON +
     `WEBPENT_AUTHORIZATION_PUBKEY_B64`): a configured but invalid
     manifest ABORTS the engagement (fail-closed); none configured
     keeps today's behavior (or refuses in strict mode).
  4. DECLARED THAWS `src/webpent/tools/exploitation/sqlmap.py` +
     `src/webpent/tools/exploitation/dalfox.py`: the subprocess
     preflight upgrades from the host-level view to the full origin
     decision (`assert_scope_origin`: method, path prefix, exclusions,
     window) before the external tool runs.
- The transports need NO thaw: `shared/http.py` already consults
  `is_engagement_origin_allowed` at every decision site (measured: 5
  sites) — the semantics upgrade lands inside the chokepoint.
- Conformance proof (new):
  `tests/test_umdr58_scope_transport_conformance.py` — the parse/verify
  refusals, real Ed25519 sign/verify, a tampered digest and signature,
  window boundaries, exclusion/method/port/path-prefix decisions, the
  binding (fingerprint + authorization_context_id), a stale window at
  decision time, strict-mode refusal, the worker binding helper and
  both tool preflights.
- Specs: `deliverables/umdr58/AUTHORIZATION_AUTHENTICITY_SPEC.md` +
  `deliverables/umdr58/SCOPE_TRANSPORT_CONFORMANCE.md`.
- NOT in this package (named): the CLI/spine/lane launch paths do not
  call the binding yet — in strict mode they fail closed AT THE SETTER
  (the measured behavior, documented in the spec); adopting the binding
  there is a later round's declared thaw if a battery measures the
  need.

## D7 — WP-c (P0-2) executed and measured

- Code, exactly as declared in D6: the NEW manifest layer
  `src/webpent/shared/operator_authorization.py` (422 lines: parse,
  verify, env loading, strict flag; `AuthorizationRefusedError` with
  stable tokens; NO unsigned field may ride along; the verify boundary
  catches exactly `(ValueError, TypeError, binascii.Error,
  InvalidSignature)` — an unavailable library RAISES, the same law as
  the proof gate), the declared thaw of
  `shared/engagement_scope.py` (per-entry exclusions + the window
  measured at decision time; `bind_operator_authorization` fills
  `scope_fingerprint`/`authorization_context_id`; strict mode refuses
  the bare-URL setter; `assert_scope_origin` is the preflight), the
  worker's `_bind_launch_engagement` (both the run and the resume
  paths; fail-closed on a configured-but-invalid manifest), the
  sqlmap/dalfox preflight upgrades, the operator's
  `scripts/sign_operator_authorization.py` (the seed is read from the
  environment, never the command line), the 63-test conformance suite
  and the two specs.
- Measured: conformance 63 passed; the 39 engagement-scope-dependent
  suites + the conformance suite: 1162 passed, 1 pre-existing skip;
  frozen-gate + inventory suites: 672 passed; dead-code 148 <= 149 (an
  improvement — the window's new code references a previously-dead
  symbol); secrets 0; markers 0; ruff clean on every touched file.
- The measured correction (recorded, not silently absorbed): three
  legacy dalfox fixtures declared a BARE host (`127.0.0.1`) while
  scanning a non-default port (`http://127.0.0.1:9/x`) — the transport
  decision would have denied that URL all along (UM-DR-34 §3.3: a bare
  host binds to the default HTTP(S) ports only); the fixtures now
  declare the exact origin they scan.
- Re-freeze round 2: `refreeze_manifest_umdr58.py` — 4 re-pins (the
  chokepoint, the worker, both tools) + 1 NEW pin
  (`operator_authorization.py`); 665 -> 666 entries; byte-for-byte
  verify OK. DR-009: 1316 -> 1317 cumulative (this round: 10 added /
  10 removed, ALL line shifts, 0 genuinely new identities; unapproved
  pin 29 -> 29). Thaw sets updated in
  `tests/test_frozen_module_gate.py`.
- The honesty gate at the code tip: suite_count 10206 lags the
  collected reality 10459 by 253 (> 200) — the window's test growth
  (WP-a + WP-b + WP-c) crossed the tolerance. It closes IN THIS ROUND,
  the 57 W2 pattern: the code commit first, the full suite on the clean
  tip (`scripts/run_tests_with_evidence.py`), then the BUILD_INFO
  re-freeze commit (suite_count, build_date, suite_evidence, the
  provenance revisions, the durable record copies) — both commits
  pushed together, because CI runs the honesty gate on the pushed head.

## D8 — CI #194's only red: the TEAM-1 authority tripwire follows the thaw

- Measured (read from the API, jobs of run 47481990576): the WP-b head
  `3ae195c` failed exactly ONE test —
  `tests/test_team1_deep_recon.py::TestAuthorityUnchanged::test_proof_bundle_unchanged`
  asserted the OLD pin `2f429b3c…` for `models/proof_bundle.py`. Every
  other gate was green (the honesty gate included: the lag at that head
  was 190 <= 200). The class tripwires three trust-spine files; the
  other two (`validators/replay_validator.py`,
  `llm_researcher/tool_boundary.py`) are untouched by this window.
- Fix: the tripwire now asserts the manifest's pin
  `4dea7b578e057eece5eb4ac3dbc1ded836a918181f629b994e2f24a482bb7707`
  (read from `frozen_modules.sha256`, never typed — the first edit of
  this fix WAS typed and wrong, caught by the test itself before any
  commit). 22 passed.
- The D5 checklist grows by one entry for every later round of this
  window: a thaw of a trust-spine file re-pins BOTH manifests AND any
  TEAM-1 tripwire that pins it; the tripwire suite
  (`test_team1_deep_recon.py`) joins the local gates' first step.
- Root cause (named): the local gates are a subset by design (the
  sandbox cannot afford the full 10k suite per round); the subset
  missed this tripwire. The full suite runs in CI — which is exactly
  why CI's read is a mandatory step per push, and why the WP-c push
  carries this fix.

## D9 — the WP-c BUILD_INFO re-freeze from the fresh full-suite record

- The full suite ran LOCALLY on the clean WP-c tip `b38171f`
  (`scripts/run_tests_with_evidence.py`): 10459 collected / 10459 started
  (v3 invariants all true, cross-check all_agree) / 10448 passed /
  6 skipped / 3 xfailed / **2 failed — both the re-bind gates themselves,
  the same two the 57 W2 record named**: the stale suite_count
  (`test_umdr24_release_gate_compliance`'s coherence) and the
  release-record binding (`test_umdr53_publication_coherence`'s real
  record), satisfied BY THIS re-freeze commit. Coverage 78.09% over the
  72% floor. 23:00 wall. The record + transcript ride both deliverables
  layouts (`deliverables/umdr58/`).
- BUILD_INFO re-frozen from the record (the 57 W2 pattern, every value
  read from the machine record, never typed): suite_count 10206 ->
  10459, test_accounting, the provenance source/tested/evidence
  revisions bound to `b38171f`, the evidence block
  (lockfile_sha256/coverage_percent/tree_clean), build_date, and
  `manifest_digest` re-bound by `scripts/umdr55_bind_manifest_digest.py`
  (`510c2918` -> `da400e54`, only the digest byte). The honesty gate:
  PASS ("suite_count 10459 vs collected 10459"). The durable-evidence
  resolution in `scripts/check_build_info_honesty.py` follows the
  latest window (`deliverables/umdr58/`, with `umdr57_closure` the
  fallback) — the same 12-line pointer change 57 W2 made.
- Two measured side conditions, both handled by the documented paths:
  (1) the transcript carries pytest's auto-generated parametrize ids,
  and the WP-b keyring tests' ids expand to test-only ring JSON the
  secret scanner's generic-assignment rule matches — 2 allowlist
  entries (fingerprints computed by the scanner itself), reason
  recorded; the SOURCE passes because the ring literals are assigned
  to constants. (2) a full-suite run mutates the tracked
  `.webpent-research-memory/` revision counter (16 -> 20) — test
  residue, reverted before the commit.
- CI #194 (the WP-b head `3ae195c`) was read from the API and closed
  RED on exactly one test (D8) — its fix (`b38171f`) rides in this same
  push; the WP-c push therefore carries three commits
  (`53b955c` + `b38171f` + this re-freeze) so CI's honesty gate runs on
  the re-bound head.

## D10 — WP-d (P1-3) declared before the code: the bound session vault + the explicit resume

- The problem (measured on the current tree): the synthetic identity's
  ACQUIRED session rides `session_headers`/`session_cookies` in campaign
  state — channels the checkpointer REDACTS
  (`checkpoints._SECRET_CHANNELS`) — and `_restore_runtime_secrets`
  restores only the OPERATOR's password, cookies and identity profiles.
  A resume therefore continues WITHOUT the acquired session, silently:
  no marker, no reason, no re-login decision — the campaign just
  degrades to an unauthenticated crawl.
- The fix (the declared shape):
  1. DECLARED THAW `src/webpent/auth/reauth_vault.py`: a BOUND session
     record — `seal_bound_session` stores the artifact encrypted under
     the vault's existing envelope + TTL
     (`WEBPENT_REAUTH_VAULT_TTL_SECONDS`), carrying its binding metadata
     (engagement, client, origin, identity ref, acquired_at,
     not_after); `lookup_bound_session(key, engagement_id=, origin=)`
     returns a NAMED outcome — `session_available` (the headers and
     cookies) or `session_unavailable` with a reason in {not_found,
     expired, engagement_mismatch, origin_mismatch, corrupt}. The
     record is worker-memory only this round (the shared-store
     persistence is a named later round: a restart reports
     `session_unavailable: not_found` explicitly, the honest outcome).
     `clear_reauth_secret` revokes it with everything else.
  2. DECLARED THAW `src/webpent/shared/identity_provisioning.py`: at
     acquisition time the session is SEALED into the vault bound to
     (engagement, client, the acquisition origin), and the acquisition
     RECORD — the checkpoint-safe one — carries a
     `session_vault_binding` descriptor {vault_key, engagement_id,
     origin, not_after}: metadata only, the artifact never enters the
     record (the 57 law).
  3. DECLARED THAW `src/webpent/graph/checkpoints.py`:
     `_restore_runtime_secrets` consults the binding on resume — an
     available record restores `session_headers`/`session_cookies`
     (after, and so overriding, the operator's launch-time cookies);
     an unavailable one writes the EXPLICIT marker
     `identity_acquisition["session_status"] = {"status":
     "session_unavailable", "reason": ...}`. The silent no-session
     resume becomes impossible. NO automatic re-login: re-acquisition
     stays the declared acquisition node's decision.
- Proof (new): `tests/test_umdr58_identity_resume.py` — the six named
  tests: (1) bound-at-acquisition, (2) resume-restores, (3) expired ->
  session_unavailable:expired, (4) revoked -> session_unavailable:
  not_found, (5) cross-engagement -> session_unavailable:
  engagement_mismatch, (6) a claimed session with no binding ->
  session_unavailable (no silent continuation), plus the
  origin-mismatch case.
- Spec: `deliverables/umdr58/IDENTITY_RESUME_EVIDENCE.md`.

## D11 — WP-d (P1-3) executed and measured

- Code, exactly as declared in D10: `auth/reauth_vault.py` — the BOUND
  session record (`seal_bound_session` / `lookup_bound_session`, the
  `client:engagement:session` key family, the named
  `session_unavailable` reasons {not_found, expired, engagement_mismatch,
  origin_mismatch, corrupt}, worker-memory only this round, revoked by
  `clear_reauth_secret`, covered by `sweep_expired`/`vault_stats`);
  `shared/identity_provisioning.py` — the seal at acquisition + the
  checkpoint-safe `session_vault_binding` descriptor (metadata only, the
  57 law; `sealed: false` when the vault cannot seal, so the resume
  names it instead of guessing); `graph/checkpoints.py` —
  `_restore_runtime_secrets` consults the binding BEFORE the operator
  unseals (an expired record is named "expired" rather than swept into
  "not_found", and an available acquired session takes precedence over
  the operator's launch-time cookies), restores the artifact or writes
  the explicit `identity_acquisition["session_status"]` marker — no new
  state channel, no `state.py` thaw — and never re-logs-in.
- Measured: tests/test_umdr58_identity_resume.py 13 passed (the six
  named tests + the origin case, the BLOCKED no-claim case, the key
  family, the never-seal-empty rule, the sweep/stats coverage, the
  corrupt-envelope removal, the no-key lookup); the related suites
  re-run green (test_umdr34_checkpoint_safety +
  test_checkpoint_redaction + test_umdr57_identity_acquisition: 38
  passed); frozen-gate + inventory + identity suites: 718 passed;
  honesty PASS.
- Re-freeze round 3: 3 re-pins (the vault, the provisioning, the
  checkpoints), 666 entries; byte-for-byte verify OK. DR-009: 1317 ->
  1317, 4 added / 4 removed — all line shifts in
  `identity_provisioning.py`, 0 genuinely new identities; unapproved
  pin 29 -> 29. `manifest_digest` re-bound (`da400e54` -> `53b65f41`).

## D12 — WP-e (the minimum hard guardrails) executed and measured

- Landed (both declared thaws): `shared/llm.py` — the cumulative
  reported-token ceiling (`llm_max_tokens_per_run`, default 0 = OFF)
  and strict-cost mode (`llm_strict_cost_mode`, default OFF) are
  enforced in `_consume_llm_call_budget` BEFORE any provider I/O (the
  attempt counter does not advance past the stop); both ride the
  existing budget context and summary, raise the existing
  `LLMBudgetExhaustedError` with named messages, and keep today's
  advisory behavior byte-for-byte until an operator opts in.
  `config/settings.py` — the two knobs with their documented env
  aliases.
- NAMED, NOT USED (measured, per the D0's own escape hatch):
  `tools/utils/subprocess.py` — the D0 row claimed `timeout=None`
  reaches the child; the file has had `_DEFAULT_TIMEOUT = 300` with the
  `None` fallback since its TEAM-1 hardening. No thaw taken; a
  tripwire pins the default. `shared/http.py` — the D0's own condition
  ("only if the read path admits it without a second transport")
  measured FALSE: the body-read sites are the response hooks that must
  preserve the exact body; a bounded read needs httpx's private
  content buffer. Recorded, not forced.
- Measured: tests/test_umdr58_resource_guardrails.py 13 passed;
  test_hunt_budget + test_umdr33_hard_budget_and_creds re-run green
  (38 with the new suite); ruff clean on every touched file (the 7
  llm.py findings are pre-existing line shifts).
- RESOURCE_GUARDRAIL_EVIDENCE.md records all four rows with their
  measured outcomes.

## D13 — WP-f (the type-check baseline) executed and measured

- `scripts/run_type_check.py` + `scripts/type_check_baseline.json`:
  strict mypy (`--follow-imports=silent`, only the LISTED modules
  count — site-packages stub noise never enters the baseline) over the
  8 trust-critical modules; the counts may only go DOWN (a regression
  reports, an improvement asks to be frozen — the ruff-ratchet law).
- The measured baseline (mypy 2.3.1): **total = 1** — one
  `import-not-found` in `shared/llm.py` (the OPTIONAL
  `langchain_community...cloudflare_workersai` library stub absence, a
  missing-library finding, not a type defect). The window's own modules
  (audit_keys, proof_trust, operator_authorization, engagement_scope,
  reauth_vault, checkpoints) are strict-mypy-clean at birth — the trust
  chain carries zero strict-mode type debt.
- The CI step ("Type-check baseline (UM-DR-58, non-blocking)" in
  ci.yml) runs with `continue-on-error: true` — a regression reports
  red but NEVER blocks; enforcement lands when a later window ratchets
  the total to zero.
- `deliverables/umdr58/TYPE_CHECK_BASELINE.md` records the table and
  the ratchet law; `tests/test_umdr58_type_check.py` (3 tests) pins the
  baseline's shape and scope.

## D14 — WP-g (the v0.43 audit revalidation) executed and measured

- The v0.43 audit = the UM-DR-43c identity-safety matrices (tag
  `v0.43.0-umdr43c`, `d638af9`): the 28-case
  `UMDR43C_IDENTITY_TEST_MATRIX.json` + `LIFECYCLE_EXECUTED.json`,
  both GENERATED by the executed suites, never hand-written.
- The revalidation method: the identity area is exactly what WP-d
  touched, so the v0.43 suites were RE-RUN on the current tree (post
  WP-b..f) and the regenerated outputs BYTE-COMPARED against the
  committed v0.43 records. Measured: 41 passed (the 28 matrix cases +
  the suites' further tests); both regenerated files byte-identical —
  zero verdict drift.
- `deliverables/umdr58/BASELINE_REVALIDATION_MATRIX.md` carries the
  family-by-family table (merge 4, keep-separate 7, unknown-context 1,
  cross-producer 2, lifecycle 14 — all pass, none drifted). The
  acceptance criterion "no v0.43 item ambiguous" is MET.
- No frozen file touched — no re-pin, no digest change.

## D15 — WP-h (release/document reconciliation) executed and measured

- The v0.55.0 evidence chain measured END TO END (API + files): the
  tag `v0.55.0` -> `9ac2faf` = the Release `468915166` target = the
  PUBLICATION.json's tag_commit/published_from_head/main_head = the
  BUILD_INFO publication block's tag/url/run — one head, one tag, one
  release, one CI run (47299553462); the CHANGELOG heading and every
  version-SSOT source say 0.55.0. The R2 lesson (the 53 review's
  release_url mismatch) verified FIXED.
- README reconciled by CONTENT (no version string existed to drift —
  measured): the capability table gains the window's four measured
  capability rows (the report proof gate, the operator authorization,
  the explicit identity-session resume, the resource guardrails +
  the strict-mypy baseline) and the Resumability row now states the
  explicit session_unavailable contract.
- `deliverables/umdr58/RELEASE_EVIDENCE_RECONCILIATION.md` carries the
  chain table + the 58 window's own release state (named, not yet
  published — the v0.56.0 instrument comes at the close).
- No frozen file touched — no re-pin, no digest change.

## D16 — the closing entry (the engineering packages complete)

- WP-a…WP-h all executed and measured (D1, D3/D4, D6/D7, D10/D11,
  D12, D13, D14, D15). The acceptance inventory at this point: the
  report-trust suites green (147 + the re-bound W4 20 + the authority
  suites 62), the transport conformance suite green (63 + the 39
  scope-dependent suites), the identity-resume suite green (13 + the
  checkpoint suites), the guardrails green (13), the v0.43
  revalidation MET (28/28, byte-identical), the type-check baseline
  frozen (total 1), the release-evidence chain reconciled, the ruff
  ratchet improved and frozen (8147 -> 8125, E402 181).
- CI read from the API at every push: #193 success (WP-a), #194 one
  red — the TEAM-1 tripwire (D8, fixed before the next push), #195
  SUCCESS on the WP-c head `2b63881` (the full suite + the honesty
  gate on the re-bound head).
- The full-suite record of this window: 10459 collected / 10448
  passed / 2 failed (both the re-bind gates, satisfied by the re-freeze
  commit) — `deliverables/umdr58/FULL_SUITE_EVIDENCE.json` (both
  layouts), suite_count 10459, honesty PASS.
- The lessons ledger gains L29–L34 (the authority-manifest checklist,
  the local-gates-are-a-subset law, the parametrize-id entropy, the
  read-don't-type hash law, the sweep-before-lookup collapse, the
  suite_count threshold arithmetic).
- Remaining at close (named): the campaign-path battery (dispatch +
  run id from the API + evidence + the allowlist entry, one commit)
  and the v0.56.0 publication instrument (the SSOT re-bind, tag,
  Release, PUBLICATION.json, the record commit, CI green on the
  record head).

## D17 — the campaign-path battery (run #34) on the window's code

- Dispatched manually (`workflow_dispatch`, main = `6611505`, run
  `47490349056`, job `145581424426`) — the FIRST field battery through
  this window's campaign path: the sqlmap/dalfox subprocess preflights
  (the full origin decision), the worker's `_bind_launch_engagement`
  seam, and the acquisition node's vault wiring. **Conclusion:
  completed / success** (read from the API).
- The measured campaigns (records under
  `deliverables/umdr58/FIELD_CAMPAIGN_RECORDS/battery_run34/`):
  - Juice Shop: 236 requests (0 outside the target — the WP-c scope
    code measured in the field), 16 findings / 0 confirmed, the tools
    invoked THROUGH the new preflights (sqlmap×7, dalfox×3) with
    honest verdicts (`tool_no_marker` — no confirmation the tools did
    not literally make);
  - DVWA: 115 requests, 0/0, the identity acquisition BLOCKED with its
    named cause (`registration_endpoint_not_discovered` — DVWA has no
    public registration; the honest refusal, not a silent skip);
  - WebGoat: 91 requests, 0/0;
  - zero-knowledge gate CLEAN (24 forbidden literals, 1168 files);
    smoke all three labs OK; the pinned digests and the tools validated
    (sqlmap 1.10.11, dalfox 3.3.0); DVWA provisioned (4 tables, 5
    users).
- The evidence hygiene (L19, the same-commit law): the job log
  redacted (6 lines masked, 0 credential survivors), the
  session-shape audit over every record file — jwt/bearer/cookie/
  password/email literals ALL ZERO — and the
  `scripts/r3_residue_classification.json` allowlist entry for the
  tracked job log lands in THIS commit.

## D18 — the v0.56.0 publication record (the window CLOSES)

- CI #198 (run `47537033365`) on the release head `f4137cb` — the
  version SSOT re-bind commit — read from the API: **completed /
  success** (the full suite + the honesty gate + every ratchet on the
  exact head).
- Published, in the 0.55.0 shape exactly: the annotated tag `v0.56.0`
  on the green head `f4137cb` -> the Release `470452441` ->
  `PUBLICATION.json` (schema `webpent.publication.v1`, bound to the
  same run/head) -> this record commit (PUBLICATION.json + BUILD_INFO's
  publication block and git_head — pure bookkeeping, no code delta).
  The honesty gate re-measured on the record state: PASS.
- The window's acceptance inventory (all measured): the report proof
  gate 147 + the re-bound W4 20 + the authority suites 62; the
  transport conformance 63 + the 39 scope-dependent suites; the
  identity resume 13 + the checkpoint suites 38; the guardrails 13;
  the v0.43 revalidation MET (28/28, byte-identical); the type-check
  baseline frozen (total 1); the release chain reconciled end to end
  and now re-bound to v0.56.0; the ruff ratchet improved and frozen
  (8125); the full-suite record 10459/10448/2 (both re-bind gates,
  satisfied); the battery #34 green through the new campaign path;
  CI green read from the API at every push (#193, #195, #196, #197,
  #198).
- The named residuals carried forward: the bound session's
  shared-store persistence (a restart reports not_found explicitly);
  the CLI/spine/lane launch paths' adoption of the authorization
  binding (strict mode fails them closed meanwhile); the
  response-byte ceiling (not admissible on the hook-based read path);
  the authority-manifest checklist (D5) and the three-records law
  (L29) for every later thaw.
- The next window per the master plan: UM-DR-59 (deterministic
  validators, discovery coverage).
