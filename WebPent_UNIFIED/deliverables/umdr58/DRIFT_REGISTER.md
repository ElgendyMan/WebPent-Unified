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
