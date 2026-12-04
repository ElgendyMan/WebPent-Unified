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
