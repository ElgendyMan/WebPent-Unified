# UM-DR-58 — Type-Check Baseline (WP-f, non-blocking)

Strict mypy on this codebase is a journey, not a switch. This window
(the master plan's work package 10) freezes a BASELINE of the current
error counts on the trust-critical modules and adds a NON-BLOCKING CI
step that reports drift — visibility first, enforcement when the counts
reach zero.

## The measured baseline (2026-12-05, mypy 2.3.1, `--follow-imports=silent`)

| Module | Errors |
| --- | --- |
| `src/webpent/utils/audit_keys.py` | 0 |
| `src/webpent/reporting/proof_trust.py` | 0 |
| `src/webpent/shared/operator_authorization.py` | 0 |
| `src/webpent/shared/engagement_scope.py` | 0 |
| `src/webpent/auth/reauth_vault.py` | 0 |
| `src/webpent/graph/checkpoints.py` | 0 |
| `src/webpent/config/settings.py` | 0 |
| `src/webpent/shared/llm.py` | 1 — `import-not-found` for the OPTIONAL `langchain_community.chat_models.cloudflare_workersai` (a library-stub absence, not a type defect) |
| **total** | **1** |

The window's own modules (the key ring, the proof gate, the operator
authorization, the scope chokepoint, the vault, the checkpoints) are
strict-mypy-clean at birth — that is the actual finding: the trust
chain this window built carries zero strict-mode type debt.

## The ratchet law

`scripts/run_type_check.py` (the machine record:
`scripts/type_check_baseline.json`):

- plain run: report + compare — exit 1 on a REGRESSION (any listed
  module's count rising), exit 0 otherwise; an IMPROVEMENT prints the
  gain and asks to freeze it (`--update-baseline`) exactly like the
  ruff ratchet;
- `--update-baseline`: re-freeze the counts (a window-end move with the
  reason recorded here);
- only the LISTED modules count — site-packages stub noise never enters
  the baseline;
- the CI step (`ci.yml`, "Type-check baseline (UM-DR-58,
  non-blocking)") runs with `continue-on-error: true` — a regression
  reports red in the job but NEVER blocks the build. Enforcement (the
  blocking step) lands the day the total reaches zero.

## The tests

`tests/test_umdr58_type_check.py` pins the contract: the baseline
parses, its module keys are exactly the script's critical list, every
listed file exists, and every count is a non-negative int — so the
baseline cannot silently rot or drift out of scope.
