# UM-DR-58 → UM-DR-65 — PROGRAM STATE (the single program-state record)

**Read this first.** It is updated at each window close and pushed with
each close. It is the reference the owner and every later directive read.
Last updated: 2026-12-12 — UM-DR-60 CLOSED; the v0.58.0 publication BLOCKED at `f24905d` (the dependency CVE gate: 4 unpatched `orjson` advisories with no fixed release) and then decided by the owner (`orjson` out of the lock, `meteorjson[orjson]` in); the full suite and the battery measured again on the decided lock (sha256 `4a6e3d7b1902`): the adaptive scheduler and the composite chains govern the official path; the full-suite record 10677 / 10677 / 10668 accounting_consistent=true on `21b8de6`; battery #44 (`48939708161`) success with 0 regressions on the 58/59 fields (dvwa_run1: 115 requests, 0 findings, 0 confirmed, identity BLOCKED (registration_endpoint_not_discovered) ; juiceshop_run1: 236 requests, 16 findings, 0 confirmed, sqlmap x7 + dalfox x3, identity CREATED ; webgoat_authwall: wall_enforced True, B2.1 VERIFIED (behind the wall measured with the lab's own legal session) ; webgoat_run1: 91 requests, 0 findings, 0 confirmed, identity BLOCKED (registration_endpoint_not_discovered); 31 volatile changes, the timestamps / durations / generated ids).

## The program

- Directive: `UMDR58_PROMPT.md` (the owner's decisions + the execution
  law). Governing precedence on conflict: (1) the program document
  `UMDR58_PROGRAM_ULTIMATE_COMPLETION.md`, (2) the master plan
  `WEBPENT_ULTIMATE_AUTONOMOUS_BUG_HUNTER_MASTER_PLAN.md`, (3) the
  directive. Any earlier draft named UM-DR-58 is void.
- Shape: Phase 1 engineering (UM-DR-58 → 59 → 60 → 61 → 62 → 63) → the
  feature-freeze gate (v0.60.0 "Capability-Complete") → Phase 2 field
  (UM-DR-64A, 64B, 64C) → UM-DR-65: the single G8 verdict on the ten
  qualification dimensions, v1.0.0, `FINAL_ULTIMATE_VERDICT.md`. The
  project closes either way: "Ultimate" is granted by measurement or
  stays NOT GRANTED with the remainder named.

## Start state — facts read from the API on 2026-12-04 (not assumed)

| Fact | Value |
| --- | --- |
| main head | `8313497` (the v0.55.0 publication record) |
| tag `v0.55.0` | commit `9ac2faf2eafd43ae3e1f7ace0c5a4e82e5443266` |
| Release | `468915166` — https://github.com/ElgendyMan/WebPent-Unified/releases/tag/v0.55.0 |
| CI on the release head | run `47299553462` — completed / success |
| CI on the record head | run `47304876729` — completed / success |
| frozen manifest | 664 entries |
| DR-009 inventory | 1316 records, unapproved pin 29 |
| window 57's verdict | G8 NOT GRANTED (one VERIFIED G6 item, four NOT_VERIFIED with literal causes; G7 VERIFIED; zero-knowledge CLEAN) |

## Windows

| Window | State | Opened / closed | Head at close | Release | Measured verdict |
| --- | --- | --- | --- | --- | --- |
| UM-DR-58 — trust boundaries + reconciliation | **CLOSED** | opened 2026-12-04, closed 2026-12-05 | the publication record head (this commit, on the green release head f4137cb) | v0.56.0 = tag + Release 470452441 + PUBLICATION.json (CI run 47537033365 green on the exact published head) | the acceptance inventory: proof gate 147 + conformance 63 + identity resume 13 + guardrails 13 all green; the full-suite record 10459/10448/2-re-bind-gates (honesty PASS); the battery #34 green through the new campaign path; the v0.43 revalidation MET 28/28; no v0.43 item ambiguous |
| UM-DR-59 — deterministic validators, discovery coverage | **CLOSED** | opened 2026-12-06, closed 2026-12-07 | the publication record head (on the green CI head, the v0.57.0 release head) | v0.57.0 = tag + Release + PUBLICATION.json (CI green on the exact published head) | the exit gates measured: discovery recall 19/19 through the schema channel apart from the vulnerability recall; the seeded verification 9 true positives through the proof gate and zero promotions on the clean twin (the window gate passed=false by its coded zero-miss rule — the reflected-XSS case, honestly INCONCLUSIVE without a browser-evidence channel); the matrix with no IMPLEMENTED_NOT_INTEGRATED in a critical-path cell; the battery #37 green with zero regression on the 58 fields; the full-suite record 10624/10615/0 accounting_consistent=true |
| UM-DR-60 — research autonomy (adaptive scheduler, composite chains) | **CLOSED** | opened 2026-12-08, closed 2026-12-11 | the code tip `c1c89b7` (the full-suite record on `21b8de6`) | v0.58.0 publication BLOCKED (NOT MET) at this commit — CI runs `48873303052` (number 207) and `48873542125` (number 208) on `f24905d` failed the dependency CVE gate on 4 unpatched `orjson 3.12.0` advisories (PYSEC-2026-4403/4404/4405/4406); the owner's risk decision and a green CI run on the decided head are required before the publication record (no tag, no Release, no `PUBLICATION.json`, no allowlist entry written) | the exit gates measured: evidence alone moves the selection (`f01_ssrf_confirm` -> `f02_ssrf_refute` on the frozen fixture while the legacy order is unchanged); the Repeat Guard hard in the selector and in `ResearchControlLoop.step()`; identity conflicts never parallelized (server overlap 2 independent vs 1 shared); a two-step chain `multi_step_chain_confirmed` with both steps replay-verified and the four halt reasons each measured; the full-suite record 10677 / 10677 / 10668 (0 failed), accounting_consistent=true; battery #44 (`48939708161`) success with 0 regressions on the 58/59 fields (dvwa_run1: 115 requests, 0 findings, 0 confirmed, identity BLOCKED (registration_endpoint_not_discovered) ; juiceshop_run1: 236 requests, 16 findings, 0 confirmed, sqlmap x7 + dalfox x3, identity CREATED ; webgoat_authwall: wall_enforced True, B2.1 VERIFIED (behind the wall measured with the lab's own legal session) ; webgoat_run1: 91 requests, 0 findings, 0 confirmed, identity BLOCKED (registration_endpoint_not_discovered); 31 volatile changes, the timestamps / durations / generated ids) |
| UM-DR-61 — blind families over the existing OAST | not opened | | | | |
| UM-DR-62 — protocol depth | not opened | | | | |
| UM-DR-63 — economics and types | not opened | | | | |
| Feature-freeze gate | not reached — after UM-DR-63 | | | v0.60.0 | |
| UM-DR-64A — frozen field measurement | not opened | | | | |
| UM-DR-64B — agentic safety assurance (ASI01–ASI10) | not opened | | | | |
| UM-DR-64C — XBOW/XBEN (conditional authorization) | not opened — stop gate 2 before it | | | | |
| UM-DR-65 — qualification, the G8 verdict, closure | not opened | | | v1.0.0 | |

## Feature-freeze gate (program §4)

Not reached. After the freeze: no new family, vector, integration or
refactor — only experiment-revealed defect fixes in short declared
windows; opening a feature is a new owner decision.

## Batteries (one per tree when the campaign path is touched)

| Battery | Run id | Window | Result |
| --- | --- | --- | --- |
| 33 | `47295504121` | UM-DR-57 W4 | no regression on every measured field (the closing battery) |
| 34 | `47490349056` | UM-DR-58 | green through the new campaign path (Juice Shop 236 requests, 16 findings / 0 confirmed, sqlmap x7 + dalfox x3; the preflights' full origin decision) — reconciled into this table by UM-DR-59 as the directive asks |
| 37 | `47757096879` | UM-DR-59 | no regression on the 58 fields (the closing battery, its number read from the API at dispatch; the validator phase 336s -> 213s, the same decisions) |
| 41 | `48481764597` | UM-DR-60 | no regression on the 58/59 fields (3 other field changes, each named in `deliverables/umdr60/FIELD_CAMPAIGN_RECORDS/battery_run41/BATTERY_COMPARE.json`, all identity-only (the same elements once the per-run identities are taken out: final_url on 1 list, finding_id on 2 lists); battery #41 (`48481764597`) success with 0 regressions on the 58/59 fields (dvwa_run1: 115 requests, 0 findings, 0 confirmed, identity BLOCKED (registration_endpoint_not_discovered) ; juiceshop_run1: 236 requests, 16 findings, 0 confirmed, sqlmap x7 + dalfox x3, identity CREATED ; webgoat_authwall: wall_enforced True, B2.1 VERIFIED (behind the wall measured with the lab's own legal session) ; webgoat_run1: 91 requests, 0 findings, 0 confirmed, identity BLOCKED (registration_endpoint_not_discovered); 31 volatile changes, the timestamps / durations / generated ids); the zero-knowledge gate CLEAN; its number read from the API at dispatch) |
| 44 | `48939708161` | UM-DR-60 | no regression on the 58/59 fields (3 other field changes, each named in `deliverables/umdr60/FIELD_CAMPAIGN_RECORDS/battery_run44/BATTERY_COMPARE.json`, all identity-only (the same elements once the per-run identities are taken out: final_url on 1 list, finding_id on 2 lists); battery #44 (`48939708161`) success with 0 regressions on the 58/59 fields (dvwa_run1: 115 requests, 0 findings, 0 confirmed, identity BLOCKED (registration_endpoint_not_discovered) ; juiceshop_run1: 236 requests, 16 findings, 0 confirmed, sqlmap x7 + dalfox x3, identity CREATED ; webgoat_authwall: wall_enforced True, B2.1 VERIFIED (behind the wall measured with the lab's own legal session) ; webgoat_run1: 91 requests, 0 findings, 0 confirmed, identity BLOCKED (registration_endpoint_not_discovered); 31 volatile changes, the timestamps / durations / generated ids); the zero-knowledge gate CLEAN; measured on the lock the owner's decision produced (sha256 `4a6e3d7b1902`); its number read from the API at dispatch) |

The next battery number is read from the API at dispatch — never assumed.

## Full-suite evidence

| Record | Head | collected / started / passed | accounting_consistent |
| --- | --- | --- | --- |
| `deliverables/umdr57_closure/FULL_SUITE_EVIDENCE.json` | `81a0d5d` | 10206 / 10206 / 10195 (2 failed — both re-bind gates) | **false** (10,206 vs 10,207: the legacy terminal summary folds one module-level collection skip into "skipped") |
| `deliverables/umdr58/FULL_SUITE_EVIDENCE.json` | `b38171f` | 10459 / 10459 / 10448 (2 failed — both re-bind gates, satisfied by the re-freeze) | **true** (reconciled into this table by UM-DR-59 as the directive asks) |
| `deliverables/umdr59/FULL_SUITE_EVIDENCE.json` | `ea6065b` | 10624 / 10624 / 10615 (0 failed; the lag 165 < 200, no re-freeze needed) | **true** |
| `deliverables/umdr60/FULL_SUITE_EVIDENCE.json` | `a3e38d2` | 10677 / 10677 / 10668 (0 failed; the suite_count lag 2 < 200 at test time) | **true** |

Law 8: any full-suite record without `accounting_consistent = true` on
the exact tested head blocks qualification. The fix starts in UM-DR-58.

## Evidence links

- Window 57 closing documents: `deliverables/umdr57/closing/` and
  `deliverables/umdr57/FINAL_ULTIMATE_VERDICT.md`.
- UM-DR-58 window register: `deliverables/umdr58/DRIFT_REGISTER.md`;
  the MAIN lineage register: `WebPent_UNIFIED/DRIFT_REGISTER.md`.

## The two owner-return gates (the only ones)

1. A window's exit gate fails twice in a row with the same root cause →
   return to the owner with the root diagnosis and decision options.
2. Before UM-DR-64C, if the named authorization constraints (pinned repo
   commit, challenge ids and image digests; black-box primary; pinned
   model/budgets/retry policy; raw logs per challenge; no hardcode after
   seeing results) cannot be satisfied → return with a decision package.

Otherwise: a continuous run to v1.0.0 and the final verdict.
