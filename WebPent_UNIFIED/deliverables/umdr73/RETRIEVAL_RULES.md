# RETRIEVAL_RULES — what counts as a source (UM-DR-73)

| Class | Definition | Accepted as | Refused as (named) |
|---|---|---|---|
| **Primary** | the register snapshot (`inputs/register_snapshot.md`, append-only, sha256-bound); the API snapshot (`inputs/api_runs.json`, `api_battery_artifacts.json`, `api_environment.json`, `api_repository.json`); a campaign record file in the tree (schema `umdr49-real-campaign/*` with `target_url` + `findings_total`); the window's own refreeze script; a CLOSE_EVIDENCE gates block | a value with its chain (file + sha256 + field) | — |
| **Derived** | a battery row a previous window committed from its own first-hand read of a downloaded artifact (`umdr70-battery-rows/1.0.0`, `umdr71-provisioned-login-matrix/1.0.0`, the `battery_rows_*.json` files) | a value tagged `derived` with the file's sha256 — never as primary | a derived row presented as primary → the test `test_derived_rows_are_never_tagged_primary` fails |
| **Declared** | the cause / lesson bindings and the window-74 candidates (`inputs/cause_bindings.json`, `lesson_bindings.json`, `window74_candidates.json`) — the operator's reading at the window | only after verification against the snapshot (the register line quoted) or the tree (the deliverable's sha256) | `cause_unbound`, `lesson_evidence_unverified`, `later_decision_unverified` |
| **Reference** | a prompt's or a review's reading ("CI #288 reported success") | never as a source | it is re-read live at the opening (`reported_not_read` until then) |

**Attribution of runs to windows:** `head_mention` (the window's block names the run's head) → `earliest_head_mention` (several windows name it: the earliest produced it) → `time_window` (the run's date falls in a window's span) → `head_unattributed` (null by name). The basis is recorded on every run.

**A record's battery run:** the battery run whose `[created_at, updated_at]` interval contains the record's own `measured_at` — a measurement, not a guess; a record outside every interval is a local measurement (null by name).

**The frozen snapshot:** `inputs/manifest.json` lists every file with its sha256 and never lists itself; a generator refuses a tampered snapshot (fail-closed). After the capture the generators read NO network; the capture is the only networked step (`scripts/umdr73_capture.py` through `scripts/gh62.py`).

**Numbers:** every published number carries a chain (field ← source file ← extraction); a number without a chain becomes `{"null_reason": "untraceable_number"}` before publication (`traceability_ratio` measures it). Nulls carry their named reason (`artifact_expired`, `run_archived`, `deliverable_absent`, `field_absent_in_record`, …).

**The first campaign is measured:** the first UM-DR window in the register (window 10, 2026-11-05), the first battery run readable (#1, 2026-11-27T10:19:31Z, failure), the first primary record by its own measured_at (`deliverables/umdr49/run_files/webgoat_run1.json`, 2026-11-25T16:20:44.958409+00:00). The `FIELD_CAMPAIGN_RECORDS` directories in the tree: 10 (the oldest among them holds the earliest records — verified, not assumed).

**Retrieval is reading.** Nothing was re-run to be retrieved: no battery, no CI, no campaign.
