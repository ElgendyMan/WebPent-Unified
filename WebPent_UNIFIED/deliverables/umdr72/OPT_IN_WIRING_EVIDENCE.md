# UM-DR-72 — The opt-in manual wiring + the declared entry point (OPT_IN_WIRING_EVIDENCE)

**Window:** UM-DR-72, closed 2027-01-01. **Source head:** `e011be6683396db4d9bcada82619c855737ff026` (the docs-only close follows; its own CI reading is recorded in the addendum or the next opening). **Tested head:** `e011be6` (CI #286 success, read first-hand to its conclusion) — the three pushed commits `0aa6079` (WP-1 + WP-2 + the local measurement + the fix-first), `c832d5b` (the calendar-expired fixture fix), `e011be6` (the BUILD_INFO WP-c re-freeze). **Inherited baseline:** `67eacef` (the UM-DR-71 close). **Environment:** this sandbox (Linux, Python 3.12.16, uv 0.14.0), the pinned WebGoat v2026.5 jar fetched from the registry by its pinned digest and run on JDK 25; sqlmap 1.10.11 and dalfox 3.3.0; GitHub Actions ubuntu-latest for the battery. **Raw evidence:** every file under this directory with its sha256 in `EVIDENCE/opt_in_battery_matrix.json` (`raw_evidence_manifest`) and `CLOSE_EVIDENCE.json`.

## The owner's window decision, transferred verbatim

UM-DR-72 نافذة **التوصيل المُختار من الطرفين**: تُوصِّل الهوية القانونية بالبطارية **تشغيلًا يدويًا مُختارًا فقط** (`workflow_dispatch` بمدخل صريح، لا في cron أبدًا)، بكل سياج الأسرار (ملف مؤقت 0600 يُحذف في `always()`، نطاق مربوط بمعمل المعمل، لا تمرير لأي `pull_request`، حماية بيئة بمراجع إلزامي)، **وتُربط نقطة الدخول بإعداد الحملة** بحيث يبدأ الزحف حيث الأسطح فعلًا (تصريح المشغّل أو إعداد النشر — لا حرفية تطبيق في `src/`). ثم تُقاس البطارية الموصولة يدويًا مقابل المجدولة العمياء: **الهدف المسمّى مرشّحون > 0 خلف الجدار في البطارية نفسها**، وكل مشتق Pending يمرّ عبر مساره الحتمي كما هو. **قوانين لا تُساوَم:** الافتراضي OFF لا يتغير، المجدول يبقى أعمى، قانون الأسرار في كل صف وكل سجل مهمة، صفر معرفة تطبيقية في الكود، الأصل لا يُعدَّل ولا يُعاد وسمه، ولا اختبار يُضعَّف.

The owner's standing decision (recorded verbatim in UM-DR-71's register and carried as this window's law): "fix-first؛ توصيل opt-in يدوي بعد قياس > 0 — والقياس حققها" — the wiring is authorized as a CHOSEN MANUAL run only, never in the scheduler.

## 1. The inherited reading (Phase 0, read first-hand before any writing)

- `main` HEAD `67eacefa2e041eab89b051593fd2b477be0d16c8` (the docs-only UM-DR-71 close). CI #285 (run 52851958477) on it: **success**, read to its conclusion — both jobs (`tests` 163611565210 every step green, `g08-inventory` 163611564743).
- Batteries #73 (dispatch, on 214ac45), #74 (schedule, run 52934214033) and #75 (schedule, run 53116549213) on the head: success; rows read from the downloaded artifacts — juiceshop 16/0 (69 points → 5 candidates; sqlmap 7 + dalfox 3; 10 verdicts all Pending), webgoat 46 → 0 (BLOCKED `registration_endpoint_not_discovered` at the bare root), dvwa 49 → 0 — identical across 73/74/75. The independent review's reference ("battery #74 … the entry point was not right") is now a first-hand reading.
- **A constraint measured at the opening:** the pasted fine-grained PAT maps to `ElgendyMan` (admin on the repository) but `GET /actions/secrets` and `PUT /environments/umdr72-authorized-identity` answered **403 "Resource not accessible by personal access token"**; `GET /environments` answered 200 with `total_count: 0`. Consequence, never patched: the protected environment (the required reviewer) and the secret `WEBPENT_AUTHORIZED_IDENTITY_FILE` can only be created by an owner credential carrying the Secrets and Environments write permissions. Everything else in this window was built and measured.
- A probe on the PINNED build (v2026.5): the lab's own default demo account logs in through `/WebGoat/login` form-encoded (302 → `welcome.mvc`, session cookie present; a wrong password → 302 back to the form's own `?error`). The values were read in memory from the build's own source and never printed.

## 2. WP-1 — the opt-in manual wiring, by the letter (`.github/workflows/umdr49_real_battery.yml`)

| Law | Where it lives | Measured |
|---|---|---|
| An explicit opt-in only; default OFF; read from no other source | `on.workflow_dispatch.inputs.use_authorized_identity` (boolean, default `false`) | `tests/test_umdr72_opt_in_wiring.py` (8 tests) parses the workflow: the input is the only one, boolean, default false |
| The scheduler stays blind | the cron `"0 2 * * *"` verbatim; the `real-ground` job `if: github.event_name != 'workflow_dispatch' \|\| inputs.use_authorized_identity != true`; no step of that job references the secret or the identity | battery #76 (dispatch false — the cron's own job): identity BLOCKED `registration_refused_302`, 0 candidates; job-log identity scan 0 hits |
| The secret is read once, never a command argument, never printed | the step "Provision the authorized identity" alone reads `${{ secrets.WEBPENT_AUTHORIZED_IDENTITY_FILE }}` into its `env`; nothing else references any secret | the structural test: exactly one `secrets.` reader, never in `run:` |
| A temporary 0600 file outside the tree; the path alone reaches the campaign step | `umask 077`, `mktemp /tmp/umdr72-identity.XXXXXXXX`, `chmod 600`, `stat -c %a` asserted 600, `GITHUB_OUTPUT` carries the path; the campaign step's `env` carries the path only | the test asserts the mode, the path prefix and the output; battery #77: the file never existed (the refusal came first) |
| Deleted in `always()` even when anything before failed | the step "Always — delete the temporary identity file" (`if: always()`), still present = failure | battery #77 step 12 success: `identity_channel: nothing was written — the channel was refused before any file existed` |
| An empty secret refuses closed by name | `secret_not_provisioned` written to `pipeline/identity_channel.txt`, `exit 1` | battery #77 step 10: **failure by design** — `REFUSED secret_not_provisioned — … nothing was written, nothing was sent` |
| A protected environment with a required reviewer | `environment: umdr72-authorized-identity` on the opt-in job | the environment `umdr72-authorized-identity` (id 32896063036) now exists — auto-created by run #77 — with `protection_rules: []` and no branch policy: **UNPROTECTED until the owner adds the reviewer** (the PAT could not; 403 first-hand) |
| No `pull_request`, ever | the trigger set is `schedule` + `workflow_dispatch` only | the test: `set(on) == {'schedule', 'workflow_dispatch'}` |
| The identity reaches its lab alone | the opt-in campaign step exports the path to the WebGoat campaign; juiceshop and dvwa run with `env -u WEBPENT_AUTHORIZED_IDENTITY_FILE` | the test counts the two unsets; the engine's same-origin law binds the login to the engagement's host |
| The record law | `scripts/umdr70_joblog_scan.py` on every job log of both runs | 0 hits (1860 + 483 lines; every pattern); the masked lines are GitHub's own redactions |

The battery rows of the two dispatches on the pushed head (`EVIDENCE/opt_in_battery_matrix.md`): **#76 blind (false)** — success; juiceshop 16/0 unchanged (69 → 5 candidates, sqlmap 7 + dalfox 3, 10 Pending); webgoat **60 → 0** at the NEW deployment door (`registration_refused_302`, bridge surfaces 2 → `no_authenticated_campaign_session`); dvwa 49 → 0; B2.1 authwall VERIFIED; the zero-knowledge gate **CLEAN** in the battery's own evidence for the first time since battery 65. **#77 authorized (true)** — conclusion **failure by design**: steps 1–9 green (preflight, bring-up, smoke, the DVWA provision, the tools), step 10 REFUSED `secret_not_provisioned`, step 12 (always delete) success, step 15 (upload) success → artifact `umdr72-opt-in-evidence` (id 18418514077, 15767 B, sha256 `c52c6ebe…`), whose `pipeline/identity_channel.txt` is the evidence of the refusal.

## 3. WP-2 — the declared entry point (the crawl starts where the surfaces are)

The structural rule (`scripts/umdr49_real_campaign.py::_resolve_entrypoint`, zero application knowledge): the operator's declaration in the identity file (`operator_declaration`, first — the dedicated frozen reader `read_declared_entrypoint` returns that string ALONE) else the campaign's own `--url` (`deployment_config`); a non-resolvable declaration is `entrypoint_invalid`; a declaration outside the deployment target's origin is `entrypoint_origin_mismatch` — the crawl and the identity never leave the engagement's declared target; the record's SCHEMA 1.4.0 → 1.5.0 (the `entrypoint` field: the effective URL, the source, the deployment URL, the refusal). The battery's WebGoat link corrected to the lab's own door `http://127.0.0.1:8080/WebGoat` (a deployment setting; juiceshop/dvwa unchanged). The form bridge, the transformer and the supply ledger are untouched (the 671 pins hold except the two declared re-pins). `tests/test_umdr72_entrypoint.py` (21 tests); four record-schema assertions follow 1.5.0.

**Measured on the pinned build locally (the battery's own campaign command, v2026.5, LLM off, sqlmap + dalfox on PATH):**

| row | link (deployment) | identity | identity outcome | entrypoint source / refusal | points | candidates |
|---|---|---|---|---|---|---|
| `off` | the OLD bare root (404) | OFF | BLOCKED `registration_endpoint_not_discovered` | deployment_config | 46 | 0 |
| `off_entry` | the NEW door | OFF | BLOCKED `registration_refused_302` | deployment_config | 60 | 0 |
| `on_deployment` | the NEW door | the demo identity, no entrypoint declaration | ACQUIRED | deployment_config | 50 | **2** |
| `on_entry` | the OLD bare root | the demo identity WITH the entrypoint declaration | ACQUIRED | **operator_declaration** (the declaration lifted the crawl) | 50 | **2** |
| `wrong_entry` | the OLD bare root | a wrong password | BLOCKED (the provisioned refusal recorded in `provisioned_attempt`, the synthetic fallback refused too) | operator_declaration | 61 | 0 |
| `mismatch` | the NEW door | an entrypoint on another origin (port 9090) | ACQUIRED | deployment_config / **entrypoint_origin_mismatch** (the crawl stayed at the door) | 50 | 2 |

Every derived candidate in the on-rows was judged by the SAME sqlmap lane (`username` and `email` on `POST /WebGoat/login`) — both verdicts **Pending `tool_no_marker`** in every on-row; the deterministic lane unchanged. The identity record carries field NAMES (`email`, `password`, `username`) and the cookie NAME only (`JSESSIONID`), the session sealed in the vault; `verification.outcome` is the unchanged `default_transport_unverified` (probes 0 — reported as it is). The secrets law: the username string appears 0 times in every record and log; the pinned lab's default demo value coincides with the product's lowercase name, so a naive scan counts the legitimate `app`/`campaign_id`/`engagement_id` fields — a value-context scan (identity/login/verification subtrees, cookie values) found 0. The identity file was deleted in `finally`.

## 4. WP-3 — the named target: candidates > 0 behind the wall IN THE BATTERY

**Not met in the battery — named, not patched.** The authorized battery row (#77) is BLOCKED at `secret_not_provisioned`: the two account-side settings the wiring requires — the environment's required reviewer and the secret — could not be created by the pasted PAT (403 first-hand). The 0 → N target is met locally on the battery's own pinned build at both sources (`on_deployment` 50 → 2, `on_entry` 50 → 2) and the blind battery stays blind (16/0, 60 → 0, 49 → 0). The owner's steps to light the row are in `CLOSE_EVIDENCE.json` (`owner_steps_to_light_the_authorized_row`): add the required reviewer to `umdr72-authorized-identity` (prevent self-review OFF, so the owner's own dispatch can be approved; deployment branches: main only), create the secret with the pinned lab's own default demo account + `login_endpoint: /WebGoat/login`, dispatch with `use_authorized_identity=true`, approve, read `run_files/authorized/*_run72.json`. Nothing is wired in the scheduler — no exception.

The scheduled battery on the pushed head itself is read at the next session's opening (the cron's next run; the law of the close-head readings): the manual blind dispatch #76 is the cron's own job on the same head.

## 5. The fix-firsts (each measured, declared before the code, in the register)

1. **The masked zero-knowledge gate.** The local replica ran the gate on the inherited head and it answered VIOLATIONS — `identity_acquisition.py: 'WebGoat/'`: the UM-DR-69 narrative docstring named two of the labs inside `src/` (introduced by `cf01276`). The battery had carried the VIOLATION line in its own evidence since battery 66 (b66, b67, b68, b71, b72, b73, b74, b75) while every step PASSED — the `| tee` pipe masked the exit code. Fix: the second declared thaw (a DOCSTRING alone, re-pinned in the same commit) and `set -o pipefail` on both gate steps. The gate is CLEAN (24 literals, 1177 files) locally and in #76's evidence; the history stays recorded.
2. **Six calendar-expired fixtures.** The first full-suite evidence run on `0aa6079` measured 7 failed: the re-bind gate itself and six `test_m2_authorization_manifest.py` tests — the fixture's hardcoded validity window `2026-01-01 .. 2027-01-01` expired on 2027-01-01 (`manifest BB-2026-777 expired`). Fix `c832d5b`: the valid-manifest fixture brackets the test clock; every assertion untouched (not a weakening).
3. **The stale BUILD_INFO accounting.** The honesty gate named `suite_count 10717` lagging the collected reality 10935 by 218 (> 200) — the window's 29 new tests crossed the inherited margin. The WP-c re-freeze `e011be6` carries the record's OWN accounting (the full suite with evidence on the clean tip `c832d5bab5aa`: 10935 collected / 10935 started / 10925 passed / 1 failed = the re-bind gate itself; coverage 78.53% against the 72% floor; tree_clean TRUE), the durable record `deliverables/umdr72/FULL_SUITE_EVIDENCE.json` and the honesty gate's pointer (umdr72, then umdr61). No hand-written number.

## 6. The exit gate, item by item (`CLOSE_EVIDENCE.json`)

1. The authorized row in the battery — **NAMED GAP** (BLOCKED `secret_not_provisioned`; met locally on the pinned build 0 → 2 at both sources).
2. The scheduler blind — MET (cron verbatim; the scheduled job never references the secret; #76 measured blind; log scan 0).
3. The secrets law — MET (scan 0 hits; the empty secret refused closed by name; nothing written; default OFF unchanged).
4. Zero application knowledge — MET after the fix-first (CLEAN locally and in #76; the masked history recorded).
5. Zero regressions — MET with the named input change (juiceshop 16/0 identical; webgoat 60 → 0 and dvwa 49 → 0 in candidates — webgoat's recorded points moved 46 → 60 because WP-2's link now starts at the lab's door, the window's own order; B2.1 VERIFIED).
6. CI green — MET on the pushed head `e011be6` (#286 success, both jobs, 39/39 steps, read first-hand); the close commit's own run is read at the addendum or the next opening.
7. Ritual and measurement — MET (two declared thaws re-pinned in the same commit, 671 → 671 all MATCH; DR-009 1350 → 1351 (+5/−5 unique, pin 31 unchanged); manifest digest re-bound; BUILD_INFO re-frozen from the record; local gates EXIT=0).
8. The deliverables — MET (this directory).

**v0.59.0 stands — no new release.** The owner is reminded to rotate the PAT pasted into the chat.

## 7. Candidates carried to window 73

(1) the authorized battery row itself — once the owner lights the environment reviewer + the secret (73's first measurement, opt-in manual only); (2) the crawl behind the wall — the lesson surfaces (the authenticated landing's JSON 404 dead end; a browser channel or the lesson-menu surface); (3) the external chain anchor — umdr60 residual 2, an authorized target; (4) blind_template_injection — a browser channel.
