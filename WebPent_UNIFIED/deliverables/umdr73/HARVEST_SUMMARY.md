# UM-DR-73 — HARVEST SUMMARY (the last campaign against the first, every number with its chain)

- ledger: `deliverables/umdr73/CAMPAIGN_LEDGER.json` sha256 `173af7903729d80e…`; register snapshot sha256 `fce5c14a94ee236f…`
- first campaign: window 10; first battery run #1; first primary record deliverables/umdr49/run_files/webgoat_run1.json
- closure_index = 100.0 (verified lessons with a verified later decision ÷ written lessons × 100)
- traceability_ratio = 100.0 (155 numeric leaves published; 0 nulled before publishing as untraceable)

## Targets — first → last (the delta and its named cause)

| target | first row (battery # / file) | last row (battery # / file) | findings | confirmed | injection points | candidates | last row's own reasons | causes (verified register line) |
|---|---|---|---|---|---|---|---|---|
| dvwa | #11 `deliverables/umdr53/FIELD_CAMPAIGN_RECORDS/pipeline_green/run_files/dvwa_run1.json` | #76 `deliverables/umdr72/EVIDENCE/battery_rows_76_blind_dispatch.json` | 0 → 0 (Δ 0) | 0 → 0 | null (field_absent_in_record) → 49 (Δ null (delta_unavailable (a side is null by name))) | null (field_absent_in_record) → 0 (Δ null (delta_unavailable (a side is null by name))) | {"bridge_reasons": {"no_authenticated_campaign_session": 1}, "identity_cause": "registration_endpoint_not_discovered"} | `blind_no_session` → register line 3647 |
|  | series findings_total: b11=0(w54); candidates_with_injection_points: b21=0(w54) | | | | | | | | |
| juiceshop | #11 `deliverables/umdr53/FIELD_CAMPAIGN_RECORDS/pipeline_green/run_files/juiceshop_run1.json` | #76 `deliverables/umdr72/EVIDENCE/battery_rows_76_blind_dispatch.json` | 6 → 16 (Δ 10) | 0 → 0 | null (field_absent_in_record) → 69 (Δ null (delta_unavailable (a side is null by name))) | null (field_absent_in_record) → 5 (Δ null (delta_unavailable (a side is null by name))) | {"bridge_reasons": {"no_form_surface_recorded": 1}, "identity_cause": {"null_reason": "field_absent_in_record"}} | — (null: no declared binding) |
|  | series findings_total: b11=6(w54) → b20=7(w54) → b21=11(w54) → b27=16(w57); candidates_with_injection_points: b21=4(w54) → b27=5(w57) | | | | | | | | |
| webgoat | #11 `deliverables/umdr53/FIELD_CAMPAIGN_RECORDS/pipeline_green/run_files/webgoat_run1.json` | #76 `deliverables/umdr72/EVIDENCE/battery_rows_76_blind_dispatch.json` | 0 → 1 (Δ 1) | 0 → 0 | null (field_absent_in_record) → 60 (Δ null (delta_unavailable (a side is null by name))) | null (field_absent_in_record) → 0 (Δ null (delta_unavailable (a side is null by name))) | {"bridge_reasons": {"no_authenticated_campaign_session": 1}, "identity_cause": "registration_refused_302"} | `wp72_entry_point_fix` → register line 4029; `bare_root_404` → register line 3891 |
|  | series findings_total: b11=0(w54) → b76=1(w72); candidates_with_injection_points: b21=0(w54) | | | | | | | | |

## Causes (declared, verified against the register snapshot)

- **blind_no_session** (dvwa; fields candidates_with_injection_points, bridge_reasons) — status `bound`; register line 3647: “operator's (`no_authenticated_campaign_session`: a blind campaign on a”
  - cause: the form bridge carries the lab's two recorded surfaces but a blind campaign forms nothing: no_authenticated_campaign_session (UM-DR-70's named reason).
- **wp72_entry_point_fix** (webgoat; fields injection_points_recorded, identity_cause, bridge_reasons, findings_total) — status `bound`; register line 4029: “**CI and batteries (read first-hand from the API and the downloaded artifacts):** CI #286 (run 53183627567, event push) on `e011be6`: **success** — read to its conclusion (both jobs: `tests` 164692766746 with all 39 steps green, `g08-inventory` 164692766446). Battery #76 (run 53183659453, workflow_dispatch with `use_authorized_identity=false` — the cron's own job chosen by hand; the number read fr”
  - cause: WP-2 of UM-DR-72 corrected the battery's link from the bare root (404) to the lab's own door: the recorded points moved 46 -> 60 and the blind refusal moved from registration_endpoint_not_discovered to registration_refused_302 (the door's form refuses the synthetic registration); candidates stay 0 (no session).
- **bare_root_404** (webgoat; fields candidates_with_injection_points) — status `bound`; register line 3891: “`http://127.0.0.1:8080`, answering 404) records 0 surfaces → 0 candidates”
  - cause: the blind battery at the bare root recorded no surfaces: 0 candidates (UM-DR-71's on-row reading); at the door the bridge reports no_authenticated_campaign_session — the blind row stays 0 candidates with the reason named in the row itself.

## Lessons (each with verified evidence and the later decision it fed)

- **tee_masked_gate** — a gate piped through tee cannot fail: the zero-knowledge gate's VIOLATION line was carried in the battery's own evidence since battery 66 while every step passed
  - evidence: register line 3994 “PASSED — the gate's exit code was masked by the `| tee` pipe (no”; deliverable `deliverables/umdr72/EVIDENCE/blind_76/zero_knowledge_gate.txt` sha256 `bed3428197b2729a…`
  - later decision (window 72): the docstring thawed (a declared re-pin) and both gate steps run under pipefail — the gate CLEAN and red-capable since battery 76 — verified: register line 4007
- **calendar_expired_fixture** — a fixture with a hardcoded validity window expires on the calendar: six manifest tests went red on 2027-01-01 with no code change
  - evidence: register line 4023 “**The second red the evidence run measured (2027-01-02, fix-first declared here before the fix):** the full suite ran with evidence on the clean WP tip `0aa6079` (`scripts/run_tests_with_evidence.py`:”
  - later decision (window 72): the valid-manifest fixture brackets the test clock; assertions untouched (c832d5b) — verified: register line 4033
- **changelog_leads_with_version** — the changelog must lead with the current version's heading: an [Unreleased] H2 above it turned CI red on a docs-only head
  - evidence: register line 4045 “**CI #287 (run 53187423454, event push) on the docs-only close head `eddf6a3`: completed — FAILURE, read first-hand to its conclusion.** `g08-inventory` (job 164704764602) success; `tests` (job 164704”
  - later decision (window 72): the unreleased block is an H3 subsection above the versioned sections (378b344) — verified: register line 4045
- **bare_root_404** — a crawl from a 404 bare root records no surfaces: the session is acquired and nothing is found
  - evidence: register line 3891 “`http://127.0.0.1:8080`, answering 404) records 0 surfaces → 0 candidates”
  - later decision (window 72): WP-2: the battery's link corrected to the lab's door and the declared entry point recorded with its source — verified: register line 4029
- **prg_redirect_back** — a redirect back to the form's own action path re-presents the form: a named refusal, never a guessed session (the PRG conventions measured in UM-DR-71)
  - evidence: register line 3830 “**Measured behind the wall (first-hand, the battery's own campaign command, the local WebGoat v2026.4 jar):** six rows — `off` (the battery's own URL: the unchanged baseline, 46 points → 0 candidates,”
  - later decision (window 72): the provisioned channel carried into the opt-in wiring's measurement: the operator's declared entry point lifted the crawl and the session was ACQUIRED through the same form-encoded login — verified: register line 4031
- **named_refusal_in_production** — the battery refuses closed by name when the secret is absent (secret_not_provisioned): nothing written, nothing sent — a proven rail, not a promise
  - evidence: register line 4031 “**The named target and the named gap:** candidates > 0 on WebGoat behind the wall IN THE BATTERY — **not met; named, not patched**: the authorized row is BLOCKED at `secret_not_provisioned` because th”; deliverable `deliverables/umdr72/EVIDENCE/authorized_refusal_77/identity_channel.txt` sha256 `fe5a5ff906d186e5…`
  - later decision (window 73): UM-DR-73 WP-1: no opt-in dispatch after #77 — the debt stays named on the owner; no cosmetic waiting, no trick — verified: register line 4089
