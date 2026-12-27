# BEHIND THE WALL — COVERAGE EVIDENCE (UM-DR-70, closed 2026-12-25; the CI/battery readings first-hand 2026-12-27)

## ملخص عربي
- **WP-1 مندفع** على الرأس `ed8b041` (الجسر الشكلي العام البنيوي + 23 اختبارًا، عبر الطقس) و**CI #281 خضراء** (مهمتان: g08-inventory وtests بكل خطواتها الـ27).
- **WP-2 مقيس محليًا** على WebGoat v2026.4 (وليس صورة البطارية v2026.5): ثلاثة صفوف `off`/`on`/`wrong` — كلها 46 نقطة مسجَّلة → **0 مرشّح**، استدعاءات الأدوات 0، وسبب الجسر `no_form_surface_recorded`. صف `on` (قناة 69 مُشعلة بملف هوية مؤقت حُذف): المحاولة المزوّدة **BLOCKED `login_endpoint_not_discovered`** — لا يحمل سجل الزحف الأعمى أي endpoint دخول تعرفه القناة، فالجدار لا يُفتح، والهدف 0 → N **لم يتحقق: الفجوة مسمّاة لا مُرقّعة**. قراءة من المرتبة الثانية (غير مقيسة): `_login` يرسل JSON بينما دخول المعمل form-encoded. DVWA لم تُقِس محليًا — مسمّى.
- **البطارية #67** (الـrun 51786768861، حدث workflow_dispatch، المهمة 160098604584) **خضراء** وأثرها نُزّل وقُرئ أولًا: juiceshop **16/0** (69 نقطة → 5 مرشّحين؛ sqlmap 7 + dalfox 3؛ 10 أحكام كلها Pending: 9 `tool_no_marker` + 1 `auth_required`)، webgoat 46 → 0، dvwa 49 → 0 — **صفر انحدارات أمام البطارية 66**. قياس الجسر نفسه مسجّل في سجل البطارية 1.4.0 (`no_form_surface_recorded` على webgoat؛ `no_authenticated_campaign_session` على dvwa بسطحين).
- **البطاريتان المجدولتان #68** (2026-12-26) **و#69** (2026-12-27) على الرأس نفسه: صفوف متطابقة وخضراء — صفر انحدارات في كل بطاريات النافذة.
- **فحص سجلات المهام**: صفر مادة هوية في سجلات b67/b68/b69 وسجلي CI (1918/1915/1811/6002/617 سطرًا)؛ الأسطر المقنّعة (6/6/6 و3/3) هي تعليبات GitHub نفسها.
- **B2.1 خلف الجدار** (أثر البطارية 67): الجدار مطبَّق — 4/4 مجهولة مرفوضة، 3/4 موثّقة مُخدومة، الحكم VERIFIED بجلسة المعمل القانونية (محلّل B2.1، لا قناة المحرّك).
- **WP-3**: دليل قرار توصيل البطارية مكتوب — **ولا شيء موصول**؛ القرار للمالك. **v0.59.0 قائمة — لا إصدار جديد.**

## 1. Why this measurement (first-hand)
Battery 66 (run 51758875363; its evidence artifact id 17838051857 downloaded and read 2026-12-27) recorded 46 (WebGoat) and 49 (DVWA) injection points and formed ZERO candidates; the surfaces are form-based and nothing carried them to the transformer. WP-1 (commit `ed8b041`, pushed via the ritual) added the pure bridge `src/webpent/agents/validator/form_surface_bridge.py` that hands each authenticated form surface to the UNCHANGED transformer. WP-2 measures what the bridge receives when channel 69 is lit. CI #281 and battery #67 were then read first-hand to their conclusion on 2026-12-27 (this document replaces the interim set written while they were in progress).

## 2. Environment and heads
WP-1 head `ed8b0410e2e341929734bd48a7f4cecddea40daa` (pushed via the ritual; the close is docs-only). Lab: WebGoat v2026.4 jar (sha256 846dd1d60692558fcab42627e561db2dd22d49fed1eeac68b6cbea088bf13e00) on http://127.0.0.1:8080 — NOT the battery image (v2026.5 by digest). JDK Temurin 25.0.5.1+2. Tools: sqlmap 1.10.11 + dalfox 3.3.0 on PATH (both UNINVOKED in the WP-2 rows: 0 calls). Crawler: katana absent locally -> bounded HTTP fallback. WP-2 measured 2026-12-25T12:37:58Z; the CI/battery artifacts read 2026-12-27. The environment was recycled mid-window: the repo was restored from the public remote and the venv rebuilt (`uv sync --no-install-project --extra dev`).

## 3. The measured matrix (local, WebGoat v2026.4)
Raw-evidence manifest (sha256 per file) in `EVIDENCE/behind_the_wall_coverage_matrix.json` -> `raw_evidence_manifest`.

| row | channel 69 | identity cause | provisioned cause (login candidates) | points | candidates | bridge reasons | tool calls | identity-material hits |
|---|---|---|---|---|---|---|---|---|
| `off` | OFF (no identity file) | registration_endpoint_not_discovered | None (0) | 46 | 0 | {"no_form_surface_recorded": 1} | {"sqlmap": 0, "dalfox": 0} | 0 |
| `on` | lit for the single request — temporary identity file, deleted | registration_endpoint_not_discovered | login_endpoint_not_discovered (0) | 46 | 0 | {"no_form_surface_recorded": 1} | {"sqlmap": 0, "dalfox": 0} | 0 |
| `wrong` | lit — temporary identity file, deleted, WRONG password | registration_endpoint_not_discovered | login_endpoint_not_discovered (0) | 46 | 0 | {"no_form_surface_recorded": 1} | {"sqlmap": 0, "dalfox": 0} | 0 |

Before → after: **0 candidates (battery 66; the local off row: 46 points -> 0 candidates) → 46 points -> 0 candidates** — the target (0 → N, N > 0) is NOT met; the gap is NAMED: provisioned_attempt BLOCKED `login_endpoint_not_discovered` (login candidates discovered: 0).

## 4. The named gap (exit gate 1 — all or name the gap)
- The `on` row: the provisioned attempt is BLOCKED `login_endpoint_not_discovered` (login candidates discovered: 0); the bridge answers `no_form_surface_recorded`; tool calls 0; candidates 0.
- The blind crawl record of the campaign carries no login endpoint the channel recognises, so the provisioned login is never attempted and the wall stays closed — the surfaces behind it are never recorded, so the bridge (a pure function of the recorded surfaces) has nothing to carry.
- Second-order reading (UNMEASURED, named): `_login` sends `json=payload` with `Content-Type: application/json` (identity_acquisition.py:799-805) while the lab's login is form-encoded; even a discovered endpoint may refuse it.
- Lab identity validity: register status 302; form login/probe [302, 404] — the probe path returned 404 (a wrong probe path), so the lab identity's validity is NOT independently confirmed; WebGoat redirects (302) on success AND on failure. It does not change the gap (the password is never presented).
- DVWA: not runnable locally (no PHP/MariaDB/docker) — named, not measured. The battery's dvwa row (below) shows the bridge's own reason there: surfaces 2 → `no_authenticated_campaign_session`.

## 5. The battery evidence — #67 first-hand, and #68/#69 (zero regressions)
Every row below was read from the downloaded evidence artifact (`umdr53-real-ground-evidence`), not from a summary.

| battery | run | head | event | artifact | juiceshop (findings/confirmed) | webgoat pts → cand | dvwa pts → cand |
|---|---|---|---|---|---|---|---|
| 66 | `51758875363` | cf01276 | workflow_dispatch | 17838051857 (359716 B) | 16/0 (69 pts → 5 cand; sqlmap 7 + dalfox 3, 10 Pending) | 46 → 0 | 49 → 0 |
| 67 | `51786768861` | ed8b041 | workflow_dispatch | 17849581080 (360275 B) | 16/0 (69 pts → 5 cand; sqlmap 7 + dalfox 3, 10 Pending) | 46 → 0 | 49 → 0 |
| 68 | `51918600071` | ed8b041 | schedule | 17900558845 (360250 B) | 16/0 (69 pts → 5 cand; sqlmap 7 + dalfox 3, 10 Pending) | 46 → 0 | 49 → 0 |
| 69 | `52078239872` | ed8b041 | schedule | 17963802117 (359836 B) | 16/0 (69 pts → 5 cand; sqlmap 7 + dalfox 3, 10 Pending) | 46 → 0 | 49 → 0 |

- Battery #67 on the WP head: juiceshop 16/0 (69 points → 5 candidates; sqlmap 7 + dalfox 3; 10 verdicts, all Pending and det=False: 9 `tool_no_marker` + 1 `auth_required`), webgoat 46 → 0 (identity BLOCKED `registration_endpoint_not_discovered`; bridge {"no_form_surface_recorded": 1}), dvwa 49 → 0 (bridge surfaces 2 → {"no_authenticated_campaign_session": 1}) — **zero result regressions against battery 66** (juiceshop 16/0; webgoat/dvwa 0/0).
- Timing, honestly: the juiceshop campaign elapsed 338.352 s on battery 67 vs 210.71 s on battery 66 (slower by 127.642 s — runner load; the rows are unchanged); webgoat/dvwa 5.662/5.744 s vs 4.236/4.315 s.
- The bridge's own measurement is inside the battery record 1.4.0 (`form_surface_bridge`): webgoat surfaces 0 → `no_form_surface_recorded`; dvwa surfaces 2 → `no_authenticated_campaign_session` (the battery's channel 69 is OFF — a blind campaign forms nothing, exactly the honest refusal); juiceshop surfaces 0 → `no_form_surface_recorded` (its candidates come from the JSON supply, not the form bridge).
- The scheduled batteries #68 (run 51918600071, 2026-12-26T07:57:56Z) and #69 (run 52078239872, 2026-12-27T07:58:32Z) on the same head `ed8b041`: identical rows, both success — zero regressions across every battery of the window.
- Artifact sha256 (the downloaded zips): 66 `6be371eb43acaf7aca6732332a8cd7ad299b72f4a91dbe6afec294772d830ed5`; 67 `43c297756c7fb3a048fd034f3f6127741fe7381078840b3846a45f9546928639`; 68 `b34fb147121d27b8355e2edd80e9966ff338d21d422d62dd59c7966579383ed1`; 69 `041e94546ae3da22cd28bb9cf13732b4ffa6abccf8219c74558605dde2199c12`. Per-record sha256 in `EVIDENCE/battery_rows.json`.

## 6. CI — #281 on the WP head (first-hand)
Run id 51785820035, number 281, event push, head `ed8b041`, conclusion **success** (created 2026-12-25T12:34:15Z). Both jobs success: `g08-inventory` (job 160095573471, 6 steps) and `tests` (job 160095573857, 27 steps — the static gates, the CVE gate, the secret scan, the full regression suite, the build-info honesty and the evidence upload). The close head's own CI run is read from the API after the docs-only push (see RESUME.md — the next session reads it first).

## 7. Job-log identity-material scan (the secrets law, measured)
`scripts/umdr70_joblog_scan.py` over the downloaded job logs (public logs, secret-masked by GitHub): b67 160098604584 1918 lines / 6 masked / **0 hits**; b68 160520266710 1915 / 6 / **0**; b69 161028585392 1811 / 6 / **0**; CI 281 tests 6002 / 3 / **0**; CI 281 g08 617 / 3 / **0**. The masked lines are GitHub's own redactions (the checkout extraheader, `github-token`, `token`) and the workflow's own mask commands — no identity material in any log. The battery's B2.1 behind-the-wall record (`webgoat_authwall.json`, battery 67): `wall_enforced=true`; anonymous 4 probed / 4 denied / 0 served; authenticated 4 probed / 3 served / 1 denied; verdict **VERIFIED (behind the wall measured with the lab's own legal session)** (login workflow `registered+logged_in`; the B2.1 adapter, not the engine channel).

## 8. Laws held to the end
The transformer and the ledger untouched (pinned, verified: 671 entries, all MATCH); every derived candidate `Pending`; the secrets law per row (identity-material hits 0 in every record, matrix, trace and job log; the temporary identity file deleted in `finally`); default OFF unchanged (`authorized_identity_file=""`), the fallback shape unchanged, the honest refusals unchanged; no test weakening, no hand-written numbers, no allowlist widening; the battery wired to nothing — the decision is the owner's; v0.59.0 stands — no new release.

## 9. WP-3 — battery wiring decision brief (nothing wired)
Measured effect today: wiring the identity into `umdr49_real_battery.yml` alone would change NOTHING on these labs — with the file present the campaign still ends at `login_endpoint_not_discovered` and forms 0 candidates. The pre-auth identity node runs BEFORE the crawler, so a real session would let form discovery run behind the wall and the bridge would receive surfaces — that value exists only after the discovery/form-login gap (window 71) is closed.
Operating requirements: a GitHub Actions secret holding the identity file JSON; a step writing it to a runner-local 0600 temp file, exporting `WEBPENT_AUTHORIZED_IDENTITY_FILE`, deleting it in `always()`; binding scope limited to the lab host through the campaign's own engagement scope (a wrong scope presents the identity to an unintended host).
Risks: lockout/WAF on repeated logins; identity leakage through logs and records (the record law forbids identity material — the job-log scan above is the control); tool load (each candidate can hold sqlmap up to its 300 s timeout); fork exposure (never pass the secret to `pull_request` from forks).
Alternatives: keep OFF (today); close the discovery/form-login gap first, then wire; the synthetic registration path (its own cause on this crawl: `registration_endpoint_not_discovered`); an environment-protected secret with a required reviewer.
Recommendation: fix-first in window 71, then an opt-in manual dispatch on the lab-only scope. The decision is the owner's.

## 10. Final state and the candidates carried to window 71
CI #281 green on the WP head `ed8b041`; battery #67 green with the rows read from its artifact; batteries #68/#69 identical; the close is docs-only and its own CI run is read from the API after the push. The register entry is appended (append-only). Candidates named for window 71: (1) the provisioned login on form-based labs — endpoint discovery + form encoding (this window's measured gap); (2) the external chain anchor — umdr60 residual 2, needing an authorized target; (3) blind_template_injection — needing a browser channel; (4) the battery-wiring decision — the owner's; (5) open form surfaces with no session. v0.59.0 stands.
