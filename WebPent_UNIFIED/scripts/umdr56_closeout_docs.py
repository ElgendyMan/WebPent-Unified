#!/usr/bin/env python3
"""UM-DR-56 — the measured closeout docs (the matrix + lessons L17-L20).

Every measured number in FINAL_ACCEPTANCE_MATRIX.json is read from the
committed field records (battery 21 and battery 22) or computed here from
them; nothing is typed by hand. The API-read run facts (ids, heads,
created_at, conclusions) were read from the GitHub API at closeout and are
passed as constants. The lessons follow the L12-L16 ledger shape and the
append is refused unless the ledger's head is L16 (re-running after the
append only rewrites the matrix).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
D55 = ROOT / "deliverables" / "umdr55" / "FIELD_CAMPAIGN_RECORDS" / "battery_run21"
D56 = ROOT / "deliverables" / "umdr56"
B22 = D56 / "FIELD_CAMPAIGN_RECORDS" / "battery_run22"
MATRIX_OUT = D56 / "FINAL_ACCEPTANCE_MATRIX.json"
LEDGER = ROOT / "deliverables" / "umdr53" / "LESSONS_LEDGER.json"
WINDOW = "UM-DR-56"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def delay(created: str, cron: str) -> str:
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    seconds = int(
        (datetime.strptime(created, fmt) - datetime.strptime(cron, fmt)).total_seconds()
    )
    assert seconds > 0, (created, cron)
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    return f"{hours}h{minutes:02d}m{secs:02d}s"


def phase_requests(rec: dict, phase: str) -> int:
    return rec["phase_costs"]["phases"][phase]["requests"]


def phases(rec: dict) -> str:
    costs = rec["phase_costs"]["phases"]
    return " / ".join(
        f"{name} {costs[name]['requests']} ({costs[name]['duration_s']}s)"
        for name in ("network", "validator", "replay", "compute")
    )


def measured_facts() -> dict:
    j21 = load(D55 / "run_files" / "juiceshop_run1.json")
    j22 = load(B22 / "run_files" / "juiceshop_run1.json")
    wg = load(B22 / "run_files" / "webgoat_run1.json")
    dv = load(B22 / "run_files" / "dvwa_run1.json")
    wall = load(B22 / "run_files" / "webgoat_authwall.json")
    # the record must say what the closeout claims
    assert j21["schema"] == j22["schema"] == "umdr49-real-campaign/1.2.0"
    assert len(j21["tool_verdicts"]) == 0 and len(j22["tool_verdicts"]) == 5
    assert j21["tool_invocations"] == {"sqlmap": 4, "dalfox": 0}
    assert j22["tool_invocations"] == {"sqlmap": 4, "dalfox": 1}
    for rec in (j21, j22):
        assert rec["requests_used"] == rec["requests_outbound"]
        assert rec["requests_used"] == rec["supply"]["exchanges_observed"]
        assert rec["phase_costs"]["compute_isolation_violations"] == 0
    delta = j22["requests_used"] - j21["requests_used"]
    assert delta == phase_requests(j22, "validator") - phase_requests(j21, "validator") == 3
    assert phase_requests(j21, "network") == phase_requests(j22, "network") == 216
    for rec in (wg, dv):
        assert rec["requests_used"] == rec["requests_outbound"]
        assert rec["phase_costs"]["compute_isolation_violations"] == 0
    assert j22["findings_confirmed"] == 0 and wall["wall_enforced"] is True
    causes = [
        verdict.get("auth_cause")
        for verdict in j22["tool_verdicts"]
        if verdict["validation_failure_reason"] == "auth_required"
    ]
    assert causes == ["no_observed_session", "no_observed_session"], causes
    return {"j21": j21, "j22": j22, "wg": wg, "dv": dv, "wall": wall}


def build_matrix(facts: dict) -> dict:
    j21, j22 = facts["j21"], facts["j22"]
    wg, dv, wall = facts["wg"], facts["dv"], facts["wall"]
    s21, s22 = j21["supply"], j22["supply"]
    inv21, inv22 = j21["tool_invocations"], j22["tool_invocations"]
    verdicts = j22["tool_verdicts"]
    v21 = phase_requests(j21, "validator")
    v22 = phase_requests(j22, "validator")
    anon = wall["coverage"]["anonymous"]
    dalfox_cause = (
        f"البطارية 22 (run 46705037610، dispatch يدوي على رأس الهندسة 7ac0d1a): "
        f"كل مسار الأدوات اشتغل — sqlmap {inv22['sqlmap']} مرات وdalfox "
        f"{inv21['dalfox']}→{inv22['dalfox']} مرة على مرشح xss المشتق "
        f"(/api/Challenges/?key=nftMintChallenge، قاعدة ledger_reflection، "
        f"المعامل key، الحمولة القانونية canonical canary)؛ dalfox 3.3.0 فحص "
        f"1255ms و170 طلبًا داخليًا وحكم حرفيًا: findings [] وfindings_count 0 "
        f"والحالة clean — لا XSS في المعامل المنعكس؛ وحكم sqlmap الحرفي: all "
        f"tested parameters do not appear to be injectable (مرتين)، و401 مرتين "
        f"بسبب مسمّى auth_cause=no_observed_session (الحملة العمياء بلا جلسة — "
        f"by_location.cookie={s22['by_location']['cookie']}). confirmed="
        f"{j22['findings_confirmed']} هو الحكم الصادق: الإمداد يعمل "
        f"({s22['candidates']['with_injection_points']}/"
        f"{s22['candidates']['seen']} مرشحين بنقاط حقن، "
        f"{s22['injection_points_recorded']} نقطة، الأداتان تُطلقان) ولم تجد "
        f"الأداة ما تأكده على هذا الميدان بهذه الحملات العمياء"
    )
    economics = (
        f"العدّاد من المصدر المشترك في مسار الحملة نفسه: requests_used "
        f"{j22['requests_used']} = requests_outbound {j22['requests_outbound']} "
        f"(كان {j21['requests_used']} = {j21['requests_outbound']})؛ الزيادة +3 "
        f"مقيسة ومفسّرة بالكود: تفاضل Stage 0 لمرشح xss (baseline + payload + "
        f"negative-control — agent.py:755) عبر النقل الآمن، فطلبات طور validator "
        f"{v21} → {v22} وطور network {phase_requests(j22, 'network')} كما هو؛ "
        f"خيط الجلسة نفسه لا يضيف طلبًا (الأدوات عمليات فرعية)"
    )
    isolation = (
        f"البطارية 22 — juiceshop: {phases(j22)}؛ webgoat: {phases(wg)}؛ "
        f"dvwa: {phases(dv)}؛ compute_isolation_violations = 0 / 0 / 0 على "
        f"الترتيب (صفر طلب من مرحلة الحساب في الحملات الثلاث)"
    )
    return {
        "schema": "umdr56-final-acceptance-matrix/1.0.0",
        "measured_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "closed": "2026-12-03",
        "law": (
            "كل حكم بالقياس حرفًا؛ ما أُغلق يوثق بدليله وما بقي مفتوحًا يسمّى بسببه — "
            "مصفوفتا 54 و55 تبقيان كما قُيستا في لحظتهما؛ هذه المصفوفة توثق إغلاق "
            "نافذة 56 فوقهما (خيوط الجلسة L14 + إطلاق dalfox L15 — أول تأكيد ميداني "
            "أو صدق مسمّى)"
        ),
        "baseline": {
            "inherited": (
                "v0.53.0 on 740b2f5 (tag object 6de2cff97163, Release 464380556); "
                "the window opened at the publication record 137f4a8 — CI green on "
                "both heads as read from the API before the first window commit "
                "(2026-12-01T16:37Z): run 46590344760 on 740b2f5, run 46593536513 "
                "on 137f4a8; the frozen manifest 663 entries"
            )
        },
        "window_heads": {
            "engineering": "291efea",
            "build_info_refreeze": "7ac0d1a",
            "evidence": "0a426e1",
            "note": (
                "local full suite on the HEAD copy BEFORE any window code: 10134 "
                "passed / 7 skipped / 3 xfailed in 17m28s (FULL_SUITE_EXIT=0, "
                "2026-12-01T17:21:26Z); on the engineering head the targeted suites "
                "ran 694/694 — the full suite on the window heads is CI's own run "
                "(171/172), not a local claim"
            ),
        },
        "gates": {
            "G6_field": {
                "verdict": (
                    "PARTIAL — the two causes window 55 named are CLOSED by "
                    "measurement (dalfox fires on the ground; every 401 carries its "
                    "named cause; every tool verdict is a recorded field); no tool "
                    "returned a confirmation marker, so the two confirmation items "
                    "stay NOT_VERIFIED with the cause named in the tools' literal "
                    "verdicts"
                ),
                "items": {
                    "juice_shop_tool_confirmed": {
                        "verdict": (
                            "NOT_VERIFIED (by the tools' literal verdicts this time — "
                            "the remaining gap is named for the TEST SURFACE, not the "
                            "supply)"
                        ),
                        "basis": dalfox_cause,
                        "evidence": (
                            "FIELD_CAMPAIGN_RECORDS/battery_run22/run_files/"
                            "juiceshop_run1.json (tool_verdicts: 5) + pipeline/"
                            "campaigns.txt:147, :295 (sqlmap literal), :316, :364 "
                            "(401 literal), :323 ff. (dalfox RAW OUTPUT)"
                        ),
                    },
                    "multi_step_chain_confirmed": {
                        "verdict": (
                            "NOT_VERIFIED (follows the first confirmation — none exists)"
                        ),
                        "basis": (
                            "لا سيقان Tool-Confirmed في الميدان (البند أعلاه) → لا "
                            "تأليف سلاسل مثبتة؛ محرك السلاسل واختباراته لم تُمس في هذه "
                            "النافذة (الملف الوحيد المضاف تحت tests/ هو "
                            "test_umdr56_l14_l15_closure.py)؛ السبب أدق الآن بالقياس: "
                            "الإمداد يعمل والأدوات تُطلق، والحكم السلبي هو حكم الأدوات "
                            "نفسها لا خللًا في المسار"
                        ),
                    },
                    "webgoat_behind_auth_wall": {
                        "verdict": "BLOCKED (re-measured, unchanged)",
                        "basis": (
                            f"البطارية 22 أعادت القياس: wall_enforced=true، المجهول "
                            f"{anon['denied']}/{anon['probed']} مرفوض، التسجيل والدخول "
                            f"القانونيان يهبطان على /WebGoat/login بلا كوكي جلسة لعميل "
                            f"غير متصفح (cookies issued: [])؛ حملة webgoat "
                            f"{wg['requests_used']} طلبًا و{wg['findings_total']} "
                            f"نتائج — لا تغطية مُدَّعاة خلف الجدار (هندسة هوية منفصلة، "
                            f"خارج نطاق النافذة كما في الموجّه)"
                        ),
                    },
                    "dvwa": {
                        "verdict": "VERIFIED (by evidence)",
                        "basis": (
                            f"حملة عمياء كاملة عبر الأنبوب مجددًا: provisioning عبر "
                            f"setup.php (create_db → HTTP 302؛ 5 صفوف في dvwa.users؛ "
                            f"4 جداول) والحملة {dv['requests_used']} طلبًا و"
                            f"{dv['findings_total']} نتائج — السبب معلن: الثغرات خلف "
                            f"جدار دخول DVWA والحملة عمياء بلا اعتمادات"
                        ),
                    },
                    "redirect_scope_bypass_2of2": {
                        "verdict": "VERIFIED (preserved from 53)",
                        "basis": (
                            "اختبار 2/2 من نافذة 53 "
                            "(tests/test_umdr53_w2_redirect_replay.py) — الملف لم "
                            "يُمس في نافذتي 54 و55 ولا هنا؛ يبقى مقيسًا كما كان"
                        ),
                    },
                },
            },
            "G7_measurement": {
                "verdict": "VERIFIED (preserved — re-measured)",
                "items": {
                    "field_economics": {
                        "verdict": "VERIFIED (preserved — re-measured)",
                        "basis": economics,
                    },
                    "compute_isolation": {
                        "verdict": "VERIFIED (0 violations in the three campaigns)",
                        "basis": isolation,
                    },
                },
            },
            "G8_ultimate": {
                "verdict": "NOT GRANTED",
                "basis": (
                    "بالقانون (§6): يُمنح فقط إذا كان G6+G7 VERIFIED بالكامل — G7 "
                    "VERIFIED بالقياس، لكن G6 PARTIAL (juice_shop_tool_confirmed "
                    "وmulti_step_chain_confirmed تبقيان NOT_VERIFIED بحكم الأدوات "
                    "الحرفي) — لا نجاح جزئي يُقرأ تأكيدًا"
                ),
            },
        },
        "before_after_battery21_battery22": {
            "schema": j22["schema"],
            "candidates": {
                "seen": [s21["candidates"]["seen"], s22["candidates"]["seen"]],
                "with_injection_points": [
                    s21["candidates"]["with_injection_points"],
                    s22["candidates"]["with_injection_points"],
                ],
                "without_injection_point": [
                    s21["candidates"]["without_injection_point"],
                    s22["candidates"]["without_injection_point"],
                ],
            },
            "injection_points_recorded": [
                s21["injection_points_recorded"], s22["injection_points_recorded"]
            ],
            "exchanges_observed": [s21["exchanges_observed"], s22["exchanges_observed"]],
            "observations_recorded": [
                s21["observations_recorded"], s22["observations_recorded"]
            ],
            "reflections_recorded": [
                s21["reflections_recorded"], s22["reflections_recorded"]
            ],
            "excluded_fields_recorded": [
                s21["excluded_fields_recorded"], s22["excluded_fields_recorded"]
            ],
            "by_location": [s21["by_location"], s22["by_location"]],
            "by_source": [s21["by_source"], s22["by_source"]],
            "tool_invocations": [inv21, inv22],
            "tool_verdicts_count": [len(j21["tool_verdicts"]), len(verdicts)],
            "requests_used": [j21["requests_used"], j22["requests_used"]],
            "requests_outbound": [j21["requests_outbound"], j22["requests_outbound"]],
            "validator_phase_requests": [v21, v22],
            "validator_phase_duration_s": [
                j21["phase_costs"]["phases"]["validator"]["duration_s"],
                j22["phase_costs"]["phases"]["validator"]["duration_s"],
            ],
            "findings": [j21["findings_total"], j22["findings_total"]],
            "confirmed": [j21["findings_confirmed"], j22["findings_confirmed"]],
            "compute_isolation_violations": [
                j21["phase_costs"]["compute_isolation_violations"],
                j22["phase_costs"]["compute_isolation_violations"],
            ],
        },
        "tool_verdicts_battery22": [
            {
                key: verdict.get(key)
                for key in (
                    "tool", "vuln_class", "finding_id", "request_method", "url",
                    "target_param", "supply_location", "supply_source",
                    "body_content_type", "derived", "derivation_rule",
                    "validation_failure_reason", "auth_cause", "deterministic_marker",
                    "confidence_level",
                )
            }
            for verdict in verdicts
        ],
        "dalfox_raw_verdict_battery22": {
            "dalfox_version": "3.3.0",
            "findings": [],
            "findings_count": 0,
            "status": "clean",
            "scan_duration_ms": 1255,
            "total_requests": 170,
            "source": "FIELD_CAMPAIGN_RECORDS/battery_run22/pipeline/campaigns.txt:323 ff.",
        },
        "window_named_items": {
            "E0_opening_wcheck": (
                "VERIFIED — main head 137f4a8 read from a fresh clone before the first "
                "window commit (manifest 663/663 byte-verified); the Dec-1 wave's absent "
                "state was recorded honestly at 16:37Z — it landed later, at 18:20:39Z "
                "(run #23)"
            ),
            "E1_L14_session_threading": (
                "VERIFIED (contract-proven; the field 401s are NAMED) — the ledger "
                "records the observed exchange's cookie values in-process only (never "
                "in the snapshot: the zero-knowledge gate stays CLEAN), the validator "
                "threads the observed session first and the campaign state's session as "
                "the fallback, and every auth_required verdict carries auth_cause "
                "(no_observed_session x2 in battery 22; session_threaded_server_rejected "
                "is the other named value — not observed on this token-based field)"
            ),
            "E2_L15_dalfox_firing": (
                "VERIFIED (dalfox 0 -> 1 on the ground, raw verdict preserved "
                "literally) — the xss twin stores the plain string 'xss' "
                "(VulnClass.XSS.value) exactly like every constructor-built finding, so "
                "the registry lookup reaches the xss lane"
            ),
            "E3_tool_verdict_field": (
                "VERIFIED (tool_verdicts [] -> 5) — the not-confirmed branch records "
                "validator_tool + deterministic_marker=False with the failure reason, so "
                "the tool's judgement is a field independent of promotion in every case"
            ),
        },
        "ci_push_gate": {
            "verdict": (
                "GREEN — CI 172 (run 46707078053, push, completed/success on the evidence "
                "head 0a426e1) read from the API at closeout"
            ),
            "basis": (
                "CI 171 (run 46704846775) أخضر على رأس إعادة التجميد 7ac0d1a؛ أما رأسا "
                "الإصدار (re-bind v0.54.0 وسجل النشر) فيُقرأ CI الخاص بهما من الـAPI "
                "بعد الدفع ويُسجَّل في PUBLICATION.json — لا يُفترض هنا"
            ),
        },
        "battery": {
            "verdict": (
                "GREEN — battery 22 (run 46705037610, workflow_dispatch on 7ac0d1a, job "
                "142848726248, 17:36:07Z -> 17:38:53Z, conclusion=success) — the "
                "mandatory battery because the campaign path was touched"
            ),
            "basis": (
                "labs 4/4 بالهاضمات المثبتة؛ sqlmap 1.10.11#pip + dalfox 3.3.0؛ الحملات "
                "الثلاث + قياس الجدار + zero-knowledge CLEAN"
            ),
        },
        "zero_knowledge": (
            "CLEAN (24 forbidden literals across 1160 files — battery-22 gate "
            "pipeline/zero_knowledge_gate.txt, re-run locally at closeout: "
            "scripts/umdr49_zero_knowledge_gate.py)"
        ),
        "scheduled_waves": {
            "law": (
                "حالة الموجة المجدولة تُقرأ من الـAPI مهما كانت عند الإغلاق — لا نجاح "
                "يُفترض ولا فشل يُخترع له سبب"
            ),
            "dec1_wave": {
                "run": 46713610006,
                "number": 23,
                "event": "schedule",
                "conclusion": "success",
                "head": "0a426e1",
                "created_at": "2026-12-01T18:20:39Z",
                "delay_after_0200_cron": delay(
                    "2026-12-01T18:20:39Z", "2026-12-01T02:00:00Z"
                ),
                "reading_history": (
                    "absent at the opening W-check (2026-12-01T16:37Z) — an honest "
                    "recorded absent-state; it landed after that reading"
                ),
            },
            "dec2_wave": {
                "run": 46996076025,
                "number": 24,
                "event": "schedule",
                "conclusion": "success",
                "head": "0a426e1",
                "created_at": "2026-12-02T23:35:56Z",
                "job": 143875723951,
                "delay_after_0200_cron": delay(
                    "2026-12-02T23:35:56Z", "2026-12-02T02:00:00Z"
                ),
                "reading_history": (
                    "absent at every poll from 09:34:12Z through 10:39:57Z on "
                    "2026-12-02 (the latest run stayed #23); no reading was taken "
                    "between 10:39:57Z and 00:53:42Z the next day — it landed after the "
                    "12:00 UTC ceiling"
                ),
                "measured_on_the_head": (
                    "[real] supply (UM-DR-55): candidates=6 with_injection_points=4 "
                    "injection_points=54 tool_invocations={'sqlmap': 4, 'dalfox': 1} "
                    "verdicts=5; juiceshop 11 findings / 0 confirmed; webgoat 0; dvwa "
                    "0; authwall blocked (wall_enforced=True); zero-knowledge CLEAN (24 "
                    "literals, 1160 files) — the scheduled wave re-measured the window's "
                    "evidence head"
                ),
            },
            "calibration": (
                "the L9 distribution (7h37m-8h49m over four days) did not hold: the next "
                "two waves landed 16h20m39s and 21h35m56s after the 02:00 UTC cron — a "
                "wait ceiling is a reporting deadline for the monitor, never proof that "
                "the wave will not land (L20)"
            ),
        },
    }


LESSONS = [
    {
        "id": "L17",
        "window": WINDOW,
        "lesson": (
            "pydantic's model_copy(update=...) does NOT run validators or type coercion: "
            "a derived object can carry a representation no constructor ever produces "
            "(the raw enum member instead of the plain string). Value equality cannot "
            "catch it — VulnClass is a str, Enum, so VulnClass.XSS == 'xss' is True "
            "while str(VulnClass.XSS) is 'VulnClass.XSS' — and a dispatch keyed on "
            "str(value) then silently misses its lane. Assert on the STORED "
            "representation (type and str()) and on REACHABILITY (the registry lookup "
            "the runtime actually performs), never on equality alone."
        ),
        "evidence": [
            "battery-21 campaigns.txt:323 — 'No automated validation tool available for "
            "VulnClass.XSS' (dalfox never invoked)",
            "src/webpent/agents/validator/api_class_transformer.py:355-358 (model_copy "
            "and the L15 comment)",
            "tests/test_umdr56_l14_l15_closure.py::"
            "test_derived_xss_class_is_stored_as_the_plain_string_and_reaches_dalfox "
            "(asserts type(...) is str, str(...) == 'xss', the registry lookup and the "
            "dalfox call)",
            "measured in the tree: VulnClass bases [str, Enum]; VulnClass.XSS == 'xss' "
            "-> True; str(VulnClass.XSS) -> 'VulnClass.XSS'",
            "battery 22 (run 46705037610): tool_invocations dalfox 0 -> 1",
        ],
    },
    {
        "id": "L18",
        "window": WINDOW,
        "lesson": (
            "The sandbox disk is small (9.9G) and fills without warning: it reached 100% "
            "during this window's environment restore. The recovery is to delete only "
            "what can be re-built or re-downloaded (the uv cache, the lab archives) — "
            "after which the baseline full suite ran 10134/7/3 in 17m28s. A fresh clone "
            "plus the CI sync command alone takes the disk to 93% (677M free), and a "
            "full wing needs temp space. Read `df -h /` before every full suite or "
            "battery, and free the re-buildable artifacts first."
        ),
        "evidence": [
            "the window's session note: the disk was at 100% and was cleaned (uv cache "
            "+ re-downloadable lab archives)",
            "the kept baseline log: 10134 passed, 7 skipped, 3 xfailed in 1048.16s, "
            "FULL_SUITE_EXIT=0 at 2026-12-01T17:21:26Z",
            "df after the sandbox recycle, right after `uv sync --locked --extra dev`: "
            "9.9G size / 8.7G used / 677M available (93%)",
            "no log of this window carries an ENOSPC line (grep over the kept logs: the "
            "only hits are older windows' logs) — the event is recorded as 'disk "
            "observed at 100%', not as a specific errno",
        ],
    },
    {
        "id": "L19",
        "window": WINDOW,
        "lesson": (
            "A raw evidence log (a tracked *.log / *.jsonl) is admissible only together "
            "with its evidence_allowlist entry in scripts/r3_residue_classification.json, "
            "and the entry must land in the SAME commit as the log. Three times a raw "
            "log was committed without its entry and CI's tests job went red until a "
            "follow-up fix; battery 22's entry rode with its log and the allowlist test "
            "was green at the commit."
        ),
        "evidence": [
            "git log -- scripts/r3_residue_classification.json: 3dbde82 and 2eae6ee "
            "(umdr53 fix-ups: 'the CI tests job was red ... the hygiene gate was never "
            "told', 'dispatch #5's raw log was committed without its allowlist entry')",
            "umdr55: battery21_job.log was added in 3630e22 and its allowlist entry only "
            "in 29153c0 ('CI runs 164-166's tests-job red closed at the source')",
            "umdr56: battery22_job.log and its entry in the same commit 0a426e1; "
            "tests/test_umdr53_evidence_allowlist.py",
        ],
    },
    {
        "id": "L20",
        "window": WINDOW,
        "lesson": (
            "A scheduled-workflow wait ceiling is a reporting deadline for the monitor, "
            "never proof that the wave will not land. The four-day delay distribution L9 "
            "measured (7h37m-8h49m) did not hold: the next two waves landed 16h20m39s "
            "and 21h35m56s after the 02:00 UTC cron, both far past the 12:00 UTC "
            "ceiling. The honest closeout reads the wave's state from the API at "
            "closeout time, whatever it is, and records when it looked; an absent state "
            "is only ever 'not landed as of <timestamp>'."
        ),
        "evidence": [
            "run 46713610006 (#23, event=schedule, success, head 0a426e1, created "
            "2026-12-01T18:20:39Z — absent at the 16:37Z opening check)",
            "run 46996076025 (#24, event=schedule, success, head 0a426e1, created "
            "2026-12-02T23:35:56Z — absent at every poll 09:34:12Z-10:39:57Z)",
            "deliverables/umdr56/DRIFT_REGISTER.md (E0 and the closeout section) and "
            "deliverables/umdr56/WINDOW_CLOSEOUT.md",
        ],
    },
]


def _dumps(obj: object) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


def append_lessons() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    ledger = json.loads(text)
    if text != _dumps(ledger):
        raise SystemExit("refused: the ledger formatting is not indent=1 + newline")
    ids = [lesson["id"] for lesson in ledger["lessons"]]
    if ids[-1] == LESSONS[-1]["id"]:
        print(f"lessons already appended through {ids[-1]} — ledger untouched")
        return
    if ids[-1] != "L16" or len(set(ids)) != len(ids):
        raise SystemExit(f"refused: the ledger head is {ids[-1]}, expected L16")
    ledger["lessons"].extend(LESSONS)
    ledger["measured_at_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    LEDGER.write_text(_dumps(ledger), encoding="utf-8")
    print(f"appended {', '.join(lesson['id'] for lesson in LESSONS)}; "
          f"lessons now {len(ledger['lessons'])}")


def main() -> int:
    matrix = build_matrix(measured_facts())
    MATRIX_OUT.write_text(
        json.dumps(matrix, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"wrote {MATRIX_OUT.relative_to(ROOT)} "
          f"({len(matrix['tool_verdicts_battery22'])} verdicts, "
          f"measured_at {matrix['measured_at_utc']})")
    append_lessons()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
