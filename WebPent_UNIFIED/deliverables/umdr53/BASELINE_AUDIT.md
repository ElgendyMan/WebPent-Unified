# BASELINE_AUDIT — UM-DR-53

**عقد البداية المتحقق منه (على main قبل أي عمل):**
- tip البداية `e41bb21b1c9394b1d4da83be63ed9bef9dce63c3` (سجل النشر v0.50.0) — دفعة CI عند وصوله خضراء (run 46124400874، `success`).
- الإصدار المنشور v0.50.0: الـtag على `afa6861`، Release 461400266، run 46116246889، `PUBLICATION.json` موجود.
- **بطارية النافذة (A0)** على شجرة نظيفة عند `e41bb21`: السجل الخام `baseline/FULL_SUITE_EVIDENCE.e41bb21.json` + النص الكامل `.txt` (10,075 سطرًا) — **9991 collected / 9982 passed / 0 failed / 7 skipped (6 عنصر + 1 عند الجمع) / 3 xfailed**؛ المحاسبة v3 على مستوى الـhook: `started_items=9991`، `invariants_all_true=true`، التقاطع مع v2 `all_agree=true`؛ `tree_clean=TRUE`؛ coverage **77.76%** (الأرضية 72)؛ python 3.12.16؛ uv 0.13.9؛ قفل الحزم `308edd17…`؛ من 00:13:53 إلى 00:35:57 UTC (21:58 دقيقة).
- أنبوب الأرض الحقيقي `umdr49-real-ground-battery`: **فشل 2/2** (runs 45981128276 و46131305102) — السبب الجذري والأدلة في `REAL_GROUND_PIPELINE_REPORT.md`.
- المصفوفة الموروثة (v0.50.0): G5 VERIFIED؛ **G6 PARTIAL بخمسة بنود** (`juice_shop_tool_confirmed` NOT_VERIFIED، `webgoat_behind_auth_wall` BLOCKED، `redirect_scope_bypass_2of2` NOT_RUN، `dvwa` BLOCKED، `multi_step_chain_confirmed` NOT_VERIFIED)؛ **G7 PARTIAL** (عزل الحساب واقتصاد الميدان مفتوحان)؛ **G8 NOT GRANTED**.
- ruff ratchet 8146 ≤ 8147.
- الدفاتر الموروثة R1–R4 على BUILD_INFO (تُعالج في A2).

**انحرافات هذه النافذة عن العقد (كل انحراف بمحققه):**

1. **عدد البطارية المرجعي في العقد هو 9990 / 9969 / 5 failed عند `3e3ff17`** (سجل v0.50.0 الدائم `deliverables/umdr52_closure/FULL_SUITE_EVIDENCE.json`)، والقياس عند tip البداية `e41bb21` هو **9991 / 9982 / 0 failed**. التحقيق سجلًا بسجل:
   - **+1 collected:** `src/webpent/researcher/behavioral_layer.py` انضم إلى المجموعة المجمّدة (commit `90d1890` أضاف مساره إلى `DOCUMENTED_UNFROZEN_PATHS` في `tests/test_frozen_module_gate.py`)، فنما التعداد `test_frozen_file_byte_identical[...]` عنصرًا واحدًا (9990 → 9991).
   - **5 failed → 0:** أربعة من الخمسة كانت بوابات «سجل مقابل شجرة» في منتصف نافذة UM-DR-52 — عند `3e3ff17` تغييرات النافذة على الشجرة بينما السجلات لم تُعَدْ تثبيتها بعد: `test_editable_broad_exceptions_gate.py` (اختباران: `ACCEPTED_EXCEPTIONS_REGISTER.md`)، `test_frozen_file_byte_identical[src/webpent/production/brain_engine.py]` (`frozen_modules.sha256`)، و`test_g02_direct_io_inventory.py::test_inventory_records_match_recorded_artifact_no_drift` (`docs/direct_io_inventory.json`). الـcommit `90d1890` أعادة تثبيت السجلات الثلاثة بالضبط (`frozen_modules.sha256` 17 سطرًا، `direct_io_inventory.json` 102، `ACCEPTED_EXCEPTIONS_REGISTER.md` +6) فعادت البوابات خضراء. الخامس — `tests/test_blind_v3_replica.py::TestProberDiscipline::test_stateful_prober_confirms_compositional_case` — هو الـflake التوقيتي المسجل في العقد للإصلاح الجذري في C4؛ نجاحه هنا **لا يغلق** حالته (القانون 5: النجاح العابر ليس دليل إصلاح).
   - **skipped 14 → 7:** سبعة `test_frozen_file_byte_identical[...]` كانت تتخطى عند `3e3ff17` بوضع «المُذاب منتصف النافذة» (thaw) للملفات السبعة التي أعاد `90d1890` تثبيتها (`__init__.py`، `access_control/agent.py`، `strategist/agent.py`، `cli/unified_hunt.py`، `config/settings.py`، `production/modern_spine_integration.py`، `shared/prioritization.py`). التخطيات الستة المتبقية + تخطي الجمع هي نفس الـnodeids عند `3e3ff17` حرفيًا.
   - **الحكم:** الانحراف كله تفسيره commits إغلاق UM-DR-52 الأربعة بين المرجع وtip البداية (`90d1890`، `733cc87`، `afa6861`، `e41bb21`) — لا شيء منه من عمل هذه النافذة، ولا رقم عُدّل ليرضي بوابة.

2. **أثر جانبي مكتشف في البطارية:** التشغيل الكامل يعدّل ملف حالة **متتبَّعًا** في git (`.webpent-research-memory/9deeb77a1ebfc7b923b6.json`، المراجعة 10 → 14) فتصبح الشجرة «متسخة» بعد أي بطارية. أُعيد الملف بـ`git checkout --`. المسجل في `FINDINGS_REGISTER.json` كبند موروث (الاختبارات تكتب في ملف حالة داخل الشجرة بدل عزل مؤقت) — مرشح للإصلاح في C4 مع عمل Research Memory.

3. **ملاحظة صدق على السجل المرجعي نفسه:** سجل v0.50.0 الدائم يحمل `failed: 5, exitstatus: 1`، أي أن إصدارًا نُشر على سجل بطارية فيه إخفاقات (الأربعة أعلاه + الـflake). هذا من عمل نافذة سابقة لا هذه؛ يُسجَّل ولا يُعاد كتابته — «جعل الأدلة القديمة تبدو حديثة» ممنوع.

4. **تفسير القانون 10 (الدفع إلى main):** العقد يوجب أن يكون الإصلاح على `main` قبل الكرون (الدليل الحاكم)؛ السابقة في النوافذ 46–52 أن العمل يصل main عبر بوابة الدفع CI، وطقس النشر يحكم الـtag/الإصدار/`PUBLICATION.json`. سُلّم بهذا التفسير وعُلِنَ هنا.
