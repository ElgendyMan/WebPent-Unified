# REAL_GROUND_PIPELINE_REPORT — UM-DR-53

**الخلاصة:** أنبوب الأرض الحقيقي `umdr49-real-ground-battery` كان يفشل 2/2 عند وراثة النافذة، والسبب الجذري الأول (مراجع صور مصنّعة) أُصلح في المصدر على main (`262d770`)، ثم كشف كل dispatch يدوي عيبًا حقيقيًا تاليًا حتى وصلنا إلى فحصٍ يمرّ على التطبيق المثبّت نفسه محليًا. **الإثبات (أ) dispatch يدوي أخضر: PASS؛ الإثبات (ب) run مجدول أخضر (الدليل الحاكم): NOT_RUN.**

## الجدول الزمني بالأدلة

| run | head | النتيجة | ما أثبته |
| 45981128276 · 46131305102 (وراثة) | e41bb21 | FAIL 2/2 | ثلاث مراجع صور مصنّعة في compose (`vulhub/dvwa` غير موجود، وdigestان لم يُحلّا أبدًا) — الـjob مات بعد 11–19 ث داخل `up` |
| 46207433465 (#1) | 262d770 | FAIL | المراجع الحقيقية تُسحب؛ WebGoat «Up (unhealthy)» طوال عمر الحاوية؛ لا تشخيص مسجَّل |
| 46208004336 (#2) | 4cf6701 | FAIL | نفس الصورة؛ خطوة Diagnose فشلت هي نفسها (`{{.Name}}` يبدأ بـ`/`) فسقط الدليل |
| 46209778233 (#3) | 97fee3b | FAIL | Diagnose نجح وأثبت: 8080 يستمع، WebGoat بدأ في 17.5 ث، لكن الفحص `[[  =~ …` exit 2 — compose استبدل `$status` بـ"" قبل بناء الحاوية |
| 46214643858 (#4) | 731cf7d | PASS | أول run أخضر كامل في تاريخ الأنبوب (b03092c): bring-up أخضر (المختبرات الأربعة healthy)، provisioning زرع 5 صفوف و4 جداول (dvwa_provision.txt خام)، الحملات الثلاث العمياء نفذت أول مرة (juiceshop findings=6 confirmed=0 · webgoat 0 · dvwa 0)، بوابة zero-knowledge CLEAN (24 literal × 1154 ملف)، الأثر 42 ملف — 10 منها من إنتاج الـrun نُزّلت إلى FIELD_CAMPAIGN_RECORDS/pipeline_green/ (صفر أسرار) |
| مجدول 02:00 UTC | 731cf7d | NOT_RUN | كرون 02:00 لم يُنفَّذ (تأخير GitHub المعتاد) — الفرصة المجدولة التالية 2026-11-30 02:00 UTC على الرأس الأخضر؛ يُقرأ صباحًا |

## الأسباب الجذرية (كل واحد بدليل خام في الشجرة)

1. **مراجع مصنّعة (الوراثة).** `deploy/umdr49/docker-compose.yml` في UM-DR-49 كان يحمل `vulhub/dvwa` (المستودع غير موجود) و`bkimminich/juice-shop@sha256:4cdc…` و`webgoat/webgoat@sha256:…` بقيم لم تُحلّ أبدًا. الاستبدال بـdigests بايت-متحققة عبر registry API (`sha256(manifest bytes) == pin`) وسجل `deploy/umdr49/lab_pins.json` + preflight يعيد الحل قبل `up` لكل مرجع بالاسم — `scripts/umdr53_verify_lab_pins.py`، السجلات `FIELD_CAMPAIGN_RECORDS/pipeline_failures/run-45981128276_*.log` و`run-46131305102_*.log`، و`pipeline_fix/action_pins.json` (كل action مثبّت بـSHA متحقق).
2. **صورة WebGoat لا تحتوي الأداة التي يفحصها بها نفسها.** سرد الطبقات من الـregistry (كل طبقة غير فارغة دُفعت عبر قارئ يتحقق من digestها) يثبت: `usr/bin/bash` و`usr/bin/sh` موجودة، و**لا curl ولا wget في أي طبقة**، بينما `HEALTHCHECK` الصورة نفسها `curl --fail http://localhost:8080/WebGoat/actuator/health`. الـcompose كان قد نسخه. الإصلاح: فحص bash عبر `/dev/tcp` بنجاح = سطر حالة 200؛ `lab_pins.json` يسجّل لكل صورة `probe_tools` (المثبت وجودها) و`probe_absent` (المثبت غيابها) من سجلات `pipeline_fix/image_layers/*.json`؛ والمُحقق يرفض أي فحص يحتاج أداة غير مثبتة، وكل ذراع في `a || b` مطلوب (مسودة أولى قبلت «ذراع واحد يعمل» ومرّرت فحص curl نفسه — اختبارها كشفها).
3. **compose يستبدل المتغيرات قبل أن توجد حاوية.** الفحص كُتب بـ`$status`، فحذّر compose `The "status" variable is not set. Defaulting to a blank string.` وصل الفحص إلى bash كـ`[[  =~ ^HTTP/…` → exit 2 في كل مرة. الإصلاح: `$$status`، وبوابة في المُحقق ترفض أي `$` ليس `$$` داخل healthcheck (في كل الأوضاع) وتحلّل الأمر **بعد** الاستبدال، واختبار انحدار يشغّل الأمر المستبدَل عبر `sh -c` ضد خادم HTTP محلي (200 → 0، 404 → 1، منفذ مغلق → 1). الدليل المحلي الحقيقي قبل الدفع: الـjar المثبّت نفسه (الطبقة 6، sha256 `2460f367…`) شُغّل على JDK 25 محليًا — المنفذ بعد 18 ث، الفحص exit 0 على `HTTP/1.1 200`، و`/WebGoat/actuator/health` يجيب 200 بلا مصادقة (`pipeline_fix/webgoat_local_run.json`).
4. **خطوة التشخيص كانت تُخفي الدليل.** `docker inspect --format '{{.Name}}'` يبدأ بـ`/`، فتحوّل مسار الإخراج إلى مجلد غير موجود وفشل `tee` بعد الحاوية الأولى. أُصلحت: الاسم من label الخدمة، `mkdir -p`، كل أمر محمي، والملف لكل خدمة. الدرس: خطوة تشخيص تفشل هي نفسها تساوي لا تشخيص.
5. **تسريب محتمل في السجل (القانون 9).** WebGoat يطبع كلمة مرور الـadmin المولّدة عند الإقلاع (`Password for Admin: …`) وسجل run 46209778233 الخام حملها. قناع خطوة Diagnose قُوّي (password/secret/token/cookie/session بأي صيغة `key: value`)، والنسخة داخل الشجرة مُنقّاة (سكربت يرفض الكتابة إن نجت قيمة)؛ الـartifact الخاص بذلك الـrun حُذف من GitHub. القيمة ميتة أصلاً (الحاوية دُمّرت)، لكن القانون لا يستثني.

## ما لم يُثبت بعد

- تنزيل أدلة الـrun الأخضر (`deliverables/umdr53/pipeline/*` + `run_files/*.json`) إلى `FIELD_CAMPAIGN_RECORDS/` يتطلب run أخضر أولًا.
- `scripts/umdr49_real_campaign.py` (الحملات العمياء على juice-shop / webgoat / dvwa) لم ينفَّذ على الـrunner بعد في أي run — كل المحاولات توقفت عند bring-up. حالته **NOT_RUN** حتى يمرّ run كامل.

## الخاتمة: الـrun الأخضر (run 46214643858 على b03092c — dispatch يدوي)

- **الإثبات (أ): PASS.** أول run أخضر كامل: Preflight (4 مراجع محلولة) · Bring up (المختبرات الأربعة healthy — WebGoat في 15 ث) · Smoke (الثلاثة OK) · Provisioning (`create_db POST -> HTTP 302 / dvwa.users rows: 5 / dvwa tables: 4` — خام في `pipeline_green/pipeline/dvwa_provision.txt`) · الحملات العمياء الثلاث أول تنفيذ في تاريخ الأنبوب (juiceshop findings=6 confirmed=0 · webgoat 0 · dvwa 0 — `pipeline_green/run_files/*.json`) · بوابة zero-knowledge CLEAN · رفع الأثر 42 ملف (sha256 للأثر `73b50515…`).
- **الإثبات (ب): NOT_RUN بعد.** كرون 02:00 UTC لم يُنفَّذ (تأخير GitHub)؛ الفرصة المجدولة التالية 2026-11-30 02:00 UTC على رأس يحمل كل الإصلاحات. لا يُعلن اكتمال W1 إلا بأخضر مجدول.
- **سلسلة الأسباب كاملة (سبعة، كل واحد بدليل خام):** مراجع مصنّعة → صورة بلا أداة فحصها → Diagnose يفشل بصمت → `$status` يُستبدل بـ"" قبل الحاوية → موت صامت تحت bash -e → «healthy» كاذبة من خادم init المؤقت (سباق) → **توكين CSRF من سبعة أسطر** (grep -oE الثاني التقط 'a'/'e' من name/value — والـ302 الفاشل مطابق للناجح). آخر عطلين اكتُشفا لأن التشخيص الذي بُني في الموجة الثانية جعل الخطوة تتكلم.
