# W2_CLOSEOUT — UM-DR-53 (Cross-Feature Attack Reasoning + G6)

> الأسبوع الثاني بالميزان: كل بند حكمه مقاس، وكل «صفر» معلن بسببه.
> السجلات الخام: `FIELD_CAMPAIGN_RECORDS/pipeline_green/` (البطارية الخضراء 11)
> و`FIELD_CAMPAIGN_RECORDS/pipeline_tools_run14/` (البطارية 14 المجهّزة بالأدوات).

## B1 — محرك السلاسل المركبة: **DONE**

- `src/webpent/researcher/composite_chain_engine.py` — سلاسل SKG الثلاثة
  (`info_authz_composition` / `workflow_bypass_chain` / `cross_surface_chain`)
  تُرقَّى إلى فرضيات **قابلة للتنفيذ**: كل خطوة تحمل شروطها المسبقة، الهوية
  المنفِّذة وصلاحياتها، **تجربتها المميِّزة الخاصة**، ومعيار نجاحها؛ والسلسلة
  تحمل مصفوفة الهويات (cross-role/cross-session) ومعيار النجاح المركب.
- الحكم المركب صادق بالبناء: خطوة فاشلة تُسجَّل بسببها المُحلَّل وتغذي
  دفتر التجارب (**repeat-guard ممتد للسلاسل** — B3)؛ لا يُعلن
  `multi_step_chain_confirmed` إلا بكل خطوة CONFIRMED عند CausalGuard؛
  النجاح الجزئي مستحيل بالبناء (`failed/denied/inconclusive/blocked/not_reached_at_step_N` تسمّي الخطوة وسببها).
- المسار القانوني حصرًا: نفس المعرفات الحتمية للمرحلة D (الترقية = نفس
  الفرضية)، دخول المسبح عبر `canonical_hypothesis` + دمج الـnode.
- الاختبارات: 20 اختبار عقد (`tests/test_umdr53_w2_composite_chains.py`)
  كلها خضراء محليًا، وتصعد مع CI.

## B2.1 — `webgoat_behind_auth_wall`: **MEASURED — البطارية 15 تجري القياس النهائي**

- البنية: `adapters/webgoat/auth_wall.py` + `scripts/umdr53_w2_webgoat_authwall.py`
  + خطوة workflow مخصصة. المسار القانوني فقط: فورم التسجيل العام للمختبر
  → فورم دخوله → جلسته هو → القياس خلف الجدار. ممنوع تجاوز التفويض — محفوظ بالبناء.
- **قياس البطارية 14 (السجل الخام `webgoat_authwall.json`):**
  - الجدار مفروض فعلًا: 4/4 من مجسات الوضع المجهول رُفضت (302 → صفحة الدخول).
  - التسجيل القانوني رُفض: `re-landed on register.mvc (HTTP 200) — the
    lab's validator rejected the account` → الحكم BLOCKED مسجلًا بالسجل، لا تغطية مُدَّعاة.
  - **السبب الجذري (مستخرج من صورة المختبر المثبتة):** الفورم يحمل خانة
    إلزامية `<input type=checkbox name=agree value=agree>` لم تُرسل.
- الإصلاح: `38e7bf5` أرسل `agree=agree` بعقد الفورم الحرفي + الـfake
  يحاكي عقد الـvalidator الحقيقي — القياس النهائي في البطارية 15.

## B2.2 — `juice_shop_tool_confirmed`: **0 confirmed — مقاسًا ومعلنًا بسببه الجذري الدقيق**

- الأدوات مثبتة ومدققة في البطارية 14 (`pipeline/validation_tools.txt`):
  sqlmap 1.10.11 (PyPI، venv أدوات منفصل) + dalfox v3.3.0 (tarball مدقق
  بـsha256 من sidecar الإصدار نفسه).
- **السلسلة الجذرية المقاسة لصفر التأكيد:**
  1. الحملة القياسية اكتشفت 6 مرشحين — **كلهم صنف `api_issue`**.
  2. سجل المحوّلات الحتمية يغطي `sqli`→sqlmap و`xss`→dalfox فقط؛
     `api_issue` بلا محوّل مسجل — **بالتصميم** («Unsupported classes
     intentionally return None so the dispatch layer records a coverage
     gap and requires human review»).
  3. الأدوات لم تُستدعَ إطلاقًا (صفر ذكر لها في سجل الحملة؛ 18.7s فقط).
  4. إذن: «0 confirmed» هو التخفيض الصادق لفجوة تغطية الصنف، لا غياب أدوات —
     رقم «0 confirmed» **يبقى محقًا معلنًا** بسببه.
- الحكم: **NOT_VERIFIED (بتحليل مقاس)** — الذراع الثاني من قانون البند.

## B2.3 — `redirect_scope_bypass_2of2`: **CLOSED 2/2**

- الإغلاق بالقياس عبر **إعادة استخدام** بنية النافذتين 48/49 (موثقة):
  نفس معمل `redirect_scope_bypass`، نفس lane الخمسة D5، نفس مسار
  `verify_replay_evidence` → `ProofBundle.seal` → `bundle.replay`.
- `tests/test_umdr53_w2_redirect_replay.py` (4 اختبارات): GT-RED-1
  (walker الـopen redirect) + GT-RED-2 (raw-path bypass) كلٌّ منهما:
  bundle محكم مُعاد تحميله من شكله المتسلسل → `verify_seal` ✓ →
  `replay_metadata.replay_verified` مسجل ✓. و**2/2 في قياس واحد**
  (اكتبان مؤكدان بالضبط، كلاهما replay-verified) + النفي (المعمل الآمن
  لا يؤكد شيئًا).

## B2.4 — `dvwa`: **CLOSED بالدليل — حملة عمياء كاملة عبر الأنبوب المُصلَح**

- حملتان عمياء كاملتان عبر الأنبوب الأخضر (البطارية 11 + 14): المعمل
  الثالث من الـcompose نفسه، provision قاعدة بياناته عبر setup.php نفسه
  (`pipeline/dvwa_provision.txt`: seed rows ≥5)، والحملة تنفَّذ من طرف
  لطرف بلا معرفة مسبقة (`dvwa_run1.json` ×2).
- **تحليل الصفر الصادق:** findings=0 في الحملتين — السبب الجذري المعلن:
  ثغرات DVWA خلف جدار دخوله الخاص (`/login.php`) والحملة عمياء بلا
  اعتمادات؛ حملة دخول قانوني (كتلك التي بنيت للـWebGoat في B2.1) هي
  الزيادة التالية — **غير مُدَّعاة هنا**.

## B2.5 — `multi_step_chain_confirmed`: **NOT_VERIFIED بالسلسلة الجذرية المقاسة**

- يتطلب ≥1 سلسلة متعددة الخطوات Tool-Confirmed من طرف لطرف. السلسلة
  الجذرية: لا توجد سيقان Tool-Confirmed في الميدان أصلًا (انظر B2.2:
  مرشحو الحملة كلهم `api_issue` بلا محوّل مسجل) → لا تأليف سلاسل مثبتة
  في الميدان. المحرك جاهز (B1) والسلاسل تدخل المسبح قانونيًا، لكن أكباد
  التأكيد الميدانية غائبة لسبب الصنف نفسه.

## B3 — التعلم من الميدان: **DONE (ممتد للسلاسل)**

- فشل الخطوة يُحلَّل ويُسجَّل بسببه (إلزام `failure_cause` في
  `ExperimentRecord`)، والـrepeat-guard ممتد للسلاسل عبر
  `chain_repeat_allowed`: السلسلة التي فشلت خطوتها على خليتها لا تُعاد
  مطابقةً بلا دليل جديد؛ السلسلة المرفوضة (denied — نجح الضابط) لا تحجب
  الإعادة لأنها ميّزت فعلًا. الدروس تعود من `CompositeChainLedger.lessons()`.

## بوابة الصدق

- كل رقم في هذه الوثيقة من السجلات الخام المرفقة (البطاريتان 11 و14)،
  وكل فشل أعلاه مذكور بسببه الجذري المستخرج من الكود أو صورة المختبر
  المثبتة — لا ادعاء واحد فوق القياس.
