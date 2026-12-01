# W3_COVERAGE_INTELLIGENCE_REPORT — UM-DR-53 (المرحلة 7 + 8/9/10)

> ما يقاس يوثق؛ ما لا يقاس لا يُدَّعى. كل بند أدناه إما مقاس بسجله، أو
> مُعلن-BLOCKED بسببه الجذري الدقيق — لا ثالث.

## C1 — Coverage Intelligence (المرحلة 7)

### الفجوات إلى مهام (مقاس)
- آلية الفجوات بأسبابها المصنفة قائمة وتعمل: `coverage_ledger.py`
  (الحالات: tool_confirmed / candidate / human_review_only / clean /
  **not_scanned** / blocked_by_precondition / policy_block /
  infrastructure_failure / inconclusive) تتغذى في جراف البحث عبر
  `production/adaptive_research.py` (إشارات `cov:key` بحالتها ومحاولاتها
  وتصنيفها وسببها) — الفجوات تدخل حلقة الإنتاج كفرضيات ذات أولوية.
- قياس الوضع القياسي على juice-shop (البطارية 14): 6 مرشحين — 4
  «Needs Human Review» و2 «Not Scanned»؛ الصنف كله `api_issue` (السجل الخام
  `pipeline_tools_run14/run_files/juiceshop_run1.json`).

### اقتصاد الميدان (مقاس بالعداد الجديد)
- البنية: عدّاد طلبات صادر على مستوى النقل (`SSRFPinningTransport` +
  `AsyncSSRFPinningTransport` → `outbound_request_count()`) — دالة حتمية
  من تسلسل الطلبات (ليست ساعة) — وسجل الحملة يحمل الآن
  `requests_outbound` + `requests_per_confirmed` + التفصيل لكل عائلة
  (`field_economics`)، بمقامات صادقة فقط (حملة بلا تأكيدات تسجّل null،
  لا نسبة ملفقة).
- الأرقام: أول قياس حقيقي في البطارية 15 (سجلاتها تحمل العداد).

### عزل الحساب: **BLOCKED — السبب الجذري معلن**
- مسار الحملة (unified_hunt) لا يسجّل توقيتات مراحل (network-phase مقابل
  validator/replay/compute)؛ عدّاد أحداث الـruntime
  (`event_sink.event_count`) قياس قدرة لا قياس كلفة مرحلية، و
  `requests_used` مسجّل في مسار dojo/warroom (adaptive_hunt) لا في مسار
  الحملة. تحويل wall-clock غير الحتمي إلى عتبات مقيسة يتطلب توقيتًا
  مرحليًا لا يوجد في السجلات — فجوة معمارية معلنة بالاسم، لا ادعاء.

## C2 — Autonomous Quality Control (المرحلة 10): **مقاس**

- الأسئلة السبعة مسلحة آليًا من السجلات الخام
  (`production/seven_question_qc.py`) — كل جواب يحمل مؤشره المقاس ومراجع
  أدلته، والطبقة **استشارية فوق سلطة CausalGuard** (لا تؤكد، لا تحجب، لا
  تنفّذ إيقافًا): الإيقاف الذاتي = توصية بنقطة آمنة مسمّاة
  (`state_checkpoint:last_promotion_boundary`) عند عتبة عقد معلنة.
- دلتا ON/OFF مقاسة في اختبارات العقد (11 اختبارًا): مسلحة = الانتهاكات
  المعلَمة + توصية الإيقاف؛ غير مسلحة = السجلات نفسها تمر بصمت — الدلتا
  هي العدد المعلَم، والسجلات الخام لا تُمس.

## C3 — عمق البروتوكولات (المرحلة 9): **GraphQL مقاس · WebSocket غير مقاس — لا يُدَّعى**

- **GraphQL على هدف مختبر: مقاس.** الـD3 lane
  (`run_graphql_cross_identity_lane`) تكتشف العمليات ذاتيًا من الفورم
  المعلن للمختبر (example_queries) وتعيد نفس العملية عبر الهويات على
  النموذج الأمني الحي: خط الأساس = إعادة تشغيل المالك (2xx، الممثل =
  المالك المسجل في الرد)؛ المرشح = إعادة الغريب على نفس الكائن (تطابق
  غير مالك)؛ الضابط = المجهول مرفوض — مع النفي الكامل على المعمل الآمن
  (اختبارات D3 في البطارية تعمل في CI).
- **WebSocket/protocol intelligence: غير مقاس** — لا يوجد مسار قياس واحد
  على هدف مختبر؛ بحرف القانون: لا يُدَّعى (ممنوع التوسع الديكوري).

## C4 — الإغلاق الهندسي والنشر (الحالة عند قطع الجلسة)

- Research Memory: الفصل الصارم بين الدروس العامة وبيانات الهدف قائم
  (lessons عبر `ExperimentLedger.lessons()` + `CompositeChainLedger`)؛
  LESSONS_LEDGER v2 من السجلات الخام: يُستكمل عند قراءة البطارية 15.
- Flake → الحتمية: عدّاد الطلبات صُمم حتميًا (دالة من التسلسل لا من
  الساعة) لهذا السبب بالذات؛ DRIFT_REGISTER يُحدَّث عند الإغلاق.
- البطارية النهائية + v0.51.0 + PUBLICATION.json + Release: بعد هبوط
  سلسلة CI خضراء (`d763837` أو أحدث) والبطارية 15.
