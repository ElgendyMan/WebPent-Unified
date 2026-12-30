# BEHIND THE WALL — THE PROVISIONED LOGIN OPENS IT (UM-DR-71, closed 2026-12-30)

## ملخص عربي
- **WP-1 مندفع** على الرأس `214ac45` (ثلاث إذابات معلنة أُعيد تثبيتها بنفس الالتزام): النموذج المسجَّل يحمل أنواع حقوله و`enctype` (إضافة بنيوية خالصة)، ومسار الدخول المزوَّد يكتشف نقطة الدخول من الأسطح المسجَّلة (نموذج بحقل `type=password`) **أو من تصريح المشغّل** (`login_endpoint` في ملف الهوية — معرفة المشغّل مسجَّلة كمصدر لا تُخفى)، ويتحدث ترميز النموذج حين يكون النموذج كذلك — **ومسار JSON القائم كما هو**. 22 اختبار عقد جديد.
- **WP-2 مقيس** على WebGoat v2026.4 محليًا (أمر البطارية نفسه): ستة صفوف. صف `on_entry`: الهوية **ACQUIRED** عبر النقطة المعلنة form-encoded (نمط PRG: نجاح = 302 لغير باب الدخول + كوكي الجلسة؛ فشل = 302 عائد للباب نفسه — رفض مسمّى) والجسر حمل السطحين → **مرشّحان مقيسان** حكم عليهما sqlmap (كلاهما Pending `tool_no_marker`) — **هدف 0 → N تحقق (0 → 2)**.
- صف `on` (رابط البطارية العاري): الجدار **يُفتح** (ACQUIRED) لكن الزحف من الجذر الـ404 لا يسجّل أسطحًا → 0 مرشّحين — الرابط وحده لا يكفي. صفوف `wrong`: كل رفض مسمّى والمحاولات كاملة في السجل.
- **الفجوة التالية مسمّاة**: أسطح الدروس خلف الجدار غير مُوصَلة بالزحف (الهبوط الموثّق للمعمل JSON 404) — المرشّحون المُكافَأون من الباب نفسه.
- **WP-3**: قرار المالك مُسجَّل **حرفيًا** (fix-first؛ توصيل opt-in يدوي بعد قياس > 0 — والقياس حققها) ولا شيء موصول في هذه النافذة؛ التوصيل (opt-in يدوي، لا في المجدول) مرشّح نافذة 72 بموافقة المالك القائمة المسجّلة.
- **CI #284 خضراء** على رأس WP؛ **البطارية #73** أُطلقت على الرأس (رقمها من الـAPI) وآثارها مقروءة أولًا: صفر انحدارات. **v0.59.0 قائمة.**

## 1. Why this measurement (first-hand)
Window 70's `on` row measured the provisioned attempt BLOCKED `login_endpoint_not_discovered` (no login endpoint in the blind crawl record) with the second-order reading: `_login` speaks JSON while the lab's login is form-encoded. This window teaches the channel the door and the language: the endpoint candidates come from the recorded surfaces (a form carrying a password-TYPED field) or the operator's declaration, and the attempt speaks the encoding the record dictates.

## 2. Environment
WP head `214ac45` (ritual PASS). Lab: WebGoat v2026.4 jar (sha256 846dd1d60692558fcab42627e561db2dd22d49fed1eeac68b6cbea088bf13e00) on http://127.0.0.1:8080 — NOT the battery image (v2026.5 by digest). JDK Temurin 25.0.5.1+2. Tools: sqlmap 1.10.11 + dalfox 3.3.0 on PATH (invoked by the deterministic lanes: sqlmap 2× in the on_entry row). Measured 2026-12-30.

## 3. The matrix (six rows, the battery's own campaign command)
See `EVIDENCE/provisioned_login_matrix.md`. The 0 → N: `off_entry` 0 candidates → `on_entry` 2 candidates (identity ACQUIRED; the bridge carried the recorded login surface behind the session; sqlmap judged both derived candidates — Pending `tool_no_marker`).

## 4. The named gaps (measured, not patched)
- The behind-the-wall LESSON surfaces remain unreached: the lab's authenticated landing answers a JSON 404 (the crawl's dead end); the lesson pages are unlinked from the reached pages. The measured candidates came from the door's own login surface — real points, judged honestly.
- The `on` row: the battery's bare-root URL opens the wall but records no surfaces — the battery's own webgoat campaign shape (root 404) yields no forms regardless of the session.
- DVWA: not runnable locally (no PHP/MariaDB/docker) — named, not measured.

## 5. Laws held
The transformer, the ledger, the form bridge and the battery workflow untouched (671 pins MATCH, re-pinned same-commit); the synthetic path and its record shape byte-for-byte unchanged (the fallback regression guard — tested); every derived candidate `Pending`; the secrets law (identity-material hits 0 in every campaign record and log; the temporary identity file deleted in `finally`); default OFF unchanged (`authorized_identity_file=""`); no test weakening, no hand-written numbers, no allowlist widening; the push via the ritual only.

## 6. WP-3 — the owner's battery decision (recorded verbatim; nothing wired this window)

> fix-first (الموصى به): خلّي نافذة 71 تبني اكتشاف الدخول + الترميز أولًا، ولما القياس يطلّع مرشّحين > 0 خلف الجدار، توصّل بشكل opt-in يدوي مش في المجدول.
> ده قراري في البطارية

The decision's first limb is this window's WP-1 (built and measured). Its condition (measured candidates > 0 behind the wall) is met — WP-2's on_entry row measured 2. Its second limb (wire as opt-in MANUAL dispatch, never in the scheduler) is the carried candidate for window 72, per this window's own law (WP-3 recorded and not executed; the scheduled battery stays OFF — no exception; the next battery's webgoat/dvwa rows read 0/0 as they are). The wiring design for window 72 (the decision's own shape): a workflow_dispatch input lighting the identity channel for a MANUAL run only (a GitHub Actions secret holding the identity file JSON + the declared login endpoint; a runner-local 0600 temp file written and deleted in `always()`; the scheduled runs never see it; never pass the secret to `pull_request`).

## 7. Final state and the candidates carried to window 72
CI #284 success on the WP head `214ac45`; battery #73 on the head (its number read from the API at dispatch) — rows read first-hand from its artifact, zero regressions. The close is docs-only; its CI run is read from the API after the push. Candidates named for window 72: (1) the battery wiring per the owner's recorded decision — opt-in manual dispatch, never in the scheduler; (2) the crawl behind the wall (the lesson surfaces — the lab's authenticated landing dead end); (3) the external chain anchor — umdr60 residual 2, needing an authorized target; (4) blind_template_injection — needing a browser channel. v0.59.0 stands — no new release.
