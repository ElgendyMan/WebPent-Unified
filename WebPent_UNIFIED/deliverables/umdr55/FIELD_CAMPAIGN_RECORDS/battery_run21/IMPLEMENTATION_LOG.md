# IMPLEMENTATION_LOG — UM-DR-53

سجل الـcommits على `umdr53` → `main` (كل رسالة تشرح «لماذا»؛ الرسائل الكاملة في `git log`):

- \`731cf7d\` fix(umdr53): the WebGoat probe reached bash without its variable — compose interpolates `$status` to "" before the container exists (run 46209778233)
- \`e93e336\` docs(umdr53): the window's verified start state, with every deviation from the contract's reference investigated record by record
- \`97fee3b\` fix(umdr53): a healthcheck may only use tools proven present in its image — WebGoat's own probe needs curl, which the image does not ship
- \`b70d52e\` Update project to v0.50.0 UM-DR-53 window: BUILD_INFO honesty re-freeze (the publication block made coherent from its owning records — R1 release_url v0.49.0->v0.50.0 + published_head, R2 git_head re-bound off the UM-DR-45 tip, R3 evidence block = the durable record (coverage 77.69, its lockfile sha, an existing record path), R4 accounting_semantics written; honesty gate item 7 checks tag/id/url/PUBLICATION.json agreement, lineage of every binding sha, evidence-vs-record equality and the explained accounting; 11 regression tests)
- \`4cf6701\` fix(umdr53): the webgoat service runs exactly as its image defines it (no port environment the entrypoint never read, no 9090 mapping — WebWolf is a separate image outside this pinned lab); a lab that does not come up healthy is diagnosed on the runner (health log + container log tail) before the job fails
- \`262d770\` fix(umdr53): the real-ground pipeline — three fabricated image references replaced by byte-verified pins, plus a preflight that names them
- \`e41bb21\` docs(umdr52): the v0.50.0 publication record — PUBLICATION.json + the BUILD_INFO publication block (pure bookkeeping on the green head)

**أداة محلية (خارج الشجرة، في `/home/z/my-project/scripts/`):** `gh53.py` (GitHub) · `webgoat_layer_probe.py` + `umdr53_layer_records.sh` (سرد الطبقات بالتحقق من digest) · `umdr53_probe_facts.py` (حقائق الأدوات → lab_pins.json) · `umdr53_probe_local_proof.py` (الفحص بعد استبدال compose ضد خادم محلي) · `umdr53_webgoat_jar.py` + `umdr53_webgoat_local_run.py` (تشغيل الـjar المثبّت على JDK 25) · `umdr53_workflow_syntax.py` · `umdr53_action_pins_verify.py` · `umdr53_w1_records.py` (هذه السجلات).

**اختبارات انحدار مضافة في النافذة:** `tests/test_umdr53_publication_coherence.py` (11) + `tests/test_umdr53_lab_pins.py` (14).
