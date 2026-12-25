#!/usr/bin/env python3
# ruff: noqa: E501 — the owner's window decision is transferred VERBATIM as
# the brief's own single-line paragraph: it is data, not code to re-wrap.
"""UM-DR-70 — append the window's OPENING entry to DRIFT_REGISTER.md.

Append-only: refuses to run twice. Written BEFORE any code of the window
(the expected thaws are named here first), the same discipline every
window since 61 kept."""
from __future__ import annotations

from pathlib import Path

REGISTER = Path("/home/z/my-project/wt61/WebPent-Unified/WebPent_UNIFIED/DRIFT_REGISTER.md")
HEADING = "## UM-DR-70 — the general form bridge behind the wall (2026-12-25, opening entry)"

ENTRY = r'''

## UM-DR-70 — the general form bridge behind the wall (2026-12-25, opening entry)

**The gap this window closes, as measured first-hand before the first
line.** Battery 66 (run id 51758875363, success; its evidence artifact
`umdr53-real-ground-evidence`, id 17838051857, downloaded and read
2026-12-25) recorded on the two form-based labs: WebGoat `injection_points=
46` (query 40 + body 6) and DVWA `49` (query 40 + body 9), and in the same
records `candidates=0`, `tool_invocations={sqlmap: 0, dalfox: 0}`,
`verdicts=0`, findings 0/0 — while the juiceshop run of the same battery
formed 6 api_issue candidates from 69 points and 10 derived Pending
candidates (7 sqli + 3 xss, every verdict `det=False`,
`tool_no_marker`). The ledger records the points; nothing carries a
form-based surface to the transformer, which answers
`no_injection_point_recorded` on what the selectors do hand it. In all
three blind campaigns of the battery the identity channel is OFF
(WebGoat/DVWA `status=BLOCKED cause=registration_endpoint_not_discovered`),
so the anonymous campaign never stands behind the wall where those
surfaces live.

**The owner's window decision, transferred verbatim:**

UM-DR-70 نافذة **سد الفجوة المقيسة بين نقاط الحقن المسجّلة وصفر المرشّحين — الجسر الشكلي العام خلف الجدار**: النقاط موجودة في سجلات العرض (46/49)، والهوية القانونية المزوّدة (نافذة 69) تصل الجلسة خلف الجدار، والمحوّل (`api_class_transformer` بعقده: Rule S/Rule X، `MAX_DERIVED_PARAMS_PER_FINDING`، أسباب الرفض المسمّاة) والمسارات الحتمية القائمة (sqlmap/dalfox بقانون تأكيدها المغلق) موجودون — المفقود هو الجسر **العام البنيوي** الذي يجعل الأسطح الشكلية المصادَق عليها تُنتج مرشّحين يحملون نقاط حقنهم المسجّلة، فيمرّون عبر المحوّل والمسارات كما هم، بلا أي مسار حكم جديد ولا أي استثناء تأكيد. **قوانين لا تُساوَم:** صفر معرفة تطبيقية (لا حرفية معامل/تطبيق/معمل في الكود)، دالة نقية على المسجل فقط، المرشّح المشتق Pending لا ادعاء أبدًا، الأصل لا يُعدَّل ولا يُعاد وسمه، ولكل قاعدة سبب رفضها الصادق المسمّى — العقد لا الوعد.

**Phase 0 — read from the GitHub API at the opening (2026-12-25), not
assumed:** `main` HEAD `2e139c1344fcedd39e22ab76b13cac18c0fe9cf1` (the
window-69 close, docs-only); CI on that head: run #280 id 51763352090
`completed/success`; the last battery: #66 id 51758875363
`completed/success` (on `cf01276`); the runs before it — #279
(`cf01276`), #278 (`d0b2e58`), #277 (`b51ecea`) — all success. The next
battery number and the next CI number are read from the API at their
dispatch (~67 and ~281 are expectations, never numbers).

**Baseline room before the first line (L18/L46):** `df -h /` at the
opening → 9.9G size, 7.8G used, 1.6G available (84%). Local gates on the
untouched head `2e139c1` (`scripts/umdr62_local_gates.sh`, recreated
this session from ci.yml's own commands): `LOCAL_GATES_EXIT=0` — g08
inventory 4 passed; state-contract, orchestrator-authority,
isolation-denylist and vault-import-authority checks OK; collected test
count 10859 ≥ floor 8115; ruff ratchet 8123 = 8123; dead-code 148 ≤
149; zero unclassified markers; secrets PASS; bandit clean; FROZEN
MANIFEST OK (13 files); build-info honesty PASS; the two exception
gates 3 + 2 passed. The dependency CVE gate, the coverage ratchet and the
full regression wing are CI's (they are read from the API after the
push).

**The closure — the general form bridge (one new pure module + one
declared thaw for its wiring):**

- NEW `src/webpent/agents/validator/form_surface_bridge.py` (a NEW PIN
  in `frozen_modules.sha256`): a pure function of what the crawl
  recorded (`crawled_data["forms"]` — each record the crawl's own
  shape: `action`, `method`, `data`, `source_url`) and of the
  candidate-supply ledger (UM-DR-55/56). It forms a CARRIER per
  authenticated form surface — a transient `api_issue`-shaped input that
  never joins `findings` — and hands it to the EXISTING transformer
  (`derive_sqli_candidates`) exactly as the existing api_issue findings
  are handed: same Rule S / Rule X, same declared bound
  `MAX_DERIVED_PARAMS_PER_FINDING`, same uuid5 identities, same
  rejection vocabulary. Only what the transformer returns — derived
  `Pending` candidates carrying `(url, param, method, request_data)` —
  joins `findings` and enters the SAME sqlmap/dalfox lanes with their
  closed confirmation law. The bridge annotates only its OWN outputs with
  their form-surface provenance (paths, method and counts — never a
  value); the recorded form, the ledger point and every original finding
  are never modified.
- The structural rules, each with its named rejection recorded where it
  does not apply: a recorded form surface (`no_form_surface_recorded`);
  the campaign holds an authenticated session — the session the
  application's own login/registration function established, or the
  operator's (`no_authenticated_campaign_session`: a blind campaign on a
  no-registration app stays exactly what battery 66 measured); the
  ledger observed that session on the form's page or action path
  (`surface_session_not_observed`); the surface's own points the ledger
  acknowledges (`no_derivable_form_point` — the ledger's exclusion law
  decides: a server-managed or credential field is never supply); the
  surface already on the range (`surface_already_carried`: an api_issue
  finding on the same path, or a candidate already derived from this
  carrier — re-validation counts it once); a declared bound on carriers
  per pass, `MAX_FORM_CARRIERS` (`bound_applied:N->6`), the transformer's
  own three-per-candidate bound unchanged behind it.
- DECLARED THAW (the only one, re-pinned in the SAME commit —
  protocol 53): `src/webpent/agents/validator/agent.py` — the wiring in
  `validator_node`: the bridge call beside the existing derivation block,
  the same dedupe by id and by bullet identity, fail-soft. NOT touched:
  `candidate_supply.py` and `api_class_transformer.py` (the transformer
  stays a pure function on the ledger and receives the new candidates as
  it receives the existing ones). The unfrozen campaign script
  `scripts/umdr49_real_campaign.py` records the bridge's own measurement
  in the campaign record (the same reset-count-snapshot discipline as the
  supply ledger) — the battery workflow itself is NOT edited.

**The laws that do NOT change:** CausalGuard and the deterministic paths
are the only confirmation authority — a derived candidate is `Pending`,
and only sqlmap/dalfox's closed law says otherwise; no LLM, no clock, no
network and no application/lab/parameter literal in any new code; the
original is never modified nor re-labelled; `authorized_identity_file=""`
stays the default and the blind campaign stays blind; the operator's
secret lives for the single request only — no record, no state, no seal;
**the battery stays OFF the channel — no exception** (WebGoat/DVWA 0/0 as
they are until the owner decides the wiring); no test weakening, no
hand-written numbers, no allowlist widening; the push through
`scripts/umdr64_push_main.sh` only; v0.59.0 stands — no new release.

**The window's deliverables:** `deliverables/umdr70/
BEHIND_THE_WALL_COVERAGE_EVIDENCE.md` (carrying the battery-wiring
decision brief — nothing wired), `EVIDENCE/behind_the_wall_coverage_
matrix.{json,md}` (`scripts/umdr70_matrix.py`), `CLOSE_EVIDENCE.json`,
`STATUS.md`, `RESUME.md`, `PROGRAM_STATE.md`;
`tests/test_umdr70_form_surface_bridge.py`; `scripts/refreeze_manifest_
umdr70.py`; `scripts/umdr70_regen_direct_io_inventory.py` (DR-009, the
unapproved pin 31 fixed).

**Announced at the opening:** the next battery number and CI number are
read from the API at dispatch; the battery remains OFF the provisioned
channel; the candidates carried to window 71 are named in the close entry
(known today: the external chain anchor — umdr60 residual 2, needing an
authorized target; blind_template_injection — needing a browser channel;
the battery-wiring decision — the owner's).
'''


def main() -> None:
    text = REGISTER.read_text(encoding="utf-8")
    if HEADING in text:
        raise SystemExit("refusing: the UM-DR-70 opening entry is already present")
    if not text.endswith("\n"):
        text += "\n"
    REGISTER.write_text(text + ENTRY, encoding="utf-8")
    print("appended:", HEADING)
    print("lines added:", ENTRY.count("\n"))


if __name__ == "__main__":
    main()
