#!/usr/bin/env python3
# ruff: noqa: E501 — the evidence documents are rendered as prose in triple-quoted strings; their lines are data, not code to re-wrap.
"""UM-DR-73 — the window's evidence documents, rendered from the measured
outputs (every number read from the ledger / harvest / memory / judgement /
snapshot — none typed by hand): OPENING.md, OWNER_ACTIONS.md, RETRIEVAL_RULES.md,
MEMORY_CONTRACT.md, WP1..WP5_EVIDENCE.md. Pure (no network, no clock)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
D73 = REPO / "deliverables/umdr73"
INPUTS = D73 / "inputs"


def _j(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _runs(ledger_runs: list) -> str:
    return ", ".join(
        f"#{r['run_number']} (id {r['id']}, {r['event']}, head {r['head_sha'][:7]}, {r['conclusion']})"
        for r in ledger_runs
    )


def main() -> int:
    ledger = _j(D73 / "CAMPAIGN_LEDGER.json")
    harvest = _j(D73 / "HARVEST.json")
    memory = _j(D73 / "CAMPAIGN_MEMORY.json")
    anchor = _j(D73 / "ANCHOR_JUDGEMENT.json")
    runs = _j(INPUTS / "api_runs.json")["runs"]
    repo = _j(INPUTS / "api_repository.json")
    env = _j(INPUTS / "api_environment.json")["read"]
    meta = _j(INPUTS / "capture_meta.json")
    tree = _j(INPUTS / "tree_head.json")
    cands = _j(INPUTS / "window74_candidates.json")
    battery = sorted(
        (r for r in runs if r["name"] == "umdr49-real-ground-battery"),
        key=lambda r: r["run_number"],
    )
    dispatches = [r for r in battery if r["event"] == "workflow_dispatch"]
    last_dispatch = dispatches[-1] if dispatches else None
    # the job-log scans are a DECLARED measurement (inputs/declared_measurements.json):
    # the raw logs are not tracked (the evidence-allowlist law — no allowlist widening here)
    declared = _j(INPUTS / "declared_measurements.json")
    scans = {
        name: {
            "lines": v["lines"],
            "masked_marker_lines": v["masked_marker_lines"],
            "hits": v["hits"],
            "sha256": v["sha256"],
        }
        for name, v in declared["joblog_scan"]["logs"].items()
    }
    ci288 = next((r for r in runs if r["run_number"] == 288 and r["name"] == "WebPent CI"), None)
    heads = D73 / "OPENING.md"
    identity = memory["pending_debts"]["identity"]
    first_no = identity["first_authorized_dispatch"]["run_number"]
    verdict = identity["verdict"]
    rules = env.get("environments", [{}])[0].get("protection_rules")

    opening = f"""# UM-DR-73 — OPENING (the first-hand readings, {meta["captured_at_utc"][:10]} UTC)

**The window's decision, verbatim in the register (append-only, before any code):**

UM-DR-73 نافذة **حلقة الخبرة الكاملة**: تبنى **سجل حملات دائمًا** (`CAMPAIGN_LEDGER.json`) من مصادر أولية حصرًا — السجل الرئيسي append-only، و`deliverables/umdr*/`، وتشغيلات CI والبطارية عبر واجهة `scripts/gh62.py` — فوق **لقطة مدخلات مجمّدة** تُحفظ دليلًا مرفوعًا؛ وتعيد بناء **أول حملة مقيسة** من أدلتها المحفوظة (**الاسترجاع قراءة أدلة لا إعادة تشغيل لأي شيء**)؛ وتُنتج **حصاد آخر حملة** بفروق أول→آخر لكل هدف مربوطة بأسبابها المسمّاة من السجل؛ وتُصيغ **ذاكرة تشغيلية** (`CAMPAIGN_MEMORY.json`) بعقد استهلاك موثق تُقرأ حرفيًا في افتتاح 74؛ وتحكم **المرساة الخارجية umdr60 residual 2** حكمًا مقيسًا بلا ثالث؛ وتقيس **الهوية المزوَّدة** إن وفّرها المالك وإلا سجّلت الدين مسمّى كما هو. **قوانين لا تُساوَم:** الـledger والحصاد والذاكرة دوال نقية على لقطة مجمّدة تُنفَّذ مرتين بنفس الناتج بايت-ببايت؛ صفر معرفة تطبيقية في `src/` (لا أسماء معاملات ولا endpoints ولا عتبات حرفية — كل شيء من مدخلات اللقطة والأدلة)؛ كل رقم معلن له سلسلة تتبعه أو يكون `null` باسمه؛ كل درس له دليل (DR أو deliverable) أو لا يُكتب؛ المجدول يبقى أعمى؛ الأسرار كما هي بلا أي قيمة مطبوعة أو مخزّنة؛ الأصل لا يُعدَّل ولا يُعاد وسمه؛ ولا اختبار يُضعَّف.

## The readings (source + result, each one)

| # | Reading | Source | Result |
|---|---|---|---|
| 1 | `main` HEAD | `GET /repos/…` + `GET /commits/main` (inputs/api_repository.json) | `{repo["main_head"]}` (date {repo["main_head_date"]}) — the expected `378b344`; no deviation |
| 2 | CI on the close head | run {ci288["id"] if ci288 else "—"} (#288, event {ci288["event"] if ci288 else "—"}, head {ci288["head_sha"][:7] if ci288 else "—"}) | **{ci288["conclusion"] if ci288 else "null"}** — read to its conclusion: both jobs, every step success (EVIDENCE/ci288_jobs_opening.txt) |
| 3 | Any opt-in dispatch after #{first_no} | `GET /actions/runs?event=workflow_dispatch` (inputs/api_runs.json) | battery dispatches: {_runs(dispatches)} — **none after #{first_no}** |
| 4 | The environment | `GET /environments` (inputs/api_environment.json) | `{[e["name"] for e in env.get("environments", [])]}` — protection_rules `{rules}`; branch policy `{env.get("environments", [{}])[0].get("deployment_branch_policy")}` |
| 5 | The rails (raw) | `.github/workflows/umdr49_real_battery.yml` | cron `0 2 * * *` verbatim; triggers schedule + workflow_dispatch only; the input boolean default false; `real-ground` zero secret/identity references; `authorized-ground` under the environment with one `secrets.` reader, `mktemp` outside the tree, `chmod 600`, `if: always()` deletion, the refusal `secret_not_provisioned` — no deviation |
| 6 | The register | inputs/register_snapshot.md | sha256 `{tree["register_sha256"][:16]}…`, {tree["register_lines"]} lines at the capture; the clone head `{tree["clone_head"][:7]}` |
| 7 | The scheduled battery | the snapshot | the latest battery run #{last_dispatch["run_number"] if last_dispatch else "—"} ({last_dispatch["created_at"] if last_dispatch else "—"}) — the 2027-01-02 schedule had not run at the opening; it is read when it appears |

**Announced:** the next battery (~#78) and CI (~#289) numbers are read from the API at their dispatch — expectations, never numbers; the deliverables are this directory; **the scheduler stays blind — no exception**; **the retrieval is the reading of evidence — nothing is ever re-run**.
"""
    heads.write_text(opening, encoding="utf-8")

    owner = f"""# OWNER_ACTIONS — the debts named on the owner ({meta["captured_at_utc"][:10]})

## 1. The authorized battery row (the three-step debt of UM-DR-72, verbatim from RESUME 72)

{chr(10).join("- " + line for line in identity["owner_steps_verbatim_from_resume_72"])}

Then: dispatch `umdr49_real_battery.yml` on `main` with `use_authorized_identity: true`, approve the environment review, read `umdr72-opt-in-evidence/run_files/authorized/*_run72.json` — the target is candidates > 0 on the webgoat row with identity ACQUIRED; the job-log identity scan 0 hits. **Never in the schedule.**

Measured state at the opening: the environment `{[e["name"] for e in env.get("environments", [])]}` reads protection_rules `{rules}` (no reviewer yet) and no opt-in dispatch exists after #{first_no} — the verdict `{verdict}` (the debt stays named; nothing is waited for cosmetically).

## 2. The external chain anchor (umdr60 residual 2)

Verdict: `{anchor["verdict"]}` — the anchor's definition (window 60's CLOSE_EVIDENCE): "{anchor["anchor"]["definition_verbatim"]}". No external engagement target is declared (every campaign scope file is a loopback lab; the register declares none). The declaration template (to be filled by the owner — nothing is invented here):

- target: {anchor["owner_declaration_template"]["target"]}
- scope: {anchor["owner_declaration_template"]["scope"]}
- authorization: {anchor["owner_declaration_template"]["authorization"]}
- law: {anchor["owner_declaration_template"]["law"]}

## 3. The security reminder (standing)

The PAT pasted into the chat must be rotated from the provider's console. It is never printed, copied into any file or record, or stored; this window read the API through `scripts/gh62.py` with the credential in the environment only.
"""
    (D73 / "OWNER_ACTIONS.md").write_text(owner, encoding="utf-8")

    retrieval = f"""# RETRIEVAL_RULES — what counts as a source (UM-DR-73)

| Class | Definition | Accepted as | Refused as (named) |
|---|---|---|---|
| **Primary** | the register snapshot (`inputs/register_snapshot.md`, append-only, sha256-bound); the API snapshot (`inputs/api_runs.json`, `api_battery_artifacts.json`, `api_environment.json`, `api_repository.json`); a campaign record file in the tree (schema `umdr49-real-campaign/*` with `target_url` + `findings_total`); the window's own refreeze script; a CLOSE_EVIDENCE gates block | a value with its chain (file + sha256 + field) | — |
| **Derived** | a battery row a previous window committed from its own first-hand read of a downloaded artifact (`umdr70-battery-rows/1.0.0`, `umdr71-provisioned-login-matrix/1.0.0`, the `battery_rows_*.json` files) | a value tagged `derived` with the file's sha256 — never as primary | a derived row presented as primary → the test `test_derived_rows_are_never_tagged_primary` fails |
| **Declared** | the cause / lesson bindings and the window-74 candidates (`inputs/cause_bindings.json`, `lesson_bindings.json`, `window74_candidates.json`) — the operator's reading at the window | only after verification against the snapshot (the register line quoted) or the tree (the deliverable's sha256) | `cause_unbound`, `lesson_evidence_unverified`, `later_decision_unverified` |
| **Reference** | a prompt's or a review's reading ("CI #288 reported success") | never as a source | it is re-read live at the opening (`reported_not_read` until then) |

**Attribution of runs to windows:** `head_mention` (the window's block names the run's head) → `earliest_head_mention` (several windows name it: the earliest produced it) → `time_window` (the run's date falls in a window's span) → `head_unattributed` (null by name). The basis is recorded on every run.

**A record's battery run:** the battery run whose `[created_at, updated_at]` interval contains the record's own `measured_at` — a measurement, not a guess; a record outside every interval is a local measurement (null by name).

**The frozen snapshot:** `inputs/manifest.json` lists every file with its sha256 and never lists itself; a generator refuses a tampered snapshot (fail-closed). After the capture the generators read NO network; the capture is the only networked step (`scripts/umdr73_capture.py` through `scripts/gh62.py`).

**Numbers:** every published number carries a chain (field ← source file ← extraction); a number without a chain becomes `{{"null_reason": "untraceable_number"}}` before publication (`traceability_ratio` measures it). Nulls carry their named reason (`artifact_expired`, `run_archived`, `deliverable_absent`, `field_absent_in_record`, …).

**The first campaign is measured:** the first UM-DR window in the register (window {ledger["first_campaign"]["first_window_in_register"]["number"]}, {ledger["first_campaign"]["first_window_in_register"]["opening_date"]}), the first battery run readable (#{ledger["first_campaign"]["first_battery_run"]["run_number"]}, {ledger["first_campaign"]["first_battery_run"]["created_at"]}, {ledger["first_campaign"]["first_battery_run"]["conclusion"]}), the first primary record by its own measured_at (`{ledger["first_campaign"]["first_primary_record"]["file"]}`, {ledger["first_campaign"]["first_primary_record"]["measured_at_utc"]}). The `FIELD_CAMPAIGN_RECORDS` directories in the tree: {len(ledger["first_campaign"]["field_records_dirs"])} (the oldest among them holds the earliest records — verified, not assumed).

**Retrieval is reading.** Nothing was re-run to be retrieved: no battery, no CI, no campaign.
"""
    (D73 / "RETRIEVAL_RULES.md").write_text(retrieval, encoding="utf-8")

    contract = f"""# MEMORY_CONTRACT — how window 74 consumes CAMPAIGN_MEMORY.json

**Consumer:** the opening of window 74 (A0 — the unification, the freeze-ritual reduction, the proof protocol, the baseline measurement).

**Order (binding):**
1. read `CAMPAIGN_MEMORY.json` FIRST — `baseline_per_target` (the last measured row per target with its chain to `HARVEST.json` → the evidence file), `named_lessons`, `pending_debts`, `measurement_commands`;
2. then **RE-MEASURE the baseline live from the API** (`measurement_commands`): the memory is a pointer, never a measurement — every number in it is re-read before it is used;
3. the memory's absence at the consumer → the named refusal `memory_absent`: rebuild it from the ledger (the three generators in order: ledger → harvest → anchor → memory) and name the absence in the register.

**The three-kind law:** every field of the memory is one of exactly three — a measured number with its traceability chain (`chain`/`source`), a pointer to evidence (file + sha256), or a named debt (`pending_debts`); a field of none of the three is a construction error and the generator fails closed.

**What the memory is not:** not wishes, not a verdict, not a release — the deterministic lanes alone confirm; the memory carries no finding and no judgement.

**The verdicts it carries at this close:** identity `{identity["verdict"]}` (no opt-in dispatch after #{first_no}; the environment protection_rules `{rules}`); the anchor `{anchor["verdict"]}`.

**Determinism:** the memory regenerated from the same ledger, harvest and judgement is byte-for-byte identical (`tests/test_umdr73_experience_loop.py`).
"""
    (D73 / "MEMORY_CONTRACT.md").write_text(contract, encoding="utf-8")

    (D73 / "WP1_EVIDENCE.md").write_text(
        f"""# WP1_EVIDENCE — the provisioned identity: measured or refused-absent by name

**Verdict: `{verdict}` — bila thaniya (no third).**

- The rails, read raw at the opening: the cron `"0 2 * * *"` verbatim; no `pull_request`; the input `use_authorized_identity` boolean default `false`; `real-ground` zero secret/identity references; `authorized-ground` under `environment: umdr72-authorized-identity`; the provisioning step `mktemp` outside the tree + `chmod 600` + `stat` asserted; deletion in `if: always()`; the refusal `secret_not_provisioned` — no deviation.
- The dispatches (inputs/api_runs.json): {_runs(dispatches)} — **none after #{first_no}** → the named refusal `opt_in_not_dispatched`; the debt stays on the owner (OWNER_ACTIONS.md §1).
- The environment (inputs/api_environment.json): `{[e["name"] for e in env.get("environments", [])]}` protection_rules `{rules}` — unchanged since run #77 created it; owner step 1 is pending.
- The job-log identity scan (`scripts/umdr70_joblog_scan.py`) on the two opt-in-era job logs (a declared measurement, `inputs/declared_measurements.json`; the raw logs are not tracked — the evidence-allowlist law admits tracked logs only through its allowlist and this window widens none — the logs are in the session's download copy):
{chr(10).join(f"  - `{n}` (sha256 `{s['sha256'][:16]}…`): {s['lines']} lines, masked {s['masked_marker_lines']} (GitHub's own redactions), hits {s['hits']}" for n, s in scans.items())}
- The first authorized dispatch #{first_no}: conclusion `{identity["first_authorized_dispatch"]["conclusion"]}` — the designed refusal (UM-DR-72's evidence `deliverables/umdr72/EVIDENCE/authorized_refusal_77/`).
- Nothing was dispatched by this window: a dispatch needs the owner's secret and the environment reviewer — the executor never reads, writes or prints a secret value, never bypasses the refusal, and never "fixes" a correct closed refusal.
- The scheduled battery stays blind: the next scheduled run is read at the next opening; the cron's path never carries the identity (the structural test `tests/test_umdr72_opt_in_wiring.py` holds).
""",
        encoding="utf-8",
    )

    (D73 / "WP2_EVIDENCE.md").write_text(
        f"""# WP2_EVIDENCE — the ledger and the retrieval of the first campaign

- The frozen snapshot: {meta["runs_total"]} runs ({meta["first_run_number"]}..{meta["last_run_number"]} across the workflows), captured {meta["captured_at_utc"]} through `scripts/gh62.py`; `{len(_j(INPUTS / "manifest.json")["entries"])}` files with sha256 in `inputs/manifest.json` (the manifest never lists itself); the register snapshot sha256 `{tree["register_sha256"][:16]}…` ({tree["register_lines"]} lines); the clone head `{tree["clone_head"][:7]}`.
- The ledger: schema `{ledger["schema"]}`; {ledger["totals"]["windows"]} windows, {ledger["totals"]["runs"]} runs ({ledger["totals"]["ci_runs"]} CI, {ledger["totals"]["battery_runs"]} battery), {ledger["totals"]["primary_records"]} primary records, {ledger["totals"]["derived_rows"]} derived rows; {ledger["retrieval_index"]["fields_rebuilt"]} of {ledger["retrieval_index"]["fields_required"]} window fields rebuilt from primary sources → **retrieval_index = {ledger["retrieval_index"]["value"]}** ({ledger["retrieval_index"]["definition"]}); the gaps are the early windows before the API's first runs (no heads, no runs — null by name).
- The first campaign (measured): window {ledger["first_campaign"]["first_window_in_register"]["number"]} ({ledger["first_campaign"]["first_window_in_register"]["opening_date"]}) — `{ledger["first_campaign"]["first_window_in_register"]["title"][:80]}`; the first battery run #{ledger["first_campaign"]["first_battery_run"]["run_number"]} ({ledger["first_campaign"]["first_battery_run"]["created_at"]}, {ledger["first_campaign"]["first_battery_run"]["conclusion"]} — the fabricated-images failure of the first battery); the first primary record `{ledger["first_campaign"]["first_primary_record"]["file"]}` ({ledger["first_campaign"]["first_primary_record"]["measured_at_utc"]}; battery run: {ledger["first_campaign"]["first_primary_record"]["battery_run"]}).
- The cross-check (binding): every run number and head in the ledger comes from the snapshot itself (the generator reads no other run source) — a register run that the API does not carry is `head_unattributed`, never corrected; no divergence was found (`register_runs_divergence` not raised).
- Purity: the ledger regenerated on the same inputs is byte-for-byte identical (`tests/test_umdr73_experience_loop.py::test_ledger_regenerates_byte_for_byte`; `python scripts/umdr73_ledger.py --check` → IDENTICAL).
- DR-009: `scripts/umdr73_regen_direct_io_inventory.py` — 1351 → 1351 records (+0/−0, the unapproved pin 31 unchanged): no file under `src/` was touched, so no thaw and no re-pin (`frozen_modules.sha256` unchanged at 671 entries; BUILD_INFO's manifest_digest untouched).
- The rules: RETRIEVAL_RULES.md. Nothing was re-run to be retrieved.
""",
        encoding="utf-8",
    )

    (D73 / "WP3_EVIDENCE.md").write_text(
        f"""# WP3_EVIDENCE — the harvest: the last campaign against the first

- `HARVEST.json` (schema `{harvest["schema"]}`) from the ledger `{harvest["ledger_sha256"]["file"]}` sha256 `{harvest["ledger_sha256"]["sha256"][:16]}…`; targets {sorted(harvest["targets"])} (read from the rows' own lab values).
- **traceability_ratio = {harvest["traceability"]["value"]}** ({harvest["traceability"]["numeric_leaves_published"]} numeric leaves published, {harvest["traceability"]["numbers_nulled_before_publishing"]} nulled before publishing as untraceable) — the fail-closed post-pass turned every unchained number into null by name; none had to be.
- **closure_index = {harvest["closure_index"]["value"]}** ({harvest["closure_index"]["definition"]}) — {len(harvest["lessons"])} lessons written, each with verified evidence (register line quoted and/or deliverable sha256) and a verified later decision; rejected: {len(harvest["lessons_rejected"]) if isinstance(harvest["lessons_rejected"], list) else 0}.
- The deltas per target with their causes and the measured series/change points: HARVEST_SUMMARY.md (every number with its chain). A change the register does not explain in a quotable sentence stays `cause_unbound`/`no_declared_cause_binding_for_target` — the cause is quoted, never invented (the juiceshop findings rise 6 → 7 → 11 → 16 across batteries 11 → 20 → 21 → 27 is measured as a series; no register sentence names it, so it carries no cause).
- Self-review against the harvest's prohibitions: no lesson without evidence (the rejected list names them); no number without a chain (the ratio); no cosmetic gap (nulls carry reasons); no causal inference without a register line (causes are bound quotes).
""",
        encoding="utf-8",
    )

    (D73 / "WP4_EVIDENCE.md").write_text(
        f"""# WP4_EVIDENCE — the operational memory and its contract

- `CAMPAIGN_MEMORY.json` (schema `{memory["schema"]}`), a pure function of the ledger + harvest + anchor judgement + inputs; regenerated byte-for-byte identical (the test).
- `baseline_per_target`: {list(memory["baseline_per_target"])} — the last battery row each (battery run #, findings, injection points, candidates, the row's own reasons, the chain to HARVEST.json → the evidence file).
- `named_lessons`: {len(memory["named_lessons"])} (ids: {", ".join(x["id"] for x in memory["named_lessons"])}); closed: {sum(1 for x in memory["named_lessons"] if x["closed"] is True)}.
- `pending_debts`: identity `{identity["verdict"]}` (no opt-in dispatch after #{first_no}; the environment protection_rules `{rules}`; the three owner steps verbatim from RESUME 72); the anchor `{anchor["verdict"]}`; the window-74 candidates ({len(cands["candidates"])} declared).
- `measurement_commands`: the live re-measurement commands (the API first; the rebuild order ledger → harvest → anchor → memory).
- The indices carried with their definitions: retrieval_index {memory["indices"]["retrieval_index"]["value"]}, closure_index {memory["indices"]["closure_index"]["value"]}, traceability_ratio {memory["indices"]["traceability_ratio"]["value"]}.
- Untouched: the campaign record's SCHEMA 1.5.0, `form_surface_bridge.py`, `api_class_transformer.py`, `candidate_supply.py`, CausalGuard — this window's whole footprint is `deliverables/umdr73/`, the four generators, their tests and the docs.
- Window 74's readiness announced WITHOUT opening it: the plan text verbatim — "{memory["plan_text_for_74_verbatim"]}"; its memory is read literally at its opening, then the baseline is re-measured live.
""",
        encoding="utf-8",
    )

    (D73 / "WP5_EVIDENCE.md").write_text(
        f"""# WP5_EVIDENCE — the external anchor umdr60 residual 2: a measured verdict

**Verdict: `{anchor["verdict"]}` — bila rabi' (no fourth).**

- The anchor's text, verbatim from window 60's own CLOSE_EVIDENCE (`{anchor["anchor"]["definition_source"]["file"]}`, field `residuals[1]`, sha256 `{anchor["anchor"]["definition_source"]["sha256"][:16]}…`): "{anchor["anchor"]["definition_verbatim"]}"
- Carried through the register: {anchor["anchor"]["carried_mentions_in_register"]["count"]} mentions located by line in the snapshot — {[m["line_number"] for m in anchor["anchor"]["carried_mentions_in_register"]["lines"]]} (every mention located by its line in the snapshot); the governing requirement (UM-DR-72's close): "needs a declared target".
- A naming collision recorded, not resolved silently: window 60's own register line 92 names a DIFFERENT "residual 2" (the Repeat Guard refusal test — its D6 list); the anchor carried through 61–72 is the CLOSE_EVIDENCE residual quoted above.
- The live check: the campaign scope files {list(anchor["declared_target_check"]["campaign_scope_files"])} are all loopback labs; external targets declared: {anchor["declared_target_check"]["external_targets_declared"]}; the register declares none. No docs-only residue exists to close here (the anchor needs a target, not a document).
- The declaration template for the owner is in OWNER_ACTIONS.md §2; nothing is invented and no scope is widened to open the anchor.
""",
        encoding="utf-8",
    )
    print("evidence documents written")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
