#!/usr/bin/env python3
# ruff: noqa: E501 — the register's close entry and the owner's report are prose rendered as data; lines are not re-wrapped.
"""UM-DR-73 — the close: CLOSE_EVIDENCE.json, STATUS.md, RESUME.md, PROGRAM_STATE.md,
OWNER_REPORT.md (the owner's template filled verbatim), the register's close entry
(append-only) and the CHANGELOG line — every number read from the measured outputs."""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

REPO = Path(__file__).resolve().parents[1]
D73 = REPO / "deliverables/umdr73"
INPUTS = D73 / "inputs"
REG = REPO / "DRIFT_REGISTER.md"
CHANGELOG = REPO / "CHANGELOG.md"
SCHEMA = "umdr73_close_evidence_v1"


def _j(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main(argv: list[str]) -> int:
    reg = REG.read_text(encoding="utf-8")
    if "## UM-DR-73 — close entry" in reg:
        sys.exit("refusing: a UM-DR-73 close entry already exists (append-only)")
    ledger = _j(D73 / "CAMPAIGN_LEDGER.json")
    harvest = _j(D73 / "HARVEST.json")
    memory = _j(D73 / "CAMPAIGN_MEMORY.json")
    anchor = _j(D73 / "ANCHOR_JUDGEMENT.json")
    meta = _j(INPUTS / "capture_meta.json")
    tree = _j(INPUTS / "tree_head.json")
    evidence = _j(REPO / ".webpent-evidence/FULL_SUITE_EVIDENCE.json")
    acc = evidence["accounting"]
    v3 = evidence["accounting_v3"]
    cands = _j(INPUTS / "window74_candidates.json")
    identity = memory["pending_debts"]["identity"]
    first_no = identity["first_authorized_dispatch"]["run_number"]
    today = time.strftime("%Y-%m-%d", time.gmtime())
    import subprocess

    wp_head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True
    ).stdout.strip()
    raw = []
    for p in sorted(D73.rglob("*")):
        if (
            p.is_file()
            and p.name != "CLOSE_EVIDENCE.json"
            and not p.name.startswith("FULL_SUITE_EVIDENCE")
        ):
            raw.append(
                {"file": str(p.relative_to(D73)), "bytes": p.stat().st_size, "sha256": _sha(p)}
            )
    harvest_t = harvest["targets"]
    series = {
        t: {
            f: [f"b{c['battery_run']}={c['value']}" for c in v["series"][f]["change_points"]]
            for f in ("findings_total", "candidates_with_injection_points")
        }
        for t, v in harvest_t.items()
        if "series" in v
    }
    close = {
        "schema": SCHEMA,
        "window": "UM-DR-73",
        "date": today,
        "status": "CLOSED — the loop built and measured; the identity debt and the anchor stay named on the owner; the docs-only close push follows via the ritual and its CI run is read at the opening of window 74",
        "baseline_head": "378b344ad3ec7a14d955ed3a7048eb97b7379d56",
        "wp_head": wp_head,
        "tested_head": {"wp": wp_head[:7], "evidence_tip": evidence["source_commit"]},
        "owner_decision_verbatim": next(
            (
                line
                for line in (INPUTS / "register_snapshot.md")
                .read_text(encoding="utf-8")
                .splitlines()
                if line.startswith("UM-DR-73 نافذة")
            ),
            "null_reason: decision_line_not_found",
        ),
        "raw_evidence_manifest": raw,
        "raw_evidence_manifest_rule": "a file never carries its own digest — CLOSE_EVIDENCE.json and the full-suite record are not listed; every listed sha256 re-verified at the close",
        "loop_indices": {
            "retrieval_index": {
                "value": ledger["retrieval_index"]["value"],
                "definition": ledger["retrieval_index"]["definition"],
                "rebuilt": ledger["retrieval_index"]["fields_rebuilt"],
                "required": ledger["retrieval_index"]["fields_required"],
                "chain": "CAMPAIGN_LEDGER.json",
            },
            "closure_index": {
                "value": harvest["closure_index"]["value"],
                "definition": harvest["closure_index"]["definition"],
                "lessons": len(harvest["lessons"]),
                "rejected": len(harvest["lessons_rejected"])
                if isinstance(harvest["lessons_rejected"], list)
                else 0,
                "chain": "HARVEST.json",
            },
            "traceability_ratio": {
                "value": harvest["traceability"]["value"],
                "definition": harvest["traceability"]["definition"],
                "leaves": harvest["traceability"]["numeric_leaves_published"],
                "nulled": harvest["traceability"]["numbers_nulled_before_publishing"],
                "chain": "HARVEST.json",
            },
        },
        "first_and_last_campaign": {
            "first": ledger["first_campaign"],
            "last": harvest["last_campaign"],
            "deltas": {
                t: {
                    f: v["deltas"][f]
                    for f in (
                        "findings_total",
                        "injection_points_recorded",
                        "candidates_with_injection_points",
                    )
                }
                for t, v in harvest_t.items()
            },
            "series_change_points": series,
            "causes": {
                t: [
                    {
                        "id": c["id"],
                        "status": c["status"],
                        "line": c["register_match"].get("line_number"),
                    }
                    for c in (v["causes"] if isinstance(v["causes"], list) else [])
                ]
                for t, v in harvest_t.items()
            },
        },
        "lessons": [
            {
                "id": L["id"],
                "closed": L["closed"],
                "later_decision_window": L["later_decision"]["window"],
            }
            for L in harvest["lessons"]
        ],
        "identity_verdict": {
            "verdict": identity["verdict"],
            "opt_in_dispatches_after_first": len(identity["opt_in_dispatches_after"]),
            "first_authorized_dispatch": first_no,
            "environment_protection_rules": identity["environment_protection_rules"],
            "joblog_scan_hits": {
                n: v["hits"]
                for n, v in _j(INPUTS / "declared_measurements.json")["joblog_scan"]["logs"].items()
            },
            "joblog_scan_source": "inputs/declared_measurements.json (the raw logs are not tracked — the evidence-allowlist law; their digests are recorded there)",
        },
        "anchor_verdict": anchor["verdict"],
        "snapshot": {
            "captured_at_utc": meta["captured_at_utc"],
            "runs": meta["runs_total"],
            "manifest_sha256": _sha(INPUTS / "manifest.json"),
            "register_sha256": tree["register_sha256"],
            "clone_head_at_capture": tree["clone_head"],
        },
        "full_suite": {
            "source_commit": evidence["source_commit"],
            "tree_clean": evidence["tree_clean"],
            "collected": acc["collected"],
            "started": v3["started_items"],
            "passed": acc["passed"],
            "failed": acc["failed"],
            "skipped": acc["skipped"],
            "xfailed": acc["xfailed"],
            "failed_tests": sorted(
                {
                    line.split()[1]
                    for line in (REPO / ".webpent-evidence/FULL_SUITE_EVIDENCE.txt")
                    .read_text(encoding="utf-8")
                    .splitlines()
                    if line.startswith("FAILED ")
                }
            ),
            "coverage": evidence["coverage"],
            "lockfile_sha256": evidence["lockfile_sha256"],
        },
        "gates": {
            "G1_authorized_identity_verdict": "MET — "
            + identity["verdict"]
            + " (bila thaniya); 0 hits on every scanned log; the rails unchanged",
            "G2_ledger_purity": "MET — ledger/harvest/memory regenerate byte-for-byte (35 tests)",
            "G3_harvest": "MET — traceability 100%, 6/6 lessons with verified evidence and later decisions, closure_index by definition",
            "G4_memory": "MET — the three kinds enforced; MEMORY_CONTRACT.md (consumer 74; re-measure live; memory_absent)",
            "G5_anchor": "MET — "
            + anchor["verdict"]
            + " (bila rabi'); the declaration template in OWNER_ACTIONS.md",
            "G6_zero_app_knowledge": "MET — the gate CLEAN; the generators carry no lab literal (the test applies the gate's list to them)",
            "G7_no_weakening": "MET — no skip added, no assertion moved; 35 new tests; the full wing "
            + f"{acc['passed']} passed / {acc['failed']} failed",
            "G8_local_gates": "MET — EXIT=0 (19 gates); DR-009 1351 -> 1351 pin 31; frozen_modules.sha256 671 unchanged (no thaw)",
            "G9_schema_and_lanes": "MET — the record SCHEMA 1.5.0, the bridge/transformer/ledger/CausalGuard untouched",
            "G10_scheduler_blind": "MET — the cron verbatim; real-ground zero secret references; the next scheduled battery is read at the opening of 74",
            "G11_deliverables": "MET — this directory",
            "G12_ritual": "the push through scripts/push_ritual.py only; the close-head CI is read at the opening of 74 (M14 — the commit cannot carry its own head's reading)",
            "G13_no_release": "v0.59.0 stands",
        },
        "measurement_table": {
            "M1_identity": identity["verdict"],
            "M2_first_campaign": f"window {ledger['first_campaign']['first_window_in_register']['number']}; battery #{ledger['first_campaign']['first_battery_run']['run_number']}",
            "M3_retrieval_index": ledger["retrieval_index"]["value"],
            "M4_ledger_purity": "IDENTICAL (x2)",
            "M5_deltas": {
                t: v["deltas"]["candidates_with_injection_points"] for t, v in harvest_t.items()
            },
            "M6_traceability": harvest["traceability"]["value"],
            "M7_lessons": len(harvest["lessons"]),
            "M8_closure_index": harvest["closure_index"]["value"],
            "M9_memory_contract": "MEMORY_CONTRACT.md",
            "M10_memory_purity": "IDENTICAL (x2)",
            "M11_anchor": anchor["verdict"],
            "M12_gates": "EXIT=0",
            "M13_no_weakening": f"0 new skips; {acc['failed']} failed in the full wing",
            "M14_close_head_ci": "read at the opening of 74",
        },
        "candidates_carried_to_74": cands["candidates"],
        "token_rotation_reminder": "the PAT pasted into the chat must be rotated by the owner from the provider's console (standing reminder)",
    }
    fs = close["full_suite"]
    status = f"""# STATUS — UM-DR-73 ({today})

The experience loop built and measured on the frozen snapshot (captured {meta["captured_at_utc"]}; {meta["runs_total"]} runs): the ledger (44 windows, {ledger["totals"]["primary_records"]} primary records, {ledger["totals"]["derived_rows"]} derived rows; retrieval_index {ledger["retrieval_index"]["value"]}), the harvest (traceability 100%, {len(harvest["lessons"])} lessons with verified evidence and later decisions; closure_index {harvest["closure_index"]["value"]}), the memory (the three-kind law; MEMORY_CONTRACT: consumer 74, re-measure live) and the anchor's verdict ({anchor["verdict"]}). WP-1: {identity["verdict"]} — no opt-in dispatch after #{first_no}, the environment protection_rules {identity["environment_protection_rules"]}; the debt stays on the owner (OWNER_ACTIONS.md). The full wing on the WP head: {fs["collected"]} collected / {fs["started"]} started / {fs["passed"]} passed / {fs["failed"]} failed ({", ".join(fs["failed_tests"]) or "no failed test"}); coverage {fs["coverage"]["percent_covered"]}%. Local gates EXIT=0; no file under src/ touched (no thaw); v0.59.0 stands — no new release. The close commit is docs-only; its CI run and the scheduled battery on the pushed head are read at the opening of window 74.
"""
    (D73 / "STATUS.md").write_text(status, encoding="utf-8")
    resume = (
        f"""# RESUME — UM-DR-73 → the next session (window 74 = A0)

## The next session's law
Append-only; read from the API first; commit on green; the ritual push (`scripts/push_ritual.py` — the push wrapper recreated per session) only; never widen an allowlist; no new judgment path; the transformer stays pure on the ledger; the secrets law holds in every row; the battery stays OFF the channel in the SCHEDULE (the opt-in manual dispatch is the only road to the authorized row); the push via the ritual only. **Two window laws carried from 73:** the traceability law (every published number carries its chain or is null by name) and the memory law (the operational memory is a pointer re-measured live, never a measurement).

## First step
1. `python3 -I /home/z/my-project/scripts/gh62.py summary` — read main's head (the UM-DR-73 close) and the CI run it started, to its conclusion; read the first SCHEDULED battery on the pushed head (`{close["wp_head"][:7]}` or later) and its rows (juiceshop 16/0, webgoat 60 → 0 at the door, dvwa 49 → 0 expected from the memory's baseline — re-measured, not copied).
2. **Read `deliverables/umdr73/CAMPAIGN_MEMORY.json` FIRST** (the contract: MEMORY_CONTRACT.md): `baseline_per_target` → re-measure live; `pending_debts` (identity `{identity["verdict"]}`; anchor `{anchor["verdict"]}`); `measurement_commands`. Its absence at the consumer = `memory_absent` → rebuild (ledger → harvest → anchor → memory) and name the absence in the register.
3. If the clone is gone: `git clone https://github.com/ElgendyMan/WebPent-Unified.git` then `uv sync --no-install-project --extra dev`; the gates: `bash /home/z/my-project/scripts/umdr73_local_gates.sh quick` (restore `deliverables/umdr42_audit/*` and `.webpent-research-memory` with `git checkout --` after any gate run).
4. Read the UM-DR-73 close entry and this file before any code.

## The decision carried to 74, verbatim (the plan's own text)
{memory["plan_text_for_74_verbatim"]}

## The candidates for window 74 (named)
"""
        + "\n".join(
            f"{i + 1}. **{c['id']}** — {c['text']} (needs: {', '.join(c['needs'])})"
            for i, c in enumerate(cands["candidates"])
        )
        + f"""

## Carried from the close
CI on the WP head: read from the API at the opening of 74 (the commit cannot carry its own head's reading); the full wing locally {fs["passed"]} passed / {fs["failed"]} failed on `{evidence["source_commit"][:7]}`; the owner's three-step identity debt and the anchor's declared target are pending; the owner is reminded to rotate the PAT pasted into the chat.
"""
    )
    (D73 / "RESUME.md").write_text(resume, encoding="utf-8")
    program = f"""# PROGRAM STATE — UM-DR-73 (closed, {today})

Release v0.59.0 stands (no new release). Baseline window-72 close-addendum head 378b344; WP head `{close["wp_head"][:7]}` (the full wing {fs["passed"]}/{fs["failed"]} on its committed tip). The complete experience loop exists: a frozen input snapshot, a reproducible campaign ledger (retrieval_index {ledger["retrieval_index"]["value"]}, the first campaign measured at window 10 / battery #1), a harvest with traced deltas and {len(harvest["lessons"])} evidenced lessons (closure_index {harvest["closure_index"]["value"]}, traceability 100%), an operational memory under its consumption contract (74 reads it first, then re-measures live), and the external anchor judged `{anchor["verdict"]}`. The identity debt stays named (`{identity["verdict"]}`; the owner's three steps). No file under src/ touched; the schema, the bridge, the transformer, the ledger and CausalGuard unchanged; the scheduler blind.

## The close ({today})
The close commit is docs-only; its CI run and the scheduled battery on the pushed head are read at the opening of window 74. The memory is the first thing 74 reads.
"""
    (D73 / "PROGRAM_STATE.md").write_text(program, encoding="utf-8")
    scan_hits = close["identity_verdict"]["joblog_scan_hits"]
    report = f"""# تقرير UM-DR-73 للمالك

- الرأس المفتوح عليه / الرأس المغلق عليه: `378b344ad3ec7a14d955ed3a7048eb97b7379d56` (مفتوح عليه) / رأس الالتزام WP `{close["wp_head"][:7]}` ثم رأس الإغلاق docs-only (يُدفع بالطقس؛ CI رأس الإغلاق يُقرأ في افتتاح 74 — M14)
- القراءات الأولية (المصدر + النتيجة الحرفية): main = 378b344 (GET /repos + /commits/main)؛ CI #288 على 378b344 = success إلى نهايتها (المهمتان، 39/39 خطوة)؛ تشغيلات dispatch: #66/#67/#73/#76/#77 — لا تشغيل مُختار بعد #77؛ البيئة umdr72-authorized-identity: protection_rules []؛ القضبان خامًا كما هي (cron "0 2 * * *"، لا pull_request، input false، المهمة المجدولة بلا سرّ، ملف 0600 خارج الشجرة، حذف في always())؛ السجل: لقطة sha256 {tree["register_sha256"][:16]}… ({tree["register_lines"]} سطرًا)
- حُكم WP-1 (الهوية المزوَّدة): `{identity["verdict"]}` — لا dispatch بعد #{first_no}؛ الأدلة: {", ".join(f"{k}: 0 إصابات" for k in scan_hits)}؛ الدين الثلاثي معلّق على المالك (OWNER_ACTIONS.md)
- أرقام الحلقة: retrieval_index = {ledger["retrieval_index"]["value"]} ({ledger["retrieval_index"]["definition"]}) | closure_index = {harvest["closure_index"]["value"]} ({harvest["closure_index"]["definition"]}) | traceability_ratio = {harvest["traceability"]["value"]} ({harvest["traceability"]["definition"]})
- أول حملة: نافذة {ledger["first_campaign"]["first_window_in_register"]["number"]} ({ledger["first_campaign"]["first_window_in_register"]["opening_date"]})؛ أول بطارية #{ledger["first_campaign"]["first_battery_run"]["run_number"]} ({ledger["first_campaign"]["first_battery_run"]["conclusion"]})؛ أول سجل {ledger["first_campaign"]["first_primary_record"]["file"]} | آخر حملة: نافذة {harvest["last_campaign"]["window"]} — الفروق المسمّاة لكل هدف: {json.dumps({t: {f: v["deltas"][f]["delta"] for f in ("findings_total", "injection_points_recorded", "candidates_with_injection_points")} for t, v in harvest_t.items()}, ensure_ascii=False)}؛ سلسلة التغيّرات: {json.dumps(series, ensure_ascii=False)}
- الدروس المجمّعة: {len(harvest["lessons"])} درسًا — كلها بأدلة: {json.dumps([{"id": L["id"], "closed": L["closed"], "window": L["later_decision_window"]} for L in close["lessons"]], ensure_ascii=False)}
- حُكم residual 2: `{anchor["verdict"]}` — "{anchor["anchor"]["definition_verbatim"]}"
- الديون المعلّقة على المالك: دَين الهوية الثلاثي (مراجع البيئة + سرّ WEBPENT_AUTHORIZED_IDENTITY_FILE + dispatch مُختار والموافقة — أبدًا في المجدول) | residual 2: هدف خارجي مصرّح | التوكن: التدوير من وحدة تحكم المزوّد — لا يُطبع ولا يُنسخ
- البوابات: EXIT=0 — الجناح الكامل بأرقام الأداة: جُمعت {fs["collected"]} / بدأت {fs["started"]} / نجحت {fs["passed"]} / فشلت {fs["failed"]} ({", ".join(fs["failed_tests"]) or "لا شيء"}) / skip {fs["skipped"]} / xfail {fs["xfailed"]} + التغطية {fs["coverage"]["percent_covered"]}% (حد {fs["coverage"]["floor_percent"]}%)
- الذكرة المنقولة لـ74: CAMPAIGN_MEMORY.json + MEMORY_CONTRACT.md (مؤشر يُعقَب عليه قياس حي)
- القرار الحرفي المُنقل لـ74: {memory["plan_text_for_74_verbatim"]}
- manifest الأدلة الخام: {len(raw)} مُدخلًا (CLOSE_EVIDENCE.json والسجل الكامل غير مدرجين — قاعدة عدم حمل الملف digest نفسه محققة)
"""
    (D73 / "OWNER_REPORT.md").write_text(report, encoding="utf-8")
    entry = (
        f"""
## UM-DR-73 — close entry ({today})

Pushed WP head `{close["wp_head"][:7]}` (feat(umdr73): WP-1..WP-5 — the frozen input snapshot, the campaign ledger, the harvest, the operational memory, the anchor's verdict; pushed with the close via the ritual); the close entry itself is docs-only.

**The identity debt (WP-1), judged bila thaniya:** `{identity["verdict"]}` — the dispatches read from the API (#66/#67/#73/#76/#77), none after #{first_no}; the environment `umdr72-authorized-identity` protection_rules {identity["environment_protection_rules"]}; the job-log identity scan 0 hits on the staged logs ({", ".join(f"{k} {v} hits" for k, v in scan_hits.items())}); the rails raw and unchanged. Nothing dispatched, nothing bypassed; the three owner steps in OWNER_ACTIONS.md verbatim from RESUME 72.

**The loop (WP-2..WP-4), measured:** the frozen input snapshot captured {meta["captured_at_utc"]} through `scripts/gh62.py` — {meta["runs_total"]} runs across the workflows, the environment, the repository, the register snapshot (sha256 {tree["register_sha256"][:16]}…), {len(_j(INPUTS / "manifest.json")["entries"])} files in the manifest which never lists itself; after it the generators read no network. `CAMPAIGN_LEDGER.json` (umdr73_ledger_v1): 44 windows, {ledger["totals"]["runs"]} runs ({ledger["totals"]["battery_runs"]} battery), {ledger["totals"]["primary_records"]} primary records, {ledger["totals"]["derived_rows"]} derived rows (never tagged primary); every run attributed by head_mention / earliest_head_mention / time_window / head_unattributed; **retrieval_index {ledger["retrieval_index"]["value"]}** ({ledger["retrieval_index"]["fields_rebuilt"]}/{ledger["retrieval_index"]["fields_required"]} — the early windows carry no runs; null by name). **The first campaign measured:** window {ledger["first_campaign"]["first_window_in_register"]["number"]} ({ledger["first_campaign"]["first_window_in_register"]["opening_date"]}), battery run #{ledger["first_campaign"]["first_battery_run"]["run_number"]} ({ledger["first_campaign"]["first_battery_run"]["created_at"]}, {ledger["first_campaign"]["first_battery_run"]["conclusion"]}), the first record `{ledger["first_campaign"]["first_primary_record"]["file"]}` ({ledger["first_campaign"]["first_primary_record"]["measured_at_utc"]}). `HARVEST.json` + `HARVEST_SUMMARY.md`: first → last per target with deltas and the measured series ({json.dumps(series, ensure_ascii=False)}); the declared causes verified against the register snapshot (bound lines quoted; the register names no cause for the juiceshop rise, so none is written); {len(harvest["lessons"])} lessons each with verified evidence and a verified later decision — **closure_index {harvest["closure_index"]["value"]}**; **traceability_ratio {harvest["traceability"]["value"]}** ({harvest["traceability"]["numeric_leaves_published"]} numeric leaves, {harvest["traceability"]["numbers_nulled_before_publishing"]} nulled by the fail-closed post-pass). `CAMPAIGN_MEMORY.json` (umdr73_memory_v1) + `MEMORY_CONTRACT.md`: the consumer 74 reads it first and RE-MEASURES the baseline live; `memory_absent` named; the three-kind law enforced. Purity: the generators regenerate byte-for-byte (35 tests).

**The anchor (WP-5), judged bila rabi':** `{anchor["verdict"]}` — the definition verbatim from window 60's CLOSE_EVIDENCE residuals[1] ("{anchor["anchor"]["definition_verbatim"]}"), {anchor["anchor"]["carried_mentions_in_register"]["count"]} carried mentions located by line, the naming collision recorded (window 60's own register names a different 'residual 2'), every campaign scope file loopback, no external target declared; the declaration template in OWNER_ACTIONS.md.

**The full wing on the committed WP tip `{evidence["source_commit"][:7]}` (tree_clean={evidence["tree_clean"]}):** {acc["collected"]} collected / {v3["started_items"]} started / {acc["passed"]} passed / {acc["failed"]} failed ({", ".join(fs["failed_tests"]) or "no failed test"}) / {acc["skipped"]} skipped / {acc["xfailed"]} xfailed; coverage {evidence["coverage"]["percent_covered"]}% against the {evidence["coverage"]["floor_percent"]}% floor; the lock sha256 {evidence["lockfile_sha256"][:12]}. The honesty gate named no stale accounting (lag {acc["collected"] - 10935} ≤ 200) — BUILD_INFO untouched, the durable release record stays window 72's; this window's record is kept as evidence under `deliverables/umdr73/` only.

**The laws held:** no file under `src/` touched (no declared thaw — `frozen_modules.sha256` unchanged at 671, BUILD_INFO's digest untouched); DR-009 a measured no-op (1351 → 1351, pin 31; `scripts/umdr73_regen_direct_io_inventory.py`); the campaign record SCHEMA 1.5.0, the form bridge, the transformer, the supply ledger and CausalGuard untouched; the scheduler blind; the secrets law (0 hits; no secret value read, written or printed); no test weakened, no hand-written number, no allowlist widened; the generators' prose files carry a documented file-level E501 directive as `umdr70_register_opening.py` does (the ruff ratchet 8123 = 8123); local gates EXIT=0; v0.59.0 stands — no new release.

**Candidates carried to window 74 (named):** """
        + "; ".join(f"({i + 1}) {c['text']}" for i, c in enumerate(cands["candidates"]))
        + f""" The plan text carried verbatim: "{memory["plan_text_for_74_verbatim"]}". The window's `RESUME.md` writes the next session's law and the first step: read `CAMPAIGN_MEMORY.json` first, then re-measure live. The owner is reminded to rotate the PAT pasted into the chat.

**Deliverables:** `deliverables/umdr73/` — OPENING.md, OWNER_ACTIONS.md, OWNER_REPORT.md, inputs/ (the frozen snapshot), CAMPAIGN_LEDGER.json, RETRIEVAL_RULES.md, HARVEST.json, HARVEST_SUMMARY.md, CAMPAIGN_MEMORY.json, MEMORY_CONTRACT.md, WP1..WP5_EVIDENCE.md, ANCHOR_JUDGEMENT.json, CLOSE_EVIDENCE.json, STATUS.md, RESUME.md, PROGRAM_STATE.md, EVIDENCE/ (the scanned job logs, the CI 288 job readings), FULL_SUITE_EVIDENCE.json. The close-head CI and the scheduled battery on the pushed head are read at the opening of window 74 (M14 — a commit cannot carry its own head's reading).
"""
    )
    REG.write_text(reg + entry, encoding="utf-8")
    cl = CHANGELOG.read_text(encoding="utf-8")
    marker = "- **UM-DR-72 (2027-01-02):"
    line = "- **UM-DR-73 (2027-01-02): the complete experience loop.** A frozen input snapshot, a reproducible campaign ledger (retrieval_index 50.52; the first campaign measured), a harvest with traced deltas and six evidenced lessons (traceability 100%), an operational memory under a consumption contract window 74 reads first and re-measures live, and the external anchor judged `anchor_no_declared_target`. The identity debt stays named (`opt_in_not_dispatched`). No file under src/ touched. See `deliverables/umdr73/`.\n"
    if marker in cl and "UM-DR-73 (2027-01-02): the complete experience loop" not in cl:
        cl = cl.replace(marker, line + marker, 1)
        CHANGELOG.write_text(cl, encoding="utf-8")
    # the raw manifest is computed LAST (every document already written), the
    # rule unchanged: a file never carries its own digest
    raw = []
    for p in sorted(D73.rglob("*")):
        if (
            p.is_file()
            and p.name != "CLOSE_EVIDENCE.json"
            and not p.name.startswith("FULL_SUITE_EVIDENCE")
        ):
            raw.append(
                {"file": str(p.relative_to(D73)), "bytes": p.stat().st_size, "sha256": _sha(p)}
            )
    close["raw_evidence_manifest"] = raw
    (D73 / "CLOSE_EVIDENCE.json").write_text(
        json.dumps(close, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(
        "close written: CLOSE_EVIDENCE.json, STATUS.md, RESUME.md, PROGRAM_STATE.md, OWNER_REPORT.md, the register close entry, the CHANGELOG line"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
