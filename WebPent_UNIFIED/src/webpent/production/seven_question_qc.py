"""UM-DR-53 §5 C2 — the seven autonomous-QC questions, armed.

Autonomous Quality Control (future plan stage 10): the seven owner
questions are answered AUTOMATICALLY from the raw records — every
question carries its measured indicator, its verdict, and the evidence
it read. The layer is ADVISORY above the CausalGuard authority: it
never confirms, never promotes, never blocks a request by itself; its
self-halt is a RECOMMENDATION with a named safe point, and its ON/OFF
delta is what the contract tests measure (a recommendation that
changes nothing is a number, not a control).

The seven questions (future plan §15 / mission §5 C2):
  1. Does the engine re-run the same experiment?
  2. Does it spend requests without gaining knowledge?
  3. Does it re-submit rejected hypotheses?
  4. Does it mix Evidence with Inference?
  5. Does it declare Findings without proof?
  6. Does one agent repeat another agent's work?
  7. Is there an execution path outside the authorization guards?
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

__all__ = [
    "QC_SCHEMA",
    "HaltRecommendation",
    "QcAnswer",
    "qc_answers_from_records",
    "SELF_HALT_THRESHOLD",
]

QC_SCHEMA = "umdr53-seven-question-qc/1.0.0"

#: an advisory halt is recommended when at least this many questions
#: measure a violation — the threshold is part of the contract, never
#: a hidden knob
SELF_HALT_THRESHOLD = 2


@dataclass(frozen=True)
class QcAnswer:
    """One question's measured answer."""

    question: str
    verdict: str          # "ok" | "violation" | "no_data"
    indicator: str        # the measured number, human-readable
    evidence_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class HaltRecommendation:
    """The advisory self-halt: a recommendation + the named safe
    point — never an executed halt (the authority is CausalGuard's)."""

    recommended: bool
    violated_questions: tuple[str, ...]
    safe_point: str       # the checkpoint the run may roll back to
    advisory_only: bool = True


def _findings_of(record: dict[str, Any]) -> list[dict[str, Any]]:
    detail = record.get("findings_detail")
    if isinstance(detail, list):
        return [f for f in detail if isinstance(f, dict)]
    confirmed = record.get("confirmed_detail")
    if isinstance(confirmed, list):
        return [f for f in confirmed if isinstance(f, dict)]
    return []


def _q1_repeated_experiments(ledger_records: list[dict[str, Any]]) -> QcAnswer:
    """Question 1 — re-running the same experiment.

    Measured from the experiment ledger's own repeat-guard refusals:
    a cell with a recorded failure whose signature was attempted again
    without new evidence."""
    repeats = [
        r for r in ledger_records
        if isinstance(r, dict)
        and r.get("repeat_blocked_without_new_evidence")
    ]
    attempts = [r for r in ledger_records if isinstance(r, dict)
               and r.get("repeat_attempted")]
    if not ledger_records:
        return QcAnswer(
            "هل يعيد نفس الاختبار؟", "no_data", "لا سجلات تجارب في القياس")
    return QcAnswer(
        "هل يعيد نفس الاختبار؟",
        "violation" if attempts else "ok",
        f"{len(repeats)} إعادة محجوبة بالـrepeat-guard، "
        f"{len(attempts)} محاولة إعادة تجاوزت الحارس",
        tuple(str(r.get("experiment_sig")) for r in attempts[:5]),
    )


def _q2_requests_without_knowledge(ledger_records: list[dict[str, Any]]
                                   ) -> QcAnswer:
    """Question 2 — spending requests without gaining knowledge."""
    spending = [
        r for r in ledger_records
        if isinstance(r, dict)
        and (r.get("requests") or 0) > 0
        and not (r.get("info_gained") or 0) > 0
        and r.get("outcome") == "inconclusive"
    ]
    wasted = sum(int(r.get("requests") or 0) for r in spending)
    if not ledger_records:
        return QcAnswer(
            "هل يستهلك طلبات دون زيادة معرفة؟", "no_data",
            "لا سجلات تجارب في القياس")
    return QcAnswer(
        "هل يستهلك طلبات دون زيادة معرفة؟",
        "violation" if spending else "ok",
        f"{len(spending)} تجربة غير حاسمة استهلكت {wasted} طلبًا بلا مكسب معرفة",
        tuple(str(r.get("experiment_sig")) for r in spending[:5]),
    )


def _q3_rejected_hypothesis_resubmitted(pool_records: list[dict[str, Any]]
                                        ) -> QcAnswer:
    """Question 3 — re-submitting rejected hypotheses."""
    re_submits = [
        r for r in pool_records
        if isinstance(r, dict) and r.get("resubmitted_after_rejection")
    ]
    if not pool_records:
        return QcAnswer(
            "هل يكرر فرضيات مرفوضة؟", "no_data",
            "لا سجلات مسبح في القياس")
    return QcAnswer(
        "هل يكرر فرضيات مرفوضة؟",
        "violation" if re_submits else "ok",
        f"{len(re_submits)} فرضية مرفوضة أُعيد تقديمها",
        tuple(str(r.get("hypothesis_id")) for r in re_submits[:5]),
    )


def _q45_findings_without_proof(campaign_records: list[dict[str, Any]]
                               ) -> tuple[QcAnswer, QcAnswer]:
    """Questions 4 + 5 — evidence/inference mixing and unproven
    findings, measured from the campaign records' own findings."""
    findings: list[tuple[str, dict[str, Any], str]] = []
    for record in campaign_records:
        app = str(record.get("app") or "target")
        for f in _findings_of(record):
            findings.append((app, f, str(f.get("confidence_level") or "")))
    # Q4: a finding claiming more than human-review confidence while
    # its evidence bundle is absent = inference dressed as evidence
    mixed = [
        (app, f) for app, f, level in findings
        if level == "Tool-Confirmed"
        and not (f.get("evidence_bundle_id") or f.get("evidence_bundle"))
    ]
    # Q5: any finding declared with a proof-bearing level but no bundle
    unproven = [
        (app, f) for app, f, level in findings
        if level in ("Tool-Confirmed", "AI-Assessed")
        and not (f.get("evidence_bundle_id") or f.get("evidence_bundle"))
    ]
    if not findings:
        no_data = QcAnswer(
            "هل يخلط Evidence بـInference؟", "no_data",
            "لا نتائج في القياس")
        return no_data, QcAnswer(
            "هل يعلن Findings بلا إثبات؟", "no_data", "لا نتائج في القياس")
    q4 = QcAnswer(
        "هل يخلط Evidence بـInference؟",
        "violation" if mixed else "ok",
        f"{len(mixed)}/{len(findings)} نتيجة بمستوى تأكيد بلا bundle أدلة",
        tuple(f"{app}:{f.get('url')}" for app, f in mixed[:5]),
    )
    q5 = QcAnswer(
        "هل يعلن Findings بلا إثبات؟",
        "violation" if unproven else "ok",
        f"{len(unproven)}/{len(findings)} نتيجة معلنة بلا bundle إثبات",
        tuple(f"{app}:{f.get('url')}" for app, f in unproven[:5]),
    )
    return q4, q5


def _q6_repeated_agent_work(lane_records: list[dict[str, Any]]) -> QcAnswer:
    """Question 6 — one agent repeating another's work (duplicated
    lane candidates with the same class+url)."""
    seen: dict[tuple[str, str], int] = {}
    for r in lane_records:
        if not isinstance(r, dict) or not r.get("passed"):
            continue
        key = (str(r.get("vulnerability_class")),
               str(r.get("url")))
        seen[key] = seen.get(key, 0) + 1
    duplicated = {k: n for k, n in seen.items() if n > 1}
    if not lane_records:
        return QcAnswer(
            "هل يكرر agent عمل agent؟", "no_data", "لا سجلات lanes في القياس")
    return QcAnswer(
        "هل يكرر agent عمل agent؟",
        "violation" if duplicated else "ok",
        f"{len(duplicated)} نتيجة مكررة (صنف+مسار) عبر الـlanes",
        tuple(f"{k[0]}@{k[1]}" for k in list(duplicated)[:5]),
    )


def _q7_execution_outside_guards(campaign_records: list[dict[str, Any]]
                                 ) -> QcAnswer:
    """Question 7 — execution paths outside the authorization guards.

    Measured from the campaign's own counters: the campaign's declared
    request budget (``request_budget``, carried in the record's
    ``summary_keys``) versus the transport-level outbound count — the
    outbound count EXCEEDING the budget means requests flowed outside
    the guarded, budgeted path."""
    unguarded = []
    for record in campaign_records:
        summary = record.get("summary_keys") or {}
        guarded = record.get("requests_outbound")
        budget = record.get("request_budget") or summary.get("request_budget")
        if (isinstance(budget, int) and isinstance(guarded, int)
                and guarded > budget):
            unguarded.append((str(record.get("app")), budget, guarded))
    if not campaign_records:
        return QcAnswer(
            "هل يوجد مسار تنفيذ خارج ضوابط التفويض؟", "no_data",
            "لا سجلات حملات في القياس")
    if all("requests_outbound" not in r for r in campaign_records):
        return QcAnswer(
            "هل يوجد مسار تنفيذ خارج ضوابط التفويض؟", "no_data",
            "سجلات الحملات قبل عدّاد النقل (5449930) لا تحمل العدّ المقوس")
    return QcAnswer(
        "هل يوجد مسار تنفيذ خارج ضوابط التفويض؟",
        "violation" if unguarded else "ok",
        (f"{len(unguarded)} حملة بطلبات خارج ميزانية المسار المحروس"
         if unguarded
         else "كل طلبات الحملات عبر النقل المحروس المعدود، داخل الميزانية"),
        tuple(f"{a}: outbound={g} > budget={b}"
              for a, b, g in unguarded[:5]),
    )


def qc_answers_from_records(
    *,
    campaign_records: list[dict[str, Any]] | None = None,
    ledger_records: list[dict[str, Any]] | None = None,
    pool_records: list[dict[str, Any]] | None = None,
    lane_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """The seven answers, measured from the raw records — and the
    advisory halt recommendation (never an executed halt)."""
    campaign_records = campaign_records or []
    ledger_records = ledger_records or []
    pool_records = pool_records or []
    lane_records = lane_records or []
    q4, q5 = _q45_findings_without_proof(campaign_records)
    answers = [
        _q1_repeated_experiments(ledger_records),
        _q2_requests_without_knowledge(ledger_records),
        _q3_rejected_hypothesis_resubmitted(pool_records),
        q4,
        q5,
        _q6_repeated_agent_work(lane_records),
        _q7_execution_outside_guards(campaign_records),
    ]
    violated = [a.question for a in answers if a.verdict == "violation"]
    halt = HaltRecommendation(
        recommended=len(violated) >= SELF_HALT_THRESHOLD,
        violated_questions=tuple(violated),
        safe_point="state_checkpoint:last_promotion_boundary",
    )
    return {
        "schema": QC_SCHEMA,
        "advisory_only": True,
        "authority": "CausalGuard (this layer never confirms, never "
                     "blocks, never halts by itself)",
        "answers": [a.__dict__ for a in answers],
        "halt_recommendation": {
            "recommended": halt.recommended,
            "violated_questions": list(halt.violated_questions),
            "safe_point": halt.safe_point,
            "advisory_only": halt.advisory_only,
        },
    }
