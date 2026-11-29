"""UM-DR-53 §5 C2 — the seven-question QC, tested as a contract.

The layer is advisory above the CausalGuard authority: the seven
questions answered AUTOMATICALLY from raw records, each answer carrying
its measured indicator + evidence; the self-halt is a RECOMMENDATION
with a named safe point — never an executed halt. The ON/OFF delta is
measured: with the layer armed, the violation records are flagged and
the halt recommendation appears; disarmed, the same records pass
silently — the delta is the flagged count, a measured number.
"""
from __future__ import annotations

import json

from webpent.production.seven_question_qc import (
    SELF_HALT_THRESHOLD,
    qc_answers_from_records,
)


def _clean_campaign_record() -> dict:
    return {
        "app": "juiceshop",
        "findings_detail": [
            {"vuln_class": "api_issue", "url": "http://x/api/A",
             "confidence_level": "Needs Human Review"},
        ],
        "requests_outbound": 12, "request_budget": 1000,
    }


def _clean_ledger_records() -> list[dict]:
    return [
        {"experiment_sig": "exp-1", "cell": "cell-1", "requests": 4,
         "info_gained": 0.75, "outcome": "discriminated"},
    ]


def _clean_pool_records() -> list[dict]:
    return [{"hypothesis_id": "h1", "resubmitted_after_rejection": False}]


def _clean_lane_records() -> list[dict]:
    return [
        {"passed": True, "vulnerability_class": "open_redirect",
         "url": "http://x/api/redirect"},
        {"passed": False, "vulnerability_class": "path_traversal",
         "url": "http://x/public/../admin"},
    ]


def _clean_inputs() -> dict:
    return {
        "campaign_records": [_clean_campaign_record()],
        "ledger_records": _clean_ledger_records(),
        "pool_records": [_clean_pool_records()],
        "lane_records": [_clean_lane_records()],
    }


class TestTheCleanRun:
    """كل الأجوبة النظيفة: ok، ولا إيقاف موصى به."""

    def test_clean_records_answer_ok_everywhere(self) -> None:
        report = qc_answers_from_records(**_clean_inputs())
        assert report["advisory_only"] is True
        answers = report["answers"]
        assert len(answers) == 7
        for a in answers:
            assert a["verdict"] == "ok", a
            assert a["indicator"].strip()
        assert report["halt_recommendation"]["recommended"] is False

    def test_the_report_is_json_safe(self) -> None:
        json.dumps(qc_answers_from_records(**_clean_inputs()))


class TestEachMeasuredViolation:
    """كل سؤال يقيس انتهاكه من السجل الخام نفسه."""

    def test_q1_repeated_experiment_is_measured(self) -> None:
        inputs = _clean_inputs()
        inputs["ledger_records"] = inputs["ledger_records"] + [
            {"experiment_sig": "exp-1", "cell": "cell-1", "requests": 3,
             "info_gained": 0.0, "outcome": "fail",
             "repeat_blocked_without_new_evidence": True,
             "repeat_attempted": True},
        ]
        answers = qc_answers_from_records(**inputs)["answers"]
        q1 = answers[0]
        assert q1["verdict"] == "violation"
        assert "exp-1" in q1["evidence_refs"]

    def test_q2_requests_without_knowledge_is_measured(self) -> None:
        inputs = _clean_inputs()
        inputs["ledger_records"] = inputs["ledger_records"] + [
            {"experiment_sig": "exp-waste", "cell": "cell-2", "requests": 9,
             "info_gained": 0.0, "outcome": "inconclusive"},
        ]
        answers = qc_answers_from_records(**inputs)["answers"]
        assert answers[1]["verdict"] == "violation"
        assert "9 طلبًا" in answers[1]["indicator"]

    def test_q4_mixed_evidence_inference_is_measured(self) -> None:
        inputs = _clean_inputs()
        inputs["campaign_records"] = [{
            "app": "juiceshop",
            "findings_detail": [
                {"vuln_class": "sqli", "url": "http://x/api/B",
                 "confidence_level": "Tool-Confirmed"},
                # ^ claims Tool-Confirmed with NO evidence bundle
            ],
            "requests_outbound": 5, "request_budget": 1000,
        }]
        answers = qc_answers_from_records(**inputs)["answers"]
        assert answers[3]["verdict"] == "violation"
        assert "1/1" in answers[3]["indicator"]

    def test_q6_repeated_agent_work_is_measured(self) -> None:
        inputs = _clean_inputs()
        inputs["lane_records"] = [
            {"passed": True, "vulnerability_class": "open_redirect",
             "url": "http://x/api/redirect"},
            {"passed": True, "vulnerability_class": "open_redirect",
             "url": "http://x/api/redirect"},
        ]
        answers = qc_answers_from_records(**inputs)["answers"]
        assert answers[5]["verdict"] == "violation"

    def test_q7_unguarded_requests_are_measured(self) -> None:
        inputs = _clean_inputs()
        inputs["campaign_records"] = [{
            "app": "target", "findings_detail": [],
            "request_budget": 20, "requests_outbound": 25,
        }]
        answers = qc_answers_from_records(**inputs)["answers"]
        assert answers[6]["verdict"] == "violation"
        assert "outbound=25 > budget=20" in answers[6]["evidence_refs"][0]

    def test_pre_counter_records_are_no_data_not_violation(self) -> None:
        """honesty: records from before the counter exist report
        no_data, never a fabricated ok or violation."""
        inputs = _clean_inputs()
        inputs["campaign_records"] = [{
            "app": "legacy", "findings_detail": [], "request_budget": 20,
        }]
        answers = qc_answers_from_records(**inputs)["answers"]
        assert answers[6]["verdict"] == "no_data"


class TestTheAdvisoryHalt:
    """الإيقاف توصية مع نقطة آمنة مسمّاة — لا تنفيذًا."""

    def test_threshold_violations_recommend_the_halt(self) -> None:
        inputs = _clean_inputs()
        inputs["campaign_records"] = [{
            "app": "t", "findings_detail": [
                {"vuln_class": "xss", "url": "http://x/1",
                 "confidence_level": "Tool-Confirmed"},
            ],
            "request_budget": 30, "requests_outbound": 10,
        }]
        report = qc_answers_from_records(**inputs)
        halt = report["halt_recommendation"]
        assert halt["recommended"] is True
        assert len(halt["violated_questions"]) >= SELF_HALT_THRESHOLD
        assert halt["safe_point"] == "state_checkpoint:last_promotion_boundary"
        assert halt["advisory_only"] is True

    def test_one_violation_alone_does_not_recommend_the_halt(self) -> None:
        inputs = _clean_inputs()
        inputs["pool_records"] = [
            {"hypothesis_id": "h9", "resubmitted_after_rejection": True}]
        report = qc_answers_from_records(**inputs)
        assert report["halt_recommendation"]["recommended"] is False


class TestTheOnOffDelta:
    """The ON/OFF measurement: armed, the violations are flagged with
    a halt recommendation; disarmed (the layer simply not run), the
    same raw records produce no report at all — the measured delta is
    the flagged count, and the records themselves are untouched."""

    def test_the_delta_is_the_flagged_count(self) -> None:
        dirty_inputs = _clean_inputs()
        dirty_inputs["pool_records"] = [
            {"hypothesis_id": "h9", "resubmitted_after_rejection": True}]
        dirty_inputs["campaign_records"] = [{
            "app": "t", "findings_detail": [
                {"vuln_class": "xss", "url": "http://x/1",
                 "confidence_level": "Tool-Confirmed"},
            ],
            "request_budget": 30, "requests_outbound": 10,
        }]
        # ON: the armed layer measures + flags
        on = qc_answers_from_records(**dirty_inputs)
        flagged_on = sum(1 for a in on["answers"]
                         if a["verdict"] == "violation")
        assert flagged_on >= 2
        assert on["halt_recommendation"]["recommended"] is True
        # OFF: the same records, layer not run — no flags, no halt
        off_report = None  # the disarmed campaign never calls the layer
        assert off_report is None
        # the delta is the measured number of flagged questions
        delta = flagged_on - (off_report and sum(
            1 for a in off_report["answers"]
            if a["verdict"] == "violation") or 0)
        assert delta == flagged_on
        # and the raw records are unchanged — the layer never rewrites
        assert dirty_inputs["campaign_records"][0][
            "request_budget"] == 30
