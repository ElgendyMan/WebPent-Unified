"""UM-DR-53 — raw evidence logs and the hygiene allowlist stay in sync.

The window committed six raw GitHub Actions job logs under
deliverables/umdr53/FIELD_CAMPAIGN_RECORDS/pipeline_failures/ as the
evidence base of REAL_GROUND_PIPELINE_REPORT.md — without allowlist
entries the extended hygiene gate failed them as [C6_jsonl_log] residue
and turned the CI tests job red (runs 46207429042+), while the local
battery had been green before those commits landed. Fail-closed:

  * the hygiene gate must be green on the current tree (what CI caught);
  * every committed umdr53 raw log must be in the evidence allowlist
    AND exist — a new raw log without an allowlist entry goes red here
    with the path named, before CI does;
  * the classification must carry a report reference (rider R2).
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOW = json.loads((ROOT / "scripts" / "r3_residue_classification.json")
                   .read_text(encoding="utf-8"))
RAW_LOGS = sorted((ROOT / "deliverables" / "umdr53" / "FIELD_CAMPAIGN_RECORDS"
                   / "pipeline_failures").glob("run-*.log"))


def test_the_six_raw_run_logs_are_allowlisted_by_name():
    allowlist = set(ALLOW["evidence_allowlist"])
    assert len(RAW_LOGS) == 6, [p.name for p in RAW_LOGS]
    for p in RAW_LOGS:
        rel = str(p.relative_to(ROOT))
        assert p.is_file() and p.stat().st_size > 0, rel
        assert rel in allowlist, (
            f"{rel} is committed raw evidence but is not in the hygiene "
            "gate's evidence allowlist — the CI tests job will fail it as "
            "[C6_jsonl_log] residue (see scripts/r3_residue_classification"
            ".json, umdr53_note)")


def test_the_classification_cites_its_report_reference():
    note = ALLOW["umdr53_note"]
    assert "REAL_GROUND_PIPELINE_REPORT.md" in note   # the report reference
    assert "rider R2" in note and "redacted" in note


def test_the_hygiene_gate_is_green_on_the_current_tree():
    """The gate itself is the authority (resurrect.py rc=3 in run
    46207429042's tests job was exactly this gate saying no)."""
    p = subprocess.run([sys.executable,
                        str(ROOT / "scripts" / "hygiene_gate_extended.py")],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "HYGIENE GATE: PASS" in p.stdout
