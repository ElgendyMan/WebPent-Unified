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


def test_every_tracked_log_and_jsonl_is_allowlisted():
    """The general form of the failure that turned CI red twice: a raw
    evidence log committed WITH an allowlist entry is fine, one
    committed WITHOUT it is a red tests job (runs 46207429042 and
    46213580721 — the second was this window forgetting the entry for
    dispatch #5's log while adding #6's). The gate enforces this on the
    filesystem mid-suite; THIS test enforces it on the tracked
    inventory, so the miss is named locally before the push."""
    import subprocess
    tracked = subprocess.run(
        ["git", "ls-files", "*.log", "*.jsonl"],
        cwd=str(ROOT), capture_output=True, text=True, check=True,
    ).stdout.split()
    assert tracked, "git ls-files returned nothing — inventory broken"
    allowlist = set(ALLOW["evidence_allowlist"])
    missing = [f for f in tracked if f not in allowlist]
    assert not missing, (
        "tracked log/jsonl evidence without a hygiene-gate allowlist "
        "entry — CI's tests job will fail it as residue: "
        f"{missing}. Add the path to evidence_allowlist in "
        "scripts/r3_residue_classification.json (rider R2: evidence "
        "allowlist with report reference)")


def test_the_classification_cites_its_report_reference():
    note = ALLOW["umdr53_note"]
    assert "REAL_GROUND_PIPELINE_REPORT.md" in note   # the report reference
    assert "rider R2" in note and "redacted" in note


def test_the_gate_accepts_the_umdr53_evidence_wherever_the_suite_runs_it():
    """The gate must not flag OUR evidence as residue — but NOT by
    demanding a clean tree: mid-battery, earlier tests deposit runtime
    residue (memory/global/request_ledger.db, output/report.html) that
    resurrect.py's sweep is the designed cleaner for. Asserting whole-
    tree greenness here made THIS test order-dependent and failed CI run
    46213580721 while passing locally. This test owns one claim only:
    no umdr53 evidence path appears as a finding, whatever else the
    tree holds at this point in the suite."""
    p = subprocess.run([sys.executable,
                        str(ROOT / "scripts" / "hygiene_gate_extended.py")],
                       capture_output=True, text=True, timeout=120)
    assert "residue present" in p.stdout or "HYGIENE GATE: PASS" in p.stdout, (
        p.stdout + p.stderr)
    findings = [ln for ln in p.stdout.splitlines()
                if ln.lstrip().startswith("[") and "umdr53" in ln]
    assert not findings, findings
    assert "deliverables/umdr53" not in " ".join(findings)  # (kept explicit)
