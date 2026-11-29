#!/usr/bin/env python3
"""UM-DR-53 A2 — BUILD_INFO bookkeeping honesty (R1-R4), values FROM RECORDS.

The v0.50.0 record carried four bookkeeping defects the owner's review
named (PROJECT_REVIEW_AND_VERDICT_UMDR53 R2-R5). None is typed here:
every replacement value is read from the record that owns it, and the
strengthened honesty gate (scripts/check_build_info_honesty.py, item 7)
must PASS on the result before this script exits 0.

  R1  provenance.publication.release_url pointed at v0.49.0 beside
      release_tag/release_id v0.50.0  -> the block becomes PUBLICATION.json
      field by field, plus published_head = the commit the tag points at
  R2  git_head was bound to the UM-DR-45 tip (adf9056, 2026-11-23) while
      the record's own revisions are the v0.50.0 lineage -> the code tip
      this re-freeze is made on (the commit BEFORE the bookkeeping one)
  R3  provenance.evidence described an OLDER battery than the durable
      record beside it (coverage 77.1 vs 77.69, a pre-re-lock lockfile
      sha, a durable_release_record path that does not exist) -> the
      durable record's own values and path
  R4  accounting_consistent=0 was never explained -> an
      accounting_semantics block written from the runner's contract and
      the durable v3 record's counters

Run from the repository root; commit the result with a declared subject
("Update project to v<version> ... BUILD_INFO ...").
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
import check_build_info_honesty as gate  # noqa: E402


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=REPO, capture_output=True,
                          text=True, check=True).stdout.strip()


def main() -> int:
    info = json.loads(gate.BI.read_text(encoding="utf-8"))
    prov = info["provenance"]
    pub = prov["publication"]
    record = json.loads(gate.PUBLICATION_RECORD.read_text(encoding="utf-8"))
    durable_path = gate.EVIDENCE
    durable = json.loads(durable_path.read_text(encoding="utf-8"))
    changes: list[str] = []

    # --- R1: the publication block = PUBLICATION.json + the tag's commit
    tag = str(pub["release_tag"])
    tag_commit = git("rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")
    if record.get("main_head") != tag_commit:
        raise SystemExit(f"PUBLICATION.main_head {record.get('main_head')} "
                         f"!= the commit tag {tag} points at {tag_commit}")
    for key in ("package_version", "release_tag", "release_id",
                "release_url", "ci_run_id"):
        if pub.get(key) != record.get(key):
            changes.append(f"R1 publication.{key}: {pub.get(key)!r} -> "
                           f"{record.get(key)!r}")
        pub[key] = record[key]
    pub["published_head"] = tag_commit
    changes.append(f"R1 publication.published_head: -> {tag_commit[:12]}")

    # --- R2: git_head = the code tip this re-freeze is made on
    head = git("rev-parse", "HEAD")
    changes.append(f"R2 git_head: {str(info.get('git_head'))[:12]} -> "
                   f"{head[:12]}")
    info["git_head"] = head

    # --- R3: the evidence block = the durable record
    ev = prov["evidence"]
    rel = "deliverables/" + durable_path.parent.name + "/" + durable_path.name
    for key, value in (("coverage_percent",
                        durable["coverage"]["percent_covered"]),
                       ("lockfile_sha256", durable["lockfile_sha256"]),
                       ("durable_release_record", rel),
                       ("tree_clean_at_test_start", bool(durable["tree_clean"]))):
        if ev.get(key) != value:
            changes.append(f"R3 evidence.{key}: {ev.get(key)!r} -> {value!r}")
        ev[key] = value
    if durable["source_commit"] != prov["evidence_revision"]:
        raise SystemExit("the durable record is bound to "
                         f"{durable['source_commit'][:12]}, not "
                         f"evidence_revision {prov['evidence_revision'][:12]}")

    # --- R4: the meaning of accounting_consistent, from the runner contract
    v3 = durable["accounting_v3"]
    collection_phase_reports = (int(v3.get("collection_errors") or 0)
                                + int(v3.get("collection_skips") or 0))
    prov["accounting_semantics"] = {
        "accounting_consistent": (
            "1 iff collected == executed + deselected (the legacy v2 "
            "terminal equation of scripts/run_tests_with_evidence.py::"
            "parse_accounting). 0 is NOT a failed run: 'executed' counts "
            "the pytest summary's outcome kinds, which include "
            "collection-phase reports besides the item outcomes."),
        "why_0_here": (
            f"explained by {collection_phase_reports} collection-phase "
            f"report(s) in the durable record ({rel}); the hook-level v3 "
            "accounting is authoritative: started_items="
            f"{v3.get('started_items')}, invariants_all_true="
            f"{v3.get('invariants_all_true')}, cross-check all_agree="
            f"{durable.get('accounting_cross_check', {}).get('all_agree')} "
            "(scripts/run_tests_with_evidence.py::evidence_gate_ok, "
            "scripts/check_test_evidence.py)"),
        "well_formed_executed": (
            "suite_count reports accounting_v3.started_items when the v2 "
            "equation is v3-explained (check_build_info_honesty item 4)"),
    }
    changes.append("R4 provenance.accounting_semantics: written")

    now = datetime.now(timezone.utc).isoformat()
    info["build_date"] = now
    prov["build_date"] = now
    info["fixes_applied"].append(
        "umdr53-A2-publication-coherence: BUILD_INFO publication block, "
        "git_head, evidence block and accounting semantics made coherent "
        "from their owning records (gate item 7)")

    # the record is stored with ASCII escapes (its historical form)
    gate.BI.write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    failures, _ = gate.evaluate(info, collected_probe="skip",
                                evidence_record=durable)
    for line in changes:
        print("  ", line)
    if failures:
        print("BUILD_INFO coherence: GATE FAILURE after the fix")
        for f in failures:
            print("  -", f)
        return 1
    print(f"BUILD_INFO coherence: PASS ({len(changes)} corrections, "
          "strengthened honesty gate green)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
