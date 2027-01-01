#!/usr/bin/env python3
"""UM-DR-72 — the BUILD_INFO re-freeze onto the WP commit (WP-c).

The window-60/61 convention exactly: the full suite ran with evidence
(`scripts/run_tests_with_evidence.py`) on a CLEAN tree at the committed WP
tip; the honesty gate had named the stale accounting (suite_count 10717 vs
the collected reality 10935, lag 218 > 200 — the window's 29 new contract
tests crossed the margin the inherited record left). This re-bind carries the
record's OWN accounting (never a hand-written number), binds the provenance
to the WP commit, installs the durable record under deliverables/umdr72/ and
points the honesty gate's durable-record pointer at it.

usage: umdr72_buildinfo_refreeze.py   (run from WebPent_UNIFIED/ on a clean
tree whose HEAD is the commit the evidence record names)
"""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BI = ROOT / "BUILD_INFO.json"
EV = ROOT / ".webpent-evidence" / "FULL_SUITE_EVIDENCE.json"
COUNT_KEYS = (
    "collected",
    "executed",
    "passed",
    "failed",
    "skipped",
    "xfailed",
    "xpassed",
    "errors",
    "deselected",
)

bi = json.loads(BI.read_text(encoding="utf-8"))
ev = json.loads(EV.read_text(encoding="utf-8"))
acc = ev["accounting"]
v3 = ev["accounting_v3"]
cross = ev.get("accounting_cross_check") or {}

head = subprocess.run(
    ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
).stdout.strip()
COMMIT = ev["source_commit"]
assert head == COMMIT, f"the evidence ran at {COMMIT[:12]} but HEAD is {head[:12]}"
assert ev["tree_clean"] is True, "the evidence tree was not clean at test start"
assert v3["started_items"] == v3["collected_items"], v3
# the ONE failure the re-bind gate itself names on this tip (the stale
# suite_count this commit re-freezes); anything else is a real red
EXPECTED_FAILED = {
    "tests/test_umdr24_release_gate_compliance.py::"
    "test_build_info_suite_count_coherent_with_collected_reality",
}
assert acc["failed"] == 1 and v3["outcomes"]["failed"] == 1, acc
failed_ids = {
    line.split()[1]
    for line in EV.with_suffix(".txt").read_text(encoding="utf-8").splitlines()
    if line.startswith("FAILED ")
}
assert failed_ids == EXPECTED_FAILED, sorted(failed_ids)
assert v3.get("invariants_all_true") is True, v3
assert cross.get("all_agree") is True, cross
assert acc["accounting_consistent"] == 1, acc

now = datetime.now(timezone.utc).isoformat()
started = v3["started_items"]
passed = v3["outcomes"]["passed"]
lock12 = str(ev["lockfile_sha256"])[:12]
outcome_text = " / ".join(
    f"{v3['outcomes'][k]} {k}"
    for k in ("passed", "failed", "skipped", "xfailed", "xpassed")
    if v3["outcomes"].get(k)
)

bi["build_date"] = now
bi["git_head"] = COMMIT
bi["suite_count"] = started  # the §6 contract: the record's EXECUTED count
bi["suite_evidence"] = (
    "current-run full-suite evidence on this branch tip: UM-DR-72 WP-c "
    f"re-freeze at {COMMIT[:12]} (tree_clean=TRUE, "
    "scripts/run_tests_with_evidence.py) — "
    f"{v3['collected_items']} collected / {started} started / "
    f"{outcome_text} (v3 started_items, invariants_all_true, cross-check "
    f"all_agree); the lock the suite ran on: sha256 {lock12}; "
    "accounting_consistent per the §6 contract"
)
prov = bi["provenance"]
prov["source_revision"] = COMMIT
prov["tested_revision"] = COMMIT
prov["evidence_revision"] = COMMIT
prov["build_date"] = now
prov["test_accounting"] = {
    **{k: int(acc[k]) for k in COUNT_KEYS},
    "accounting_consistent": 1,
    "summary_found": int(acc.get("summary_found", 1)),
}
evidence = dict(prov.get("evidence") or {})
evidence["durable_release_record"] = "deliverables/umdr72/FULL_SUITE_EVIDENCE.json"
evidence["tree_clean_at_test_start"] = bool(ev["tree_clean"])
evidence["lockfile_sha256"] = ev["lockfile_sha256"]
coverage = ev.get("coverage") or {}
if coverage.get("percent_covered") is not None:
    evidence["coverage_percent"] = coverage["percent_covered"]
prov["evidence"] = evidence
prov["manifest_digest_note"] = (
    "UM-DR-72 (2027-01-02): declared thaw + same-commit re-pin of TWO "
    "PINNED files in the WP commit (the opt-in manual wiring: "
    "identity_provisioning.py reads the operator's optional entrypoint "
    "declaration in memory only and hands that string alone to the campaign "
    "setup — the crawl starts where the surfaces are: window 71's on-row "
    "measured the session ACQUIRED at the battery's bare-root URL recording "
    "0 surfaces -> 0 candidates; identity_acquisition.py a DOCSTRING alone — "
    "the UM-DR-69 narrative named two labs, which the zero-knowledge gate "
    "forbids under src/, masked by the battery's tee pipe since battery 66) "
    "— re-pinned in the same code commit; this WP-c re-freeze moves the "
    "record only (671 entries; the manifest itself is not moved by it)."
)

BI.write_text(json.dumps(bi, indent=2) + "\n", encoding="utf-8")

# the durable record follows the latest window (both layout copies, as 61 did)
for dest_dir in (ROOT / "deliverables" / "umdr72", ROOT.parent / "deliverables" / "umdr72"):
    dest_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(EV, dest_dir / "FULL_SUITE_EVIDENCE.json")

# the honesty gate's durable-record pointer: umdr72, then umdr61
gate = ROOT / "scripts" / "check_build_info_honesty.py"
text = gate.read_text(encoding="utf-8")
old_latest = text[
    text.index(
        "# UM-DR-61 (2026-12-13): the durable record follows the LATEST window —"
    ) : text.index("_UMDR38_EVIDENCE_DIR = (")
]
new_latest = (
    "# UM-DR-72 (2027-01-02): the durable record follows the LATEST window —\n"
    f"# umdr72 (the full-suite run on a clean tree at {COMMIT[:12]}, {v3['collected_items']}\n"
    f"# collected / {started} started / {passed} passed / "
    f"{v3['outcomes']['failed']} failed — the re-bind gate itself "
    "(test_build_info_suite_count_coherent_with_collected_reality),\n"
    "# satisfied by this WP-c re-freeze), then umdr61.\n"
    '_LATEST_CLOSURE = ((ROOT.parent if _PUB_LAYOUT else ROOT) / "deliverables"\n'
    '                   / "umdr72" / "FULL_SUITE_EVIDENCE.json")\n'
    '_LATEST_CLOSURE_FALLBACK = ((ROOT.parent if _PUB_LAYOUT else ROOT) / "deliverables"\n'
    '                            / "umdr61" / "FULL_SUITE_EVIDENCE.json")\n'
    "_CLOSURE_EVIDENCE = (_LATEST_CLOSURE if _LATEST_CLOSURE.is_file() else (\n"
    "    _LATEST_CLOSURE_FALLBACK if _LATEST_CLOSURE_FALLBACK.is_file() else (\n"
    '        (ROOT.parent if _PUB_LAYOUT else ROOT) / "deliverables"\n'
    '        / "umdr42_closure" / "FULL_SUITE_EVIDENCE.json")))\n'
)
text = text.replace(old_latest, new_latest)
gate.write_text(text, encoding="utf-8")
print(
    f"re-freeze written: suite_count {bi['suite_count']}, accounting {prov['test_accounting']}, "
    f"bound to {COMMIT[:12]}; durable record deliverables/umdr72/FULL_SUITE_EVIDENCE.json; "
    "the honesty gate points at umdr72 (fallback umdr61)"
)
