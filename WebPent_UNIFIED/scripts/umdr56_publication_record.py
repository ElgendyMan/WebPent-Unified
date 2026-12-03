#!/usr/bin/env python3
"""UM-DR-56 — write the v0.54.0 publication record (PUBLICATION.json +
BUILD_INFO publication block), the 137f4a8 pattern.

Fail-closed: refuses to write while any measured field is still unset —
the CI run id, the release id and the tag object sha exist only after the
publish script ran, and they are copied from its output, never guessed.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TAG = "v0.54.0"
HEAD = "700f14fb0f1869c7eb2b1ae088ab4fd3dda6d498"  # the v0.54.0 re-bind commit
CI_RUN = 47010619199     # the push CI run on HEAD (green, API-read)
RELEASE_ID = 467141139   # the GitHub Release id for TAG
TAG_OBJECT = "c9adc866a127993f9289ee9fcad2af547eb57405"  # the annotated tag object sha

UNSET = [name for name, value in (("CI_RUN", CI_RUN), ("RELEASE_ID", RELEASE_ID),
                                  ("TAG_OBJECT", TAG_OBJECT)) if not value]
if UNSET:
    raise SystemExit(f"refused: unset measured field(s): {', '.join(UNSET)}")

RELEASE_URL = f"https://github.com/ElgendyMan/WebPent-Unified/releases/tag/{TAG}"
CI_URL = f"https://github.com/ElgendyMan/WebPent-Unified/actions/runs/{CI_RUN}"

record = {
    "schema": "webpent.publication.v1",
    "package_version": "0.54.0",
    "release_tag": TAG,
    "release_url": RELEASE_URL,
    "release_id": RELEASE_ID,
    "main_head": HEAD,
    "ci_run_id": CI_RUN,
    "ci_run_url": CI_URL,
    "ci_conclusion": "success",
    "recorded_at": datetime.now(timezone.utc).isoformat(),
    "verdict": (
        "CI SUCCESS on the exact published head 700f14f (the v0.54.0 "
        "re-bind: the full suite with the build-info honesty gate PASS). "
        "The honest acceptance verdict is deliverables/umdr56/"
        "FINAL_ACCEPTANCE_MATRIX.json: G6 field PARTIAL — the two causes "
        "window 55 named are CLOSED by measurement (dalfox fires on the "
        "ground, 0 -> 1, raw verdict preserved; every 401 carries its named "
        "cause; tool_verdicts 0 -> 5), G7 measurement VERIFIED and "
        "re-measured (requests_used = requests_outbound = 225, "
        "compute_isolation_violations = 0 in the three campaigns); "
        "juice_shop_tool_confirmed NOT_VERIFIED by the tools' literal "
        "verdicts (the gap named for the test surface, not the supply); "
        "G8 NOT GRANTED by the letter of section 6; zero-knowledge CLEAN; "
        "battery 22 (run 46705037610) green on the re-freeze head 7ac0d1a; "
        "the scheduled waves #23 and #24 green on the evidence head 0a426e1."
    ),
}
(ROOT / "PUBLICATION.json").write_text(
    json.dumps(record, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

bi_path = ROOT / "BUILD_INFO.json"
bi_text = bi_path.read_text(encoding="utf-8")
bi = json.loads(bi_text)
if bi_text != json.dumps(bi, indent=2, ensure_ascii=False) + "\n":
    raise SystemExit("refused: BUILD_INFO.json formatting is not indent=2/ensure_ascii=False")
if bi.get("package_version") != "0.54.0":
    raise SystemExit(f"refused: BUILD_INFO package_version is {bi.get('package_version')!r}")
bi["provenance"]["publication"] = {
    "published": True,
    "release_tag": TAG,
    "release_url": RELEASE_URL,
    "ci_run_id": CI_RUN,
    "note": (
        "v0.54.0 published from main on the UM-DR-56 window: CI green on "
        "the exact published head 700f14fb0f18 -> tag v0.54.0 (tag object "
        f"{TAG_OBJECT[:12]}) -> Release {RELEASE_ID} -> PUBLICATION.json "
        "(this record)"
    ),
    "release_id": RELEASE_ID,
    "package_version": "0.54.0",
    "published_head": HEAD,
}
bi_path.write_text(
    json.dumps(bi, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print("PUBLICATION.json + BUILD_INFO publication block written")
