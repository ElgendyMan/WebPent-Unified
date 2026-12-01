#!/usr/bin/env python3
"""UM-DR-55 — write the v0.53.0 publication record (PUBLICATION.json +
BUILD_INFO publication block), the 0af5b4f pattern."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TAG = "v0.53.0"
HEAD = "740b2f50ea65dba823644376c0a3e4296c90bb48"
CI_RUN = 46590344760
RELEASE_ID = 464380556
RELEASE_URL = f"https://github.com/ElgendyMan/WebPent-Unified/releases/tag/{TAG}"
CI_URL = f"https://github.com/ElgendyMan/WebPent-Unified/actions/runs/{CI_RUN}"

record = {
    "schema": "webpent.publication.v1",
    "package_version": "0.53.0",
    "release_tag": TAG,
    "release_url": RELEASE_URL,
    "release_id": RELEASE_ID,
    "main_head": HEAD,
    "ci_run_id": CI_RUN,
    "ci_run_url": CI_URL,
    "ci_conclusion": "success",
    "recorded_at": datetime.now(timezone.utc).isoformat(),
    "verdict": (
        "CI SUCCESS on the exact published head 740b2f5 (the v0.53.0 "
        "re-bind: the full suite with the build-info honesty gate PASS). "
        "The honest acceptance verdict is deliverables/umdr55/"
        "FINAL_ACCEPTANCE_MATRIX.json: G6 candidate supply VERIFIED by "
        "measurement (1/6 -> 4/6 candidates with a derivable injection "
        "point, 54 injection points recorded where the field did not "
        "exist, sqlmap 1x -> 4x, ZERO added requests — the ledger is "
        "passive, G7 preserved with compute_isolation_violations=0); "
        "juice_shop_tool_confirmed NOT_VERIFIED with the cause named "
        "(sqlmap's literal verdicts 2x NOT-INJECTABLE and 2x AUTH-401 — "
        "cookies not threaded into the JSON lane; dalfox never invoked — "
        "the xss dispatch gap); G8 NOT GRANTED by the letter of §6; "
        "zero-knowledge CLEAN; battery 21 (run 46543496081) green on the "
        "engineering head 2ef47ef."
    ),
}
(ROOT / "PUBLICATION.json").write_text(
    json.dumps(record, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

bi_path = ROOT / "BUILD_INFO.json"
bi = json.loads(bi_path.read_text())
bi["provenance"]["publication"] = {
    "published": True,
    "release_tag": TAG,
    "release_url": RELEASE_URL,
    "ci_run_id": CI_RUN,
    "note": (
        "v0.53.0 published from main on the UM-DR-55 window: CI green on "
        "the exact published head 740b2f50ea6 -> tag v0.53.0 (tag object "
        "6de2cff97163) -> Release 464380556 -> PUBLICATION.json (this "
        "record)"
    ),
    "release_id": RELEASE_ID,
    "package_version": "0.53.0",
    "published_head": HEAD,
}
bi_path.write_text(
    json.dumps(bi, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print("PUBLICATION.json + BUILD_INFO publication block written")
