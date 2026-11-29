#!/usr/bin/env python3
"""UM-DR-54 — the authority-manifest stale-entry re-pin (the ritual's first catch).

What happened (measured): the new push ritual's frozen-files check
failed on TWO entries of docs/integration/WEBPENT_AUTHORITY_MANIFEST.json
that no CI gate ever verified (nothing in CI runs
scripts/verify_frozen_manifest.py — the drift could only ever be
learned in CI's absence, the exact failure mode the ritual exists to
close):

  - src/webpent/cqa_v2/causal_guard.py
        manifest e08dfae5… -> actual 0844e0b5…
  - src/webpent/agents/validator/active_checks.py
        manifest 16780999… -> actual 54b8e25 5…

Root cause (from git history): both files last changed at 5a7e511
(2026-11-20, "Update project to v0.40.1 UMDR42 FINAL") — the same
commit that last touched the manifest — but their two entries were not
re-pinned in it. The stale bytes then survived eight releases
(v0.43.0 … v0.51.0) and the whole green CI chain, because the authority
manifest is verified by no gate.

The fix (declared): re-pin the two entries to the CURRENT bytes — the
exact bytes origin/main carries (verified byte-identical to this tree
before this script ran) and that the full CI chain through v0.51.0
(run 46261004510 green, given) has validated. No source file changes:
this corrects a stale RECORD, not reviewed code.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "docs" / "integration" / "WEBPENT_AUTHORITY_MANIFEST.json"

REPINNED = {
    "src/webpent/cqa_v2/causal_guard.py":
        "e08dfae5b67a2067683a2bb96549f17109f42e222a21315a211e4b1f37b59169",
    "src/webpent/agents/validator/active_checks.py":
        "1678099ed48ee8e7a8c88b81a26d57aac1d78886099e3c964588ae4031e040ad",
}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    files = data.get("files") or {}
    for relpath, old_digest in REPINNED.items():
        absolute = ROOT / relpath
        if not absolute.is_file():
            print(f"[authority-repin] MISSING file: {relpath}")
            return 1
        current = files.get(relpath)
        if current != old_digest:
            print(
                f"[authority-repin] UNEXPECTED manifest state for {relpath}: "
                f"expected the stale {old_digest[:16]}, found "
                f"{str(current)[:16]} — re-run the measurement, do not guess")
            return 1
        new_digest = _sha256(absolute)
        files[relpath] = new_digest
        print(f"[authority-repin] {relpath}: {old_digest[:16]} -> "
              f"{new_digest[:16]}")
    data["files"] = files
    data["provenance"] = (
        str(data.get("provenance", ""))
        + " | UM-DR-54 (2026-11-29): two stale entries re-pinned by "
        "scripts/umdr54_authority_manifest_repin.py — causal_guard.py + "
        "active_checks.py changed at 5a7e511 (UMDR42 FINAL) without their "
        "entries; caught by the new push ritual's frozen-files check "
        "(no CI gate ever verified this manifest); the re-pinned bytes are "
        "origin/main's, validated by the green chain through v0.51.0."
    )
    MANIFEST.write_text(
        json.dumps(data, indent=1, ensure_ascii=False) + "\n",
        encoding="utf-8")
    # fail-closed self-verify
    reloaded = json.loads(MANIFEST.read_text(encoding="utf-8"))["files"]
    ok = all(reloaded[p] == _sha256(ROOT / p) for p in REPINNED)
    print(f"[authority-repin] verify={'OK' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
