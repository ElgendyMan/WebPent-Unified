#!/usr/bin/env python3
"""UM-DR-55 — re-bind BUILD_INFO provenance.manifest_digest (byte-preserving).

Only the digest value inside BUILD_INFO.json changes; every other byte of
the file (indentation, key order, trailing newline) stays exactly as
committed, so the re-freeze commit touches one key and nothing else.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BI = ROOT / "BUILD_INFO.json"
MANIFEST = ROOT / "frozen_modules.sha256"


def main() -> int:
    digest = hashlib.sha256(MANIFEST.read_bytes()).hexdigest()
    text = BI.read_text(encoding="utf-8")
    old = (json.loads(text).get("provenance") or {}).get("manifest_digest")
    if old == digest:
        print(f"[bind-digest] already current: {digest[:12]}")
        return 0
    match = re.search(r'"manifest_digest":\s*"([0-9a-f]*)"', text)
    if not match:
        print("[bind-digest] provenance.manifest_digest not found — abort")
        return 1
    BI.write_text(text[: match.start(1)] + digest + text[match.end(1):], encoding="utf-8")
    print(f"[bind-digest] manifest_digest {str(old)[:12]} -> {digest[:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
