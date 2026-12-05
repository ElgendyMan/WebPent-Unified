#!/usr/bin/env python3
"""UM-DR-58 — the authority-manifest re-pin for the declared seal thaw.

What happened (measured): the push ritual's frozen-files check failed on
ONE entry of docs/integration/WEBPENT_AUTHORITY_MANIFEST.json —

  - src/webpent/models/proof_bundle.py
        manifest 2f429b3c… -> actual 4dea7b57…

Root cause: WP-b's declared re-freeze round re-pinned
frozen_modules.sha256 (664 -> 665 entries, the manifest CI verifies) but
the authority manifest — the 13-file trust core only the RITUAL
verifies (scripts/verify_frozen_manifest.py; no CI gate runs it, the
exact gap UM-DR-54's first catch documented) — was not in the declared
re-freeze checklist of protocol 53 as written in the register's D0. The
register now names it (D5): every thaw of an authority-listed file
re-pins BOTH manifests in the same round.

The fix (declared): re-pin the one entry to the CURRENT bytes — the
reviewed, locally-gated WP-b bytes (1032 tests, honesty PASS) that
carry the authenticity key lifecycle. No source file changes: this
corrects a RECORD to match reviewed code, exactly the 54 precedent.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "docs" / "integration" / "WEBPENT_AUTHORITY_MANIFEST.json"

REPINNED = {
    "src/webpent/models/proof_bundle.py":
        "2f429b3c4c3ef205f471d53163ccee89a773bcd8fe7154f02b6e2eca0f513110",
}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    files = data.get("files") or {}
    for relpath, old_digest in REPINNED.items():
        absolute = ROOT / relpath
        if not absolute.is_file():
            print(f"[authority-repin-58] MISSING file: {relpath}")
            return 1
        current = files.get(relpath)
        if current != old_digest:
            print(
                f"[authority-repin-58] UNEXPECTED manifest state for {relpath}: "
                f"expected the stale {old_digest[:16]}, found "
                f"{str(current)[:16]} — re-run the measurement, do not guess")
            return 1
        new_digest = _sha256(absolute)
        files[relpath] = new_digest
        print(f"[authority-repin-58] {relpath}: {old_digest[:16]} -> "
              f"{new_digest[:16]}")
    data["files"] = files
    data["provenance"] = (
        str(data.get("provenance", ""))
        + " | UM-DR-58 (2026-12-05): one entry re-pinned by "
        "scripts/umdr58_authority_manifest_repin.py — proof_bundle.py, "
        "the declared WP-b thaw of the canonical seal (the authenticity "
        "key lifecycle); the frozen manifest was re-pinned in the same "
        "round (664 -> 665 entries) but this authority record was not, "
        "caught by the ritual's frozen-files check; protocol 53's "
        "re-freeze checklist now names BOTH manifests (register D5)."
    )
    MANIFEST.write_text(
        json.dumps(data, indent=1, ensure_ascii=False) + "\n",
        encoding="utf-8")

    verify = subprocess_run_verify()
    print(verify)
    if "OK" not in verify:
        print("ABORT: the authority manifest does not verify after the re-pin")
        return 1
    print(f"OK: authority manifest re-pinned; {len(files)} entries verify")
    return 0


def subprocess_run_verify() -> str:
    import subprocess
    import sys
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "verify_frozen_manifest.py")],
        capture_output=True, text=True, cwd=ROOT)
    return (proc.stdout + proc.stderr).strip().splitlines()[-1]


if __name__ == "__main__":
    raise SystemExit(main())
