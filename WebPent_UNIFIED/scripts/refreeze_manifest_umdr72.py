#!/usr/bin/env python3
"""UM-DR-72 window — re-freeze the manifest (the declared thaw).

Follows the declared-refreeze convention (refreeze_manifest_umdr71.py and
its precedents): the thawed file's change was verified BEFORE this re-pin
— the window's own contract suites, named below.

Declared by this window (DRIFT_REGISTER.md, UM-DR-72 opening entry and
its fix-first addendum):
  RE-PINNED (the two declared thaws):
    1. src/webpent/shared/identity_provisioning.py — the operator's
       identity file may carry the optional ``entrypoint`` declaration; the
       dedicated reader ``read_declared_entrypoint`` returns that string
       ALONE (read in memory only; never a credential value returned,
       never persisted). Proof: tests/test_umdr72_entrypoint.py.
    2. src/webpent/shared/identity_acquisition.py — a DOCSTRING alone: the
       UM-DR-69 narrative named two of the labs by name, which the
       zero-knowledge gate forbids under src/ (the violation was masked by
       the battery's tee pipe since battery 66); the sentence now names no
       application. No code path changes. Proof:
       scripts/umdr49_zero_knowledge_gate.py (CLEAN) + the identity suites.
  NEW PINS: none. REMOVED STALE ENTRIES: none (entries 671 -> 671).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "frozen_modules.sha256"
BUILD_INFO = REPO / "BUILD_INFO.json"

UMDR72_REPINNED_FILES = (
    "src/webpent/shared/identity_provisioning.py",
    "src/webpent/shared/identity_acquisition.py",
)

NOTE = (
    "UM-DR-72 (2027-01-02): declared thaw + same-commit re-pin of ONE "
    "PINNED file (the opt-in manual wiring: identity_provisioning.py reads "
    "the operator's optional entrypoint declaration in memory only and "
    "hands that string alone to the campaign setup — the crawl starts where "
    "the surfaces are: window 71's on-row measured the session ACQUIRED at "
    "the battery's bare-root URL recording 0 surfaces -> 0 candidates) and "
    "identity_acquisition.py (a DOCSTRING alone — the UM-DR-69 narrative "
    "named two labs, which the zero-knowledge gate forbids under src/; the "
    "violation was masked by the battery's tee pipe since battery 66) — "
    "re-pinned in the same code commit; no other BUILD_INFO field moves."
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load(path: Path) -> dict[str, str]:
    return {
        parts[1]: parts[0]
        for parts in (
            line.split(maxsplit=1)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    }


def main() -> int:
    pinned = _load(MANIFEST)
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    nonempty = [line for line in lines if line.strip()]
    if len(pinned) != len(nonempty):
        print("[refreeze-umdr72] duplicate manifest entries — abort")
        return 1

    changes: list[tuple[str, str, str]] = []
    for relpath in UMDR72_REPINNED_FILES:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr72] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            print(f"[refreeze-umdr72] NOT IN MANIFEST: {relpath}")
            return 1
        if old_hash == new_hash:
            print(f"[refreeze-umdr72] UNCHANGED (already pinned): {relpath}")
            continue
        pinned[relpath] = new_hash
        changes.append((relpath, old_hash, new_hash))
    if not changes:
        print("[refreeze-umdr72] nothing to do — manifest already current")
        return 0

    out_lines = [f"{digest}  {relpath}" for relpath, digest in pinned.items()]
    MANIFEST.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    verify = _load(MANIFEST)
    ok = all(verify[rel] == _sha256(REPO / rel) for rel, _, _ in changes)

    bi = json.loads(BUILD_INFO.read_text(encoding="utf-8"))
    bi["provenance"]["manifest_digest"] = _sha256(MANIFEST)
    bi["provenance"]["manifest_digest_note"] = NOTE
    BUILD_INFO.write_text(json.dumps(bi, indent=2) + "\n", encoding="utf-8")

    for relpath, old, new in changes:
        print(f"[refreeze-umdr72] RE-PINNED {relpath}: {old[:12]} -> {new[:12]}")
    print(
        f"[refreeze-umdr72] {len(changes)} re-pin(s); entries {len(lines)} "
        f"-> {len(out_lines)}; verify={'OK' if ok else 'FAIL'}; "
        f"BUILD_INFO manifest_digest re-bound"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
