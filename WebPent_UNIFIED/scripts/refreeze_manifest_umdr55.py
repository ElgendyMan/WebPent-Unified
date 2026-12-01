#!/usr/bin/env python3
"""UM-DR-55 window — re-freeze the manifest (declared repins + new pins).

Follows the declared-refreeze convention (refreeze_manifest_umdr54.py and
its 50+ precedents): every thawed file's change was verified BEFORE this
re-pin — tests/test_umdr55_candidate_supply.py (the window's contract
tests: ledger, widened transformer, JSON body path, validator wiring,
campaign record) + tests/test_umdr54_w1_api_class_transformer.py (16,
the 54 contract with an empty ledger) + the two broad-exception gates.

Declared by this window (deliverables/umdr55/DRIFT_REGISTER.md):
  RE-PINNED (5, the declared thaws):
    1. src/webpent/shared/http.py — the passive capture call in BOTH
       response hooks (measurement only; P1-critical: no broad except).
    2. src/webpent/agents/validator/api_class_transformer.py — the
       widened Rules S/X reading the supply ledger, the :xss id suffix,
       the canonical canary payload, the supply evidence block.
    3. src/webpent/agents/validator/agent.py — the ledger feed, the xss
       dispatch, bullet-identity dedupe, body_is_json pass-through, the
       verdict counting point (P1-critical: no broad except).
    4. src/webpent/tools/exploitation/sqlmap.py — raw JSON body +
       Content-Type, invocation counting, raw output in both verdicts.
    5. src/webpent/tools/exploitation/dalfox.py — same three.
  NEW PINS (1, the window's new module):
    6. src/webpent/shared/candidate_supply.py — the candidate-supply
       ledger (pin + sha256 per the window's declared convention).
  REMOVED STALE ENTRIES: NONE. Manifest floor holds.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "frozen_modules.sha256"

UMDR55_REPINNED_FILES = (
    "src/webpent/shared/http.py",
    "src/webpent/agents/validator/api_class_transformer.py",
    "src/webpent/agents/validator/agent.py",
    "src/webpent/tools/exploitation/sqlmap.py",
    "src/webpent/tools/exploitation/dalfox.py",
)

UMDR55_NEW_PINS = (
    "src/webpent/shared/candidate_supply.py",
    # v0.53.0 re-bind (the release SSOT bump): __init__.py carries
    # __version__ and is pinned — re-pinned byte-verified in the same
    # declared release commit (the 1ef5632 pattern).
    "src/webpent/__init__.py",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load(path: Path) -> dict[str, str]:
    return {
        parts[1]: parts[0]
        for parts in (line.split(maxsplit=1)
                      for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    }


def main() -> int:
    if not MANIFEST.exists():
        print(f"[refreeze-umdr55] manifest missing: {MANIFEST}")
        return 1
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    pinned = _load(MANIFEST)
    nonempty = [line for line in lines if line.strip()]
    if len(pinned) != len(nonempty):
        print("[refreeze-umdr55] duplicate manifest entries — abort")
        return 1

    changes: list[tuple[str, str, str]] = []
    new_pins: list[tuple[str, str]] = []

    for relpath in UMDR55_REPINNED_FILES:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr55] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            print(f"[refreeze-umdr55] NOT IN MANIFEST: {relpath}")
            return 1
        if old_hash == new_hash:
            print(f"[refreeze-umdr55] UNCHANGED (already pinned): {relpath}")
            continue
        pinned[relpath] = new_hash
        changes.append((relpath, old_hash, new_hash))

    for relpath in UMDR55_NEW_PINS:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr55] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash == new_hash:
            print(f"[refreeze-umdr55] ALREADY PINNED (current): {relpath}")
            continue
        if old_hash is not None:
            # pinned earlier in THIS window — re-pin the reviewed bytes
            pinned[relpath] = new_hash
            changes.append((relpath, old_hash, new_hash))
            continue
        pinned[relpath] = new_hash
        new_pins.append((relpath, new_hash))

    if not changes and not new_pins:
        print("[refreeze-umdr55] nothing to do — manifest already current")
        return 0

    out_lines = [f"{digest}  {relpath}" for relpath, digest in pinned.items()]
    MANIFEST.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    verify = _load(MANIFEST)
    touched = {rel for rel, _, _ in changes} | {rel for rel, _ in new_pins}
    ok = all(verify[rel] == _sha256(REPO / rel) for rel in touched)
    for relpath, old, new in changes:
        print(f"[refreeze-umdr55] RE-PINNED {relpath}: {old[:12]} -> {new[:12]}")
    for relpath, digest in new_pins:
        print(f"[refreeze-umdr55] NEW PIN {relpath}: {digest}")
    print(f"[refreeze-umdr55] {len(changes)} re-pin(s) + {len(new_pins)} new "
          f"pin(s); entries {len(lines)} -> {len(out_lines)}; "
          f"verify={'OK' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
