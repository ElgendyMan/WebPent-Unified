#!/usr/bin/env python3
"""UM-DR-54 window — re-freeze the manifest (declared repins + new pins).

Follows the declared-refreeze convention (refreeze_manifest_umdr53.py
and its 50+ precedents): every thawed file's change was verified BEFORE
this re-pin — tests/test_umdr54_w1_api_class_transformer.py (16
contract tests) + tests/test_umdr54_w1_phase_meter.py (17) +
tests/test_umdr54_push_ritual.py (23) green locally, plus the consumer
regression batches (validator/lanes/http/unified-hunt suites, 198
tests) and the DR-009 inventory regen (records 1272 -> 1282, zero
removed identities, zero raw-transport, G-08 4/4 green).

Declared by this window (deliverables/umdr54/DRIFT_REGISTER.md):
  RE-PINNED (4, the declared thaws):
    1. src/webpent/agents/validator/agent.py — the E1 transformer
       wiring in validator_node (additive derivation only).
    2. src/webpent/shared/http.py — the E2 phase attribution call at
       the single transport increment point (measurement only).
    3. src/webpent/graph/builder.py — _trace_wrap enters the node's
       declared phase (the E2 node map).
    4. src/webpent/cli/unified_hunt.py — the campaign summary carries
       requests_used + phase_costs from the shared source (E2).
  NEW PINS (2, the window's new trust-chain modules):
    5. src/webpent/agents/validator/api_class_transformer.py — the
       deterministic api-class transformer (E1, path A; pin + sha256
       per the window's declared convention).
    6. src/webpent/shared/phase_meter.py — the phase-attributed
       request meter (E2).
  REMOVED STALE ENTRIES: NONE. Manifest floor holds.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "frozen_modules.sha256"

UMDR54_REPINNED_FILES = (
    "src/webpent/agents/validator/agent.py",
    "src/webpent/shared/http.py",
    "src/webpent/graph/builder.py",
    "src/webpent/cli/unified_hunt.py",
    # the v0.52.0 version re-bind (the a860b19 convention: the __init__
    # version SSOT bump is a declared thaw re-pinned in the SAME
    # version-declaring commit that moves every other SSOT)
    "src/webpent/__init__.py",
)

UMDR54_NEW_PINS = (
    "src/webpent/agents/validator/api_class_transformer.py",
    "src/webpent/shared/phase_meter.py",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    if not MANIFEST.exists():
        print(f"[refreeze-umdr54] manifest missing: {MANIFEST}")
        return 1
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    pinned = {
        parts[1]: parts[0]
        for parts in (line.split(maxsplit=1)
                      for line in lines if line.strip())
    }
    nonempty = [line for line in lines if line.strip()]
    if len(pinned) != len(nonempty):
        print("[refreeze-umdr54] duplicate manifest entries — abort")
        return 1

    changes: list[tuple[str, str, str]] = []
    new_pins: list[tuple[str, str]] = []

    for relpath in UMDR54_REPINNED_FILES:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr54] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            print(f"[refreeze-umdr54] NOT IN MANIFEST: {relpath}")
            return 1
        if old_hash == new_hash:
            print(f"[refreeze-umdr54] UNCHANGED (already pinned): {relpath}")
            continue
        pinned[relpath] = new_hash
        changes.append((relpath, old_hash, new_hash))

    for relpath in UMDR54_NEW_PINS:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr54] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash == new_hash:
            print(f"[refreeze-umdr54] ALREADY PINNED (current): {relpath}")
            continue
        if old_hash is not None:
            # pinned earlier in THIS window (e.g. the lint pass touched
            # the file after the first pin) — re-pin the reviewed bytes
            pinned[relpath] = new_hash
            changes.append((relpath, old_hash, new_hash))
            continue
        pinned[relpath] = new_hash
        new_pins.append((relpath, new_hash))

    if not changes and not new_pins:
        print("[refreeze-umdr54] nothing to do — manifest already current")
        return 0

    out_lines = [f"{digest}  {relpath}" for relpath, digest in pinned.items()]
    MANIFEST.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    verify = {
        parts[1]: parts[0]
        for parts in (line.split(maxsplit=1)
                      for line in MANIFEST.read_text().splitlines() if line.strip())
    }
    ok = all(
        verify[rel] == _sha256(REPO / rel)
        for rel in {rel for rel, _, _ in changes} | {rel for rel, _ in new_pins}
    )
    for relpath, old, new in changes:
        print(f"[refreeze-umdr54] RE-PINNED {relpath}: {old[:12]} -> {new[:12]}")
    for relpath, digest in new_pins:
        print(f"[refreeze-umdr54] NEW PIN {relpath}: {digest[:12]}")
    print(f"[refreeze-umdr54] {len(changes)} re-pin(s) + {len(new_pins)} new "
          f"pin(s); entries {len(lines)} -> {len(out_lines)}; "
          f"verify={'OK' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
