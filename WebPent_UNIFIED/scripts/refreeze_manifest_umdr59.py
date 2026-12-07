#!/usr/bin/env python3
"""UM-DR-59 window — re-freeze the manifest (the declared thaws).

Follows the declared-refreeze convention (refreeze_manifest_umdr58.py and
its 50+ precedents): every thawed file's change was verified BEFORE this
re-pin — the window's own contract suites, named per file below.

Declared by this window (deliverables/umdr59/DRIFT_REGISTER.md):
  RE-PINNED:
    1. src/webpent/production/autonomous_validation_v1.py — WP-3/WP-5: the
       five authorization/invariant families join the M4 principal-bound
       perimeter; the request facts the deterministic validators read are
       recorded ON the observation (the vault-bound principal alias, the
       submitted parameter, the state model declared before probing, the
       structure of a presented bearer token); a deterministic family's
       identity binds through its validator's evidence contract. Proof:
       tests/test_umdr59_seed_campaign.py (the end-to-end seeded campaign on
       both twins) + tests/test_umdr59_deterministic_family_validators.py.
    2. src/webpent/production/experiment_fabric.py — WP-3: the eight
       deterministic families' entries in EXPERIMENT_REGISTRY. Proof: the
       same two suites (every supplied hypothesis executes through the
       registry entry on the real HTTP path).
    3. src/webpent/production/validators.py — WP-3: the eight families in
       the canonical validator table, at import and through the lazy heal
       (the table no longer depends on the import order). Proof:
       tests/test_umdr59_deterministic_family_validators.py (the
       registration class) + tests/test_umdr59_seed_campaign.py (the
       order that exposed the dependence).
  NEW PIN (a scope completion, NOT a thaw; never frozen before):
    4. src/webpent/production/deterministic_family_validators.py — WP-3:
       the deterministic priority-family validators (pure computation over
       a recorded triple; no file, network or subprocess I/O — DR-009).
       Proof: tests/test_umdr59_deterministic_family_validators.py.
  ROUND 3 (the v0.57.0 publication, 2026-12-07):
    5. src/webpent/__init__.py — the version SSOT re-bind (0.56.0 ->
       0.57.0), the declared thaw of the one byte the version pins;
       no I/O, no behaviour. Proof: the three version-pinning tests
       (tests/test_umdr38_1_acceptance.py,
       tests/test_umdr36_1_build_info_provenance.py,
       tests/test_umdr53_publication_coherence.py) + the ritual's
       version-SSOT check itself.
  REMOVED STALE ENTRIES: NONE.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "frozen_modules.sha256"

UMDR59_REPINNED_FILES = (
    "src/webpent/production/autonomous_validation_v1.py",
    "src/webpent/production/experiment_fabric.py",
    "src/webpent/production/validators.py",
    # round 3 (the v0.57.0 publication): the version SSOT re-bind
    "src/webpent/__init__.py",
)
UMDR59_NEW_PINS: tuple[str, ...] = (
    "src/webpent/production/deterministic_family_validators.py",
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
        print(f"[refreeze-umdr59] manifest missing: {MANIFEST}")
        return 1
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    pinned = _load(MANIFEST)
    nonempty = [line for line in lines if line.strip()]
    if len(pinned) != len(nonempty):
        print("[refreeze-umdr59] duplicate manifest entries — abort")
        return 1

    changes: list[tuple[str, str, str]] = []
    new_pins: list[tuple[str, str]] = []

    for relpath in UMDR59_REPINNED_FILES:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr59] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            print(f"[refreeze-umdr59] NOT IN MANIFEST: {relpath}")
            return 1
        if old_hash == new_hash:
            print(f"[refreeze-umdr59] UNCHANGED (already pinned): {relpath}")
            continue
        pinned[relpath] = new_hash
        changes.append((relpath, old_hash, new_hash))

    for relpath in UMDR59_NEW_PINS:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr59] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            pinned[relpath] = new_hash
            new_pins.append((relpath, new_hash))
        elif old_hash != new_hash:
            print(f"[refreeze-umdr59] NEW PIN ALREADY DRIFTED: {relpath}")
            return 1

    if not changes and not new_pins:
        print("[refreeze-umdr59] nothing to do — manifest already current")
        return 0

    out_lines = [f"{digest}  {relpath}" for relpath, digest in pinned.items()]
    MANIFEST.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    verify = _load(MANIFEST)
    touched = {rel for rel, _, _ in changes} | {rel for rel, _ in new_pins}
    ok = all(verify[rel] == _sha256(REPO / rel) for rel in touched)
    for relpath, old, new in changes:
        print(f"[refreeze-umdr59] RE-PINNED {relpath}: {old[:12]} -> {new[:12]}")
    for relpath, digest in new_pins:
        print(f"[refreeze-umdr59] NEW PIN {relpath}: {digest}")
    print(f"[refreeze-umdr59] {len(changes)} re-pin(s) + {len(new_pins)} new "
          f"pin(s); entries {len(lines)} -> {len(out_lines)}; "
          f"verify={'OK' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
