#!/usr/bin/env python3
"""UM-DR-69 window — re-freeze the manifest (the declared thaws).

Follows the declared-refreeze convention (refreeze_manifest_umdr59.py
and its 50+ precedents): every thawed file's change was verified BEFORE
this re-pin — the window's own contract suites, named per file below.

Declared by this window (DRIFT_REGISTER.md, UM-DR-69 opening entry):
  RE-PINNED (the three declared thaws):
    1. src/webpent/shared/identity_acquisition.py — the
       operator-provisioned legal-identity channel beside the synthetic
       registration path: ``acquire_provisioned_identity`` (login-only,
       the application's own login function, the same generic
       vocabulary), STATUS_ACQUIRED, and the record's channel label.
       Proof: tests/test_umdr69_provisioned_identity.py.
    2. src/webpent/shared/identity_provisioning.py — the node's
       precedence (the provisioned identity first, the synthetic path
       the unchanged fallback, the failed attempt recorded in
       ``provisioned_attempt`` — never hidden) and the operator file's
       in-memory reader. Proof: tests/test_umdr69_provisioned_identity.py.
    3. src/webpent/config/settings.py — the one field
       ``authorized_identity_file`` (the operator's engagement-scoped
       channel; default empty = off). Proof:
       tests/test_umdr69_provisioned_identity.py (the alias + default).
  NEW PINS: none. REMOVED STALE ENTRIES: none.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "frozen_modules.sha256"
BUILD_INFO = REPO / "BUILD_INFO.json"

UMDR69_REPINNED_FILES = (
    "src/webpent/shared/identity_acquisition.py",
    "src/webpent/shared/identity_provisioning.py",
    "src/webpent/config/settings.py",
)

NOTE = (
    "UM-DR-69 (2026-12-25): declared thaw + same-commit re-pin of three "
    "PINNED files (the operator-provisioned legal-identity channel: "
    "identity_acquisition.py's login-only acquisition, identity_"
    "provisioning.py's node precedence + honest fallback record, "
    "settings.py's authorized_identity_file field — the umdr68-era "
    "batteries measured the no-registration apps BLOCKED at "
    "registration_endpoint_not_discovered, never behind the wall) — "
    "re-pinned in the same code commit; no other BUILD_INFO field moves."
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load(path: Path) -> dict[str, str]:
    return {
        parts[1]: parts[0]
        for parts in (line.split(maxsplit=1)
                      for line in path.read_text(encoding="utf-8").splitlines()
                      if line.strip())
    }


def main() -> int:
    pinned = _load(MANIFEST)
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    nonempty = [line for line in lines if line.strip()]
    if len(pinned) != len(nonempty):
        print("[refreeze-umdr69] duplicate manifest entries — abort")
        return 1

    changes: list[tuple[str, str, str]] = []
    for relpath in UMDR69_REPINNED_FILES:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr69] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            print(f"[refreeze-umdr69] NOT IN MANIFEST: {relpath}")
            return 1
        if old_hash == new_hash:
            print(f"[refreeze-umdr69] UNCHANGED (already pinned): {relpath}")
            continue
        pinned[relpath] = new_hash
        changes.append((relpath, old_hash, new_hash))
    if not changes:
        print("[refreeze-umdr69] nothing to do — manifest already current")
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
        print(f"[refreeze-umdr69] RE-PINNED {relpath}: {old[:12]} -> {new[:12]}")
    print(f"[refreeze-umdr69] {len(changes)} re-pin(s); entries {len(lines)} "
          f"-> {len(out_lines)}; verify={'OK' if ok else 'FAIL'}; "
          f"BUILD_INFO manifest_digest re-bound")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
