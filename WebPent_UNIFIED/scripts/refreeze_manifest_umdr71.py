#!/usr/bin/env python3
"""UM-DR-71 window — re-freeze the manifest (the declared thaws).

Follows the declared-refreeze convention (refreeze_manifest_umdr69.py
and its precedents): every thawed file's change was verified BEFORE
this re-pin — the window's own contract suites, named per file below.

Declared by this window (DRIFT_REGISTER.md, UM-DR-71 opening entry):
  RE-PINNED (the three declared thaws):
    1. src/webpent/shared/http_discovery.py — the recorded form gains
       its own structural facts additively (``field_types`` — each
       input's declared type, and ``enctype`` — the form's declared
       encoding); every existing reader of action/method/data is
       untouched. Proof: tests/test_umdr71_login_discovery.py.
    2. src/webpent/shared/identity_acquisition.py — the PROVISIONED
       path alone: the login-endpoint candidate discovery (the recorded
       forms with a password-typed field + the operator's optional
       declaration) and the login attempt's encoding per the recorded
       form (the PRG answer conventions included); the synthetic path
       and the JSON login stay byte-for-byte unchanged; the record's
       SCHEMA 1.1.0 -> 1.2.0 (additive evidence fields only). Proof:
       tests/test_umdr71_login_discovery.py.
    3. src/webpent/shared/identity_provisioning.py — the operator's
       identity file may carry the optional ``login_endpoint``
       declaration (read in memory only, recorded as a SOURCE never
       hidden). Proof: tests/test_umdr71_login_discovery.py.
  NEW PINS: none. REMOVED STALE ENTRIES: none.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "frozen_modules.sha256"
BUILD_INFO = REPO / "BUILD_INFO.json"

UMDR71_REPINNED_FILES = (
    "src/webpent/shared/http_discovery.py",
    "src/webpent/shared/identity_acquisition.py",
    "src/webpent/shared/identity_provisioning.py",
)

NOTE = (
    "UM-DR-71 (2026-12-30): declared thaw + same-commit re-pin of three "
    "PINNED files (the provisioned login opens the wall: http_discovery.py "
    "records the form's own field types + enctype additively, identity_"
    "acquisition.py's provisioned path discovers the login endpoint from "
    "the recorded surfaces or the operator's declaration and speaks the "
    "record's encoding — the synthetic path and the JSON login unchanged; "
    "identity_provisioning.py reads the operator's optional login_endpoint "
    "declaration in memory only — window 70's on-row measured the channel "
    "BLOCKED login_endpoint_not_discovered) — re-pinned in the same code "
    "commit; no other BUILD_INFO field moves."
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
        print("[refreeze-umdr71] duplicate manifest entries — abort")
        return 1

    changes: list[tuple[str, str, str]] = []
    for relpath in UMDR71_REPINNED_FILES:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr71] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            print(f"[refreeze-umdr71] NOT IN MANIFEST: {relpath}")
            return 1
        if old_hash == new_hash:
            print(f"[refreeze-umdr71] UNCHANGED (already pinned): {relpath}")
            continue
        pinned[relpath] = new_hash
        changes.append((relpath, old_hash, new_hash))
    if not changes:
        print("[refreeze-umdr71] nothing to do — manifest already current")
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
        print(f"[refreeze-umdr71] RE-PINNED {relpath}: {old[:12]} -> {new[:12]}")
    print(f"[refreeze-umdr71] {len(changes)} re-pin(s); entries {len(lines)} "
          f"-> {len(out_lines)}; verify={'OK' if ok else 'FAIL'}; "
          f"BUILD_INFO manifest_digest re-bound")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
