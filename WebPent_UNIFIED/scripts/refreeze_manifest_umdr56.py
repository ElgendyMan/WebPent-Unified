#!/usr/bin/env python3
"""UM-DR-56 window — re-freeze the manifest (the declared thaws).

Follows the declared-refreeze convention (refreeze_manifest_umdr55.py
and its 50+ precedents): every thawed file's change was verified BEFORE
this re-pin — tests/test_umdr56_l14_l15_closure.py (the window's
contract tests: the xss twin's stored representation reaching dalfox,
the observed-session connector, the named 401 causes, the negative
verdicts reaching tool_verdicts, the snapshot export ban) +
tests/test_umdr55_candidate_supply.py (19, the 55 contract on the
widened ledger) + the two broad-exception gates.

Declared by this window (deliverables/umdr56/DRIFT_REGISTER.md):
  RE-PINNED (3, the declared thaws):
    1. src/webpent/agents/validator/api_class_transformer.py — the xss
       twin stores the plain string "xss" (model_copy bypasses pydantic
       validators; the raw enum member broke the registry lookup and
       dalfox never fired — battery-21 campaigns.txt:323).
    2. src/webpent/agents/validator/agent.py — the observed-session
       connector (ledger first, state session fallback), the named
       auth_401_cause, the negative-verdict recording (P1-critical: no
       broad except added).
    3. src/webpent/shared/candidate_supply.py — the observed-session
       map (values in-process ONLY, never in the snapshot), the
       observed_session_cookies accessor, the auth_cause verdict field.
  NEW PINS: NONE. Manifest floor holds (663 entries, 3 re-pins).
  REMOVED STALE ENTRIES: NONE.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "frozen_modules.sha256"

UMDR56_REPINNED_FILES = (
    "src/webpent/agents/validator/api_class_transformer.py",
    "src/webpent/agents/validator/agent.py",
    "src/webpent/shared/candidate_supply.py",
    # v0.54.0 re-bind (the release SSOT bump): __init__.py carries
    # __version__ and is pinned — re-pinned byte-verified in the same
    # declared release commit (the 740b2f5 pattern; declared in the
    # register's closeout section before execution).
    "src/webpent/__init__.py",
)

UMDR56_NEW_PINS: tuple[str, ...] = ()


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
        print(f"[refreeze-umdr56] manifest missing: {MANIFEST}")
        return 1
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    pinned = _load(MANIFEST)
    nonempty = [line for line in lines if line.strip()]
    if len(pinned) != len(nonempty):
        print("[refreeze-umdr56] duplicate manifest entries — abort")
        return 1

    changes: list[tuple[str, str, str]] = []
    new_pins: list[tuple[str, str]] = []

    for relpath in UMDR56_REPINNED_FILES:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr56] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            print(f"[refreeze-umdr56] NOT IN MANIFEST: {relpath}")
            return 1
        if old_hash == new_hash:
            print(f"[refreeze-umdr56] UNCHANGED (already pinned): {relpath}")
            continue
        pinned[relpath] = new_hash
        changes.append((relpath, old_hash, new_hash))

    for relpath in UMDR56_NEW_PINS:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr56] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            pinned[relpath] = new_hash
            new_pins.append((relpath, new_hash))

    if not changes and not new_pins:
        print("[refreeze-umdr56] nothing to do — manifest already current")
        return 0

    out_lines = [f"{digest}  {relpath}" for relpath, digest in pinned.items()]
    MANIFEST.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    verify = _load(MANIFEST)
    touched = {rel for rel, _, _ in changes} | {rel for rel, _ in new_pins}
    ok = all(verify[rel] == _sha256(REPO / rel) for rel in touched)
    for relpath, old, new in changes:
        print(f"[refreeze-umdr56] RE-PINNED {relpath}: {old[:12]} -> {new[:12]}")
    for relpath, digest in new_pins:
        print(f"[refreeze-umdr56] NEW PIN {relpath}: {digest}")
    print(f"[refreeze-umdr56] {len(changes)} re-pin(s) + {len(new_pins)} new "
          f"pin(s); entries {len(lines)} -> {len(out_lines)}; "
          f"verify={'OK' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
