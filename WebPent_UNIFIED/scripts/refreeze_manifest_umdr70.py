#!/usr/bin/env python3
"""UM-DR-70 window — re-freeze the manifest (the declared thaw + the new pin).

Follows the declared-refreeze convention (refreeze_manifest_umdr59.py
and its 50+ precedents): every thawed file's change was verified BEFORE
this re-pin — the window's own contract suites, named per file below.

Declared by this window (DRIFT_REGISTER.md, UM-DR-70 opening entry):
  RE-PINNED (the ONLY declared thaw):
    1. src/webpent/agents/validator/agent.py — the bridge's wiring in
       ``validator_node``: the ``bridge_form_surfaces`` call beside the
       existing derivation block, the same dedupe by id and by bullet
       identity, fail-soft. Proof: tests/test_umdr70_form_surface_bridge.py
       (the validator-wiring, blind-campaign and idempotency contracts).
  NEW PINS (the first code of the window):
    2. src/webpent/agents/validator/form_surface_bridge.py — the general
       form bridge: a pure function of the crawl's recorded form surfaces
       and the candidate-supply ledger; a transient ``api_issue``-shaped
       carrier per authenticated form surface handed to the UNCHANGED
       transformer (``derive_sqli_candidates``); only the transformer's
       derived ``Pending`` candidates join ``findings``.
       Proof: tests/test_umdr70_form_surface_bridge.py (23 contracts:
       the named rejections, the bound, the zero-knowledge literals, the
       session law, purity and determinism).
  NOT touched, NOT re-pinned: api_class_transformer.py and
  candidate_supply.py (lines 661 and 663 of the manifest — verified
  unchanged by this script's output).
  REMOVED STALE ENTRIES: none.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "frozen_modules.sha256"
BUILD_INFO = REPO / "BUILD_INFO.json"

UMDR70_REPINNED_FILES = (
    "src/webpent/agents/validator/agent.py",
)

UMDR70_NEW_PINS = (
    "src/webpent/agents/validator/form_surface_bridge.py",
)

# the two frozen modules the window reads and never edits — asserted by
# this script (their digests must equal the manifest's, before AND after)
UMDR70_UNTOUCHED = (
    "src/webpent/agents/validator/api_class_transformer.py",
    "src/webpent/shared/candidate_supply.py",
)

NOTE = (
    "UM-DR-70 (2026-12-25): declared thaw + same-commit re-pin of ONE "
    "PINNED file (src/webpent/agents/validator/agent.py — the general "
    "form bridge's wiring in validator_node beside the existing "
    "derivation block; battery 66 measured 46/49 recorded injection "
    "points and zero candidates on the form-based labs) and ONE NEW PIN "
    "(src/webpent/agents/validator/form_surface_bridge.py — the pure "
    "bridge module); api_class_transformer.py and candidate_supply.py "
    "NOT touched (the transformer stays a pure function on the ledger "
    "and receives the new candidates as it receives the existing ones) "
    "— re-pinned in the same code commit; no other BUILD_INFO field moves."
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
    if not MANIFEST.exists():
        print(f"[refreeze-umdr70] manifest missing: {MANIFEST}")
        return 1
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    pinned = _load(MANIFEST)
    nonempty = [line for line in lines if line.strip()]
    if len(pinned) != len(nonempty):
        print("[refreeze-umdr70] duplicate manifest entries — abort")
        return 1

    # the untouched frozen modules must equal their pins BEFORE anything moves
    stale = []
    for rel in UMDR70_UNTOUCHED:
        if rel not in pinned:
            print(f"[refreeze-umdr70] NOT IN MANIFEST: {rel}")
            return 1
        if pinned[rel] != _sha256(REPO / rel):
            stale.append(rel)
    if stale:
        print("[refreeze-umdr70] ABORT — a NOT-declared frozen module "
              "differs from its pin:", stale)
        return 1

    changes: list[tuple[str, str, str]] = []
    new_pins: list[tuple[str, str]] = []

    for relpath in UMDR70_REPINNED_FILES:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr70] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            print(f"[refreeze-umdr70] NOT IN MANIFEST: {relpath}")
            return 1
        if old_hash == new_hash:
            print(f"[refreeze-umdr70] UNCHANGED (already pinned): {relpath}")
            continue
        pinned[relpath] = new_hash
        changes.append((relpath, old_hash, new_hash))

    for relpath in UMDR70_NEW_PINS:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr70] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash == new_hash:
            print(f"[refreeze-umdr70] ALREADY PINNED (current): {relpath}")
            continue
        if old_hash is not None:
            # pinned earlier in THIS window — re-pin the reviewed bytes
            pinned[relpath] = new_hash
            changes.append((relpath, old_hash, new_hash))
            continue
        pinned[relpath] = new_hash
        new_pins.append((relpath, new_hash))

    if not changes and not new_pins:
        print("[refreeze-umdr70] nothing to do — manifest already current")
        return 0

    out_lines = [f"{digest}  {relpath}" for relpath, digest in pinned.items()]
    MANIFEST.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    verify = _load(MANIFEST)
    touched = {rel for rel, _, _ in changes} | {rel for rel, _ in new_pins}
    ok = all(verify[rel] == _sha256(REPO / rel) for rel in touched)
    ok = ok and all(verify[rel] == pinned[rel] for rel in UMDR70_UNTOUCHED)

    bi = json.loads(BUILD_INFO.read_text(encoding="utf-8"))
    bi["provenance"]["manifest_digest"] = _sha256(MANIFEST)
    bi["provenance"]["manifest_digest_note"] = NOTE
    BUILD_INFO.write_text(json.dumps(bi, indent=2) + "\n", encoding="utf-8")

    for relpath, old, new in changes:
        print(f"[refreeze-umdr70] RE-PINNED {relpath}: {old[:12]} -> {new[:12]}")
    for relpath, digest in new_pins:
        print(f"[refreeze-umdr70] NEW PIN {relpath}: {digest}")
    for relpath in UMDR70_UNTOUCHED:
        print(f"[refreeze-umdr70] UNTOUCHED (pin stands): {relpath}: "
              f"{pinned[relpath][:12]}")
    print(f"[refreeze-umdr70] {len(changes)} re-pin(s) + {len(new_pins)} new "
          f"pin(s); entries {len(lines)} -> {len(out_lines)}; "
          f"verify={'OK' if ok else 'FAIL'}; "
          f"BUILD_INFO manifest_digest re-bound")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
