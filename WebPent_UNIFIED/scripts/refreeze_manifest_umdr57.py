#!/usr/bin/env python3
"""UM-DR-57 window — re-freeze the manifest (the declared thaws).

Follows the declared-refreeze convention (refreeze_manifest_umdr56.py and
its 50+ precedents): every thawed file's change was verified BEFORE this
re-pin — tests/test_umdr57_identity_acquisition.py (the window's contract
tests: discovery from the crawl's recorded surface, the one synthetic
account, the learned-field refusal, the measured session transport, the
BLOCKED causes, the ledger's in-process-only authorization material, the
validator threading, the wrapper argv and the raw-output redaction) +
tests/test_umdr56_l14_l15_closure.py (the 56 contract on the widened
validator and ledger) + tests/test_umdr55_candidate_supply.py.

Declared by this window (deliverables/umdr57/DRIFT_REGISTER.md, W1):
  RE-PINNED (9 — 7 in round 1, 2 in the field-measured round 2):
    1. src/webpent/config/settings.py — the synthetic_identity_acquisition_enabled
       opt-in (default OFF).
    2. src/webpent/graph/builder.py — the post-crawler route passes through the
       identity node under the new flag (the pre-auth seam unchanged).
    3. src/webpent/shared/identity_provisioning.py — the node runs the generic
       acquisition first under the new flag; round 3 (battery #26 measured the
       node reading the ingress alias ``target_url``, which the real initial
       state never writes — the URL lives on ``target``): the node resolves
       the URL by the declared key ladder (``_declared_target_url``).
    4. src/webpent/shared/candidate_supply.py — the observed authorization
       material (in-process ONLY, never in the snapshot) + its accessor.
    5. src/webpent/tools/exploitation/sqlmap.py — optional extra_headers
       (--headers) + the session-value redaction of the logged argv and the
       recorded raw output; round 4 (battery #27 measured two false
       deterministic markers): the "appears to be" confirmation pattern
       requires "injectable" on the same line.
    6. src/webpent/tools/exploitation/dalfox.py — optional extra_headers (-H)
       + the same redaction.
    7. src/webpent/agents/validator/agent.py — the header threading, the
       session_headers_threaded evidence flag (P1-critical: no broad except
       added).
    9. src/webpent/state/state.py — round 2 (battery #25 measured that an
       undeclared update key is dropped silently): the declared seat of the
       acquisition record (paths, field names, status codes, counts only).
    10. src/webpent/cli/unified_hunt.py — round 2: the hunt summary carries
       the acquisition record so a campaign script can write it.
  NEW PIN (1 — a scope completion, NOT a thaw; never frozen before):
    11. src/webpent/shared/identity_acquisition.py — the transport-boundary
       handlers (each names its outcome) join the hash-pinned set: the
       reviewed-handler mechanism the ACCEPTED_EXCEPTIONS_REGISTER gate
       itself names (never a register widening).
  REMOVED STALE ENTRIES: NONE.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "frozen_modules.sha256"

UMDR57_REPINNED_FILES = (
    "src/webpent/config/settings.py",
    "src/webpent/graph/builder.py",
    "src/webpent/shared/identity_provisioning.py",
    "src/webpent/shared/candidate_supply.py",
    "src/webpent/tools/exploitation/sqlmap.py",
    "src/webpent/tools/exploitation/dalfox.py",
    "src/webpent/agents/validator/agent.py",
    # round 2 (field-measured after battery #25)
    "src/webpent/state/state.py",
    "src/webpent/cli/unified_hunt.py",
    # W2 (declared thaw, register W2/E1-b): the chain node resolves the
    # target URL by the declared-key ladder, not the never-written alias
    "src/webpent/production/attack_chains_node.py",
    # E6 (declared thaw, the v0.55.0 SSOT re-bind): __init__.py carries
    # __version__ and is pinned — re-pinned in the release commit itself
    "src/webpent/__init__.py",
)

UMDR57_NEW_PINS: tuple[str, ...] = (
    "src/webpent/shared/identity_acquisition.py",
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
        print(f"[refreeze-umdr57] manifest missing: {MANIFEST}")
        return 1
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    pinned = _load(MANIFEST)
    nonempty = [line for line in lines if line.strip()]
    if len(pinned) != len(nonempty):
        print("[refreeze-umdr57] duplicate manifest entries — abort")
        return 1

    changes: list[tuple[str, str, str]] = []
    new_pins: list[tuple[str, str]] = []

    for relpath in UMDR57_REPINNED_FILES:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr57] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            print(f"[refreeze-umdr57] NOT IN MANIFEST: {relpath}")
            return 1
        if old_hash == new_hash:
            print(f"[refreeze-umdr57] UNCHANGED (already pinned): {relpath}")
            continue
        pinned[relpath] = new_hash
        changes.append((relpath, old_hash, new_hash))

    for relpath in UMDR57_NEW_PINS:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr57] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            pinned[relpath] = new_hash
            new_pins.append((relpath, new_hash))

    if not changes and not new_pins:
        print("[refreeze-umdr57] nothing to do — manifest already current")
        return 0

    out_lines = [f"{digest}  {relpath}" for relpath, digest in pinned.items()]
    MANIFEST.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    verify = _load(MANIFEST)
    touched = {rel for rel, _, _ in changes} | {rel for rel, _ in new_pins}
    ok = all(verify[rel] == _sha256(REPO / rel) for rel in touched)
    for relpath, old, new in changes:
        print(f"[refreeze-umdr57] RE-PINNED {relpath}: {old[:12]} -> {new[:12]}")
    for relpath, digest in new_pins:
        print(f"[refreeze-umdr57] NEW PIN {relpath}: {digest}")
    print(f"[refreeze-umdr57] {len(changes)} re-pin(s) + {len(new_pins)} new "
          f"pin(s); entries {len(lines)} -> {len(out_lines)}; "
          f"verify={'OK' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
