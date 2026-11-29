#!/usr/bin/env python3
"""UMDR-53 window close — re-freeze the window-modified frozen file.

Follows the declared-refreeze convention (refreeze_manifest_umdr42.py
and its 50+ precedents): the thawed file's change was verified BEFORE
the re-pin — tests/test_umdr53_w2_composite_chains.py (20 contract tests) +
tests/test_umdr53_w3_request_counter.py (3) + the m1a transport
suite green locally, and the field batteries 14-17 green through
the pipeline; the previous thaw declaration (UM-DR-44) is closed
by this re-pin. Original header: 20 contract
tests green: the executable composite emission, the same-deterministic-
ids upgrade, the honest composite verdicts, the chain repeat-guard)
plus the phase D + consumers suite (68) green locally, and the field
batteries 14-17 green through the pipeline (run 46247304246 et al).
"""
from __future__ import annotations

import hashlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "frozen_modules.sha256"

UMDR53_REPINNED_FILES = (
    # B1 (§4): the pool emission upgraded to the executable composite
    # form — composite_chain_hypotheses replaces chain_hypotheses in
    # the import list + the emission call + the summary's engine mark.
    "src/webpent/production/attack_chains_node.py",
    # C1 (§5): the deterministic outbound request counter — the two
    # transports' count call + the lock-guarded module counter; verified
    # by tests/test_umdr53_w3_request_counter.py (3) + the transport
    # rate-ceiling suite.
    "src/webpent/shared/http.py",
    # the v0.51.0 release-line bump: __version__ is a version SSOT that
    # changes every release (pyproject + CHANGELOG + BUILD_INFO with it,
    # all verified by the version gates); closes the stale UM-DR-48 thaw
    # this file was still riding.
    "src/webpent/__init__.py",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    if not MANIFEST.exists():
        print(f"[refreeze-umdr53] manifest missing: {MANIFEST}")
        return 1
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    pinned = {
        parts[1]: parts[0]
        for parts in (line.split(maxsplit=1)
                      for line in lines if line.strip())
    }
    changes: list[tuple[str, str, str]] = []
    for relpath in UMDR53_REPINNED_FILES:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr53] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            print(f"[refreeze-umdr53] NOT IN MANIFEST (skip): {relpath}")
            continue
        if old_hash == new_hash:
            print(f"[refreeze-umdr53] UNCHANGED (already pinned): {relpath}")
            continue
        pinned[relpath] = new_hash
        changes.append((relpath, old_hash or "-", new_hash))
    if not changes:
        print("[refreeze-umdr53] nothing to re-pin — manifest already current")
        return 0
    out_lines = [
        f"{pinned[line.split(maxsplit=1)[1]]}  {line.split(maxsplit=1)[1]}"
        if line.split(maxsplit=1)[1] in {rel for rel, _, _ in changes} else line
        for line in lines if line.strip()
    ]
    MANIFEST.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    verify = {
        parts[1]: parts[0]
        for parts in (line.split(maxsplit=1)
                      for line in MANIFEST.read_text().splitlines() if line.strip())
    }
    ok = all(verify[rel] == _sha256(REPO / rel) for rel, _, _ in changes)
    for relpath, old, new in changes:
        print(f"[refreeze-umdr53] RE-PINNED {relpath}: {old[:12]} -> {new[:12]}")
    print(f"[refreeze-umdr53] {len(changes)} file(s) re-pinned; "
          f"verify={'OK' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
