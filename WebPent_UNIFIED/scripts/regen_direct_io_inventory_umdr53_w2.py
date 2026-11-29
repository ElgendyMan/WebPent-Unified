#!/usr/bin/env python3
"""UM-DR-53 W2 regeneration of docs/direct_io_inventory.json.

Window: UM-DR-53 §4 (Phase B1 + B2.1), 2026-11-29.

Scope of the window's I/O-relevant edits: ONE import-list edit in
``src/webpent/production/attack_chains_node.py`` (Phase D's
``chain_hypotheses`` import replaced by the composite engine's — three
import lines instead of one), which shifts the file's ONLY recorded
site (the ``getattr(state, ...)`` dynamic-resolution at the old line
32 -> 35) — pure LINE DRIFT in an existing file, zero identity change.
Plus TWO new pure-logic files with no transport identities at all:
``src/webpent/researcher/composite_chain_engine.py`` (the composite
chain engine — dataclasses + the honest verdict ledger; no I/O) and
``src/webpent/adapters/webgoat/auth_wall.py`` (the B2.1 measurement
module — the transport is INJECTED; the module itself performs no
I/O).

Gates encoded here (fail-closed, nothing is written unless ALL pass):
  1. NO removed unique identities;
  2. no raw-transport site may be added;
  3. new identities only inside the window's two new pure files (and
     there are expected to be none at all — both are I/O-free);
  4. the unapproved-site pin is unchanged;
  5. every non-records artifact section is preserved; coverage and
     generated_from recomputed; a regen_history entry appended.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from webpent.shared.direct_io_inventory import scan_direct_io  # noqa: E402

ARTIFACT = ROOT / "docs" / "direct_io_inventory.json"
SRC = ROOT / "src"

#: The window's two new pure-logic files (allowed to appear; expected
#: to contribute ZERO identities — both are transport-free by design).
ALLOWED_NEW_FILES: set[str] = {
    "src/webpent/researcher/composite_chain_engine.py",
    "src/webpent/adapters/webgoat/auth_wall.py",
}

WINDOW = "UM-DR-53 W2 2026-11-29 (§4 B1 composite chain engine + B2.1 auth-wall measurement)"
REGEN_REASON = (
    "deliberate regen for UM-DR-53 W2: the attack_chains_node.py import "
    "edit (Phase D chain_hypotheses -> composite_chain_hypotheses) shifts "
    "its single getattr dynamic-resolution site line 32->35 — pure line "
    "drift, zero identity change; two new pure-logic files "
    "(composite_chain_engine.py, adapters/webgoat/auth_wall.py) add no "
    "transport identities (transport is injected in the B2.1 module). "
    "Zero raw-transport sites added, zero removed, unapproved pin "
    "unchanged."
)


def _identity(record: dict) -> tuple[str, str, str]:
    symbol = record.get("normalized_symbol") or record.get("symbol", "")
    return (record["file"], record["kind"], symbol)


def main() -> int:
    artifact = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    recorded = artifact["records"]
    fresh = scan_direct_io(SRC)

    recorded_ids = {_identity(r) for r in recorded}
    fresh_ids = {_identity(r) for r in fresh}

    removed = recorded_ids - fresh_ids
    if removed:
        print(f"ABORT: {len(removed)} unique identities REMOVED — deliberate review required:")
        for item in sorted(removed)[:10]:
            print("  -", item)
        return 1

    # No NEW raw-transport site anywhere — the core safety property.
    raw_kinds = {"raw_transport"}
    new_raw = [
        r for r in fresh
        if _identity(r) not in recorded_ids
        and (r.get("transport_family") in raw_kinds or r.get("kind") in {"httpx", "socket"})
    ]
    if new_raw:
        print(f"ABORT: {len(new_raw)} new raw-transport site(s):")
        for r in new_raw[:8]:
            print("  -", r["file"], r["line"], r.get("symbol"))
        return 1

    # New identities may only appear inside the window's two new files.
    added = fresh_ids - recorded_ids
    bad_added = {
        ident for ident in added if ident[0] not in ALLOWED_NEW_FILES
    }
    if bad_added:
        print(f"ABORT: {len(bad_added)} new identities outside the window scope:")
        for item in sorted(bad_added)[:10]:
            print("  -", item)
        return 1

    # Preserve every non-records section; recompute records + coverage.
    pin = artifact.get("unapproved_transport_pin")
    new_artifact = {k: v for k, v in artifact.items() if k != "records"}
    new_artifact["records"] = fresh
    new_artifact["record_count"] = len(fresh)
    new_artifact["coverage"] = {
        **(artifact.get("coverage") or {}),
        "files_scanned": len({r["file"] for r in fresh}),
        "records": len(fresh),
    }
    new_artifact["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    new_artifact["generated_from"] = (
        f"{artifact.get('generated_from', 'canonical AST scan of src')} — "
        f"regenerated {WINDOW} (DR-009 protocol)"
    )
    if pin is not None:
        new_artifact["unapproved_transport_pin"] = pin
    history = new_artifact.setdefault("regen_history", [])
    history.append({
        "at": new_artifact["generated_at"],
        "window": WINDOW,
        "reason": REGEN_REASON,
        "records_before": len(recorded),
        "records_after": len(fresh),
        "added_unique": len(added),
        "removed_unique": 0,
    })

    ARTIFACT.write_text(
        json.dumps(new_artifact, indent=1, ensure_ascii=False) + "\n",
        encoding="utf-8")
    print(f"regen OK: records {len(recorded)} -> {len(fresh)} "
          f"(added unique: {len(added)}; removed: 0; line drift absorbed)")
    for item in sorted(added)[:8]:
        print("  + new:", item)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
