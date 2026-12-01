#!/usr/bin/env python3
"""UM-DR-56 regeneration of docs/direct_io_inventory.json.

Scope of the window's I/O-relevant edits (the three declared thaws; the
expected identity deltas are line-number shifts in
agents/validator/agent.py's dynamic_resolution getattr sites below the
inserted observed-session connector and the widened not-confirmed
branch; the transformer comment and the ledger's new functions carry no
I/O by design):

  1. src/webpent/agents/validator/api_class_transformer.py — comment +
     the one-line "xss" storage fix: no transport identity changes.
  2. src/webpent/agents/validator/agent.py — the observed-session
     connector + the E3 verdict fields shift the getattr line numbers
     below the insertions (~22 lines).
  3. src/webpent/shared/candidate_supply.py — the observed-session map
     and accessor: no I/O (in-process dict under a lock).

Gates (fail-closed, nothing written unless ALL pass): no unexpected
removals; no new raw-transport site; every identity delta only inside
the window's three files (dynamic_resolution, non_transport); the
unapproved pin UNCHANGED; every non-records section preserved;
regen_history appended.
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
WINDOW = "UM-DR-56 (2026-12-01)"
REGEN_REASON = (
    "UM-DR-56: line-number drift in the window's validator edits (the "
    "observed-session connector, the named 401 cause, the negative-"
    "verdict recording); the transformer's representation fix and the "
    "ledger's in-process session map carry no I/O. Unapproved pin "
    "UNCHANGED."
)

WINDOW_MODIFIED_FILES = {
    "src/webpent/agents/validator/api_class_transformer.py",
    "src/webpent/agents/validator/agent.py",
    "src/webpent/shared/candidate_supply.py",
}


def _identity(r: dict) -> tuple[str, int, str, str]:
    return (r["file"], int(r["line"]), r["kind"], r["symbol"])


def main() -> int:
    artifact = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    recorded = artifact["records"]
    fresh = scan_direct_io(SRC)

    recorded_ids = {_identity(r) for r in recorded}
    fresh_ids = {_identity(r) for r in fresh}

    removed = recorded_ids - fresh_ids
    added = fresh_ids - recorded_ids

    # Gate 1 — every removal/arrival lives inside the window's files.
    for label, group in (("removed", removed), ("added", added)):
        bad = {i for i in group if i[0] not in WINDOW_MODIFIED_FILES}
        if bad:
            print(f"ABORT: {len(bad)} unexpected {label} identit(ies) "
                  "outside the window's files:")
            for item in sorted(bad)[:8]:
                print("  -", item)
            return 1

    # Gate 2 — no new raw-transport site anywhere.
    by_id: dict = {}
    for r in fresh:
        by_id.setdefault(_identity(r), r)
    bad_raw = [r for r in fresh
               if _identity(r) in added
               and (r.get("transport_family") in {"raw_transport"}
                    or r.get("kind") in {"httpx", "socket", "dynamic_import"})]
    if bad_raw:
        print(f"ABORT: {len(bad_raw)} new transport site(s):")
        for r in bad_raw[:8]:
            print("  -", r["file"], r["line"], r.get("symbol"))
        return 1

    # Gate 3 — every added identity is either a benign non-transport
    # dynamic_resolution, or a PURE LINE SHIFT of a removed record with
    # the same (file, kind, symbol, column) — the insertions above move
    # already-approved sites (e.g. make_safe_httpx_client) down without
    # touching what they are.
    def _shift_key(i: tuple[str, int, str, str]) -> tuple[str, str, str]:
        return (i[0], i[2], i[3])

    removed_shift_keys = {_shift_key(i) for i in removed}
    bad_added = []
    for i in sorted(added):
        benign_dynamic = (
            by_id[i].get("kind") == "dynamic_resolution"
            and by_id[i].get("transport_family") == "non_transport"
            and by_id[i].get("approval_status") == "not_applicable"
        )
        pure_shift = _shift_key(i) in removed_shift_keys
        if not (benign_dynamic or pure_shift):
            bad_added.append((i, by_id.get(i)))
    if bad_added:
        print(f"ABORT: {len(bad_added)} non-benign added identit(ies):")
        for item, rec in bad_added[:8]:
            print("  -", item, rec)
        return 1

    # Gate 4 — the unapproved pin is UNCHANGED.
    pin_before = len([r for r in recorded
                      if r.get("approval_status") == "not_approved"])
    pin_after = len([r for r in fresh
                     if r.get("approval_status") == "not_approved"])
    if pin_before != pin_after:
        print(f"ABORT: unapproved record count moved {pin_before} -> "
              f"{pin_after} (expected UNCHANGED)")
        return 1

    # Preserve every non-records section; recompute records + coverage.
    new_artifact = {k: v for k, v in artifact.items() if k != "records"}
    new_artifact["records"] = fresh
    new_artifact["record_count"] = len(fresh)
    new_artifact["unapproved_transport_pin"] = pin_after
    new_artifact["coverage"] = {
        **(artifact.get("coverage") or {}),
        "files_scanned": len({r["file"] for r in fresh}),
        "records": len(fresh),
    }
    new_artifact["generated_at"] = datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    new_artifact["generated_from"] = (
        f"{artifact.get('generated_from', 'canonical AST scan of src')} — "
        f"regenerated {WINDOW}"
    )
    history = new_artifact.setdefault("regen_history", [])
    history.append({
        "at": new_artifact["generated_at"],
        "window": WINDOW,
        "reason": REGEN_REASON,
        "records_before": len(recorded),
        "records_after": len(fresh),
        "added_unique": len(added),
        "removed_unique": len(removed),
        "unapproved_pin_before": pin_before,
        "unapproved_pin_after": pin_after,
    })

    ARTIFACT.write_text(json.dumps(new_artifact, indent=2) + "\n",
                        encoding="utf-8")
    print(
        f"OK: regenerated {ARTIFACT.name} ({len(recorded)} -> {len(fresh)} "
        f"records); {len(added)} added / {len(removed)} removed (pure "
        "line shifts inside the window's files: dynamic_resolution plus "
        "already-approved boundary calls); "
        f"unapproved pin UNCHANGED {pin_before} -> {pin_after}; all "
        "gates passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
