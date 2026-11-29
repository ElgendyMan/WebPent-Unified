#!/usr/bin/env python3
"""UM-DR-54 regeneration of docs/direct_io_inventory.json.

Window: UM-DR-54 (the named-gaps closure window), 2026-11-29.

Scope of the window's I/O-relevant edits (all declared in
deliverables/umdr54/DRIFT_REGISTER.md BEFORE implementation):
  - FOUR declared thaws, import/call-insertion only, no new transport:
    src/webpent/agents/validator/agent.py (the transformer wiring —
    its defensive getattr reads add ONE dynamic_resolution identity),
    src/webpent/shared/http.py (the phase attribution call at the
    single increment point), src/webpent/graph/builder.py (_trace_wrap
    enters the node's declared phase), src/webpent/cli/unified_hunt.py
    (the campaign summary carries requests_used + phase_costs), and
    src/webpent/production/detection_lanes_48.py (the lane replay
    confirmation runs in the replay phase context).
  - TWO new pure-logic files with no transport identities at all:
    src/webpent/agents/validator/api_class_transformer.py (the
    deterministic api-class transformer — pure function; its two
    defensive getattr reads add dynamic_resolution identities) and
    src/webpent/shared/phase_meter.py (the phase-attributed request
    meter — locks and counters, no I/O).

Gates encoded here (fail-closed, nothing is written unless ALL pass):
  1. NO removed unique identities;
  2. no raw-transport site may be added;
  3. new identities only inside the window's declared file set;
  4. the unapproved-site pin is unchanged; every non-records artifact
     section preserved; coverage recomputed; regen_history appended.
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

#: The window's declared file set (the DRIFT_REGISTER's two new pure
#: files + the declared thaw whose edit adds a defensive getattr).
ALLOWED_NEW_FILES: set[str] = {
    "src/webpent/agents/validator/api_class_transformer.py",
    "src/webpent/shared/phase_meter.py",
    "src/webpent/agents/validator/agent.py",
}

WINDOW = "UM-DR-54 2026-11-29 (E1 the api-class transformer + E2 the phase meter)"
REGEN_REASON = (
    "deliberate regen for UM-DR-54: the four declared thaws are "
    "import/call insertions with zero new transport (line drift only); "
    "the window's two new pure-logic files (api_class_transformer.py, "
    "phase_meter.py) add no transport identities; the three new "
    "dynamic_resolution identities are the defensive getattr reads in "
    "the transformer (2) and its validator wiring (1). Zero "
    "raw-transport sites added, zero removed, unapproved pin unchanged."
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

    added = fresh_ids - recorded_ids
    bad_added = {
        ident for ident in added if ident[0] not in ALLOWED_NEW_FILES
    }
    if bad_added:
        print(f"ABORT: {len(bad_added)} new identities outside the window scope:")
        for item in sorted(bad_added)[:10]:
            print("  -", item)
        return 1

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
        print("  +", item)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
