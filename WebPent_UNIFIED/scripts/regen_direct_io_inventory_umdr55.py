#!/usr/bin/env python3
"""UM-DR-55 regeneration of docs/direct_io_inventory.json (DR-009 protocol).

Window: UM-DR-55 (candidate supply), 2026-11-30.

Scope of the window's I/O-relevant edits (all declared in
deliverables/umdr55/DRIFT_REGISTER.md BEFORE implementation):
  - FIVE declared thaws, import/call-insertion only, no new transport:
    src/webpent/shared/http.py (the passive ledger call in both response
    hooks — after the body was already read), the validator transformer
    and agent (ledger read/feed, xss dispatch, body_is_json pass-through,
    verdict counting point), and the sqlmap/dalfox wrappers (raw JSON
    body + Content-Type, invocation counting, raw output in both
    verdicts).
  - ONE new measurement module with no transport identities:
    src/webpent/shared/candidate_supply.py (the candidate-supply ledger —
    locks and dicts, no I/O).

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

#: The window's declared file set (the five declared thaws + the new module).
ALLOWED_NEW_FILES: set[str] = {
    "src/webpent/shared/candidate_supply.py",
    "src/webpent/shared/http.py",
    "src/webpent/agents/validator/api_class_transformer.py",
    "src/webpent/agents/validator/agent.py",
    "src/webpent/tools/exploitation/sqlmap.py",
    "src/webpent/tools/exploitation/dalfox.py",
}

WINDOW = "UM-DR-55 2026-11-30 (E1-E4 the candidate-supply ledger + JSON body path)"
REGEN_REASON = (
    "deliberate regen for UM-DR-55: the five declared thaws are "
    "import/call insertions with zero new transport (line drift only); "
    "the window's new measurement module (candidate_supply.py) adds no "
    "transport identities; new dynamic_resolution identities are the "
    "defensive getattr reads in the transformer, its validator wiring "
    "and the wrappers' JSON branches. Zero raw-transport sites added, "
    "zero removed, unapproved pin unchanged."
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
    bad_added = {ident for ident in added if ident[0] not in ALLOWED_NEW_FILES}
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
