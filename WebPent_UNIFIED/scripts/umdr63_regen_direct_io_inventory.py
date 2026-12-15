#!/usr/bin/env python3
"""UM-DR-63 regeneration of docs/direct_io_inventory.json (DR-009).

Scope of the window's I/O-relevant edits (the register names each file
before the code — DRIFT_REGISTER.md, UM-DR-63 section):

  1. src/webpent/production/blind_orchestrator.py — the declared thaw:
     the gadget guard (URLDNS-only, fail-closed) + the
     BLIND_DESERIALIZATION_GADGETS whitelist + the real-bytes
     _DESER_MAGIC markers. Pure record/rule logic; no I/O of its own —
     the edit shifts the pre-existing dynamic_resolution identities'
     lines only.
  2. src/webpent/production/validators.py — the declared thaw: the
     BLIND_DESERIALIZATION dispatch entries (two, both inside the
     established lazy seams). No I/O of its own.

Gates (fail-closed, nothing written unless ALL pass): no removal or
arrival outside the window's files; no new transport site; every
other added identity is a benign non-transport dynamic_resolution or a
pure line shift of a removed one; the unapproved pin UNCHANGED; every
non-records section preserved; regen_history appended.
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
WINDOW = "UM-DR-63 (2026-12-15)"
REGEN_REASON = (
    "UM-DR-63 (the OAST-adjacent window): the two families the umdr61 "
    "matrix named not-implemented are measurable under the existing "
    "authority — the URLDNS-only gadget guard + whitelist in the blind "
    "orchestrator (records/rules only, no I/O), and the "
    "BLIND_DESERIALIZATION dispatch entries inside validators.py's "
    "established lazy seams (no I/O) — unapproved pin UNCHANGED."
)

WINDOW_MODIFIED_FILES = {
    "src/webpent/production/blind_orchestrator.py",
    "src/webpent/production/validators.py",
}
FORBIDDEN_NEW_FAMILIES = {"raw_transport", "http", "raw_tcp_dns", "browser"}
FORBIDDEN_NEW_KINDS = {"httpx", "socket", "dynamic_import"}


def _identity(r: dict) -> tuple[str, int, str, str]:
    return (r["file"], int(r["line"]), r["kind"], r["symbol"])


def _shift_key(identity: tuple[str, int, str, str]) -> tuple[str, str, str]:
    return (identity[0], identity[2], identity[3])


def main() -> int:
    artifact = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    recorded = artifact["records"]
    fresh = scan_direct_io(SRC)

    recorded_ids = {_identity(r) for r in recorded}
    fresh_ids = {_identity(r) for r in fresh}
    removed = recorded_ids - fresh_ids
    added = fresh_ids - recorded_ids
    removed_shift_keys = {_shift_key(i) for i in removed}

    # Gate 1 — every removal/arrival lives inside the window's files.
    for label, group in (("removed", removed), ("added", added)):
        bad = {i for i in group if i[0] not in WINDOW_MODIFIED_FILES}
        if bad:
            print(f"ABORT: {len(bad)} unexpected {label} identit(ies) "
                  "outside the window's files:")
            for item in sorted(bad)[:8]:
                print("  -", item)
            return 1

    by_id: dict = {}
    for r in fresh:
        by_id.setdefault(_identity(r), r)

    # Gate 2 — no new transport site.
    bad_transport = []
    for r in fresh:
        if _identity(r) not in added:
            continue
        if (r.get("kind") == "safe_boundary_call"
                and r.get("approval_status") == "approved"):
            continue
        if r.get("transport_family") in FORBIDDEN_NEW_FAMILIES or \
                r.get("kind") in FORBIDDEN_NEW_KINDS:
            if _shift_key(_identity(r)) in removed_shift_keys:
                continue  # a pure line shift of a removed record
            bad_transport.append(r)
    if bad_transport:
        print(f"ABORT: {len(bad_transport)} new transport site(s):")
        for r in bad_transport[:8]:
            print("  -", r["file"], r["line"], r.get("kind"), r.get("symbol"))
        return 1

    # Gate 3 — every other added identity is benign (approved, a
    # non-transport dynamic_resolution, or a pure line shift).
    bad_added = []
    for i in sorted(added):
        rec = by_id[i]
        benign = (
            rec.get("approval_status") == "approved"
            or (rec.get("kind") == "dynamic_resolution"
                and rec.get("transport_family") == "non_transport"
                and rec.get("approval_status") == "not_applicable")
            or _shift_key(i) in removed_shift_keys
        )
        if not benign:
            bad_added.append((i, rec))
    if bad_added:
        print(f"ABORT: {len(bad_added)} non-benign added identit(ies):")
        for item, rec in bad_added[:8]:
            print("  -", item, rec.get("kind"), rec.get("approval_status"),
                  rec.get("transport_family"))
        return 1

    # Gate 4 — the unapproved pin is UNCHANGED.
    pin_before = len([r for r in recorded
                      if r.get("approval_status") == "not_approved"])
    pin_after = len([r for r in fresh
                     if r.get("approval_status") == "not_approved"])
    if pin_before != pin_after:
        print(
            f"ABORT: unapproved record count moved {pin_before} -> {pin_after} "
            "(expected UNCHANGED)")
        return 1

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
        f"{artifact.get('generated_from', 'canonical AST scan of src')} "
        f"— regenerated {WINDOW}")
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
    print(f"OK: {len(recorded)} -> {len(fresh)} records "
          f"(+{len(added)}/-{len(removed)}), pin {pin_before} -> {pin_after}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
