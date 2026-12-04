#!/usr/bin/env python3
"""UM-DR-57 regeneration of docs/direct_io_inventory.json (DR-009).

Scope of the window's I/O-relevant edits (the W1 declared thaws plus the
new transport-agnostic identity module):

  1. src/webpent/shared/identity_acquisition.py (NEW) — discovers, registers
     and logs in through a caller-injected client factory; it names no
     transport symbol of its own.
  2. src/webpent/shared/identity_provisioning.py — the node hands the safe
     client factory to the acquisition (one new approved safe-boundary
     call site).
  3. src/webpent/agents/validator/agent.py — the header threading, the
     helpers and the E3 flag shift the dynamic_resolution line numbers and
     add one function-level import of the ledger's accessor.
  4. src/webpent/shared/candidate_supply.py, src/webpent/config/settings.py,
     src/webpent/graph/builder.py, src/webpent/tools/exploitation/sqlmap.py,
     src/webpent/tools/exploitation/dalfox.py — line-number shifts of
     already-approved sites (and the wrappers' lazy import of the
     redaction helper).
  5. (round 2, field-measured after battery #25) src/webpent/state/state.py
     and src/webpent/cli/unified_hunt.py — the declared seat of the
     acquisition record and its carry in the hunt summary: line-number
     shifts only.
  6. (round 3, field-measured after battery #26) src/webpent/shared/
     identity_provisioning.py — the node resolves the target URL by the
     declared key ladder (_declared_target_url): line-number shifts only.
  7. (round 4, field-measured after battery #27) src/webpent/tools/
     exploitation/sqlmap.py — the "appears to be" confirmation pattern
     requires "injectable" on the same line: line-number shifts only.

Gates (fail-closed, nothing written unless ALL pass): no removal or
arrival outside the window's files; no new transport site (a raw
transport, an http/browser/socket import or call, a dynamic import) —
the approved safe-boundary factory call is the single exception; every
other added identity is an approved record, a benign non-transport
dynamic_resolution or a pure line shift of a removed one; the unapproved
pin UNCHANGED; every non-records section preserved; regen_history
appended.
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
WINDOW = "UM-DR-57 (2026-12-03)"
REGEN_REASON = (
    "UM-DR-57 W4 (new free files, no thaws): the engagement scope seal + "
    "the ProofBundle bounty report + the export redaction layer — two "
    "benign non-transport dynamic_resolution additions (getattr); "
    "unapproved pin UNCHANGED."
)

WINDOW_MODIFIED_FILES = {
    "src/webpent/shared/identity_acquisition.py",
    "src/webpent/shared/identity_provisioning.py",
    "src/webpent/agents/validator/agent.py",
    "src/webpent/shared/candidate_supply.py",
    "src/webpent/config/settings.py",
    "src/webpent/graph/builder.py",
    "src/webpent/tools/exploitation/sqlmap.py",
    "src/webpent/tools/exploitation/dalfox.py",
    # round 2 (field-measured after battery #25)
    "src/webpent/state/state.py",
    "src/webpent/cli/unified_hunt.py",
    # W2 (declared thaw, register W2/E1-b): the chain node's target ladder
    "src/webpent/production/attack_chains_node.py",
    # W3 (round 2, free file): the login predicate's carried session
    "src/webpent/adapters/webgoat/auth_wall.py",
    # W4 (new free files): the engagement scope seal + the bounty
    # report + the export redaction layer
    "src/webpent/engagement/scope.py",
    "src/webpent/engagement/__init__.py",
    "src/webpent/reporting/bounty_report.py",
    "src/webpent/reporting/export.py",
    "src/webpent/reporting/__init__.py",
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

    # Gate 1 — every removal/arrival lives inside the window's files.
    for label, group in (("removed", removed), ("added", added)):
        bad = {i for i in group if i[0] not in WINDOW_MODIFIED_FILES}
        if bad:
            print(f"ABORT: {len(bad)} unexpected {label} identit(ies) outside the window's files:")
            for item in sorted(bad)[:8]:
                print("  -", item)
            return 1

    by_id: dict = {}
    for r in fresh:
        by_id.setdefault(_identity(r), r)

    # Gate 2 — no new transport site: anything raw, http, browser, socket or
    # dynamically imported is refused; the approved safe-boundary factory
    # call is the only arrival that may name a transport symbol.
    bad_transport = [
        r for r in fresh
        if _identity(r) in added
        and not (r.get("kind") == "safe_boundary_call" and r.get("approval_status") == "approved")
        and (r.get("transport_family") in FORBIDDEN_NEW_FAMILIES
             or r.get("kind") in FORBIDDEN_NEW_KINDS)
    ]
    if bad_transport:
        print(f"ABORT: {len(bad_transport)} new transport site(s):")
        for r in bad_transport[:8]:
            print("  -", r["file"], r["line"], r.get("kind"), r.get("symbol"))
        return 1

    # Gate 3 — every other added identity is an approved record, a benign
    # non-transport dynamic_resolution, or a pure line shift of a removed
    # record with the same (file, kind, symbol).
    removed_shift_keys = {_shift_key(i) for i in removed}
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
            print("  -", item, rec.get("kind"), rec.get("approval_status"))
        return 1

    # Gate 4 — the unapproved pin is UNCHANGED.
    pin_before = len([r for r in recorded if r.get("approval_status") == "not_approved"])
    pin_after = len([r for r in fresh if r.get("approval_status") == "not_approved"])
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
    new_artifact["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    new_artifact["generated_from"] = (
        f"{artifact.get('generated_from', 'canonical AST scan of src')} — regenerated {WINDOW}"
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
    ARTIFACT.write_text(json.dumps(new_artifact, indent=2) + "\n", encoding="utf-8")
    print(
        f"OK: regenerated {ARTIFACT.name} ({len(recorded)} -> {len(fresh)} records); "
        f"{len(added)} added / {len(removed)} removed; unapproved pin UNCHANGED "
        f"{pin_before} -> {pin_after}; all gates passed")
    for i in sorted(added):
        if _shift_key(i) not in removed_shift_keys:
            print("  new:", i, by_id[i].get("kind"), by_id[i].get("approval_status"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
