#!/usr/bin/env python3
"""UM-DR-71 regeneration of docs/direct_io_inventory.json (DR-009).

Scope of the window's I/O-relevant edits (the register names each file
before the code — DRIFT_REGISTER.md, UM-DR-71 opening entry):

  1. src/webpent/shared/http_discovery.py — the declared thaw: the
     recorded form's additive structural facts (field types + the
     declared encoding). No new I/O of its own (the parser records what
     it already read).
  2. src/webpent/shared/identity_acquisition.py — the declared thaw: the
     provisioned path's login-endpoint discovery (a pure function of the
     record) and the form-encoded login attempt (the same `_send`
     transport every path already used). No new transport site.
  3. src/webpent/shared/identity_provisioning.py — the declared thaw:
     the operator's optional login_endpoint declaration (read from the
     operator's own file in memory only). No new I/O.

Gates (fail-closed, nothing written unless ALL pass): no removal or
arrival outside the window's files; no new transport site; every other
added identity is a benign non-transport dynamic_resolution or a pure
line shift of a removed one; the unapproved pin UNCHANGED (31); every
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
WINDOW = "UM-DR-71 (2026-12-30)"
REGEN_REASON = (
    "UM-DR-71 (the provisioned login opens the wall): window 70's on-row "
    "measured the channel BLOCKED login_endpoint_not_discovered while the "
    "lab's login is form-encoded — the provisioned path now discovers the "
    "login endpoint from the recorded surfaces (a form carrying a "
    "password-typed field) or the operator's declaration, and speaks the "
    "record's encoding (http_discovery.py records the form's field types + "
    "enctype additively; identity_acquisition.py's provisioned path + "
    "identity_provisioning.py's optional login_endpoint declaration) — "
    "no new transport site; unapproved pin UNCHANGED."
)

WINDOW_MODIFIED_FILES = {
    "src/webpent/shared/http_discovery.py",
    "src/webpent/shared/identity_acquisition.py",
    "src/webpent/shared/identity_provisioning.py",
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
          f"(+{len(added)}/-{len(removed)} unique, pin {pin_before} -> "
          f"{pin_after}) — gates passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
