#!/usr/bin/env python3
"""UM-DR-60 regeneration of docs/direct_io_inventory.json (DR-009).

Scope of the window's I/O-relevant edits (the register names each file
before the code — DRIFT_REGISTER.md, UM-DR-60 section):

  1. src/webpent/live_hunter/research_loop.py — the declared thaw: the
     loop's ONE experiment ledger (campaign state of the loop) and the
     adaptive selection guard in step(); no I/O of its own.
  2. src/webpent/production/modern_spine.py — the declared thaw:
     record_outcome writes the campaign ledger record (the lawful feedback
     port); the campaign entries gain the optional application_model
     advisory kwarg. Line shifts of the pre-existing getattr/httpx
     identities; no new transport.
  3. src/webpent/production/autonomous_validation_v1.py — the declared
     thaw: the selector is ledger-bound and selects through
     select_adaptive; Stage 11 records the campaign ledger record through
     record_outcome; the execution facts (denied_by/failed/error) ride the
     observation dict; run_campaign delegates its rounds to
     CampaignRounds. The plan builder's local variable rename
     (request_specs/explicit) avoids a new false-positive 'requests.get'
     transport record. No new transport.
  4. src/webpent/production/advisory_registration.py — the declared thaw:
     the canonicalizer preserves a VALIDATED composite chain contract (the
     engine's own re-serialization, never the caller's dict) and the
     bounded statement. No I/O.
  5. src/webpent/graph/builder.py — the declared thaw: the campaign node
     passes the SKG model it already builds. Line shifts only.
  6. src/webpent/production/campaign_rounds.py (NEW) — the campaign
     rounds: records and round structure only (no queue, no ledger, no
     ranking, no execution path of its own). Five non-transport
     dynamic_resolution getattr identities (property access over the
     bound AVI/orchestrator/loop objects); no file, network or subprocess
     I/O.

Gates (fail-closed, nothing written unless ALL pass): no removal or
arrival outside the window's files; no new transport site; every other
added identity is a benign non-transport dynamic_resolution or a pure
line shift of a removed one; the unapproved pin UNCHANGED; every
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
WINDOW = "UM-DR-60 (2026-12-08)"
REGEN_REASON = (
    "UM-DR-60 (the research-autonomy wiring window): the adaptive engine "
    "and the composite chains govern the official campaign path — the "
    "loop's ONE experiment ledger + the selection guard in step(); "
    "record_outcome writes the same ledger; the selector selects through "
    "select_adaptive; the campaign runs in rounds "
    "(production/campaign_rounds.py — records only, no queue/ledger/"
    "ranking/execution of its own; five non-transport dynamic_resolution "
    "identities); the canonicalizer preserves a validated chain contract; "
    "the graph's campaign node passes the SKG model — unapproved pin "
    "UNCHANGED."
)

WINDOW_MODIFIED_FILES = {
    "src/webpent/live_hunter/research_loop.py",
    "src/webpent/production/modern_spine.py",
    "src/webpent/production/autonomous_validation_v1.py",
    "src/webpent/production/advisory_registration.py",
    "src/webpent/graph/builder.py",
    "src/webpent/production/campaign_rounds.py",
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
            print(f"ABORT: {len(bad)} unexpected {label} identit(ies) outside the window's files:")
            for item in sorted(bad)[:8]:
                print("  -", item)
            return 1

    by_id: dict = {}
    for r in fresh:
        by_id.setdefault(_identity(r), r)

    # Gate 2 — no new transport site: anything raw, http, browser, socket
    # or dynamically imported is refused. The ONE exception is a pure
    # LINE SHIFT of an already-not_approved httpx fallback inside a
    # declared-thaw file (the loopback-only `import httpx as _httpx`
    # fallback that pre-dates this window — it moved lines because the
    # window's edits sit above it; the identity (file, kind, symbol) is
    # unchanged and the unapproved pin below proves the count did not).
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

    # Gate 3 — every other added identity is a benign non-transport
    # dynamic_resolution or a pure line shift of a removed record with the
    # same (file, kind, symbol).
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
    print(
        f"OK: regenerated {ARTIFACT.name} ({len(recorded)} -> {len(fresh)} "
        f"records); {len(added)} added / {len(removed)} removed; "
        f"unapproved pin UNCHANGED {pin_before} -> {pin_after}; all gates "
        "passed")
    genuinely_new = [i for i in sorted(added)
                     if _shift_key(i) not in removed_shift_keys]
    for i in genuinely_new:
        print("  new:", i, by_id[i].get("kind"), by_id[i].get("approval_status"),
              by_id[i].get("transport_family"))
    print(f"  genuinely new identities: {len(genuinely_new)}; "
          f"pure line shifts: {len(added) - len(genuinely_new)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
