#!/usr/bin/env python3
"""UM-DR-58 regeneration of docs/direct_io_inventory.json (DR-009).

Scope of the window's I/O-relevant edits, per round (the register names each
before the code — deliverables/umdr58/DRIFT_REGISTER.md):

  1. (WP-b, P0-1 report trust) src/webpent/models/proof_bundle.py — the
     declared thaw for the authenticity key lifecycle (a function-level
     import of the key-ring module; no new I/O of its own).
     src/webpent/utils/audit_keys.py (NEW) — reads the key ring and the
     legacy override from the ENVIRONMENT only; no file or network I/O.
     src/webpent/reporting/proof_trust.py (NEW) — the report proof gate:
     pure computation (seal verification, replay, re-adjudication,
     semantics, Ed25519 attestation); it reads one environment variable for
     the report-signing key and performs no file or network I/O.
     src/webpent/reporting/bounty_report.py, src/webpent/reporting/export.py,
     src/webpent/reporting/__init__.py — the export module keeps exactly
     its file-writing sites (the trust block is appended to the same
     payload); line-number shifts only.
  2. (WP-c, P0-2 scope-to-transport) src/webpent/shared/
     operator_authorization.py (NEW) — the manifest layer: environment
     reads plus ONE manifest file read (the operator's configured JSON);
     no network, no subprocess. src/webpent/shared/engagement_scope.py —
     the declared thaw: exclusions/windows in OriginPolicy, the binding,
     strict mode, the preflight (function-level imports; no new I/O).
     src/webpent/workers/pentest_worker.py — the launch/resume paths route
     through _bind_launch_engagement (line-number shifts only).
     src/webpent/tools/exploitation/sqlmap.py + dalfox.py — the preflight
     upgrade (a function-level import of the preflight; line-number
     shifts only).

Gates (fail-closed, nothing written unless ALL pass): no removal or
arrival outside the window's files; no new transport site (a raw
transport, an http/browser/socket import or call, a dynamic import); every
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
WINDOW = "UM-DR-58 (2026-12-05)"
REGEN_REASON = (
    "UM-DR-58 WP-b + WP-c (P0-1 report trust + P0-2 scope-to-transport): "
    "the authenticity key lifecycle in the canonical seal, the key-ring "
    "module, the report proof gate and the trust block in every export; "
    "the operator authorization manifest layer (environment + one "
    "operator-configured manifest file read), the engagement-scope "
    "binding/preflight, the worker launch binding and the two tool "
    "preflights — line shifts of already-approved sites plus the "
    "declared new manifest read; unapproved pin UNCHANGED."
)

WINDOW_MODIFIED_FILES = {
    # WP-b (P0-1 report trust)
    "src/webpent/models/proof_bundle.py",
    "src/webpent/utils/audit_keys.py",
    "src/webpent/reporting/proof_trust.py",
    "src/webpent/reporting/bounty_report.py",
    "src/webpent/reporting/export.py",
    "src/webpent/reporting/__init__.py",
    # WP-c (P0-2 scope-to-transport)
    "src/webpent/shared/operator_authorization.py",
    "src/webpent/shared/engagement_scope.py",
    "src/webpent/workers/pentest_worker.py",
    "src/webpent/tools/exploitation/sqlmap.py",
    "src/webpent/tools/exploitation/dalfox.py",
    # WP-d (P1-3 identity session vault + resume)
    "src/webpent/auth/reauth_vault.py",
    "src/webpent/shared/identity_provisioning.py",
    "src/webpent/graph/checkpoints.py",
    # WP-e (the minimum hard guardrails)
    "src/webpent/shared/llm.py",
    "src/webpent/config/settings.py",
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
    # dynamically imported is refused.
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
            print("  -", item, rec.get("kind"), rec.get("approval_status"),
                  rec.get("transport_family"))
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
