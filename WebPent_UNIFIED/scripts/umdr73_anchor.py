#!/usr/bin/env python3
# ruff: noqa: E501 — the anchor's definition and the verdict's basis are verbatim data, not code to re-wrap.
"""UM-DR-73 WP-5 — the external anchor's verdict (umdr60 residual 2), MEASURED:
the anchor's own definition read from window 60's CLOSE_EVIDENCE.json, every
mention in the register snapshot located by line, and a live check of the
campaign configuration for a declared external engagement target. The verdict
is one of three, never a fourth: closed_with_evidence | renamed_in_scope |
suspended (anchor_no_declared_target). A pure function of the snapshot and the
tree (no network, no clock); every number carries its chain.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
INPUTS = REPO / "deliverables/umdr73/inputs"
OUT = REPO / "deliverables/umdr73/ANCHOR_JUDGEMENT.json"
SCHEMA = "umdr73_anchor_judgement_v1"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    register_lines = (INPUTS / "register_snapshot.md").read_text(encoding="utf-8").splitlines()
    close60 = REPO / "deliverables/umdr60/CLOSE_EVIDENCE.json"
    residuals = json.loads(close60.read_text(encoding="utf-8")).get("residuals") or []
    anchor = residuals[1] if len(residuals) > 1 and "external target" in residuals[1] else None
    mentions = [
        {"line_number": i + 1, "quote": line.strip()[:300]}
        for i, line in enumerate(register_lines)
        if "umdr60 residual 2" in line
    ]
    decl60 = REPO / "deliverables/umdr60/DRIFT_REGISTER.md"
    decl_lines = [
        {"line_number": i + 1, "quote": line.strip()[:300]}
        for i, line in enumerate(decl60.read_text(encoding="utf-8").splitlines())
        if "residual 2" in line
    ]
    scopes_dir = REPO / "deploy/umdr49"
    scope_files = sorted(p.name for p in scopes_dir.glob("*.scope")) if scopes_dir.is_dir() else []
    import ipaddress

    def _is_loopback(origin: str) -> bool:
        # scheme://[user@]host[:port]/path -> host, by string alone (no network module)
        host = origin.split("//", 1)[-1].split("/", 1)[0].split("@", 1)[-1].split(":", 1)[0]
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return host.lower() == "localhost"

    scope_origins = {}
    for name in scope_files:
        origin = (scopes_dir / name).read_text(encoding="utf-8").strip().splitlines()[0]
        scope_origins[name] = {"origin": origin, "loopback": _is_loopback(origin)}
    declared_external = [n for n, v in scope_origins.items() if not v["loopback"]]
    verdict = (
        "anchor_no_declared_target"
        if anchor and not declared_external
        else ("closed_with_evidence" if not anchor else "renamed_in_scope")
    )
    judgement = {
        "schema": SCHEMA,
        "generated_by": "scripts/umdr73_anchor.py — a pure function of inputs/register_snapshot.md + the tree (no network, no clock)",
        "anchor": {
            "id": "umdr60 residual 2",
            "definition_verbatim": anchor,
            "definition_source": {
                "file": "deliverables/umdr60/CLOSE_EVIDENCE.json",
                "sha256": _sha(close60),
                "field": "residuals[1]",
            },
            "naming_collision_note": {
                "note": "window 60's own register names a DIFFERENT 'residual 2' (the Repeat Guard refusal test, its D6 residual list) — the anchor carried through windows 61–72 is the CLOSE_EVIDENCE residual quoted above",
                "source": {
                    "file": "deliverables/umdr60/DRIFT_REGISTER.md",
                    "sha256": _sha(decl60),
                    "lines": decl_lines,
                },
            },
            "carried_mentions_in_register": {
                "file": "deliverables/umdr73/inputs/register_snapshot.md",
                "sha256": _sha(INPUTS / "register_snapshot.md"),
                "count": len(mentions),
                "lines": mentions,
            },
        },
        "declared_target_check": {
            "law": "the governing requirement quoted from UM-DR-72's close (register line): 'needs a declared target'",
            "campaign_scope_files": scope_origins,
            "external_targets_declared": declared_external,
            "register_declarations_of_an_external_target": [
                {"line_number": i + 1, "quote": line.strip()[:300]}
                for i, line in enumerate(register_lines)
                if "external chain anchor" in line and ("declared" in line or "authorized" in line)
            ],
        },
        "verdict": verdict,
        "verdict_basis": (
            "the anchor is defined and carried; no external engagement target is declared in the campaign configuration (every scope file is a loopback lab) nor in the register — the anchor stays suspended on the owner's decision; nothing is invented, no scope is widened"
            if verdict == "anchor_no_declared_target"
            else "see the check above"
        ),
        "owner_declaration_template": {
            "target": "the external engagement target (origin) — to be declared by the owner",
            "scope": "the authorized origins/paths and the exclusions (an Authorization Manifest, UM-DR-M2)",
            "authorization": "the authorization reference and its validity window (the manifest's not_before / expires_at)",
            "law": "an opt-in manual measurement only; nothing in the schedule; the secrets law as it stands",
        },
    }
    OUT.write_text(
        json.dumps(judgement, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        f"anchor judgement written: verdict {verdict}; {len(mentions)} carried mentions; scope files {scope_files}; external declared {declared_external}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
