#!/usr/bin/env python3
# ruff: noqa: E501 — the memory's laws and measurement commands are verbatim data, not code to re-wrap.
"""UM-DR-73 WP-4 — CAMPAIGN_MEMORY.json (schema ``umdr73_memory_v1``): the
operational memory window 74's opening reads FIRST, then re-measures live.
A PURE function of the ledger, the harvest, the anchor judgement, the frozen
snapshot and the declared inputs — no network, no clock, no application
knowledge. Every field is one of exactly three kinds — a measured number
with its traceability chain, a pointer to evidence, or a named debt; a field
of none of the three is a construction error and fails closed. Run twice:
byte-for-byte identical.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
D73 = REPO / "deliverables/umdr73"
INPUTS = D73 / "inputs"
LEDGER = D73 / "CAMPAIGN_LEDGER.json"
HARVEST = D73 / "HARVEST.json"
ANCHOR = D73 / "ANCHOR_JUDGEMENT.json"
RESUME72 = REPO / "deliverables/umdr72/RESUME.md"
OUT = D73 / "CAMPAIGN_MEMORY.json"
SCHEMA = "umdr73_memory_v1"
BATTERY = "umdr49-real-ground-battery"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _ptr(path: Path) -> dict:
    return {"file": str(path.relative_to(REPO)), "sha256": _sha(path)}


def _null(reason: str) -> dict:
    return {"null_reason": reason}


def _api(obj):
    """An embedded API reading with its nulls named (never a bare None)."""
    if isinstance(obj, dict):
        return {k: _api(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_api(v) for v in obj]
    return obj if obj is not None else _null("null_in_the_api_reading")


def _verify_manifest() -> dict:
    manifest = json.loads((INPUTS / "manifest.json").read_text(encoding="utf-8"))
    for e in manifest["entries"]:
        p = INPUTS / e["file"]
        if not p.is_file() or _sha(p) != e["sha256"]:
            raise SystemExit(f"inputs/{e['file']}: tampered or missing — the snapshot is frozen")
    return manifest


def build() -> dict:
    _verify_manifest()
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    harvest = json.loads(HARVEST.read_text(encoding="utf-8"))
    anchor = json.loads(ANCHOR.read_text(encoding="utf-8"))
    runs = json.loads((INPUTS / "api_runs.json").read_text(encoding="utf-8"))["runs"]
    env = json.loads((INPUTS / "api_environment.json").read_text(encoding="utf-8"))["read"]
    cands = json.loads((INPUTS / "window74_candidates.json").read_text(encoding="utf-8"))
    ledger_ptr = _ptr(LEDGER)
    harvest_ptr = _ptr(HARVEST)
    anchor_ptr = _ptr(ANCHOR)
    resume72_ptr = _ptr(RESUME72)

    # --- baseline per target: the harvest's LAST battery row (chain = harvest file)
    baseline = {}
    for target, v in sorted(harvest["targets"].items()):
        last = v.get("last") if isinstance(v, dict) else None
        if not isinstance(last, dict) or "null_reason" in last:
            baseline[target] = _null("no_battery_row_for_target")
            continue
        baseline[target] = {
            "findings_total": last.get("findings_total"),
            "findings_confirmed": last.get("findings_confirmed"),
            "injection_points_recorded": last.get("injection_points_recorded"),
            "candidates_with_injection_points": last.get("candidates_with_injection_points"),
            "identity_status": last.get("identity_status"),
            "identity_cause": last.get("identity_cause"),
            "bridge_reasons": last.get("bridge_reasons"),
            "battery_run_number": last.get("battery_run_number"),
            "source": last.get("source"),
            "chain": {"kind": "harvest", **harvest_ptr, "path": f"targets.{target}.last"},
        }
    # --- the identity debt (window 72's three-step owner debt) measured from the snapshot
    matrix72_path = REPO / "deliverables/umdr72/EVIDENCE/opt_in_battery_matrix.json"
    matrix72 = json.loads(matrix72_path.read_text(encoding="utf-8"))
    first_authorized = matrix72.get("battery_77_authorized_dispatch_true") or {}
    first_number = (
        first_authorized.get("run_number") if isinstance(first_authorized, dict) else None
    )
    battery_dispatches = [
        r for r in runs if r["name"] == BATTERY and r["event"] == "workflow_dispatch"
    ]
    after = [
        r
        for r in battery_dispatches
        if isinstance(first_number, int) and r["run_number"] > first_number
    ]
    environment = list(env.get("environments", []))
    rules = (
        environment[0].get("protection_rules")
        if environment
        else _null("no_environment_in_snapshot")
    )
    identity_verdict = (
        ("opt_in_dispatched_unread" if after else "opt_in_not_dispatched")
        if isinstance(first_number, int)
        else _null("first_authorized_dispatch_unknown")
    )
    identity = {
        "first_authorized_dispatch": {
            "run_number": first_number
            if isinstance(first_number, int)
            else _null("first_authorized_dispatch_unknown"),
            "id": first_authorized.get("id")
            if isinstance(first_authorized, dict) and first_authorized.get("id") is not None
            else _null("id_absent"),
            "conclusion": _api(first_authorized.get("conclusion"))
            if isinstance(first_authorized, dict)
            else _null("conclusion_absent"),
            "chain": {
                "kind": "deliverable",
                **_ptr(matrix72_path),
                "field": "battery_77_authorized_dispatch_true.run_number",
            },
        },
        "opt_in_dispatches_after": [
            {
                "run_number": r["run_number"],
                "id": r["id"],
                "conclusion": _api(r["conclusion"]),
                "created_at": r["created_at"],
                "chain": {"kind": "snapshot", **_ptr(INPUTS / "api_runs.json")},
            }
            for r in after
        ]
        or [],
        "environment": _api(environment[0]) if environment else _null("no_environment_in_snapshot"),
        "environment_protection_rules": rules,
        "verdict": identity_verdict,
        "owner_steps_verbatim_from_resume_72": [
            line.strip()
            for line in RESUME72.read_text(encoding="utf-8").splitlines()
            if "adds the required reviewer" in line or "dispatch `umdr49_real_battery.yml`" in line
        ],
        "owner_steps_source": resume72_ptr,
        "law": "the secrets come from the owner's console alone; never in the schedule; the executor never reads, writes or prints a secret value",
    }
    debts = {
        "identity": identity,
        "external_anchor": {
            "verdict": anchor.get("verdict"),
            "definition": (anchor.get("anchor") or {}).get("definition_verbatim"),
            "chain": {"kind": "judgement", **anchor_ptr},
        },
        "window_74_candidates": {
            "items": cands.get("candidates"),
            "chain": {"kind": "declared_input", **_ptr(INPUTS / "window74_candidates.json")},
        },
    }
    lessons = [
        {
            "id": L["id"],
            "lesson": L["lesson"],
            "closed": L.get("closed"),
            "later_decision_window": (L.get("later_decision") or {}).get("window"),
            "chain": {"kind": "harvest", **harvest_ptr, "path": f"lessons[{i}]"},
        }
        for i, L in enumerate(harvest.get("lessons", []))
    ]
    numbers = {
        "retrieval_index": {
            "value": ledger["retrieval_index"]["value"],
            "definition": ledger["retrieval_index"]["definition"],
            "chain": {"kind": "ledger", **ledger_ptr, "path": "retrieval_index"},
        },
        "closure_index": {
            "value": harvest["closure_index"]["value"],
            "definition": harvest["closure_index"]["definition"],
            "chain": {"kind": "harvest", **harvest_ptr, "path": "closure_index"},
        },
        "traceability_ratio": {
            "value": harvest["traceability"]["value"],
            "definition": harvest["traceability"]["definition"],
            "chain": {"kind": "harvest", **harvest_ptr, "path": "traceability"},
        },
    }
    for _k, v in numbers.items():
        if not isinstance(v["value"], (int, float)):
            v["value"] = _null(v["value"]["null_reason"])
    memory = {
        "schema": SCHEMA,
        "generated_by": "scripts/umdr73_memory.py — a pure function of the ledger + harvest + anchor judgement + inputs (no network, no clock)",
        "consumer": {
            "window": 74,
            "order": "read this memory FIRST, then RE-MEASURE the baseline live from the API; the memory is a pointer, never a measurement",
            "absent_rule": "memory_absent at the consumer — rebuild it from the ledger (the three generators, in order) and name the absence in the register",
            "chain": {
                "kind": "declared_input",
                **_ptr(INPUTS / "window74_candidates.json"),
                "field": "window_74_plan_text_verbatim",
            },
        },
        "plan_text_for_74_verbatim": cands["window_74_plan_text_verbatim"],
        "snapshot": {
            "captured_at_utc": json.loads(
                (INPUTS / "capture_meta.json").read_text(encoding="utf-8")
            )["captured_at_utc"],
            "manifest": _ptr(INPUTS / "manifest.json"),
            "main_head_at_capture": ledger["inputs"]["main_head_at_capture"],
            "runs": ledger["totals"]["runs"],
            "battery_runs": ledger["totals"]["battery_runs"],
            "chain": {"kind": "snapshot", **_ptr(INPUTS / "capture_meta.json")},
        },
        "baseline_per_target": baseline,
        "named_lessons": lessons,
        "pending_debts": debts,
        "measurement_commands": {
            "law": "read from the API first; never from this memory",
            "head_and_runs": [
                "python3 -I /home/z/my-project/scripts/gh62.py summary",
                "python3 -I /home/z/my-project/scripts/gh62.py runs 10",
            ],
            "a_run_to_its_conclusion": "python3 -I /home/z/my-project/scripts/gh62.py jobs <run_id>",
            "artifact_download": "python3 -I /home/z/my-project/scripts/gh62.py artifacts <run_id> && python3 -I /home/z/my-project/scripts/gh62.py artifact_dl <artifact_id> <name> <dest>",
            "battery_rows": "python3 -I /home/z/my-project/scripts/umdr72_battery_rows.py <battery_number> <artifact_dir> <out.json>",
            "joblog_identity_scan": "python3 scripts/umdr70_joblog_scan.py <job.log> (0 hits required)",
            "rebuild_this_memory": "python3 scripts/umdr73_ledger.py && python3 scripts/umdr73_harvest.py && python3 scripts/umdr73_anchor.py && python3 scripts/umdr73_memory.py",
            "regenerate_the_snapshot": "python3 scripts/umdr73_capture.py (the ONLY networked step) then rebuild in the order above",
        },
        "indices": numbers,
        "pointers": {
            "ledger": ledger_ptr,
            "harvest": harvest_ptr,
            "anchor_judgement": anchor_ptr,
            "snapshot_manifest": _ptr(INPUTS / "manifest.json"),
        },
    }
    # the three-kind law: every leaf is a chain-carrying number, a pointer/evidence, or a named debt — checked structurally
    _three_kind_check(memory, "$")
    return memory


def _three_kind_check(node, path: str, covered: bool = False) -> None:
    """Fail closed: a numeric leaf must sit inside a dict that carries a
    traceability chain (``chain``/``source``) or inside one already covered by
    an ancestor's chain; a bare number elsewhere is a construction error."""
    if isinstance(node, dict):
        if "null_reason" in node:
            return
        covered = covered or any(k in node for k in ("chain", "source"))
        for k, v in node.items():
            if (
                isinstance(v, (int, float))
                and not isinstance(v, bool)
                and not covered
                and k
                not in ("run_number", "id", "value", "window", "runs", "battery_runs", "closed")
            ):
                raise SystemExit(
                    f"memory construction error: a bare number at {path}.{k} without a chain"
                )
            _three_kind_check(v, f"{path}.{k}", covered)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _three_kind_check(v, f"{path}[{i}]", covered)


def main(argv: list[str]) -> int:
    memory = build()
    data = (json.dumps(memory, indent=1, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    if "--check" in argv:
        print("memory check:", "IDENTICAL" if OUT.read_bytes() == data else "DIFFERS")
        return 0 if OUT.read_bytes() == data else 1
    OUT.write_bytes(data)
    print(
        f"memory written: {len(data)} bytes; targets {sorted(memory['baseline_per_target'])}; lessons {len(memory['named_lessons'])}; "
        f"identity verdict {memory['pending_debts']['identity']['verdict']}; anchor {memory['pending_debts']['external_anchor']['verdict']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
