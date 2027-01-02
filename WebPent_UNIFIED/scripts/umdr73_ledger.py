#!/usr/bin/env python3
# ruff: noqa: E501 — the definitions and null reasons are single-line data, not code to re-wrap.
"""UM-DR-73 — CAMPAIGN_LEDGER.json (schema ``umdr73_ledger_v1``): the durable
campaign ledger, a PURE function of the frozen input snapshot
(``deliverables/umdr73/inputs/``) and the tree's own evidence. No network,
no clock, no application knowledge: every target/lab name, every head, every
number comes from the snapshot or from an evidence file — each number with
its traceability chain (field <- source file <- extraction), or ``null``
with its named reason. Run twice on the same inputs: byte-for-byte identical.

usage (from WebPent_UNIFIED): python scripts/umdr73_ledger.py [--check]
  --check  regenerate to memory and compare with the committed ledger
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
INPUTS = REPO / "deliverables/umdr73/inputs"
OUT = REPO / "deliverables/umdr73/CAMPAIGN_LEDGER.json"
SCHEMA = "umdr73_ledger_v1"
# the measuring window's own number and directory: the ledger never reads its
# own output area as evidence (a window's close evidence is not its history)
OWN_WINDOW = int(re.match(r"umdr(\d+)_", Path(__file__).name).group(1))
BATTERY_WORKFLOW_NAME = "umdr49-real-ground-battery"  # workflow NAMES read from the snapshot's runs (not application knowledge)
CI_WORKFLOW_NAME = "WebPent CI"
CAMPAIGN_SCHEMA_PREFIX = "umdr49-real-campaign/"  # the campaign record schema family
ROW_FIELDS = (
    "findings_total",
    "findings_confirmed",
    "injection_points_recorded",
    "candidates_with_injection_points",
    "identity_status",
    "identity_cause",
    "bridge_reasons",
    "elapsed_s",
)
WINDOW_FIELDS = (
    "number",
    "title",
    "opening_date",
    "close_date",
    "heads",
    "ci_runs",
    "battery_runs",
    "battery_rows",
    "primary_records",
    "named_gaps",
    "declared_thaws",
    "docs_only_commits",
    "deliverable_dirs",
)
HEAD_RE = re.compile(r"\b[0-9a-f]{40}\b")
SHORT_RE = re.compile(r"\b[0-9a-f]{7}\b")
DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
HEADING_RE = re.compile(r"^## (UM-DR-\d+(?:\.\d+|_[0-9A-Za-z]+)?)\b(.*)$")


# ---------------------------------------------------------------------------
# the snapshot (fail-closed: every file's sha256 must equal its manifest entry)
# ---------------------------------------------------------------------------
def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_inputs() -> dict:
    manifest = json.loads((INPUTS / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest["entries"]:
        path = INPUTS / entry["file"]
        if not path.is_file() or _sha256(path) != entry["sha256"]:
            raise SystemExit(
                f"inputs/{entry['file']}: missing or tampered (sha256 mismatch) — the snapshot is frozen"
            )
    out = {}
    for name in (
        "api_runs",
        "api_battery_artifacts",
        "api_environment",
        "api_repository",
        "tree_head",
        "capture_meta",
    ):
        out[name] = json.loads((INPUTS / f"{name}.json").read_text(encoding="utf-8"))
    register_bytes = (INPUTS / "register_snapshot.md").read_bytes()
    if hashlib.sha256(register_bytes).hexdigest() != out["tree_head"]["register_sha256"]:
        raise SystemExit("register_snapshot.md does not match tree_head.register_sha256")
    out["register_text"] = register_bytes.decode("utf-8")
    out["manifest_entries"] = len(manifest["entries"])
    return out


# ---------------------------------------------------------------------------
# windows — the register's UM-DR blocks (append-only, primary)
# ---------------------------------------------------------------------------
def parse_windows(text: str) -> list[dict]:
    blocks: list[dict] = []
    current: dict | None = None
    for line in text.splitlines():
        m = HEADING_RE.match(line)
        if m:
            current = {
                "id": m.group(1),
                "number": int(m.group(1).split("-")[2].split(".")[0].split("_")[0]),
                "heading": line.strip(),
                "heading_date": None,
                "lines": [],
            }
            blocks.append(current)
            continue
        if current is not None:
            current["lines"].append(line)
    windows: dict[int, dict] = {}
    for b in blocks:
        body = "\n".join(b["lines"])
        dm = DATE_RE.search(b["heading"]) or DATE_RE.search(body)
        b["date"] = dm.group(1) if dm else None
        b["text"] = body
        w = windows.setdefault(
            b["number"],
            {
                "number": b["number"],
                "titles": [],
                "headings": [],
                "dates": [],
                "heads": set(),
                "texts": [],
                "opening_date": None,
                "close_date": None,
                "blocks": 0,
                "opening_blocks": 0,
                "close_blocks": 0,
                "docs_only_mentions": 0,
            },
        )
        w["blocks"] += 1
        w["titles"].append(b["heading"])
        if b["date"]:
            w["dates"].append(b["date"])
        w["texts"].append(body)
        low = b["heading"].lower()
        if "opening" in low:
            w["opening_blocks"] += 1
        if "close" in low or "addendum" in low:
            w["close_blocks"] += 1
        w["docs_only_mentions"] += body.lower().count("docs-only") + body.lower().count("docs only")
    for w in windows.values():
        dates = sorted(d for d in w["dates"] if d)
        w["opening_date"] = dates[0] if dates else None
        w["close_date"] = dates[-1] if dates else None
        heads40 = set()
        for t in w["texts"]:
            heads40 |= set(HEAD_RE.findall(t))
        w["heads40"] = heads40
    return sorted(windows.values(), key=lambda w: w["number"])


def window_time_index(windows: list[dict]) -> list[tuple[str, int]]:
    """(date, number) for the windows that carry a date — the time fallback."""
    return sorted((w["opening_date"], w["number"]) for w in windows if w["opening_date"])


def window_for_date(dates: list[tuple[str, int]], day: str) -> int | None:
    current = None
    for d, number in dates:
        if d <= day:
            current = number
        else:
            break
    return current


# ---------------------------------------------------------------------------
# runs -> windows
# ---------------------------------------------------------------------------
def attribute_runs(runs: list[dict], windows: list[dict], dates: list[tuple[str, int]]) -> None:
    short_index: dict[str, str] = {}
    for r in runs:
        short_index.setdefault(r["head_sha"][:7], r["head_sha"])
    for w in windows:
        shorts = set()
        for t in w["texts"]:
            for tok in SHORT_RE.findall(t):
                if tok in short_index:
                    shorts.add(short_index[tok])
        w["heads"] = sorted(w["heads40"] | shorts)
    for r in runs:
        mentioning = [w["number"] for w in windows if r["head_sha"] in w["heads"]]
        time_window = window_for_date(dates, r["created_at"][:10])
        if len(mentioning) == 1:
            r["window"], r["attribution_basis"] = mentioning[0], "head_mention"
        elif len(mentioning) > 1:
            r["window"], r["attribution_basis"] = mentioning[0], "earliest_head_mention"
        elif time_window is not None:
            r["window"], r["attribution_basis"] = time_window, "time_window"
        else:
            r["window"], r["attribution_basis"] = None, "head_unattributed"
        r["windows_mentioning"] = mentioning


def battery_runs(runs: list[dict]) -> list[dict]:
    return [r for r in runs if r["name"] == BATTERY_WORKFLOW_NAME]


def run_interval(r: dict) -> tuple[str, str]:
    return r["created_at"], r["updated_at"] or r["created_at"]


def _parse_ts(ts: str) -> str:
    return ts.replace("Z", "+00:00") if ts.endswith("Z") else ts


def battery_run_for_timestamp(ts: str, battery: list[dict]) -> dict | None:
    """The battery run whose [created_at, updated_at] interval contains the
    record's own measured_at — a measurement, not a guess."""
    try:
        from datetime import datetime

        t = datetime.fromisoformat(_parse_ts(ts))
    except ValueError:
        return None
    for r in battery:
        try:
            c = datetime.fromisoformat(_parse_ts(r["created_at"]))
            u = datetime.fromisoformat(_parse_ts(r["updated_at"] or r["created_at"]))
        except ValueError:
            continue
        if c <= t <= u:
            return r
    return None


# ---------------------------------------------------------------------------
# evidence in the tree — primary campaign records + derived battery rows
# ---------------------------------------------------------------------------
def _null(reason: str) -> dict:
    return {"null_reason": reason}


def _api(obj):
    """An API reading embedded verbatim, its nulls named (the API's own null is
    evidence — a bare None never stands for a value in this ledger)."""
    if isinstance(obj, dict):
        return {k: _api(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_api(v) for v in obj]
    return obj if obj is not None else _null("null_in_the_api_reading")


def _row_from_record(
    d: dict, file_sha: str, path: str, source_kind: str, record_schema: str | None, extra: dict
) -> dict:
    row = {
        "source": {
            "kind": source_kind,
            "file": path,
            "sha256": file_sha,
            "record_schema": record_schema,
        },
        "target": d.get("target_url")
        or d.get("url")
        or d.get("url_")
        or _null("target_absent_in_record"),
        "missing_fields": [],
    }
    supply = d.get("supply") if isinstance(d.get("supply"), dict) else {}
    identity = (
        d.get("identity_acquisition") if isinstance(d.get("identity_acquisition"), dict) else {}
    )
    bridge = d.get("form_surface_bridge") if isinstance(d.get("form_surface_bridge"), dict) else {}
    candidates = {
        "findings_total": d.get("findings_total"),
        "findings_confirmed": d.get("findings_confirmed"),
        "injection_points_recorded": d.get(
            "injection_points_recorded", supply.get("injection_points_recorded")
        ),
        "candidates_with_injection_points": d.get(
            "candidates_with_injection_points",
            (supply.get("candidates") or {}).get("with_injection_points"),
        ),
        "identity_status": identity.get("status"),
        "identity_cause": identity.get("cause"),
        "bridge_reasons": bridge.get("reasons"),
        "elapsed_s": d.get("elapsed_s"),
    }
    for k, v in candidates.items():
        row[k] = v if v is not None else _null("field_absent_in_record")
        if v is None:
            row["missing_fields"].append(k)
    row["lab"] = d.get("app") or d.get("lab") or d.get("name") or _null("lab_absent_in_record")
    row["measured_at_utc"] = (
        d.get("measured_at_utc") or d.get("measured_at") or _null("measured_at_absent_in_record")
    )
    row.update(extra)
    return row


def primary_records(deliverables: Path) -> list[dict]:
    records: list[dict] = []
    for path in sorted(deliverables.rglob("*.json")):
        if OUT.parent in path.parents:
            continue
        try:
            d = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not (
            isinstance(d, dict)
            and str(d.get("schema", "")).startswith(CAMPAIGN_SCHEMA_PREFIX)
            and "target_url" in d
            and "findings_total" in d
        ):
            continue
        rel = str(path.relative_to(REPO))
        row = _row_from_record(
            d,
            _sha256(path),
            rel,
            "primary_record",
            d.get("schema"),
            {"run": d.get("run"), "schema_version": d.get("schema")},
        )
        records.append(row)
    return records


def _derived_adapter(path: Path, d: dict) -> list[dict]:
    """The three derived-row formats the previous windows committed (their own
    first-hand reads of the downloaded artifacts) — each row tagged as
    ``derived`` with the file's sha256; an unreadable structure names itself."""
    rel = str(path.relative_to(REPO))
    sha = _sha256(path)
    out: list[dict] = []
    schema = str(d.get("schema", "")) if isinstance(d, dict) else ""
    batteries: dict = {}
    if schema == "umdr70-battery-rows/1.0.0":
        for num, b in (d.get("batteries") or {}).items():
            batteries[str(num)] = {
                **{
                    k: b.get(k)
                    for k in (
                        "run_id",
                        "head",
                        "event",
                        "created_at",
                        "artifact_id",
                        "artifact_sha256",
                    )
                },
                "rows": b.get("rows") or {},
            }
    elif schema == "umdr71-provisioned-login-matrix/1.0.0":
        b = d.get("battery") or {}
        if isinstance(b, dict) and b.get("rows"):
            batteries[str(b.get("run_number"))] = {
                **{
                    k: b.get(k)
                    for k in (
                        "run_id",
                        "head",
                        "event",
                        "conclusion",
                        "artifact_id",
                        "artifact_sha256",
                    )
                },
                "rows": b.get("rows"),
            }
    elif (
        schema == ""
        and set(d.keys()) >= {"battery", "rows"}
        and path.name.startswith("battery_rows_")
    ):
        batteries[str(d.get("battery"))] = {
            "artifact_dir": d.get("artifact_dir"),
            "pattern": d.get("pattern"),
            "entrypoint": d.get("entrypoint"),
            "rows": d.get("rows") or {},
        }
    else:
        return [
            {
                "source": {"kind": "derived", "file": rel, "sha256": sha, "schema": schema or None},
                "lab": None,
                "battery_run": None,
                "null_reason": "derived_format_unread",
            }
        ]
    for num, b in batteries.items():
        for lab, r in (b.get("rows") or {}).items():
            if not isinstance(r, dict):
                continue
            meta = {
                k: (b.get(k) if b.get(k) is not None else _null("field_absent_in_derived_metadata"))
                for k in (
                    "run_id",
                    "head",
                    "event",
                    "created_at",
                    "conclusion",
                    "artifact_id",
                    "artifact_sha256",
                )
            }
            row = {
                "source": {
                    "kind": "derived",
                    "file": rel,
                    "sha256": sha,
                    "schema": schema or "battery_rows_file",
                    "battery_run_number": int(num)
                    if str(num).isdigit()
                    else _null("battery_run_number_absent_in_derived_file"),
                },
                "battery_run": meta,
                "lab": lab,
                "missing_fields": [],
            }
            for k in ROW_FIELDS:
                v = r.get(k)
                row[k] = v if v is not None else _null("field_absent_in_derived_row")
                if v is None:
                    row["missing_fields"].append(k)
            row["target"] = (
                r["target_url"]
                if r.get("target_url")
                else _null("target_absent_in_derived_row (the row names its record instead)")
            )
            row["record"] = (
                r.get("record")
                if r.get("record") is not None
                else _null("record_absent_in_derived_row")
            )
            out.append(row)
    return out


def derived_rows(deliverables: Path) -> list[dict]:
    rows: list[dict] = []
    for path in sorted(deliverables.rglob("*.json")):
        if OUT.parent in path.parents:
            continue
        try:
            d = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(d, dict):
            continue
        schema = str(d.get("schema", ""))
        if schema in ("umdr70-battery-rows/1.0.0", "umdr71-provisioned-login-matrix/1.0.0") or (
            schema == "" and path.name.startswith("battery_rows_") and "rows" in d
        ):
            rows.extend(_derived_adapter(path, d))
    return rows


def declared_thaws(window_numbers: list[int]) -> dict[int, list[dict]]:
    """The files each window's own refreeze script declares — read from the
    script's RE-PINNED tuple (the declared artifact itself)."""
    out: dict[int, list[dict]] = {}
    for n in window_numbers:
        for path in sorted((REPO / "scripts").glob(f"refreeze_manifest_umdr{n}*.py")):
            text = path.read_text(encoding="utf-8")
            m = re.search(r"REPINNED_FILES\s*=\s*\((.*?)\)", text, re.S)
            if not m:
                continue
            files = re.findall(r'"([^"]+)"', m.group(1))
            present = [f for f in files if (REPO / f).is_file()]
            out.setdefault(n, []).append(
                {
                    "script": str(path.relative_to(REPO)),
                    "declared_files": files,
                    "present_in_tree": present,
                    "sha256_now": {f: _sha256(REPO / f) for f in present},
                }
            )
    return out


def close_evidence_gaps(deliverables: Path, n: int) -> dict:
    if n == OWN_WINDOW:
        return _null(
            "own_window_not_measured_in_own_ledger (its close evidence follows the ledger)"
        )
    path = deliverables / f"umdr{n}" / "CLOSE_EVIDENCE.json"
    if not path.is_file():
        return _null("deliverable_absent:CLOSE_EVIDENCE.json")
    d = json.loads(path.read_text(encoding="utf-8"))
    gates = d.get("gates") if isinstance(d, dict) else None
    if not isinstance(gates, dict):
        return _null("gates_absent_in_close_evidence")
    named = {
        k: (v.get("status") if isinstance(v, dict) else str(v))
        for k, v in gates.items()
        if isinstance(v, dict)
        and str(v.get("status", "")).upper().startswith(("NAMED", "NOT MET", "BLOCKED"))
    }
    return {
        "file": str(path.relative_to(REPO)),
        "sha256": _sha256(path),
        "gates_total": len(gates),
        "named_gaps": named,
    }


# ---------------------------------------------------------------------------
# the ledger
# ---------------------------------------------------------------------------
def build() -> dict:
    inp = load_inputs()
    runs = inp["api_runs"]["runs"]
    windows = parse_windows(inp["register_text"])
    dates = window_time_index(windows)
    attribute_runs(runs, windows, dates)
    battery = battery_runs(runs)
    deliverables = REPO / "deliverables"
    primaries = primary_records(deliverables)
    for rec in primaries:
        ts = rec["measured_at_utc"] if isinstance(rec["measured_at_utc"], str) else None
        run = battery_run_for_timestamp(ts, battery) if ts else None
        rec["battery_run"] = (
            {
                "run_number": run["run_number"],
                "id": run["id"],
                "head": run["head_sha"][:7],
                "conclusion": _api(run["conclusion"]),
                "basis": "measured_at_within_run_interval",
            }
            if run
            else _null(
                "no_battery_run_interval_contains_measured_at (a local measurement or an unreadable run)"
            )
        )
        rec["window"] = window_for_date(dates, ts[:10]) if ts else None
        dm = re.search(r"deliverables/(?:umdr(\d+)[^/]*)/", rec["source"]["file"])
        rec["filed_in_window"] = int(dm.group(1)) if dm else _null("no_deliverable_dir_in_path")
    derived = derived_rows(deliverables)
    thaws = declared_thaws([w["number"] for w in windows])
    artifacts = inp["api_battery_artifacts"]["runs"]

    rows = []
    rebuilt = 0
    required_total = 0
    for w in windows:
        n = w["number"]
        ci = [r for r in runs if r["window"] == n and r["name"] == CI_WORKFLOW_NAME]
        bat = [r for r in battery if r["window"] == n]
        row: dict = {}
        values = {
            "number": n,
            "title": w["titles"][0],
            "opening_date": w["opening_date"],
            "close_date": w["close_date"],
            "heads": w["heads"] or None,
            "ci_runs": [
                {
                    "run_number": r["run_number"],
                    "id": r["id"],
                    "head": r["head_sha"][:7],
                    "event": r["event"],
                    "conclusion": _api(r["conclusion"]),
                    "created_at": r["created_at"],
                    "attribution": r["attribution_basis"],
                }
                for r in ci
            ]
            or None,
            "battery_runs": [
                {
                    "run_number": r["run_number"],
                    "id": r["id"],
                    "head": r["head_sha"][:7],
                    "event": r["event"],
                    "conclusion": _api(r["conclusion"]),
                    "created_at": r["created_at"],
                    "attribution": r["attribution_basis"],
                    "artifact_ids": [
                        a.get("id") for a in artifacts.get(str(r["run_number"]), []) if a.get("id")
                    ],
                }
                for r in bat
            ]
            or None,
            "battery_rows": [
                d
                for d in derived
                if d["source"].get("battery_run_number") in {r["run_number"] for r in bat}
            ]
            or None,
            "primary_records": [p for p in primaries if p["window"] == n] or None,
            "named_gaps": close_evidence_gaps(deliverables, n),
            "declared_thaws": thaws.get(n)
            or _null("no_refreeze_script_for_window (no declared thaw recorded by a script)"),
            "docs_only_commits": w["docs_only_mentions"] or _null("no_docs_only_mention_in_block"),
            "deliverable_dirs": sorted(
                str(p.relative_to(REPO))
                for p in deliverables.glob(f"umdr{n}*")
                if p.is_dir() and p != OUT.parent
            )
            or _null("deliverable_absent"),
        }
        for k, v in values.items():
            required_total += 1
            if v is None or (isinstance(v, dict) and "null_reason" in v):
                row[k] = v if v is not None else _null("no_value_in_sources")
            else:
                rebuilt += 1
                row[k] = v
        row["blocks"] = w["blocks"]
        rows.append(row)

    first_window = windows[0]["number"] if windows else None
    first_battery = battery[0] if battery else None
    first_prim = min(
        (p for p in primaries if isinstance(p["measured_at_utc"], str)),
        key=lambda p: p["measured_at_utc"],
        default=None,
    )
    ledger = {
        "schema": SCHEMA,
        "generated_by": "scripts/umdr73_ledger.py — a pure function of deliverables/umdr73/inputs + the tree (no network, no clock)",
        "inputs": {
            "manifest_entries": inp["manifest_entries"],
            "capture": inp["capture_meta"],
            "register_sha256": inp["tree_head"]["register_sha256"],
            "register_lines": inp["tree_head"]["register_lines"],
            "main_head_at_capture": inp["api_repository"]["main_head"],
            "environment": _api(inp["api_environment"]),
        },
        "definitions": {
            "campaign_unit": "a UM-DR window opened in the register + its CI runs and battery runs",
            "run_window_attribution": "head_mention (the window's block names the run's head) | earliest_head_mention | time_window (the run's date falls in the window's span) | head_unattributed",
            "primary_record": f"a campaign record file in the tree (schema {CAMPAIGN_SCHEMA_PREFIX}*) with target_url + findings_total",
            "derived_row": "a battery row committed by a previous window from its own first-hand read of a downloaded artifact (tagged derived; never primary)",
            "null_rule": "every missing value is null with its named reason — never estimated",
            "row_fields": list(ROW_FIELDS),
            "window_fields": list(WINDOW_FIELDS),
        },
        "totals": {
            "windows": len(windows),
            "runs": len(runs),
            "battery_runs": len(battery),
            "ci_runs": sum(1 for r in runs if r["name"] == CI_WORKFLOW_NAME),
            "primary_records": len(primaries),
            "derived_rows": len(derived),
        },
        "first_campaign": {
            "first_window_in_register": {
                "number": first_window,
                "title": windows[0]["titles"][0] if windows else _null("no_window_in_register"),
                "opening_date": (
                    windows[0]["opening_date"]
                    if windows and windows[0]["opening_date"]
                    else _null("heading_date_absent_for_the_first_window")
                ),
                "source": "register_snapshot.md (the first UM-DR heading)",
            },
            "first_battery_run": (
                {
                    "run_number": first_battery["run_number"],
                    "id": first_battery["id"],
                    "head": first_battery["head_sha"][:7],
                    "event": first_battery["event"],
                    "conclusion": _api(first_battery["conclusion"]),
                    "created_at": first_battery["created_at"],
                    "source": "inputs/api_runs.json (the earliest battery-workflow run readable)",
                }
                if first_battery
                else _null("no_battery_run_in_snapshot")
            ),
            "first_primary_record": (
                {
                    "file": first_prim["source"]["file"],
                    "sha256": first_prim["source"]["sha256"],
                    "measured_at_utc": first_prim["measured_at_utc"],
                    "lab": first_prim["lab"],
                    "battery_run": first_prim["battery_run"],
                    "schema": first_prim["source"]["record_schema"],
                    "source": "the tree (the earliest campaign record file by its own measured_at)",
                }
                if first_prim
                else _null("no_primary_record_in_tree")
            ),
            "field_records_dirs": sorted(
                str(p.relative_to(REPO))
                for p in deliverables.rglob("FIELD_CAMPAIGN_RECORDS")
                if p.is_dir()
            )
            or _null("no_FIELD_CAMPAIGN_RECORDS_dir_in_tree"),
        },
        "retrieval_index": {
            "definition": "window fields rebuilt from primary sources ÷ window fields required × 100",
            "fields_rebuilt": rebuilt,
            "fields_required": required_total,
            "value": round(100.0 * rebuilt / required_total, 2)
            if required_total
            else _null("no_windows"),
        },
        "runs_by_window": {
            str(w["number"]): {
                "ci": [
                    r["run_number"]
                    for r in runs
                    if r["window"] == w["number"] and r["name"] == CI_WORKFLOW_NAME
                ],
                "battery": [r["run_number"] for r in battery if r["window"] == w["number"]],
            }
            for w in windows
        },
        "windows": rows,
    }
    return ledger


def render(ledger: dict) -> bytes:
    return (json.dumps(ledger, indent=1, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")


def main(argv: list[str]) -> int:
    ledger = build()
    data = render(ledger)
    if "--check" in argv:
        current = OUT.read_bytes() if OUT.is_file() else b""
        print("ledger check:", "IDENTICAL" if current == data else "DIFFERS")
        return 0 if current == data else 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(data)
    print(
        f"ledger written: {len(data)} bytes; windows {ledger['totals']['windows']}; "
        f"runs {ledger['totals']['runs']}; primary records {ledger['totals']['primary_records']}; "
        f"derived rows {ledger['totals']['derived_rows']}; retrieval_index {ledger['retrieval_index']['value']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
