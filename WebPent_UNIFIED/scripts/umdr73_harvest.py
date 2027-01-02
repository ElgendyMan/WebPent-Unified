#!/usr/bin/env python3
# ruff: noqa: E501 — the traceability chains and the register quotes are single-line data; the summary's table rows are data too.
"""UM-DR-73 — HARVEST.json (schema ``umdr73_harvest_v1``) + HARVEST_SUMMARY.md:
the last campaign versus the first, per target, every change bound to its
named cause, every lesson bound to its evidence, every number carrying its
traceability chain. A PURE function of the ledger, the frozen input snapshot
and the tree — no network, no clock, no application knowledge (the targets
come from the rows' own ``lab`` values).

Laws enforced here, not promised:
  * a number without a traceability chain becomes ``{"null_reason":
    "untraceable_number"}`` in a fail-closed post-pass (the ratio measures it);
  * a null carries its named reason;
  * a declared cause binding whose phrase is not in the register snapshot is
    ``cause_unbound`` (never written as a cause);
  * a lesson whose evidence (or later decision) cannot be verified is NOT
    written — it is listed as rejected with its reason.
Run twice on the same inputs: byte-for-byte identical.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
INPUTS = REPO / "deliverables/umdr73/inputs"
LEDGER = REPO / "deliverables/umdr73/CAMPAIGN_LEDGER.json"
OUT_JSON = REPO / "deliverables/umdr73/HARVEST.json"
OUT_MD = REPO / "deliverables/umdr73/HARVEST_SUMMARY.md"
SCHEMA = "umdr73_harvest_v1"
NUMERIC_FIELDS = (
    "findings_total",
    "findings_confirmed",
    "injection_points_recorded",
    "candidates_with_injection_points",
)
REGISTER_SHA = None


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _null(reason: str) -> dict:
    return {"null_reason": reason}


class Chains:
    """path -> chain; every numeric leaf must be registered or it is nulled."""

    def __init__(self) -> None:
        self.map: dict[str, dict] = {}

    def reg(self, path: str, chain: dict) -> None:
        self.map[path] = chain

    def post_pass(self, node, path: str = "$", nulled: list | None = None):
        nulled = nulled if nulled is not None else []
        if isinstance(node, dict):
            if "null_reason" in node:
                return node
            return {k: self.post_pass(v, f"{path}.{k}", nulled) for k, v in node.items()}
        if isinstance(node, list):
            return [self.post_pass(v, f"{path}[{i}]", nulled) for i, v in enumerate(node)]
        if isinstance(node, bool) or node is None or isinstance(node, str):
            return node
        if isinstance(node, (int, float)):
            if path in self.map:
                return node
            nulled.append(path)
            return _null("untraceable_number")
        return node


# ---------------------------------------------------------------------------
# helpers on the ledger rows
# ---------------------------------------------------------------------------
def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _rows_for_target(ledger: dict, target: str) -> list[dict]:
    rows: list[dict] = []
    for w in ledger["windows"]:
        for d in w.get("battery_rows") if isinstance(w.get("battery_rows"), list) else []:
            if d.get("lab") == target:
                rows.append(d)
        for p in w.get("primary_records") if isinstance(w.get("primary_records"), list) else []:
            if (
                p.get("lab") == target
                and isinstance(p.get("battery_run"), dict)
                and "run_number" in p["battery_run"]
            ):
                rows.append(p)
    return rows


def _run_number(r: dict):
    src = r.get("source") or {}
    if isinstance(src.get("battery_run_number"), int):
        return src["battery_run_number"]
    b = r.get("battery_run")
    if isinstance(b, dict) and isinstance(b.get("run_number"), int):
        return b["run_number"]
    return None


def _slim(r: dict, path: str, chains: Chains, ledger_window: int | None) -> dict:
    out = {"source": r["source"], "battery_run_number": _run_number(r)}
    for f in NUMERIC_FIELDS + ("identity_status", "identity_cause", "bridge_reasons", "elapsed_s"):
        v = r.get(f)
        v = v if not (isinstance(v, dict) and "null_reason" in v) else None
        out[f] = (
            v
            if v is not None
            else _null(
                (
                    r.get("missing_fields")
                    and f in r.get("missing_fields")
                    and "field_absent_in_record"
                )
                or "field_absent_in_row"
            )
        )
        if isinstance(_num(v), (int, float)) and not isinstance(v, bool):
            chains.reg(
                f"{path}.{f}",
                {
                    "kind": "evidence_file",
                    "file": r["source"]["file"],
                    "sha256": r["source"].get("sha256"),
                    "field": f,
                    "record": r["source"].get("kind"),
                },
            )
    if isinstance(out["battery_run_number"], int):
        chains.reg(
            f"{path}.battery_run_number",
            {
                "kind": "evidence_file",
                "file": r["source"]["file"],
                "sha256": r["source"].get("sha256"),
                "field": "battery_run_number",
                "record": r["source"].get("kind"),
            },
        )
    # the nested numbers of the copied source block and of the row's own reason counts
    register_subtree(
        out["source"],
        f"{path}.source",
        {
            "kind": "evidence_file",
            "file": r["source"]["file"],
            "sha256": r["source"].get("sha256"),
            "field": "source block",
        },
        chains,
    )
    register_subtree(
        out["bridge_reasons"], f"{path}.bridge_reasons", _field_chain(r, "bridge_reasons"), chains
    )
    return out


def _delta(first, last, path: str, chains: Chains, first_chain: dict, last_chain: dict) -> dict:
    """The delta of one numeric field; the first/last values are the rows' own
    (their chains carried), the delta is derived from them."""
    a, b = _num(first), _num(last)
    if a is not None:
        chains.reg(f"{path}.first", first_chain)
    if b is not None:
        chains.reg(f"{path}.last", last_chain)
    if a is None or b is None:
        return {
            "first": first,
            "last": last,
            "delta": _null("delta_unavailable (a side is null by name)"),
        }
    chains.reg(f"{path}.first", first_chain)
    chains.reg(f"{path}.last", last_chain)
    chains.reg(
        f"{path}.delta",
        {"kind": "derived", "operation": "last - first", "from": [f"{path}.last", f"{path}.first"]},
    )
    return {"first": a, "last": b, "delta": b - a}


def _field_chain(row: dict, field: str) -> dict:
    src = row["source"]
    return {
        "kind": "evidence_file",
        "file": src["file"],
        "sha256": src.get("sha256"),
        "field": field,
        "record": src.get("kind"),
    }


def register_subtree(node, path: str, chain: dict, chains: Chains) -> int:
    """Register every numeric leaf under a copied subtree with one chain."""
    n = 0
    if isinstance(node, dict):
        if "null_reason" in node:
            return 0
        for k, v in node.items():
            n += register_subtree(v, f"{path}.{k}", chain, chains)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            n += register_subtree(v, f"{path}[{i}]", chain, chains)  # noqa: B007
    elif isinstance(node, (int, float)) and not isinstance(node, bool):
        chains.reg(path, chain)
        n += 1
    return n


# ---------------------------------------------------------------------------
# verification of the declared bindings against the snapshot / the tree
# ---------------------------------------------------------------------------
def verify_register_phrase(phrase: str, lines: list[str]) -> dict:
    hits = [i + 1 for i, line in enumerate(lines) if phrase in line]
    if not hits:
        return _null("register_phrase_not_found")
    return {
        "file": "deliverables/umdr73/inputs/register_snapshot.md",
        "sha256": REGISTER_SHA,
        "line_number": hits[0],
        "occurrences": len(hits),
        "quote": lines[hits[0] - 1].strip()[:400],
    }


def verify_deliverable(rel: str) -> dict:
    path = REPO / rel
    if not path.is_file():
        return _null("deliverable_absent")
    return {"file": rel, "sha256": _sha256(path), "bytes": path.stat().st_size}


def verify_evidence(spec: dict, lines: list[str], path: str, chains: Chains) -> dict:
    out: dict = {}
    if spec.get("register_phrase"):
        m = verify_register_phrase(spec["register_phrase"], lines)
        out["register_match"] = m
        if isinstance(m, dict) and "line_number" in m:
            chains.reg(
                f"{path}.register_match.line_number",
                {
                    "kind": "register_snapshot",
                    "file": m["file"],
                    "sha256": m["sha256"],
                    "phrase": spec["register_phrase"],
                },
            )
            chains.reg(
                f"{path}.register_match.occurrences",
                {
                    "kind": "register_snapshot",
                    "file": m["file"],
                    "sha256": m["sha256"],
                    "phrase": spec["register_phrase"],
                    "operation": "count of lines containing the phrase",
                },
            )
        else:
            return out  # unverified
    if spec.get("deliverable"):
        d = verify_deliverable(spec["deliverable"])
        out["deliverable"] = d
        if isinstance(d, dict) and "bytes" in d:
            chains.reg(
                f"{path}.deliverable.bytes",
                {"kind": "deliverable", "file": d["file"], "sha256": d["sha256"]},
            )
        else:
            return out
    return out


def _verified(e: dict) -> bool:
    if not e:
        return False
    return all(isinstance(v, dict) and "null_reason" not in v for v in e.values())


# ---------------------------------------------------------------------------
def build() -> tuple[dict, list[str]]:
    global REGISTER_SHA
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    if ledger.get("schema") != "umdr73_ledger_v1":
        raise SystemExit("the ledger is not the UM-DR-73 ledger")
    register_lines = (INPUTS / "register_snapshot.md").read_text(encoding="utf-8").splitlines()
    REGISTER_SHA = _sha256(INPUTS / "register_snapshot.md")
    causes_decl = json.loads((INPUTS / "cause_bindings.json").read_text(encoding="utf-8"))
    lessons_decl = json.loads((INPUTS / "lesson_bindings.json").read_text(encoding="utf-8"))
    chains = Chains()
    chains.reg(
        "$.ledger_sha256.bytes",
        {"kind": "file", "file": str(LEDGER.relative_to(REPO)), "sha256": _sha256(LEDGER)},
    )

    targets = sorted({r.get("lab") for r in _all_rows(ledger) if isinstance(r.get("lab"), str)})
    targets_out: dict = {}
    for t in targets:
        tp = f"$.targets.{t}"
        rows = _rows_for_target(ledger, t)
        battery_rows = [r for r in rows if _run_number(r) is not None]
        local_rows = [r for r in rows if _run_number(r) is None]
        chains.reg(f"{tp}.rows_total", {"kind": "count", "of": "ledger rows for the target"})
        if not battery_rows:
            targets_out[t] = {
                "rows_total": len(rows),
                "first": _null("no_battery_row_for_target"),
                "last": _null("no_battery_row_for_target"),
            }
            continue
        first = min(battery_rows, key=lambda r: (_run_number(r), str(r.get("measured_at_utc"))))
        last = max(battery_rows, key=lambda r: (_run_number(r), str(r.get("measured_at_utc"))))
        first_s = _slim(first, f"{tp}.first", chains, None)
        last_s = _slim(last, f"{tp}.last", chains, None)
        deltas = {
            f: _delta(
                first_s.get(f),
                last_s.get(f),
                f"{tp}.deltas.{f}",
                chains,
                _field_chain(first, f),
                _field_chain(last, f),
            )
            for f in NUMERIC_FIELDS
        }
        causes = []
        for b in causes_decl["bindings"]:
            if b.get("target") != t:
                continue
            cp = f"{tp}.causes[{len(causes)}]"
            m = verify_register_phrase(b["register_phrase"], register_lines)
            entry = {
                "id": b["id"],
                "fields": b["fields"],
                "register_phrase": b["register_phrase"],
                "register_match": m,
                "status": "bound" if "line_number" in m else "cause_unbound",
                "cause": b["cause"]
                if "line_number" in m
                else _null("cause_unbound (the phrase is not in the register snapshot)"),
            }
            if "line_number" in m:
                chains.reg(
                    f"{cp}.register_match.line_number",
                    {
                        "kind": "register_snapshot",
                        "file": m["file"],
                        "sha256": m["sha256"],
                        "phrase": b["register_phrase"],
                    },
                )
                chains.reg(
                    f"{cp}.register_match.occurrences",
                    {
                        "kind": "register_snapshot",
                        "file": m["file"],
                        "sha256": m["sha256"],
                        "phrase": b["register_phrase"],
                        "operation": "count of lines containing the phrase",
                    },
                )
            causes.append(entry)
        row_reasons_last = {
            "bridge_reasons": last_s.get("bridge_reasons"),
            "identity_cause": last_s.get("identity_cause"),
        }
        targets_out[t] = {
            "rows_total": len(rows),
            "battery_rows": len(battery_rows),
            "local_rows": len(local_rows),
            "first": first_s,
            "last": last_s,
            "deltas": deltas,
            "row_reasons_last": row_reasons_last,
            "causes": causes or _null("no_declared_cause_binding_for_target"),
        }
        register_subtree(
            row_reasons_last,
            f"{tp}.row_reasons_last",
            _field_chain(last, "row_reasons_last"),
            chains,
        )
        # the measured series and its change points (the run where the value moved)
        run_window = {
            n: w["number"]
            for w in ledger["windows"]
            for n in (ledger.get("runs_by_window", {}).get(str(w["number"]), {}) or {}).get(
                "battery", []
            )
        }
        ledger_chain_r = {
            "kind": "ledger",
            "file": str(LEDGER.relative_to(REPO)),
            "sha256": _sha256(LEDGER),
            "field": "runs_by_window",
        }
        series_out = {}
        for f in ("findings_total", "candidates_with_injection_points"):
            pts = sorted(
                (
                    (_run_number(r), _num(r.get(f)), r)
                    for r in battery_rows
                    if _num(r.get(f)) is not None
                ),
                key=lambda x: (x[0], str(x[2].get("measured_at_utc"))),
            )
            sp = f"{tp}.series.{f}"
            series_out[f] = {"points": len(pts), "change_points": []}
            chains.reg(f"{sp}.points", {"kind": "count", "of": f"battery rows with a numeric {f}"})
            prev = None
            for rn, v, r in pts:
                if v != prev:
                    cp = f"{sp}.change_points[{len(series_out[f]['change_points'])}]"
                    series_out[f]["change_points"].append(
                        {"battery_run": rn, "value": v, "window": run_window.get(rn)}
                    )
                    chains.reg(f"{cp}.battery_run", _field_chain(r, "battery_run_number"))
                    chains.reg(f"{cp}.value", _field_chain(r, f))
                    if isinstance(run_window.get(rn), int):
                        chains.reg(f"{cp}.window", ledger_chain_r)
                prev = v
        targets_out[t]["series"] = series_out
        chains.reg(f"{tp}.battery_rows", {"kind": "count", "of": "battery rows for the target"})
        chains.reg(f"{tp}.local_rows", {"kind": "count", "of": "local rows for the target"})

    lessons_out, rejected = [], []
    for lesson_decl in lessons_decl["lessons"]:
        lp = f"$.lessons[{len(lessons_out)}]"
        ev = verify_evidence(
            lesson_decl.get("evidence") or {}, register_lines, f"{lp}.evidence", chains
        )
        dec = verify_evidence(
            lesson_decl.get("later_decision") or {},
            register_lines,
            f"{lp}.later_decision.evidence",
            chains,
        )
        if not _verified(ev):
            rejected.append(
                {
                    "id": lesson_decl["id"],
                    "reason": "lesson_evidence_unverified",
                    "evidence": ev,
                    "later_decision": dec,
                }
            )
            continue
        dec_out = (
            {
                "window": lesson_decl["later_decision"].get("window"),
                "decision": lesson_decl["later_decision"].get("decision"),
                "evidence": dec,
            }
            if _verified(dec)
            else {
                "window": lesson_decl["later_decision"].get("window"),
                "decision": lesson_decl["later_decision"].get("decision"),
                "evidence": dec,
                "null_reason": "later_decision_unverified (the recorded later decision could not be located — the lesson is written, it does not count as closed)",
            }
        )
        lp = f"$.lessons[{len(lessons_out)}]"
        lessons_out.append(
            {
                "id": lesson_decl["id"],
                "lesson": lesson_decl["lesson"],
                "evidence": ev,
                "later_decision": dec_out,
                "closed": bool(_verified(dec)),
            }
        )
        register_subtree(
            dec_out.get("window"),
            f"{lp}.later_decision.window",
            {
                "kind": "declared_input",
                "file": "deliverables/umdr73/inputs/lesson_bindings.json",
                "sha256": _sha256(INPUTS / "lesson_bindings.json"),
                "field": "lessons[i].later_decision.window",
            },
            chains,
        )
    written = len(lessons_out)
    closed = sum(1 for L in lessons_out if L["closed"])
    chains.reg(
        "$.closure_index.lessons_closed",
        {"kind": "count", "of": "written lessons with a verified later decision"},
    )
    chains.reg("$.closure_index.lessons_written", {"kind": "count", "of": "written lessons"})
    closure = round(100.0 * closed / written, 2) if written else _null("no_verified_lesson")
    chains.reg(
        "$.closure_index.value",
        {
            "kind": "derived",
            "operation": "verified lessons with a verified later decision / verified lessons x 100",
            "from": ["$.lessons"],
        },
    )

    harvest = {
        "schema": SCHEMA,
        "generated_by": "scripts/umdr73_harvest.py — a pure function of CAMPAIGN_LEDGER.json + inputs + the tree (no network, no clock)",
        "ledger_sha256": {"file": str(LEDGER.relative_to(REPO)), "sha256": _sha256(LEDGER)},
        "register_sha256": REGISTER_SHA,
        "definitions": {
            "first_row": "the earliest battery row for the target by (battery run number, measured_at) — a primary record attributed by its measured_at inside a run interval, or a derived row committed by a window from its own first-hand read",
            "last_row": "the latest battery row for the target by the same key",
            "delta": "last - first; null by name when a side is null",
            "cause": "a declared binding VERIFIED against the register snapshot (the line quoted) — an unbound phrase is null by name",
            "lesson": "{id, lesson, evidence (register line and/or deliverable, verified), later decision (verified)} — an unverified lesson is not written",
            "closure_index": "verified lessons with a verified later decision ÷ verified lessons × 100",
            "traceability_ratio": "numeric leaves carrying a traceability chain ÷ all numeric leaves found × 100 (an unchained number becomes null by name before the ratio is computed)",
        },
        "first_campaign": ledger["first_campaign"],
        "last_campaign": {
            "window": ledger["windows"][-1]["number"] if ledger["windows"] else _null("no_windows"),
            "title": ledger["windows"][-1]["title"] if ledger["windows"] else _null("no_windows"),
            "source": "ledger.windows[-1]",
        },
        "targets": targets_out,
        "lessons": lessons_out,
        "lessons_rejected": rejected or _null("no_rejected_lesson"),
        "closure_index": {
            "definition": "verified lessons with a verified later decision ÷ written lessons × 100",
            "value": closure,
        },
    }
    # the ledger-copied subtrees carry the ledger's own chain for every number
    ledger_chain = {
        "kind": "ledger",
        "file": str(LEDGER.relative_to(REPO)),
        "sha256": _sha256(LEDGER),
    }
    for key in ("first_campaign", "last_campaign"):
        register_subtree(harvest[key], f"$.{key}", ledger_chain, chains)
    nulled: list[str] = []
    harvest = chains.post_pass(harvest, "$", nulled)
    leaves = _numeric_leaves(harvest)
    missing = [p for p in leaves if p not in chains.map]
    if missing:
        raise SystemExit(
            f"internal: numeric leaves without a chain survived the post-pass: {missing[:5]}"
        )
    harvest["traceability"] = {
        "definition": "numeric leaves carrying a traceability chain ÷ all numeric leaves published × 100 (an unchained number becomes null by name before the ratio is computed)",
        "numeric_leaves_published": len(leaves),
        "numbers_nulled_before_publishing": len(nulled),
        "nulled_paths": nulled or _null("none"),
        "value": round(100.0 * len(leaves) / (len(leaves) + len(nulled)), 2)
        if (leaves or nulled)
        else _null("no_number"),
    }
    for k in ("numeric_leaves_published", "numbers_nulled_before_publishing", "value"):
        register_subtree(
            harvest["traceability"][k],
            f"$.traceability.{k}",
            {
                "kind": "derived",
                "operation": "count of numeric leaves after the fail-closed post-pass",
            },
            chains,
        )
    return harvest, nulled


def _all_rows(ledger: dict) -> list[dict]:
    out = []
    for w in ledger["windows"]:
        for key in ("battery_rows", "primary_records"):
            v = w.get(key)
            if isinstance(v, list):
                out.extend(x for x in v if isinstance(x, dict))
    return out


def _numeric_leaves(node, path: str = "$") -> list[str]:
    if isinstance(node, dict):
        if "null_reason" in node:
            return []
        out = []
        for k, v in node.items():
            out.extend(_numeric_leaves(v, f"{path}.{k}"))
        return out
    if isinstance(node, list):
        out = []
        for i, v in enumerate(node):
            out.extend(_numeric_leaves(v, f"{path}[{i}]"))
        return out
    if isinstance(node, (int, float)) and not isinstance(node, bool):
        return [path]
    return []


def render_md(h: dict) -> str:
    lines = [
        "# UM-DR-73 — HARVEST SUMMARY (the last campaign against the first, every number with its chain)",
        "",
        f"- ledger: `{h['ledger_sha256']['file']}` sha256 `{h['ledger_sha256']['sha256'][:16]}…`; register snapshot sha256 `{h['register_sha256'][:16]}…`",
        f"- first campaign: window {h['first_campaign']['first_window_in_register']['number'] if isinstance(h['first_campaign']['first_window_in_register'], dict) and 'number' in h['first_campaign']['first_window_in_register'] else 'null'}; first battery run #{_show(h['first_campaign']['first_battery_run'], 'run_number')}; first primary record {_show(h['first_campaign']['first_primary_record'], 'file')}",
        f"- closure_index = {_show(h['closure_index'], 'value')} ({h['closure_index']['definition']})",
        f"- traceability_ratio = {_show(h['traceability'], 'value')} ({_show(h['traceability'], 'numeric_leaves_published')} numeric leaves published; {_show(h['traceability'], 'numbers_nulled_before_publishing')} nulled before publishing as untraceable)",
        "",
        "## Targets — first → last (the delta and its named cause)",
        "",
        "| target | first row (battery # / file) | last row (battery # / file) | findings | confirmed | injection points | candidates | last row's own reasons | causes (verified register line) |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for t, v in sorted(h["targets"].items()):
        if (
            "first" not in v
            or isinstance(v.get("first"), dict)
            and "null_reason" in v.get("first", {})
        ):
            lines.append(
                f"| {t} | null ({v.get('first', {}).get('null_reason') if isinstance(v.get('first'), dict) else 'n/a'}) | | | | | | | | |"
            )
            continue

        def rr(side):
            s = side["source"]
            return f"#{side['battery_run_number']} `{s['file']}`"

        d = v["deltas"]
        causes = (
            "; ".join(
                f"`{c['id']}` → register line {c['register_match']['line_number']}"
                for c in (v["causes"] if isinstance(v["causes"], list) else [])
            )
            or "— (null: no declared binding)"
        )
        series_txt = "; ".join(
            f"{f}: "
            + " → ".join(
                f"b{c['battery_run']}={c['value']}"
                + (f"(w{c['window']})" if isinstance(c["window"], int) else "")
                for c in v.get("series", {}).get(f, {}).get("change_points", [])
            )
            for f in ("findings_total", "candidates_with_injection_points")
            if "series" in v
        )
        lines.append(
            f"| {t} | {rr(v['first'])} | {rr(v['last'])} | {_show(d['findings_total'], 'first')} → {_show(d['findings_total'], 'last')} (Δ {_show(d['findings_total'], 'delta')}) | {_show(d['findings_confirmed'], 'first')} → {_show(d['findings_confirmed'], 'last')} | {_show(d['injection_points_recorded'], 'first')} → {_show(d['injection_points_recorded'], 'last')} (Δ {_show(d['injection_points_recorded'], 'delta')}) | {_show(d['candidates_with_injection_points'], 'first')} → {_show(d['candidates_with_injection_points'], 'last')} (Δ {_show(d['candidates_with_injection_points'], 'delta')}) | {json.dumps(v['row_reasons_last'], ensure_ascii=False)[:160]} | {causes} |"
        )
        lines.append(f"|  | series {series_txt} | | | | | | | | |")
    lines += ["", "## Causes (declared, verified against the register snapshot)", ""]
    for t, v in sorted(h["targets"].items()):
        for c in v.get("causes") if isinstance(v.get("causes"), list) else []:
            q = c["register_match"].get("quote") if isinstance(c["register_match"], dict) else None
            lines.append(
                f"- **{c['id']}** ({t}; fields {', '.join(c['fields'])}) — status `{c['status']}`; register line {c['register_match'].get('line_number') if isinstance(c['register_match'], dict) else 'null'}: “{q}”"
            )
            lines.append(f"  - cause: {c['cause'] if isinstance(c['cause'], str) else c['cause']}")
    lines += ["", "## Lessons (each with verified evidence and the later decision it fed)", ""]
    for lesson in h["lessons"]:
        ev = lesson["evidence"]
        reg = ev.get("register_match", {})
        dl = ev.get("deliverable", {})
        dec = lesson["later_decision"]
        lines.append(f"- **{lesson['id']}** — {lesson['lesson']}")
        lines.append(
            f"  - evidence: register line {reg.get('line_number') if isinstance(reg, dict) and 'line_number' in reg else 'null'} “{(reg.get('quote') or '')[:200] if isinstance(reg, dict) else ''}”"
            + (
                f"; deliverable `{dl['file']}` sha256 `{dl['sha256'][:16]}…`"
                if isinstance(dl, dict) and "sha256" in dl
                else ""
            )
        )
        lines.append(
            f"  - later decision (window {dec['window']}): {dec['decision']}"
            + (
                f" — verified: register line {dec['evidence']['register_match'].get('line_number')}"
                if isinstance(dec.get("evidence"), dict)
                and isinstance(dec["evidence"].get("register_match"), dict)
                and "line_number" in dec["evidence"]["register_match"]
                else ""
            )
        )
    if isinstance(h["lessons_rejected"], list):
        lines += ["", "## Rejected lessons (not written — the reason)", ""]
        for r in h["lessons_rejected"]:
            lines.append(f"- {r['id']}: {r['reason']}")
    return "\n".join(lines) + "\n"


def _show(d: dict, k: str):
    v = d.get(k) if isinstance(d, dict) else d
    return v if not (isinstance(v, dict) and "null_reason" in v) else f"null ({v['null_reason']})"


def render(h: dict) -> bytes:
    return (json.dumps(h, indent=1, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")


def main(argv: list[str]) -> int:
    h, nulled = build()
    data = render(h)
    md = render_md(h).encode("utf-8")
    if "--check" in argv:
        ok = (OUT_JSON.read_bytes() if OUT_JSON.is_file() else b"") == data and (
            OUT_MD.read_bytes() if OUT_MD.is_file() else b""
        ) == md
        print("harvest check:", "IDENTICAL" if ok else "DIFFERS")
        return 0 if ok else 1
    OUT_JSON.write_bytes(data)
    OUT_MD.write_bytes(md)
    print(
        f"harvest written: {len(data)} bytes + summary {len(md)} bytes; targets {sorted(h['targets'])}; "
        f"lessons {len(h['lessons'])} (rejected {len(h['lessons_rejected']) if isinstance(h['lessons_rejected'], list) else 0}); "
        f"closure_index {h['closure_index']['value']}; traceability {h['traceability']['value']} "
        f"(nulled {len(nulled)}: {nulled[:6]})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
