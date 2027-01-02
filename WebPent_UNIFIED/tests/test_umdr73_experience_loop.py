"""UM-DR-73 — the experience loop's laws, enforced by tests.

The window's laws: the ledger, the harvest and the memory are PURE functions
of the frozen input snapshot and the tree (run twice: byte-for-byte
identical); every null carries its named reason; every published number has
a traceability chain (an unchained number becomes null by name — the ratio
measures it); the generators read no network and carry no application
knowledge; the snapshot is frozen (a tampered file fails closed); the
memory's fields are each a measured number with a chain, a pointer to
evidence, or a named debt.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"
D73 = REPO / "deliverables/umdr73"
GENERATORS = ("umdr73_ledger", "umdr73_harvest", "umdr73_anchor", "umdr73_memory")


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _walk_numbers(node, path="$"):
    if isinstance(node, dict):
        if "null_reason" in node:
            return
        for k, v in node.items():
            yield from _walk_numbers(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk_numbers(v, f"{path}[{i}]")
    elif isinstance(node, (int, float)) and not isinstance(node, bool):
        yield path, node


def _walk_nulls(node, path="$"):
    if isinstance(node, dict):
        if "null_reason" in node:
            yield path, node
            return
        for k, v in node.items():
            yield from _walk_nulls(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk_nulls(v, f"{path}[{i}]")


def _walk_dicts(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk_dicts(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk_dicts(v)


# ---------------------------------------------------------------------------
# purity — the generators are deterministic by construction, not by hope
# ---------------------------------------------------------------------------


def test_ledger_regenerates_byte_for_byte() -> None:
    m = _load("umdr73_ledger")
    assert m.render(m.build()) == m.render(m.build())
    assert m.OUT.read_bytes() == m.render(m.build()), (
        "the committed ledger is stale — regenerate it"
    )


def test_harvest_regenerates_byte_for_byte() -> None:
    m = _load("umdr73_harvest")
    h1, n1 = m.build()
    h2, n2 = m.build()
    assert m.render(h1) == m.render(h2) and m.render_md(h1) == m.render_md(h2)
    assert (m.OUT_JSON.read_bytes(), m.OUT_MD.read_bytes()) == (
        m.render(h1),
        m.render_md(h1).encode("utf-8"),
    )


def test_anchor_and_memory_regenerate_byte_for_byte() -> None:
    a = _load("umdr73_anchor")
    before = a.OUT.read_bytes()
    a.main()
    assert a.OUT.read_bytes() == before
    mem = _load("umdr73_memory")
    data = (json.dumps(mem.build(), indent=1, ensure_ascii=False, sort_keys=True) + "\n").encode()
    assert mem.OUT.read_bytes() == data


# ---------------------------------------------------------------------------
# nulls carry their named reason
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["CAMPAIGN_LEDGER.json", "HARVEST.json", "CAMPAIGN_MEMORY.json", "ANCHOR_JUDGEMENT.json"],
)
def test_every_null_carries_a_named_reason(name: str) -> None:
    data = json.loads((D73 / name).read_text(encoding="utf-8"))
    nulls = list(_walk_nulls(data))
    for path, node in nulls:
        assert isinstance(node.get("null_reason"), str) and node["null_reason"].strip(), path
        assert len(node) == 1, f"a null must carry only its reason: {path}"


@pytest.mark.parametrize(
    "name",
    ["CAMPAIGN_LEDGER.json", "HARVEST.json", "CAMPAIGN_MEMORY.json", "ANCHOR_JUDGEMENT.json"],
)
def test_raw_none_never_stands_for_a_value(name: str) -> None:
    data = json.loads((D73 / name).read_text(encoding="utf-8"))
    for d in _walk_dicts(data):
        for k, v in d.items():
            assert v is not None, (
                f"a bare None stands for a value in {name}: {k} — it must be null with its reason"
            )


# ---------------------------------------------------------------------------
# traceability — an unchained number becomes null by name (fail-closed)
# ---------------------------------------------------------------------------


def test_untraceable_number_becomes_null_by_name() -> None:
    m = _load("umdr73_harvest")
    chains = m.Chains()
    chains.reg("$.a", {"kind": "count", "of": "x"})
    nulled: list = []
    out = chains.post_pass({"a": 1, "b": {"c": 2}, "d": "text", "e": None, "f": True}, "$", nulled)
    assert out["a"] == 1
    assert out["b"]["c"] == {"null_reason": "untraceable_number"}
    assert nulled == ["$.b.c"]


def test_harvest_traceability_is_complete_for_the_published_numbers() -> None:
    h = json.loads((D73 / "HARVEST.json").read_text(encoding="utf-8"))
    t = h["traceability"]
    assert t["value"] == 100.0
    assert t["numbers_nulled_before_publishing"] == 0
    assert t["nulled_paths"] == {"null_reason": "none"}
    assert (
        t["numeric_leaves_published"] == len(list(_walk_numbers(h))) - 3
    )  # the traceability block's own three counts are published after the post-pass


# ---------------------------------------------------------------------------
# no network, no application knowledge, in the generators
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", GENERATORS)
def test_generators_import_no_network(name: str) -> None:
    src = (SCRIPTS / f"{name}.py").read_text(encoding="utf-8")
    imports = re.findall(r"^\s*(?:from|import)\s+([\w.]+)", src, re.MULTILINE)
    forbidden = {
        "urllib",
        "httpx",
        "requests",
        "socket",
        "subprocess",
        "http",
        "ssl",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
    }
    bad = sorted({i.split(".")[0] for i in imports} & forbidden)
    assert not bad, f"{name} imports {bad}"
    assert "GH_TOKEN" not in src and "TOKEN" not in src
    assert "import gh62" not in src and "gh62._" not in src and "load_gh62" not in src


@pytest.mark.parametrize("name", GENERATORS + ("umdr73_capture",))
def test_generators_carry_no_application_knowledge(name: str) -> None:
    gate = _load("umdr49_zero_knowledge_gate")
    src = (SCRIPTS / f"{name}.py").read_text(encoding="utf-8")
    for _app, literals in gate.FORBIDDEN.items():
        for lit in literals:
            assert lit not in src, f"{name} carries {lit!r}"


def test_zero_knowledge_gate_stays_clean() -> None:
    gate = _load("umdr49_zero_knowledge_gate")
    assert gate.main() == 0


# ---------------------------------------------------------------------------
# the snapshot is frozen
# ---------------------------------------------------------------------------


def test_snapshot_manifest_verifies() -> None:
    m = _load("umdr73_ledger")
    inputs = m.load_inputs()
    assert inputs["manifest_entries"] == len(
        json.loads((D73 / "inputs" / "manifest.json").read_text())["entries"]
    )
    assert inputs["tree_head"]["register_snapshot"] == "register_snapshot.md"
    assert (D73 / "inputs" / "register_snapshot.md").is_file()


def test_a_tampered_snapshot_file_fails_closed(tmp_path, monkeypatch) -> None:
    m = _load("umdr73_ledger")
    shutil.copytree(D73 / "inputs", tmp_path / "inputs")
    (tmp_path / "inputs" / "capture_meta.json").write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(m, "INPUTS", tmp_path / "inputs")
    with pytest.raises(SystemExit, match="tampered|missing"):
        m.load_inputs()


def test_capture_is_the_only_networked_script() -> None:
    src = (SCRIPTS / "umdr73_capture.py").read_text(encoding="utf-8")
    assert "gh62" in src, "the capture reads through gh62 only"
    assert "GH_TOKEN" in src, "the credential is read from the environment, never embedded"
    assert "github_pat_" not in src


# ---------------------------------------------------------------------------
# schemas, attribution and the first campaign
# ---------------------------------------------------------------------------


def test_ledger_schema_and_required_fields() -> None:
    ledger = json.loads((D73 / "CAMPAIGN_LEDGER.json").read_text(encoding="utf-8"))
    assert ledger["schema"] == "umdr73_ledger_v1"
    assert ledger["totals"]["windows"] == len(ledger["windows"])
    for w in ledger["windows"]:
        for f in ledger["definitions"]["window_fields"]:
            assert f in w, (w["number"], f)
    assert ledger["retrieval_index"]["fields_required"] == len(ledger["windows"]) * len(
        ledger["definitions"]["window_fields"]
    )
    assert (
        ledger["retrieval_index"]["fields_rebuilt"]
        + sum(
            1
            for w in ledger["windows"]
            for f in ledger["definitions"]["window_fields"]
            if isinstance(w[f], dict) and "null_reason" in w[f]
        )
        == ledger["retrieval_index"]["fields_required"]
    )


def test_run_attribution_bases_are_the_declared_ones() -> None:
    ledger = json.loads((D73 / "CAMPAIGN_LEDGER.json").read_text(encoding="utf-8"))
    allowed = {"head_mention", "earliest_head_mention", "time_window", "head_unattributed"}
    for w in ledger["windows"]:
        for key in ("ci_runs", "battery_runs"):
            if isinstance(w.get(key), list):
                for r in w[key]:
                    assert r["attribution"] in allowed
    bases = {
        r["attribution"]
        for w in ledger["windows"]
        for key in ("ci_runs", "battery_runs")
        if isinstance(w.get(key), list)
        for r in w[key]
    }
    assert bases <= allowed


def test_first_campaign_is_measured_not_assumed() -> None:
    ledger = json.loads((D73 / "CAMPAIGN_LEDGER.json").read_text(encoding="utf-8"))
    fc = ledger["first_campaign"]
    assert fc["first_window_in_register"]["number"] == ledger["windows"][0]["number"]
    assert fc["first_battery_run"]["run_number"] == min(
        r["run_number"]
        for w in ledger["windows"]
        if isinstance(w.get("battery_runs"), list)
        for r in w["battery_runs"]
    )
    assert (REPO / fc["first_primary_record"]["file"]).is_file()


def test_derived_rows_are_never_tagged_primary() -> None:
    ledger = json.loads((D73 / "CAMPAIGN_LEDGER.json").read_text(encoding="utf-8"))
    for w in ledger["windows"]:
        for d in w.get("battery_rows") if isinstance(w.get("battery_rows"), list) else []:
            assert d["source"]["kind"] == "derived"
        for p in w.get("primary_records") if isinstance(w.get("primary_records"), list) else []:
            assert p["source"]["kind"] == "primary_record"


# ---------------------------------------------------------------------------
# the harvest's causes and lessons
# ---------------------------------------------------------------------------


def test_every_cause_is_bound_or_named_unbound() -> None:
    h = json.loads((D73 / "HARVEST.json").read_text(encoding="utf-8"))
    for _t, v in h["targets"].items():
        causes = v.get("causes")
        if not isinstance(causes, list):
            continue
        for c in causes:
            assert c["status"] in ("bound", "cause_unbound")
            if c["status"] == "bound":
                assert isinstance(c["register_match"]["line_number"], int) and c["cause"]
            else:
                assert "null_reason" in c["cause"]


def test_lessons_carry_verified_evidence_or_are_rejected() -> None:
    h = json.loads((D73 / "HARVEST.json").read_text(encoding="utf-8"))
    assert h["lessons"], "no lesson survived verification — check the bindings"
    for lesson in h["lessons"]:
        ev = lesson["evidence"]
        assert any(isinstance(x, dict) and "null_reason" not in x for x in ev.values()), lesson[
            "id"
        ]  # noqa: E501
        if isinstance(ev.get("deliverable"), dict) and "file" in ev["deliverable"]:
            assert (REPO / ev["deliverable"]["file"]).is_file()
        later = lesson["later_decision"]
        if isinstance(later.get("evidence"), dict):
            assert "null_reason" not in later["evidence"] or lesson["closed"] is False
    assert isinstance(h["closure_index"]["value"], (int, float))
    assert 0 <= h["closure_index"]["value"] <= 100


# ---------------------------------------------------------------------------
# the memory's contract and the three-kind law
# ---------------------------------------------------------------------------


def test_memory_contract() -> None:
    mem = json.loads((D73 / "CAMPAIGN_MEMORY.json").read_text(encoding="utf-8"))
    assert mem["schema"] == "umdr73_memory_v1"
    assert mem["consumer"]["window"] == 74
    assert "memory_absent" in mem["consumer"]["absent_rule"]
    assert "RE-MEASURE" in mem["consumer"]["order"]
    for _target, b in mem["baseline_per_target"].items():
        if "null_reason" not in b:
            assert "chain" in b and b["chain"]["file"] == "deliverables/umdr73/HARVEST.json"
    identity = mem["pending_debts"]["identity"]
    assert (
        identity["verdict"] in ("opt_in_not_dispatched", "opt_in_dispatched_unread")
        or "null_reason" in identity["verdict"]
    )
    assert identity["law"].startswith("the secrets come from the owner")
    assert mem["pending_debts"]["external_anchor"]["verdict"] in (
        "anchor_no_declared_target",
        "closed_with_evidence",
        "renamed_in_scope",
    )
    assert mem["measurement_commands"]["law"].startswith("read from the API first")


def _uncovered_numbers(node, covered=False):
    """numeric leaves outside any dict carrying a chain/source (the three-kind law)."""
    if isinstance(node, dict):
        if "null_reason" in node:
            return
        covered = covered or any(k in node for k in ("chain", "source"))
        for k, v in node.items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                if not covered and k not in ("run_number", "id", "window", "closed"):
                    yield k
            else:
                yield from _uncovered_numbers(v, covered)
    elif isinstance(node, list):
        for v in node:
            yield from _uncovered_numbers(v, covered)


def test_memory_numbers_all_carry_chains() -> None:
    mem = json.loads((D73 / "CAMPAIGN_MEMORY.json").read_text(encoding="utf-8"))
    uncovered = list(_uncovered_numbers(mem))
    allowed_bare = {
        "runs",
        "battery_runs",
    }  # counts documented by their sibling chain in the same dict
    assert not [k for k in uncovered if k not in allowed_bare], uncovered


def test_memory_consumer_is_window_74_with_the_plan_text() -> None:
    mem = json.loads((D73 / "CAMPAIGN_MEMORY.json").read_text(encoding="utf-8"))
    assert "74 = A0" in mem["plan_text_for_74_verbatim"]
    cands = mem["pending_debts"]["window_74_candidates"]["items"]
    assert {c["id"] for c in cands} == {
        "authorized_battery_row",
        "crawl_behind_the_wall",
        "external_chain_anchor",
        "blind_template_injection",
    }
