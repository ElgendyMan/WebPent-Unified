"""UM-DR-58 — evidence accounting is a HARD gate (law 8; P1-5).

Window 57's durable full-suite record carried ``accounting_consistent =
0``: 10,206 collected versus 10,207 executed. The +1 was one
module-level collection skip (``tests/test_lessons_learning_loop.py``,
a reference-only module for a subsystem deleted in 0.29.0) that pytest's
terminal summary folds into "skipped". The UM-DR-36.2 gate accepted the
disagreement as "explained" by the collection-phase report; the owner's
law 8 removes that acceptance.

These tests pin the three parts of the fix:

1. the suite itself has no module that skips at collection (the report
   cannot exist);
2. the runner's ``evidence_gate_ok`` and the checker's ``evaluate``
   reject any collection-phase report, any v2 disagreement and a
   collected item that never started — with the literal window-57
   numbers;
3. a coherent record passes both.
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[1]
TESTS = APP / "tests"


def _load(name: str):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        f"umdr58_{name}", str(APP / "scripts" / f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# 1. the suite cannot produce a collection-phase skip
# ---------------------------------------------------------------------------

def _module_level_skips(path: Path) -> list[int]:
    """Line numbers of ``pytest.skip(..., allow_module_level=True)`` calls
    made at MODULE level (not inside a function or class body)."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (SyntaxError, UnicodeDecodeError):
        return []
    lines: list[int] = []
    for node in tree.body:  # module-level statements only
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            name = getattr(call.func, "attr", "") or getattr(call.func, "id", "")
            if name == "skip" and any(
                keyword.arg == "allow_module_level"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in call.keywords
            ):
                lines.append(node.lineno)
    return lines


def test_no_test_module_skips_at_collection() -> None:
    offenders = {
        str(path.relative_to(APP)): lines
        for path in sorted(TESTS.rglob("test_*.py"))
        if (lines := _module_level_skips(path))
    }
    assert not offenders, (
        "a module-level pytest.skip is a collection-phase report: pytest "
        "folds it into the terminal 'skipped' count, the accounting "
        "equation can never hold, and the evidence gate rejects the "
        f"record — move the module out of tests/ (archive/legacy_tests/): "
        f"{offenders}")


def test_the_window_57_module_is_out_of_the_collection_path() -> None:
    assert not (TESTS / "test_lessons_learning_loop.py").exists()
    reference = APP / "archive" / "legacy_tests" / "test_lessons_learning_loop.py"
    assert reference.is_file(), "the reference copy must be kept, not deleted"
    assert "allow_module_level=True" in reference.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 2. the runner's gate — the literal window-57 numbers
# ---------------------------------------------------------------------------

def _window57_accounting_v3() -> dict:
    return {
        "collected_items": 10206, "started_items": 10206, "not_started": 0,
        "outcomes": {"passed": 10195, "failed": 2, "skipped": 6,
                     "xfailed": 3, "xpassed": 0},
        "setup_errors": 0, "collection_errors": 0, "collection_skips": 1,
        "invariants_all_true": True, "interrupted": False,
    }


def _window57_terminal(*, collection_skips: int, executed: int) -> dict:
    """The terminal summary: the 6 item skips + 3 xfailed + 2 failed +
    10195 passed, plus the collection-phase skip pytest folds in."""
    consistent = int(executed == 10206)
    return {
        "collected": 10206, "executed": executed, "passed": 10195,
        "failed": 2, "skipped": 6 + collection_skips, "xfailed": 3,
        "xpassed": 0,
        "deselected": 0, "errors": 0, "summary_found": 1,
        "accounting_consistent": consistent,
    }


def test_the_recorded_window57_shape_is_rejected_by_the_gate() -> None:
    runner = _load("run_tests_with_evidence")
    executed = 10195 + 2 + 7 + 3  # the recorded terminal "executed"
    assert executed == 10207
    terminal = _window57_terminal(collection_skips=1, executed=executed)
    assert terminal["accounting_consistent"] == 0
    ok, reason = runner.evidence_gate_ok(
        terminal, _window57_accounting_v3(), {"all_agree": True})
    assert not ok
    assert "collection-phase report" in reason
    # the same v2 disagreement without the report is unexplained
    ok, reason = runner.evidence_gate_ok(
        terminal, {**_window57_accounting_v3(), "collection_skips": 0},
        {"all_agree": True})
    assert not ok and "unexplained accounting inconsistency" in reason


def test_the_runner_parses_the_header_and_summary_exactly() -> None:
    runner = _load("run_tests_with_evidence")
    session = "============================= test session starts "
    summary = "================== 10195 passed, 2 failed, 7 skipped, 3 xfailed"
    output = (
        session + "=============================\n"
        "collected 10206 items / 1 skipped\n"
        + summary + " in 1320.4s ==================\n"
    )
    parsed = runner.parse_accounting(output)
    # the parser reports what pytest printed — the inconsistency is real
    assert parsed["collected"] == 10206
    assert parsed["executed"] == 10207
    assert parsed["accounting_consistent"] == 0
    coherent = output.replace("10206 items / 1 skipped", "10207 items") \
                     .replace("7 skipped", "8 skipped")
    parsed = runner.parse_accounting(coherent)
    assert parsed["executed"] == 10208 and parsed["accounting_consistent"] == 0
    coherent = (
        "collected 10207 items\n"
        + summary + " in 1320.4s ==================\n"
    )
    parsed = runner.parse_accounting(coherent)
    assert parsed["collected"] == parsed["executed"] == 10207
    assert parsed["accounting_consistent"] == 1


def test_the_gate_passes_a_coherent_record_silently() -> None:
    """The same run with the collection-phase report gone: 10195 passed +
    2 failed + 6 skipped + 3 xfailed = 10206 executed = collected."""
    runner = _load("run_tests_with_evidence")
    v3 = {**_window57_accounting_v3(), "collection_skips": 0}
    terminal = _window57_terminal(collection_skips=0, executed=10206)
    assert terminal["accounting_consistent"] == 1
    ok, reason = runner.evidence_gate_ok(terminal, v3, {"all_agree": True})
    assert ok and reason == ""


# ---------------------------------------------------------------------------
# 3. the checker — the same contract on the evidence FILE
# ---------------------------------------------------------------------------

HEAD = __import__("subprocess").run(  # noqa: S603 — the repo's own HEAD
    ["git", "rev-parse", "HEAD"], cwd=APP, capture_output=True, text=True,
    check=False,
).stdout.strip()


def _record(*, collection_skips: int, executed: int) -> dict:
    return {
        "schema": "full-suite-evidence/v3",
        "runner": "run_tests_with_evidence.py",
        "source_commit": HEAD, "tree_clean": True, "github": None,
        "started_at_utc": "2026-12-04T00:00:00+00:00",
        "completed_at_utc": "2026-12-04T00:30:00+00:00",
        "python_version": "3.12.16", "uv_version": "uv 0.13.9",
        "lockfile_sha256": "a" * 64, "command": ["python", "-m", "pytest"],
        "test_scope_digest": "b" * 64,
        "accounting": _window57_terminal(
            collection_skips=collection_skips, executed=executed),
        "accounting_v3": _window57_accounting_v3() | {
            "collection_skips": collection_skips,
            "invariants": {
                "collected_eq_started_plus_not_started": True,
                "started_eq_outcomes_plus_setup_errors": True,
                "errors_total_decomposes": True,
                "not_started_zero_unless_interrupted": True,
            },
            "outcomes_total": 10206, "errors_total": 0, "exitstatus": 0,
        },
        "accounting_cross_check": {
            "plugin_available": True, "all_agree": True,
            "plugin_invariants_all_true": True, "disagreements": {}},
        "coverage": {"floor_percent": None, "result": "not_configured",
                     "percent_covered": None},
        "exit_code": 0,
    }


def test_checker_rejects_the_window57_record() -> None:
    checker = _load("check_test_evidence")
    failures = checker.evaluate(
        _record(collection_skips=1, executed=10207), head=HEAD, env={})
    joined = "\n".join(failures)
    assert "collected 10206 != executed+deselected 10207" in joined
    assert "runner could not verify" in joined
    assert "collection-phase report" in joined
    assert "collection-phase reports" in joined


def test_checker_accepts_a_coherent_record() -> None:
    checker = _load("check_test_evidence")
    assert checker.evaluate(
        _record(collection_skips=0, executed=10206), head=HEAD, env={}) == []


@pytest.mark.parametrize("mutate", [
    lambda r: r["accounting_v3"].__setitem__("started_items", 10205),
    lambda r: r["accounting_v3"].__setitem__("collection_errors", 1),
])
def test_checker_compares_the_two_models_directly(mutate) -> None:
    checker = _load("check_test_evidence")
    record = _record(collection_skips=0, executed=10206)
    mutate(record)
    failures = "\n".join(checker.evaluate(record, head=HEAD, env={}))
    assert ("collected_items 10206 != started_items" in failures
            or "collection-phase reports" in failures)


def test_scripts_are_importable_and_the_gate_signature_is_intact() -> None:
    runner = _load("run_tests_with_evidence")
    assert sys.version_info >= (3, 12)
    import inspect

    assert list(inspect.signature(runner.evidence_gate_ok).parameters) == [
        "terminal_accounting", "accounting_v3", "cross_check"]
