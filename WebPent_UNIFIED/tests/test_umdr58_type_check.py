"""UM-DR-58 WP-f — the type-check baseline contract.

Pins (deliverables/umdr58/TYPE_CHECK_BASELINE.md): the machine record
parses, its module keys are exactly the runner's critical list, every
listed file exists, and every count is a non-negative int — the
baseline cannot silently rot or drift out of scope.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import run_type_check as runner  # noqa: E402

BASELINE, CRITICAL_MODULES = runner.BASELINE, runner.CRITICAL_MODULES


class TestTheTypeCheckBaseline:
    def test_the_baseline_parses_and_is_scoped(self) -> None:
        assert BASELINE.is_file(), f"missing {BASELINE}"
        recorded = json.loads(BASELINE.read_text(encoding="utf-8"))
        assert recorded["schema"] == "umdr58-type-check-baseline/1.0.0"
        assert recorded["mypy_version"].strip()
        assert recorded["recorded_at"].endswith("+00:00")  # UTC, aware
        assert sorted(recorded["modules"]) == sorted(CRITICAL_MODULES)

    def test_every_listed_module_exists_and_counts_are_sane(self) -> None:
        recorded = json.loads(BASELINE.read_text(encoding="utf-8"))
        for module, count in recorded["modules"].items():
            assert (REPO_ROOT / module).is_file(), module
            assert isinstance(count, int) and count >= 0, module
        assert recorded["total"] == sum(recorded["modules"].values())

    def test_the_runner_is_invokable_with_the_check_flag(self) -> None:
        import subprocess
        import sys

        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "run_type_check.py")],
            capture_output=True, text=True, timeout=600, cwd=REPO_ROOT,
        )
        assert proc.returncode in (0, 1)  # report or regression — never crash
        assert "critical module(s)" in proc.stdout
