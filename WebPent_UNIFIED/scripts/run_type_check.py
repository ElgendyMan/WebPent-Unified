#!/usr/bin/env python3
"""UM-DR-58 (WP-f) — the non-blocking mypy baseline on critical modules.

Strict mypy on this codebase is a JOURNEY, not a switch — the window's
job (the master plan's work package 10) is a frozen BASELINE of the
current error counts on the trust-critical modules, plus a non-blocking
CI step that reports drift. The ratchet law: the counts may only go
DOWN; a later window freezes the improvement exactly like the ruff
ratchet. The step never blocks CI (continue-on-error in the workflow):
visibility first, enforcement when the counts reach zero.

usage:
  scripts/run_type_check.py             -> report + compare (exit 1 on regression)
  scripts/run_type_check.py --update-baseline  -> re-freeze the counts
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "scripts" / "type_check_baseline.json"

#: the trust-critical modules this window is accountable for (the ones
#: its own work packages touched + the two large infrastructure seats).
#: Errors are counted per listed file only (--follow-imports=silent).
CRITICAL_MODULES = (
    "src/webpent/utils/audit_keys.py",
    "src/webpent/reporting/proof_trust.py",
    "src/webpent/shared/operator_authorization.py",
    "src/webpent/shared/engagement_scope.py",
    "src/webpent/auth/reauth_vault.py",
    "src/webpent/graph/checkpoints.py",
    "src/webpent/shared/llm.py",
    "src/webpent/config/settings.py",
)

_ERROR_RE = re.compile(r"^(.+?):\d+: error: ", re.MULTILINE)


def _run_mypy() -> dict[str, int]:
    command = [
        sys.executable, "-m", "mypy",
        "--follow-imports=silent",
        "--no-error-summary",
        *CRITICAL_MODULES,
    ]
    proc = subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True, check=False)
    counts = dict.fromkeys(CRITICAL_MODULES, 0)
    for match in _ERROR_RE.finditer(proc.stdout):
        path = match.group(1)
        rel = str(Path(path).relative_to(ROOT)) if Path(path).is_absolute() else path
        # count ONLY the listed modules — site-packages stub noise
        # (a numpy .pyi, say) never enters the baseline
        if rel in counts:
            counts[rel] += 1
    return counts


def _version() -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "mypy", "--version"],
        capture_output=True, text=True, check=False)
    return proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update-baseline", action="store_true",
                        help="re-freeze the counts (a window-end move, "
                             "with the reason recorded in the deliverable)")
    parser.add_argument("--check", action="store_true",
                        help="compare against the baseline (exit 1 on regression)")
    args = parser.parse_args()

    counts = _run_mypy()
    total = sum(counts.values())
    print(f"mypy {_version()}: {total} error(s) over {len(CRITICAL_MODULES)} "
          f"critical module(s):")
    for module in CRITICAL_MODULES:
        print(f"  {counts[module]:4d}  {module}")

    if args.update_baseline:
        BASELINE.write_text(json.dumps({
            "schema": "umdr58-type-check-baseline/1.0.0",
            "mypy_version": _version(),
            "modules": counts,
            "total": total,
            "recorded_at": datetime.now(timezone.utc).isoformat(
                timespec="seconds"),
        }, indent=2) + "\n", encoding="utf-8")
        print(f"baseline frozen: {BASELINE.name} (total={total})")
        return 0

    if not BASELINE.is_file():
        print("no baseline recorded yet — run with --update-baseline")
        return 0
    recorded = json.loads(BASELINE.read_text(encoding="utf-8"))
    baseline_modules = recorded.get("modules") or {}
    regressions = [
        (module, baseline_modules.get(module, 0), counts[module])
        for module in CRITICAL_MODULES
        if counts[module] > baseline_modules.get(module, 0)
    ]
    improvements = sum(
        max(0, baseline_modules.get(module, 0) - counts[module])
        for module in CRITICAL_MODULES)
    if regressions:
        print(f"REGRESSION (non-blocking, reported): {len(regressions)} module(s):")
        for module, before, after in regressions:
            print(f"  {module}: {before} -> {after}")
        return 1
    if improvements:
        print(f"IMPROVEMENT: {improvements} fewer error(s) than the baseline — "
              "freeze the gain with --update-baseline at window end.")
    print(f"baseline: {recorded.get('total')} error(s) — no regression.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
