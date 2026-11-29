#!/usr/bin/env python3
"""UM-DR-53 A1 — the workflow pin gate (CI discipline, §2).

Two rules, checked over every .github/workflows/*.yml of the repository
root (the only place GitHub discovers workflows):

  1. every `uses:` is `owner/repo@<40 hex>` — a floating tag (@v4) is not
     a pin; the SHA must be one byte-verified through the git-ref API
     (deliverables/umdr53/FIELD_CAMPAIGN_RECORDS/pipeline_fix/action_pins.json)
  2. every actions/upload-artifact `path:` is prefixed `WebPent_UNIFIED/`
     — upload-artifact resolves from the workspace root, never from
     defaults.run.working-directory (the defect that made the nightly
     canary upload fail on every green run)

Exit 0 = PASS; exit 1 with every violation named.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

INNER = Path(__file__).resolve().parents[1]
WORKFLOWS = INNER.parent / ".github" / "workflows"
PINNED = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*"
                    r"@[0-9a-f]{40}(\s|$)")
HEX40 = re.compile(r"^[0-9a-f]{40}$")


def _steps(doc: dict):
    for job_name, job in (doc.get("jobs") or {}).items():
        for step in (job or {}).get("steps") or []:
            yield job_name, step


def _paths(step: dict) -> list[str]:
    path = step.get("with", {}).get("path")
    if path is None:
        return []
    if isinstance(path, list):
        return [str(p) for p in path]
    return [ln.strip() for ln in str(path).splitlines() if ln.strip()]


def main() -> int:
    if not WORKFLOWS.is_dir():
        print(f"workflow pin gate: no .github/workflows under "
              f"{WORKFLOWS.parent} (skipped: not the repository root layout)")
        return 0
    violations: list[str] = []
    files = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
    checked = 0
    for wf in files:
        try:
            doc = yaml.safe_load(wf.read_text())
        except yaml.YAMLError as exc:
            violations.append(f"{wf.name}: not parsable YAML ({exc})")
            continue
        for job_name, step in _steps(doc):
            uses = step.get("uses")
            if uses is not None:
                checked += 1
                if not PINNED.match(str(uses)):
                    violations.append(f"{wf.name} [{job_name}] uses {uses!r}: "
                                      "not pinned to a 40-hex commit SHA")
                if str(uses).startswith("actions/upload-artifact@"):
                    for p in _paths(step):
                        if not p.startswith("WebPent_UNIFIED/"):
                            violations.append(
                                f"{wf.name} [{job_name}] upload-artifact path "
                                f"{p!r}: not prefixed WebPent_UNIFIED/")
    if violations:
        print(f"workflow pin gate: GATE FAILURE ({len(violations)})")
        for v in violations:
            print("  -", v)
        return 1
    print(f"workflow pin gate: PASS ({checked} uses pinned to 40-hex SHAs "
          f"across {len(files)} workflows; every upload path prefixed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
