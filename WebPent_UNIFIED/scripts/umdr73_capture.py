#!/usr/bin/env python3
# ruff: noqa: E501 — the capture's provenance strings are single-line data, not code to re-wrap.
"""UM-DR-73 — the frozen input snapshot (the ONLY networked step of the window).

Captures, through the reading interface `scripts/gh62.py` (the client-bound
law: no other network), into `deliverables/umdr73/inputs/`:
  api_runs.json      — every workflow run readable from the API (all workflows,
                       all events), with the battery runs' artifact lists
  api_environment.json — the environment(s) and their protection rules
  api_repository.json  — the repository and main's head at the capture
  register_head.json   — the register's sha256 and line count at the capture
  tree_head.json       — the clone's HEAD and its clean state at the capture
  capture_meta.json    — the capture time, the tool versions, the counts
  manifest.json        — the files of this snapshot with their sha256 (a file
                       never carries its own digest)

After the capture the generators read NO network: they are pure functions of
this snapshot and the tree (run twice, byte-for-byte identical).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

HOME = Path("/home/z/my-project")
REPO = HOME / "wt73/WebPent-Unified/WebPent_UNIFIED"
OUT = REPO / "deliverables/umdr73/inputs"
REGISTER = REPO / "DRIFT_REGISTER.md"
BATTERY_WORKFLOW_ID = 430680878  # umdr49-real-ground-battery (read from the API, not assumed)
ARTIFACTS_SINCE = "2026-12-20"  # the battery runs whose artifact lists are captured


def _load_gh62():
    spec = importlib.util.spec_from_file_location("gh62", HOME / "scripts/gh62.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if not mod.TOKEN:
        sys.exit("GH_TOKEN is not set — the capture reads through gh62 only")
    return mod


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(name: str, data) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(
        json.dumps(data, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8"
    )


def main() -> int:
    gh = _load_gh62()
    runs: list[dict] = []
    page = 1
    while True:
        chunk = gh._get(f"/actions/runs?per_page=100&page={page}").get("workflow_runs", [])
        if not chunk:
            break
        runs.extend(chunk)
        page += 1
        if page > 20:
            break
    runs.sort(key=lambda r: r["run_number"])
    slim = []
    battery_artifacts = {}
    for r in runs:
        slim.append(
            {
                "run_number": r["run_number"],
                "id": r["id"],
                "name": r["name"],
                "workflow_id": r["workflow_id"],
                "event": r["event"],
                "head_branch": r["head_branch"],
                "head_sha": r["head_sha"],
                "status": r["status"],
                "conclusion": r["conclusion"],
                "run_attempt": r["run_attempt"],
                "actor": (r.get("actor") or {}).get("login"),
                "created_at": r["created_at"],
                "updated_at": r["updated_at"],
            }
        )
        if r["workflow_id"] == BATTERY_WORKFLOW_ID and r["created_at"] >= ARTIFACTS_SINCE:
            try:
                arts = gh._get_paged(f"/actions/runs/{r['id']}/artifacts?per_page=100", "artifacts")
            except Exception as exc:  # noqa: BLE001 — recorded, never hidden
                arts = [{"error": f"artifact_list_unreadable:{type(exc).__name__}"}]
            battery_artifacts[str(r["run_number"])] = [
                {
                    k: a.get(k)
                    for k in (
                        "id",
                        "name",
                        "size_in_bytes",
                        "expired",
                        "digest",
                        "created_at",
                        "expires_at",
                    )
                }
                for a in arts
            ]
    write(
        "api_runs.json",
        {
            "captured_at_utc": datetime.now(timezone.utc).isoformat(),
            "source": "GET /actions/runs (all workflows, all events, paginated)",
            "count": len(slim),
            "runs": slim,
        },
    )
    write(
        "api_battery_artifacts.json",
        {
            "source": "GET /actions/runs/{id}/artifacts for the battery workflow runs since "
            + ARTIFACTS_SINCE,
            "battery_workflow_id": BATTERY_WORKFLOW_ID,
            "runs": battery_artifacts,
        },
    )
    env = gh._get("/environments")
    write("api_environment.json", {"source": "GET /environments", "read": env})
    repo = gh._get("")
    head = gh._get("/commits/" + repo["default_branch"])
    write(
        "api_repository.json",
        {
            "source": "GET /repos/{owner}/{repo} + GET /commits/{default}",
            "full_name": repo["full_name"],
            "default_branch": repo["default_branch"],
            "pushed_at": repo["pushed_at"],
            "main_head": head["sha"],
            "main_head_date": head["commit"]["committer"]["date"],
        },
    )
    tree_head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True
    ).stdout.strip()
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=REPO, capture_output=True, text=True
    ).stdout
    # the frozen copy of the register the generators parse — later appends
    # to the live register never move a generator's output
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "register_snapshot.md").write_bytes(REGISTER.read_bytes())
    write(
        "tree_head.json",
        {
            "clone_head": tree_head,
            "tree_clean": not status.strip(),
            "status_sample": status.strip().splitlines()[:10],
            "register_path": "DRIFT_REGISTER.md",
            "register_sha256": sha256(REGISTER),
            "register_lines": len(REGISTER.read_text(encoding="utf-8").splitlines()),
            "register_snapshot": "register_snapshot.md",
        },
    )
    write(
        "capture_meta.json",
        {
            "captured_at_utc": datetime.now(timezone.utc).isoformat(),
            "captured_by": "scripts/umdr73_capture.py through scripts/gh62.py (the client-bound reading interface)",
            "runs_total": len(slim),
            "battery_runs": sum(1 for r in slim if r["workflow_id"] == BATTERY_WORKFLOW_ID),
            "first_run_number": slim[0]["run_number"] if slim else None,
            "last_run_number": slim[-1]["run_number"] if slim else None,
            "python": sys.version.split()[0],
            "gh62": sha256(HOME / "scripts/gh62.py")[:16],
            "network_after_capture": "NONE — the generators are pure functions of this snapshot and the tree",
        },
    )
    manifest = []
    for p in sorted(OUT.iterdir()):
        if p.is_file() and p.name != "manifest.json":
            manifest.append({"file": p.name, "bytes": p.stat().st_size, "sha256": sha256(p)})
    write(
        "manifest.json",
        {
            "rule": "a file never carries its own digest — manifest.json is not listed here",
            "entries": manifest,
        },
    )
    print(
        f"captured: {len(slim)} runs (first #{slim[0]['run_number'] if slim else None}, last #{slim[-1]['run_number'] if slim else None}), "
        f"{len(battery_artifacts)} battery artifact lists, environment {[e['name'] for e in env.get('environments', [])]}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
