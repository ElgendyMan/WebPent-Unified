"""UM-DR-53 A1 — regression guards for the real-ground pipeline fix.

The UM-DR-49 real-ground battery failed 2/2 (runs 45981128276 and
46131305102) on three FABRICATED image references in
deploy/umdr49/docker-compose.yml: a repository that does not exist and
two typed sha256 values that were never resolved against a registry.
These tests keep the fix at source:

  - every compose image is a byte-verified pin recorded in lab_pins.json
    (the offline verifier is the same code CI runs before `up`)
  - a fabricated or typed reference is rejected by name
  - the compose carries no credential literal (law 9)
  - the per-environment credentials file is git-ignored
  - every workflow action is pinned to a 40-hex SHA and every artifact
    upload path is prefixed WebPent_UNIFIED/
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
COMPOSE = REPO / "deploy" / "umdr49" / "docker-compose.yml"
PINS = REPO / "deploy" / "umdr49" / "lab_pins.json"
ACTION_PINS = (REPO / "deliverables" / "umdr53" / "FIELD_CAMPAIGN_RECORDS"
               / "pipeline_fix" / "action_pins.json")
IMAGE_RE = re.compile(r"^\s*image:\s*(\S+)", re.MULTILINE)


def _run(script: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(REPO / "scripts" / script), *args],
        capture_output=True, text=True, cwd=REPO, timeout=120)


def test_every_compose_pin_matches_the_byte_verified_record():
    r = _run("umdr53_verify_lab_pins.py", "--offline")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "lab pins: PASS" in r.stdout


def test_pins_file_covers_exactly_the_compose_references():
    refs = set(IMAGE_RE.findall(COMPOSE.read_text()))
    pins = json.loads(PINS.read_text())
    assert pins["schema"] == "webpent.lab-pins.v1"
    recorded = {p["image"] + "@" + p["digest"] for p in pins["images"]}
    assert refs == recorded
    assert len(refs) == 4  # juice-shop, webgoat, mariadb (dvwa-db), dvwa
    for pin in pins["images"]:
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", pin["amd64_manifest_digest"])
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", pin["config_digest"])
        assert "amd64" in " ".join(pin["platforms"])
        assert pin["verified_by"].startswith("sha256 of the fetched manifest bytes")
        assert pin["first_verified_at_utc"]


def test_a_fabricated_or_typed_reference_is_rejected_by_name(tmp_path):
    fake = tmp_path / "docker-compose.yml"
    fake.write_text(
        "services:\n"
        "  a:\n    image: docker.io/bkimminich/juice-shop@sha256:" + "4" * 64 + "\n"
        "  b:\n    image: docker.io/library/mariadb:10\n")
    r = _run("umdr53_verify_lab_pins.py", "--offline", "--compose", str(fake))
    assert r.returncode == 1
    assert "GATE FAILURE (2)" in r.stdout
    assert "not name@sha256" in r.stdout          # the floating tag
    assert "not recorded in the pins file" in r.stdout     # the typed digest


def test_compose_carries_no_credential_literal():
    for m in re.finditer(r"^(\s*-\s*\w*PASSWORD)=(\S+)", COMPOSE.read_text(),
                         re.MULTILINE):
        assert m.group(2).startswith("${"), f"literal credential: {m.group(0)}"
        assert ":?" in m.group(2), "compose must refuse to start without the value"


def test_the_credentials_file_is_git_ignored():
    r = subprocess.run(["git", "check-ignore", "-q", "deploy/umdr49/.env"],
                       cwd=REPO, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (REPO / "deploy" / "umdr49" / ".env").exists()


def test_workflow_actions_are_pinned_and_upload_paths_prefixed():
    r = _run("umdr53_action_pin_gate.py")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "workflow pin gate: PASS" in r.stdout


def test_every_pinned_action_sha_is_in_the_verified_record():
    record = json.loads(ACTION_PINS.read_text())
    verified = {p["commit"] for p in record["pins"]}
    workflows = REPO.parent / ".github" / "workflows"
    if not workflows.is_dir():
        return  # not the repository-root layout (the gate skips it too)
    shas: set[str] = set()
    for wf in workflows.glob("*.yml"):
        for m in re.finditer(r"uses:\s*\S+@([0-9a-f]{40})", wf.read_text()):
            shas.add(m.group(1))
    assert shas, "no pinned action found"
    unknown = shas - verified
    # the annotated-tag OBJECT of setup-uv v5 (pinned by ci.yml since
    # UM-DR-38) is itself a recorded, immutable object
    objects = {h.split(":", 1)[1] for p in record["pins"] for h in p["hops"]}
    assert unknown <= objects, f"pinned SHA not in the verified record: {unknown}"
