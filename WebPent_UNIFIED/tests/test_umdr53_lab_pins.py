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
  - every healthcheck runs on tools PROVEN present in its image: the
    webgoat image declares a curl probe and ships no curl (the cause of
    runs 46207433465 / 46208004336 coming up "unhealthy" for as long as
    the container lived)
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


LAYERS = (REPO / "deliverables" / "umdr53" / "FIELD_CAMPAIGN_RECORDS"
          / "pipeline_fix" / "image_layers")


def _verifier():
    sys.path.insert(0, str(REPO / "scripts"))
    import umdr53_verify_lab_pins as verifier
    return verifier


def _ref(pin: dict) -> str:
    return pin["image"] + "@" + pin["digest"]


def test_the_webgoat_image_ships_no_curl_so_its_own_probe_cannot_run():
    """Runs 46207433465 and 46208004336: the container was "Up
    (unhealthy)" for as long as it lived because the compose copied the
    image's own HEALTHCHECK (`curl --fail …/actuator/health`) and curl
    is in no layer of the pinned image."""
    record = json.loads((LAYERS / "webgoat.json").read_text())
    listed = [ln for ln in record["layers"] if "members" in ln]
    assert len(listed) == 6 and all(ln["digest_verified"] for ln in listed)
    names = [f["entry"].split()[0] for f in record["found"]]
    assert "usr/bin/bash" in names and "usr/bin/sh" in names
    assert not any(n.endswith("/curl") or n.endswith("/wget") for n in names)
    declared = [h["created_by"] for h in record["history"]
                if (h["created_by"] or "").startswith("HEALTHCHECK")]
    assert declared and "curl --fail" in declared[-1]
    # …and the compose probe now needs only bash (proven above)
    verifier = _verifier()
    pins = json.loads(PINS.read_text())
    tools = dict(verifier.healthcheck_tools(COMPOSE.read_text()))
    webgoat = next(p for p in pins["images"] if p["image"].endswith("/webgoat"))
    assert tools[_ref(webgoat)] == ["sh", "bash"]
    assert verifier.probe_tool_failures(COMPOSE.read_text(), pins) == []


def test_a_probe_needing_a_tool_the_image_lacks_is_rejected_by_name():
    verifier = _verifier()
    pins = json.loads(PINS.read_text())
    webgoat = next(p for p in pins["images"] if p["image"].endswith("/webgoat"))
    upstream = (
        "services:\n  webgoat:\n    image: " + _ref(webgoat) + "\n"
        "    healthcheck:\n"
        "      test: [\"CMD-SHELL\", \"curl --fail http://localhost:8080/"
        "WebGoat/actuator/health || exit 1\"]\n      interval: 5s\n")
    # the `|| exit 1` arm does not excuse curl: every arm is required
    assert verifier.healthcheck_tools(upstream) == [
        (_ref(webgoat), ["sh", "curl"])]
    failures = verifier.probe_tool_failures(upstream, pins)
    assert any("'curl'" in f and "recorded ABSENT" in f for f in failures)


def test_every_arm_of_a_fallback_is_required_and_no_record_fails_closed():
    verifier = _verifier()
    ref = "docker.io/library/mariadb@sha256:" + "a" * 64
    compose = (
        f"services:\n  a:\n    image: {ref}\n    healthcheck:\n      test:\n"
        "        [\n          \"CMD-SHELL\",\n"
        "          \"php -r 'exit(0);' || bash -c 'exec 3<>/dev/tcp/127.0.0.1/80'\",\n"
        "        ]\n      interval: 5s\n")
    # the ; inside the php quotes is not a command separator
    assert verifier.healthcheck_tools(compose) == [(ref, ["sh", "php", "bash"])]
    pin = {"image": ref.split("@")[0], "digest": ref.split("@")[1]}
    pins = {"images": [pin]}
    pin["probe_tools"] = {"sh": True, "php": True, "bash": True}
    assert verifier.probe_tool_failures(compose, pins) == []
    pin["probe_tools"] = {"sh": True, "php": True}
    failures = verifier.probe_tool_failures(compose, pins)
    assert len(failures) == 1 and "'bash'" in failures[0]
    del pin["probe_tools"]
    assert any("no probe_tools record" in f
               for f in verifier.probe_tool_failures(compose, pins))


def test_probe_tool_facts_equal_the_registry_layer_records():
    pins = json.loads(PINS.read_text())
    assert len(pins["images"]) == 4
    for pin in pins["images"]:
        record = json.loads((REPO / pin["probe_tools_record"]).read_text())
        listed = [ln for ln in record["layers"] if "members" in ln]
        assert listed and all(ln["digest_verified"] for ln in listed)
        assert record["amd64_manifest_digest"] == pin["amd64_manifest_digest"]
        names = {f["entry"].split()[0].rsplit("/", 1)[-1] for f in record["found"]}
        assert set(pin["probe_tools"]) <= names
        assert not (set(pin["probe_absent"]) & names)
    # the shell-less image is probed by exec (CMD), so "sh" is not required
    juice = next(p for p in pins["images"] if p["image"].endswith("/juice-shop"))
    assert juice["probe_tools"] == {"node": True}
    assert "sh" in juice["probe_absent"] and "curl" in juice["probe_absent"]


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
