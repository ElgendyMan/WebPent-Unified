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


def _webgoat_probe_compose(dollars: str) -> str:
    """The webgoat service with the given escape in front of `status`."""
    pins = json.loads(PINS.read_text())
    ref = _ref(next(p for p in pins["images"] if p["image"].endswith("/webgoat")))
    return (
        "services:\n  webgoat:\n    image: " + ref + "\n    healthcheck:\n"
        "      test:\n        [\n          \"CMD-SHELL\",\n"
        "          \"bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080 && IFS= read -r "
        "status <&3 && printf \\\"%s\\\\n\\\" \\\"" + dollars + "status\\\" && "
        "[[ " + dollars + "status =~ ^HTTP/[0-9.]+[[:space:]]200"
        "([[:space:]]|" + dollars + ") ]]'\",\n        ]\n      interval: 5s\n")


def test_a_healthcheck_may_not_depend_on_compose_interpolation():
    """Run 46209778233: compose interpolates the file before any container
    exists — the probe's `$status` reached bash as "" (`[[  =~ …`, exit 2
    on every probe; compose had warned `The "status" variable is not set.
    Defaulting to a blank string`). The local proof had passed because a
    YAML parse does not interpolate."""
    verifier = _verifier()
    bad = verifier.interpolation_failures(_webgoat_probe_compose("$"))
    assert len(bad) == 3 and all(b.startswith("webgoat: ") for b in bad)
    assert bad[0] == (
        "webgoat: healthcheck references the compose variable 'status', "
        'which is replaced before the container exists ("" when unset — '
        "run 46209778233); write `$$` for a literal `$`")
    assert "carries a lone `$`" in bad[2]
    assert verifier.interpolation_failures(_webgoat_probe_compose("$$")) == []
    # the real compose: nothing for compose to replace inside a probe
    assert verifier.interpolation_failures(COMPOSE.read_text()) == []
    lone = ("services:\n  a:\n    image: x.io/y/z@sha256:" + "a" * 64 + "\n"
            "    healthcheck:\n      test: [\"CMD-SHELL\", \"echo $ \"]\n")
    assert verifier.interpolation_failures(lone) == [
        "a: healthcheck carries a lone `$`, which compose versions treat "
        "differently; write `$$` for a literal `$`"]


def test_a_probe_variable_is_a_gate_failure_without_a_pins_file(tmp_path):
    bad = tmp_path / "docker-compose.yml"
    bad.write_text(_webgoat_probe_compose("$"))
    r = _run("umdr53_verify_lab_pins.py", "--offline", "--compose", str(bad))
    assert r.returncode == 1
    # the pin itself is unrecorded here; the three `$` are reported with it
    assert "GATE FAILURE (4)" in r.stdout
    assert r.stdout.count("webgoat: healthcheck ") == 3
    assert "webgoat: healthcheck references the compose variable 'status'" \
        in r.stdout


def test_the_webgoat_probe_reaches_the_shell_as_written_and_judges_the_status():
    """The command AFTER compose interpolation is the one docker runs
    (`sh -c` for CMD-SHELL): it must still name the shell variable, be
    valid bash, return 0 for a 200 status line and 1 for anything else."""
    import http.server
    import threading

    verifier = _verifier()
    pins = json.loads(PINS.read_text())
    ref = _ref(next(p for p in pins["images"] if p["image"].endswith("/webgoat")))
    form, cmd = next((f, c) for i, f, c in
                     verifier.healthcheck_commands(COMPOSE.read_text())
                     if i == ref)
    assert form == "CMD-SHELL" and "$$" not in cmd
    assert '"$status"' in cmd and "[[ $status =~ " in cmd
    assert subprocess.run(["bash", "-n", "-c", cmd], capture_output=True
                          ).returncode == 0

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def do_GET(self):
            code = 200 if self.path.startswith("/WebGoat/actuator/health") \
                else 404
            body = b'{"status":"UP"}\n' if code == 200 else b"not found\n"
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    def probe(path: str, port: int) -> subprocess.CompletedProcess:
        run = cmd.replace("/WebGoat/actuator/health", path).replace(
            "/dev/tcp/127.0.0.1/8080", f"/dev/tcp/127.0.0.1/{port}")
        return subprocess.run(["sh", "-c", run], capture_output=True,
                              text=True, timeout=20)

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        ok = probe("/WebGoat/actuator/health", port)
        assert ok.returncode == 0, ok.stdout + ok.stderr
        status_line = ok.stdout.splitlines()[0]
        assert status_line.startswith("HTTP/1.") and " 200" in status_line
        assert probe("/WebGoat/login.mvc", port).returncode == 1   # 404
    finally:
        server.shutdown()
        server.server_close()
    # nothing listens on that port any more: a refused connect is a failure
    assert probe("/WebGoat/actuator/health", port).returncode == 1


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
