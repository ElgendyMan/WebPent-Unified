"""UM-DR-72 — the opt-in manual wiring's structural law, parsed from the
workflow itself.

The window's law: the authorized identity reaches the battery through a
CHOSEN MANUAL run only — a ``workflow_dispatch`` boolean input, a protected
environment, a temporary 0600 file deleted in ``always()`` — and the
schedule stays blind. The law is enforced structurally: these tests read
the workflow file the runner reads and fail on any path that would make the
cron carry the identity, on any leak of the secret into a command line or
into an artifact, and on a changed cron literal.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

WF = Path(__file__).resolve().parents[2] / ".github/workflows/umdr49_real_battery.yml"
IDENTITY_RE = re.compile(r"AUTHORIZED_IDENTITY", re.IGNORECASE)
SECRET_RE = re.compile(r"\$\{\{\s*secrets\.")

LAB_ENTRY_URL = "http://127.0.0.1:8080/WebGoat"


def _load() -> dict:
    return yaml.safe_load(WF.read_text(encoding="utf-8"))


def _on(doc: dict) -> dict:
    return doc[True] if True in doc else doc["on"]


def _text(value) -> str:
    """Every string a step carries (run, env values, names) — one blob."""
    if isinstance(value, dict):
        return "\n".join(f"{k}: {_text(v)}" for k, v in value.items())
    if isinstance(value, list):
        return "\n".join(_text(v) for v in value)
    return "" if value is None else str(value)


def _steps(doc: dict, job: str) -> list[dict]:
    return doc["jobs"][job]["steps"]


def _step(doc: dict, job: str, prefix: str) -> dict:
    matches = [s for s in _steps(doc, job) if str(s.get("name", "")).startswith(prefix)]
    assert len(matches) == 1, f"{job}: one step named {prefix!r}, found {len(matches)}"
    return matches[0]


# ---------------------------------------------------------------------------
# the schedule — verbatim, blind, the only change WP-2's deployment setting
# ---------------------------------------------------------------------------


def test_the_triggers_are_the_schedule_and_an_explicit_boolean_opt_in() -> None:
    on = _on(_load())
    assert set(on) == {"schedule", "workflow_dispatch"}  # no pull_request, ever
    assert [s["cron"] for s in on["schedule"]] == ["0 2 * * *"]
    inputs = on["workflow_dispatch"]["inputs"]
    assert set(inputs) == {"use_authorized_identity"}
    opt_in = inputs["use_authorized_identity"]
    assert opt_in["type"] == "boolean"
    assert opt_in["default"] is False


def test_the_scheduled_path_never_carries_the_identity() -> None:
    doc = _load()
    job = doc["jobs"]["real-ground"]
    assert job.get("environment") is None
    # the scheduled job runs for the cron and for a dispatch WITHOUT the
    # opt-in; a dispatch WITH the opt-in can never start it
    cond = job["if"]
    assert "github.event_name != 'workflow_dispatch'" in cond
    assert "inputs.use_authorized_identity != true" in cond
    for step in job["steps"]:
        blob = _text(step)
        assert not IDENTITY_RE.search(blob), (
            f"identity material in the blind path: {step.get('name')}"
        )
        assert not SECRET_RE.search(blob), f"a secret in the blind path: {step.get('name')}"


def test_the_deployment_entry_points_are_the_labs_own_doors() -> None:
    doc = _load()
    blind = _text(_step(doc, "real-ground", "Blind campaigns"))
    assert (
        f"--app webgoat --url {LAB_ENTRY_URL} --run 1 " in blind
    )  # WP-2: the 404 bare root corrected
    assert "--app juiceshop --url http://127.0.0.1:3000 " in blind
    assert "--app dvwa --url http://127.0.0.1 " in blind
    authorized = _text(_step(doc, "authorized-ground", "Authorized campaigns"))
    assert f"--app webgoat --url {LAB_ENTRY_URL} " in authorized
    assert "--app juiceshop --url http://127.0.0.1:3000 " in authorized
    assert "--app dvwa --url http://127.0.0.1 " in authorized


# ---------------------------------------------------------------------------
# the opt-in job — fenced by construction
# ---------------------------------------------------------------------------


def test_the_opt_in_job_runs_only_by_an_explicit_dispatch() -> None:
    doc = _load()
    job = doc["jobs"]["authorized-ground"]
    cond = job["if"]
    assert "github.event_name == 'workflow_dispatch'" in cond
    assert "inputs.use_authorized_identity == true" in cond
    assert job["environment"]["name"] == "umdr72-authorized-identity"


def test_the_secret_is_read_by_the_provisioning_step_alone_and_never_inline() -> None:
    doc = _load()
    job = doc["jobs"]["authorized-ground"]
    readers = [s for s in job["steps"] if SECRET_RE.search(_text(s))]
    assert len(readers) == 1, [s.get("name") for s in readers]
    provisioning = readers[0]
    assert provisioning.get("id") == "identity"
    # the secret goes into the step's ENV — never into a command line
    assert SECRET_RE.search(_text(provisioning.get("env")))
    assert not SECRET_RE.search(str(provisioning.get("run")))
    # the only other identity references in the job are the PATH of the
    # temporary file (the identity step's output) and the blind rows' unset
    for step in job["steps"]:
        blob = _text(step)
        if step is provisioning:
            continue
        assert "secrets." not in blob, f"a second secret reader: {step.get('name')}"


def test_the_temporary_file_is_0600_outside_the_tree_and_the_empty_secret_refuses_closed() -> None:
    run = _step(_load(), "authorized-ground", "Provision the authorized identity")["run"]
    assert "umask 077" in run
    assert "chmod 600" in run
    assert "mktemp /tmp/umdr72-identity." in run  # outside the checkout
    assert 'test "$(stat -c %a "$f")" = "600"' in run
    assert "secret_not_provisioned" in run and "exit 1" in run
    assert "unset AUTHORIZED_IDENTITY" in run
    # the content is written from the env in the shell — never echoed
    assert "echo" not in run.replace('echo "identity_file=$f"', "")


def test_the_campaign_step_receives_the_path_alone_and_the_other_labs_run_blind() -> None:
    step = _step(_load(), "authorized-ground", "Authorized campaigns")
    env = step["env"]
    assert env["WEBPENT_AUTHORIZED_IDENTITY_FILE"] == "${{ steps.identity.outputs.identity_file }}"
    assert env["WEBPENT_SYNTHETIC_IDENTITY_ACQUISITION_ENABLED"] == "true"
    run = step["run"]
    # the identity variable is unset for the two labs the secret does not belong to
    assert run.count("env -u WEBPENT_AUTHORIZED_IDENTITY_FILE uv run") == 2
    webgoat = next(line for line in run.splitlines() if "--app webgoat" in line)
    assert "env -u" not in webgoat and LAB_ENTRY_URL in webgoat
    assert run.index("--app webgoat") < run.index("--app juiceshop")


def test_the_file_is_deleted_in_an_always_step_and_the_evidence_is_uploaded_always() -> None:
    doc = _load()
    steps = doc["jobs"]["authorized-ground"]["steps"]
    identity_idx = next(i for i, s in enumerate(steps) if s.get("id") == "identity")
    delete = _step(doc, "authorized-ground", "Always — delete the temporary identity file")
    delete_idx = steps.index(delete)
    assert delete_idx > identity_idx
    assert delete["if"] == "always()"
    assert "${{ steps.identity.outputs.identity_file }}" in _text(delete["env"])
    assert "rm -f" in delete["run"] and "exit 1" in delete["run"]  # still present = failure
    upload = _step(doc, "authorized-ground", "Upload the raw evidence")
    assert upload["if"] == "always()"
    assert upload["with"]["name"] == "umdr72-opt-in-evidence"
    # the evidence path is the window's deliverables — the temporary file
    # lives in /tmp and is never under an uploaded path
    assert upload["with"]["path"] == "WebPent_UNIFIED/deliverables/umdr72/"
    for step in steps:
        blob = _text(step)
        assert "/tmp/umdr72-identity" not in blob or step.get("id") == "identity"


def test_every_action_is_pinned_to_a_full_sha() -> None:
    doc = _load()
    for job in doc["jobs"].values():
        for step in job["steps"]:
            uses = step.get("uses")
            if uses:
                assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", uses), uses
