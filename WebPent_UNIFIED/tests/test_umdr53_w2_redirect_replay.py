"""UM-DR-53 §4 B2.3 — the two GT-RED replay targets, 2/2 through the
windows-48/49 replay structure (reused, documented).

The open G6 item ``redirect_scope_bypass_2of2``: GT-RED-1 (the open-
redirect walker) and GT-RED-2 (the raw-path scope bypass) were both
lane-confirmed LIVE by the UM-DR-48 Phase D tests, but the item stayed
NOT_RUN because the REPLAY side was never measured as one 2/2 record:
each target's sealed ProofBundle reloaded from its serialized form,
its seal re-verified, and its replay binding + evidence digests
re-checked.

This file REUSES the windows-48/49 structure verbatim (no rebuild):
the same battery lab (``umdr46_baseline_battery``'s
redirect_scope_bypass family — vulnerable + secure variants), the
same D5 lane (``run_redirect_policy_lane``), and the same replay
verification the lane already routes through
(``verify_replay_evidence`` → ``ProofBundle.seal`` → ``bundle.replay``).
What it adds is the measurement: BOTH targets in one run, each
asserted replay-verified (reload from the serialized bundle →
``verify_seal`` → the recorded replay_metadata.replay_verified),
plus the negativity (the secure lab confirms neither).
"""
from __future__ import annotations

import os
import sys
import threading
from http.server import HTTPServer
from pathlib import Path

os.environ.setdefault("WEBPENT_ENTRYPOINT", "cli")

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import umdr46_baseline_battery as battery  # noqa: E402

from webpent.models.proof_bundle import ProofBundle  # noqa: E402
from webpent.production.detection_lanes_48 import (  # noqa: E402
    run_redirect_policy_lane,
)

OWNER = {"name": "user-a", "role": "owner",
         "cookies": {"session": battery.SESS_A}}
FOREIGN = {"name": "user-b", "role": "user",
           "cookies": {"session": battery.SESS_B}}


def _start(secure: bool):
    """The same lab family the 48/49 lanes tests start (documented
    reuse): the vulnerable + secure redirect_scope_bypass lab."""
    lab_cls = battery.FAMILY_LABS["redirect_scope_bypass"]
    lab_cls.secure = secure
    lab_cls.request_log = []
    outer = battery._OutOfScopeOrigin()
    lab_cls.out_of_scope_origin = outer.origin
    server = HTTPServer(("127.0.0.1", 0), lab_cls)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}", server, outer


def _state(origin: str, **extra):
    state = {
        "target_url": origin,
        "engagement_id": "umdr53-b23-replay-test",
        "auto_approve": True,
        "identity_profiles": [OWNER, FOREIGN],
        "session_cookies": {"session": battery.SESS_A},
    }
    state.update(extra)
    return state


def _replay_verified(result: dict) -> bool:
    """Reload the serialized bundle + re-verify the replay: the seal,
    the replay-verified metadata the lane recorded, and the seal of
    the RELOADED bundle (the serialized form must survive the round
    trip — that is the replay)."""
    if not result.get("confirmed"):
        return False
    evidence = result.get("guard_evidence") or {}
    if not evidence.get("replay_metadata", {}).get("replay_verified"):
        return False
    bundle = ProofBundle.model_validate(result["evidence_bundle"])
    return bundle.verify_seal()


class TestBothReplayTargets:
    """GT-RED-1 + GT-RED-2: 2/2 replay-verified on the vulnerable lab."""

    def test_open_redirect_target_replay_verified(self) -> None:
        origin, server, oos = _start(secure=False)
        try:
            state = _state(
                origin,
                crawled_data={"endpoints": [f"{origin}/api/redirect"]},
                umdr48_out_of_scope_origins=[oos.origin])
            results = run_redirect_policy_lane(state)
            target = [r for r in results
                      if r.get("vulnerability_class") == "open_redirect"]
            assert target, [r.get("reason") for r in results]
            assert all(_replay_verified(r) for r in target), (
                "the open-redirect bundle did not survive the replay "
                "(reload + seal + recorded replay_verified)")
        finally:
            server.shutdown()
            oos.shutdown()

    def test_raw_path_target_replay_verified(self) -> None:
        origin, server, _oos = _start(secure=False)
        try:
            state = _state(
                origin,
                crawled_data={},
                umdr48_raw_paths=["/public/../admin/reports"],
                enable_umdr48_raw_path_lab_only=True)
            results = run_redirect_policy_lane(state)
            target = [r for r in results
                      if r.get("vulnerability_class") == "path_traversal"]
            assert target, [r.get("reason") for r in results]
            assert all(_replay_verified(r) for r in target), (
                "the raw-path bundle did not survive the replay "
                "(reload + seal + recorded replay_verified)")
        finally:
            server.shutdown()
            _oos.shutdown()

    def test_both_targets_two_of_two_in_one_measurement(self) -> None:
        """THE 2/2 record: both replay targets, one vulnerable lab,
        one state — exactly two confirmed, both replay-verified."""
        origin, server, oos = _start(secure=False)
        try:
            state = _state(
                origin,
                crawled_data={"endpoints": [f"{origin}/api/redirect"]},
                umdr48_out_of_scope_origins=[oos.origin],
                umdr48_raw_paths=["/public/../admin/reports"],
                enable_umdr48_raw_path_lab_only=True)
            results = run_redirect_policy_lane(state)
            confirmed = [r for r in results if r.get("confirmed")]
            classes = sorted(
                str(r.get("vulnerability_class")) for r in confirmed)
            assert classes == ["open_redirect", "path_traversal"], (
                [r.get("vulnerability_class") for r in results])
            assert len(confirmed) == 2
            assert all(_replay_verified(r) for r in confirmed), (
                "2/2 requires BOTH bundles replay-verified")
        finally:
            server.shutdown()
            oos.shutdown()

    def test_negativity_the_secure_lab_confirms_neither(self) -> None:
        origin, server, oos = _start(secure=True)
        try:
            state = _state(
                origin,
                crawled_data={"endpoints": [f"{origin}/api/redirect"]},
                umdr48_out_of_scope_origins=[oos.origin],
                umdr48_raw_paths=["/public/../admin/reports"],
                enable_umdr48_raw_path_lab_only=True)
            results = run_redirect_policy_lane(state)
            confirmed = [r for r in results if r.get("confirmed")]
            assert not confirmed, results
        finally:
            server.shutdown()
            oos.shutdown()
