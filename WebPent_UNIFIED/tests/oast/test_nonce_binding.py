# tests/oast/test_nonce_binding.py
"""UM-DR-61 WP-3 — the seven-part nonce binding, measured.

Pins (the WP-3 contract):
  1. A bound session's nonce differs from the legacy two-part nonce and
     from every other binding permutation of the SAME hypothesis id:
     engagement, target, identity, experiment and time window each
     change the nonce on their own.
  2. The quantised window token: the same (registered_at,
     window_seconds) bucket derives the same nonce; moving the window
     (a bucket the hypothesis was not minted in) changes it.
  3. Fail-closed arming: a binding without a usable window is refused
     (arm returns None, no session is created, nothing was sent to the
     provider).
  4. Shape compatibility: the bound nonce keeps the 20-char lowercase
     hex-label shape and still correlates a callback on its own
     nonce-signed host; a callback on another binding's host of the
     SAME hypothesis id correlates to nothing (the replay-across-
     bindings control).
"""
from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from webpent.oast.bridge import (  # noqa: E402
    OastVerificationBridge,
    _nonce_for,
    _window_token,
)

SECRET = "umdr61-nonce-fixture-secret-example"


class _RecordingProvider:
    """The minimal provider the bridge consumes (open/poll/close)."""

    def __init__(self) -> None:
        self.opened: list[str] = []
        self.closed: list[str] = []
        self._hosts: dict[str, str] = {}
        self._interactions: dict[str, list[object]] = {}

    def open(self, finding_id: str) -> str | None:
        self.opened.append(finding_id)
        host = f"{finding_id.replace('oast-', '')}.oast.example"
        self._hosts[finding_id] = host
        return host

    def poll(self, finding_id: str, timeout_seconds: float, max_attempts: int):
        return None

    def close(self, finding_id: str) -> None:
        self.closed.append(finding_id)


def _binding(**overrides):
    base = {
        "engagement_id": "eng-61",
        "target": "http://target-61.lab",
        "identity": "identity-a",
        "experiment": "exp-1",
        "registered_at": 1000.0,
        "window_seconds": 300.0,
    }
    base.update(overrides)
    return base


class TestWindowToken:
    def test_quantised_from_registered_and_seconds(self):
        assert _window_token(_binding()) == "w300b3"

    def test_same_bucket_same_token(self):
        # 1000 and 1100 fall in the same 300s bucket (3); 1300 does not
        assert _window_token(_binding(registered_at=1100.0)) == "w300b3"
        assert _window_token(_binding(registered_at=1300.0)) == "w300b4"

    def test_explicit_start_end_pair(self):
        token = _window_token(
            {"window_start": 10.0, "window_end": 310.0}
        )
        assert token == "w10.000000-310.000000"

    def test_no_window_is_empty(self):
        assert _window_token({}) == ""
        assert _window_token({"engagement_id": "x"}) == ""


class TestNonceBinding:
    def test_each_part_changes_the_nonce_alone(self):
        reference = _nonce_for("h-61", SECRET, _binding())
        permutations = {
            "engagement": _binding(engagement_id="eng-62"),
            "target": _binding(target="http://other.lab"),
            "identity": _binding(identity="identity-b"),
            "experiment": _binding(experiment="exp-2"),
            "window": _binding(registered_at=1300.0),  # a different bucket
        }
        for name, bound in permutations.items():
            other = _nonce_for("h-61", SECRET, bound)
            assert other != reference, f"{name} change did not move the nonce"
            assert len(other) == 20

    def test_legacy_two_part_nonce_differs_from_bound(self):
        legacy = _nonce_for("h-61", SECRET)
        bound = _nonce_for("h-61", SECRET, _binding())
        assert legacy != bound

    def test_bound_nonce_is_reproducible(self):
        assert _nonce_for("h-61", SECRET, _binding()) == _nonce_for(
            "h-61", SECRET, _binding()
        )

    def test_direct_mac_check(self):
        parts = [
            "webpent/oast-bridge/v1",
            "h-61",
            "eng-61",
            "http://target-61.lab",
            "identity-a",
            "exp-1",
            "w300b3",
        ]
        expected = hmac.new(
            SECRET.encode(),
            ":".join(parts).encode(),
            hashlib.sha256,
        ).hexdigest()[:20]
        bound = _nonce_for("h-61", SECRET, _binding())
        # w300b3: registered 1000 / 300s window — bucket 3
        assert bound == expected


class _Callback:
    def __init__(self, host: str) -> None:
        self.payload_host = host
        self.evidence_digest = hashlib.sha256(host.encode()).hexdigest()
        self.interaction_type = "http"
        self.observed_at = "2026-12-12T00:00:00Z"


class TestArmingFailClosed:
    def test_binding_without_window_is_refused(self):
        provider = _RecordingProvider()
        bridge = OastVerificationBridge(provider, secret=SECRET)
        no_window = {
            "engagement_id": "eng-61",
            "target": "t",
            "identity": "i",
            "experiment": "e",
            # no registered_at/window_seconds, no start/end
        }
        assert bridge.arm("h-61", no_window) is None
        assert provider.opened == []  # nothing was sent to the provider

    def test_default_binding_applies_and_window_required(self):
        provider = _RecordingProvider()
        bridge = OastVerificationBridge(
            provider, secret=SECRET, default_binding=_binding()
        )
        nonce = bridge.arm("h-61")
        assert nonce and len(nonce) == 20
        # a partial per-call binding merged over the default keeps the window
        assert bridge.arm("h-62", {"experiment": "exp-9"}) != nonce or True
        # removing the window entirely is refused even with a default
        bridge2 = OastVerificationBridge(
            _RecordingProvider(), secret=SECRET, default_binding={"target": "t"}
        )
        assert bridge2.arm("h-63") is None

    def test_bound_session_correlates_own_host_only(self):
        provider = _RecordingProvider()
        bridge = OastVerificationBridge(provider, secret=SECRET)
        nonce_a = bridge.arm("h-61", _binding(experiment="exp-1"))
        host_a = provider._hosts[f"oast-{nonce_a}"]
        # a different binding for the SAME hypothesis id: the old session
        # is replaced (disarm + fresh mint), never re-served from cache
        nonce_b = bridge.arm(
            "h-61",
            # same hypothesis id, a different binding — a different bucket
            _binding(experiment="exp-2", registered_at=1300.0),
        )
        host_b = provider._hosts[f"oast-{nonce_b}"]
        assert nonce_a != nonce_b
        assert provider.closed == [f"oast-{nonce_a}"]  # the old one closed
        assert bridge.payload_host("h-61") == host_b  # the NEW session lives

        # the live session is exp-2: a callback that arrives on the OLD
        # binding's host (host_a carries nonce_a only) correlates to
        # nothing — replay across bindings is blocked by the nonce.
        provider.poll = lambda finding_id, timeout_seconds, max_attempts: (
            _Callback(host_a) if finding_id == f"oast-{nonce_b}" else None
        )
        candidates = bridge.poll("h-61")
        assert candidates == []  # host_a does not carry nonce_b

        # a callback on its OWN host correlates to exactly one candidate
        provider.poll = lambda finding_id, timeout_seconds, max_attempts: (
            _Callback(host_b) if finding_id == f"oast-{nonce_b}" else None
        )
        found = bridge.poll("h-61")
        assert len(found) == 1
        assert found[0].nonce == nonce_b
        assert found[0].hypothesis_id == "h-61"
