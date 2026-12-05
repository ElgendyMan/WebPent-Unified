"""UM-DR-58 WP-d (P1-3) — the identity session vault + the explicit resume.

The contract under test (deliverables/umdr58/IDENTITY_RESUME_EVIDENCE.md):
the acquired session is SEALED into the worker vault bound to its
engagement, client and origin at ACQUISITION time (the checkpoint record
carries only a metadata descriptor); a RESUME restores it through the
binding, or reports ``session_unavailable`` with a named reason — never a
silent unauthenticated continuation, never an automatic re-login.
"""

from __future__ import annotations

import time
from collections import namedtuple
from types import SimpleNamespace

import pytest

import webpent.auth.reauth_vault as vault
import webpent.graph.checkpoints as checkpoints
import webpent.shared.identity_provisioning as provisioning
from webpent.auth.reauth_vault import (
    bound_session_vault_key,
    clear_reauth_secret,
    lookup_bound_session,
    seal_bound_session,
)

CheckpointTuple = namedtuple("CheckpointTuple", "config checkpoint pending_writes")

ORIGIN = "http://192.0.2.10:80"
KEY = "client-1:eng-a:session"


@pytest.fixture(autouse=True)
def _clean_vault():
    """The vault is process-global — every test starts and ends empty."""
    with vault._LOCK:
        vault._BOUND_SESSION_VAULT.clear()
    yield
    with vault._LOCK:
        vault._BOUND_SESSION_VAULT.clear()


def _checkpoint_tuple(channels: dict) -> CheckpointTuple:
    return CheckpointTuple(
        config={"configurable": {"thread_id": "t-58"}},
        checkpoint={"channel_values": dict(channels), "thread_id": "t-58"},
        pending_writes=[],
    )


def _binding(*, origin: str = ORIGIN, engagement: str = "eng-a",
             sealed: bool = True) -> dict:
    return {
        "vault_key": KEY,
        "engagement_id": engagement,
        "client_id": "client-1",
        "origin": origin,
        "acquired_at": 1.0,
        "not_after": 2.0,
        "sealed": sealed,
    }


def _acquisition(*, binding: dict | None = None, status: str = "CREATED") -> dict:
    record = {
        "schema": "umdr57-identity-acquisition/1.0.0",
        "status": status,
        "cause": "",
    }
    if binding is not None:
        record["session_vault_binding"] = binding
    return record


def _seal(*, engagement: str = "eng-a", origin: str = ORIGIN,
          headers: dict | None = None, cookies: dict | None = None):
    return seal_bound_session(
        KEY,
        engagement_id=engagement,
        client_id="client-1",
        origin=origin,
        headers=headers if headers is not None else {"Authorization": "Bearer tok"},
        cookies=cookies if cookies is not None else {"sid": "session-id-1"},
    )


# ---------------------------------------------------------------------------
# the six named tests
# ---------------------------------------------------------------------------

class TestTheBoundSessionVault:
    def test_bound_at_acquisition_the_descriptor_and_the_record(self) -> None:
        """(1) the node seals the session and leaves only metadata in the record."""
        state = {
            "crawled_data": {"pages": []},
            "target": SimpleNamespace(url="http://192.0.2.10/app"),
            "engagement_id": "eng-a",
            "client_id": "client-1",
            "thread_id": "t-58",
        }
        fake_session = SimpleNamespace(
            headers={"Authorization": "Bearer tok"}, cookies={"sid": "session-id-1"})
        fake_result = SimpleNamespace(
            status="CREATED", cause="", session=fake_session,
            evidence={"identity": "identity-ref-1"})
        import webpent.shared.identity_acquisition as acquisition_mod

        original = acquisition_mod.acquire_synthetic_identity
        acquisition_mod.acquire_synthetic_identity = (
            lambda **kwargs: fake_result)
        try:
            output = provisioning._acquire_synthetic_identity(state)
        finally:
            acquisition_mod.acquire_synthetic_identity = original
        assert output is not None
        binding = output["identity_acquisition"]["session_vault_binding"]
        assert binding["sealed"] is True
        assert binding["vault_key"] == KEY
        assert binding["engagement_id"] == "eng-a"
        assert binding["origin"] == ORIGIN
        assert binding["not_after"] > time.time()
        # the artifact rides the channels, NEVER the record
        assert "session_cookies" not in output["identity_acquisition"]
        assert "sid" not in str(output["identity_acquisition"])
        # and the vault holds the bound record
        lookup = lookup_bound_session(KEY, engagement_id="eng-a", origin=ORIGIN)
        assert lookup.available
        assert lookup.cookies == {"sid": "session-id-1"}

    def test_resume_restores_the_bound_session(self) -> None:
        """(2) an available record restores the channels' session."""
        assert _seal() is not None
        channels = {
            "thread_id": "t-58",
            "engagement_id": "eng-a",
            "identity_acquisition": _acquisition(binding=_binding()),
        }
        restored = checkpoints._restore_runtime_secrets(_checkpoint_tuple(channels))
        values = restored.checkpoint["channel_values"]
        assert values["session_cookies"] == {"sid": "session-id-1"}
        assert values["session_headers"] == {"Authorization": "Bearer tok"}
        assert "session_status" not in values["identity_acquisition"]

    def test_an_expired_session_reports_session_unavailable(self) -> None:
        """(3) a stale window is named, and nothing is restored."""
        assert _seal() is not None
        with vault._LOCK:  # rewind the envelope expiry — the honest seam
            token, _expires = vault._BOUND_SESSION_VAULT[KEY]
            vault._BOUND_SESSION_VAULT[KEY] = (token, time.time() - 1)
        channels = {
            "thread_id": "t-58",
            "engagement_id": "eng-a",
            "identity_acquisition": _acquisition(binding=_binding()),
        }
        restored = checkpoints._restore_runtime_secrets(_checkpoint_tuple(channels))
        values = restored.checkpoint["channel_values"]
        assert "session_cookies" not in values
        marker = values["identity_acquisition"]["session_status"]
        assert marker == {"status": "session_unavailable", "reason": "expired"}

    def test_a_revoked_session_reports_session_unavailable(self) -> None:
        """(4) clear_reauth_secret revokes the bound session with the rest."""
        assert _seal() is not None
        clear_reauth_secret(KEY)
        lookup = lookup_bound_session(KEY, engagement_id="eng-a", origin=ORIGIN)
        assert not lookup.available
        assert lookup.reason == "not_found"
        channels = {
            "thread_id": "t-58",
            "engagement_id": "eng-a",
            "identity_acquisition": _acquisition(binding=_binding()),
        }
        restored = checkpoints._restore_runtime_secrets(_checkpoint_tuple(channels))
        marker = restored.checkpoint["channel_values"]["identity_acquisition"][
            "session_status"]
        assert marker["reason"] == "not_found"

    def test_a_session_bound_to_another_engagement_is_not_restored(self) -> None:
        """(5) the CURRENT engagement is checked against the record's binding."""
        assert _seal(engagement="eng-a") is not None
        channels = {
            "thread_id": "t-58",
            "engagement_id": "eng-B",
            "identity_acquisition": _acquisition(binding=_binding()),
        }
        restored = checkpoints._restore_runtime_secrets(_checkpoint_tuple(channels))
        values = restored.checkpoint["channel_values"]
        assert "session_cookies" not in values
        marker = values["identity_acquisition"]["session_status"]
        assert marker == {"status": "session_unavailable",
                          "reason": "engagement_mismatch"}

    def test_a_claimed_session_with_no_binding_is_named_not_silent(self) -> None:
        """(6) an acquisition record without a sealed binding can never resume silently."""
        channels = {
            "thread_id": "t-58",
            "engagement_id": "eng-a",
            "identity_acquisition": _acquisition(binding=None),
        }
        restored = checkpoints._restore_runtime_secrets(_checkpoint_tuple(channels))
        values = restored.checkpoint["channel_values"]
        marker = values["identity_acquisition"]["session_status"]
        assert marker == {"status": "session_unavailable", "reason": "not_found"}

    def test_an_origin_mismatch_is_named(self) -> None:
        """(+ the origin case) a descriptor naming another origin is refused."""
        assert _seal(origin="http://192.0.2.10:80") is not None
        channels = {
            "thread_id": "t-58",
            "engagement_id": "eng-a",
            "identity_acquisition": _acquisition(
                binding=_binding(origin="http://198.51.100.7:80")),
        }
        restored = checkpoints._restore_runtime_secrets(_checkpoint_tuple(channels))
        marker = restored.checkpoint["channel_values"]["identity_acquisition"][
            "session_status"]
        assert marker == {"status": "session_unavailable",
                          "reason": "origin_mismatch"}

    def test_a_blocked_acquisition_leaves_no_binding_and_no_marker(self) -> None:
        """A BLOCKED acquisition never claims a session — nothing to report."""
        channels = {
            "thread_id": "t-58",
            "engagement_id": "eng-a",
            "identity_acquisition": _acquisition(status="BLOCKED"),
        }
        restored = checkpoints._restore_runtime_secrets(_checkpoint_tuple(channels))
        values = restored.checkpoint["channel_values"]
        assert "session_status" not in values["identity_acquisition"]


class TestVaultSemantics:
    def test_the_key_shape_matches_the_identity_family(self) -> None:
        assert bound_session_vault_key("client-1", "eng-a") == KEY
        # colon normalization + the legacy fallback
        assert bound_session_vault_key("cli:ent", "en:g") == "cli_ent:en_g:session"
        assert bound_session_vault_key("", "eng-a") == "eng-a"

    def test_an_empty_session_is_never_sealed(self) -> None:
        assert seal_bound_session(
            KEY, engagement_id="eng-a", client_id="client-1", origin=ORIGIN,
            headers={}, cookies={}) is None

    def test_the_stats_and_sweep_cover_the_bound_records(self) -> None:
        assert _seal() is not None
        assert vault.vault_stats()["bound_session_records"] == 1
        with vault._LOCK:
            token, _expires = vault._BOUND_SESSION_VAULT[KEY]
            vault._BOUND_SESSION_VAULT[KEY] = (token, time.time() - 1)
        assert vault.sweep_expired() >= 1
        assert vault.vault_stats()["bound_session_records"] == 0

    def test_a_corrupt_record_is_removed_and_named(self) -> None:
        sealed_garbage = vault._encrypt("not-json-at-all")
        assert sealed_garbage is not None  # a REAL envelope of garbage
        with vault._LOCK:
            vault._BOUND_SESSION_VAULT[KEY] = sealed_garbage
        lookup = lookup_bound_session(KEY, engagement_id="eng-a", origin=ORIGIN)
        assert not lookup.available
        assert lookup.reason == "corrupt"
        with vault._LOCK:
            assert KEY not in vault._BOUND_SESSION_VAULT

    def test_no_key_is_not_found(self) -> None:
        lookup = lookup_bound_session("", engagement_id="eng-a", origin=ORIGIN)
        assert lookup.reason == "not_found"
