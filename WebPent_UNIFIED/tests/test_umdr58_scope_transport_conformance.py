"""UM-DR-58 WP-c (P0-2) — the scope-to-transport conformance suite.

The contract under test (deliverables/umdr58/AUTHORIZATION_AUTHENTICITY_SPEC.md
+ SCOPE_TRANSPORT_CONFORMANCE.md): the engagement scope is granted by a
VERIFIED operator authorization manifest (Ed25519-signed, windowed,
per-entry exclusions), bound at the ONE chokepoint every transport
already consults; a bare URL is no longer an authority in strict mode;
the subprocess tools preflight the FULL origin decision; and a lost or
stale context denies.

Every signature in this suite is REAL (cryptography's Ed25519) — no
mocked verifiers. Every refusal is produced through the production code.
"""

from __future__ import annotations

import base64
import contextvars
import json
from datetime import datetime, timedelta, timezone

import pytest

from webpent.shared.engagement_scope import (
    OriginPolicy,
    assert_scope_origin,
    bind_operator_authorization,
    clear_engagement_target_hosts,
    get_engagement_context,
    is_engagement_origin_allowed,
    set_control_plane_egress,
    set_engagement_target_hosts,
)
from webpent.shared.exceptions import ToolExecutionError
from webpent.shared.operator_authorization import (
    MANIFEST_ENV,
    PUBKEY_ENV,
    STRICT_ENV,
    AuthorizationRefusedError,
    authorization_core,
    load_operator_authorization_from_env,
    parse_operator_authorization,
    strict_authorization_required,
    verify_operator_authorization,
)
from webpent.utils.audit_keys import canonical_digest


def _now() -> datetime:
    """The REAL clock — the decision layer measures it, so the fixtures do."""
    return datetime.now(timezone.utc)

KEY_ID = "operator-key-1"


# ---------------------------------------------------------------------------
# real Ed25519 helpers (the operator's out-of-band signing flow)
# ---------------------------------------------------------------------------

def _operator_keypair() -> tuple[str, str]:
    """A fresh operator keypair as (seed_b64, public_key_b64)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )

    private = Ed25519PrivateKey.generate()
    private_bytes = private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return (
        base64.b64encode(private_bytes).decode("ascii"),
        base64.b64encode(private.public_key().public_bytes_raw()).decode("ascii"),
    )


def _sign_core(core: dict, seed_b64: str, *, key_id: str = KEY_ID) -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.from_private_bytes(base64.b64decode(seed_b64))
    digest = canonical_digest(core)
    signature = private.sign(digest.encode("utf-8"))
    return {
        "algorithm": "ed25519",
        "key_id": key_id,
        "manifest_digest": digest,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def _entry(
    origin: str = "http://192.0.2.10/app",
    *,
    methods: list[str] | None = None,
    exclusions: list[str] | None = None,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
) -> dict:
    return {
        "origin": origin,
        "methods": methods or [],
        "exclusions": exclusions or [],
        "not_before": (not_before or _now() - timedelta(hours=1)).isoformat(),
        "not_after": (not_after or _now() + timedelta(hours=1)).isoformat(),
    }


def _manifest(
    entries: list[dict] | None = None,
    *,
    engagement_id: str = "eng-2026-12-05-001",
    operator_id: str = "operator-1",
) -> dict:
    return {
        "schema": "webpent.authorization.v1",
        "engagement_id": engagement_id,
        "operator_id": operator_id,
        "entries": entries if entries is not None else [_entry()],
    }


def _signed_manifest(
    entries: list[dict] | None = None,
    *,
    seed_b64: str | None = None,
    engagement_id: str = "eng-2026-12-05-001",
) -> tuple[dict, str, str]:
    """(manifest, seed_b64, public_key_b64) — signed with a REAL key."""
    seed, public = _operator_keypair() if seed_b64 is None else (
        seed_b64, _public_of(seed_b64))
    manifest = _manifest(entries, engagement_id=engagement_id)
    manifest["attestation"] = _sign_core(authorization_core(manifest), seed)
    return manifest, seed, public


def _public_of(seed_b64: str) -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.from_private_bytes(base64.b64decode(seed_b64))
    return base64.b64encode(private.public_key().public_bytes_raw()).decode("ascii")


def _authorized(
    entries: list[dict] | None = None,
    *,
    engagement_id: str = "eng-2026-12-05-001",
) -> tuple[object, str]:
    manifest, _, public = _signed_manifest(
        entries, engagement_id=engagement_id)
    return parse_operator_authorization(manifest), public


def _reason(exc_info: pytest.ExceptionInfo) -> str:
    return exc_info.value.reason if hasattr(exc_info.value, "reason") else str(exc_info.value)


# ---------------------------------------------------------------------------
# 1 — the manifest parses fail-closed
# ---------------------------------------------------------------------------

class TestManifestParsing:
    def test_the_canonical_shape_parses(self) -> None:
        authorization, public = _authorized()
        assert authorization.engagement_id == "eng-2026-12-05-001"
        assert authorization.operator_id == "operator-1"
        assert len(authorization.entries) == 1
        assert authorization.manifest_digest == authorization.core_digest

    def test_a_wrong_schema_is_refused(self) -> None:
        manifest = _manifest()
        manifest["schema"] = "webpent.authorization.v2"
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == "authorization_schema_mismatch"

    def test_unsigned_fields_cannot_ride_along(self) -> None:
        manifest, _, _ = _signed_manifest()
        manifest["public_key"] = "the attacker ships their own key here"
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == "authorization_unknown_field"

    def test_unsigned_entry_fields_are_refused(self) -> None:
        manifest, _, _ = _signed_manifest()
        manifest["entries"][0]["note"] = "not signed by anyone"
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == "authorization_unknown_field"

    def test_a_missing_engagement_id_is_refused(self) -> None:
        manifest, _, public = _signed_manifest()
        del manifest["engagement_id"]
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == "authorization_engagement_id_malformed"

    def test_an_empty_entry_list_is_refused(self) -> None:
        manifest, _, _ = _signed_manifest(entries=[])
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == "authorization_entries_required"

    def test_more_than_eight_entries_is_refused(self) -> None:
        entries = [_entry(origin=f"http://192.0.2.{index}/") for index in range(9)]
        manifest, _, _ = _signed_manifest(entries)
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == "authorization_too_many_entries"

    @pytest.mark.parametrize("origin,reason", [
        ("ftp://192.0.2.10/", "authorization_origin_malformed"),
        ("not-a-url", "authorization_origin_malformed"),
        ("http://user:pass@192.0.2.10/app", "authorization_origin_has_userinfo"),
        ("http://192.0.2.10/app?x=1", "authorization_origin_has_query_or_fragment"),
        ("http://192.0.2.10/app#frag", "authorization_origin_has_query_or_fragment"),
    ])
    def test_malformed_origins_are_refused(self, origin: str, reason: str) -> None:
        manifest, _, _ = _signed_manifest([_entry(origin=origin)])
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == reason

    @pytest.mark.parametrize("methods,reason", [
        (["FETCH"], "authorization_method_unknown"),
        (["get"], "authorization_methods_malformed"),
        ("GET", "authorization_methods_malformed"),
    ])
    def test_bad_methods_are_refused(self, methods: object, reason: str) -> None:
        manifest, _, _ = _signed_manifest([_entry(methods=methods)])
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == reason

    @pytest.mark.parametrize("exclusions,reason", [
        (["admin"], "authorization_exclusion_malformed"),
        (["/admin?x"], "authorization_exclusion_malformed"),
        (["/a" * 1200], "authorization_exclusion_malformed"),
    ])
    def test_bad_exclusions_are_refused(self, exclusions: list, reason: str) -> None:
        manifest, _, _ = _signed_manifest([_entry(exclusions=exclusions)])
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == reason

    def test_a_naive_window_is_refused(self) -> None:
        entry = _entry()
        entry["not_before"] = "2026-12-05T00:00:00"
        manifest, _, _ = _signed_manifest([entry])
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == "authorization_window_not_utc"

    def test_a_non_utc_window_is_refused(self) -> None:
        entry = _entry()
        entry["not_before"] = "2026-12-05T00:00:00+02:00"
        manifest, _, _ = _signed_manifest([entry])
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == "authorization_window_not_utc"

    def test_an_empty_window_is_refused(self) -> None:
        moment = _now().isoformat()
        entry = _entry()
        entry["not_before"] = moment
        entry["not_after"] = moment
        manifest, _, _ = _signed_manifest([entry])
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == "authorization_window_empty"

    def test_a_wrong_algorithm_is_refused(self) -> None:
        manifest, seed, _ = _signed_manifest()
        manifest["attestation"]["algorithm"] = "hmac"
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == "authorization_algorithm_unsupported"

    def test_a_short_signature_is_refused(self) -> None:
        manifest, _, _ = _signed_manifest()
        manifest["attestation"]["signature"] = base64.b64encode(b"x" * 10).decode()
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == "authorization_signature_malformed"


# ---------------------------------------------------------------------------
# 2 — the attestation verifies (or refuses) fail-closed
# ---------------------------------------------------------------------------

class TestAttestationVerification:
    def test_a_real_signature_verifies(self) -> None:
        authorization, public = _authorized()
        verify_operator_authorization(authorization, public_key_b64=public, now=_now())

    def test_a_tampered_entry_fails_the_digest(self) -> None:
        manifest, _, public = _signed_manifest()
        manifest["entries"][0]["origin"] = "http://192.0.2.99/other"
        authorization = parse_operator_authorization(manifest)
        with pytest.raises(AuthorizationRefusedError) as caught:
            verify_operator_authorization(authorization, public_key_b64=public, now=_now())
        assert _reason(caught) == "authorization_digest_mismatch"

    def test_a_forged_signature_is_refused(self) -> None:
        manifest, _, operator_public = _signed_manifest()
        imposter_seed, _ = _operator_keypair()
        # resign the manifest core with the IMPOSTER's key; the operator's
        # published public key (the explicit argument) must refuse it
        manifest["attestation"] = _sign_core(
            authorization_core(manifest), imposter_seed, key_id="imposter")
        authorization = parse_operator_authorization(manifest)
        with pytest.raises(AuthorizationRefusedError) as caught:
            verify_operator_authorization(
                authorization, public_key_b64=operator_public, now=_now())
        assert _reason(caught) == "authorization_signature_invalid"

    def test_the_public_key_is_explicit_and_validated(self) -> None:
        authorization, public = _authorized()
        with pytest.raises(AuthorizationRefusedError) as caught:
            verify_operator_authorization(authorization, public_key_b64="", now=_now())
        assert _reason(caught) == "authorization_public_key_required"
        with pytest.raises(AuthorizationRefusedError) as caught:
            verify_operator_authorization(
                authorization, public_key_b64=base64.b64encode(b"short").decode(), now=_now())
        assert _reason(caught) == "authorization_public_key_malformed"

    def test_a_manifest_shipping_its_own_key_cannot_self_authorize(self) -> None:
        # a tampered manifest gains a public_key field — parse refuses it
        # before verification is ever reached (unsigned field)
        manifest, _, _ = _signed_manifest()
        manifest["public_key"] = manifest["attestation"]["signature"]
        with pytest.raises(AuthorizationRefusedError) as caught:
            parse_operator_authorization(manifest)
        assert _reason(caught) == "authorization_unknown_field"

    def test_an_expired_authorization_is_refused(self) -> None:
        entry = _entry(not_before=_now() - timedelta(hours=3),
                       not_after=_now() - timedelta(hours=1))
        authorization, public = _authorized([entry])
        with pytest.raises(AuthorizationRefusedError) as caught:
            verify_operator_authorization(authorization, public_key_b64=public, now=_now())
        assert _reason(caught) == "authorization_not_currently_valid"

    def test_a_not_yet_valid_authorization_is_refused(self) -> None:
        entry = _entry(not_before=_now() + timedelta(hours=1),
                       not_after=_now() + timedelta(hours=3))
        authorization, public = _authorized([entry])
        with pytest.raises(AuthorizationRefusedError) as caught:
            verify_operator_authorization(authorization, public_key_b64=public, now=_now())
        assert _reason(caught) == "authorization_not_currently_valid"

    def test_at_least_one_current_entry_suffices(self) -> None:
        entries = [
            _entry(origin="http://192.0.2.11/",
                   not_before=_now() - timedelta(hours=3),
                   not_after=_now() - timedelta(hours=1)),
            _entry(origin="http://192.0.2.10/app"),
        ]
        authorization, public = _authorized(entries)
        verify_operator_authorization(authorization, public_key_b64=public, now=_now())


# ---------------------------------------------------------------------------
# 3 — the policy semantics the transports inherit
# ---------------------------------------------------------------------------

class TestPolicySemantics:
    def test_an_exclusion_denies_at_a_segment_boundary(self) -> None:
        policy = OriginPolicy.from_url(
            "http://192.0.2.10/app", exclusions=["/app/admin"])
        assert policy.allows("http://192.0.2.10/app/profile")
        assert not policy.allows("http://192.0.2.10/app/admin")
        assert not policy.allows("http://192.0.2.10/app/admin/users")
        assert policy.allows("http://192.0.2.10/app/administrator")

    def test_the_root_exclusion_denies_the_whole_origin(self) -> None:
        policy = OriginPolicy.from_url("http://192.0.2.10/app", exclusions=["/"])
        assert not policy.allows("http://192.0.2.10/app")
        assert not policy.allows("http://192.0.2.10/app/x")

    def test_a_stale_window_denies_at_decision_time(self) -> None:
        policy = OriginPolicy.from_url(
            "http://192.0.2.10/app",
            valid_from=_now() - timedelta(hours=2),
            valid_until=_now() - timedelta(hours=1))
        assert not policy.allows("http://192.0.2.10/app")

    def test_an_ambiguous_path_is_refused(self) -> None:
        policy = OriginPolicy.from_url(
            "http://192.0.2.10/app", exclusions=["/app/admin"])
        assert not policy.allows("http://192.0.2.10/app/%2e%2e/admin")
        with pytest.raises(ValueError):
            OriginPolicy.from_url(
                "http://192.0.2.10/app", exclusions=["/app/%2e%2e"])

    def test_methods_refuse_what_was_not_declared(self) -> None:
        policy = OriginPolicy.from_url(
            "http://192.0.2.10/app", methods=["GET", "POST"])
        assert policy.allows("http://192.0.2.10/app", method="GET")
        assert policy.allows("http://192.0.2.10/app", method="post")
        assert not policy.allows("http://192.0.2.10/app", method="DELETE")
        assert not policy.allows("http://192.0.2.10/app", method="PUT")

    def test_a_reversed_window_is_refused_at_construction(self) -> None:
        with pytest.raises(ValueError):
            OriginPolicy.from_url(
                "http://192.0.2.10/app",
                valid_from=_now() + timedelta(hours=1),
                valid_until=_now() - timedelta(hours=1))

    def test_legacy_policies_are_unchanged(self) -> None:
        policy = OriginPolicy.from_url("http://192.0.2.10/app")
        assert policy.exclusions == ()
        assert policy.valid_from is None
        assert policy.valid_until is None
        assert policy.allows("http://192.0.2.10/app/x")
        assert not policy.allows("http://192.0.2.10:8080/app/x")


# ---------------------------------------------------------------------------
# 4 — the binding at the chokepoint
# ---------------------------------------------------------------------------

class TestBinding:
    def test_binding_sets_the_authority_fields(self) -> None:
        authorization, public = _authorized()
        token = bind_operator_authorization(
            authorization, public_key_b64=public, now=_now())
        try:
            context = get_engagement_context()
            assert context.is_engagement
            assert context.scope_fingerprint == authorization.core_digest
            assert context.authorization_context_id == "eng-2026-12-05-001"
            assert not context.invalid_reason
        finally:
            clear_engagement_target_hosts(token)

    def test_the_binding_yields_the_transport_decision(self) -> None:
        entries = [_entry(exclusions=["/app/admin"])]
        authorization, public = _authorized(entries)
        token = bind_operator_authorization(
            authorization, public_key_b64=public, now=_now())
        try:
            assert is_engagement_origin_allowed("http://192.0.2.10/app/profile")
            assert not is_engagement_origin_allowed("http://192.0.2.10/app/admin/x")
            assert not is_engagement_origin_allowed("http://192.0.2.11/other")
        finally:
            clear_engagement_target_hosts(token)

    def test_a_tampered_manifest_cannot_bind(self) -> None:
        manifest, _, public = _signed_manifest()
        manifest["entries"][0]["exclusions"] = ["/app/everything"]  # unsigned widening
        authorization = parse_operator_authorization(manifest)
        with pytest.raises(AuthorizationRefusedError) as caught:
            bind_operator_authorization(authorization, public_key_b64=public, now=_now())
        assert _reason(caught) == "authorization_digest_mismatch"

    def test_the_manifest_is_the_authority_not_the_launch_list(self) -> None:
        authorization, public = _authorized()
        token = bind_operator_authorization(
            authorization, public_key_b64=public, now=_now())
        try:
            context = get_engagement_context()
            assert len(context.origin_policies) == 1
            assert context.target_hosts == {"192.0.2.10"}
        finally:
            clear_engagement_target_hosts(token)

    def test_nested_engagements_restore_exactly(self) -> None:
        outer = set_engagement_target_hosts("http://198.51.100.20/outer")
        try:
            authorization, public = _authorized()
            inner = bind_operator_authorization(
                authorization, public_key_b64=public, now=_now())
            try:
                assert get_engagement_context().authorization_context_id
            finally:
                clear_engagement_target_hosts(inner)
            restored = get_engagement_context()
            assert restored.target_hosts == {"198.51.100.20"}
            assert not restored.authorization_context_id
        finally:
            clear_engagement_target_hosts(outer)

    def test_strict_mode_refuses_the_bare_url_setter(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(STRICT_ENV, "1")
        assert strict_authorization_required()
        with pytest.raises(ValueError) as caught:
            set_engagement_target_hosts("http://192.0.2.10/app")
        assert "engagement_strict_authorization_required" in str(caught.value)
        # the verified manifest still binds under strict mode
        authorization, public = _authorized()
        token = bind_operator_authorization(
            authorization, public_key_b64=public, now=_now())
        clear_engagement_target_hosts(token)

    def test_strict_mode_off_keeps_the_legacy_setter(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv(STRICT_ENV, raising=False)
        assert not strict_authorization_required()
        token = set_engagement_target_hosts("http://192.0.2.10/app")
        clear_engagement_target_hosts(token)


# ---------------------------------------------------------------------------
# 5 — the preflight (subprocess tools + lost context)
# ---------------------------------------------------------------------------

class TestPreflight:
    def test_in_scope_is_allowed(self) -> None:
        authorization, public = _authorized()
        token = bind_operator_authorization(
            authorization, public_key_b64=public, now=_now())
        try:
            assert_scope_origin("http://192.0.2.10/app/profile")
        finally:
            clear_engagement_target_hosts(token)

    def test_an_excluded_path_is_refused_with_a_token(self) -> None:
        authorization, public = _authorized([_entry(exclusions=["/app/admin"])])
        token = bind_operator_authorization(
            authorization, public_key_b64=public, now=_now())
        try:
            with pytest.raises(ValueError) as caught:
                assert_scope_origin("http://192.0.2.10/app/admin/users")
            assert str(caught.value).startswith("scope_origin_refused:out_of_scope")
        finally:
            clear_engagement_target_hosts(token)

    def test_a_stale_window_is_refused(self) -> None:
        entries = [_entry(not_before=_now() - timedelta(hours=3),
                          not_after=_now() - timedelta(hours=1))]
        authorization, public = _authorized(entries)
        # bind BEFORE the window closes, decide after it: stale = deny
        token = bind_operator_authorization(
            authorization, public_key_b64=public,
            now=_now() - timedelta(hours=2))
        try:
            with pytest.raises(ValueError) as caught:
                assert_scope_origin("http://192.0.2.10/app")
            assert str(caught.value).startswith("scope_origin_refused:out_of_scope")
        finally:
            clear_engagement_target_hosts(token)

    def test_a_lost_context_denies(self) -> None:
        authorization, public = _authorized()
        token = bind_operator_authorization(
            authorization, public_key_b64=public, now=_now())
        try:
            fresh = contextvars.Context()  # a thread-like empty context
            with pytest.raises(ValueError) as caught:
                fresh.run(assert_scope_origin, "http://192.0.2.10/app")
            assert str(caught.value).startswith("scope_origin_refused:context_lost")
        finally:
            clear_engagement_target_hosts(token)

    def test_no_engagement_is_the_legacy_posture(self) -> None:
        assert_scope_origin("http://192.0.2.10/whatever")

    def test_control_plane_egress_is_checked(self) -> None:
        token = set_control_plane_egress([("https", "api.first-party.example", 443)])
        try:
            assert_scope_origin("https://api.first-party.example/v1")
            with pytest.raises(ValueError) as caught:
                assert_scope_origin("https://192.0.2.10/app")
            assert str(caught.value).startswith("scope_origin_refused:control_plane")
        finally:
            clear_engagement_target_hosts(token)


# ---------------------------------------------------------------------------
# 6 — the worker's launch binding
# ---------------------------------------------------------------------------

class TestWorkerBinding:
    @staticmethod
    def _worker_helper():
        from webpent.workers.pentest_worker import _bind_launch_engagement

        return _bind_launch_engagement

    def test_a_configured_valid_manifest_binds(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        manifest, _, public = _signed_manifest()
        monkeypatch.setenv(MANIFEST_ENV, json.dumps(manifest))
        monkeypatch.setenv(PUBKEY_ENV, public)
        bind = self._worker_helper()
        token = bind("http://192.0.2.10/ignored-by-design", [], [])
        try:
            context = get_engagement_context()
            assert context.authorization_context_id == "eng-2026-12-05-001"
            assert context.target_hosts == {"192.0.2.10"}
        finally:
            clear_engagement_target_hosts(token)

    def test_a_configured_invalid_manifest_aborts_the_engagement(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        manifest, _, public = _signed_manifest()
        manifest["entries"][0]["origin"] = "http://192.0.2.99/widened"
        monkeypatch.setenv(MANIFEST_ENV, json.dumps(manifest))
        monkeypatch.setenv(PUBKEY_ENV, public)
        bind = self._worker_helper()
        with pytest.raises(AuthorizationRefusedError) as caught:
            bind("http://192.0.2.10/app", [], [])
        assert _reason(caught) == "authorization_digest_mismatch"

    def test_no_manifest_keeps_today_behavior(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv(MANIFEST_ENV, raising=False)
        monkeypatch.delenv(STRICT_ENV, raising=False)
        bind = self._worker_helper()
        token = bind("http://198.51.100.7/lab", [], [])
        try:
            context = get_engagement_context()
            assert context.target_hosts == {"198.51.100.7"}
            assert not context.authorization_context_id
        finally:
            clear_engagement_target_hosts(token)

    def test_strict_mode_without_a_manifest_refuses(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(STRICT_ENV, "1")
        monkeypatch.delenv(MANIFEST_ENV, raising=False)
        bind = self._worker_helper()
        with pytest.raises(ValueError) as caught:
            bind("http://198.51.100.7/lab", [], [])
        assert "engagement_strict_authorization_required" in str(caught.value)


# ---------------------------------------------------------------------------
# 7 — the tool preflights (sqlmap + dalfox)
# ---------------------------------------------------------------------------

def _scoped_dalfox(monkeypatch: pytest.MonkeyPatch):
    from webpent.tools.exploitation import dalfox

    class Settings:
        dalfox_path = "dalfox"
        dalfox_timeout = 5

    calls: dict = {}
    monkeypatch.setattr(dalfox, "get_settings", lambda: Settings())
    monkeypatch.setattr(
        dalfox, "run_command",
        lambda command, timeout: calls.update(command=command) or "ok")
    return dalfox, calls


def _scoped_sqlmap(monkeypatch: pytest.MonkeyPatch):
    from webpent.tools.exploitation import sqlmap

    class Settings:
        sqlmap_path = "sqlmap"
        sqlmap_timeout = 5

    calls: dict = {}
    monkeypatch.setattr(sqlmap, "get_settings", lambda: Settings())
    monkeypatch.setattr(
        sqlmap, "run_command",
        lambda command, timeout: calls.update(command=command) or "ok")
    return sqlmap, calls


class TestToolPreflights:
    def test_an_in_scope_url_reaches_the_tool(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        authorization, public = _authorized()
        token = bind_operator_authorization(
            authorization, public_key_b64=public, now=_now())
        try:
            sqlmap, calls = _scoped_sqlmap(monkeypatch)
            result = sqlmap.run_sqlmap("http://192.0.2.10/app/item?id=1")
            assert result is not None
            assert calls, "the in-scope scan reached the tool"
        finally:
            clear_engagement_target_hosts(token)

    def test_an_excluded_path_never_spawns_sqlmap(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        authorization, public = _authorized([_entry(exclusions=["/app/admin"])])
        token = bind_operator_authorization(
            authorization, public_key_b64=public, now=_now())
        try:
            sqlmap, calls = _scoped_sqlmap(monkeypatch)
            with pytest.raises(ToolExecutionError) as caught:
                sqlmap.run_sqlmap("http://192.0.2.10/app/admin/vuln?id=1")
            assert "engagement scope preflight" in str(caught.value)
            assert not calls, "no subprocess was spawned for an excluded path"
        finally:
            clear_engagement_target_hosts(token)

    def test_an_excluded_path_never_spawns_dalfox(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        authorization, public = _authorized([_entry(exclusions=["/app/admin"])])
        token = bind_operator_authorization(
            authorization, public_key_b64=public, now=_now())
        try:
            dalfox, calls = _scoped_dalfox(monkeypatch)
            with pytest.raises(ToolExecutionError) as caught:
                dalfox.run_dalfox("http://192.0.2.10/app/admin/vuln?id=1")
            assert "engagement scope preflight" in str(caught.value)
            assert not calls, "no subprocess was spawned for an excluded path"
        finally:
            clear_engagement_target_hosts(token)

    def test_a_stale_window_never_spawns_the_tool(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        entries = [_entry(not_before=_now() - timedelta(hours=3),
                          not_after=_now() - timedelta(hours=1))]
        authorization, public = _authorized(entries)
        token = bind_operator_authorization(
            authorization, public_key_b64=public,
            now=_now() - timedelta(hours=2))
        try:
            dalfox, calls = _scoped_dalfox(monkeypatch)
            with pytest.raises(ToolExecutionError):
                dalfox.run_dalfox("http://192.0.2.10/app")
            assert not calls, "no subprocess was spawned for a stale window"
        finally:
            clear_engagement_target_hosts(token)


# ---------------------------------------------------------------------------
# 8 — the environment loading (the operator's configuration)
# ---------------------------------------------------------------------------

class TestEnvironmentLoading:
    def test_an_inline_json_manifest_loads(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path,
    ) -> None:
        manifest, _, public = _signed_manifest()
        monkeypatch.setenv(MANIFEST_ENV, json.dumps(manifest))
        monkeypatch.setenv(PUBKEY_ENV, public)
        authorization, loaded_public = load_operator_authorization_from_env()
        assert authorization.engagement_id == "eng-2026-12-05-001"
        assert loaded_public == public

    def test_a_manifest_file_loads(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path,
    ) -> None:
        manifest, _, public = _signed_manifest()
        path = tmp_path / "authorization.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        monkeypatch.setenv(MANIFEST_ENV, str(path))
        monkeypatch.setenv(PUBKEY_ENV, public)
        authorization, _ = load_operator_authorization_from_env()
        assert authorization.core_digest == canonical_digest(
            authorization_core(manifest))

    def test_a_missing_public_key_refuses(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path,
    ) -> None:
        manifest, _, _ = _signed_manifest()
        monkeypatch.setenv(MANIFEST_ENV, json.dumps(manifest))
        monkeypatch.delenv(PUBKEY_ENV, raising=False)
        with pytest.raises(AuthorizationRefusedError) as caught:
            load_operator_authorization_from_env()
        assert _reason(caught) == "authorization_public_key_not_configured"

    def test_an_unreadable_manifest_refuses(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path,
    ) -> None:
        monkeypatch.setenv(MANIFEST_ENV, str(tmp_path / "missing.json"))
        monkeypatch.setenv(PUBKEY_ENV, "irrelevant")
        with pytest.raises(AuthorizationRefusedError) as caught:
            load_operator_authorization_from_env()
        assert _reason(caught) == "authorization_manifest_unreadable"
