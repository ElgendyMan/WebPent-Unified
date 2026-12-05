"""Operator authorization manifest for the engagement scope (UM-DR-58, P0-2).

Before this module the engagement scope was granted by a BARE URL string
at launch (``set_engagement_target_hosts(target.url, ...)``), so any code
path that reached the chokepoint could widen the campaign's network
authority, and the grant carried no operator identity, no methods, no
exclusions, no validity window and no authenticity. The transports'
``is_engagement_origin_allowed`` decision trusted whoever called the
setter.

The canonical operator authorization manifest
(``webpent.authorization.v1``) makes the grant a SIGNED artifact the
OPERATOR produces out of band:

  * an engagement id and an operator id;
  * entries — each an origin (scheme + host + effective port + optional
    path prefix), the allowed HTTP methods (empty = all), path-prefix
    EXCLUSIONS, and a validity window (``not_before``/``not_after``,
    strict ISO-8601 UTC);
  * a detached Ed25519 ``attestation`` over the manifest's canonical core
    digest (``canonical_digest`` from ``utils/audit_keys.py``).

The public key is an EXPLICIT argument at verification time — never read
from the manifest (a forged manifest cannot ship its own key). Parsing
and verification fail closed with stable reason tokens; the operator's
signing flow is ``scripts/sign_operator_authorization.py``.

This module is the manifest LAYER only: it imports no engagement-scope
symbol (the chokepoint imports this module, never the reverse), so it
validates structure and authenticity, while URL/path semantics land in
``shared/engagement_scope.py``'s ``bind_operator_authorization``.

Secrets never leave this module: no function logs key material, and
errors quote ids and reason tokens only.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from webpent.utils.audit_keys import canonical_digest

SCHEMA = "webpent.authorization.v1"
ATTESTATION_ALGORITHM = "ed25519"

#: the operator-facing environment (read by the worker's launch path):
#: MANIFEST_ENV is a file path OR an inline JSON document; PUBKEY_ENV is
#: the operator's Ed25519 public key, base64 (32 bytes); STRICT_ENV turns
#: the legacy bare-URL scope setter into a refusal.
MANIFEST_ENV = "WEBPENT_AUTHORIZATION_MANIFEST"
PUBKEY_ENV = "WEBPENT_AUTHORIZATION_PUBKEY_B64"
STRICT_ENV = "WEBPENT_AUTHORIZATION_REQUIRED"

_ALLOWED_TOP_LEVEL_KEYS = frozenset(
    {"schema", "engagement_id", "operator_id", "entries", "attestation"})
_ALLOWED_ENTRY_KEYS = frozenset(
    {"origin", "methods", "exclusions", "not_before", "not_after"})
_ALLOWED_ATTESTATION_KEYS = frozenset(
    {"algorithm", "key_id", "manifest_digest", "signature"})

_MAX_ENTRIES = 8
_MAX_EXCLUSIONS = 32
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ALLOWED_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_METHOD_RE = re.compile(r"^[A-Z]+$")


class AuthorizationRefusedError(ValueError):
    """The authorization cannot be honored — the caller must fail closed.

    ``reason`` is a stable machine token (``authorization_*``); ``detail``
    is human context that never contains key material.
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class AuthorizationEntry:
    """One authorized origin with its methods, exclusions and window."""

    origin: str
    methods: frozenset[str]
    exclusions: tuple[str, ...]
    not_before: datetime
    not_after: datetime

    def is_current(self, now: datetime) -> bool:
        return self.not_before <= now <= self.not_after


@dataclass(frozen=True)
class OperatorAuthorization:
    """A parsed, structurally valid operator authorization manifest."""

    engagement_id: str
    operator_id: str
    entries: tuple[AuthorizationEntry, ...]
    key_id: str
    manifest_digest: str
    signature_b64: str
    core_digest: str  # recomputed at parse time from the parsed content


def _refuse(reason: str, detail: str = "") -> AuthorizationRefusedError:
    return AuthorizationRefusedError(reason, detail)


def _parse_instant(value: Any, *, field: str) -> datetime:
    """Strict ISO-8601 UTC parse — naive timestamps are refused."""
    if not isinstance(value, str) or not value.strip():
        raise _refuse("authorization_window_required", field)
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise _refuse("authorization_window_malformed", f"{field}={text!r}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise _refuse("authorization_window_not_utc", f"{field}={text!r}")
    return parsed.astimezone(timezone.utc)


def _parse_methods(value: Any) -> frozenset[str]:
    if value in (None, ""):
        return frozenset()
    if not isinstance(value, (list, tuple)):
        raise _refuse("authorization_methods_malformed", repr(value)[:60])
    methods: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not _METHOD_RE.match(item):
            raise _refuse("authorization_methods_malformed", repr(item)[:60])
        if item not in _ALLOWED_METHODS:
            raise _refuse("authorization_method_unknown", item)
        methods.add(item)
    return frozenset(methods)


def _parse_exclusions(value: Any) -> tuple[str, ...]:
    if value in (None, ""):
        return ()
    if not isinstance(value, (list, tuple)) or len(value) > _MAX_EXCLUSIONS:
        raise _refuse("authorization_exclusions_malformed", repr(value)[:60])
    exclusions: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item.startswith("/") or len(item) > 2048:
            raise _refuse("authorization_exclusion_malformed", repr(item)[:60])
        if any(ch in item for ch in ("?", "#", "\\", "\x00")):
            raise _refuse("authorization_exclusion_malformed", repr(item)[:60])
        normalized = item.rstrip("/") or "/"
        if normalized in seen:
            continue
        seen.add(normalized)
        exclusions.append(normalized)
    return tuple(exclusions)


def _parse_origin(value: Any) -> str:
    """Structural origin validation; full URL semantics live at the bind."""
    from urllib.parse import urlsplit

    if not isinstance(value, str) or not value.strip():
        raise _refuse("authorization_origin_required", repr(value)[:60])
    text = value.strip()
    try:
        parsed = urlsplit(text)
    except ValueError as exc:
        raise _refuse("authorization_origin_malformed", text[:60]) from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise _refuse("authorization_origin_malformed", text[:60])
    if parsed.username is not None or parsed.password is not None:
        raise _refuse("authorization_origin_has_userinfo", text[:60])
    if parsed.query or parsed.fragment:
        raise _refuse("authorization_origin_has_query_or_fragment", text[:60])
    try:
        port = parsed.port
    except ValueError as exc:
        raise _refuse("authorization_origin_port_malformed", text[:60]) from exc
    if port is not None and not 1 <= port <= 65535:
        raise _refuse("authorization_origin_port_malformed", text[:60])
    if len(text) > 2048:
        raise _refuse("authorization_origin_too_long", "")
    return text


def authorization_core(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """The canonical core that is signed — everything but the attestation."""
    return {
        "schema": manifest.get("schema"),
        "engagement_id": manifest.get("engagement_id"),
        "operator_id": manifest.get("operator_id"),
        "entries": [
            {
                "origin": entry.get("origin"),
                "methods": list(entry.get("methods") or []),
                "exclusions": list(entry.get("exclusions") or []),
                "not_before": entry.get("not_before"),
                "not_after": entry.get("not_after"),
            }
            for entry in (manifest.get("entries") or [])
            if isinstance(entry, Mapping)
        ],
    }


def parse_operator_authorization(
    manifest: Mapping[str, Any],
) -> OperatorAuthorization:
    """Parse and structurally validate an operator authorization manifest.

    Fail-closed on every shape violation with a stable reason token. This
    does NOT verify the signature (see
    :func:`verify_operator_authorization`) and does not apply URL/path
    semantics (see ``engagement_scope.bind_operator_authorization``).
    """
    if not isinstance(manifest, Mapping):
        raise _refuse("authorization_manifest_malformed", type(manifest).__name__)
    if manifest.get("schema") != SCHEMA:
        raise _refuse("authorization_schema_mismatch", repr(manifest.get("schema"))[:60])
    # Unsigned fields must not ride along: every key outside the declared
    # schema is refused — the attestation covers the canonical core, and
    # anything the operator did not sign must never reach a consumer.
    for key in sorted(set(manifest) - _ALLOWED_TOP_LEVEL_KEYS):
        raise _refuse("authorization_unknown_field", str(key))
    engagement_id = manifest.get("engagement_id")
    operator_id = manifest.get("operator_id")
    if not isinstance(engagement_id, str) or not _ID_RE.match(engagement_id):
        raise _refuse("authorization_engagement_id_malformed", repr(engagement_id)[:60])
    if not isinstance(operator_id, str) or not _ID_RE.match(operator_id):
        raise _refuse("authorization_operator_id_malformed", repr(operator_id)[:60])
    raw_entries = manifest.get("entries")
    if not isinstance(raw_entries, (list, tuple)) or not raw_entries:
        raise _refuse("authorization_entries_required", "")
    if len(raw_entries) > _MAX_ENTRIES:
        raise _refuse("authorization_too_many_entries", str(len(raw_entries)))
    entries: list[AuthorizationEntry] = []
    for index, raw in enumerate(raw_entries):
        if not isinstance(raw, Mapping):
            raise _refuse("authorization_entry_malformed", f"index={index}")
        for key in sorted(set(raw) - _ALLOWED_ENTRY_KEYS):
            raise _refuse("authorization_unknown_field", f"entries[{index}].{key}")
        origin = _parse_origin(raw.get("origin"))
        methods = _parse_methods(raw.get("methods"))
        exclusions = _parse_exclusions(raw.get("exclusions"))
        not_before = _parse_instant(raw.get("not_before"), field="not_before")
        not_after = _parse_instant(raw.get("not_after"), field="not_after")
        if not_before >= not_after:
            raise _refuse("authorization_window_empty", f"index={index}")
        entries.append(AuthorizationEntry(
            origin=origin, methods=methods, exclusions=exclusions,
            not_before=not_before, not_after=not_after))
    attestation = manifest.get("attestation")
    if not isinstance(attestation, Mapping):
        raise _refuse("authorization_attestation_required", "")
    for key in sorted(set(attestation) - _ALLOWED_ATTESTATION_KEYS):
        raise _refuse("authorization_unknown_field", f"attestation.{key}")
    algorithm = attestation.get("algorithm")
    if algorithm != ATTESTATION_ALGORITHM:
        raise _refuse("authorization_algorithm_unsupported", repr(algorithm)[:60])
    key_id = attestation.get("key_id")
    if not isinstance(key_id, str) or not _ID_RE.match(key_id):
        raise _refuse("authorization_key_id_malformed", repr(key_id)[:60])
    declared_digest = attestation.get("manifest_digest")
    if not isinstance(declared_digest, str) or not _DIGEST_RE.match(declared_digest):
        raise _refuse("authorization_digest_malformed", repr(declared_digest)[:60])
    signature = attestation.get("signature")
    if not isinstance(signature, str) or not signature.strip():
        raise _refuse("authorization_signature_required", "")
    try:
        decoded_signature = base64.b64decode(signature, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise _refuse("authorization_signature_malformed", "") from exc
    if len(decoded_signature) != 64:
        raise _refuse("authorization_signature_malformed", "not 64 bytes")
    core_digest = canonical_digest(authorization_core(manifest))
    return OperatorAuthorization(
        engagement_id=engagement_id,
        operator_id=operator_id,
        entries=tuple(entries),
        key_id=key_id,
        manifest_digest=declared_digest,
        signature_b64=signature,
        core_digest=core_digest,
    )


def _ed25519() -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as exc:
        raise _refuse(
            "authorization_library_unavailable",
            "cryptography (Ed25519) is not importable") from exc
    return ed25519


def _ed25519_verify_errors() -> tuple[type[BaseException], ...]:
    """The exact exception types the verify boundary can raise (lazy import).

    binascii.Error (bad base64) is a ValueError subclass; wrong-length keys
    raise ValueError and wrong types TypeError; a failing signature check
    raises cryptography's InvalidSignature. Anything else — including the
    named refusal for an unavailable library — must PROPAGATE.
    """
    from cryptography.exceptions import InvalidSignature

    return (ValueError, TypeError, binascii.Error, InvalidSignature)


def verify_operator_authorization(
    authorization: OperatorAuthorization,
    *,
    public_key_b64: str,
    now: datetime | None = None,
) -> None:
    """Verify the manifest's authenticity and current validity.

    Refuses (fail-closed, stable tokens) when the declared digest does not
    match the parsed content, the signature does not verify under the
    EXPLICIT public key, or NO entry is currently inside its window. The
    per-entry window is ALSO measured later, at every transport decision —
    a stale context denies there.
    """
    if authorization.manifest_digest != authorization.core_digest:
        raise _refuse(
            "authorization_digest_mismatch",
            f"declared={authorization.manifest_digest[:16]} "
            f"parsed={authorization.core_digest[:16]}")
    if not isinstance(public_key_b64, str) or not public_key_b64.strip():
        raise _refuse("authorization_public_key_required", "")
    try:
        public_bytes = base64.b64decode(public_key_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise _refuse("authorization_public_key_malformed", "") from exc
    if len(public_bytes) != 32:
        raise _refuse("authorization_public_key_malformed", "not 32 bytes")
    try:
        signature = base64.b64decode(authorization.signature_b64, validate=True)
        public = _ed25519().Ed25519PublicKey.from_public_bytes(public_bytes)
        public.verify(signature, authorization.manifest_digest.encode("utf-8"))
    except _ed25519_verify_errors() as exc:
        raise _refuse("authorization_signature_invalid", str(exc)[:80]) from exc
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        raise _refuse("authorization_clock_naive", "")
    if not any(entry.is_current(moment) for entry in authorization.entries):
        windows = "; ".join(
            f"{entry.not_before.isoformat()}..{entry.not_after.isoformat()}"
            for entry in authorization.entries[:3]
        )
        raise _refuse(
            "authorization_not_currently_valid",
            f"now={moment.isoformat(timespec='seconds')}; windows={windows}")


def strict_authorization_required() -> bool:
    """True when the legacy bare-URL scope setter must refuse (strict mode)."""
    return str(os.environ.get(STRICT_ENV, "")).strip().lower() in {
        "1", "true", "yes", "on"}


def load_operator_authorization_from_env() -> tuple[
        OperatorAuthorization, str]:
    """Load the configured authorization + public key from the environment.

    ``MANIFEST_ENV`` holds a file path or an inline JSON document;
    ``PUBKEY_ENV`` the operator's Ed25519 public key (base64). A
    configured-but-malformed manifest or a missing key REFUSES — the
    caller (the worker's launch path) fails closed and aborts the
    engagement.
    """
    configured = os.environ.get(MANIFEST_ENV, "").strip()
    if not configured:
        raise _refuse("authorization_manifest_not_configured", MANIFEST_ENV)
    if configured.startswith("{"):
        document = configured
    else:
        try:
            with open(configured, encoding="utf-8") as manifest_file:
                document = manifest_file.read()
        except OSError as exc:
            raise _refuse(
                "authorization_manifest_unreadable", str(exc)[:80]) from exc
    try:
        manifest = json.loads(document)
    except json.JSONDecodeError as exc:
        raise _refuse(
            "authorization_manifest_not_json", str(exc)[:80]) from exc
    authorization = parse_operator_authorization(manifest)
    public_key_b64 = os.environ.get(PUBKEY_ENV, "").strip()
    if not public_key_b64:
        raise _refuse("authorization_public_key_not_configured", PUBKEY_ENV)
    return authorization, public_key_b64


__all__ = [
    "ATTESTATION_ALGORITHM",
    "AuthorizationEntry",
    "AuthorizationRefusedError",
    "MANIFEST_ENV",
    "OperatorAuthorization",
    "PUBKEY_ENV",
    "SCHEMA",
    "STRICT_ENV",
    "authorization_core",
    "load_operator_authorization_from_env",
    "parse_operator_authorization",
    "strict_authorization_required",
    "verify_operator_authorization",
]
