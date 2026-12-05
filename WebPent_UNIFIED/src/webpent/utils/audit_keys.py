"""Audit-key lifecycle for the ProofBundle authenticity tag (UM-DR-58, P0-1).

Before this module a bundle's HMAC was computed with exactly one of two
keys (an environment override or the settings key) and nothing named a
key, so a key could neither be rotated nor revoked: a bundle sealed
under yesterday's key and a bundle sealed under a stolen key were
indistinguishable, and verification re-signed with whatever key the
verifying process held.

A keyring (``WEBPENT_AUDIT_KEYRING``, a JSON document in the
environment — never a tracked file) gives each key an id, a status and
an optional validity window. Sealing always uses the ring's ACTIVE key
and writes its id into ``ProofBundle.authenticity_key_version``;
verification selects the key the BUNDLE names and refuses a revoked,
not-yet-valid, expired or unknown id. A configured but malformed ring
fails closed — it never degrades silently to the legacy keys.

Without a ring the legacy behavior is byte-for-byte unchanged.

Secrets never leave this module: ``AuditKey.secret`` is excluded from
``repr``, errors quote key ids only, and no function logs key material.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from webpent.utils.crypto import _compute_hmac

KEYRING_ENV = "WEBPENT_AUDIT_KEYRING"
LEGACY_ENV = "WEBPENT_AUDIT_SECRET_KEY"
#: the two key versions the legacy (ring-less) path writes
LEGACY_ENV_VERSION = "env_override_v1"
LEGACY_SETTINGS_VERSION = "settings_audit_key_v1"

STATUS_ACTIVE = "active"
STATUS_RETIRED = "retired"
STATUS_REVOKED = "revoked"
_STATUSES = (STATUS_ACTIVE, STATUS_RETIRED, STATUS_REVOKED)

#: trust labels of the key that made a bundle's authenticity tag
KEYRING = "keyring"
ENV_OVERRIDE = "env_override"
SETTINGS = "settings"
DEVELOPMENT_FALLBACK = "development_fallback"

#: ProofBundle.authenticity_key_version is capped at 32 characters
MAX_KEY_ID_LENGTH = 32
_KEY_ID_SHAPE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_MIN_SECRET_LENGTH = 32


class AuditKeyringError(ValueError):
    """The configured keyring cannot be honored — the caller must fail closed."""


def _parse_instant(value: Any, *, key_id: str, name: str) -> datetime | None:
    if value in (None, ""):
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise AuditKeyringError(
            f"key {key_id!r}: {name} is not an ISO-8601 instant") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class AuditKey:
    """One named HMAC key and its lifecycle state."""

    key_id: str
    secret: bytes = field(repr=False)
    status: str
    not_before: datetime | None = None
    not_after: datetime | None = None

    def usable(self, now: datetime) -> bool:
        """May this key verify a tag at ``now``? (revoked keys never do)."""
        if self.status == STATUS_REVOKED:
            return False
        if self.not_before and now < self.not_before:
            return False
        return not (self.not_after and now > self.not_after)


@dataclass(frozen=True)
class AuditKeyring:
    """An immutable set of named keys with exactly one active signing key."""

    keys: tuple[AuditKey, ...]
    active_id: str

    def find(self, key_id: str | None) -> AuditKey | None:
        if not key_id:
            return None
        return next((key for key in self.keys if key.key_id == key_id), None)

    def active(self) -> AuditKey | None:
        return self.find(self.active_id)


def parse_keyring(document: str) -> AuditKeyring:
    """Parse and validate a keyring document.

    Shape::

        {"active": "<key id>",
         "keys": [{"key_id": "audit-2026-12", "secret": "<>=32 chars>",
                   "status": "active|retired|revoked",
                   "not_before": "2026-12-01T00:00:00Z",   # optional
                   "not_after": "2027-06-01T00:00:00Z"}]}  # optional

    Every violation is named by key id — never by secret.
    """
    try:
        data = json.loads(document)
    except json.JSONDecodeError as exc:
        raise AuditKeyringError(f"keyring is not valid JSON: {exc.msg}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise AuditKeyringError(
            "keyring must be an object with an 'active' id and a 'keys' list")
    active_id = data.get("active")
    if not isinstance(active_id, str):
        raise AuditKeyringError("keyring 'active' must be a key id string")
    if not data["keys"]:
        raise AuditKeyringError("keyring holds no keys")

    keys: list[AuditKey] = []
    seen: set[str] = set()
    for index, entry in enumerate(data["keys"]):
        if not isinstance(entry, dict):
            raise AuditKeyringError(f"keyring entry {index} is not an object")
        key_id = entry.get("key_id")
        if not isinstance(key_id, str) or not _KEY_ID_SHAPE.match(key_id):
            raise AuditKeyringError(
                f"keyring entry {index}: 'key_id' must be 1-32 characters "
                f"of [A-Za-z0-9._-]")
        if key_id in seen:
            raise AuditKeyringError(f"duplicate key id {key_id!r}")
        seen.add(key_id)
        secret = entry.get("secret")
        if not isinstance(secret, str) or len(secret.encode("utf-8")) < _MIN_SECRET_LENGTH:
            raise AuditKeyringError(
                f"key {key_id!r}: 'secret' must be a string of at least "
                f"{_MIN_SECRET_LENGTH} characters")
        status = entry.get("status", STATUS_ACTIVE)
        if status not in _STATUSES:
            raise AuditKeyringError(
                f"key {key_id!r}: 'status' must be one of {', '.join(_STATUSES)}")
        not_before = _parse_instant(
            entry.get("not_before"), key_id=key_id, name="not_before")
        not_after = _parse_instant(
            entry.get("not_after"), key_id=key_id, name="not_after")
        if (not_before and not_after and not_after < not_before):
            raise AuditKeyringError(
                f"key {key_id!r}: 'not_after' precedes 'not_before'")
        keys.append(AuditKey(
            key_id=key_id, secret=secret.encode("utf-8"), status=str(status),
            not_before=not_before, not_after=not_after))

    actives = [key.key_id for key in keys if key.status == STATUS_ACTIVE]
    if actives != [active_id]:
        raise AuditKeyringError(
            "the ring must hold exactly one active key, and 'active' must name "
            f"it (active ids found: {', '.join(actives) or 'none'})")
    return AuditKeyring(keys=tuple(keys), active_id=active_id)


def load_keyring(env: Mapping[str, str] | None = None) -> AuditKeyring | None:
    """The configured keyring, or ``None`` when no ring is configured.

    Raises ``AuditKeyringError`` when the variable is set but cannot be
    honored — the caller must then fail closed (never fall through to the
    legacy keys: a broken rotation must be loud, not a silent downgrade).
    """
    source = os.environ if env is None else env
    document = source.get(KEYRING_ENV, "").strip()
    if not document:
        return None
    return parse_keyring(document)


def _tag(key: AuditKey, seal_digest: str) -> str:
    return f"hmac_sha256:{_compute_hmac(key.secret, seal_digest.encode('utf-8'))}"


def seal_tag(
    seal_digest: str,
    *,
    keyring: AuditKeyring,
    now: datetime | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Sign ``seal_digest`` with the ring's active key: (tag, algorithm, key id).

    The active key must itself be usable at ``now`` (an active key outside
    its own validity window signs nothing).
    """
    moment = now or datetime.now(timezone.utc)
    key = keyring.active()
    if key is None or not key.usable(moment):
        return None, None, None
    return _tag(key, seal_digest), "hmac_sha256_v1", key.key_id


def verify_tag(
    seal_digest: str,
    tag: str | None,
    key_version: str | None,
    *,
    keyring: AuditKeyring,
    now: datetime | None = None,
) -> bool:
    """Verify a tag with the key the BUNDLE names — never the active key."""
    if not tag or not key_version:
        return False
    key = keyring.find(key_version)
    if key is None or not key.usable(now or datetime.now(timezone.utc)):
        return False  # unknown, revoked, not yet valid or expired
    return hmac.compare_digest(_tag(key, seal_digest), tag)


def seal_key_source(env: Mapping[str, str] | None = None) -> str:
    """Which key the legacy path would sign with, as a trust label.

    ``development_fallback`` names a PUBLIC key: the hard-coded development
    fallback (``webpent.utils.crypto._get_audit_key``) or one of the
    settings layer's known insecure defaults / placeholders. A tag under a
    public key proves nothing to a third party, because anyone can compute
    it — whatever the key's length (a long public default is still public).
    """
    source = os.environ if env is None else env
    override = source.get(LEGACY_ENV, "")
    if override and len(override) >= _MIN_SECRET_LENGTH:
        return ENV_OVERRIDE
    from webpent.config.settings import get_settings  # noqa: PLC0415

    settings = get_settings()
    configured = str(settings.audit_secret_key or "")
    insecure = settings._INSECURE_JWT_DEFAULTS | settings._INSECURE_AUDIT_DEFAULTS
    if (len(configured.encode("utf-8")) >= _MIN_SECRET_LENGTH
            and configured not in insecure
            and not settings._looks_like_placeholder(configured)):
        return SETTINGS
    return DEVELOPMENT_FALLBACK


def trust_label(
    key_version: str | None,
    *,
    keyring: AuditKeyring | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """The trust label of the key named by a bundle's authenticity tag."""
    if keyring is not None:
        return KEYRING if keyring.find(key_version) else "unknown_key"
    if key_version == LEGACY_ENV_VERSION:
        return ENV_OVERRIDE
    if key_version == LEGACY_SETTINGS_VERSION:
        return seal_key_source(env)
    return "unknown_key"


def legacy_seal_tag(
    seal_digest: str,
    *,
    env_key: str | None,
    settings_key: Callable[[], bytes | None],
) -> tuple[str | None, str | None, str | None]:
    """The pre-ring selection, kept as the one implementation of the legacy path.

    Order: a strong enough environment override, else a strong enough
    settings key, else nothing (fail-closed).
    """
    if env_key and len(env_key) >= _MIN_SECRET_LENGTH:
        key, version = env_key.encode("utf-8"), LEGACY_ENV_VERSION
    else:
        candidate = settings_key()
        if not candidate or len(candidate) < _MIN_SECRET_LENGTH:
            return None, None, None  # fail-closed: weak/missing key
        key, version = candidate, LEGACY_SETTINGS_VERSION
    try:
        tag = f"hmac_sha256:{_compute_hmac(key, seal_digest.encode('utf-8'))}"
    except Exception:
        return None, None, None  # fail-closed on any HMAC error
    return tag, "hmac_sha256_v1", version


def canonical_digest(value: Any) -> str:
    """``sha256:<hex>`` of a value's canonical JSON (sorted keys, no spaces)."""
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), default=str,
        ensure_ascii=True).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


__all__ = [
    "AuditKey",
    "AuditKeyring",
    "AuditKeyringError",
    "DEVELOPMENT_FALLBACK",
    "ENV_OVERRIDE",
    "KEYRING",
    "KEYRING_ENV",
    "LEGACY_ENV",
    "LEGACY_ENV_VERSION",
    "LEGACY_SETTINGS_VERSION",
    "SETTINGS",
    "STATUS_ACTIVE",
    "STATUS_REVOKED",
    "STATUS_RETIRED",
    "canonical_digest",
    "load_keyring",
    "parse_keyring",
    "seal_key_source",
    "seal_tag",
    "trust_label",
    "verify_tag",
    "legacy_seal_tag",
]
