# src/webpent/shared/engagement_scope.py
"""webpent.shared.engagement_scope

V7 P0 FIX — Private-IP auth/crawl blocker.

Root cause this module fixes
-----------------------------
``shared/http.py``'s SSRF guard (httpx transports + Playwright route
guard) blocks ALL RFC1918/loopback/link-local hosts unconditionally —
including the operator's own engagement target when that target is a
private lab host (e.g. ``192.168.40.128`` DVWA). This is correct
behaviour for hosts discovered *mid-scan* (redirects, crawled links,
webhook URLs) but wrong for the engagement's own declared target: a
pentest engagement against a private lab or internal corporate host is
the framework's entire purpose, so the target itself can never be
"out of scope for being private."

This module is the single source of truth for "is this host the
engagement's own declared target". Nothing else may bypass the SSRF
blocklist:

  * Only the operator-declared target (``ScanRequest.url`` / CLI
    ``--url`` / ``state["target"].url``) is ever added to the
    allowlist — see :func:`set_engagement_target_hosts`.
  * Hosts discovered mid-scan (redirect targets, crawled links, DNS
    results, webhook URLs) are NEVER added here. They remain subject
    to the private-network blocklist in ``shared/http.py`` and to
    ``scope_enforcer`` for newly-discovered hosts. This is what keeps
    WebPent from becoming an open SSRF proxy.

Threading / concurrency notes
------------------------------
The allowlist is stored in a :class:`contextvars.ContextVar` so it is
scoped to the current thread/async-task tree, not to the whole
process. A Celery worker process handles one engagement per task
invocation; the entry points (``run_pentest_task``,
``resume_pentest_task``, the Typer CLI) set the allowlist immediately
before invoking the graph and clear it in a ``finally`` block, so a
worker process reused for a *different* engagement never inherits the
previous scan's target host.

``contextvars`` propagate to code called directly (including
``async``/``await`` chains within the same task) but do **not**
automatically propagate into a manually-created ``threading.Thread``.
Callers that spawn raw threads which need the allowlist (there is
exactly one such caller — the business-logic-fuzzer's concurrent
burst sender) must read :func:`get_engagement_target_hosts` in the
parent thread and pass the resulting value explicitly, or use
``contextvars.copy_context().run(...)`` to start the thread. See the
"Risks" note in the P0 fix write-up for the current status of that
call site.

For the same reason, ``shared/http.py``'s Playwright guard does not
rely on ambient context lookups inside the route-handler callback
(Playwright's Python sync API may dispatch callbacks off the calling
stack frame). Instead, :func:`get_engagement_target_hosts` is read
ONCE, in the calling thread, at ``install_playwright_ssrf_guard()``
time, and the resulting frozenset is captured directly in the handler
closures — a plain variable reference that works correctly regardless
of which thread/greenlet Playwright invokes the callback from.
"""

from __future__ import annotations

import contextvars
import ipaddress
import logging
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

from webpent.shared.operator_authorization import (
    AuthorizationRefusedError,
    OperatorAuthorization,
    strict_authorization_required,
    verify_operator_authorization,
)

logger = logging.getLogger(__name__)

_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
_COMPATIBLE_PROTOCOLS = {
    "http": frozenset({"http", "ws"}),
    "https": frozenset({"https", "wss"}),
    "ws": frozenset({"ws", "http"}),
    "wss": frozenset({"wss", "https"}),
}

_AMBIGUOUS_PATH_TOKENS = ("%2f", "%2e", "%5c")


def _path_is_ambiguous(path: str) -> bool:
    """Reject paths whose interpretation can change after URL decoding."""
    candidate = path or "/"
    # Bound repeated decoding so excessively nested encodings fail closed.
    for _ in range(8):
        lowered = candidate.lower()
        if "\\" in candidate or any(
            token in lowered for token in _AMBIGUOUS_PATH_TOKENS
        ):
            return True
        if any(segment in {".", ".."} for segment in candidate.split("/")):
            return True
        decoded = unquote(candidate)
        if decoded == candidate:
            return False
        candidate = decoded
    return True


# ===========================================================================
# UM-DR-34 Phase 3 — one atomic engagement context
# ===========================================================================
# The historic implementation stored target hosts and origin policies in
# TWO independent ContextVars, returned only the target-host token, and
# the cleanup path RESET target hosts but FORCED origin policies to empty
# instead of restoring the previous value — so a nested engagement
# destroyed the outer engagement's policy.  Missing policies also failed
# OPEN (``not policies or any(...)`` authorized an active campaign with
# no valid policy).
#
# The contract now:
#
# * ONE immutable :class:`EngagementContext` stored in ONE ContextVar;
# * compatibility getters derive the old views (target hosts, origin
#   policies) from it;
# * :class:`EngagementToken` restores the EXACT previous context —
#   correct for nested engagements and exception paths;
# * egress is separated into ``ENGAGEMENT`` (a valid canonical scope
#   policy is REQUIRED — missing/corrupt policy denies, never allows)
#   and ``CONTROL_PLANE`` (explicit, narrow, first-party destinations
#   only).  An implicit empty policy represents NEITHER context.


@dataclass(frozen=True)
class EngagementContext:
    """Immutable snapshot of the current engagement/egress context."""

    egress_mode: str = "NONE"  # "NONE" | "ENGAGEMENT" | "CONTROL_PLANE"
    target_hosts: frozenset[str] = frozenset()
    origin_policies: tuple["OriginPolicy", ...] = ()
    scope_fingerprint: str = ""
    authorization_context_id: str = ""
    control_plane_destinations: tuple[tuple[str, str, int], ...] = ()
    invalid_reason: str = ""

    @property
    def is_engagement(self) -> bool:
        return self.egress_mode == "ENGAGEMENT"

    @property
    def is_valid_engagement(self) -> bool:
        """An ENGAGEMENT context is valid only with at least one policy."""
        return self.egress_mode != "ENGAGEMENT" or (
            bool(self.origin_policies) and not self.invalid_reason
        )


@dataclass(frozen=True)
class EngagementToken:
    """Structured restore token for the engagement context (UM-DR-34 §3.2).

    Restores the EXACT previous context — unlike a bare ``ContextVar``
    token, this is valid regardless of how many context variables the
    context spans, and ``None`` (no previous context) is representable.

    UM-DR-44 §7: carries ``registry_key`` — the key its engagement was
    REGISTERED under in the process-wide active-engagement registry.
    Teardown unregisters with THIS key, never the previous context's
    key (the two coincide only when both derive to "default"; real
    authority contexts carry scope_fingerprint keys, where unregistering
    with the previous context's key would leak the registration
    forever).
    """

    previous: EngagementContext | None
    registry_key: str = "default"


_ENGAGEMENT_CONTEXT: contextvars.ContextVar[
    EngagementContext | None
] = contextvars.ContextVar("webpent_engagement_context", default=None)

_EMPTY_CONTEXT = EngagementContext()

# UM-DR-44 B6(a): process-wide registry of ACTIVE engagements.  A
# threading.Thread starts with an EMPTY contextvars context — it does
# NOT inherit _ENGAGEMENT_CONTEXT.  During an active campaign such a
# thread saw mode NONE and the NONE branch allowed everything
# (fail-open).  This counter (guarded by the same lock the setters
# use) records whether ANY engagement is active in this process, so
# the NONE-mode decision can distinguish "no campaign anywhere"
# (legacy allowed posture) from "campaign active but this thread lost
# the context" (must DENY — the context was lost, not absent).
_ACTIVE_ENGAGEMENTS: dict[str, int] = {}
_ENGAGEMENT_LOCK = threading.RLock()


def _registry_key_of(context: EngagementContext) -> str:
    """The registry key an engagement context registers under."""
    return context.scope_fingerprint or context.authorization_context_id or "default"


def _register_active_engagement(context: EngagementContext) -> None:
    key = _registry_key_of(context)
    with _ENGAGEMENT_LOCK:
        _ACTIVE_ENGAGEMENTS[key] = _ACTIVE_ENGAGEMENTS.get(key, 0) + 1


def _unregister_active_engagement(context: EngagementContext) -> None:
    _unregister_registry_key(_registry_key_of(context))


def _unregister_registry_key(key: str) -> None:
    """UM-DR-44 §7: unregister by the EXACT key registered under."""
    with _ENGAGEMENT_LOCK:
        count = _ACTIVE_ENGAGEMENTS.get(key, 0) - 1
        if count <= 0:
            _ACTIVE_ENGAGEMENTS.pop(key, None)
        else:
            _ACTIVE_ENGAGEMENTS[key] = count


def _any_engagement_active() -> bool:
    with _ENGAGEMENT_LOCK:
        return bool(_ACTIVE_ENGAGEMENTS)


def _current_context() -> EngagementContext:
    return _ENGAGEMENT_CONTEXT.get() or _EMPTY_CONTEXT


_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def _is_strictly_valid_host(host: str) -> bool:
    """Strict host validation for control-plane destinations.

    IP literals pass via ``ipaddress``; DNS names must be dot-joined
    valid labels (the idna codec is lenient with ASCII junk like
    ``"bad host!!"`` — that must never become a routable destination).
    """
    import ipaddress as _ipa

    try:
        _ipa.ip_address(host)
        return True
    except ValueError:
        pass
    labels = host.split(".")
    return len(labels) >= 2 and all(_LABEL_RE.match(label) for label in labels)


@dataclass(frozen=True)
class OriginPolicy:
    """Exact transport policy for one declared engagement origin.

    Host matching is exact (never a suffix/subdomain match). Ports use the
    scheme's effective default when omitted, and paths use a segment-boundary
    prefix so ``/app`` does not accidentally allow ``/app2``. Empty methods
    means all methods; protocols defaults to the HTTP/WebSocket pair that
    shares the same TLS posture.
    """

    scheme: str
    hostname: str
    effective_port: int
    path_prefix: str = "/"
    methods: frozenset[str] = field(default_factory=frozenset)
    protocols: frozenset[str] = field(default_factory=frozenset)
    #: UM-DR-58 P0-2 (the operator authorization): path prefixes that are
    #: ALWAYS denied (operator-declared exclusions) and the entry's
    #: validity window, measured at DECISION time — a stale context
    #: denies. Both stay empty for every legacy origin policy, so the
    #: legacy decision path is unchanged.
    exclusions: tuple[str, ...] = ()
    valid_from: datetime | None = None
    valid_until: datetime | None = None

    @classmethod
    def from_url(
        cls,
        value: str,
        *,
        methods: frozenset[str] | set[str] | None = None,
        protocols: frozenset[str] | set[str] | None = None,
        exclusions: tuple[str, ...] | list[str] | None = None,
        valid_from: datetime | None = None,
        valid_until: datetime | None = None,
    ) -> OriginPolicy:
        parsed = urlsplit(str(value).strip())
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        if (
            scheme not in _DEFAULT_PORTS
            or not hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError(
                "OriginPolicy requires an http(s)/ws(s) URL with a host and no userinfo"
            )
        hostname = _normalize_hostname(hostname)
        if not hostname:
            raise ValueError("OriginPolicy hostname is invalid")

        port = parsed.port
        if port is None:
            port = _DEFAULT_PORTS[scheme]

        if not 1 <= port <= 65535:
            raise ValueError("OriginPolicy port must be between 1 and 65535")
        path = parsed.path or "/"
        if _path_is_ambiguous(path):
            raise ValueError("OriginPolicy path is ambiguous")
        if not path.startswith("/"):
            path = f"/{path}"
        path = path.rstrip("/") or "/"
        normalized_methods = frozenset(str(item).upper() for item in (methods or ()))
        normalized_protocols = frozenset(
            str(item).lower() for item in (protocols or _COMPATIBLE_PROTOCOLS[scheme])
        )
        # UM-DR-58 P0-2: operator exclusions — absolute, unambiguous path
        # prefixes, segment-boundary matched (an exclusion of "/admin"
        # never denies "/administrator").
        normalized_exclusions: list[str] = []
        for item in (exclusions or ()):
            text_item = str(item)
            if not text_item.startswith("/"):
                raise ValueError("OriginPolicy exclusions must be absolute paths")
            if _path_is_ambiguous(text_item):
                raise ValueError("OriginPolicy exclusion is ambiguous")
            trimmed = text_item.rstrip("/") or "/"
            if trimmed not in normalized_exclusions:
                normalized_exclusions.append(trimmed)
        if (valid_from is not None and valid_until is not None
                and valid_from >= valid_until):
            raise ValueError("OriginPolicy window is empty")
        return cls(
            scheme=scheme,
            hostname=hostname,
            effective_port=port,
            path_prefix=path,
            methods=normalized_methods,
            protocols=normalized_protocols,
            exclusions=tuple(normalized_exclusions),
            valid_from=valid_from,
            valid_until=valid_until,
        )

    def allows(self, value: str, *, method: str | None = None) -> bool:
        """Return whether a URL belongs to this exact origin policy."""
        try:
            parsed = urlsplit(str(value).strip())
            scheme = parsed.scheme.lower()
            if parsed.username is not None or parsed.password is not None:
                return False
            hostname = _normalize_hostname(parsed.hostname or "")
            port = parsed.port
            if port is None:
                port = _DEFAULT_PORTS.get(scheme)
            if not hostname or port is None:
                return False
            if scheme not in self.protocols:
                return False
            if hostname != self.hostname or port != self.effective_port:
                return False
            path = parsed.path or "/"
            if _path_is_ambiguous(path):
                return False
            if self.path_prefix != "/" and not (
                path == self.path_prefix or path.startswith(f"{self.path_prefix}/")
            ):
                return False
            # UM-DR-58 P0-2: the operator's exclusions deny at a segment
            # boundary ("/admin" never denies "/administrator"; "/" —
            # the root exclusion — denies the whole origin), and the
            # entry's window is measured NOW — a stale context denies.
            if any(
                excluded == "/"
                or path == excluded
                or path.startswith(f"{excluded}/")
                for excluded in self.exclusions
            ):
                return False
            moment = datetime.now(timezone.utc)
            if self.valid_from is not None and moment < self.valid_from:
                return False
            if self.valid_until is not None and moment > self.valid_until:
                return False
            return not self.methods or (method or "GET").upper() in self.methods
        except (TypeError, ValueError):
            return False


_ENGAGEMENT_TARGET_HOSTS: contextvars.ContextVar[frozenset[str]] = contextvars.ContextVar(
    "webpent_engagement_target_hosts", default=frozenset()
)
_ENGAGEMENT_ORIGIN_POLICIES: contextvars.ContextVar[tuple[OriginPolicy, ...]] = (
    contextvars.ContextVar("webpent_engagement_origin_policies", default=())
)


def _sync_compat_vars(context: EngagementContext) -> None:
    """Mirror the atomic context into the legacy compatibility ContextVars.

    The legacy variables remain readable for callers that still import
    the old getters directly; they are ALWAYS derived from the atomic
    context, never set independently.
    """
    _ENGAGEMENT_TARGET_HOSTS.set(context.target_hosts)
    _ENGAGEMENT_ORIGIN_POLICIES.set(context.origin_policies)


def normalize_scope_host(value: str | None) -> str | None:
    """Return the exact normalized host from a URL, host, or IP literal."""
    return _extract_host(value or "")


def _normalize_hostname(value: str) -> str | None:
    """Canonicalize DNS/IDNA names and IP literals for exact comparisons."""
    cleaned = str(value or "").strip().strip("[]").rstrip(".")
    if not cleaned:
        return None
    # ``localhost`` is the hostname browsers commonly use for a local
    # frontend while the operator may declare the same companion origin as
    # ``127.0.0.1``.  Canonicalise this one loopback alias for exact
    # engagement-scope comparisons only; it does not add any host to the
    # allowlist and therefore cannot broaden an unscoped request.
    if cleaned.lower() == "localhost":
        return "127.0.0.1"
    try:
        return ipaddress.ip_address(cleaned).compressed.lower()
    except ValueError:
        try:
            return cleaned.encode("idna").decode("ascii").lower().rstrip(".")
        except (UnicodeError, ValueError):
            return None


def _extract_host(value: str) -> str | None:
    """Extract a canonical hostname from a URL or bare host/IP string."""
    if not value:
        return None
    value = value.strip()
    if not value:
        return None
    # urlsplit needs a scheme (or "//") to recognise a netloc, so bare
    # hosts/IPs ("192.168.40.128") need the "//" prefix; full URLs
    # ("http://192.168.40.128/dvwa") already parse correctly.
    parsed = urlsplit(value if "://" in value else f"//{value}")
    host = parsed.hostname
    if not host:
        return None
    return _normalize_hostname(host)


def normalize_declared_origins(
    values: list[str] | tuple[str, ...] | None,
    *,
    max_items: int = 8,
) -> list[str]:
    """Validate and normalize operator-declared companion HTTP origins.

    Origins are explicit scope input, never discovered data.  Credentials,
    query strings, fragments, non-HTTP schemes, malformed ports, and more
    than ``max_items`` values are rejected fail-closed.
    """
    raw_values = list(values or [])
    if len(raw_values) > max_items:
        raise ValueError(f"at most {max_items} additional target origins are allowed")
    normalized: list[str] = []
    seen: set[str] = set()
    for raw_value in raw_values:
        value = str(raw_value).strip()
        if not value:
            raise ValueError("additional target origins must not be blank")
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("additional target origins must be absolute HTTP(S) URLs")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("additional target origins cannot contain credentials")
        if parsed.query or parsed.fragment:
            raise ValueError("additional target origins cannot contain query or fragment")
        try:
            _ = parsed.port
            canonical = value.rstrip("/") or value
            OriginPolicy.from_url(canonical)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid additional target origin: {value!r}") from exc
        if canonical not in seen:
            seen.add(canonical)
            normalized.append(canonical)
    return normalized


_LINK_LOCAL_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    # Cloud-metadata / link-local — NEVER a legitimate pentest target.
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
)


def _host_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return the parsed IP if ``host`` is a literal address, else None."""
    cleaned = host.strip("[]").lower()
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def admission_target_check(url: str, *, allow_private_target: bool = False) -> None:
    """F-06 (0.33.0): server-side admission gate for engagement targets.

    Contract (mirrors ``shared/target_spec.py``: ``allow_private_target``
    defaults to False and requires explicit operator confirmation):

    - Link-local (169.254.0.0/16, fe80::/10 — cloud metadata) is refused
      UNCONDITIONALLY. No confirmation flag can admit it.
    - Other private/loopback/ULA address literals are refused unless
      ``allow_private_target=True`` (the operator-confirmed lab case).
    - Hostnames are NOT resolved here on purpose: the SSRF pinning
      transport keeps enforcing the blocklist at connection time, so
      admission stays cheap and cannot be TOCTOU'd via DNS TTLs.

    Raises ``ValueError`` with a stable reason token on refusal.
    """
    if not url or not str(url).strip():
        raise ValueError("admission_target_url_required")
    try:
        host = (urlsplit(str(url)).hostname or "").strip().lower()
    except ValueError as exc:
        raise ValueError("admission_target_malformed_url") from exc
    if not host:
        raise ValueError("admission_target_host_required")
    ip = _host_ip_literal(host)
    if ip is None:
        return  # hostname — connection-time SSRF guard remains authoritative
    if any(ip in network for network in _LINK_LOCAL_NETWORKS):
        raise ValueError("admission_target_link_local_forbidden")
    if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast:
        if not allow_private_target:
            raise ValueError("admission_target_private_requires_confirmation")


def set_engagement_target_hosts(*urls_or_hosts: str | None) -> EngagementToken:
    """Declare the engagement context for the CURRENT campaign (atomic).

    Call this ONCE per engagement, immediately before invoking the graph,
    with the operator-declared target URL(s) only.  Full URLs
    (``http://192.168.40.128/dvwa``) produce exact ``OriginPolicy``
    entries (scheme + host + effective port + optional path prefix).

    UM-DR-34 §3.3: a BARE host (no scheme) no longer authorizes every
    port on that host implicitly — it is normalized to the two default
    HTTP(S) origins (``http://host:80`` and ``https://host:443``), and
    any non-default port must be declared with a full URL.

    Fail-closed (UM-DR-34 §3.1): when any input looks like a URL but
    produces NO valid policy, the context is marked INVALID — an active
    engagement with a missing/corrupt policy denies every request
    instead of failing open.

    Returns a structured :class:`EngagementToken`; restore the previous
    context (correct for nested engagements) via
    :func:`clear_engagement_target_hosts` in a ``finally`` block.
    """
    if strict_authorization_required():
        # UM-DR-58 P0-2 strict mode: a bare URL is no longer an authority.
        # Bind a VERIFIED operator authorization instead
        # (bind_operator_authorization) — fail-closed at the ONE setter
        # every launch path already calls.
        raise ValueError(
            "engagement_strict_authorization_required: "
            "WEBPENT_AUTHORIZATION_REQUIRED is set — bind the operator "
            "authorization (WEBPENT_AUTHORIZATION_MANIFEST + "
            "WEBPENT_AUTHORIZATION_PUBKEY_B64) instead of declaring a bare URL"
        )
    hosts: set[str] = set()
    policies: list[OriginPolicy] = []
    saw_url_input = False
    invalid_reason = ""
    for item in urls_or_hosts:
        if not item:
            continue
        host = _extract_host(item)
        if not host:
            continue
        # F-06 (0.33.0) defence in depth: link-local (cloud metadata)
        # can never be declared an engagement target, no matter which
        # caller reaches this function. Private lab targets stay
        # allowed here — the confirmation gate lives at API admission
        # (:func:`admission_target_check`).
        ip = _host_ip_literal(host)
        if ip is not None and any(ip in network for network in _LINK_LOCAL_NETWORKS):
            raise ValueError(
                f"engagement_target_link_local_forbidden:{host}"
            )
        hosts.add(host)
        text = str(item)
        if "://" not in text:
            # Bare host: bind to the default HTTP(S) origins ONLY — a
            # hostname-only declaration must never authorize every port.
            for scheme in ("http", "https"):
                try:
                    policies.append(OriginPolicy.from_url(f"{scheme}://{host}/"))
                except ValueError:  # pragma: no cover — host already validated
                    invalid_reason = invalid_reason or f"bare_host_policy_failed:{host}"
            continue
        saw_url_input = True
        try:
            policies.append(OriginPolicy.from_url(text))
        except ValueError:
            logger.warning("Ignoring malformed engagement origin: %r", item)
    if saw_url_input and not policies:
        # An active engagement declared URL-like targets but NONE of
        # them compiled: the context is invalid and must deny, not
        # silently fail open (UM-DR-34 §3.1).
        invalid_reason = invalid_reason or "engagement_policy_missing"
    if not hosts and not policies and not invalid_reason:
        invalid_reason = "engagement_targets_required"
    context = EngagementContext(
        egress_mode="ENGAGEMENT",
        target_hosts=frozenset(hosts),
        origin_policies=tuple(policies),
        invalid_reason=invalid_reason,
    )
    previous = _ENGAGEMENT_CONTEXT.get()
    _ENGAGEMENT_CONTEXT.set(context)
    _sync_compat_vars(context)
    # UM-DR-44 B6(a): record the active engagement process-wide so a
    # context-less thread (threads do not inherit contextvars) is
    # DENIED instead of silently falling back to the NONE posture.
    # UM-DR-44 §7: the token carries the registry key this context was
    # registered under, so teardown unregisters exactly this entry.
    _register_active_engagement(context)
    logger.info(
        "Engagement context set: hosts=%s; origin policies=%s; invalid=%s",
        sorted(hosts),
        len(policies),
        bool(invalid_reason),
    )
    return EngagementToken(
        previous=previous, registry_key=_registry_key_of(context))


def set_control_plane_egress(
    destinations: list[tuple[str, str, int]] | tuple[tuple[str, str, int], ...],
) -> EngagementToken:
    """Declare an explicit, narrow CONTROL-PLANE egress context (§3.1).

    First-party infrastructure only (LLM providers, Redis, OAST,
    local collectors).  Each destination is an exact
    ``(scheme, host, port)`` triple; the context can never inherit
    campaign target permissions and can never widen into a generic
    bypass for target-scope enforcement.
    """
    normalized: list[tuple[str, str, int]] = []
    for scheme, host, port in destinations:
        normalized_host = _normalize_hostname(str(host))
        if not normalized_host or not _is_strictly_valid_host(normalized_host):
            raise ValueError(f"control_plane_destination_host_invalid:{host}")
        try:
            bounded_port = int(port)
        except (TypeError, ValueError) as exc:
            raise ValueError("control_plane_destination_port_invalid") from exc
        if not 1 <= bounded_port <= 65535:
            raise ValueError("control_plane_destination_port_out_of_range")
        normalized.append((str(scheme).lower(), normalized_host, bounded_port))
    context = EngagementContext(
        egress_mode="CONTROL_PLANE",
        control_plane_destinations=tuple(normalized),
    )
    previous = _ENGAGEMENT_CONTEXT.get()
    _ENGAGEMENT_CONTEXT.set(context)
    _sync_compat_vars(context)
    # UM-DR-44 §7: registry_key for exact teardown (control-plane
    # contexts do not register in the campaign registry — the default
    # key keeps the token's teardown contract uniform and harmless).
    return EngagementToken(
        previous=previous, registry_key=_registry_key_of(context))


def clear_engagement_target_hosts(token: EngagementToken | contextvars.Token | None = None) -> None:
    """Restore the previous engagement context (nested-correct, §3.2).

    Always call this in a ``finally`` block after the engagement
    finishes (success, failure, or exception) so a worker process — or
    the CLI process, in a long-running shell session — never carries one
    engagement's context into the next.

    A structured :class:`EngagementToken` restores the EXACT previous
    context (including the outer engagement's policies for nested
    runs).  A legacy ``contextvars.Token`` (from older callers) resets
    the target-host variable only.  With no token, the context is
    forced back to empty — fail-closed.
    """
    try:
        if isinstance(token, EngagementToken):
            # UM-DR-44 §7: unregister with the key THIS token's
            # engagement was registered under (carried on the token) —
            # never the previous context's key (identical only by the
            # historic "default" coincidence; authority contexts carry
            # scope_fingerprint keys where the mismatch leaked forever).
            _unregister_registry_key(token.registry_key)
            _ENGAGEMENT_CONTEXT.set(token.previous)
            _sync_compat_vars(token.previous or _EMPTY_CONTEXT)
            return
        if isinstance(token, contextvars.Token):
            # Legacy single-variable token: restore what it can, then
            # re-derive the compat vars from whatever remains.
            _ENGAGEMENT_TARGET_HOSTS.reset(token)
            _ENGAGEMENT_ORIGIN_POLICIES.set(())
            remaining = _current_context()
            _ENGAGEMENT_CONTEXT.set(remaining if remaining.egress_mode != "ENGAGEMENT" else _EMPTY_CONTEXT)
            return
    except (ValueError, LookupError):
        logger.debug(
            "clear_engagement_target_hosts: token restore failed — forcing context to empty.",
            exc_info=True,
        )
    try:
        _ENGAGEMENT_CONTEXT.set(None)
        _ENGAGEMENT_TARGET_HOSTS.set(frozenset())
        _ENGAGEMENT_ORIGIN_POLICIES.set(())
        # UM-DR-44 §7: a force teardown is a FORCE TEARDOWN — no
        # engagement survives it.  The registry previously kept every
        # entry alive (only the structured-token path unregistered), so
        # _any_engagement_active() stayed True forever after any
        # force-clear: is_engagement_origin_allowed then took the B6
        # "context was LOST" branch and DENIED every later request in
        # the process — fail-closed masquerading as security, and the
        # root cause of the full-suite cross-test pollution.
        with _ENGAGEMENT_LOCK:
            _ACTIVE_ENGAGEMENTS.clear()
    except (ValueError, LookupError):  # pragma: no cover
        logger.warning(
            "clear_engagement_target_hosts: failed to clear context.",
            exc_info=True,
        )


class EngagementThread(threading.Thread):
    """UM-DR-44 B6(a): a Thread that propagates the engagement context.

    ``threading.Thread`` starts with an EMPTY ``contextvars`` context —
    the campaign's ``_ENGAGEMENT_CONTEXT`` is NOT inherited, so work
    spawned by a campaign node silently ran under the legacy NONE
    posture (fail-open).  This wrapper runs the target inside a copy of
    the SPAWNING context (``contextvars.copy_context()``), exactly like
    ``asyncio`` tasks, so the child thread enforces the same engagement
    boundaries as the campaign that spawned it.

    Any new raw ``threading.Thread`` inside ``src/webpent/`` that makes
    network or scope decisions must use this class instead (CI greps
    for bare ``threading.Thread(`` constructors).
    """

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)
        self._engagement_context = contextvars.copy_context()
        self._engagement_target = self._target  # type: ignore[attr-defined]
        self._engagement_args = self._args  # type: ignore[attr-defined]
        self._engagement_kwargs = self._kwargs  # type: ignore[attr-defined]

    def run(self) -> None:
        target = self._engagement_target
        if target is None:
            return
        self._engagement_context.run(
            target, *self._engagement_args, **self._engagement_kwargs
        )


def get_engagement_origin_policies() -> tuple[OriginPolicy, ...]:
    """Return the current engagement's exact origin policies."""
    return _current_context().origin_policies


def get_engagement_context() -> EngagementContext:
    """Return the current atomic engagement/egress context (UM-DR-34 §3.1)."""
    return _current_context()


def is_engagement_origin_allowed(value: str, *, method: str | None = None) -> bool:
    """Canonical request-level origin decision for the current context.

    UM-DR-34 §3.1 — the historic ``not policies or any(...)`` fail-OPEN
    is gone.  The decision is now made per egress mode:

    * ``ENGAGEMENT`` — a VALID policy set is REQUIRED.  A missing,
      corrupt or empty policy denies every request (fail-closed).  When
      policies exist, the request must match one of them exactly
      (scheme, host, effective port, path prefix, method).
    * ``CONTROL_PLANE`` — the request must match one of the explicitly
      declared first-party destinations; campaign target permissions
      are never inherited.
    * ``NONE`` (no engagement declared — plain library/tool use before
      any campaign starts) — legacy blocklist-only posture: allowed.
      This is NOT an active campaign; the SSRF blocklist and the
      transports' own checks still apply.
    """
    context = _current_context()
    if context.egress_mode == "ENGAGEMENT":
        if not context.is_valid_engagement:
            logger.warning(
                "Engagement context invalid (%s) — denying request to %s.",
                context.invalid_reason or "no_valid_policy",
                value,
            )
            return False
        return any(policy.allows(value, method=method) for policy in context.origin_policies)
    if context.egress_mode == "CONTROL_PLANE":
        return _control_plane_allows(context, value)
    # No engagement context IN THIS CONTEXTVAR.  UM-DR-44 B6(a): if an
    # engagement is active ANYWHERE in this process, this caller lost
    # the campaign context (a raw Thread does not inherit contextvars)
    # — the context was LOST, not absent, and lost context must deny.
    if _any_engagement_active():
        logger.warning(
            "Engagement active in this process but the calling context "
            "(likely an unpropagated Thread) has no engagement context "
            "— DENYING request to %s. Use EngagementThread (or "
            "contextvars.copy_context) to propagate the campaign.",
            value,
        )
        return False
    # No engagement anywhere: legacy non-campaign use (blocklist still
    # enforced by the transports).
    return True


def _control_plane_allows(context: EngagementContext, value: str) -> bool:
    try:
        parsed = urlsplit(str(value).strip())
        scheme = parsed.scheme.lower()
        host = _normalize_hostname(parsed.hostname or "")
        try:
            port = parsed.port
        except ValueError:
            return False
        if port is None:
            port = _DEFAULT_PORTS.get(scheme)
    except (TypeError, ValueError):
        return False
    if not host or port is None:
        return False
    for dest_scheme, dest_host, dest_port in context.control_plane_destinations:
        if host != dest_host or port != dest_port:
            continue
        if scheme in _COMPATIBLE_PROTOCOLS.get(dest_scheme, frozenset()):
            return True
    return False


def get_engagement_target_hosts() -> frozenset[str]:
    """Return the current engagement's declared target host(s), if any."""
    return _current_context().target_hosts


def is_engagement_target_host(host: str | None) -> bool:
    """Return True only if ``host`` is the current engagement's own declared target.

    COMPATIBILITY VIEW (UM-DR-34 §3.3): this is a host-level VIEW of the
    atomic engagement context.  It does NOT by itself grant network
    permission — the transports require the full origin decision
    (:func:`is_engagement_origin_allowed`, which checks scheme, host,
    effective port, path prefix and method) BEFORE the private-network
    exemption applies.  A bare-host declaration is bound to the default
    HTTP(S) ports only (see :func:`set_engagement_target_hosts`).

    No wildcard or subdomain matching — a host discovered mid-scan that
    merely shares a domain with the target is NOT automatically allowed.

    Fail-closed: any error normalising ``host`` returns ``False``.
    """
    if not host:
        return False
    try:
        cleaned = _normalize_hostname(host)
    except Exception:
        return False
    return bool(cleaned and cleaned in _current_context().target_hosts)


# ===========================================================================
# UM-DR-58 P0-2 — the operator authorization binding (scope-to-transport)
# ===========================================================================

def _origin_hint(value: str) -> str:
    """A query-free, credential-free hint about a refused URL (logging only)."""
    try:
        parsed = urlsplit(str(value).strip())
        return f"{parsed.scheme}://{parsed.hostname}{parsed.path[:60]}"
    except (TypeError, ValueError):
        return "<malformed>"


def bind_operator_authorization(
    authorization: OperatorAuthorization,
    *,
    public_key_b64: str,
    now: datetime | None = None,
) -> EngagementToken:
    """Bind a VERIFIED operator authorization as the engagement context.

    UM-DR-58 P0-2: the manifest is verified FIRST
    (:func:`operator_authorization.verify_operator_authorization` — the
    canonical digest, the Ed25519 signature under the EXPLICIT public key
    and that at least one entry is currently valid), and only then does
    the authorization become the engagement:

    * every entry becomes an exact :class:`OriginPolicy` carrying its
      methods, its exclusions and its window (measured again at every
      transport decision — a stale context denies);
    * ``scope_fingerprint`` is the manifest's canonical core digest and
      ``authorization_context_id`` its engagement id — the two fields
      ``EngagementContext`` has carried empty since UM-DR-34;
    * the manifest IS the authority: companion origins and extra hosts
      are NOT unioned in from the launch call (they belong in the
      manifest, where the operator signed them).

    Refuses with :class:`AuthorizationRefusedError` (fail-closed) on any
    verification failure; the caller aborts the engagement. Restore with
    :func:`clear_engagement_target_hosts` in a ``finally`` block, exactly
    like the legacy setter.
    """
    verify_operator_authorization(
        authorization, public_key_b64=public_key_b64, now=now)
    hosts: set[str] = set()
    policies: list[OriginPolicy] = []
    for entry in authorization.entries:
        host = _extract_host(entry.origin)
        if not host:
            raise AuthorizationRefusedError(
                "authorization_origin_host_required", entry.origin[:60])
        # F-06 defence in depth — identical to the legacy setter.
        ip = _host_ip_literal(host)
        if ip is not None and any(ip in network for network in _LINK_LOCAL_NETWORKS):
            raise AuthorizationRefusedError(
                "engagement_target_link_local_forbidden", host)
        policies.append(OriginPolicy.from_url(
            entry.origin,
            methods=entry.methods,
            exclusions=entry.exclusions,
            valid_from=entry.not_before,
            valid_until=entry.not_after,
        ))
        hosts.add(host)
    context = EngagementContext(
        egress_mode="ENGAGEMENT",
        target_hosts=frozenset(hosts),
        origin_policies=tuple(policies),
        scope_fingerprint=authorization.core_digest,
        authorization_context_id=authorization.engagement_id,
        invalid_reason="",
    )
    previous = _ENGAGEMENT_CONTEXT.get()
    _ENGAGEMENT_CONTEXT.set(context)
    _sync_compat_vars(context)
    _register_active_engagement(context)
    logger.info(
        "Operator authorization bound: engagement=%s operator=%s "
        "entries=%s key_id=%s fingerprint=%s",
        authorization.engagement_id,
        authorization.operator_id,
        len(policies),
        authorization.key_id,
        authorization.core_digest[:16],
    )
    return EngagementToken(
        previous=previous, registry_key=_registry_key_of(context))


def assert_scope_origin(value: str, *, method: str | None = None) -> None:
    """Subprocess-tool preflight: the FULL origin decision, or a refusal.

    The host-level view (:func:`is_engagement_target_host`) cannot see an
    excluded path, a refused method or a stale window. This raises
    ``ValueError`` with a stable ``scope_origin_refused:*`` token when an
    engagement (or control-plane egress) is active and the origin
    decision DENIES this URL; with no engagement anywhere it is the
    legacy non-campaign posture (the transports' own checks remain
    authoritative). Call it BEFORE spawning an external tool.
    """
    context = _current_context()
    if context.egress_mode == "ENGAGEMENT":
        if not context.is_valid_engagement:
            raise ValueError(
                "scope_origin_refused:invalid_context:"
                f"{context.invalid_reason or 'no_valid_policy'}")
        if not any(
            policy.allows(value, method=method)
            for policy in context.origin_policies
        ):
            raise ValueError(
                f"scope_origin_refused:out_of_scope:{_origin_hint(value)}")
        return
    if context.egress_mode == "CONTROL_PLANE":
        if not _control_plane_allows(context, value):
            raise ValueError(
                f"scope_origin_refused:control_plane:{_origin_hint(value)}")
        return
    # No engagement in THIS context. UM-DR-44 B6(a): an active engagement
    # anywhere means the campaign context was LOST — deny.
    if _any_engagement_active():
        raise ValueError("scope_origin_refused:context_lost")
    # No engagement anywhere: legacy non-campaign use.
