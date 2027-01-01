"""webpent.shared.identity_acquisition — UM-DR-57 (W1) synthetic identity.

Window 56 measured the last gap by name: the **test surface**. A blind
campaign carries no identity, so the pinned tools adjudicate a 401 wall
instead of the application's authenticated surface. This module closes
that gap the only lawful way: ONE synthetic test account created through
the application's OWN public registration function, then a login whose
session becomes the campaign's observed session.

Zero-knowledge law (the window's, verbatim): no application-specific
path, field name, token key or header scheme is encoded here. The module
knows exactly two things —

* the crawl's own recorded surface (``crawled_data["endpoints"]``),
  read through GENERIC semantic markers (a registration function, an
  account collection, a login function, an identity read);
* what the application itself answers to a bounded sequence of requests:
  a validation message that names a missing field teaches the contract;
  a status code that refuses a candidate moves the acquisition to the
  next one. Nothing is invented, nothing is imported.

Secrets law (law 3): the generated credentials live for the two requests
that need them (registration, login) and are dropped — never returned,
never written to the graph state, never logged. The session material is
handed to the caller in memory only; the evidence record carries field
NAMES, discovered paths, status codes and counts — never a credential,
a token or the generated identity's address.

Honesty law: an acquisition that cannot complete names its cause
(``cause``) and returns ``status="BLOCKED"``. It never guesses a fourth
request shape, never probes a path the crawl did not record, and never
leaves the engagement's declared target host.
"""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

#: The evidence record's schema stamp (it travels inside campaign records).
#: 1.1.0 (UM-DR-69): the operator-provisioned legal-identity channel joins
#: the record (``channel`` names which path produced it; the synthetic
#: path keeps its own shape unchanged).
#: 1.2.0 (UM-DR-71): the provisioned login's endpoint discovery and encoding
#: join the record additively — the candidate sources (the recorded forms
#: and the operator's declaration), the encoding each attempt used and
#: why, and the named rejections where a rule did not apply.
SCHEMA = "umdr69-identity-acquisition/1.2.0"

#: The record's honest statuses.
STATUS_CREATED = "CREATED"
#: UM-DR-69: the operator-provisioned legal identity was accepted by the
#: application's own login function (no account was created by the engine).
STATUS_ACQUIRED = "ACQUIRED"
STATUS_BLOCKED = "BLOCKED"

# ---------------------------------------------------------------------------
# generic semantic vocabulary (application-agnostic, by construction)
# ---------------------------------------------------------------------------
#: Path segments that name a public registration function.
REGISTRATION_MARKERS: tuple[str, ...] = (
    "register",
    "registration",
    "signup",
    "sign-up",
    "sign_up",
    "create-account",
    "create_account",
    "createaccount",
    "createuser",
    "create-user",
    "create_user",
)
#: A collection of accounts is the other public place an application
#: creates them (a REST ``POST`` on the users collection).
ACCOUNT_COLLECTION_SEGMENTS: tuple[str, ...] = (
    "users",
    "accounts",
    "customers",
    "members",
    "profiles",
)
#: Path segments that name a login function.
LOGIN_MARKERS: tuple[str, ...] = ("login", "signin", "sign-in", "sign_in", "authenticate")
#: Path segments that name an identity read (a "who am I" resource) — the
#: first place to measure whether a session reached the application.
IDENTITY_MARKERS: tuple[str, ...] = (
    "whoami",
    "who-am-i",
    "me",
    "profile",
    "current-user",
    "currentuser",
    "user-details",
    "userdetails",
    "userinfo",
    "user-info",
    "account",
)
#: A path that names one of these is never used as an identity function
#: or a verification probe — whatever else it matches.
UNSAFE_SEGMENTS: tuple[str, ...] = (
    "logout",
    "signout",
    "sign-out",
    "destroy",
    "delete",
    "remove",
    "reset",
    "purge",
    "wipe",
    "deactivate",
    "unsubscribe",
    "admin",
)
#: The identity field (sent under both generic spellings; the application
#: reads the one its contract names).
IDENTITY_FIELD_NAMES: tuple[str, ...] = ("email", "username")
#: The password field.
PASSWORD_FIELD_NAME = "password"
#: The password-confirmation spellings (sent together for the same reason).
PASSWORD_CONFIRMATION_NAMES: tuple[str, ...] = (
    "passwordRepeat",
    "passwordConfirmation",
    "confirmPassword",
    "confirm_password",
    "password_repeat",
    "repeatPassword",
    "repeatedPassword",
    "matchingPassword",
    "password2",
)
#: Plain-text fields a validation message may name before the account is
#: created; each gets a synthetic value. A field outside this vocabulary
#: BLOCKS the acquisition with the field's name (never guessed).
ADAPTIVE_FIELD_VALUES: dict[str, str] = {
    "name": "Synthetic Test",
    "fullname": "Synthetic Test",
    "full_name": "Synthetic Test",
    "firstname": "Synthetic",
    "first_name": "Synthetic",
    "lastname": "Test",
    "last_name": "Test",
    "displayname": "Synthetic Test",
    "display_name": "Synthetic Test",
    "nickname": "synthetic-test",
    "agree": "true",
    "acceptterms": "true",
    "accept_terms": "true",
    "securityanswer": "synthetic-answer",
    "security_answer": "synthetic-answer",
}
#: JSON keys that conventionally carry a session artifact.
TOKEN_KEYS: tuple[str, ...] = (
    "token",
    "accesstoken",
    "access_token",
    "idtoken",
    "id_token",
    "jwt",
    "sessionid",
    "session_id",
    "sessiontoken",
    "session_token",
    "authtoken",
    "auth_token",
)
#: A signed token's shape (three base64url segments) — the artifact is
#: recognised by shape, never by issuer or content.
_JWT_SHAPE = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,40}")
#: The transport used to present the session to the application.
TRANSPORT_BEARER = "authorization_bearer"
TRANSPORT_RAW = "authorization_raw"
TRANSPORT_COOKIE = "cookie"

#: Bounded budgets — the acquisition is a short, counted sequence.
MAX_REGISTRATION_CANDIDATES = 4
MAX_LOGIN_CANDIDATES = 3
MAX_VERIFY_PATHS = 3
MAX_ADAPTIVE_ROUNDS = 2
REQUEST_TIMEOUT = 15.0
#: UM-DR-71: the recorded forms the login-endpoint discovery reads (the
#: bridge's own cap mirrored — one bounded read of the record).
MAX_LOGIN_FORMS = 100
#: UM-DR-71: the encodings a login attempt may speak. The form case is the
#: HTML default (``enctype`` absent or ``application/x-www-form-urlencoded``);
#: the JSON case is the existing path, unchanged. Anything else is refused
#: by name (``login_form_encoding_unsupported``).
LOGIN_ENCODING_FORM = "application/x-www-form-urlencoded"
LOGIN_ENCODING_JSON = "application/json"
_SUPPORTED_LOGIN_ENCODINGS = {
    "",  # a form without an ``enctype`` attribute — the HTML default is form-encoded
    "application/x-www-form-urlencoded",
    "application/x-www-form-urlencoded; charset=utf-8",
}
#: The synthetic identity's domain (RFC 2606 reserved — never routable).
SYNTHETIC_DOMAIN = "example.invalid"
#: The evidence label of the synthetic account (its address is never recorded).
IDENTITY_LABEL = "synthetic-account"

#: UM-DR-69: the evidence label of the operator-provisioned legal identity
#: (its address is never recorded either — the same law).
PROVISIONED_IDENTITY_LABEL = "authorized-identity"

ClientFactory = Callable[..., Any]


# ---------------------------------------------------------------------------
# results
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SessionMaterial:
    """The session the application issued — in memory only."""

    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    transport: str = ""

    def is_empty(self) -> bool:
        return not (self.headers or self.cookies)


@dataclass
class IdentityAcquisition:
    """The acquisition's outcome and its report-safe evidence."""

    status: str
    cause: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    session: SessionMaterial | None = None


# ---------------------------------------------------------------------------
# surface reading (pure)
# ---------------------------------------------------------------------------
def _segments(url: str) -> list[str]:
    try:
        path = urlsplit(str(url or "")).path or "/"
    except ValueError:
        return []
    return [segment for segment in path.split("/") if segment]


def _has_marker(segment: str, markers: tuple[str, ...]) -> bool:
    """A segment NAMES a function when it equals a marker or continues it
    (``login.mvc`` names login); a substring inside a longer word does not
    (``authority`` does not name authentication)."""
    lowered = segment.lower()
    return any(lowered == marker or lowered.startswith(marker + ".") for marker in markers)


def _is_unsafe(segments: list[str]) -> bool:
    return any(_has_marker(segment, UNSAFE_SEGMENTS) for segment in segments)


def _same_origin(url: str, base: str) -> bool:
    try:
        left = urlsplit(str(url or ""))
        right = urlsplit(str(base or ""))
    except ValueError:
        return False
    return (
        bool(right.scheme and right.netloc)
        and left.scheme == right.scheme
        and left.netloc.lower() == right.netloc.lower()
    )


def _relative(url: str) -> str:
    return urlsplit(url).path or "/"


def discover_identity_surface(
    crawled_data: Mapping[str, Any] | None,
    target_url: str,
) -> dict[str, list[str]]:
    """Read the identity functions out of the crawl's own endpoint list.

    Returns three ordered lists of absolute URLs — registration
    candidates (a named registration function first, then an account
    collection), login candidates and identity-read candidates — each
    bounded, same-origin with the target and free of unsafe segments.
    The crawl's order is preserved inside each group.
    """
    empty: dict[str, list[str]] = {"registration": [], "login": [], "identity": []}
    if not isinstance(crawled_data, Mapping):
        return empty
    registration: list[str] = []
    collections: list[str] = []
    login: list[str] = []
    identity: list[str] = []
    seen: set[str] = set()
    for raw in crawled_data.get("endpoints") or []:
        url = str(getattr(raw, "url", None) or raw or "")
        if not url or url in seen or not _same_origin(url, target_url):
            continue
        parts = _segments(url)
        if not parts or _is_unsafe(parts):
            continue
        seen.add(url)
        lowered = [segment.lower() for segment in parts]
        if any(_has_marker(segment, REGISTRATION_MARKERS) for segment in lowered):
            registration.append(url)
        elif lowered[-1] in ACCOUNT_COLLECTION_SEGMENTS:
            collections.append(url)
        elif any(_has_marker(segment, LOGIN_MARKERS) for segment in lowered):
            login.append(url)
        elif any(_has_marker(segment, IDENTITY_MARKERS) for segment in lowered):
            identity.append(url)
    return {
        "registration": (registration + collections)[:MAX_REGISTRATION_CANDIDATES],
        "login": login[:MAX_LOGIN_CANDIDATES],
        "identity": (identity + collections)[:MAX_VERIFY_PATHS],
    }


# ---------------------------------------------------------------------------
# UM-DR-71 — the provisioned login's endpoint discovery + encoding
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class LoginCandidate:
    """One login endpoint candidate with the encoding the record dictates.

    A pure function's output: everything below is read from the crawl's own
    record (or the operator's explicit declaration — the operator's
    knowledge, recorded as a source, never hidden). No value of a
    credential, no session material and no application-specific literal
    ever enters this object.
    """

    url: str
    encoding: str
    source: str
    form_recorded: bool
    #: the form's own field names mapped by their recorded input types:
    #: the password-typed field carries the password, the text-typed
    #: field the username (``{}`` when no form structure was recorded).
    credential_fields: tuple[tuple[str, str], ...] = ()
    #: the named reason this candidate's structure could not be used,
    #: recorded where a rule did not apply ("" when every rule applied).
    refusal: str = ""


def _declared_login_url(
    declared: str, target_url: str
) -> str:
    """The operator's declared login endpoint as an absolute same-origin
    URL (the operator's knowledge; a relative declaration resolves
    against the declared target). An empty declaration declares nothing."""
    declared = str(declared or "").strip()
    if not declared:
        return ""
    try:
        parts = urlsplit(declared)
        if parts.scheme in ("http", "https") and parts.netloc:
            return declared
        return urljoin(target_url, declared)
    except ValueError:
        return ""


def discover_provisioned_login_candidates(
    crawled_data: Mapping[str, Any] | None,
    target_url: str,
    declared_endpoint: str = "",
) -> list[LoginCandidate]:
    """Login endpoint candidates for the PROVISIONED attempt — a pure
    function of the crawl's recorded surfaces and the operator's optional
    declaration (UM-DR-71; zero application knowledge).

    Sources, in order:

    * the operator's explicit declaration (``declared_endpoint`` — the
      identity file's optional ``login_endpoint`` field; the operator's
      knowledge, recorded as ``operator_declaration``), first;
    * every recorded form that carries a password-TYPED field with a
      valid absolute same-origin action (``recorded_form``), ordered
      structurally: the password field, then a separate text-typed field,
      then the declared method/encoding;
    * the legacy endpoint-marker candidates (``endpoint_marker`` — the
      JSON-speaking path exactly as it was), last.

    The encoding follows the record (the window's rule (b)): a form
    recorded ``application/x-www-form-urlencoded`` — or without an
    ``enctype`` — is sent as a form; the legacy marker candidates keep
    the existing JSON encoding; an unsupported recorded encoding refuses
    the candidate by name (``login_form_encoding_unsupported``); the
    declared endpoint with no recorded form takes the form-encoded
    default with the reason recorded (``login_form_not_recorded``).
    """
    surface = discover_identity_surface(crawled_data, target_url)
    candidates: list[LoginCandidate] = []

    # 1 — the operator's declaration (the operator's knowledge, first).
    declared_url = _declared_login_url(declared_endpoint, target_url)
    if declared_url and _same_origin(declared_url, target_url):
        candidates.append(LoginCandidate(
            url=declared_url,
            encoding=LOGIN_ENCODING_FORM,
            source="operator_declaration",
            form_recorded=False,
            refusal="login_form_not_recorded",
        ))

    # 2 — the recorded forms carrying a password-typed field.
    forms = (
        crawled_data.get("forms")
        if isinstance(crawled_data, Mapping)
        else None
    )
    records: list[dict[str, Any]] = [
        item for item in (forms or [])[:MAX_LOGIN_FORMS]
        if isinstance(item, Mapping)
    ] if isinstance(forms, (list, tuple)) else []

    def _form_key(item: Mapping[str, Any]) -> tuple[int, int, int]:
        """The structural ordering: a password-typed field (required by
        the filter), then a separate text-typed field, then a POST
        method and a declared encoding — never a name or a literal."""
        types = item.get("field_types")
        types = types if isinstance(types, Mapping) else {}
        kinds = [str(kind or "").lower() for kind in types.values()]
        text_fields = sum(1 for kind in kinds if kind == "text")
        method = str(item.get("method") or "GET").upper()
        enctype = str(item.get("enctype") or "").strip().lower()
        return (-text_fields, 0 if method == "POST" else 1, 0 if enctype else 1)

    seen_urls: set[str] = set()
    for form in sorted(records, key=_form_key):
        action = str(form.get("action") or form.get("url") or "").strip()
        if not action:
            continue
        if not _is_absolute_url(action):
            source_url = str(form.get("source_url") or "").strip()
            if not _is_absolute_url(source_url):
                continue
            action = urljoin(source_url, action)
        if not _same_origin(action, target_url):
            continue
        parts = _segments(action)
        if not parts or _is_unsafe(parts):
            continue
        if action in seen_urls:
            continue
        types = form.get("field_types")
        types = types if isinstance(types, Mapping) else {}
        password_fields = sorted(
            name for name, kind in types.items()
            if str(kind or "").lower() == "password"
        )
        if not password_fields:
            continue  # not a login surface — the structural rule
        seen_urls.add(action)
        text_fields = sorted(
            name for name, kind in types.items()
            if str(kind or "").lower() in ("text", "email")
        )
        credential_fields = tuple(
            [(password_fields[0], "password")]
            + ([(text_fields[0], "identity")] if text_fields else [])
        )
        enctype = str(form.get("enctype") or "").strip().lower()
        if enctype in _SUPPORTED_LOGIN_ENCODINGS:
            encoding = LOGIN_ENCODING_FORM
            refusal = ""
        else:
            encoding = ""
            refusal = "login_form_encoding_unsupported"
        candidates.append(LoginCandidate(
            url=action,
            encoding=encoding,
            source="recorded_form",
            form_recorded=True,
            credential_fields=credential_fields,
            refusal=refusal,
        ))

    # 3 — the legacy endpoint-marker candidates (the JSON path, unchanged).
    for url in surface["login"]:
        if url in seen_urls:
            continue
        candidates.append(LoginCandidate(
            url=url,
            encoding=LOGIN_ENCODING_JSON,
            source="endpoint_marker",
            form_recorded=False,
            refusal="login_form_not_recorded",
        ))
    return candidates[:MAX_LOGIN_CANDIDATES]


def _is_absolute_url(url: str) -> bool:
    try:
        parts = urlsplit(str(url or ""))
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.netloc)


# ---------------------------------------------------------------------------
# request helpers
# ---------------------------------------------------------------------------
def _generate_identity() -> tuple[str, str]:
    """A synthetic address and a random password — known to the acquisition
    only, and dropped when it returns."""
    return f"synthetic-{secrets.token_hex(6)}@{SYNTHETIC_DOMAIN}", secrets.token_urlsafe(18)


def _json_of(response: Any) -> Any:
    try:
        return response.json()
    except (AttributeError, TypeError, ValueError):
        return None


def _walk(value: Any, depth: int = 0) -> list[tuple[str, Any]]:
    """``(key path, leaf)`` pairs of a JSON body, bounded in depth."""
    if depth > 4:
        return []
    if isinstance(value, Mapping):
        out: list[tuple[str, Any]] = []
        for key, item in value.items():
            path = str(key)
            out.append((path, item))
            out.extend((f"{path}.{sub}", leaf) for sub, leaf in _walk(item, depth + 1))
        return out
    if isinstance(value, list):
        out = []
        for index, item in enumerate(value[:20]):
            out.extend((f"{index}.{sub}", leaf) for sub, leaf in _walk(item, depth + 1))
        return out
    return []


def _set_cookie_pairs(response: Any) -> dict[str, str]:
    pairs: dict[str, str] = {}
    try:
        raw = list(response.headers.get_list("set-cookie"))
    except AttributeError:
        raw = []
    for line in raw:
        first = str(line).split(";", 1)[0]
        name, sep, value = first.partition("=")
        if sep and name.strip():
            pairs[name.strip()] = value.strip()
    return pairs


def find_session_artifact(response: Any) -> dict[str, Any] | None:
    """Where the application put the session in its login answer.

    Recognised by convention or shape only: a JSON key that names a
    token, a value shaped like a signed token, or a cookie the answer
    set. Returns ``{"kind", "artifact", "key"}`` or ``None``.
    """
    pairs = _walk(_json_of(response))
    for path, leaf in pairs:
        if (
            path.rsplit(".", 1)[-1].lower() in TOKEN_KEYS
            and isinstance(leaf, str)
            and len(leaf) >= 16
        ):
            return {"kind": "json_key", "artifact": leaf, "key": path}
    for path, leaf in pairs:
        if isinstance(leaf, str) and _JWT_SHAPE.match(leaf):
            return {"kind": "token_shape", "artifact": leaf, "key": path}
    for name, value in _set_cookie_pairs(response).items():
        if len(value) >= 16:
            return {"kind": "cookie", "artifact": value, "key": name}
    return None


def _identity_echoed(response: Any, identity: str) -> bool:
    return identity.lower() in json.dumps(_json_of(response), default=str).lower()


def _body_text(response: Any) -> str:
    try:
        return str(response.text or "")[:4000]
    except Exception:  # noqa: BLE001 — a body that cannot be read names nothing
        return ""


def _named_fields(response: Any) -> list[str]:
    """Identifiers a validation answer names, in the application's own
    spelling (the spelling it will accept)."""
    found: list[str] = []
    for token in _IDENTIFIER.findall(_body_text(response)):
        if token not in found:
            found.append(token)
    return found


def _unlearnable_field(response: Any, known: set[str]) -> str:
    """The first compound identifier a refusal names that the vocabulary
    cannot fill (``securityQuestion``); plain words of a sentence are not
    field names."""
    for token in _IDENTIFIER.findall(_body_text(response)):
        lowered = token.lower()
        compound = "_" in token or re.search(r"[a-z][A-Z]", token) is not None
        if compound and lowered not in known:
            return token
    return "unnamed"


def _new_evidence(target_url: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "target_url": target_url,
        "identity_label": IDENTITY_LABEL,
        "identity_domain": SYNTHETIC_DOMAIN,
        "discovery": {},
        "registration": {"attempts": []},
        "login": {},
        "verification": {},
        "requests": {"registration": 0, "login": 0, "verification": 0},
    }


def _blocked(cause: str, evidence: dict[str, Any]) -> IdentityAcquisition:
    return IdentityAcquisition(status=STATUS_BLOCKED, cause=cause, evidence=evidence)


def _send(client_factory: ClientFactory, method: str, url: str, **kwargs: Any) -> Any:
    with client_factory(timeout=REQUEST_TIMEOUT, follow_redirects=False, verify=True) as client:
        return getattr(client, method)(url, **kwargs)


# ---------------------------------------------------------------------------
# the acquisition
# ---------------------------------------------------------------------------
def acquire_synthetic_identity(
    *,
    target_url: str,
    crawled_data: Mapping[str, Any] | None,
    client_factory: ClientFactory | None = None,
    scope_allows: Callable[[str], bool] | None = None,
) -> IdentityAcquisition:
    """Create ONE synthetic account through the application's own public
    registration, log in, and measure that the session reached it.

    Every request rides ``client_factory`` (the governed safe transport
    by default) and is counted in ``evidence["requests"]``. The
    acquisition stops at the first outcome it can name: an account it
    created and a session the application accepted (``CREATED``), or the
    first cause that blocks it (``BLOCKED``). The caller receives the
    session material in memory only.
    """
    evidence = _new_evidence(target_url)
    if client_factory is None:
        from webpent.shared.http import make_safe_httpx_client

        client_factory = make_safe_httpx_client
    if scope_allows is None:
        from webpent.shared.engagement_scope import is_engagement_target_host

        scope_allows = is_engagement_target_host
    host = urlsplit(target_url).hostname or ""
    if not host or not scope_allows(host):
        return _blocked("scope_not_declared", evidence)

    surface = discover_identity_surface(crawled_data, target_url)
    scanned = len(crawled_data.get("endpoints") or []) if isinstance(crawled_data, Mapping) else 0
    evidence["discovery"] = {
        "endpoints_scanned": scanned,
        "registration_candidates": [_relative(url) for url in surface["registration"]],
        "login_candidates": [_relative(url) for url in surface["login"]],
        "identity_candidates": [_relative(url) for url in surface["identity"]],
    }
    if not surface["registration"]:
        return _blocked("registration_endpoint_not_discovered", evidence)

    identity, password = _generate_identity()
    body: dict[str, str] = dict.fromkeys(IDENTITY_FIELD_NAMES, identity)
    body[PASSWORD_FIELD_NAME] = password
    for name in PASSWORD_CONFIRMATION_NAMES:
        body[name] = password
    known_fields = {name.lower() for name in body} | set(ADAPTIVE_FIELD_VALUES)

    registered: dict[str, Any] | None = None
    # the cause is what a candidate's run RETURNED — never the bare status
    # classification of its last recorded attempt
    blocking_outcome = "registration_endpoint_not_discovered"
    option_paths = _option_list_paths(crawled_data, target_url)
    for candidate in surface["registration"]:
        outcome = _register(
            client_factory, candidate, body, identity, known_fields, option_paths, evidence
        )
        blocking_outcome = str(outcome["outcome"])
        if blocking_outcome == "created":
            registered = outcome
            evidence["registration"]["registration_path"] = _relative(candidate)
            evidence["registration"]["field_names"] = sorted(outcome["payload"])
            break
        if outcome.get("json_accepted"):
            break
    if registered is None:
        return _blocked(blocking_outcome, evidence)

    session_answer: dict[str, Any] | None = registered.get("artifact")
    if session_answer is None:
        # the registration function is never a login function: only a
        # crawled login function ever receives the credentials
        for candidate in surface["login"]:
            answer = _login(client_factory, candidate, body, evidence)
            if answer:
                session_answer = answer
                break
    if session_answer is None:
        if not surface["login"]:
            return _blocked("login_endpoint_not_discovered", evidence)
        cause = str(evidence["login"].get("outcome") or "login_no_session_artifact")
        return _blocked(cause, evidence)
    evidence["login"]["artifact_kind"] = session_answer["kind"]
    evidence["login"]["artifact_key"] = session_answer["key"]

    material = _verify_session(client_factory, surface["identity"], session_answer, evidence)
    if material is None:
        return _blocked("session_not_accepted_by_application", evidence)
    evidence["verification"]["transport"] = material.transport
    return IdentityAcquisition(
        status=STATUS_CREATED, cause=None, evidence=evidence, session=material
    )


# ---------------------------------------------------------------------------
# UM-DR-69: the operator-provisioned legal identity (login-only)
# ---------------------------------------------------------------------------
def acquire_provisioned_identity(
    *,
    target_url: str,
    crawled_data: Mapping[str, Any] | None,
    credentials: Mapping[str, str],
    client_factory: ClientFactory | None = None,
    scope_allows: Callable[[str], bool] | None = None,
) -> IdentityAcquisition:
    """Log in with the OPERATOR-PROVISIONED legal identity through the
    application's OWN login function, and measure that the session
    reached it.

    UM-DR-69 closes a gap the battery measured first-hand (2026-12-25,
    batteries 63/64 job logs): a blind campaign on an application with
    NO public self-registration (two of the battery's labs) is BLOCKED
    at ``registration_endpoint_not_discovered`` and never tests behind
    the authentication wall, while the operator's legal identity —
    created through the lab's own features — sits unused. This channel
    is the lawful closure: the credentials arrive from the OPERATOR
    (an engagement-scoped file the operator owns — never engine code,
    never a serialized state channel), live only for the login request,
    and are never recorded; the application's own login function,
    discovered from the crawl's recorded surface through the same
    generic semantic vocabulary, is the only function that ever
    receives them.

    UM-DR-71 (the measured gap of window 70's ``on`` row) teaches the
    channel the door and the language: the login endpoint candidates
    come from the RECORDED surfaces — every form carrying a
    password-TYPED field with a valid action — or from the operator's
    optional ``login_endpoint`` declaration in the identity file (the
    operator's knowledge, recorded as a source, never hidden) — and the
    attempt speaks the encoding the record dictates: a form recorded
    ``application/x-www-form-urlencoded`` (or without an ``enctype``)
    is sent as a form in the form's OWN field names (the password-typed
    field carries the password, the text-typed field the username);
    the existing JSON path stays for the endpoints that speak JSON.
    Every rule refusal is named (``login_endpoint_not_discovered``,
    ``login_form_not_recorded``, ``login_endpoint_unreachable``,
    ``login_form_encoding_unsupported``).

    The laws are unchanged: zero-knowledge (no application-specific
    path, field name, token key or header scheme is encoded here), the
    engagement's declared target host only, bounded budgets, and
    honesty — a login that cannot complete names its ``cause`` and
    returns ``status="BLOCKED"`` (``provisioned_login_failed:<outcome>``),
    never a guessed session.
    """
    evidence = _new_evidence(target_url)
    evidence["identity_label"] = PROVISIONED_IDENTITY_LABEL
    evidence.pop("identity_domain", None)
    if client_factory is None:
        from webpent.shared.http import make_safe_httpx_client

        client_factory = make_safe_httpx_client
    if scope_allows is None:
        from webpent.shared.engagement_scope import is_engagement_target_host

        scope_allows = is_engagement_target_host
    host = urlsplit(target_url).hostname or ""
    if not host or not scope_allows(host):
        return _blocked("scope_not_declared", evidence)

    username = str(credentials.get("username") or credentials.get("email") or "").strip()
    password = str(credentials.get("password") or "")
    if not username or not password:
        return _blocked("provisioned_identity_incomplete", evidence)

    # UM-DR-71: the provisioned login's endpoint candidates — the recorded
    # surfaces (a form carrying a password-TYPED field), the operator's
    # optional declaration (the identity file's login_endpoint), and the
    # legacy endpoint-marker path. A pure function of the record.
    declared = str(credentials.get("login_endpoint") or "").strip()
    login_candidates = discover_provisioned_login_candidates(
        crawled_data, target_url, declared_endpoint=declared,
    )
    surface = discover_identity_surface(crawled_data, target_url)
    scanned = len(crawled_data.get("endpoints") or []) if isinstance(crawled_data, Mapping) else 0
    evidence["discovery"] = {
        "endpoints_scanned": scanned,
        "login_candidates": [_relative(url) for url in surface["login"]],
        "identity_candidates": [_relative(url) for url in surface["identity"]],
        # 1.2.0 additive fields: the provisioned attempt's own candidates
        # with their source and the encoding the record dictates.
        "provisioned_login_candidates": [
            {
                "path": _relative(c.url),
                "source": c.source,
                "encoding": c.encoding or None,
                "form_recorded": c.form_recorded,
                "refusal": c.refusal or None,
            }
            for c in login_candidates
        ],
    }
    if not login_candidates:
        return _blocked("login_endpoint_not_discovered", evidence)

    # only the application's own login function ever receives the
    # operator's credentials — exactly like the synthetic path's login.
    # UM-DR-71 rule (b): the encoding follows the record — the form's own
    # field names (mapped by their recorded input types) when a form was
    # recorded, the generic vocabulary otherwise; a refused encoding never
    # sends the credentials anywhere (login_form_encoding_unsupported).
    body: dict[str, str] = dict.fromkeys(IDENTITY_FIELD_NAMES, username)
    body[PASSWORD_FIELD_NAME] = password
    session_answer: dict[str, Any] | None = None
    login_attempts: list[dict[str, Any]] = []
    for candidate in login_candidates:
        if candidate.refusal == "login_form_encoding_unsupported":
            evidence["login"] = {
                "path": _relative(candidate.url),
                "outcome": "login_form_encoding_unsupported",
                "candidate_source": candidate.source,
            }
            login_attempts.append(dict(evidence["login"]))
            continue
        if candidate.credential_fields:
            payload = {
                field: (password if role == "password" else username)
                for field, role in candidate.credential_fields
            }
        else:
            payload = dict(body)
        answer = _login(
            client_factory, candidate.url, payload, evidence,
            encoding=candidate.encoding,
            source=candidate.source,
            form_recorded=candidate.form_recorded,
        )
        login_attempts.append(dict(evidence["login"]))
        if answer:
            session_answer = answer
            break
    # 1.2.0: every candidate's own outcome, in tried order — the full
    # honest record (evidence["login"] keeps the LAST attempt's shape,
    # the pre-window field it was).
    if login_attempts:
        evidence["login_attempts"] = login_attempts
    if session_answer is None:
        cause = str(evidence["login"].get("outcome") or "login_no_session_artifact")
        return _blocked(f"provisioned_login_failed:{cause}", evidence)
    evidence["login"]["artifact_kind"] = session_answer["kind"]
    evidence["login"]["artifact_key"] = session_answer["key"]

    material = _verify_session(client_factory, surface["identity"], session_answer, evidence)
    if material is None:
        return _blocked("session_not_accepted_by_application", evidence)
    evidence["verification"]["transport"] = material.transport
    evidence["channel"] = "provisioned_legal_login"
    return IdentityAcquisition(
        status=STATUS_ACQUIRED, cause="provisioned_legal_login",
        evidence=evidence, session=material,
    )


def _option_list_paths(crawled_data: Mapping[str, Any] | None, target_url: str) -> dict[str, str]:
    """The crawl's same-origin, safe paths keyed by their bare last segment
    (``securityquestions``): where the application's own option lists live."""
    paths: dict[str, str] = {}
    if not isinstance(crawled_data, Mapping):
        return paths
    for raw in crawled_data.get("endpoints") or []:
        url = str(getattr(raw, "url", None) or raw or "")
        parts = _segments(url)
        if not url or not parts or not _same_origin(url, target_url) or _is_unsafe(parts):
            continue
        stem = re.sub(r"[^a-z0-9]", "", parts[-1].lower())
        if stem:
            paths.setdefault(stem, url)
    return paths


def _first_option_id(value: Any) -> str | int | None:
    """The identifier of the first entry of a published option list."""
    items = value if isinstance(value, list) else None
    if items is None and isinstance(value, Mapping):
        items = next((nested for nested in value.values() if isinstance(nested, list)), None)
    if not items:
        return None
    first = items[0]
    if isinstance(first, Mapping):
        for key in ("id", "value", "key", "code"):
            candidate = first.get(key)
            if isinstance(candidate, (int, str)) and not isinstance(candidate, bool):
                return candidate
        return None
    if isinstance(first, (int, str)) and not isinstance(first, bool):
        return first
    return None


def _learn_choice_field(
    client_factory: ClientFactory,
    field: str,
    option_paths: Mapping[str, str],
    evidence: dict[str, Any],
) -> str | int | None:
    """The application's own first option for a choice field the refusal
    named and the vocabulary cannot fill (``securityQuestion``).

    The crawl must contain the list the application publishes for that
    field, read anonymously; its first entry's identifier is the value
    sent. Nothing is guessed: no list, no value.
    """
    stem = re.sub(r"[^a-z0-9]", "", field.lower())
    url = option_paths.get(stem) or option_paths.get(stem + "s")
    record: dict[str, Any] = {"field": field, "path": _relative(url) if url else None}
    evidence["registration"].setdefault("option_reads", []).append(record)
    if url is None:
        record["outcome"] = "options_list_not_crawled"
        return None
    try:
        response = _send(client_factory, "get", url)
    except Exception as exc:  # noqa: BLE001 — a refused read teaches nothing
        record["outcome"] = f"read_error:{type(exc).__name__}"
        return None
    evidence["requests"]["option_reads"] = evidence["requests"].get("option_reads", 0) + 1
    record["status"] = int(response.status_code)
    selected = _first_option_id(_json_of(response))
    record["outcome"] = "first_option_selected" if selected is not None else (
        "no_option_identifier")
    return selected


def _json_answered(response: Any) -> bool:
    headers = getattr(response, "headers", None) or {}
    return "json" in str(headers.get("content-type", "")).lower()


def _register(
    client_factory: ClientFactory,
    url: str,
    body: dict[str, str],
    identity: str,
    known_fields: set[str],
    option_paths: Mapping[str, str],
    evidence: dict[str, Any],
) -> dict[str, Any]:
    """Register through one candidate; learn the contract from refusals."""
    payload = dict(body)
    for _round in range(MAX_ADAPTIVE_ROUNDS + 1):
        try:
            response = _send(
                client_factory,
                "post",
                url,
                json=payload,
                headers={"Content-Type": "application/json"},
            )
        except Exception as exc:  # noqa: BLE001 — the transport's refusal is an outcome
            outcome = f"registration_transport_error:{type(exc).__name__}"
            evidence["registration"]["attempts"].append(
                {"path": _relative(url), "outcome": outcome}
            )
            return {"outcome": outcome}
        evidence["requests"]["registration"] += 1
        status = int(response.status_code)
        outcome = _classify_registration(response, status, identity)
        evidence["registration"]["attempts"].append(
            {
                "path": _relative(url),
                "status": status,
                "outcome": outcome,
                "field_names": sorted(payload),
            }
        )
        if outcome == "created":
            return {
                "outcome": "created",
                "url": url,
                "payload": payload,
                "artifact": find_session_artifact(response),
            }
        if status in (200, 201, 202):
            # A JSON acceptance that does not echo the identity: the
            # account may exist — the caller never registers a second
            # time after it. (An HTML page answering a JSON POST is the
            # application shell, not an acceptance.)
            return {"outcome": outcome, "json_accepted": _json_answered(response)}
        if status not in (400, 422):
            return {"outcome": outcome}
        sent = {str(key).lower() for key in payload}
        missing = [
            name
            for name in _named_fields(response)
            if name.lower() in ADAPTIVE_FIELD_VALUES and name.lower() not in sent
        ]
        if not missing:
            unlearnable = _unlearnable_field(response, known_fields)
            if unlearnable == "unnamed":
                return {"outcome": "registration_requires_unlearnable_field:unnamed"}
            choice = _learn_choice_field(client_factory, unlearnable, option_paths, evidence)
            if choice is None:
                return {"outcome": f"registration_requires_unlearnable_field:{unlearnable}"}
            payload[unlearnable] = choice
            continue
        for name in missing:
            payload[name] = ADAPTIVE_FIELD_VALUES[name.lower()]
    return {"outcome": "registration_contract_not_learned"}


def _classify_registration(response: Any, status: int, identity: str) -> str:
    if status in (200, 201, 202):
        if _identity_echoed(response, identity):
            return "created"
        return "registration_response_identity_not_echoed"
    if status in (401, 403):
        return "registration_requires_authentication"
    if status == 409:
        return "registration_conflict"
    if status in (400, 422):
        return "registration_rejected"
    if status == 404:
        return "registration_endpoint_not_found"
    if status == 405:
        return "registration_method_not_allowed"
    if status >= 500:
        return f"registration_server_error_{status}"
    return f"registration_refused_{status}"


def _login(
    client_factory: ClientFactory,
    url: str,
    body: dict[str, str],
    evidence: dict[str, Any],
    *,
    encoding: str = LOGIN_ENCODING_JSON,
    source: str = "",
    form_recorded: bool = False,
) -> dict[str, Any] | None:
    """Log in through one candidate. UM-DR-71 rule (b): the encoding
    follows the record — the form case sends the payload as
    ``application/x-www-form-urlencoded`` (the form's own field names,
    already mapped by their recorded input types by the caller), and the
    JSON case is the existing path byte-for-byte (the endpoints that
    speak JSON). The outcome names itself honestly in both.
    """
    try:
        if encoding == LOGIN_ENCODING_FORM:
            response = _send(
                client_factory,
                "post",
                url,
                data=dict(body),
                headers={"Content-Type": LOGIN_ENCODING_FORM},
            )
            payload = dict(body)
        else:
            payload = {name: body[name] for name in IDENTITY_FIELD_NAMES if name in body}
            if PASSWORD_FIELD_NAME not in payload:
                payload[PASSWORD_FIELD_NAME] = body[PASSWORD_FIELD_NAME]
            response = _send(
                client_factory,
                "post",
                url,
                json=payload,
                headers={"Content-Type": "application/json"},
            )
    except Exception as exc:  # noqa: BLE001 — the transport's refusal is an outcome
        # a candidate the transport cannot even reach is unreachable by name
        # (the window's own vocabulary); the transport's own class rides
        # beside it, never replacing it.
        outcome = "login_endpoint_unreachable"
        evidence["login"] = {
            "path": _relative(url),
            "outcome": outcome,
            "transport_error": type(exc).__name__,
        }
        return None
    evidence["requests"]["login"] += 1
    status = int(response.status_code)
    if encoding == LOGIN_ENCODING_FORM:
        # UM-DR-71: the form's own answer conventions (the PRG pattern — a
        # structural fact of form logins, never application knowledge). A
        # redirect BACK to the form's own action path re-presents the form:
        # the login was refused, named with the answer's own status. A
        # redirect elsewhere — or a 2xx answer — may carry the session; the
        # artifact is read from the answer (a cookie it set, a token it
        # named) and then measured on the protected probe by the UNCHANGED
        # verification law (the check is not weakened: the probe decides).
        if 300 <= status < 400:
            location = str(response.headers.get("location") or "")
            loc_path = urlsplit(urljoin(url, location)).path.rstrip("/") or "/"
            own_path = urlsplit(url).path.rstrip("/") or "/"
            if location and loc_path == own_path:
                artifact = None
                outcome = f"login_refused_{status}"
            else:
                artifact = find_session_artifact(response)
                outcome = "session_issued" if artifact else f"login_refused_{status}"
        else:
            artifact = find_session_artifact(response) if status in (200, 201) else None
            outcome = "session_issued" if artifact else f"login_refused_{status}"
    else:
        artifact = find_session_artifact(response) if status in (200, 201) else None
        outcome = "session_issued" if artifact else f"login_refused_{status}"
    record: dict[str, Any] = {
        "path": _relative(url),
        "status": status,
        "outcome": outcome,
        "field_names": sorted(payload),
    }
    if encoding == LOGIN_ENCODING_FORM or source:
        # UM-DR-71: only the provisioned path (a source, or the form case)
        # records the encoding evidence — the synthetic JSON path's record
        # keeps its exact pre-window shape (the fallback regression guard).
        record["encoding"] = encoding
        record["encoding_reason"] = (
            "recorded_form_enctype"
            if form_recorded
            else ("operator_declared_form_default" if source == "operator_declaration" else "")
        )
        record["candidate_source"] = source or None
    evidence["login"] = record
    return artifact


def _verify_session(
    client_factory: ClientFactory,
    identity_paths: list[str],
    session_answer: Mapping[str, Any],
    evidence: dict[str, Any],
) -> SessionMaterial | None:
    """Measure which transport the application accepts the session on.

    A path is a protected probe only when the application refuses it
    anonymously (401/403). On such a path each transport is tried in
    turn — a bearer header, the raw token, the cookie the answer named —
    and the first the application accepts is the observed transport.
    """
    artifact = str(session_answer["artifact"])
    key = str(session_answer.get("key") or "")
    cookie_name = key.rsplit(".", 1)[-1] if key else "session"
    transports: list[tuple[str, dict[str, str], dict[str, str]]] = [
        (TRANSPORT_BEARER, {"Authorization": f"Bearer {artifact}"}, {}),
        (TRANSPORT_RAW, {"Authorization": artifact}, {}),
        (TRANSPORT_COOKIE, {}, {cookie_name: artifact}),
    ]
    probes: list[dict[str, Any]] = []
    for path in identity_paths:
        try:
            anonymous = _send(client_factory, "get", path)
        except Exception as exc:  # noqa: BLE001 — a refused probe measures nothing
            probes.append({"path": _relative(path), "outcome": f"probe_error:{type(exc).__name__}"})
            continue
        evidence["requests"]["verification"] += 1
        anonymous_status = int(anonymous.status_code)
        if anonymous_status not in (401, 403):
            probes.append(
                {
                    "path": _relative(path),
                    "anonymous_status": anonymous_status,
                    "outcome": "not_a_protected_probe",
                }
            )
            continue
        for transport, headers, cookies in transports:
            kwargs: dict[str, Any] = {"headers": dict(headers)}
            if cookies:
                from webpent.shared.http import build_cookie_header

                kwargs["headers"]["Cookie"] = build_cookie_header(cookies)
            try:
                answer = _send(client_factory, "get", path, **kwargs)
            except Exception as exc:  # noqa: BLE001 — a refused transport is an outcome
                outcome = f"probe_error:{type(exc).__name__}"
                probes.append(
                    {"path": _relative(path), "transport": transport, "outcome": outcome}
                )
                continue
            evidence["requests"]["verification"] += 1
            status = int(answer.status_code)
            if status not in (401, 403) and status < 500:
                probes.append(
                    {
                        "path": _relative(path),
                        "anonymous_status": anonymous_status,
                        "session_status": status,
                        "transport": transport,
                        "outcome": "session_reached",
                    }
                )
                evidence["verification"]["probes"] = probes
                return SessionMaterial(headers=headers, cookies=cookies, transport=transport)
            probes.append(
                {
                    "path": _relative(path),
                    "anonymous_status": anonymous_status,
                    "transport": transport,
                    "session_status": status,
                    "outcome": "session_refused",
                }
            )
    evidence["verification"]["probes"] = probes
    protected = any(probe.get("anonymous_status") in (401, 403) for probe in probes)
    if protected:
        return None
    # No protected probe in the crawl's surface: the session could not be
    # measured on a wall. The artifact's own kind names the conventional
    # transport, and the record says it is unverified — never "reached".
    if session_answer["kind"] == "cookie":
        material = SessionMaterial(cookies={cookie_name: artifact}, transport=TRANSPORT_COOKIE)
    else:
        material = SessionMaterial(
            headers={"Authorization": f"Bearer {artifact}"}, transport=TRANSPORT_BEARER
        )
    evidence["verification"]["outcome"] = "default_transport_unverified"
    return material


__all__ = [
    "ACCOUNT_COLLECTION_SEGMENTS",
    "ADAPTIVE_FIELD_VALUES",
    "IDENTITY_FIELD_NAMES",
    "IDENTITY_LABEL",
    "IDENTITY_MARKERS",
    "LOGIN_MARKERS",
    "MAX_ADAPTIVE_ROUNDS",
    "MAX_LOGIN_CANDIDATES",
    "MAX_REGISTRATION_CANDIDATES",
    "MAX_VERIFY_PATHS",
    "PASSWORD_CONFIRMATION_NAMES",
    "PASSWORD_FIELD_NAME",
    "PROVISIONED_IDENTITY_LABEL",
    "REGISTRATION_MARKERS",
    "redact_session_material",
    "SCHEMA",
    "STATUS_ACQUIRED",
    "STATUS_BLOCKED",
    "STATUS_CREATED",
    "SYNTHETIC_DOMAIN",
    "TRANSPORT_BEARER",
    "TRANSPORT_COOKIE",
    "TRANSPORT_RAW",
    "UNSAFE_SEGMENTS",
    "IdentityAcquisition",
    "SessionMaterial",
    "acquire_provisioned_identity",
    "acquire_synthetic_identity",
    "discover_identity_surface",
    "discover_provisioned_login_candidates",
    "find_session_artifact",
]


_REDACTED = "<redacted-session-value>"
_MIN_SECRET_LENGTH = 8
_TOKEN_SCHEMES = frozenset({"bearer", "basic", "token"})


def redact_session_material(
    text: str,
    *,
    cookies: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
) -> str:
    """Replace every session value the caller threaded with a marker.

    UM-DR-57 (W1/E3): the raw tool output is recorded literally EXCEPT for
    the session material the wrapper itself sent — a tool may echo a
    request header or a cookie back, and that echo is the one thing a
    committed record must never carry. Only the given values are touched
    (a value shorter than eight characters is left alone: replacing it
    would corrupt the tool's own words without protecting anything).
    """
    if not text:
        return text
    values: set[str] = set()
    for cookie_value in (cookies or {}).values():
        values.add(str(cookie_value or ""))
    for header_value in (headers or {}).values():
        value = str(header_value or "")
        values.add(value)
        # "Bearer <token>" / "Basic <token>": the scheme-prefixed value and
        # the bare credential are both the session's.
        scheme, _, credential = value.partition(" ")
        if scheme.lower() in _TOKEN_SCHEMES and credential.strip():
            values.add(credential.strip())
    redacted = str(text)
    secrets = sorted((v for v in values if len(v) >= _MIN_SECRET_LENGTH), key=len, reverse=True)
    for value in secrets:
        redacted = redacted.replace(value, _REDACTED)
    return redacted
