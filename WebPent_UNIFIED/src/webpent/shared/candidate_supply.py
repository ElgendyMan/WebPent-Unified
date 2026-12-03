"""webpent.shared.candidate_supply — the UM-DR-55 candidate-supply ledger.

UM-DR-55 (candidate supply — deliverables/umdr55/DRIFT_REGISTER.md):
window 54's battery measured the gap this module closes. The campaign
pinned tools (sqlmap, dalfox) were adjudicating the handful of
candidates that happened to carry an injection point, while the SAME
campaign's own exploration had already observed parameters the tools
never saw: JSON bodies it sent, the scalar fields of the JSON
representations it read, values reflected back in responses. The supply
existed; nothing recorded it.

This ledger is the recording. It is a PASSIVE, in-process measurement:

* The safe transport's response hooks call :func:`observe_response` for
  every exchange with the engagement's declared target host (fail-closed
  scope: no declared target, no record). The hooks already read the
  body; the ledger only looks at what is in memory.
* The crawl evidence the validator already holds (exposed endpoints,
  forms, OpenAPI routes, probe discoveries) is fed once per pass via
  :func:`feed_from_crawled_data`.
* The transformer (:mod:`webpent.agents.validator.api_class_transformer`)
  asks :func:`derivable_points` for the paths of its api_issue
  candidates and merges what the ledger acknowledges after the finding's
  own recorded parameters — same two rules, same declared bound, wider
  supply. Nothing the ledger records is ever a claim: a point is a
  PLACE the campaign could put a payload, nothing more.

Honesty laws (the window's, verbatim):

* GENERIC capture only — no lab-specific literal anywhere in this file
  (zero-prior-knowledge, §15). Paths, names and samples come from the
  traffic itself.
* Everything is a deterministic function of the request sequence and
  the recorded evidence (L8): no clock, no randomness, no ordering by
  arrival among equal evidence. ``snapshot()`` output for one campaign
  is reproducible from its transcript.
* The ledger NEVER gates anything. A recording failure is swallowed by
  its own narrow except tuple; measurement must never break the scan.
* Counting happens here exactly once per fact: candidates counted at
  the transformer, tool invocations at the wrappers' entry (after the
  scope preflight passed), verdicts at the validator's exit.
"""
from __future__ import annotations

import json
import re
import threading
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import parse_qsl, urlsplit

#: The ledger's own schema stamp (a snapshot travels with campaign records).
SCHEMA = "umdr55-candidate-supply/1.0.0"

# ---------------------------------------------------------------------------
# the recorded locations and sources
# ---------------------------------------------------------------------------
#: Where a parameter lives in the request.
QUERY = "query"
BODY = "body"
COOKIE = "cookie"
HEADER = "header"
PATH = "path"
LOCATIONS = (QUERY, BODY, COOKIE, HEADER, PATH)

#: Only these two locations carry a derivable injection point today —
#: the tools' argv surface is a URL query or a request body.
DERIVABLE_LOCATIONS = frozenset({QUERY, BODY})

#: How a point came to be known (recorded with every point; the rank
#: orders the merge when two channels see the same parameter).
SOURCE_REFLECTED = "reflected_value"
SOURCE_EXPOSED = "exposed_by_app"
SOURCE_REQUEST_BODY = "request_body"
SOURCE_JSON_SCHEMA = "json_response_schema"
SOURCE_PROBE_DIFFERENTIAL = "probe_differential"
SOURCES = (
    SOURCE_REFLECTED,
    SOURCE_EXPOSED,
    SOURCE_REQUEST_BODY,
    SOURCE_JSON_SCHEMA,
    SOURCE_PROBE_DIFFERENTIAL,
)
_SOURCE_PRIORITY: dict[str, int] = {
    SOURCE_REQUEST_BODY: 3,
    SOURCE_REFLECTED: 2,
    SOURCE_EXPOSED: 2,
    SOURCE_JSON_SCHEMA: 1,
    SOURCE_PROBE_DIFFERENTIAL: 1,
}

CONTENT_TYPE_JSON = "application/json"
CONTENT_TYPE_FORM = "application/x-www-form-urlencoded"

# ---------------------------------------------------------------------------
# declared, generic bounds (no magic numbers inline)
# ---------------------------------------------------------------------------
#: A reflected value shorter than this is too weak to be evidence.
MIN_REFLECTED_VALUE_LENGTH = 4
#: Only the first N bytes of a response are searched for reflection.
MAX_RESPONSE_SEARCH_CHARS = 512 * 1024
#: A JSON representation with more fields than this is a bulk export, not
#: a resource schema — its fields are not derived as body points.
MAX_SCHEMA_FIELDS = 24
#: Samples longer than this are trimmed (they are identifiers, not prose).
MAX_SAMPLE_LENGTH = 64
#: Hard cap on recorded points: a runaway crawler must not exhaust memory.
MAX_POINTS = 50_000

#: Request headers that are transport boilerplate, not application
#: parameters (RFC 9110/9112 semantics; anything else the app accepted
#: is recorded as a header point).
STANDARD_REQUEST_HEADERS = frozenset({
    "accept", "accept-charset", "accept-encoding", "accept-language",
    "authorization", "cache-control", "connection", "content-length",
    "content-type", "cookie", "date", "expect", "from", "host",
    "if-match", "if-modified-since", "if-none-match", "if-range",
    "if-unmodified-since", "max-forwards", "origin", "pragma",
    "proxy-authorization", "range", "referer", "te", "trailer",
    "transfer-encoding", "upgrade", "user-agent", "via", "warning",
})

#: Response fields that are server-managed or credentials: creating a
#: body template around them would fabricate parameters the app assigns,
#: not ones it reads — and password/token fields are secrets, not supply.
SERVER_MANAGED_FIELDS = frozenset({
    "id", "uuid", "guid", "created_at", "updated_at", "deleted_at",
    "created", "modified", "password", "passwd", "pwd", "secret",
    "token", "api_key", "apikey", "access_token", "refresh_token",
    "client_secret", "private_key", "hash", "salt", "checksum",
    "digest", "signature", "etag",
})
EXCLUDED_FIELD_REASON = "server_managed_or_credential_field"

#: A point observed in a body of a NON-POST method is not derivable via
#: the tools' argv surface (GET bodies are exotic); recorded, excluded.
NON_POST_BODY_REASON = "non_post_body"

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F-]{16,}$")
_DIGITS_RE = re.compile(r"^\d+$")
_JS_IDENTIFIER_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")

# ---------------------------------------------------------------------------
# module state — one ledger per process, guarded by one re-entrant lock
# ---------------------------------------------------------------------------
_LOCK = threading.RLock()
_POINTS: dict[tuple[str, str, str, str], dict[str, Any]] = {}
_PROBE_DIFFERENTIALS: set[tuple[str, str]] = set()
_TOOL_INVOCATIONS: dict[str, int] = {}
_CANDIDATES: dict[str, int] = {
    "seen": 0, "with_injection_points": 0, "without_injection_point": 0,
}
_EXCHANGES = 0
_UNCOUNTED_EXCHANGES = 0
#: The pinned tools' verdicts per finding id (the validator's counting
#: point) — the LAST verdict wins, so re-validation never double counts.
_TOOL_VERDICTS: dict[str, dict[str, Any]] = {}
#: UM-DR-56 (L14): the session cookies the safe transport ACTUALLY sent
#: on the exchanges observed for each path — the exact session that
#: reached the surface, so the validator can hand the tool the session
#: that produced the candidate. Values live in-process ONLY: they are
#: never exported in the snapshot and never written to any committed
#: record (zero-knowledge law). Keyed by normalized path; the LAST
#: observed exchange for a path wins (the freshest session truth).
_OBSERVED_SESSIONS: dict[str, dict[str, str]] = {}
# UM-DR-57 (W1/E2): the authorization material the safe transport sent on
# the exchanges observed for a path (bearer token, API key) — the same
# in-process-only law as the cookies: never in the snapshot, never in a
# committed record.
_OBSERVED_SESSION_HEADERS: dict[str, dict[str, str]] = {}
_AUTHORIZATION_HEADER_NAMES = frozenset(
    {"authorization", "proxy-authorization", "x-api-key", "api-key", "x-auth-token"}
)


# ---------------------------------------------------------------------------
# structural helpers (pure)
# ---------------------------------------------------------------------------
def normalize_path(path: str) -> str:
    """Collapse the one spelling difference that is NOT a different path.

    ``/api/Things`` and ``/api/Things/`` are the same resource on the
    overwhelming majority of routers; the campaign saw both spellings for
    one resource in window 54's battery. Nothing else is normalised —
    paths stay case-sensitive and percent-encoding is preserved.
    """
    path = str(path or "/")
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/") or "/"
    return path or "/"


def is_identifier_like(segment: str) -> str | bool:
    """Is this path SEGMENT an identifier (a row) rather than a collection?

    Returns ``False`` for collection segments and a truthy string (the
    reason) for identifier-like ones: a UUID, a long hex/blob id, an
    all-digit row id, or a long mixed token. Used to record path points
    (``segN``) for the identifier positions of a route.
    """
    text = str(segment or "").strip()
    if not text or len(text) > 128:
        return False
    if _UUID_RE.match(text):
        return "uuid"
    if _HEX_RE.match(text) and len(text) >= 16 and any(c.isalpha() for c in text.lower()):
        return "hex_id"
    if _DIGITS_RE.match(text):
        return "numeric_id"
    if len(text) >= 12 and any(c.isdigit() for c in text) and any(c.isalpha() for c in text):
        return "opaque_token"
    return False


def is_collection_path(path: str) -> bool:
    """Does this path ADDRESS a collection (its last segment names a set)?

    ``/api/Things`` (a collection) vs ``/api/Things/52`` (a row). Only a
    collection's representation is a plausible CREATE/UPDATE body schema.
    """
    segments = [seg for seg in str(path or "/").split("/") if seg]
    if not segments:
        return False
    return not is_identifier_like(segments[-1])


def reflection_context(text: str, value: str, *, json_response: bool) -> str:
    """Where a request value appears VERBATIM in the response, or ``""``.

    The context distinguishes script-executable reflection (inside a
    script block, an attribute, or a JSON string that a client renders)
    from inert HTML text. Only verbatim, non-trivial values count
    (length ≥ :data:`MIN_REFLECTED_VALUE_LENGTH`, not all digits — a
    number reflected everywhere is page data, not reflection).
    """
    value = str(value or "")
    if len(value) < MIN_REFLECTED_VALUE_LENGTH or value.isdigit():
        return ""
    text = str(text or "")
    pos = text.find(value)
    if pos < 0:
        return ""
    before = text[:pos]
    if json_response:
        # A JSON string is executable context for any client that renders
        # it into the DOM — dalfox's lane.
        return "json_string" if _json_string_contains(text, value) else ""
    last_tag = before.rfind("<")
    last_gt = before.rfind(">")
    if last_tag > last_gt:
        tag_head = before[last_tag:last_tag + 160].lower()
        if "=" in tag_head.split(value[:1])[0] or tag_head.rstrip().endswith(("=", '"')):
            return "attribute"
        return ""
    if "<script" in before[-400:].lower():
        return "script"
    return "html_text"


def _json_string_contains(text: str, value: str) -> bool:
    """Is ``value`` inside a JSON string scalar (not a key, not a number)?"""
    try:
        decoded = json.loads(text)
    except ValueError:
        # Not valid JSON as a whole — fall back to the raw-quote heuristic.
        return f'"{value}"' in text or f"'{value}'" in text

    def _walk(node: Any) -> bool:
        if isinstance(node, str):
            return node == value
        if isinstance(node, list):
            return any(_walk(item) for item in node)
        if isinstance(node, dict):
            return any(_walk(item) for item in node.values())
        return False

    return _walk(decoded)


def _header_items(headers: Any) -> list[tuple[str, str]]:
    """Header items as ``(lowercased name, value)`` from any header shape."""
    items: list[tuple[str, str]] = []
    if headers is None:
        return items
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            items.append((str(key).lower(), str(value)))
        return items
    if isinstance(headers, (list, tuple)):
        for entry in headers:
            if isinstance(entry, (list, tuple)) and len(entry) == 2:
                items.append((str(entry[0]).lower(), str(entry[1])))
            elif isinstance(entry, str) and ":" in entry:
                name, _, value = entry.partition(":")
                items.append((name.strip().lower(), value.strip()))
    return items


def _header_value(items: list[tuple[str, str]], name: str) -> str:
    for key, value in items:
        if key == name:
            return value
    return ""


def _parse_cookie_header(header: str) -> dict[str, str]:
    """Name->value pairs of one literal Cookie header.

    The same syntax ``observe_exchange`` already splits for cookie NAMES
    (``name=value`` pairs joined by ``;``) — kept as a pure helper so the
    session recording and the name recording can never disagree.
    """
    pairs: dict[str, str] = {}
    for pair in str(header or "").split(";"):
        name, sep, value = pair.partition("=")
        if sep and name.strip():
            pairs[name.strip()] = value.strip()
    return pairs


def _decode(body: bytes | None) -> str:
    """Best-effort body decode (measurement must never crash on bytes)."""
    if not body:
        return ""
    if isinstance(body, str):
        return body
    try:
        return body.decode("utf-8", errors="replace")
    except (AttributeError, UnicodeDecodeError, ValueError):
        return ""


def _sample_of(value: Any) -> str:
    """A sample string for a recorded value (JSON-normalised, bounded)."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value[:MAX_SAMPLE_LENGTH]
    if isinstance(value, bool):
        return "true" if value else "false"
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return text[:MAX_SAMPLE_LENGTH]


def _scalar(value: Any) -> bool:
    return isinstance(value, (str, int, float, bool)) or value is None


def _exclusion(name: str, *, method: str) -> str | None:
    """The reason a body field is NOT derivable supply, or ``None``."""
    lowered = str(name or "").lower()
    if lowered in SERVER_MANAGED_FIELDS or lowered.endswith(("_id", "_at")):
        return EXCLUDED_FIELD_REASON
    if str(method or "").upper() != "POST":
        return NON_POST_BODY_REASON
    return None


def parse_request_body(content_type: str, body: bytes | None) -> tuple[dict[str, str], str]:
    """Recorded body fields from a request body: ``(fields, content_type)``.

    A top-level JSON object of scalar fields is the JSON case (nested
    objects are structures, not parameters the tools can address);
    urlencoded pairs are the form case; anything else records nothing.
    """
    text = _decode(body)
    if not text:
        return {}, ""
    ctype = str(content_type or "").lower()
    if "json" in ctype or (not ctype and text.lstrip()[:1] == "{"):
        try:
            parsed = json.loads(text)
        except ValueError:
            return {}, ""
        if not isinstance(parsed, dict):
            return {}, ""
        fields = {
            str(key): _sample_of(value)
            for key, value in parsed.items()
            if isinstance(key, str) and _scalar(value)
        }
        return fields, CONTENT_TYPE_JSON
    if "urlencoded" in ctype or (not ctype and "=" in text and "{" not in text[:1]):
        try:
            pairs = parse_qsl(text, keep_blank_values=True)
        except ValueError:
            return {}, ""
        return {str(key): str(value)[:MAX_SAMPLE_LENGTH] for key, value in pairs}, (
            CONTENT_TYPE_FORM if "urlencoded" in ctype else ""
        )
    return {}, ""


def infer_json_schema_fields(text: str, *, max_fields: int = MAX_SCHEMA_FIELDS) -> dict[str, str]:
    """Scalar fields of a JSON resource representation, or ``{}``.

    An object, or the first element of an array of objects, is a
    plausible body schema for the resource's collection endpoint: the
    fields the app itself accepts/returns are the fields a POST would
    carry. Keys must be JS identifiers (``$``-forms included); nested
    objects and arrays are structures, not parameters. Server-managed
    and credential fields are KEPT here (the template must mirror the
    representation) and excluded at the derivation question — see
    :func:`derivable_points`.
    """
    try:
        parsed = json.loads(text)
    except ValueError:
        return {}
    if isinstance(parsed, list):
        parsed = next((item for item in parsed if isinstance(item, dict)), None)
    if not isinstance(parsed, dict):
        return {}
    fields = {
        key: _sample_of(value)
        for key, value in parsed.items()
        if isinstance(key, str) and _JS_IDENTIFIER_RE.match(key) and _scalar(value)
    }
    if len(fields) > max_fields:
        return {}
    return fields


# ---------------------------------------------------------------------------
# recording
# ---------------------------------------------------------------------------
def reset() -> None:
    """Forget everything (tests, and the campaign script's single counting point)."""
    global _EXCHANGES, _UNCOUNTED_EXCHANGES
    with _LOCK:
        _POINTS.clear()
        _PROBE_DIFFERENTIALS.clear()
        _TOOL_INVOCATIONS.clear()
        _TOOL_VERDICTS.clear()
        _OBSERVED_SESSIONS.clear()
        _OBSERVED_SESSION_HEADERS.clear()
        _CANDIDATES.update(seen=0, with_injection_points=0, without_injection_point=0)
        _EXCHANGES = 0
        _UNCOUNTED_EXCHANGES = 0


def observed_session_cookies(path: str) -> dict[str, str] | None:
    """UM-DR-56 (L14): the session the safe transport itself used on the
    exchanges observed for ``path`` — the exact cookies that reached the
    surface that produced the candidates for it.

    Returns ``None`` when no observed exchange for the path carried a
    Cookie header (an anonymous campaign, or a token-based app): the
    caller falls back to the campaign state's session and never invents
    a third source. Values are a copy — the in-process map stays the
    single holder; the snapshot never exports it (zero-knowledge law).
    """
    key = normalize_path(urlsplit(str(path or "")).path or "/")
    with _LOCK:
        session = _OBSERVED_SESSIONS.get(key)
        return dict(session) if session else None


def _authorization_headers(items: list[tuple[str, str]]) -> dict[str, str]:
    """The authorization headers among ``(lowercased name, value)`` items.

    ``Authorization`` is stored under its wire name (the tools and the
    state's ``session_headers`` use it); every other recognized name keeps
    its lowercased form. Values are kept verbatim — in-process only.
    """
    pairs: dict[str, str] = {}
    for name, value in items:
        text = str(value or "").strip()
        if not text:
            continue
        if name == "authorization":
            pairs["Authorization"] = text
        elif name in _AUTHORIZATION_HEADER_NAMES:
            pairs[name] = text
    return pairs


def observed_session_headers(path: str) -> dict[str, str] | None:
    """UM-DR-57 (W1/E2): the authorization material the safe transport
    itself sent on the exchanges observed for ``path``.

    Returns ``None`` when no observed exchange for the path carried an
    authorization header (an anonymous campaign): the caller falls back
    to the campaign state's session and never invents a third source.
    Values are a copy — the in-process map stays the single holder; the
    snapshot never exports it (zero-knowledge law).
    """
    key = normalize_path(urlsplit(str(path or "")).path or "/")
    with _LOCK:
        headers = _OBSERVED_SESSION_HEADERS.get(key)
        return dict(headers) if headers else None


def _record(
    path: str,
    location: str,
    method: str,
    param: str,
    *,
    source: str = "",
    sample: str = "",
    reflected: str = "",
    content_type: str = "",
    body_template: Mapping[str, Any] | None = None,
    excluded_reason: str | None = None,
) -> None:
    """Record one observation. Caller holds the lock (or accepts the race).

    A stronger source wins over a weaker one for the same
    ``(path, location, method, param)``; the first sample, reflection and
    template are kept (stable under re-observation, L8).
    """
    key = (normalize_path(path), location, str(method or "GET").upper(), str(param or ""))
    if not key[3] or len(_POINTS) >= MAX_POINTS:
        return
    existing = _POINTS.get(key)
    if existing is None:
        _POINTS[key] = {
            "path": key[0], "location": location, "method": key[2], "param": key[3],
            "source": source, "sample": sample[:MAX_SAMPLE_LENGTH],
            "reflected": reflected, "content_type": content_type,
            "body_template": dict(body_template) if body_template else {},
            "excluded_reason": excluded_reason,
        }
        return
    if _SOURCE_PRIORITY.get(source, 0) > _SOURCE_PRIORITY.get(existing["source"], 0):
        existing["source"] = source
    if not existing["sample"] and sample:
        existing["sample"] = sample[:MAX_SAMPLE_LENGTH]
    if not existing["reflected"] and reflected:
        existing["reflected"] = reflected
    if not existing["content_type"] and content_type:
        existing["content_type"] = content_type
    if not existing["body_template"] and body_template:
        existing["body_template"] = dict(body_template)


def _acknowledged_source(path: str, record: Mapping[str, Any]) -> str:
    """Is this point acknowledged by the campaign's own traffic/evidence?

    A query point is acknowledged when the campaign actually put the
    parameter in a URL (reflected, exposed, or probe-discovered) — not
    when only a JSON schema inferred a body for the path. A body point
    is acknowledged by the request that carried it or the schema of the
    path's own representation. Returns the acknowledged source or ``""``.
    """
    if record["location"] == QUERY:
        return str(record["source"] or "")
    if record["location"] == BODY:
        return str(record["source"] or "")
    return ""


def observe_exchange(
    *,
    method: str,
    url: str,
    request_headers: Any,
    request_body: bytes | None,
    status_code: int,
    response_headers: Any,
    response_body: bytes | None,
    target_host: bool | None = None,
) -> bool:
    """Record ONE exchange the campaign sent. Returns ``True`` when counted.

    ``target_host`` — whether the exchange's host is the engagement's
    declared target. ``None`` asks the engagement scope (fail-closed: no
    declared target, nothing recorded); the hook passes the real decision.
    Traffic that is not the target (a model provider, a control-plane
    endpoint) is NEVER supply.
    """
    global _EXCHANGES, _UNCOUNTED_EXCHANGES
    try:
        parts = urlsplit(str(url or ""))
        if target_host is None:
            from webpent.shared.engagement_scope import is_engagement_target_host

            target_host = is_engagement_target_host(parts.hostname or "")
        if not target_host or not parts.hostname:
            with _LOCK:
                _UNCOUNTED_EXCHANGES += 1
            return False
        path = normalize_path(parts.path)
        verb = str(method or "GET").upper()
        req_items = _header_items(request_headers)
        text = _decode(response_body)[:MAX_RESPONSE_SEARCH_CHARS]
        resp_type = _header_value(_header_items(response_headers), "content-type").lower()
        json_response = "json" in resp_type
        cookie_names = [
            pair.partition("=")[0].strip()
            for pair in _header_value(req_items, "cookie").split(";")
            if "=" in pair
        ]
        with _LOCK:
            _EXCHANGES += 1
            # UM-DR-56 (L14): the session this very exchange carried —
            # recorded per path (the last observed wins: the freshest
            # session truth) so the validator can hand the pinned tools
            # the session that reached the surface that produced the
            # candidate. In-process ONLY: never in the snapshot, never
            # in a committed record.
            _session_pairs = _parse_cookie_header(
                _header_value(req_items, "cookie"))
            if _session_pairs:
                _OBSERVED_SESSIONS[path] = _session_pairs
            # UM-DR-57 (W1/E2): the authorization material this very
            # exchange carried — per path, last observed wins, and an
            # anonymous exchange never erases the freshest material.
            _auth_headers = _authorization_headers(req_items)
            if _auth_headers:
                _OBSERVED_SESSION_HEADERS[path] = _auth_headers
            for name, value in parse_qsl(parts.query, keep_blank_values=True):
                if name:
                    reflected = reflection_context(text, value, json_response=json_response)
                    _record(
                        path, QUERY, verb, str(name),
                        # An exchange-proven query parameter is acknowledged:
                        # its value reflected back (the stronger evidence) or
                        # the URL the campaign actually requested (the app's
                        # own routing accepted the parameter).
                        source=SOURCE_REFLECTED if reflected else SOURCE_EXPOSED,
                        sample=str(value)[:MAX_SAMPLE_LENGTH],
                        reflected=reflected,
                    )
            body_fields, body_type = parse_request_body(
                _header_value(req_items, "content-type"), request_body
            )
            for name, value in body_fields.items():
                _record(
                    path, BODY, verb, name, source=SOURCE_REQUEST_BODY, sample=value,
                    reflected=reflection_context(text, value, json_response=json_response),
                    content_type=body_type, body_template=body_fields,
                    excluded_reason=_exclusion(name, method=verb),
                )
            if verb == "GET" and int(status_code) == 200 and json_response \
                    and is_collection_path(path):
                schema = infer_json_schema_fields(text)
                for name, value in schema.items():
                    _record(
                        path, BODY, "POST", name, source=SOURCE_JSON_SCHEMA,
                        sample=value, content_type=CONTENT_TYPE_JSON,
                        body_template=schema, excluded_reason=_exclusion(name, method="POST"),
                    )
            for name in cookie_names:
                _record(path, COOKIE, verb, name)
            for name, _value in req_items:
                if name not in STANDARD_REQUEST_HEADERS:
                    _record(path, HEADER, verb, name)
            for index, segment in enumerate(parts.path.split("/")):
                if segment and is_identifier_like(segment):
                    _record(path, PATH, verb, f"seg{index}", sample=segment)
        return True
    except (AttributeError, KeyError, TypeError, ValueError, RuntimeError):
        # Measurement must never break the transport (the window's law):
        # a recording failure is dropped, never raised.
        return False


def observe_response(response: Any) -> None:
    """The transport hook adapter: one exchange from an httpx Response.

    Reads only what the hook already guaranteed is in memory
    (``response.request`` / ``response.content``). The scope decision is
    delegated to :func:`observe_exchange`'s fail-closed question.
    """
    try:
        request = getattr(response, "request", None)
        url = str(getattr(request, "url", "") or "")
        method = str(getattr(request, "method", "GET") or "GET")
        request_headers = getattr(request, "headers", None)
        request_body = getattr(request, "content", None)
        status_code = int(getattr(response, "status_code", 0) or 0)
        response_headers = getattr(response, "headers", None)
        response_body = getattr(response, "content", None)
        observe_exchange(
            method=method, url=url, request_headers=request_headers,
            request_body=request_body, status_code=status_code,
            response_headers=response_headers, response_body=response_body,
        )
    except (AttributeError, KeyError, TypeError, ValueError, RuntimeError):
        pass


# ---------------------------------------------------------------------------
# the crawl-evidence feeds (shapes are the graph's own recorded ones)
# ---------------------------------------------------------------------------
def _url_parts(url: Any) -> tuple[str, list[tuple[str, str]]] | None:
    """``(normalized path, query pairs)`` from any URL-ish object."""
    text = str(getattr(url, "url", None) or url or "")
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if not parts.path:
        return None
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    return normalize_path(parts.path), pairs


def note_exposed_urls(urls: Iterable[Any]) -> int:
    """Record query parameters the app's OWN pages exposed (links, forms).

    An exposed URL means the app itself put those parameter names in
    front of the client — the campaign didn't invent them.
    """
    count = 0
    with _LOCK:
        for url in urls:
            parsed = _url_parts(url)
            if parsed is None:
                continue
            path, pairs = parsed
            for name, value in pairs:
                if name:
                    _record(path, QUERY, "GET", str(name), source=SOURCE_EXPOSED,
                            sample=str(value)[:MAX_SAMPLE_LENGTH])
                    count += 1
    return count


def note_exposed_forms(forms: Iterable[Any]) -> int:
    """Record a form's inputs as the points its action address carries.

    A GET form's inputs land in the query string; a POST form's inputs
    are the request body (the crawl holds ``data`` — the observed field
    structure, never submitted by this measurement).
    """
    count = 0
    with _LOCK:
        for form in forms:
            if not isinstance(form, Mapping):
                continue
            action = form.get("action") or form.get("url") or ""
            parsed = _url_parts(action)
            if parsed is None:
                continue
            path, pairs = parsed
            method = str(form.get("method") or "GET").upper()
            data = form.get("data") or {}
            if not isinstance(data, Mapping):
                data = {}
            if method == "POST":
                fields = {
                    str(key): _sample_of(value) for key, value in data.items()
                }
                for name in fields:
                    _record(
                        path, BODY, "POST", name, source=SOURCE_EXPOSED,
                        sample=fields[name], content_type=CONTENT_TYPE_FORM,
                        body_template=fields,
                        excluded_reason=_exclusion(name, method="POST"),
                    )
                    count += 1
            else:
                merged = {str(name): str(value) for name, value in pairs}
                merged.update({str(k): _sample_of(v) for k, v in data.items()})
                for name, value in merged.items():
                    _record(path, QUERY, method or "GET", name, source=SOURCE_EXPOSED,
                            sample=str(value)[:MAX_SAMPLE_LENGTH])
                    count += 1
    return count


def note_openapi_routes(routes: Iterable[Any]) -> int:
    """Record an OpenAPI route's declared parameters and body fields.

    ``in: query`` parameters are query points; ``in: path`` a path point;
    the route's ``body_fields`` (recorded JSON-first by the ingestor)
    are body points. The specification is the app's own declaration —
    the strongest ``exposed_by_app`` evidence there is.
    """
    count = 0
    with _LOCK:
        for route in routes:
            if not isinstance(route, Mapping):
                continue
            parsed = _url_parts(route.get("url") or route.get("path") or "")
            if parsed is None:
                continue
            path, _pairs = parsed
            method = str(route.get("method") or "GET").upper()
            params = route.get("params") or []
            if isinstance(params, Mapping):
                params = [params]
            for param in params:
                if not isinstance(param, Mapping):
                    continue
                name = str(param.get("name") or "")
                where = str(param.get("in") or "query").lower()
                if not name:
                    continue
                if where == "path":
                    _record(path, PATH, method, name, source=SOURCE_EXPOSED)
                else:
                    _record(path, QUERY, method, name, source=SOURCE_EXPOSED)
                count += 1
            body_fields = route.get("body_fields") or []
            if isinstance(body_fields, Mapping):
                body_fields = list(body_fields)
            fields: dict[str, str] = {}
            for field in body_fields:
                if isinstance(field, Mapping) and field.get("name"):
                    fields[str(field["name"])] = _sample_of(field.get("sample", ""))
                elif isinstance(field, str):
                    fields[field] = ""
            if method == "POST" and fields:
                for name in fields:
                    _record(
                        path, BODY, "POST", name, source=SOURCE_EXPOSED,
                        sample=fields[name], content_type=CONTENT_TYPE_JSON,
                        body_template=fields,
                        excluded_reason=_exclusion(name, method="POST"),
                    )
                    count += 1
    return count


def note_probe_discoveries(items: Iterable[Any]) -> int:
    """Record probe-discovered parameters (behavioural differential)."""
    count = 0
    with _LOCK:
        for item in items:
            if not isinstance(item, Mapping):
                continue
            name = str(item.get("param") or item.get("name") or "")
            parsed = _url_parts(item.get("url") or "")
            if not name or parsed is None:
                continue
            path, _pairs = parsed
            _record(path, QUERY, "GET", name, source=SOURCE_PROBE_DIFFERENTIAL)
            _PROBE_DIFFERENTIALS.add((path, name))
            count += 1
    return count


def feed_from_crawled_data(crawled_data: Mapping[str, Any] | None) -> dict[str, int]:
    """Feed the crawl evidence the validator already holds into the ledger.

    Returns the number of records each feed accepted (measurement for the
    log line; the counts themselves come from :func:`snapshot`).
    """
    if not isinstance(crawled_data, Mapping):
        return {"exposed_urls": 0, "forms": 0, "openapi_routes": 0, "probes": 0}
    return {
        "exposed_urls": note_exposed_urls(crawled_data.get("endpoints") or []),
        "forms": note_exposed_forms(crawled_data.get("forms") or []),
        "openapi_routes": note_openapi_routes(crawled_data.get("openapi_routes") or []),
        "probes": note_probe_discoveries(crawled_data.get("hidden_parameters") or []),
    }


# ---------------------------------------------------------------------------
# the single counting points
# ---------------------------------------------------------------------------
def _is_text_sample(sample: str) -> bool:
    return bool(sample) and not sample.isdigit() and sample not in ("true", "false")


def derivable_points(path: str) -> list[dict[str, Any]]:
    """Acknowledged, non-excluded query/body supply for ``path``, in
    derivation order.

    Query points first (an exchange-proven parameter outranks an
    inferred one), then body points: text samples before
    numeric/boolean/empty ones, and otherwise the order the evidence
    arrived in. Each point is a copy — callers never touch the ledger
    through it.
    """
    normalized = normalize_path(path)
    with _LOCK:
        ranked: list[tuple[tuple[int, int], dict[str, Any]]] = []
        for order, (key, record) in enumerate(_POINTS.items()):
            if key[0] != normalized or record["location"] not in DERIVABLE_LOCATIONS:
                continue
            source = _acknowledged_source(normalized, record)
            if not source or record["excluded_reason"]:
                continue
            sample = str(record.get("sample", ""))
            rank = (
                0 if record["location"] == QUERY else 1,
                0 if _is_text_sample(sample) else 1,
            )
            point = dict(record)
            point["source"] = source
            point["derivable"] = True
            ranked.append((rank + (order,), point))
        ranked.sort(key=lambda item: item[0])
        return [dict(point) for _rank, point in ranked]


def unacknowledged_count(path: str) -> int:
    """How many observations on ``path`` are NOT derivable supply.

    The honest remainder: server-managed fields, non-POST bodies,
    cookies, headers, path segments — recorded for the record's
    ``unacknowledged_observations`` so the snapshot never hides what it
    saw but could not use.
    """
    normalized = normalize_path(path)
    with _LOCK:
        count = 0
        for key, record in _POINTS.items():
            if key[0] != normalized:
                continue
            if (
                record["location"] not in DERIVABLE_LOCATIONS
                or record["excluded_reason"]
                or not _acknowledged_source(normalized, record)
            ):
                count += 1
        return count


def note_candidate(has_points: bool) -> None:
    """The transformer's counting point: one api_issue candidate seen,
    with or without a derivable injection point."""
    with _LOCK:
        _CANDIDATES["seen"] += 1
        if has_points:
            _CANDIDATES["with_injection_points"] += 1
        else:
            _CANDIDATES["without_injection_point"] += 1


def note_tool_invocation(tool: str) -> None:
    """One real tool invocation — called at each wrapper's entry, right
    after the engagement-scope preflight passed (a denied run is not an
    invocation)."""
    with _LOCK:
        name = str(tool or "").lower()
        _TOOL_INVOCATIONS[name] = _TOOL_INVOCATIONS.get(name, 0) + 1


#: The verdict fields the ledger keeps per finding — a function of the
#: finding the validator produced, never of a clock.
VERDICT_FIELDS: tuple[str, ...] = (
    "vuln_class",
    "tool",
    "deterministic_marker",
    "confidence_level",
    "promotion_guard_reason",
    "validation_failure_reason",
    # UM-DR-56 (E1/E3): the named 401 sub-cause — "no_observed_session"
    # (nothing to thread: the campaign itself is anonymous) or
    # "session_threaded_server_rejected" (the observed session rode the
    # tool's requests and the server still said no). None for every
    # non-auth failure: the closed failure-reason vocabulary the
    # optimizer consumes is untouched.
    "auth_cause",
    "url",
    "request_method",
    "target_param",
    "derived",
    "derivation_rule",
    "supply_location",
    "supply_source",
    "body_content_type",
)


def note_tool_verdict(verdict: Mapping[str, Any]) -> None:
    """Record what the pinned tool said about ONE finding.

    The validator calls this for every finding that carries a
    ``validator_tool`` after validation. The record is keyed by finding
    id and the last verdict wins, so a re-validated finding is counted
    once. The tool's own judgement (``deterministic_marker``) is kept
    beside the promotion outcome (``confidence_level``,
    ``promotion_guard_reason``) — the two are measured independently.
    """
    finding_id = str(verdict.get("finding_id") or "")
    if not finding_id:
        return
    record = {key: verdict.get(key) for key in VERDICT_FIELDS}
    record["finding_id"] = finding_id
    with _LOCK:
        _TOOL_VERDICTS[finding_id] = record


def snapshot() -> dict[str, Any]:
    """The measured supply record (schema :data:`SCHEMA`). Pure read."""
    with _LOCK:
        by_location: dict[str, int] = dict.fromkeys(LOCATIONS, 0)
        by_source: dict[str, int] = {}
        reflections = 0
        unacknowledged = 0
        derivable = 0
        excluded = 0
        for key, record in _POINTS.items():
            by_location[record["location"]] += 1
            if record["reflected"]:
                reflections += 1
            if record["location"] not in DERIVABLE_LOCATIONS:
                continue
            if record["excluded_reason"]:
                excluded += 1
                continue
            source = _acknowledged_source(key[0], record)
            if not source:
                unacknowledged += 1
                continue
            derivable += 1
            by_source[source] = by_source.get(source, 0) + 1
        return {
            "schema": SCHEMA,
            "exchanges_observed": _EXCHANGES,
            "exchanges_outside_target": _UNCOUNTED_EXCHANGES,
            "injection_points_recorded": derivable,
            "observations_recorded": len(_POINTS),
            "by_location": dict(by_location),
            "by_source": dict(sorted(by_source.items())),
            "reflections_recorded": reflections,
            "unacknowledged_observations": unacknowledged,
            "excluded_fields_recorded": excluded,
            "candidates": dict(_CANDIDATES),
            "tool_invocations": {
                "sqlmap": _TOOL_INVOCATIONS.get("sqlmap", 0),
                "dalfox": _TOOL_INVOCATIONS.get("dalfox", 0),
            },
            # the pinned tools' verdicts, one per finding that reached a
            # tool (sorted by finding id — never by time)
            "tool_verdicts": [
                dict(_TOOL_VERDICTS[key]) for key in sorted(_TOOL_VERDICTS)
            ],
            "determinism": (
                "every count is a function of the request sequence and the "
                "recorded evidence (L8) — never of a clock"
            ),
        }


__all__ = [
    "CONTENT_TYPE_FORM",
    "CONTENT_TYPE_JSON",
    "DERIVABLE_LOCATIONS",
    "EXCLUDED_FIELD_REASON",
    "LOCATIONS",
    "MAX_SCHEMA_FIELDS",
    "NON_POST_BODY_REASON",
    "SCHEMA",
    "SERVER_MANAGED_FIELDS",
    "SOURCES",
    "STANDARD_REQUEST_HEADERS",
    "VERDICT_FIELDS",
    "derivable_points",
    "feed_from_crawled_data",
    "infer_json_schema_fields",
    "is_collection_path",
    "is_identifier_like",
    "note_candidate",
    "note_exposed_forms",
    "note_exposed_urls",
    "note_openapi_routes",
    "note_probe_discoveries",
    "note_tool_invocation",
    "note_tool_verdict",
    "normalize_path",
    "observed_session_cookies",
    "observed_session_headers",
    "observe_exchange",
    "observe_response",
    "parse_request_body",
    "reflection_context",
    "reset",
    "snapshot",
    "unacknowledged_count",
]
