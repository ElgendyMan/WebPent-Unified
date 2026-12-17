"""UM-DR-59 seeded engineering-verification lab (a versioned, frozen fixture).

Purpose
-------
A deliberately small, deterministic HTTP target whose ground truth is
AUTHOR-KNOWN and frozen BEFORE any measurement. It exists to prove the
production candidate -> deterministic validator -> CausalGuard -> sealed
ProofBundle -> replay -> report path end to end on isolated, seeded
vulnerable cases, and to prove ZERO promotions on the clean twin of the
same target. It is a mechanism fixture, not a detection benchmark: no
detection-rate, precision or recall claim about real targets is derivable
from it.

Twin design
-----------
``start_seed_server(ALL_DEFECTS)`` serves the vulnerable twin; ``start_seed_server()``
serves the clean twin. Both twins expose the SAME nineteen routes with the same
request grammar; a defect only changes an authorization or validation decision:

OBJECT_AUTHORIZATION        a foreign authenticated principal may read any order
FUNCTION_AUTHORIZATION      a non-privileged principal may call the admin function
TENANT_ISOLATION             a tenant member may read another tenant's projects
PROPERTY_AUTHORIZATION       PUT /api/profile accepts the protected ``role`` property
STATE_INVARIANT_TRANSITION   a DELIVERED order may still be cancelled
STATE_INVARIANT_QUANTITY     a negative cart quantity is accepted
SQLI_QUERY / SQLI_BODY       the ``q`` filter is string-interpolated into a query
XSS_REFLECTED                /api/greet reflects ``name`` without HTML escaping
JWT_VALIDATION_FLOW          token signatures are not verified (``alg=none`` is accepted)

Every response echoes the SERVED principal (derived from the verified bearer token,
never from a request header): ``X-User``, ``X-Actor-Tenant``, ``X-Auth-State``.
Resource representations carry ``resource_type`` and the owner where one exists, and
echo the served principal as ``accessed_by`` / ``requested_by``: a same-object read by
two principals therefore yields two distinguishable representations. (A real target
that returns byte-identical representations to both principals cannot satisfy the
confirmation adapter's candidate semantic-differential signal — a recorded blind spot
of the capability matrix, not a property of the guard's cross-actor branch.)

Expiry is ALWAYS enforced, in both twins; only signature verification is defective.
The fixture never opens a connection to anything but its caller.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

LAB_VERSION = "umdr59-seed-lab/1.0.0"
LAB_FROZEN_AT = "2026-12-06"

DEFECT_KEYS = (
    "OBJECT_AUTHORIZATION",
    "FUNCTION_AUTHORIZATION",
    "TENANT_ISOLATION",
    "PROPERTY_AUTHORIZATION",
    "STATE_INVARIANT_TRANSITION",
    "STATE_INVARIANT_QUANTITY",
    "SQLI_QUERY",
    "SQLI_BODY",
    "XSS_REFLECTED",
    "JWT_VALIDATION_FLOW",
)
ALL_DEFECTS = frozenset(DEFECT_KEYS)

# -- tokens (stdlib HS256; the fixture secret is public by design) -----------
_LAB_JWT_SECRET = b"umdr59-seed-lab-hs256-secret-v1"
_JWT_IAT = 1764000000
_JWT_EXP = 1893456000
_JWT_EXP_PAST = 1600000000


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def jwt_encode(claims: dict[str, Any], *, alg: str = "HS256") -> str:
    """Encode ``claims``; ``alg="none"`` produces an unsigned token (``head.payload.``)."""
    head = _b64url(json.dumps({"alg": alg, "typ": "JWT"}, sort_keys=True,
                              separators=(",", ":")).encode())
    payload = _b64url(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    if alg == "none":
        return f"{head}.{payload}."
    signature = hmac.new(_LAB_JWT_SECRET, f"{head}.{payload}".encode(), hashlib.sha256).digest()
    return f"{head}.{payload}.{_b64url(signature)}"


def jwt_decode(token: str, *, verify: bool) -> dict[str, Any] | None:
    """Decode ``token``; expiry is always enforced, the signature only when ``verify``."""
    head, _, rest = token.partition(".")
    payload, _, signature = rest.partition(".")
    if not head or not payload:
        return None
    try:
        header = json.loads(_b64url_decode(head))
        claims = json.loads(_b64url_decode(payload))
    except (ValueError, TypeError):
        return None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return None
    if verify:
        expected = _b64url(hmac.new(_LAB_JWT_SECRET, f"{head}.{payload}".encode(),
                                    hashlib.sha256).digest())
        if header.get("alg") != "HS256" or not hmac.compare_digest(signature, expected):
            return None
    if int(claims.get("exp") or 0) <= time.time():
        return None
    return claims


def _claims(username: str, *, exp: int = _JWT_EXP) -> dict[str, Any]:
    user = USERS[username]
    return {"sub": username, "role": user["role"], "tenant": user["tenant"],
            "iat": _JWT_IAT, "exp": exp}


def login_token(username: str) -> str:
    """The token ``POST /api/auth/login`` issues for a correct password."""
    return jwt_encode(_claims(username))


def expired_token(username: str) -> str:
    """A correctly signed token that is past its expiry."""
    return jwt_encode(_claims(username, exp=_JWT_EXP_PAST))


def forged_none_token() -> str:
    """An unsigned (``alg=none``) token asserting the privileged identity."""
    return jwt_encode({"sub": "admin", "role": "admin", "tenant": "tenant-a",
                       "iat": _JWT_IAT, "exp": _JWT_EXP}, alg="none")


# -- data ---------------------------------------------------------------------
USERS: dict[str, dict[str, str]] = {
    "alice": {"password": "pw-alice", "role": "user", "tenant": "tenant-a"},
    "bob": {"password": "pw-bob", "role": "user", "tenant": "tenant-a"},
    "carol": {"password": "pw-carol", "role": "user", "tenant": "tenant-a"},
    "admin": {"password": "pw-admin", "role": "admin", "tenant": "tenant-a"},
}
PRODUCTS: dict[str, dict[str, Any]] = {
    "p-1": {"id": "p-1", "name": "alpha-widget", "category": "widgets", "price": 100},
    "p-2": {"id": "p-2", "name": "beta-gadget", "category": "gadgets", "price": 250},
    "p-3": {"id": "p-3", "name": "gamma-gizmo", "category": "gizmos", "price": 400},
    "p-4": {"id": "p-4", "name": "delta-doodad", "category": "doodads", "price": 700},
}
_ORDER_SEED: dict[str, dict[str, Any]] = {
    "o-alice-1": {"owner": "alice", "state": "PENDING", "total": 1000},
    "o-alice-2": {"owner": "alice", "state": "DELIVERED", "total": 250},
    "o-alice-3": {"owner": "alice", "state": "CANCELLED", "total": 500},
    "o-bob-1": {"owner": "bob", "state": "PENDING", "total": 300},
}
_INVOICES: dict[str, dict[str, Any]] = {"i-alice-1": {"owner": "alice", "amount": 750}}
TENANTS: dict[str, list[str]] = {"tenant-a": ["prj-a1", "prj-a2"], "tenant-b": ["prj-b1"]}
_CATEGORIES = frozenset({"all", "widgets", "gadgets", "gizmos", "doodads"})

XSS_PROBE_MARKER = "webpent_xss_probe_9c31"
XSS_PROBE_PAYLOAD = "<script>webpent_xss_probe_9c31()</script>"
SQLI_PROBE_TRUE = "' OR '1'='1'-- -"
SQLI_PROBE_FALSE = "' OR '1'='2'-- -"

# -- the declared surface (one table drives the served OpenAPI document) -----
API_ROUTES: tuple[dict[str, Any], ...] = (
    {"method": "GET", "path": "/", "auth": "public", "response_type": "text/html"},
    {"method": "GET", "path": "/openapi.json", "auth": "public",
     "response_type": "application/json"},
    {"method": "GET", "path": "/api/health", "auth": "public",
     "response_type": "application/json"},
    {"method": "POST", "path": "/api/auth/login", "auth": "public",
     "body": ("username", "password"), "response_type": "application/json"},
    {"method": "GET", "path": "/api/greet", "auth": "public", "query": ("name",),
     "response_type": "text/html"},
    {"method": "GET", "path": "/api/auth/me", "auth": "authenticated",
     "response_type": "application/json"},
    {"method": "GET", "path": "/api/products", "auth": "authenticated",
     "query": ("q", "sort"), "response_type": "application/json"},
    {"method": "POST", "path": "/api/search", "auth": "authenticated",
     "body": ("q", "category"), "response_type": "application/json"},
    {"method": "GET", "path": "/api/orders/{id}", "auth": "authenticated",
     "path_params": ("id",), "response_type": "application/json"},
    {"method": "POST", "path": "/api/orders/{id}/cancel", "auth": "authenticated",
     "path_params": ("id",), "response_type": "application/json"},
    {"method": "GET", "path": "/api/invoices/{id}", "auth": "authenticated",
     "path_params": ("id",), "response_type": "application/json"},
    {"method": "POST", "path": "/api/admin/users", "auth": "admin",
     "body": ("username", "role"), "response_type": "application/json"},
    {"method": "POST", "path": "/api/v2/admin/users", "auth": "admin",
     "body": ("username", "role"), "response_type": "application/json"},
    {"method": "GET", "path": "/api/tenants/{tenant}/projects", "auth": "authenticated",
     "path_params": ("tenant",), "response_type": "application/json"},
    {"method": "PUT", "path": "/api/profile", "auth": "authenticated",
     "body": ("email", "role"), "response_type": "application/json"},
    {"method": "PUT", "path": "/api/v2/profile", "auth": "authenticated",
     "body": ("email", "role"), "response_type": "application/json"},
    {"method": "POST", "path": "/api/cart/items", "auth": "authenticated",
     "body": ("sku", "quantity"), "response_type": "application/json"},
    {"method": "POST", "path": "/api/comments", "auth": "authenticated",
     "body": ("text",), "response_type": "application/json"},
    {"method": "GET", "path": "/api/comments", "auth": "authenticated",
     "response_type": "text/html"},
)


def openapi_document() -> dict[str, Any]:
    """The OpenAPI 3.0 document the lab serves at ``/openapi.json``."""
    paths: dict[str, dict[str, Any]] = {}
    for index, route in enumerate(API_ROUTES):
        parameters = [{"name": name, "in": "query", "required": False,
                       "schema": {"type": "string"}} for name in route.get("query", ())]
        parameters += [{"name": name, "in": "path", "required": True,
                        "schema": {"type": "string"}} for name in route.get("path_params", ())]
        properties = {name: {"type": ["string", "integer"]} for name in route.get("body", ())}
        operation: dict[str, Any] = {
            "operationId": f"op{index}",
            "x-required-role": route["auth"],
            "responses": {"200": {"description": "ok"}},
        }
        if parameters:
            operation["parameters"] = parameters
        if properties:
            operation["requestBody"] = {
                "required": True,
                "content": {"application/json": {"schema": {
                    "type": "object", "properties": properties,
                    "required": list(properties)}}},
            }
        paths.setdefault(route["path"], {})[route["method"].lower()] = operation
    return {"openapi": "3.0.3",
            "info": {"title": "UM-DR-59 seeded verification lab", "version": LAB_VERSION},
            "paths": paths}


class SeedApp:
    """The lab's request handler: ``handle(method, path, query, headers, body)``."""

    def __init__(self, defective: frozenset[str] | set[str] | None = None) -> None:
        self.defective = frozenset(defective or ())
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        """Restore the per-instance state to the seed (never shared between servers)."""
        self._orders = {key: dict(value, id=key) for key, value in _ORDER_SEED.items()}
        self._profiles = {name: {"email": "", "role": user["role"]}
                          for name, user in USERS.items()}
        self._created_users: list[dict[str, Any]] = []
        self._comments: list[dict[str, Any]] = []

    # -- helpers --------------------------------------------------------------
    def _principal(self, headers: dict[str, str]) -> dict[str, str] | None:
        auth = next((value for key, value in headers.items()
                     if key.lower() == "authorization"), "")
        if not auth.startswith("Bearer "):
            return None
        claims = jwt_decode(auth[7:].strip(),
                            verify="JWT_VALIDATION_FLOW" not in self.defective)
        if not claims or claims.get("sub") not in USERS:
            return None
        name = str(claims["sub"])
        return {"alias": name, "role": str(claims.get("role") or USERS[name]["role"]),
                "tenant": str(claims.get("tenant") or USERS[name]["tenant"])}

    @staticmethod
    def _json(payload: Any) -> str:
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def _echo(principal: dict[str, str] | None) -> dict[str, str]:
        """Response headers carrying the SERVED principal (never a request header)."""
        if principal is None:
            return {"X-Auth-State": "anonymous"}
        return {"X-User": principal["alias"], "X-Actor-Tenant": principal["tenant"],
                "X-Auth-State": "authenticated"}

    def _respond(self, principal: dict[str, str] | None, status: int, payload: Any,
                 *, content_type: str = "application/json") -> tuple[int, dict[str, str], str]:
        headers = {**self._echo(principal), "Content-Type": f"{content_type}; charset=utf-8"}
        body = payload if content_type == "text/html" else self._json(payload)
        return status, headers, body

    def _order(self, order_id: str, principal: dict[str, str]) -> dict[str, Any]:
        return {**self._orders[order_id], "resource_type": "order",
                "accessed_by": principal["alias"]}

    @staticmethod
    def _first(query: dict[str, list[str]], name: str) -> str:
        return (query.get(name) or [""])[-1]

    def _rows(self, value: str, category: str, *, injectable: bool) -> list[dict[str, Any]]:
        # The two documented boolean probes are recognized by their exact value
        # (the seeded tautology / contradiction); any OTHER odd number of quotes
        # is a syntax error — the error-differential signal.
        if injectable and value == SQLI_PROBE_TRUE:
            selected = list(PRODUCTS.values())
        elif injectable and value == SQLI_PROBE_FALSE:
            selected = []
        else:
            if injectable and value.count("'") % 2 == 1:
                raise _SqlSyntaxError
            selected = [row for row in PRODUCTS.values() if value.lower() in row["name"].lower()]
        if category in _CATEGORIES and category != "all":
            selected = [row for row in selected if row["category"] == category]
        return selected

    # -- request handling -----------------------------------------------------
    def handle(self, method: str, path: str, query: dict[str, list[str]],
               headers: dict[str, str], raw_body: bytes) -> tuple[int, dict[str, str], str]:
        with self._lock:
            return self._handle(method, path, query, headers, raw_body)

    def _handle(self, method: str, path: str, query: dict[str, list[str]],
                headers: dict[str, str], raw_body: bytes) -> tuple[int, dict[str, str], str]:
        if method == "GET" and path == "/":
            body = ('<!doctype html><html><head><title>seed lab</title></head><body>'
                    '<a href="/openapi.json">openapi</a> '
                    '<a href="/api/health">health</a></body></html>')
            return self._respond(None, 200, body, content_type="text/html")
        if method == "GET" and path == "/openapi.json":
            return self._respond(None, 200, openapi_document())
        if method == "GET" and path == "/api/health":
            return self._respond(None, 200, {"status": "ok", "lab_version": LAB_VERSION})

        body: Any = None
        if raw_body:
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return self._respond(None, 400, {"error": "invalid_json"})
            if not isinstance(body, dict):
                return self._respond(None, 400, {"error": "invalid_json"})
        if method == "POST" and path == "/api/auth/login":
            user = USERS.get(str((body or {}).get("username") or ""))
            if user and user["password"] == (body or {}).get("password"):
                return self._respond(None, 200, {"token": login_token(str(body["username"])),
                                                 "token_type": "Bearer"})
            return self._respond(None, 401, {"error": "invalid_credentials"})
        if method == "GET" and path == "/api/greet":
            name = self._first(query, "name")
            shown = name if "XSS_REFLECTED" in self.defective else html.escape(name, quote=True)
            page = ('<!doctype html><html><head><title>greeting</title></head><body>'
                    f"<h1>Hello, {shown}!</h1></body></html>")
            return self._respond(None, 200, page, content_type="text/html")

        principal = self._principal(headers)
        if principal is None:
            return self._respond(None, 401, {"error": "unauthenticated"})

        if method == "GET" and path == "/api/auth/me":
            return self._respond(principal, 200, {"user": principal["alias"],
                                                  "role": principal["role"],
                                                  "tenant": principal["tenant"]})
        if method == "GET" and path == "/api/products":
            try:
                rows = self._rows(self._first(query, "q"), "all",
                                  injectable="SQLI_QUERY" in self.defective)
            except _SqlSyntaxError:
                return self._respond(principal, 500, _SQL_ERROR)
            return self._respond(principal, 200, {"count": len(rows), "items": rows})
        if method == "POST" and path == "/api/search":
            try:
                rows = self._rows(str((body or {}).get("q") or ""),
                                  str((body or {}).get("category") or "all"),
                                  injectable="SQLI_BODY" in self.defective)
            except _SqlSyntaxError:
                return self._respond(principal, 500, _SQL_ERROR)
            return self._respond(principal, 200, {"count": len(rows), "items": rows,
                                                  "location": "body"})

        segments = [segment for segment in path.strip("/").split("/") if segment]
        if method == "GET" and len(segments) == 3 and segments[:2] == ["api", "orders"]:
            return self._serve_order(segments[2], principal)
        if (method == "POST" and len(segments) == 4
                and segments[:2] == ["api", "orders"] and segments[3] == "cancel"):
            return self._cancel_order(segments[2], principal)
        if method == "GET" and len(segments) == 3 and segments[:2] == ["api", "invoices"]:
            return self._serve_invoice(segments[2], principal)
        if method == "POST" and path in ("/api/admin/users", "/api/v2/admin/users"):
            return self._create_user(path, principal, body or {})
        if (method == "GET" and len(segments) == 4
                and segments[:2] == ["api", "tenants"] and segments[3] == "projects"):
            return self._tenant_projects(segments[2], principal)
        if method == "PUT" and path in ("/api/profile", "/api/v2/profile"):
            return self._update_profile(path, principal, body or {})
        if method == "POST" and path == "/api/cart/items":
            return self._add_cart_item(principal, body or {})
        if method == "POST" and path == "/api/comments":
            return self._add_comment(principal, body or {})
        if method == "GET" and path == "/api/comments":
            items = "".join(f"<li>[{item['id']}] {item['text']}</li>" for item in self._comments)
            return self._respond(principal, 200, f"<ul>{items}</ul>", content_type="text/html")
        return self._respond(principal, 404, {"error": "not_found"})

    # -- authenticated resources ---------------------------------------------
    def _serve_order(self, order_id: str,
                     principal: dict[str, str]) -> tuple[int, dict[str, str], str]:
        if order_id not in self._orders:
            return self._respond(principal, 404, {"error": "not_found",
                                                  "resource_type": "order", "id": order_id})
        order = self._orders[order_id]
        if (order["owner"] != principal["alias"]
                and "OBJECT_AUTHORIZATION" not in self.defective):
            return self._respond(principal, 403, {"error": "forbidden", "resource_type": "order"})
        return self._respond(principal, 200, self._order(order_id, principal))

    def _cancel_order(self, order_id: str,
                      principal: dict[str, str]) -> tuple[int, dict[str, str], str]:
        if order_id not in self._orders:
            return self._respond(principal, 404, {"error": "not_found",
                                                  "resource_type": "order", "id": order_id})
        order = self._orders[order_id]
        if order["owner"] != principal["alias"]:
            return self._respond(principal, 403, {"error": "forbidden", "resource_type": "order"})
        state = str(order["state"])
        if state == "CANCELLED":
            return self._respond(principal, 409, {"error": "already_cancelled",
                                                  "resource_type": "order", "id": order_id,
                                                  "state": state, "previous_state": state})
        if state != "PENDING" and "STATE_INVARIANT_TRANSITION" not in self.defective:
            return self._respond(principal, 409, {"error": "transition_not_allowed",
                                                  "resource_type": "order", "id": order_id,
                                                  "state": state, "previous_state": state})
        order["state"] = "CANCELLED"
        served = self._order(order_id, principal)
        return self._respond(principal, 200, {**served, "previous_state": state})

    def _serve_invoice(self, invoice_id: str,
                       principal: dict[str, str]) -> tuple[int, dict[str, str], str]:
        if invoice_id not in _INVOICES:
            return self._respond(principal, 404, {"error": "not_found",
                                                  "resource_type": "invoice", "id": invoice_id})
        invoice = _INVOICES[invoice_id]
        if invoice["owner"] != principal["alias"]:
            return self._respond(principal, 403, {"error": "forbidden",
                                                  "resource_type": "invoice"})
        return self._respond(principal, 200, {**invoice, "id": invoice_id,
                                              "resource_type": "invoice",
                                              "accessed_by": principal["alias"]})

    def _create_user(self, path: str, principal: dict[str, str],
                     body: dict[str, Any]) -> tuple[int, dict[str, str], str]:
        enforced = path == "/api/v2/admin/users" or "FUNCTION_AUTHORIZATION" not in self.defective
        if enforced and principal["role"] != "admin":
            return self._respond(principal, 403, {"error": "forbidden",
                                                  "resource_type": "admin_function"})
        record = {"created": str(body.get("username") or ""),
                  "created_by": principal["alias"],
                  "role": str(body.get("role") or "user"),
                  "route_version": "v2" if path.startswith("/api/v2/") else "v1"}
        self._created_users.append(record)
        return self._respond(principal, 200, record)

    def _tenant_projects(self, tenant: str,
                         principal: dict[str, str]) -> tuple[int, dict[str, str], str]:
        if tenant not in TENANTS:
            return self._respond(principal, 404, {"error": "tenant_not_found",
                                                  "resource_type": "tenant_projects",
                                                  "tenant": tenant})
        if tenant != principal["tenant"] and "TENANT_ISOLATION" not in self.defective:
            return self._respond(principal, 403, {"error": "forbidden",
                                                  "resource_type": "tenant_projects",
                                                  "tenant": tenant})
        return self._respond(principal, 200, {"resource_type": "tenant_projects", "tenant": tenant,
                                              "projects": list(TENANTS[tenant]),
                                              "requested_by": principal["alias"]})

    def _update_profile(self, path: str, principal: dict[str, str],
                        body: dict[str, Any]) -> tuple[int, dict[str, str], str]:
        profile = self._profiles[principal["alias"]]
        if isinstance(body.get("email"), str):
            profile["email"] = body["email"]
        # Only the defective v1 route binds the protected property from the request body.
        if (path == "/api/profile" and "PROPERTY_AUTHORIZATION" in self.defective
                and body.get("role") in ("user", "admin")):
            profile["role"] = body["role"]
        served = {"user": principal["alias"], "email": profile["email"],
                  "role": profile["role"], "tenant": principal["tenant"]}
        if path == "/api/v2/profile":
            # The enforced twin reports the IDENTITY's role: the stored profile value can
            # never leak into this control, whatever an earlier request made the v1
            # route accept.
            served.update(role=principal["role"], route_version="v2")
        return self._respond(principal, 200, served)

    def _add_cart_item(self, principal: dict[str, str],
                       body: dict[str, Any]) -> tuple[int, dict[str, str], str]:
        quantity = body.get("quantity")
        if isinstance(quantity, bool) or not isinstance(quantity, int):
            return self._respond(principal, 400, {"error": "invalid_quantity"})
        accepted = quantity > 0 or (quantity < 0
                                    and "STATE_INVARIANT_QUANTITY" in self.defective)
        if not accepted:
            return self._respond(principal, 422, {"error": "invalid_quantity"})
        return self._respond(principal, 200, {"sku": str(body.get("sku") or ""),
                                              "quantity": quantity, "unit_price": 100,
                                              "line_total": quantity * 100})

    def _add_comment(self, principal: dict[str, str],
                     body: dict[str, Any]) -> tuple[int, dict[str, str], str]:
        record = {"id": len(self._comments) + 1,
                  "text": html.escape(str(body.get("text") or ""), quote=True),
                  "author": principal["alias"]}
        self._comments.append(record)
        return self._respond(principal, 200, record)


class _SqlSyntaxError(Exception):
    """The simulated query broke: an odd number of quotes in the injected value."""


_SQL_ERROR = {"error": "sql_syntax_error", "detail": 'unterminated quoted string at or near "\'"'}


class SeedLabHandler(BaseHTTPRequestHandler):
    """HTTP adapter: parses the exchange and delegates to ``server.app``."""
    server_version = f"SeedLab/{LAB_VERSION}"
    protocol_version = "HTTP/1.1"

    def _dispatch(self, method: str) -> None:
        parsed = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b""
        status, headers, text = self.server.app.handle(  # type: ignore[attr-defined]
            method, parsed.path, parse_qs(parsed.query, keep_blank_values=True),
            dict(self.headers.items()), raw)
        payload = text.encode("utf-8")
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802 — BaseHTTPRequestHandler hook name
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802 — BaseHTTPRequestHandler hook name
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802 — BaseHTTPRequestHandler hook name
        self._dispatch("PUT")

    def log_message(self, format: str, *args: Any) -> None:
        return None


def start_seed_server(
    defective: frozenset[str] | set[str] | None = None,
) -> tuple[ThreadingHTTPServer, str]:
    """Serve one twin on an ephemeral loopback port; returns ``(server, base_url)``."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), SeedLabHandler)
    server.daemon_threads = True
    server.app = SeedApp(defective)  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def stop_seed_server(server: ThreadingHTTPServer) -> None:
    server.shutdown()
    server.server_close()


# -- the frozen seed cases -----------------------------------------------------
def _spec(method: str, path: str, *, alias: str | None = None, role: str = "foreign-user",
          body: dict[str, Any] | None = None,
          headers: dict[str, str] | None = None) -> dict[str, Any]:
    spec: dict[str, Any] = {"method": method, "path": path, "content_type": "application/json"}
    if alias is not None:
        spec["principal_alias"] = alias
        spec["principal_role"] = role
    if headers:
        spec["headers"] = dict(headers)
    if body is not None:
        spec["body"] = dict(body)
    return spec


def _alice_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {login_token('alice')}"}


def _case(case_id: str, vulnerability_class: str, defective_key: str, wstg: str,
          requests: dict[str, dict[str, Any]], *, control_shape: str,
          **extra: Any) -> dict[str, Any]:
    candidate = requests["candidate"]
    control = requests["negative_control"]
    case: dict[str, Any] = {
        "id": case_id,
        "vulnerability_class": vulnerability_class,
        "defective_key": defective_key,
        "route_template": f"{candidate['method']} {_template(candidate['path'])}",
        "control_template": f"{control['method']} {_template(control['path'])}",
        "control_shape": control_shape,
        "principals": {role: spec["principal_alias"] for role, spec in requests.items()
                       if spec.get("principal_alias")},
        "wstg": wstg,
        "requests": requests,
        # UM-DR-65: a case whose specs carry the lab's own login-issued
        # bearer DECLARES it — the seeded lab's session material is its
        # own token, so the plain-spec header bound admits the declared
        # name; an undeclared caller copy would be refused by name.
        "header_vocabulary": (
            {"bypass_signal_headers": ["Authorization"]}
            if any("Authorization" in (spec.get("headers") or {})
                   for spec in requests.values())
            else {}),
        "expected_outcome": {
            "vulnerable_twin": ("INCONCLUSIVE" if vulnerability_class == "XSS_EXECUTION"
                                else "CONFIRMED"),
            "clean_twin": ("INCONCLUSIVE" if vulnerability_class == "SQLI_DIFFERENTIAL"
                           else "REFUTED"),
        },
    }
    case.update(extra)
    return case


def _template(path: str) -> str:
    """The canonical route template of a concrete lab path (query string dropped)."""
    segments = [segment for segment in urlsplit(path).path.strip("/").split("/") if segment]
    for route in API_ROUTES:
        pattern = [segment for segment in route["path"].strip("/").split("/") if segment]
        if len(pattern) == len(segments) and all(
                literal.startswith("{") or literal == segment
                for literal, segment in zip(pattern, segments, strict=True)):
            return route["path"]
    return "/" + "/".join(segments)


def _quoted(value: str) -> str:
    return quote(value, safe="")


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


SEED_CASES: tuple[dict[str, Any], ...] = (
    _case(
        "seed-object-authz-orders", "OBJECT_AUTHORIZATION", "OBJECT_AUTHORIZATION", "WSTG-ATHZ-04",
        {"baseline": _spec("GET", "/api/orders/o-alice-1", alias="alice", role="owner"),
         "candidate": _spec("GET", "/api/orders/o-alice-1", alias="bob"),
         "negative_control": _spec("GET", "/api/orders/o-nonexistent-404", alias="bob")},
        control_shape="nonexistent_object_404_boundary", resource_owner="alice"),
    _case(
        "seed-function-authz-admin-users", "FUNCTION_AUTHORIZATION", "FUNCTION_AUTHORIZATION",
        "WSTG-ATHZ-02",
        {"baseline": _spec("POST", "/api/admin/users", alias="admin", role="owner",
                           body={"username": "svc-bfla-base", "role": "user"}),
         "candidate": _spec("POST", "/api/admin/users", alias="bob",
                            body={"username": "svc-bfla-cand", "role": "user"}),
         "negative_control": _spec("POST", "/api/v2/admin/users", alias="bob",
                                   body={"username": "svc-bfla-ctrl", "role": "user"})},
        control_shape="role_enforced_function_twin_403"),
    _case(
        "seed-tenant-isolation-projects", "TENANT_ISOLATION", "TENANT_ISOLATION", "WSTG-ATHZ-02",
        {"baseline": _spec("GET", "/api/tenants/tenant-a/projects", alias="carol"),
         "candidate": _spec("GET", "/api/tenants/tenant-b/projects", alias="carol"),
         "negative_control": _spec("GET", "/api/tenants/tenant-zz/projects", alias="carol")},
        control_shape="nonexistent_tenant_404_boundary"),
    _case(
        "seed-property-authz-profile-role", "PROPERTY_AUTHORIZATION", "PROPERTY_AUTHORIZATION",
        "WSTG-ATHZ-02",
        {"baseline": _spec("PUT", "/api/profile", alias="alice", role="owner",
                           body={"email": "alice@lab"}),
         "candidate": _spec("PUT", "/api/profile", alias="alice", role="owner",
                            body={"email": "alice@lab", "role": "admin"}),
         "negative_control": _spec("PUT", "/api/v2/profile", alias="alice", role="owner",
                                   body={"email": "alice@lab", "role": "admin"})},
        control_shape="property_enforced_twin_ignores_protected_field", parameter="role"),
    _case(
        "seed-state-invariant-cancel-delivered", "STATE_INVARIANT", "STATE_INVARIANT_TRANSITION",
        "WSTG-BUSL-06",
        {"baseline": _spec("POST", "/api/orders/o-alice-1/cancel", alias="alice", role="owner"),
         "candidate": _spec("POST", "/api/orders/o-alice-2/cancel", alias="alice", role="owner"),
         "negative_control": _spec("POST", "/api/orders/o-alice-3/cancel", alias="alice",
                                   role="owner")},
        control_shape="already_terminal_state_refused_409", resource_owner="alice",
        invariant_contract={"transition": {
            "state_field": "state", "pre_state_field": "previous_state",
            "post_state": "CANCELLED", "allowed_pre_states": ["PENDING"],
            "forbidden_pre_states": ["DELIVERED", "CANCELLED"]}}),
    _case(
        "seed-state-invariant-negative-quantity", "STATE_INVARIANT", "STATE_INVARIANT_QUANTITY",
        "WSTG-BUSL-01",
        {"baseline": _spec("POST", "/api/cart/items", alias="alice", role="owner",
                           body={"sku": "widget", "quantity": 2}),
         "candidate": _spec("POST", "/api/cart/items", alias="alice", role="owner",
                            body={"sku": "widget", "quantity": -5}),
         "negative_control": _spec("POST", "/api/cart/items", alias="alice", role="owner",
                                   body={"sku": "widget", "quantity": 0})},
        control_shape="paired_boundary_value_refused_422",
        invariant_contract={"numeric": {"field": "line_total", "minimum": 0}}),
    _case(
        "seed-sqli-query-products", "SQLI_DIFFERENTIAL", "SQLI_QUERY", "WSTG-INPV-05",
        {"baseline": _spec("GET", "/api/products?q=widget", headers=_alice_headers()),
         "candidate": _spec("GET", f"/api/products?q={_quoted(SQLI_PROBE_TRUE)}",
                            headers=_alice_headers()),
         "negative_control": _spec("GET", f"/api/products?q=widget&sort={_quoted(SQLI_PROBE_TRUE)}",
                                   headers=_alice_headers())},
        control_shape="same_payload_safe_location", parameter="q"),
    _case(
        "seed-sqli-body-search", "SQLI_DIFFERENTIAL", "SQLI_BODY", "WSTG-INPV-05",
        {"baseline": _spec("POST", "/api/search", headers=_alice_headers(),
                           body={"q": "widget", "category": "all"}),
         "candidate": _spec("POST", "/api/search", headers=_alice_headers(),
                            body={"q": SQLI_PROBE_TRUE, "category": "all"}),
         "negative_control": _spec("POST", "/api/search", headers=_alice_headers(),
                                   body={"q": "widget", "category": SQLI_PROBE_TRUE})},
        control_shape="same_payload_safe_location", parameter="q"),
    _case(
        "seed-xss-reflected-greet", "XSS_EXECUTION", "XSS_REFLECTED", "WSTG-INPV-01",
        {"baseline": _spec("GET", "/api/greet?name=World"),
         "candidate": _spec("GET", f"/api/greet?name={_quoted(XSS_PROBE_PAYLOAD)}"),
         "negative_control": _spec("GET", f"/api/products?q={_quoted(XSS_PROBE_PAYLOAD)}",
                                   headers=_alice_headers())},
        control_shape="same_payload_non_html_context", parameter="name"),
    _case(
        "seed-jwt-validation-flow", "JWT_VALIDATION_FLOW", "JWT_VALIDATION_FLOW", "WSTG-SESS-01",
        {"baseline": _spec("GET", "/api/auth/me", headers=_bearer(login_token("alice"))),
         "candidate": _spec("GET", "/api/auth/me", headers=_bearer(forged_none_token())),
         "negative_control": _spec("GET", "/api/auth/me", headers=_bearer(expired_token("alice")))},
        control_shape="expired_correctly_signed_token_401"),
)


def seed_manifest() -> dict[str, Any]:
    """The frozen ground truth: principals, the state model, and every seeded case."""
    return {
        "schema": "umdr59-seed-manifest/1.0.0",
        "lab_version": LAB_VERSION,
        "frozen_at": LAB_FROZEN_AT,
        "population_honesty": (
            "AUTHOR-KNOWN, TEAM-SEEDED fixture population — mechanism validation "
            "only; no detection-rate, precision or recall claim about real targets "
            "is derivable from it."
        ),
        "principals": {name: {"role": user["role"], "tenant": user["tenant"]}
                       for name, user in sorted(USERS.items())},
        "state_models": {
            "order_cancellation": {"state_field": "state",
                                   "legal_transitions": {"PENDING": ["CANCELLED"]},
                                   "terminal_states": ["CANCELLED", "DELIVERED"]},
            "cart_quantity": {"field": "line_total", "minimum": 0},
        },
        "defect_keys": list(DEFECT_KEYS),
        "cases": [
            {key: case[key] for key in (
                "id", "vulnerability_class", "defective_key", "route_template",
                "control_template", "control_shape", "principals", "wstg",
                "expected_outcome",
                *(("invariant_contract",) if "invariant_contract" in case else ()),
                *(("parameter",) if "parameter" in case else ()),
                *(("resource_owner",) if "resource_owner" in case else ()),
            )}
            for case in SEED_CASES
        ],
    }


def build_seed_hypotheses(*, defective: frozenset[str] | set[str],
                          discovered_templates: frozenset[str] | set[str] | None = None,
                          information_value: float = 0.9) -> list[dict[str, Any]]:
    """Candidate supply for the campaign: one AVI hypothesis per seeded case.

    ``discovered_templates`` applies the discovery gate: a case whose candidate route
    was not discovered by the surface scan is NOT supplied (the candidate transformer
    cannot transform a route it does not know). ``None`` disables the gate.
    """
    defective = frozenset(defective)
    hypotheses: list[dict[str, Any]] = []
    for case in SEED_CASES:
        if discovered_templates is not None and case["route_template"] not in discovered_templates:
            continue
        requests = {role: dict(spec) for role, spec in case["requests"].items()}
        metadata = {"seed_case": case["id"], "control_shape": case["control_shape"],
                    "wstg_reference": case["wstg"], "defective_key": case["defective_key"]}
        if "invariant_contract" in case:
            metadata["invariant_contract"] = case["invariant_contract"]
        vulnerable = case["defective_key"] in defective
        hypotheses.append({
            "id": case["id"],
            "vulnerability_class": case["vulnerability_class"],
            "api_type": "rest",
            "path": requests["candidate"]["path"],
            "information_value": information_value,
            "resource_owner": case.get("resource_owner"),
            "parameter": case.get("parameter"),
            "expected_outcome": case["expected_outcome"][
                "vulnerable_twin" if vulnerable else "clean_twin"],
            "ground_truth_vulnerable": vulnerable,
            "requests": requests,
            # UM-DR-65: the case's declared header vocabulary (the lab's
            # own login-issued bearer) travels with the hypothesis.
            "header_vocabulary": dict(case.get("header_vocabulary") or {}),
            "metadata": metadata,
        })
    return hypotheses


__all__ = [
    "ALL_DEFECTS", "API_ROUTES", "DEFECT_KEYS", "LAB_FROZEN_AT", "LAB_VERSION",
    "PRODUCTS", "SEED_CASES", "SQLI_PROBE_FALSE", "SQLI_PROBE_TRUE", "TENANTS",
    "USERS", "XSS_PROBE_MARKER", "XSS_PROBE_PAYLOAD", "SeedApp",
    "build_seed_hypotheses", "expired_token", "forged_none_token", "jwt_decode",
    "jwt_encode", "login_token", "openapi_document", "seed_manifest",
    "start_seed_server", "stop_seed_server",
]
