"""UM-DR-71 — the provisioned login's endpoint discovery + encoding: contract tests.

The window's measured gap (UM-DR-70's ``on`` row, read first-hand from its
matrix): the provisioned attempt is BLOCKED ``login_endpoint_not_discovered``
because the blind crawl record carries no login endpoint the channel
recognises, and the second-order reading named ``_login`` speaking JSON
while the lab's login is form-encoded. These tests pin the window's laws:

* (a) the login endpoint candidates come from the RECORDED surfaces — a
  form carrying a password-TYPED field with a valid action — ordered
  structurally (the password field, then a separate text-typed field,
  then the declared method/encoding), or from the operator's optional
  declaration (the operator's knowledge, recorded as a source, never
  hidden);
* (b) the encoding follows the record: a form recorded
  ``application/x-www-form-urlencoded`` (or without an ``enctype``) is
  sent as a form in the form's OWN field names (the password-typed field
  carries the password, the text-typed field the username); the existing
  JSON path stays for the endpoints that speak JSON;
* every rule refusal is named (``login_endpoint_not_discovered`` — the
  name stands, ``login_form_not_recorded``, ``login_endpoint_unreachable``,
  ``login_form_encoding_unsupported``);
* the synthetic path's record and behavior are untouched (the fallback
  regression guard), and the secrets law holds in every record.

No application's path, field name or literal is encoded here — the mock
apps speak generic contracts only.
"""
from __future__ import annotations

import json
from pathlib import Path

import httpx

from webpent.shared import identity_acquisition as ia
from webpent.shared import identity_provisioning as ip
from webpent.shared.http_discovery import _SurfaceParser

ORIGIN = "http://lab.test"
TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJkYXRhIjp7ImlkIjo3fX0.fixture-signature-0123456789"
USER = "op-lab-user"
PASSWORD = "correct-horse-fixture-0123456789"

#: a crawl that recorded a FORM login surface (the recorded structure the
#: discovery reads: the form's action, method, fields, field types and
#: encoding — exactly what the enriched recorder writes).
CRAWL_FORM_LOGIN = {"endpoints": [f"{ORIGIN}/"], "forms": [
    {
        "action": f"{ORIGIN}/login-door",
        "method": "POST",
        "data": {"username": "", "password": ""},
        "source_url": f"{ORIGIN}/",
        "field_types": {"username": "text", "password": "password"},
        "enctype": "",
    },
]}

#: the same recorded form with an UNSUPPORTED encoding — refused by name.
CRAWL_FORM_UNSUPPORTED = {"endpoints": [f"{ORIGIN}/"], "forms": [
    {
        "action": f"{ORIGIN}/login-door",
        "method": "POST",
        "data": {"username": "", "password": ""},
        "source_url": f"{ORIGIN}/",
        "field_types": {"username": "text", "password": "password"},
        "enctype": "multipart/form-data",
    },
]}

#: a crawl with NO login surface at all (the pre-window shape).
CRAWL_NO_LOGIN = {"endpoints": [f"{ORIGIN}/"], "forms": []}

#: the legacy endpoint-marker shape (the JSON-speaking path of 69).
CRAWL_JSON_LOGIN = {"endpoints": [f"{ORIGIN}/rest/user/login", f"{ORIGIN}/"]}


class FormWallApp:
    """A no-registration application whose login speaks FORM: it accepts
    only ``application/x-www-form-urlencoded`` bodies on its login door
    (a JSON body is refused), and answers a session artifact to the pair
    the form's own field names carried.

    The PRG convention (the structural form-login shape, no application
    knowledge): a SUCCESSFUL login answers 302 to a page that is NOT the
    form's own action, with the session cookie set; a REFUSED login
    redirects BACK to the form's own action path (the form re-presents
    itself), or answers 401/415 directly."""

    def __init__(self, *, accept: tuple[str, ...] = ("login-door", "operator-door"),
                 prg: bool = False) -> None:
        self.accept = accept
        self.prg = prg
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path.lstrip("/")
        if request.method == "POST" and path in self.accept:
            content_type = request.headers.get("content-type", "")
            if "x-www-form-urlencoded" not in content_type:
                return httpx.Response(415, text="Unsupported media type")
            body = dict(pair.split("=", 1) for pair in
                        (request.content or b"").decode().split("&") if pair)
            if body.get("password") != PASSWORD or not body.get("username"):
                if self.prg:
                    # the form re-presents itself (the PRG refusal shape)
                    return httpx.Response(
                        302, headers={"Location": f"/{path}?error"})
                return httpx.Response(401, text="Invalid credentials")
            if self.prg:
                # the successful PRG shape: redirect elsewhere, cookie set
                return httpx.Response(
                    302, headers={
                        "Location": f"/{path}-after",
                        "Set-Cookie": f"JSESSIONID={TOKEN}; Path=/; HttpOnly"})
            return httpx.Response(200, json={"authentication": {"token": TOKEN}})
        if request.method == "GET" and path == "protected":
            if request.headers.get("authorization") == f"Bearer {TOKEN}":
                return httpx.Response(200, json={"user": {"id": 7}})
            return httpx.Response(401, json={"error": "Authorization header is missing."})
        return httpx.Response(404, text="Not found")

    def factory(self, **kwargs):
        kwargs.pop("verify", None)
        return httpx.Client(transport=httpx.MockTransport(self), **kwargs)


class JsonWallApp(FormWallApp):
    """The 69 shape: a login that speaks JSON (the legacy path)."""

    def __init__(self) -> None:
        super().__init__(accept=("rest/user/login",))

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path.lstrip("/")
        if request.method == "POST" and path == "rest/user/login":
            body = json.loads(request.content or b"{}")
            if body.get("password") != PASSWORD:
                return httpx.Response(401, json={"error": "Invalid credentials"})
            return httpx.Response(200, json={"authentication": {"token": TOKEN}})
        if request.method == "GET" and path == "protected":
            if request.headers.get("authorization") == f"Bearer {TOKEN}":
                return httpx.Response(200, json={"user": {"id": 7}})
            return httpx.Response(401, json={"error": "Authorization header is missing."})
        return httpx.Response(404, text="Not found")


SCOPE = lambda host: host == "lab.test"  # noqa: E731 — the lab's own scope


def _provisioned(app, crawled=CRAWL_FORM_LOGIN, credentials=None, **kwargs):
    return ia.acquire_provisioned_identity(
        target_url=ORIGIN, crawled_data=crawled,
        credentials=credentials or {"username": USER, "password": PASSWORD},
        client_factory=app.factory, scope_allows=SCOPE, **kwargs)


def _assert_no_secrets(payload) -> None:
    flat = json.dumps(payload)
    assert PASSWORD not in flat, "the password is never recorded"
    assert USER not in flat, "the username is never recorded"
    assert TOKEN not in flat, "the session artifact is never recorded"


# ---------------------------------------------------------------------------
# (a) the discovery — a pure function of the record
# ---------------------------------------------------------------------------
def test_a_recorded_form_with_a_password_typed_field_is_a_login_candidate() -> None:
    candidates = ia.discover_provisioned_login_candidates(CRAWL_FORM_LOGIN, ORIGIN)
    assert len(candidates) == 1
    assert candidates[0].url == f"{ORIGIN}/login-door"
    assert candidates[0].source == "recorded_form"
    assert candidates[0].encoding == ia.LOGIN_ENCODING_FORM
    assert candidates[0].credential_fields == (("password", "password"), ("username", "identity"))


def test_the_operators_declaration_joins_first_and_is_recorded_as_a_source() -> None:
    candidates = ia.discover_provisioned_login_candidates(
        CRAWL_FORM_LOGIN, ORIGIN, declared_endpoint="/operator-door")
    assert candidates[0].source == "operator_declaration"
    assert candidates[0].url == f"{ORIGIN}/operator-door"
    assert candidates[0].refusal == "login_form_not_recorded"
    assert candidates[1].source == "recorded_form"


def test_no_candidate_at_all_keeps_the_measured_cause() -> None:
    candidates = ia.discover_provisioned_login_candidates(CRAWL_NO_LOGIN, ORIGIN)
    assert candidates == []


def test_the_legacy_endpoint_marker_candidates_keep_the_json_encoding() -> None:
    candidates = ia.discover_provisioned_login_candidates(CRAWL_JSON_LOGIN, ORIGIN)
    assert candidates[0].source == "endpoint_marker"
    assert candidates[0].encoding == ia.LOGIN_ENCODING_JSON
    assert candidates[0].refusal == "login_form_not_recorded"


def test_an_unsupported_recorded_encoding_refuses_the_candidate_by_name() -> None:
    candidates = ia.discover_provisioned_login_candidates(CRAWL_FORM_UNSUPPORTED, ORIGIN)
    assert candidates[0].refusal == "login_form_encoding_unsupported"
    assert candidates[0].encoding == ""


def test_a_form_without_field_types_is_not_a_login_candidate() -> None:
    """A form recorded by an older reader carries no ``field_types`` — the
    structural rule cannot see a password field, so it is not a candidate
    (honest, never a name-based guess)."""
    crawl = {"endpoints": [], "forms": [
        {"action": f"{ORIGIN}/login-door", "method": "POST",
         "data": {"username": "", "password": ""}, "source_url": f"{ORIGIN}/"},
    ]}
    assert ia.discover_provisioned_login_candidates(crawl, ORIGIN) == []


# ---------------------------------------------------------------------------
# (b) the encoding — the attempt speaks the record's language
# ---------------------------------------------------------------------------
def test_the_provisioned_login_speaks_the_form_encoding_and_acquires_the_session() -> None:
    app = FormWallApp()
    result = _provisioned(app, crawled={
        **CRAWL_FORM_LOGIN,
        "endpoints": [f"{ORIGIN}/", f"{ORIGIN}/protected"],
    })
    assert result.status == ia.STATUS_ACQUIRED
    assert result.cause == "provisioned_legal_login"
    assert result.session.headers == {"Authorization": f"Bearer {TOKEN}"}
    login = result.evidence["login"]
    assert login["encoding"] == ia.LOGIN_ENCODING_FORM
    assert login["encoding_reason"] == "recorded_form_enctype"
    assert login["candidate_source"] == "recorded_form"
    assert login["field_names"] == ["password", "username"]
    # the form's OWN field names carried the credentials (the record maps
    # them by type: the password-typed field the password, the text-typed
    # field the username) — not the generic vocabulary
    sent = [r for r in app.requests if r.url.path == "/login-door"][0]
    body = (sent.content or b"").decode()
    assert "username=" in body and "password=" in body
    assert sent.headers["content-type"] == ia.LOGIN_ENCODING_FORM
    _assert_no_secrets(result.evidence)


def test_the_operators_declared_endpoint_logs_in_with_the_form_default() -> None:
    """The declaration names the door; no form was recorded for it, so the
    attempt takes the form-encoded default with the reason recorded."""
    app = FormWallApp(accept=("operator-door",))
    result = _provisioned(app, crawled=CRAWL_NO_LOGIN,
                           credentials={"username": USER, "password": PASSWORD,
                                        "login_endpoint": "/operator-door"})
    assert result.status == ia.STATUS_ACQUIRED
    login = result.evidence["login"]
    assert login["encoding"] == ia.LOGIN_ENCODING_FORM
    assert login["encoding_reason"] == "operator_declared_form_default"
    assert login["candidate_source"] == "operator_declaration"
    # the discovery records the operator's declaration as a source
    discovery = result.evidence["discovery"]["provisioned_login_candidates"]
    assert discovery[0]["source"] == "operator_declaration"
    assert discovery[0]["refusal"] == "login_form_not_recorded"
    _assert_no_secrets(result.evidence)


def test_the_json_path_stays_as_it_was_for_the_json_speaking_endpoints() -> None:
    app = JsonWallApp()
    result = _provisioned(app, crawled=CRAWL_JSON_LOGIN)
    assert result.status == ia.STATUS_ACQUIRED
    login = result.evidence["login"]
    assert login["encoding"] == ia.LOGIN_ENCODING_JSON
    assert login["candidate_source"] == "endpoint_marker"
    sent = [r for r in app.requests if r.url.path == "/rest/user/login"][0]
    assert sent.headers["content-type"] == "application/json"
    _assert_no_secrets(result.evidence)


def test_an_unsupported_encoding_blocks_and_names_the_refusal() -> None:
    app = FormWallApp()
    result = _provisioned(app, crawled=CRAWL_FORM_UNSUPPORTED)
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "provisioned_login_failed:login_form_encoding_unsupported"
    assert app.requests == []  # the credentials are never sent anywhere
    _assert_no_secrets(result.evidence)


def test_a_refused_form_login_blocks_with_the_named_cause() -> None:
    app = FormWallApp()
    result = _provisioned(app, credentials={"username": USER, "password": "wrong-horse-fixture"})
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "provisioned_login_failed:login_refused_401"
    assert result.evidence["login"]["status"] == 401
    _assert_no_secrets(result.evidence)


def test_no_login_surface_blocks_with_the_measured_cause() -> None:
    app = FormWallApp()
    result = _provisioned(app, crawled=CRAWL_NO_LOGIN)
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "login_endpoint_not_discovered"
    assert app.requests == []


def test_an_unreachable_endpoint_names_the_refusal() -> None:
    def unreachable_factory(**kwargs):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("unreachable", request=request)
        kwargs.pop("verify", None)
        return httpx.Client(transport=httpx.MockTransport(handler), **kwargs)

    result = ia.acquire_provisioned_identity(
        target_url=ORIGIN, crawled_data=CRAWL_FORM_LOGIN,
        credentials={"username": USER, "password": PASSWORD},
        client_factory=unreachable_factory, scope_allows=SCOPE)
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "provisioned_login_failed:login_endpoint_unreachable"
    assert result.evidence["login"]["outcome"] == "login_endpoint_unreachable"
    _assert_no_secrets(result.evidence)


# ---------------------------------------------------------------------------
# the form record's own enrichment (the recorder's side)
# ---------------------------------------------------------------------------
def test_the_surface_parser_records_the_field_types_and_enctype() -> None:
    parser = _SurfaceParser()
    parser.feed(
        '<form action="/login-door" method="POST" enctype="application/x-www-form-urlencoded">'
        '<input type="text" name="username" value="u">'
        '<input type="password" name="password">'
        "</form>"
    )
    assert parser.forms == [{
        "action": "/login-door", "method": "POST", "data": {"username": "u", "password": ""},
        "field_types": {"username": "text", "password": "password"},
        "enctype": "application/x-www-form-urlencoded",
    }]


def test_a_password_value_is_never_recorded_by_the_parser() -> None:
    parser = _SurfaceParser()
    parser.feed(
        '<form action="/login-door" method="POST">'
        '<input type="password" name="password" value="secret-value">'
        "</form>"
    )
    assert parser.forms[0]["data"]["password"] == ""
    assert parser.forms[0]["field_types"]["password"] == "password"


# ---------------------------------------------------------------------------
# the operator's identity file carries the optional declaration
# ---------------------------------------------------------------------------
def _settings(tmp_path: Path, *, file_name: str | None) -> object:
    class _Settings:
        synthetic_identity_acquisition_enabled = False
        identity_provisioning_enabled = False
        authorized_identity_file = str(tmp_path / file_name) if file_name else ""
    return _Settings()


def test_the_identity_file_declaration_is_read(monkeypatch, tmp_path) -> None:
    path = tmp_path / "authorized.json"
    path.write_text(json.dumps({
        "username": USER, "password": PASSWORD,
        "login_endpoint": "/operator-door"}), encoding="utf-8")
    monkeypatch.setattr(
        ip, "get_settings",
        lambda: _settings(tmp_path, file_name="authorized.json"))
    authorized = ip._read_authorized_identity()
    assert authorized == {"username": USER, "password": PASSWORD,
                           "login_endpoint": "/operator-door"}


def test_a_file_without_the_declaration_reads_as_before(monkeypatch, tmp_path) -> None:
    path = tmp_path / "authorized.json"
    path.write_text(json.dumps(
        {"username": USER, "password": PASSWORD}), encoding="utf-8")
    monkeypatch.setattr(
        ip, "get_settings",
        lambda: _settings(tmp_path, file_name="authorized.json"))
    assert ip._read_authorized_identity() == {"username": USER, "password": PASSWORD}


# ---------------------------------------------------------------------------
# the record's schema and the untouched fallback
# ---------------------------------------------------------------------------
def test_the_record_carries_the_1_2_0_schema_and_the_additive_fields() -> None:
    app = FormWallApp()
    result = _provisioned(app)
    assert result.evidence["schema"] == "umdr69-identity-acquisition/1.2.0"
    discovery = result.evidence["discovery"]["provisioned_login_candidates"]
    assert discovery[0]["encoding"] == ia.LOGIN_ENCODING_FORM


def test_the_synthetic_path_record_keeps_its_exact_pre_window_shape() -> None:
    """The fallback regression guard: the synthetic path's login record
    carries NO encoding keys (the pre-window shape, untouched)."""
    app = JsonWallApp()
    crawl = {"endpoints": [f"{ORIGIN}/", f"{ORIGIN}/api/Users",
                           f"{ORIGIN}/rest/user/login", f"{ORIGIN}/rest/user/whoami"]}
    result = ia.acquire_synthetic_identity(
        target_url=ORIGIN, crawled_data=crawl,
        client_factory=app.factory, scope_allows=SCOPE)
    assert result.status == ia.STATUS_BLOCKED
    login = result.evidence["login"]
    assert "encoding" not in login
    assert "encoding_reason" not in login
    assert "candidate_source" not in login


def test_the_record_schema_stamp_is_the_new_one_and_the_old_rows_are_comparable() -> None:
    assert ia.SCHEMA == "umdr69-identity-acquisition/1.2.0"


# ---------------------------------------------------------------------------
# the PRG shape (the form login's own redirect convention)
# ---------------------------------------------------------------------------
def test_a_prg_login_that_redirects_elsewhere_carries_the_cookie_session() -> None:
    """A successful form login answers 302 elsewhere with the session cookie
    set (the PRG convention) — the cookie is the artifact, measured on the
    protected probe by the unchanged verification law."""
    app = FormWallApp(prg=True)
    crawl = {"endpoints": [f"{ORIGIN}/", f"{ORIGIN}/protected"], "forms": [
        {**CRAWL_FORM_LOGIN["forms"][0]},
    ]}
    result = _provisioned(app, crawled=crawl)
    assert result.status == ia.STATUS_ACQUIRED
    assert result.session.cookies == {"JSESSIONID": TOKEN}
    assert result.evidence["login"]["outcome"] == "session_issued"
    assert result.evidence["verification"]["transport"] == ia.TRANSPORT_COOKIE
    _assert_no_secrets(result.evidence)


def test_a_prg_login_that_redirects_back_to_the_form_is_a_named_refusal() -> None:
    """A wrong password on the PRG shape redirects BACK to the form's own
    action path (the form re-presents itself) — the refusal is named with
    the answer's own status, and the credentials never ride further."""
    app = FormWallApp(prg=True)
    result = _provisioned(app, credentials={"username": USER, "password": "wrong-horse-fixture"})
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "provisioned_login_failed:login_refused_302"
    assert result.evidence["login"]["status"] == 302
    _assert_no_secrets(result.evidence)
