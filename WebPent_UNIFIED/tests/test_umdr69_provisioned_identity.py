"""UM-DR-69 — the operator-provisioned legal identity: contract tests.

The window's measured gap (batteries 63/64 job logs, read first-hand
2026-12-25): a blind campaign on an application with NO public
self-registration — WebGoat/DVWA in the labs — is BLOCKED at
``registration_endpoint_not_discovered`` and never tests behind the
authentication wall, while the operator's legal identity (created
through the lab's own features) sits unused.

E1: with the operator's provisioned credentials the acquisition logs
in through the application's OWN login function (discovered from the
crawl through the same generic vocabulary), measures the session on a
protected probe, and returns ``ACQUIRED`` — no account is created, no
registration request is ever made.

E2: honesty — a refused login, a missing login function, an undeclared
scope or an incomplete file each BLOCK with the named cause; the
channel is off by default and the synthetic path is untouched.

E3: the node precedence — the provisioned identity first, the synthetic
path as the fallback (with the failed attempt recorded, never hidden),
and the vault binding sealed under the report-safe label.

Secrets law (the same as UM-DR-57): no evidence record, node delta or
serialized state contains the operator's username, its password or the
session artifact.
"""
from __future__ import annotations

import json
from pathlib import Path

import httpx

from webpent.shared import identity_acquisition as ia
from webpent.shared import identity_provisioning as ip

ORIGIN = "http://lab.test"
TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJkYXRhIjp7ImlkIjo3fX0.fixture-signature-0123456789"
COOKIE_TOKEN = "session-fixture-0123456789"
PROVISIONED_USER = "op-lab-user"
PROVISIONED_PASSWORD = "correct-horse-fixture-0123456789"


# ---------------------------------------------------------------------------
# a mock application behind an authentication wall (no application's path)
# ---------------------------------------------------------------------------
class WallApp:
    """A no-registration application: a login function that accepts ONLY
    a password it was provisioned with (or one a registration created),
    and a protected identity read behind the wall."""

    def __init__(self, *, cookie_session: bool = False,
                 with_registration: bool = False) -> None:
        self.cookie_session = cookie_session
        self.with_registration = with_registration
        self.known_passwords = {PROVISIONED_PASSWORD}
        self.registered: list[dict] = []
        self.requests: list[httpx.Request] = []
        self.token = COOKIE_TOKEN if cookie_session else TOKEN

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if (request.method == "POST" and self.with_registration
                and path.rstrip("/") in ("/api/Users", "/api/Accounts")):
            body = json.loads(request.content or b"{}")
            if not body.get("email") or not body.get("password"):
                return httpx.Response(400, text="Invalid email/password cannot be empty")
            self.known_passwords.add(body["password"])
            self.registered.append(body)
            return httpx.Response(201, json={"data": {"id": 7, "email": body["email"]}})
        if request.method == "POST" and path == "/rest/user/login":
            body = json.loads(request.content or b"{}")
            if body.get("password") not in self.known_passwords:
                return httpx.Response(401, json={"error": "Invalid credentials"})
            if self.cookie_session:
                return httpx.Response(
                    200, json={"authentication": {"bid": 1}},
                    headers={"set-cookie": f"token={self.token}; Path=/; HttpOnly"})
            return httpx.Response(200, json={
                "authentication": {"token": self.token, "bid": 1,
                                   "umail": body.get("email")}})
        if request.method == "GET" and path == "/rest/user/whoami":
            if self._carries_session(request):
                return httpx.Response(200, json={"user": {"id": 7}})
            return httpx.Response(401, json={"error": "Authorization header is missing."})
        return httpx.Response(404, text="Not found")

    def _carries_session(self, request: httpx.Request) -> bool:
        if self.cookie_session:
            return f"token={self.token}" in request.headers.get("cookie", "")
        return request.headers.get("authorization") == f"Bearer {self.token}"

    def factory(self, **kwargs):
        kwargs.pop("verify", None)
        return httpx.Client(transport=httpx.MockTransport(self), **kwargs)


#: a crawl that recorded a login function and a protected read, and NO
#: registration function (the WebGoat/DVWA shape the battery measured).
CRAWL_WALL = {
    "endpoints": [
        f"{ORIGIN}/",
        f"{ORIGIN}/main.js",
        f"{ORIGIN}/api/Products",
        f"{ORIGIN}/rest/user/login",
        f"{ORIGIN}/rest/user/whoami",
        f"{ORIGIN}/logout",
        "http://other.test/rest/user/login",
    ]
}

#: a crawl that recorded neither a registration nor a login function.
CRAWL_NO_LOGIN = {"endpoints": [f"{ORIGIN}/", f"{ORIGIN}/api/Products"]}

#: a crawl with BOTH a registration collection and a login function (the
#: shape the fallback test needs: a failed provisioned login, then the
#: synthetic path creating an account through the app's registration).
CRAWL_BOTH = {"endpoints": list(CRAWL_WALL["endpoints"]) + [f"{ORIGIN}/api/Users"]}


def _provisioned(app: WallApp, crawled=CRAWL_WALL, **kwargs):
    return ia.acquire_provisioned_identity(
        target_url=ORIGIN, crawled_data=crawled,
        credentials={"username": PROVISIONED_USER,
                     "password": PROVISIONED_PASSWORD},
        client_factory=app.factory,
        scope_allows=lambda host: host == "lab.test", **kwargs)


def _assert_no_secrets(payload) -> None:
    flat = json.dumps(payload)
    assert PROVISIONED_PASSWORD not in flat, "the password is never recorded"
    assert PROVISIONED_USER not in flat, "the username is never recorded"
    if not isinstance(payload, dict) or "session_headers" not in payload:
        assert TOKEN not in flat and COOKIE_TOKEN not in flat


# ---------------------------------------------------------------------------
# E1 — the provisioned login reaches behind the wall
# ---------------------------------------------------------------------------
def test_the_provisioned_login_acquires_the_session_through_the_applications_own_login() -> None:
    app = WallApp()
    result = _provisioned(app)
    assert result.status == ia.STATUS_ACQUIRED
    assert result.cause == "provisioned_legal_login"
    assert result.session is not None
    assert result.session.headers == {"Authorization": f"Bearer {TOKEN}"}
    assert result.evidence["channel"] == "provisioned_legal_login"
    assert result.evidence["identity_label"] == ia.PROVISIONED_IDENTITY_LABEL
    # no account was created and no registration request was ever made
    assert result.evidence["requests"]["registration"] == 0
    assert result.evidence["requests"]["login"] == 1
    assert app.registered == []
    # only the crawled login function ever received the credentials
    logins = [r for r in app.requests if r.url.path == "/rest/user/login"]
    assert len(logins) == 1
    # the session was measured on the protected probe
    assert result.evidence["verification"]["transport"] == ia.TRANSPORT_BEARER
    assert result.evidence["verification"]["probes"][0]["outcome"] == "session_reached"
    _assert_no_secrets(result.evidence)


def test_a_cookie_session_is_measured_on_the_cookie_transport() -> None:
    app = WallApp(cookie_session=True)
    result = _provisioned(app)
    assert result.status == ia.STATUS_ACQUIRED
    assert result.session.cookies == {"token": COOKIE_TOKEN}
    assert result.evidence["verification"]["transport"] == ia.TRANSPORT_COOKIE


def test_without_the_channel_the_same_app_stays_blocked_at_the_measured_cause() -> None:
    """The pre-window behavior, pinned: the battery's WebGoat/DVWA runs
    measured exactly this cause — the regression guard of the gap."""
    app = WallApp()
    result = ia.acquire_synthetic_identity(
        target_url=ORIGIN, crawled_data=CRAWL_WALL, client_factory=app.factory,
        scope_allows=lambda host: host == "lab.test")
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "registration_endpoint_not_discovered"
    assert result.session is None


# ---------------------------------------------------------------------------
# E2 — honesty: every failure names its cause
# ---------------------------------------------------------------------------
def test_a_refused_provisioned_login_blocks_with_the_named_cause() -> None:
    app = WallApp()
    result = ia.acquire_provisioned_identity(
        target_url=ORIGIN, crawled_data=CRAWL_WALL,
        credentials={"username": PROVISIONED_USER, "password": "wrong-horse-fixture"},
        client_factory=app.factory,
        scope_allows=lambda host: host == "lab.test")
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "provisioned_login_failed:login_refused_401"
    assert result.session is None
    assert result.evidence["login"]["status"] == 401
    _assert_no_secrets(result.evidence)


def test_no_login_function_in_the_crawl_blocks_with_the_named_cause() -> None:
    app = WallApp()
    result = _provisioned(app, crawled=CRAWL_NO_LOGIN)
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "login_endpoint_not_discovered"
    assert app.requests == []


def test_an_undeclared_scope_blocks_before_any_request() -> None:
    app = WallApp()
    result = ia.acquire_provisioned_identity(
        target_url=ORIGIN, crawled_data=CRAWL_WALL,
        credentials={"username": PROVISIONED_USER, "password": PROVISIONED_PASSWORD},
        client_factory=app.factory,
        scope_allows=lambda host: host == "elsewhere.test")
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "scope_not_declared"
    assert app.requests == []


def test_incomplete_credentials_block_without_a_request() -> None:
    app = WallApp()
    result = ia.acquire_provisioned_identity(
        target_url=ORIGIN, crawled_data=CRAWL_WALL,
        credentials={"username": PROVISIONED_USER, "password": ""},
        client_factory=app.factory,
        scope_allows=lambda host: host == "lab.test")
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "provisioned_identity_incomplete"
    assert app.requests == []


# ---------------------------------------------------------------------------
# E3 — the node seam: precedence, fallback, and the channel-off default
# ---------------------------------------------------------------------------
def _settings(tmp_path: Path, *, file_name: str | None,
              synthetic: bool = False) -> object:
    class _Settings:
        synthetic_identity_acquisition_enabled = synthetic
        identity_provisioning_enabled = False
        authorized_identity_file = (
            str(tmp_path / file_name) if file_name else "")
    return _Settings()


def _write_identity_file(tmp_path: Path, name: str, password: str) -> str:
    path = tmp_path / name
    path.write_text(json.dumps(
        {"username": PROVISIONED_USER, "password": password}), encoding="utf-8")
    return str(path)


def test_the_node_uses_the_provisioned_identity_first(monkeypatch, tmp_path) -> None:
    _write_identity_file(tmp_path, "authorized.json", PROVISIONED_PASSWORD)
    monkeypatch.setattr(ip, "get_settings",
                        lambda: _settings(tmp_path, file_name="authorized.json"))
    app = WallApp()
    monkeypatch.setattr("webpent.shared.http.make_safe_httpx_client", app.factory)
    monkeypatch.setattr(
        "webpent.shared.engagement_scope.is_engagement_target_host",
        lambda host: host == "lab.test")
    out = ip.identity_provisioning_node(
        {"target_url": ORIGIN, "crawled_data": CRAWL_WALL,
         "thread_id": "umdr69-node-provisioned"})
    assert out["identity_provisioning_status"] == "verified"
    record = out["identity_acquisition"]
    assert record["status"] == ia.STATUS_ACQUIRED
    assert record["cause"] == "provisioned_legal_login"
    assert record["channel"] == "provisioned_legal_login"
    assert record["session_vault_binding"]["sealed"] is True
    assert out["session_headers"] == {"Authorization": f"Bearer {TOKEN}"}
    # no registration request was ever made
    assert app.registered == []
    # the credentials never reach any record; the session artifact never
    # reaches the acquisition RECORD (the in-memory session seat is the
    # operator-configured one the synthetic path also uses)
    _assert_no_secrets(record)
    flat = json.dumps(out)
    assert PROVISIONED_PASSWORD not in flat and PROVISIONED_USER not in flat


def test_a_failed_provisioned_login_falls_back_and_records_the_attempt(
        monkeypatch, tmp_path) -> None:
    _write_identity_file(tmp_path, "authorized.json", "wrong-horse-fixture")
    monkeypatch.setattr(ip, "get_settings", lambda: _settings(
        tmp_path, file_name="authorized.json", synthetic=True))
    app = WallApp(with_registration=True)
    monkeypatch.setattr("webpent.shared.http.make_safe_httpx_client", app.factory)
    monkeypatch.setattr(
        "webpent.shared.engagement_scope.is_engagement_target_host",
        lambda host: host == "lab.test")
    out = ip.identity_provisioning_node(
        {"target_url": ORIGIN, "crawled_data": CRAWL_BOTH,
         "thread_id": "umdr69-node-fallback"})
    assert out["identity_provisioning_status"] == "verified"
    record = out["identity_acquisition"]
    # the synthetic path created the account and logged in
    assert record["status"] == ia.STATUS_CREATED
    assert record["cause"] is None
    assert len(app.registered) == 1
    # ...and the failed provisioned attempt is recorded, never hidden
    attempt = record["provisioned_attempt"]
    assert attempt["status"] == ia.STATUS_BLOCKED
    assert attempt["cause"] == "provisioned_login_failed:login_refused_401"
    _assert_no_secrets(record)


def test_the_channel_off_leaves_the_node_untouched(monkeypatch) -> None:
    class _Settings:
        synthetic_identity_acquisition_enabled = False
        identity_provisioning_enabled = False
        authorized_identity_file = ""
    monkeypatch.setattr(ip, "get_settings", lambda: _Settings())
    called: list = []
    monkeypatch.setattr(ia, "acquire_synthetic_identity",
                        lambda **kw: called.append(kw))
    out = ip.identity_provisioning_node(
        {"target_url": ORIGIN, "crawled_data": CRAWL_WALL})
    assert out == {"identity_provisioning_status": "disabled"}
    assert called == []


def test_an_incomplete_file_disables_the_channel_quietly(monkeypatch, tmp_path) -> None:
    path = tmp_path / "authorized.json"
    path.write_text(json.dumps({"username": PROVISIONED_USER}), encoding="utf-8")
    monkeypatch.setattr(ip, "get_settings", lambda: _settings(
        tmp_path, file_name="authorized.json", synthetic=True))
    app = WallApp()
    monkeypatch.setattr("webpent.shared.http.make_safe_httpx_client", app.factory)
    monkeypatch.setattr(
        "webpent.shared.engagement_scope.is_engagement_target_host",
        lambda host: host == "lab.test")
    out = ip.identity_provisioning_node(
        {"target_url": ORIGIN, "crawled_data": CRAWL_WALL,
         "thread_id": "umdr69-node-incomplete"})
    # the unreadable channel is off: the synthetic path's own honest
    # blocked record, with NO provisioned attempt attached
    assert out["identity_provisioning_status"] == "blocked"
    assert out["identity_acquisition"]["cause"] == "registration_endpoint_not_discovered"
    assert "provisioned_attempt" not in out["identity_acquisition"]


def test_the_settings_field_defaults_off_and_reads_the_env_alias() -> None:
    from webpent.config.settings import Settings
    plain = Settings.model_validate({})
    assert plain.authorized_identity_file == ""
    via_env = Settings.model_validate({"WEBPENT_AUTHORIZED_IDENTITY_FILE": "/opt/id.json"})
    assert via_env.authorized_identity_file == "/opt/id.json"
