"""UM-DR-57 (W1) — the authenticated surface: contract tests.

E1: one synthetic test account is created through the application's own
public registration function, discovered from the crawl's recorded
surface through generic semantic markers; the contract is learned from
what the application answers (never guessed); the session is measured on
a protected probe and reaches the caller in memory only.

E2: the ledger records the authorization material the safe transport
actually sent on each observed exchange — values in-process ONLY, never
exported in the snapshot — and the validator threads it (the observed
material first, the campaign state's session as the fallback) to BOTH
tool wrappers beside the cookies.

E3: a 401 carries its named cause in every case, and the raw tool
output never carries a session value.

Secrets law: no evidence record, snapshot or raw output contains the
generated identity's address, its password or the session artifact.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from webpent.models.findings import Finding, Severity, VulnClass
from webpent.shared import candidate_supply as cs
from webpent.shared import identity_acquisition as ia

REPO = Path(__file__).resolve().parents[1]
ORIGIN = "http://lab.test"
# a JWT-shaped fixture (three base64url segments); the scanner's own
# fixture marker keeps it out of the secret detections
TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJkYXRhIjp7ImlkIjo3fX0.fixture-signature-0123456789"
SQLMAP_401 = (
    "[CRITICAL] not authorized, try to provide right HTTP "
    "authentication type and valid credentials (401).\n"
    "401 (Unauthorized) - 1 times"
)


@pytest.fixture(autouse=True)
def _clean_ledger():
    cs.reset()
    yield
    cs.reset()


# ---------------------------------------------------------------------------
# a mock application with the generic contract (no real application's path)
# ---------------------------------------------------------------------------
class MockApp:
    """Registration on the account collection, login that issues a signed
    token, a published options list, and a protected identity read."""

    def __init__(self, *, refuse_session: bool = False, demand_field: str | None = None,
                 demand_security: bool = False, cookie_session: bool = False,
                 open_collection: bool = False, accept_without_echo: bool = False) -> None:
        self.refuse_session = refuse_session
        self.demand_field = demand_field
        self.demand_security = demand_security
        self.cookie_session = cookie_session
        self.open_collection = open_collection
        self.accept_without_echo = accept_without_echo
        self.registered: list[dict] = []
        self.created_on: list[str] = []
        self.requests: list[httpx.Request] = []
        self.token = "session-fixture-0123456789" if cookie_session else TOKEN

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        collection = request.method == "POST" and path.rstrip("/") in (
            "/api/Users", "/api/Accounts")
        if collection:
            return self._register(path, json.loads(request.content or b"{}"))
        if request.method == "POST" and path == "/rest/user/login":
            body = json.loads(request.content or b"{}")
            if self.cookie_session:
                return httpx.Response(
                    200, json={"authentication": {"bid": 1}},
                    headers={"set-cookie": f"token={self.token}; Path=/; HttpOnly"},
                )
            return httpx.Response(200, json={
                "authentication": {"token": self.token, "bid": 1, "umail": body.get("email")}})
        if request.method == "GET" and path == "/rest/user/whoami":
            if self._carries_session(request):
                return httpx.Response(200, json={"user": {"id": 7, "email": "x@example.invalid"}})
            return httpx.Response(401, json={"error": "Authorization header is missing."})
        if request.method == "GET" and path.rstrip("/") == "/api/Users":
            if self.open_collection or self._carries_session(request):
                return httpx.Response(200, json={"data": []})
            return httpx.Response(401, json={"error": "Authorization header is missing."})
        if request.method == "GET" and path == "/api/SecurityQuestions":
            return httpx.Response(200, json={"data": [
                {"id": 1, "question": "First?"}, {"id": 2, "question": "Second?"}]})
        if request.method == "POST" and path == "/register":
            return httpx.Response(200, text="<html><app-root></app-root></html>")
        return httpx.Response(404, text="Not found")

    def _register(self, path: str, body: dict) -> httpx.Response:
        if not body.get("email") or not body.get("password"):
            return httpx.Response(400, text="Invalid email/password cannot be empty")
        if self.demand_field and self.demand_field not in body:
            return httpx.Response(400, json={"error": f"{self.demand_field} is required"})
        if self.demand_security:
            if body.get("securityQuestion") not in (1, 2):
                return httpx.Response(400, json={"error": "securityQuestion is required"})
            if not body.get("securityAnswer"):
                return httpx.Response(400, json={"error": "securityAnswer is required"})
        self.registered.append(body)
        self.created_on.append(path)
        if self.accept_without_echo:
            return httpx.Response(201, json={"success": True})
        return httpx.Response(201, json={"data": {"id": 7, "email": body["email"]}})

    def _carries_session(self, request: httpx.Request) -> bool:
        if self.refuse_session:
            return False
        if self.cookie_session:
            return f"token={self.token}" in request.headers.get("cookie", "")
        return request.headers.get("authorization") == f"Bearer {self.token}"

    def factory(self, **kwargs):
        kwargs.pop("verify", None)
        return httpx.Client(transport=httpx.MockTransport(self), **kwargs)


CRAWL = {
    "endpoints": [
        f"{ORIGIN}/",
        f"{ORIGIN}/main.js",
        f"{ORIGIN}/register",
        f"{ORIGIN}/api/Products",
        f"{ORIGIN}/api/Users",
        f"{ORIGIN}/api/SecurityQuestions",
        f"{ORIGIN}/rest/user/login",
        f"{ORIGIN}/rest/user/whoami",
        f"{ORIGIN}/rest/admin/application-configuration",
        f"{ORIGIN}/logout",
        "http://other.test/api/Users",
    ]
}


def _acquire(app: MockApp, crawled=CRAWL, **kwargs):
    return ia.acquire_synthetic_identity(
        target_url=ORIGIN, crawled_data=crawled, client_factory=app.factory,
        scope_allows=lambda host: host == "lab.test", **kwargs,
    )


def _assert_no_secrets(result, app: MockApp | None = None) -> None:
    flat = json.dumps(result.evidence)
    assert TOKEN not in flat
    assert "session-fixture-0123456789" not in flat
    assert "@example.invalid" not in flat, "the identity's address is never recorded"


# ---------------------------------------------------------------------------
# E1 — discovery and acquisition
# ---------------------------------------------------------------------------
def test_discovery_reads_the_identity_functions_from_the_crawl() -> None:
    surface = ia.discover_identity_surface(CRAWL, ORIGIN)
    # a NAMED registration function outranks the account collection
    assert surface["registration"] == [f"{ORIGIN}/register", f"{ORIGIN}/api/Users"]
    assert surface["login"] == [f"{ORIGIN}/rest/user/login"]
    assert surface["identity"] == [f"{ORIGIN}/rest/user/whoami", f"{ORIGIN}/api/Users"]
    # the foreign origin and the unsafe (admin / logout) paths are never used
    for urls in surface.values():
        assert all(url.startswith(ORIGIN) for url in urls)
        assert not any("admin" in url or "logout" in url for url in urls)


def test_discovery_never_probes_outside_the_declared_scope() -> None:
    app = MockApp()
    result = ia.acquire_synthetic_identity(
        target_url=ORIGIN, crawled_data=CRAWL, client_factory=app.factory,
        scope_allows=lambda host: False,
    )
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "scope_not_declared"
    assert app.requests == []


def test_acquisition_creates_one_account_and_measures_the_session() -> None:
    app = MockApp()
    result = _acquire(app)
    assert result.status == ia.STATUS_CREATED, result.cause
    # exactly ONE account, created through the application's own
    # registration function with a synthetic address
    assert len(app.registered) == 1
    registered = app.registered[0]
    assert registered["email"].endswith(f"@{ia.SYNTHETIC_DOMAIN}")
    assert registered["password"] == registered["passwordRepeat"]
    # the session reached the application on a protected probe: anonymous
    # 401 -> bearer 200, measured, not assumed
    verification = result.evidence["verification"]
    assert verification["transport"] == ia.TRANSPORT_BEARER
    assert verification["probes"][0]["anonymous_status"] == 401
    assert verification["probes"][0]["session_status"] == 200
    assert result.session is not None
    assert result.session.headers == {"Authorization": f"Bearer {TOKEN}"}
    # the identity differential is counted: the registration, login and
    # verification requests are part of the campaign sequence
    assert result.evidence["requests"] == {"registration": 2, "login": 1, "verification": 2}
    assert len(app.requests) == 5
    _assert_no_secrets(result)


def test_blocked_with_the_named_cause_when_no_registration_function_was_crawled() -> None:
    app = MockApp()
    result = _acquire(app, crawled={"endpoints": [f"{ORIGIN}/", f"{ORIGIN}/api/Products"]})
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "registration_endpoint_not_discovered"
    assert app.requests == []


def test_blocked_when_the_field_the_refusal_names_has_no_published_options() -> None:
    app = MockApp(demand_field="securityQuestion")
    crawled = {"endpoints": [url for url in CRAWL["endpoints"] if "Questions" not in url]}
    result = _acquire(app, crawled=crawled)
    # the cause is what the registration run RETURNED — never the bare
    # status classification of its last recorded attempt
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "registration_requires_unlearnable_field:securityQuestion"
    assert app.registered == []
    _assert_no_secrets(result)


def test_a_plain_text_field_named_by_the_refusal_is_learned_and_filled() -> None:
    app = MockApp(demand_field="fullName")
    result = _acquire(app)
    assert result.status == ia.STATUS_CREATED, result.cause
    # filled under the application's OWN spelling, with a synthetic value
    assert app.registered[0]["fullName"] == "Synthetic Test"
    assert "fullName" in result.evidence["registration"]["field_names"]
    assert result.evidence["requests"]["registration"] == 3
    _assert_no_secrets(result)


def test_a_choice_field_is_learned_from_the_applications_own_options_list() -> None:
    app = MockApp(demand_security=True)
    result = _acquire(app)
    assert result.status == ia.STATUS_CREATED, result.cause
    assert len(app.registered) == 1
    # the first option's identifier the application itself published, and
    # a synthetic answer for the free-text field: nothing guessed
    assert app.registered[0]["securityQuestion"] == 1
    assert app.registered[0]["securityAnswer"] == "synthetic-answer"
    assert result.evidence["requests"]["option_reads"] == 1
    assert result.evidence["registration"]["option_reads"][0]["path"] == (
        "/api/SecurityQuestions")
    learned = result.evidence["registration"]["field_names"]
    assert "securityQuestion" in learned and "securityAnswer" in learned
    _assert_no_secrets(result)


def test_a_json_acceptance_without_the_identity_echo_never_registers_twice() -> None:
    app = MockApp(accept_without_echo=True)
    crawled = {"endpoints": [f"{ORIGIN}/api/Users", f"{ORIGIN}/api/Accounts",
                             f"{ORIGIN}/rest/user/login"]}
    result = _acquire(app, crawled=crawled)
    # the account may exist: the cause is named and NO second registration
    # is attempted on the next candidate
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "registration_response_identity_not_echoed"
    assert app.created_on == ["/api/Users"]
    assert not any(request.url.path == "/api/Accounts" for request in app.requests)


def test_blocked_when_the_application_refuses_the_session_on_every_transport() -> None:
    app = MockApp(refuse_session=True)
    result = _acquire(app)
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "session_not_accepted_by_application"
    refused = {probe["transport"] for probe in result.evidence["verification"]["probes"]
               if probe.get("outcome") == "session_refused"}
    assert refused == {ia.TRANSPORT_BEARER, ia.TRANSPORT_RAW, ia.TRANSPORT_COOKIE}
    assert result.session is None
    _assert_no_secrets(result)


def test_a_cookie_session_is_measured_on_the_cookie_transport() -> None:
    app = MockApp(cookie_session=True)
    result = _acquire(app)
    assert result.status == ia.STATUS_CREATED, result.cause
    assert result.evidence["login"]["artifact_kind"] == "cookie"
    assert result.evidence["verification"]["transport"] == ia.TRANSPORT_COOKIE
    assert result.session is not None
    assert result.session.cookies == {"token": app.token}
    assert result.session.headers == {}
    _assert_no_secrets(result)


def test_without_a_protected_probe_the_transport_is_named_unverified() -> None:
    app = MockApp(open_collection=True)
    crawled = {"endpoints": [f"{ORIGIN}/api/Users", f"{ORIGIN}/api/Products",
                             f"{ORIGIN}/rest/user/login"]}
    result = _acquire(app, crawled=crawled)
    assert result.status == ia.STATUS_CREATED, result.cause
    # nothing measured the session: the record says so, never "reached"
    assert result.evidence["verification"]["outcome"] == "default_transport_unverified"
    assert result.evidence["verification"]["transport"] == ia.TRANSPORT_BEARER
    assert result.evidence["requests"] == {"registration": 1, "login": 1, "verification": 1}


def test_without_a_login_function_no_second_registration_is_attempted() -> None:
    app = MockApp()
    crawled = {"endpoints": [f"{ORIGIN}/api/Users", f"{ORIGIN}/api/Products"]}
    result = _acquire(app, crawled=crawled)
    # the registration function is never used as a login function
    assert result.status == ia.STATUS_BLOCKED
    assert result.cause == "login_endpoint_not_discovered"
    assert len(app.registered) == 1
    assert result.evidence["requests"]["login"] == 0


# ---------------------------------------------------------------------------
# E2 — the ledger and the validator threads
# ---------------------------------------------------------------------------
def _exchange(url, *, method="GET", body=None, content_type=None, cookies=None,
              authorization=None):
    headers = [("content-type", content_type)] if content_type else []
    if cookies:
        headers.append(("cookie", cookies))
    if authorization:
        headers.append(("authorization", authorization))
    return cs.observe_exchange(
        method=method, url=url, request_headers=headers,
        request_body=None if body is None else body.encode(),
        status_code=200, response_headers=[("content-type", "application/json")],
        response_body=b'{"ok": true}', target_host=True,
    )


def test_observed_authorization_material_is_recorded_in_process_only() -> None:
    _exchange("http://t.test/api/Orders", method="POST", body='{"item": 5}',
              content_type="application/json", authorization=f"Bearer {TOKEN}")
    assert cs.observed_session_headers("http://t.test/api/Orders") == {
        "Authorization": f"Bearer {TOKEN}"}
    # never exported: the snapshot carries no session value
    assert TOKEN not in json.dumps(cs.snapshot())
    # a path without observed material answers None (no third source)
    assert cs.observed_session_headers("http://t.test/api/Other") is None
    cs.reset()
    assert cs.observed_session_headers("http://t.test/api/Orders") is None


def _api_finding(url: str, *, method: str = "GET", body=None, evidence=None) -> Finding:
    return Finding(
        id=uuid.uuid4(), title="API surface candidate", severity=Severity.MEDIUM,
        description="api_issue candidate for tests", tool_name="recon", url=url,
        request_method=method, request_data=dict(body or {}),
        vuln_class=VulnClass.API_ISSUE, confidence="tentative",
        confidence_level="Pending", evidence=dict(evidence or {}))


def _state(findings, **extra):
    state = {"findings": findings, "hypotheses": [], "evidence_ledger": [],
             "payloads_to_test": {}, "optimization_retries": {},
             "optimization_attempt_fingerprints": {}}
    state.update(extra)
    return state


def _wire(monkeypatch, tool_impl):
    import webpent.agents.validator.agent as vagent
    monkeypatch.setattr(vagent, "get_tool",
                        lambda name: SimpleNamespace(func=tool_impl[name]) if name in tool_impl
                        else None)
    bundle = SimpleNamespace(model_dump=lambda mode="json": {"schema_version": 1})
    monkeypatch.setattr(vagent, "verify_replay_evidence", lambda *a, **kw: SimpleNamespace(
        passed=False, reason="stub", proof_bundle=bundle, evidence={}))
    monkeypatch.setattr(vagent, "_persist_finding_incrementally",
                        lambda finding, thread_id=None: True)
    return vagent


def test_validator_threads_the_observed_authorization_material_to_the_tool(
        monkeypatch) -> None:
    _exchange("http://t.test/api/Orders", method="POST", body='{"item": 5}',
              content_type="application/json", authorization=f"Bearer {TOKEN}")
    calls: dict = {}

    def sqlmap(url, **kwargs):
        calls["headers"] = kwargs.get("extra_headers")
        calls["cookies"] = kwargs.get("session_cookies")
        return "all tested parameters do not appear to be injectable"

    vagent = _wire(monkeypatch, {"sqlmap": sqlmap})
    original = _api_finding("http://t.test/api/Orders", method="POST", body={"item": 5})
    vagent.validator_node(_state([original]))
    assert calls["headers"] == {"Authorization": f"Bearer {TOKEN}"}
    assert calls["cookies"] is None


def test_state_session_headers_are_the_fallback_when_nothing_was_observed(
        monkeypatch) -> None:
    _exchange("http://t.test/api/Orders", method="POST", body='{"item": 5}',
              content_type="application/json")
    calls: dict = {}

    def sqlmap(url, **kwargs):
        calls["headers"] = kwargs.get("extra_headers")
        return "all tested parameters do not appear to be injectable"

    vagent = _wire(monkeypatch, {"sqlmap": sqlmap})
    original = _api_finding("http://t.test/api/Orders", method="POST", body={"item": 5})
    vagent.validator_node(_state([original], session_headers={
        "Authorization": f"Bearer {TOKEN}", "X-Request-Id": "trace-1"}))
    # only the authorization material is threaded; no other header rides along
    assert calls["headers"] == {"Authorization": f"Bearer {TOKEN}"}


def test_a_header_session_401_carries_the_named_rejection_cause(monkeypatch) -> None:
    _exchange("http://t.test/api/Orders", method="POST", body='{"item": 5}',
              content_type="application/json", authorization=f"Bearer {TOKEN}")
    vagent = _wire(monkeypatch, {"sqlmap": lambda url, **kwargs: SQLMAP_401})
    original = _api_finding("http://t.test/api/Orders", method="POST", body={"item": 5})
    update = vagent.validator_node(_state([original]))
    derived = [f for f in update["findings"] if str(f.vuln_class) == "sqli"]
    evidence = derived[0].evidence
    assert evidence["validation_failure_reason"] == "auth_required"
    assert evidence["auth_401_cause"] == "session_threaded_server_rejected"
    assert evidence["session_headers_threaded"] is True
    assert evidence["session_cookies_threaded"] is False
    # the verdict record carries the named cause and never the value
    verdicts = json.dumps(cs.snapshot()["tool_verdicts"])
    assert TOKEN not in verdicts
    assert any(v["auth_cause"] == "session_threaded_server_rejected"
               for v in cs.snapshot()["tool_verdicts"])


def test_an_anonymous_campaign_still_names_the_anonymous_cause(monkeypatch) -> None:
    _exchange("http://t.test/api/Orders", method="POST", body='{"item": 5}',
              content_type="application/json")
    vagent = _wire(monkeypatch, {"sqlmap": lambda url, **kwargs: SQLMAP_401})
    original = _api_finding("http://t.test/api/Orders", method="POST", body={"item": 5})
    update = vagent.validator_node(_state([original]))
    derived = [f for f in update["findings"] if str(f.vuln_class) == "sqli"]
    evidence = derived[0].evidence
    assert evidence["auth_401_cause"] == "no_observed_session"
    assert evidence["session_headers_threaded"] is False


# ---------------------------------------------------------------------------
# E3 — the wrappers carry the material and the raw output never does
# ---------------------------------------------------------------------------
@pytest.fixture
def in_scope(monkeypatch):
    monkeypatch.setattr("webpent.shared.engagement_scope.is_engagement_target_host",
                        lambda host: True)
    monkeypatch.setattr("webpent.shared.engagement_scope.get_engagement_target_hosts",
                        lambda: ["t.test"])


def test_sqlmap_argv_carries_the_authorization_header(monkeypatch, in_scope) -> None:
    from webpent.tools.exploitation import sqlmap

    cmd = sqlmap._build_sqlmap_cmd(
        "http://t.test/api/Orders?item=1",
        extra_headers={"Authorization": f"Bearer {TOKEN}"},
    )
    index = cmd.index("--headers")
    assert cmd[index + 1] == f"Authorization: Bearer {TOKEN}"
    # a JSON body's content type rides the same block
    cmd_json = sqlmap._build_sqlmap_cmd(
        "http://t.test/api/Orders", request_data={"item": 1}, body_is_json=True,
        extra_headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert sorted(cmd_json[cmd_json.index("--headers") + 1].split("\n")) == [
        "Authorization: Bearer " + TOKEN, "Content-Type: application/json"]
    # and no header, no switch — the anonymous argv is unchanged
    anonymous = sqlmap._build_sqlmap_cmd("http://t.test/api/Orders?item=1")
    assert "--headers" not in anonymous
    json_only = sqlmap._build_sqlmap_cmd(
        "http://t.test/api/Orders", request_data={"item": 1}, body_is_json=True)
    assert json_only[json_only.index("--headers") + 1] == "Content-Type: application/json"


def test_sqlmap_raw_output_never_carries_a_session_value(monkeypatch, in_scope) -> None:
    from webpent.tools.exploitation import sqlmap

    captured: dict = {}

    def fake_run_command(cmd, timeout=None):
        captured["cmd"] = cmd
        return (f"[INFO] fetched HTTP header 'Authorization: Bearer {TOKEN}'\n"
                f"[INFO] fetched HTTP cookie 'token=cookie-fixture-0123456789'\n"
                "all tested parameters do not appear to be injectable")

    monkeypatch.setattr(sqlmap, "run_command", fake_run_command)
    output = sqlmap.run_sqlmap(
        "http://t.test/api/Orders?item=1",
        session_cookies={"token": "cookie-fixture-0123456789"},
        extra_headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert TOKEN not in output
    assert "cookie-fixture-0123456789" not in output
    assert "<redacted-session-value>" in output
    assert "do not appear to be injectable" in output
    # the argv itself carried the material to the tool
    assert captured["cmd"][captured["cmd"].index("--headers") + 1] == (
        f"Authorization: Bearer {TOKEN}")


def test_dalfox_argv_carries_the_authorization_header(monkeypatch, in_scope) -> None:
    from webpent.tools.exploitation import dalfox

    captured: dict = {}

    def fake_run_command(cmd, timeout=None):
        captured["cmd"] = cmd
        return '{"results": []}'

    monkeypatch.setattr(dalfox, "run_command", fake_run_command)
    dalfox.run_dalfox("http://t.test/api/Orders?item=1",
                      extra_headers={"Authorization": f"Bearer {TOKEN}"})
    assert f"Authorization: Bearer {TOKEN}" in captured["cmd"]


# ---------------------------------------------------------------------------
# the node seam and the redaction helper
# ---------------------------------------------------------------------------
def test_identity_node_runs_the_acquisition_first_under_the_flag(monkeypatch) -> None:
    from webpent.shared import identity_provisioning as ip

    class _Settings:
        synthetic_identity_acquisition_enabled = True
        identity_provisioning_enabled = False

    monkeypatch.setattr(ip, "get_settings", lambda: _Settings())
    seen: dict = {}

    def fake_acquire(**kwargs):
        seen.update(kwargs)
        return ia.IdentityAcquisition(
            status=ia.STATUS_CREATED, cause=None,
            evidence={"requests": {"registration": 2, "login": 1, "verification": 2}},
            session=ia.SessionMaterial(
                headers={"Authorization": f"Bearer {TOKEN}"}, cookies={},
                transport=ia.TRANSPORT_BEARER),
        )

    monkeypatch.setattr(ia, "acquire_synthetic_identity", fake_acquire)
    out = ip.identity_provisioning_node({"target_url": ORIGIN, "crawled_data": CRAWL})
    # the session takes the seat the operator-configured sessions use
    assert out["session_headers"] == {"Authorization": f"Bearer {TOKEN}"}
    assert out["identity_provisioning_status"] == "verified"
    assert out["identity_acquisition"]["status"] == ia.STATUS_CREATED
    assert TOKEN not in json.dumps(out["identity_acquisition"])
    assert seen["target_url"] == ORIGIN and seen["client_factory"] is not None


def test_identity_node_records_the_blocked_cause_and_leaves_the_mailbox_path(
        monkeypatch) -> None:
    from webpent.shared import identity_provisioning as ip

    class _Settings:
        synthetic_identity_acquisition_enabled = True
        identity_provisioning_enabled = False

    monkeypatch.setattr(ip, "get_settings", lambda: _Settings())
    monkeypatch.setattr(ia, "acquire_synthetic_identity", lambda **kw: ia.IdentityAcquisition(
        status=ia.STATUS_BLOCKED, cause="registration_endpoint_not_discovered",
        evidence={"requests": {"registration": 0}}, session=None))
    out = ip.identity_provisioning_node({"target_url": ORIGIN, "crawled_data": CRAWL})
    assert out["identity_provisioning_status"] == "blocked"
    assert out["identity_acquisition"]["cause"] == "registration_endpoint_not_discovered"
    assert "session_headers" not in out
    assert out["errors"] == ["identity_acquisition:registration_endpoint_not_discovered"]


def test_identity_node_is_untouched_when_the_flag_is_off(monkeypatch) -> None:
    from webpent.shared import identity_provisioning as ip

    class _Settings:
        synthetic_identity_acquisition_enabled = False
        identity_provisioning_enabled = False

    monkeypatch.setattr(ip, "get_settings", lambda: _Settings())
    called: list = []
    monkeypatch.setattr(ia, "acquire_synthetic_identity", lambda **kw: called.append(kw))
    out = ip.identity_provisioning_node({"target_url": ORIGIN, "crawled_data": CRAWL})
    assert out == {"identity_provisioning_status": "disabled"}
    assert called == []


# ---------------------------------------------------------------------------
# the node against the REAL initial-state shape — battery #26 measured the
# node reading an ingress alias the real state never writes (the URL lives
# on state["target"]) and naming scope_not_declared on every campaign, while
# the hand-built node states above all passed
# ---------------------------------------------------------------------------
def _synthetic_flag_on(monkeypatch) -> None:
    from webpent.shared import identity_provisioning as ip

    class _Settings:
        synthetic_identity_acquisition_enabled = True
        identity_provisioning_enabled = False

    monkeypatch.setattr(ip, "get_settings", lambda: _Settings())


def _real_initial_state(url: str) -> dict:
    from webpent.models.targets import Target
    from webpent.state.initial_state import build_initial_state

    state = dict(build_initial_state(Target(url=url), thread_id="umdr57-real-shape"))
    state["crawled_data"] = CRAWL
    return state


def test_identity_node_passes_the_scope_gate_on_the_real_initial_state(monkeypatch) -> None:
    from webpent.shared import identity_provisioning as ip

    _synthetic_flag_on(monkeypatch)
    app = MockApp()
    monkeypatch.setattr("webpent.shared.http.make_safe_httpx_client", app.factory)
    monkeypatch.setattr("webpent.shared.engagement_scope.is_engagement_target_host",
                        lambda host: host == "lab.test")
    state = _real_initial_state(ORIGIN)
    # the shape the hunt CLI really builds: no top-level alias, the URL on target
    assert "target_url" not in state and state["target"].url == ORIGIN
    out = ip.identity_provisioning_node(state)
    record = out["identity_acquisition"]
    assert record["target_url"] == ORIGIN
    assert record["status"] == ia.STATUS_CREATED, record["cause"]
    assert len(app.registered) == 1
    _assert_no_secrets(ia.IdentityAcquisition(
        status=ia.STATUS_CREATED, cause=None, evidence=record, session=None))


def test_identity_node_reads_the_mapping_form_of_the_target(monkeypatch) -> None:
    """After a checkpoint round-trip ``target`` is a plain mapping."""
    from webpent.shared import identity_provisioning as ip

    _synthetic_flag_on(monkeypatch)
    seen: dict = {}

    def fake_acquire(**kwargs):
        seen.update(kwargs)
        return ia.IdentityAcquisition(
            status=ia.STATUS_BLOCKED, cause="registration_endpoint_not_discovered",
            evidence={"target_url": kwargs["target_url"]}, session=None)

    monkeypatch.setattr(ia, "acquire_synthetic_identity", fake_acquire)
    out = ip.identity_provisioning_node({"target": {"url": ORIGIN}, "crawled_data": CRAWL})
    assert seen["target_url"] == ORIGIN
    assert out["identity_acquisition"]["target_url"] == ORIGIN


def test_identity_node_keeps_the_honest_cause_without_any_declared_url(
        monkeypatch) -> None:
    from webpent.shared import identity_provisioning as ip

    _synthetic_flag_on(monkeypatch)
    app = MockApp()
    monkeypatch.setattr("webpent.shared.http.make_safe_httpx_client", app.factory)
    out = ip.identity_provisioning_node({"crawled_data": CRAWL})
    record = out["identity_acquisition"]
    assert record["target_url"] == "" and record["cause"] == "scope_not_declared"
    assert out["identity_provisioning_status"] == "blocked"
    assert app.requests == []


def test_redaction_touches_only_the_threaded_values() -> None:
    text = (f"header 'Authorization: Bearer {TOKEN}' cookie 'token=cookie-fixture-0123456789' "
            "and the tool's own words: all tested parameters do not appear to be injectable")
    out = ia.redact_session_material(
        text, cookies={"token": "cookie-fixture-0123456789"},
        headers={"Authorization": f"Bearer {TOKEN}"})
    assert TOKEN not in out and "cookie-fixture-0123456789" not in out
    assert out.count("<redacted-session-value>") == 2
    assert out.endswith("all tested parameters do not appear to be injectable")
    assert ia.redact_session_material(text) == text
