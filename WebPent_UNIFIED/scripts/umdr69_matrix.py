#!/usr/bin/env python3
"""UM-DR-69 — the provisioned-identity matrix, measured before/after.

Three contract shapes, each measured at the identity seam twice — with
the operator's authorized-identity channel OFF (the pre-window
behavior: a blind campaign on an application with no public
self-registration is BLOCKED at the named cause) and with the channel
ON (the operator's legal identity logged in through the application's
OWN login function):

1. the wall app (a login function + a protected read, NO registration
   function — the WebGoat/DVWA shape the battery measured);
2. the fallback app (registration + login; the provisioned password is
   WRONG — the synthetic path must stay the fallback, unchanged, with
   the failed attempt recorded, never hidden);
3. the honest refusals (no login function in the crawl — unchanged
   before and after).

The fake application is the tests' own contract (no real application's
path); the measurements are the functions' returned records.
Writes deliverables/umdr69/EVIDENCE/provisioned_identity_matrix.{json,md}.
"""
from __future__ import annotations

import json
from pathlib import Path

import httpx

from webpent.shared import identity_acquisition as ia

ORIGIN = "http://lab.test"
TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJkYXRhIjp7ImlkIjo3fX0.fixture-signature-0123456789"
USER = "op-lab-user"
PASSWORD = "correct-horse-fixture-0123456789"
EVIDENCE = Path(__file__).resolve().parents[1] / "deliverables" / "umdr69" / "EVIDENCE"


class WallApp:
    """The tests' contract app: a login that accepts only the provisioned
    password (or one a registration created), a protected read, and an
    optional registration collection."""

    def __init__(self, *, with_registration: bool = False) -> None:
        self.with_registration = with_registration
        self.known_passwords = {PASSWORD}
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if (request.method == "POST" and self.with_registration
                and path.rstrip("/") in ("/api/Users", "/api/Accounts")):
            body = json.loads(request.content or b"{}")
            self.known_passwords.add(body.get("password") or "")
            return httpx.Response(201, json={"data": {"id": 7, "email": body.get("email")}})
        if request.method == "POST" and path == "/rest/user/login":
            body = json.loads(request.content or b"{}")
            if body.get("password") not in self.known_passwords:
                return httpx.Response(401, json={"error": "Invalid credentials"})
            return httpx.Response(200, json={"authentication": {"token": TOKEN, "bid": 1}})
        if request.method == "GET" and path == "/rest/user/whoami":
            if request.headers.get("authorization") == f"Bearer {TOKEN}":
                return httpx.Response(200, json={"user": {"id": 7}})
            return httpx.Response(401, json={"error": "Authorization header is missing."})
        return httpx.Response(404, text="Not found")

    def factory(self, **kwargs):
        kwargs.pop("verify", None)
        return httpx.Client(transport=httpx.MockTransport(self), **kwargs)


CRAWL_WALL = {"endpoints": [
    f"{ORIGIN}/", f"{ORIGIN}/main.js", f"{ORIGIN}/api/Products",
    f"{ORIGIN}/rest/user/login", f"{ORIGIN}/rest/user/whoami", f"{ORIGIN}/logout"]}
CRAWL_BOTH = {"endpoints": list(CRAWL_WALL["endpoints"]) + [f"{ORIGIN}/api/Users"]}
CRAWL_NO_LOGIN = {"endpoints": [f"{ORIGIN}/", f"{ORIGIN}/api/Products"]}
SCOPE = lambda host: host == "lab.test"  # noqa: E731 — the lab's own scope


def _synthetic(app: WallApp, crawl: dict):
    return ia.acquire_synthetic_identity(
        target_url=ORIGIN, crawled_data=crawl,
        client_factory=app.factory, scope_allows=SCOPE)


def _provisioned(app: WallApp, crawl: dict, password: str = PASSWORD):
    return ia.acquire_provisioned_identity(
        target_url=ORIGIN, crawled_data=crawl,
        credentials={"username": USER, "password": password},
        client_factory=app.factory, scope_allows=SCOPE)


def _row(name: str, app: WallApp, crawl: dict, runner) -> dict:
    result = runner(app)
    record = {k: result.evidence.get(k) for k in ("channel", "requests")}
    record["status"] = result.status
    record["cause"] = result.cause
    record["login"] = result.evidence.get("login", {})
    record["verification"] = result.evidence.get("verification", {})
    record["session_present"] = result.session is not None
    record["registered_on_app"] = len(getattr(app, "requests", [])) and any(
        r.method == "POST" and r.url.path.rstrip("/") in ("/api/Users", "/api/Accounts")
        for r in app.requests)
    return {"shape": name, "record": record}


def main() -> None:
    # 1. the wall app: before (channel off = the pre-window blind
    #    campaign) vs after (the operator's legal identity)
    before_app = WallApp()
    before = _row("wall_before_channel_off", before_app, CRAWL_WALL,
                   lambda app: _synthetic(app, CRAWL_WALL))
    after_app = WallApp()
    after = _row("wall_after_channel_on", after_app, CRAWL_WALL,
                 lambda app: _provisioned(app, CRAWL_WALL))

    # 2. the fallback app, measured through the NODE (the seam the
    #    campaign really runs): before (synthetic flag on, no channel)
    #    vs after (the same + a WRONG-password operator file) — the
    #    synthetic path must stay the fallback, unchanged, with the
    #    failed attempt recorded, never hidden.
    import tempfile

    from webpent.shared import engagement_scope
    from webpent.shared import http as shared_http
    from webpent.shared import identity_provisioning as ip

    real_settings = ip.get_settings
    real_client = shared_http.make_safe_httpx_client
    real_scope = engagement_scope.is_engagement_target_host
    engagement_scope.is_engagement_target_host = SCOPE

    class _Settings:
        synthetic_identity_acquisition_enabled = True
        identity_provisioning_enabled = False
        authorized_identity_file = ""

    class _SettingsWithFile(_Settings):
        def __init__(self, path: str) -> None:
            self.authorized_identity_file = path

    def _node_row(name: str, app: WallApp, settings: object) -> dict:
        shared_http.make_safe_httpx_client = app.factory
        ip.get_settings = lambda: settings
        out = ip.identity_provisioning_node(
            {"target_url": ORIGIN, "crawled_data": CRAWL_BOTH,
             "thread_id": "umdr69-matrix"})
        record = dict(out.get("identity_acquisition") or {})
        return {"shape": name, "record": {
            "status": record.get("status"), "cause": record.get("cause"),
            "channel": record.get("channel"),
            "provisioned_attempt": record.get("provisioned_attempt"),
            "requests": record.get("requests"),
            "session_present": bool(out.get("session_headers")),
            "registered_on_app": any(
                r.method == "POST" and r.url.path.rstrip("/") in (
                    "/api/Users", "/api/Accounts") for r in app.requests),
        }}

    try:
        with tempfile.TemporaryDirectory() as tmp:
            wrong_file = Path(tmp) / "authorized.json"
            wrong_file.write_text(json.dumps(
                {"username": USER, "password": "wrong-horse-fixture"}),
                encoding="utf-8")
            fb_before_app = WallApp(with_registration=True)
            fb_before = _node_row(
                "fallback_before_channel_off", fb_before_app, _Settings())
            fb_after_app = WallApp(with_registration=True)
            fb_after = _node_row(
                "fallback_after_wrong_provisioned", fb_after_app,
                _SettingsWithFile(str(wrong_file)))
    finally:
        ip.get_settings = real_settings
        shared_http.make_safe_httpx_client = real_client
        engagement_scope.is_engagement_target_host = real_scope

    # 3. the honest refusals, unchanged before and after
    nologin_app = WallApp()
    nologin = _row("no_login_in_crawl", nologin_app, CRAWL_NO_LOGIN,
                   lambda app: _provisioned(app, CRAWL_NO_LOGIN))
    scope_app = WallApp()
    out_of_scope = _row("undeclared_scope", scope_app, CRAWL_WALL,
                        lambda app: ia.acquire_provisioned_identity(
                            target_url="http://elsewhere.test", crawled_data=CRAWL_WALL,
                            credentials={"username": USER, "password": PASSWORD},
                            client_factory=app.factory,
                            scope_allows=lambda host: host == "lab.test"))

    rows = [before, after, fb_before, fb_after, nologin, out_of_scope]
    verdicts = {
        "wall_before": (before["record"]["status"], before["record"]["cause"]),
        "wall_after": (after["record"]["status"], after["record"]["cause"]),
        "wall_after_session_reached": any(
            p.get("outcome") == "session_reached"
            for p in after["record"]["verification"].get("probes", [])),
        "wall_after_no_registration_request": not after["record"]["registered_on_app"],
        "fallback_unchanged": (
            fb_before["record"]["status"] == fb_after["record"]["status"]
            and fb_before["record"]["cause"] == fb_after["record"]["cause"]),
        "fallback_attempt_recorded": bool(
            (fb_after["record"].get("provisioned_attempt") or {}).get("cause")),
        "no_login_blocks_unchanged": nologin["record"]["cause"] == "login_endpoint_not_discovered",
        "scope_blocks_before_any_request": (
            out_of_scope["record"]["cause"] == "scope_not_declared"
            and out_of_scope["record"]["requests"]["login"] == 0),
    }
    payload = {
        "schema": "umdr69-provisioned-identity-matrix/1.0.0",
        "measured_at": "2026-12-25",
        "engine_at_head": "d0b2e58",
        "the_gap_as_measured": (
            "batteries 63/64 job logs (read first-hand 2026-12-25): "
            "webgoat/run1 and dvwa/run1 both identity_acquisition "
            "status=BLOCKED cause=registration_endpoint_not_discovered, "
            "RESEARCH CAMPAIGN SKIPPED: no_hypotheses, findings 0/0"),
        "rows": rows,
        "verdicts": verdicts,
        "the_law_unchanged": (
            "the operator's credentials live only for the login request; "
            "the application's own login function is the only consumer; "
            "zero-knowledge intact (no application literal anywhere); the "
            "synthetic path is the unchanged fallback"),
    }
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "provisioned_identity_matrix.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# UM-DR-69 — the provisioned legal identity, measured before/after",
        "",
        f"Engine at head `{payload['engine_at_head']}` · the identity seam "
        "(the tests' own contract app; no real application's path).",
        "",
        "| shape | status | cause | session |",
        "| --- | --- | --- | --- |",
    ]
    for row in rows:
        r = row["record"]
        lines.append(
            f"| {row['shape']} | {r['status']} | {r['cause']} | "
            f"{'yes' if r['session_present'] else 'no'} |")
    lines += [
        "",
        f"- wall before/after: `{verdicts['wall_before']}` -> "
        f"`{verdicts['wall_after']}`, the session reached the protected "
        f"probe: **{verdicts['wall_after_session_reached']}**; no "
        f"registration request was made: **{verdicts['wall_after_no_registration_request']}**",
        f"- the synthetic fallback is unchanged: **{verdicts['fallback_unchanged']}**; "
        f"the failed provisioned attempt is recorded, never hidden: "
        f"**{verdicts['fallback_attempt_recorded']}**",
        f"- no login in the crawl blocks unchanged: **{verdicts['no_login_blocks_unchanged']}**; "
        "an undeclared scope blocks before any request: "
        f"**{verdicts['scope_blocks_before_any_request']}**",
        "",
        "The gap as measured before the window: " + payload["the_gap_as_measured"],
        "",
        payload["the_law_unchanged"],
    ]
    (EVIDENCE / "provisioned_identity_matrix.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
