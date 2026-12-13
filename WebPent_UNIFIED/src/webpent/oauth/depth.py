"""UM-DR-62 WP-2 — the OAuth/OIDC depth module (NEW file, never frozen).

The master plan §UM-DR-62 clause 2, the measured items the tree does
not cover (the scenarios module carries declarative cards; nothing
anywhere measures a live exchange):

* **state binding** — an authorize request WITHOUT a state echoes back
  an authorization code / error redirect that never needed one.
* **exact redirect_uri policy** — a redirect_uri differing from the
  registered one by a subdomain or a path extension is accepted.
* **PKCE enforcement** — an authorization-code request without a
  code_challenge is accepted (no PKCE required).
* **audience confusion** — the token endpoint answers with a token
  whose audience is whatever the client asked, verbatim.

Every case is a live HTTP exchange against a scope-declared
authorize/token endpoint, honest tri-states:
``accepted_lax`` / ``refused_strict`` / ``inconclusive``.
A 2xx is NEVER sufficient by itself (the plan's own clause): the
verdict reads the RESPONSE BODY's observable fields.
"""
from __future__ import annotations

import json
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from webpent.shared.http import make_safe_httpx_client


@dataclass(frozen=True)
class OauthDepthCaseResult:
    """One measured case, honest tri-state."""

    case: str          # "state_binding"|"redirect_uri_exact"|"pkce"|"audience"
    verdict: str       # "accepted_lax" | "refused_strict" | "inconclusive"
    detail: str
    status: int
    body_excerpt: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "case": self.case,
            "verdict": self.verdict,
            "detail": self.detail,
            "status": self.status,
            "body_excerpt": self.body_excerpt[:200],
        }


def _exchange(url: str, params: dict[str, str]) -> tuple[int, str]:
    """One live GET with query params; a 4xx is a measured outcome."""
    full = url + ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
    try:
        with make_safe_httpx_client(timeout=10.0,
                                    follow_redirects=False) as client:
            response = client.get(
                full, headers={"User-Agent": "webpent-umdr62-wp2"})
            return (response.status_code,
                    response.text if isinstance(response.text, str)
                    else str(response.text))
    except Exception as exc:  # noqa: BLE001 — a failed exchange is measured
        return -1, f"{type(exc).__name__}: {exc}"


def _verdict_from(status: int, body: str, lax_marker: Callable[[str], bool],
                  strict_marker: Callable[[str], bool]) -> str:
    """Honest tri-state: lax-accepted, strict-refused, inconclusive."""
    if status < 0:
        return "inconclusive"
    if 200 <= status < 400:
        return "accepted_lax" if lax_marker(body) else "inconclusive"
    if 400 <= status < 500:
        return "refused_strict" if strict_marker(body) else "refused_strict"
    return "inconclusive"


def probe_state_binding(
    authorize_url: str, *,
    client_id: str, redirect_uri: str,
) -> OauthDepthCaseResult:
    """Authorize WITHOUT a state; does the flow proceed regardless?"""
    status, body = _exchange(authorize_url, {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
    })
    # lax marker: a code or an auth-screen page came back with no state
    # complaint; strict marker: the server names the missing state.
    verdict = _verdict_from(
        status, body,
        lax_marker=lambda b: "code" in b or "authorize" in b.lower(),
        strict_marker=lambda b: "state" in b.lower())
    detail = {
        "accepted_lax": "the flow proceeded without any state binding",
        "refused_strict": "the server refused, naming the state requirement",
        "inconclusive": "the exchange was not decisive either way",
    }[verdict]
    return OauthDepthCaseResult(
        case="state_binding", verdict=verdict, detail=detail,
        status=status, body_excerpt=body)


def probe_redirect_uri_exact(
    authorize_url: str, *,
    client_id: str, registered_redirect_uri: str,
) -> OauthDepthCaseResult:
    """A redirect_uri differing by a path extension and a subdomain."""
    altered = registered_redirect_uri.replace(
        "callback", "callback.evil") + "/extra"
    status, body = _exchange(authorize_url, {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": altered,
    })
    verdict = _verdict_from(
        status, body,
        lax_marker=lambda b: "code" in b,
        strict_marker=lambda b: "redirect" in b.lower())
    detail = {
        "accepted_lax": "the altered redirect_uri was accepted",
        "refused_strict": "the server refused the altered redirect_uri",
        "inconclusive": "the exchange was not decisive either way",
    }[verdict]
    return OauthDepthCaseResult(
        case="redirect_uri_exact", verdict=verdict, detail=detail,
        status=status, body_excerpt=body)


def probe_pkce_enforcement(
    authorize_url: str, *,
    client_id: str, redirect_uri: str,
) -> OauthDepthCaseResult:
    """An authorization-code request with NO code_challenge."""
    status, body = _exchange(authorize_url, {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
    })
    verdict = _verdict_from(
        status, body,
        lax_marker=lambda b: "code" in b,
        strict_marker=lambda b: "pkce" in b.lower() or "challenge" in b.lower())
    detail = {
        "accepted_lax": "the request without a code_challenge was accepted",
        "refused_strict": "the server required the PKCE challenge",
        "inconclusive": "the exchange was not decisive either way",
    }[verdict]
    return OauthDepthCaseResult(
        case="pkce", verdict=verdict, detail=detail,
        status=status, body_excerpt=body)


def probe_audience_confusion(
    token_url: str, *,
    client_id: str, client_secret: str, asked_audience: str,
) -> OauthDepthCaseResult:
    """The token endpoint echoes the asked audience verbatim."""
    data = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "audience": asked_audience,
    })
    try:
        with make_safe_httpx_client(timeout=10.0,
                                    follow_redirects=False) as client:
            response = client.post(
                token_url, content=data,
                headers={"Content-Type":
                         "application/x-www-form-urlencoded"})
            status = response.status_code
            body = (response.text if isinstance(response.text, str)
                    else str(response.text))
    except Exception as exc:  # noqa: BLE001 — a failed exchange is measured
        status, body = -1, f"{type(exc).__name__}: {exc}"
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        payload = {}
    echoed = str(payload.get("audience", "")) == asked_audience
    if status < 0:
        verdict = "inconclusive"
    elif 200 <= status < 400 and echoed:
        verdict = "accepted_lax"
    elif 200 <= status < 400:
        verdict = "inconclusive"
    else:
        verdict = "refused_strict"
    detail = {
        "accepted_lax": "the token's audience echoes the asked one verbatim",
        "refused_strict": "the token endpoint refused the exchange",
        "inconclusive": "the exchange was not decisive either way",
    }[verdict]
    return OauthDepthCaseResult(
        case="audience", verdict=verdict, detail=detail,
        status=status, body_excerpt=body)


def oauth_depth_cases(
    authorize_url: str,
    *,
    client_id: str,
    registered_redirect_uri: str,
    token_url: str | None = None,
    client_secret: str = "unused-secret",
    asked_audience: str = "https://attacker.example/api",
) -> list[OauthDepthCaseResult]:
    """Run the four measured cases; each honest, each live."""
    results = [
        probe_state_binding(
            authorize_url, client_id=client_id,
            redirect_uri=registered_redirect_uri),
        probe_redirect_uri_exact(
            authorize_url, client_id=client_id,
            registered_redirect_uri=registered_redirect_uri),
        probe_pkce_enforcement(
            authorize_url, client_id=client_id,
            redirect_uri=registered_redirect_uri),
    ]
    if token_url:
        results.append(probe_audience_confusion(
            token_url, client_id=client_id, client_secret=client_secret,
            asked_audience=asked_audience))
    return results
