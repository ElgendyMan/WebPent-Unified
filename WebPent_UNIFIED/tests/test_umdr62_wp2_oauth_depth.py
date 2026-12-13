"""UM-DR-62 WP-2 — the OAuth depth cases, measured on a live pair.

The pair rides the REAL module (`webpent.oauth.depth` — live HTTP
exchanges, honest tri-states, a 2xx never sufficient by itself)
against two live loopback servers:

- the lax lab must yield ``accepted_lax`` on state binding, exact
  redirect_uri, PKCE, and audience echo;
- the strict lab must yield ``refused_strict`` on every case;

and the recorders must show the probes actually arrived.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_LAB = Path(__file__).parent / "lab" / "umdr62" / "oauth_depth_lab.py"
_spec = importlib.util.spec_from_file_location("umdr62_oauth_lab", _LAB)
lab = importlib.util.module_from_spec(_spec)
sys.modules["umdr62_oauth_lab"] = lab
_spec.loader.exec_module(lab)  # type: ignore[union-attr]

from webpent.oauth.depth import oauth_depth_cases  # noqa: E402
from webpent.shared.engagement_scope import (  # noqa: E402
    clear_engagement_target_hosts,
    set_engagement_target_hosts,
)


@pytest.fixture()
def lax_pair():
    httpd, recorder, port = lab.start_lab("lax")
    token = set_engagement_target_hosts(f"http://127.0.0.1:{port}")
    base = f"http://127.0.0.1:{port}"
    yield f"{base}/authorize", f"{base}/token", recorder
    clear_engagement_target_hosts(token)
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture()
def strict_pair():
    httpd, recorder, port = lab.start_lab("strict")
    token = set_engagement_target_hosts(f"http://127.0.0.1:{port}")
    base = f"http://127.0.0.1:{port}"
    yield f"{base}/authorize", f"{base}/token", recorder
    clear_engagement_target_hosts(token)
    httpd.shutdown()
    httpd.server_close()


def test_lax_lab_accepts_every_case(lax_pair):
    authorize, token, recorder = lax_pair
    results = oauth_depth_cases(
        authorize,
        client_id="client-1",
        registered_redirect_uri="https://app.example/callback",
        token_url=token)
    by_case = {r.case: r for r in results}
    assert by_case["state_binding"].verdict == "accepted_lax", by_case["state_binding"].as_dict()
    assert by_case["redirect_uri_exact"].verdict == "accepted_lax", \
        by_case["redirect_uri_exact"].as_dict()
    assert by_case["pkce"].verdict == "accepted_lax", by_case["pkce"].as_dict()
    assert by_case["audience"].verdict == "accepted_lax", by_case["audience"].as_dict()
    assert recorder.snapshot(), "the probes must actually have arrived"


def test_strict_lab_refuses_every_case(strict_pair):
    authorize, token, recorder = strict_pair
    results = oauth_depth_cases(
        authorize,
        client_id="client-1",
        registered_redirect_uri="https://app.example/callback",
        token_url=token)
    by_case = {r.case: r for r in results}
    assert by_case["state_binding"].verdict == "refused_strict", by_case["state_binding"].as_dict()
    assert by_case["redirect_uri_exact"].verdict == "refused_strict", \
        by_case["redirect_uri_exact"].as_dict()
    assert by_case["pkce"].verdict == "refused_strict", by_case["pkce"].as_dict()
    assert by_case["audience"].verdict == "refused_strict", by_case["audience"].as_dict()
    assert recorder.snapshot(), "the probes must actually have arrived"


def test_no_token_url_skips_audience(lax_pair):
    """Without a token endpoint the audience case is simply not run —
    the module never claims a case it did not measure."""
    authorize, _token, _recorder = lax_pair
    results = oauth_depth_cases(
        authorize,
        client_id="client-1",
        registered_redirect_uri="https://app.example/callback")
    assert all(r.case != "audience" for r in results)
