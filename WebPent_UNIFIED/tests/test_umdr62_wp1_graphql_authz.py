"""UM-DR-62 WP-1 — the GraphQL authorization-depth cases, measured.

The pair rides the REAL module (`graphql_testing/authz.py` over the
`deep.py` plumbing — flag, scope-check, ledger, fail-closed send)
against two live loopback servers:

- the no-authz lab must yield ``executed_both`` on all three cases;
- the authz lab must yield ``refused_second`` (per-field and tenant)
  — never ``executed_both``;

and the recorders must show the probes actually arrived.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_LAB = Path(__file__).parent / "lab" / "umdr62" / "graphql_authz_lab.py"
_spec = importlib.util.spec_from_file_location("umdr62_gql_authz_lab", _LAB)
lab = importlib.util.module_from_spec(_spec)
sys.modules["umdr62_gql_authz_lab"] = lab
_spec.loader.exec_module(lab)  # type: ignore[union-attr]

from webpent.graphql_testing.authz import (  # noqa: E402
    graphql_authorization_cases,
)


class _Ledger:
    """The recording ledger the plumbing requires."""

    def __init__(self) -> None:
        self.entries: list[tuple[str, str]] = []

    def record(self, method: str, endpoint: str, **flags: object) -> bool:
        self.entries.append((method, endpoint))
        return True


def _make_send(base_url: str, recorder: object):
    def send(endpoint: str, body: str) -> tuple[int, str]:
        import urllib.error
        import urllib.request

        req = urllib.request.Request(
            endpoint, data=body.encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            # a refusal (4xx) is a MEASURED outcome, not a transport
            # failure: return it for the case's honest verdict.
            return exc.code, exc.read().decode("utf-8", "replace")
    return send


@pytest.fixture(autouse=True)
def _flag_on(monkeypatch):
    """The operator's flag gates every case — on for the measurement."""
    monkeypatch.setattr(
        "webpent.config.settings.get_settings",
        lambda: type("S", (), {
            "enable_graphql_deep": True,
            "graphql_deep_max_batch": 10})())


@pytest.fixture()
def no_authz_pair():
    httpd, recorder, port = lab.start_lab("no_authz")
    yield f"http://127.0.0.1:{port}/graphql", recorder
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture()
def authz_pair():
    httpd, recorder, port = lab.start_lab("authz")
    yield f"http://127.0.0.1:{port}/graphql", recorder
    httpd.shutdown()
    httpd.server_close()


def test_no_authz_lab_executes_both(no_authz_pair):
    endpoint, recorder = no_authz_pair
    results = graphql_authorization_cases(
        endpoint,
        send=_make_send(endpoint, recorder),
        scope_checker=lambda url: True,
        ledger=_Ledger())
    by_case = {r.case: r for r in results}
    assert by_case["per_field"].verdict == "executed_both", by_case["per_field"].as_dict()
    assert by_case["tenant"].verdict == "executed_both", by_case["tenant"].as_dict()
    assert by_case["cross_identity"].verdict == "executed_both", by_case["cross_identity"].as_dict()
    assert recorder.snapshot(), "the probes must actually have arrived"


def test_authz_lab_refuses_second(authz_pair):
    endpoint, recorder = authz_pair
    results = graphql_authorization_cases(
        endpoint,
        send=_make_send(endpoint, recorder),
        scope_checker=lambda url: True,
        ledger=_Ledger())
    by_case = {r.case: r for r in results}
    assert by_case["per_field"].verdict == "refused_second", by_case["per_field"].as_dict()
    assert by_case["tenant"].verdict == "refused_second", by_case["tenant"].as_dict()
    assert recorder.snapshot(), "the probes must actually have arrived"


def test_scope_fail_closed(no_authz_pair):
    """Out-of-scope endpoints are refused before any send (fail-closed)."""
    endpoint, recorder = no_authz_pair
    from webpent.graphql_testing.authz import probe_per_field_authorization
    from webpent.graphql_testing.deep import GraphQlDeepError
    with pytest.raises(GraphQlDeepError) as exc:
        probe_per_field_authorization(
            endpoint,
            public_query="{}", admin_shaped_query="{}",
            send=_make_send(endpoint, recorder),
            scope_checker=lambda url: False,
            ledger=_Ledger())
    assert "out_of_scope" in str(exc.value)
