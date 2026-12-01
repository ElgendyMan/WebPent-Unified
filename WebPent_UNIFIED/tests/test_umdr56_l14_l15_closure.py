"""UM-DR-56 — the L14/L15 closure contracts.

L15 (the dalfox dispatch): the derived xss twin's ``vuln_class`` must be
stored as the plain string every dispatch site reads
(``str(finding.vuln_class) == "xss"``). ``model_copy(update=...)``
bypasses pydantic validation, and the raw ``VulnClass.XSS`` enum member
it stored made the campaign loop's registry lookup fail — the literal
battery-21 ground line ``No automated validation tool available for
VulnClass.XSS`` (campaigns.txt:323) — so dalfox never fired. Value
equality cannot catch this class of bug (a str-enum compares equal to
its value); these tests assert the stored REPRESENTATION, the
classifier's answer, and the dispatch itself.

L14 (the session threads): the ledger records the session cookies the
safe transport actually sent on each observed exchange — values
in-process ONLY, never exported in the snapshot (zero-knowledge law) —
and the validator threads them to the tool wrappers (the observed
session first, the campaign state's session as the fallback). A 401
failure carries its named cause: no observed session, or a session the
server really rejected.

E3 (the measured verdict): the not-confirmed branch records
``validator_tool`` + ``deterministic_marker`` — battery 21's record had
``tool_invocations {sqlmap: 4, dalfox: 0}`` with ``tool_verdicts: []``
because negative verdicts never reached the ledger. The tool's
judgement is a field independent of the promotion decision in every
case.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from webpent.models.findings import Finding, Severity, VulnClass
from webpent.shared import candidate_supply as cs

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _clean_ledger():
    cs.reset()
    yield
    cs.reset()


def _api_finding(url: str, *, method: str = "GET", body=None, evidence=None) -> Finding:
    return Finding(
        id=uuid.uuid4(), title="API surface candidate", severity=Severity.MEDIUM,
        description="api_issue candidate for tests", tool_name="recon", url=url,
        request_method=method, request_data=dict(body or {}),
        vuln_class=VulnClass.API_ISSUE, confidence="tentative",
        confidence_level="Pending", evidence=dict(evidence or {}))


def _b(text) -> bytes | None:
    return None if text is None else text.encode()


def _exchange(url, *, method="GET", body=None, content_type=None, status=200,
              response='{"ok": true}', response_type="application/json",
              target_host=True, cookies=None):
    """One recorded exchange (bodies as bytes, exactly as the transport
    holds them). ``cookies`` is the request's literal Cookie header."""
    headers = [("content-type", content_type)] if content_type else []
    if cookies:
        headers.append(("cookie", cookies))
    return cs.observe_exchange(
        method=method, url=url, request_headers=headers, request_body=_b(body),
        status_code=status, response_headers=[("content-type", response_type)],
        response_body=_b(response), target_host=target_host)


def _reflect(url: str) -> None:
    _exchange(url, response="<p>hello-world</p>", response_type="text/html")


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


def _stub_diff(*, false_positive=False):
    """A Stage 0 differential stub.

    ``false_positive=False`` (the default) builds a REAL-shaped
    differential observation — baseline/candidate/negative-control with
    digests — so the flow proceeds to Stage 1 and the tool actually
    fires. (A false-positive differential returns early by design: the
    refutation path never reaches a tool.)"""
    return SimpleNamespace(
        is_false_positive=false_positive, reason="unit-stub",
        baseline_status=200, payload_status=200, negative_control_status=200,
        baseline_length=10, payload_length=25, negative_control_length=10,
        target_fingerprint="fp",
        baseline_request_digest="d1", payload_request_digest="d2",
        negative_control_request_digest="d3",
        baseline_response_digest="r1", payload_response_digest="r2",
        negative_control_response_digest="r3",
        body_delta=15, status_delta=0)


# ---------------------------------------------------------------------------
# L15 — the dalfox dispatch
# ---------------------------------------------------------------------------

def test_derived_xss_class_is_stored_as_the_plain_string_and_reaches_dalfox(
        monkeypatch) -> None:
    _reflect("http://t.test/api/search?q=hello-world")
    dalfox_calls: list[tuple] = []

    def fake_dalfox(url, **kwargs):
        dalfox_calls.append((url, kwargs.get("target_param")))
        return '{"results": []}'

    vagent = _wire(monkeypatch, {"sqlmap": lambda url, **kw:
                                 "all tested parameters do not appear to be injectable",
                                 "dalfox": fake_dalfox})
    monkeypatch.setattr(vagent, "baseline_differential_test", lambda **kw: _stub_diff())
    original = _api_finding("http://t.test/api/search?q=hello-world")
    update = vagent.validator_node(_state([original]))

    derived_xss = [f for f in update["findings"] if str(f.vuln_class) == "xss"]
    assert len(derived_xss) == 1
    # the representation contract — value equality cannot catch this:
    # a raw enum member str()s to "VulnClass.XSS" and the registry
    # lookup fails on it (the battery-21 root cause).
    assert derived_xss[0].vuln_class == "xss"
    assert type(derived_xss[0].vuln_class) is str
    assert vagent._classify_finding(derived_xss[0]) == "xss"
    # the dispatch: dalfox actually fired on the derived candidate
    assert dalfox_calls == [("http://t.test/api/search?q=hello-world", "q")]


# ---------------------------------------------------------------------------
# L14 — the session threads
# ---------------------------------------------------------------------------

def test_observed_session_cookies_are_recorded_and_never_exported() -> None:
    _exchange("http://t.test/api/Orders", method="POST", body='{"item": 5}',
              content_type="application/json",
              cookies="sid=obs-987; theme=dark")
    assert cs.observed_session_cookies("http://t.test/api/Orders") == {
        "sid": "obs-987", "theme": "dark"}
    # the cookie NAME is a supply observation; the VALUE never leaves
    # the process (zero-knowledge law: the snapshot carries no secrets).
    snap = json.dumps(cs.snapshot())
    assert "obs-987" not in snap
    assert "theme=dark" not in snap
    assert cs.snapshot()["by_location"].get("cookie") == 2  # both NAMES recorded


def test_validator_threads_the_observed_session_to_the_tool(monkeypatch) -> None:
    _exchange("http://t.test/api/Orders", method="POST", body='{"item": 5}',
              content_type="application/json",
              cookies="sid=obs-987; theme=dark")
    calls: dict = {}

    def sqlmap(url, **kwargs):
        calls["session"] = kwargs.get("session_cookies")
        return "all tested parameters do not appear to be injectable"

    vagent = _wire(monkeypatch, {"sqlmap": sqlmap})
    original = _api_finding("http://t.test/api/Orders")
    vagent.validator_node(_state([original]))
    # the exact session the safe transport used on the productive
    # exchange reaches the wrapper — from the ledger, not the state.
    assert calls["session"] == {"sid": "obs-987", "theme": "dark"}


def test_state_session_is_the_fallback_when_nothing_was_observed(monkeypatch) -> None:
    _exchange("http://t.test/api/Orders", method="POST", body='{"item": 5}',
              content_type="application/json")
    calls: dict = {}

    def sqlmap(url, **kwargs):
        calls["session"] = kwargs.get("session_cookies")
        return "all tested parameters do not appear to be injectable"

    vagent = _wire(monkeypatch, {"sqlmap": sqlmap})
    original = _api_finding("http://t.test/api/Orders")
    vagent.validator_node(_state([original], session_cookies={"sid": "state-1"}))
    assert calls["session"] == {"sid": "state-1"}


def test_401_failure_carries_its_named_cause(monkeypatch) -> None:
    _exchange("http://t.test/api/Orders", method="POST", body='{"item": 5}',
              content_type="application/json")

    def sqlmap_401(url, **kwargs):
        return ("[CRITICAL] not authorized, try to provide right HTTP "
                "authentication type and valid credentials (401).\n"
                "401 (Unauthorized) - 1 times")

    vagent = _wire(monkeypatch, {"sqlmap": sqlmap_401})
    original = _api_finding("http://t.test/api/Orders")
    update = vagent.validator_node(_state([original]))
    derived = [f for f in update["findings"] if str(f.vuln_class) == "sqli"]
    evidence = derived[0].evidence
    assert evidence["validation_failure_reason"] == "auth_required"
    # no observed session, no state session: the 401 is the server's
    # true answer for an anonymous request — named, not guessed.
    assert evidence["auth_401_cause"] == "no_observed_session"
    assert evidence["session_cookies_threaded"] is False

    # ...and when a session WAS threaded, the same 401 is a real server
    # rejection of the authenticated request.
    cs.reset()
    _exchange("http://t.test/api/Orders", method="POST", body='{"item": 5}',
              content_type="application/json", cookies="sid=obs-987")
    vagent = _wire(monkeypatch, {"sqlmap": sqlmap_401})
    original = _api_finding("http://t.test/api/Orders")
    update = vagent.validator_node(_state([original]))
    derived = [f for f in update["findings"] if str(f.vuln_class) == "sqli"]
    evidence = derived[0].evidence
    assert evidence["auth_401_cause"] == "session_threaded_server_rejected"
    assert evidence["session_cookies_threaded"] is True


# ---------------------------------------------------------------------------
# E3 — the measured verdict
# ---------------------------------------------------------------------------

def test_negative_verdicts_reach_tool_verdicts_independent_of_promotion(
        monkeypatch) -> None:
    _exchange("http://t.test/api/Orders", method="POST", body='{"item": 5}',
              content_type="application/json")
    vagent = _wire(monkeypatch, {"sqlmap": lambda url, **kw:
                                 "all tested parameters do not appear to be injectable"})
    original = _api_finding("http://t.test/api/Orders")
    update = vagent.validator_node(_state([original]))
    derived = [f for f in update["findings"] if str(f.vuln_class) == "sqli"]
    assert derived, "the JSON-body point derives a candidate"

    snap = cs.snapshot()
    verdicts = {v["finding_id"]: v for v in snap["tool_verdicts"]}
    verdict = verdicts.get(str(derived[0].id))
    assert verdict is not None, "the negative verdict must be recorded"
    assert verdict["tool"] == "sqlmap"
    assert verdict["deterministic_marker"] is False
    # the negative verdict keeps the candidate at Pending: this branch
    # adjudicates the TOOL's judgement without promoting or demoting —
    # the promotion decision is a separate field, measured independently.
    assert verdict["confidence_level"] == "Pending"
    assert verdict["validation_failure_reason"] == "tool_no_marker"
    assert verdict["auth_cause"] is None
    assert verdict["derived"] is True
    assert verdict["supply_location"] == "body"
