# tests/test_umdr65_plain_spec_header_bound.py
"""UM-DR-65 (2026-12-17): the header bound of a plain hypothesis'
explicit request spec — the residual UM-DR-64 §7.1 named ("the explicit
request specs of a plain hypothesis are not name-bounded; the bound
governs the declared chain contract; execute_real_request still takes
arbitrary header names for a plain hypothesis").

Before this window the dispatch sent ``dict(spec.get("headers"))``
verbatim, so a plain hypothesis could carry a Cookie, an Authorization,
a Host or an X-Original-URL beside its experiment. Now:

- the CALLER may carry the names the official path already governs
  (X-User — the vault-bound identity header, M4 overwrites it on the
  bound path; X-Forwarded-For — the qualification triples' bypass
  signal; Content-Type) plus the names the hypothesis DECLARED
  (``header_vocabulary``: one session header + its bypass signals — the
  same declaration the UM-DR-64 chain contract carries);
- an Authorization/Cookie is admissible ONLY when the M4 vault wrote it
  (``_m4_vault_bound`` — attach() discards the caller's copy first);
- transport framing is refused outright; a value carrying CR/LF/NUL is
  refused outright;
- everything else is refused BY NAME with a blocked record — never
  dropped (a dropped header would execute a different experiment from
  the declared one).

The bound is measured on the REAL dispatch path: the orchestrator double
records every request it is asked to execute, so each test observes
exactly which headers left the process.
"""

import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from test_umdr60_w2_rounds_and_chains import (  # noqa: E402
    _make_orchestrator,
)

ROLES = ("baseline", "candidate", "negative_control")


@pytest.fixture()
def lab_target():
    """A loopback lab that records the headers of every request it sees."""
    seen: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 — http.server's convention
            seen.append({
                "path": self.path,
                "headers": {key.lower(): value for key, value in
                            self.headers.items()},
            })
            body = b'{"status": "ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # silence the test output
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}", seen
    server.shutdown()


def _plain_hypothesis(target: str, headers: dict, *,
                      vuln: str = "AUTH_BYPASS",
                      vocabulary: dict | None = None) -> dict:
    """A plain hypothesis whose three explicit specs carry ``headers``."""
    hyp = {
        "id": "umdr65_plain", "vulnerability_class": vuln,
        "path": "/api/admin", "api_type": "rest",
        "information_value": 0.5,
        "requests": {
            role: {"method": "GET", "path": "/api/admin",
                   "headers": dict(headers)}
            for role in ROLES
        },
    }
    if vocabulary is not None:
        hyp["header_vocabulary"] = vocabulary
    return hyp


def _run(target: str, hypothesis: dict, max_decisions: int = 3) -> dict:
    from webpent.production.autonomous_validation_v1 import (
        AutonomousValidationIntelligence,
    )
    orch = _make_orchestrator("umdr65_bound")
    return AutonomousValidationIntelligence(orch).run_campaign(
        target_url=target, hypotheses=[hypothesis],
        max_decisions=max_decisions)


def _first_decision(result: dict) -> dict:
    decisions = result.get("decisions") or []
    return decisions[0] if decisions else {}


def _blocked_reasons(result: dict) -> list[str]:
    """The blocked causes of every decision stopped before a real
    request: ``execution_failure_cause`` is
    ``policy_blocked:<role>:<cause>`` (the role that was refused and the
    bound's own cause, by name)."""
    reasons = []
    for decision in result.get("decisions") or []:
        if decision.get("execution_blocked_by_policy"):
            reasons.append(str(decision.get("execution_failure_cause")))
    return reasons


def _bound_causes(result: dict) -> list[str]:
    """Just the bound's own part — ``cause:header`` — from
    ``policy_blocked:<role>:<cause:header>``."""
    causes = []
    for reason in _blocked_reasons(result):
        parts = reason.split(":", 2)
        causes.append(parts[2] if len(parts) == 3 else reason)
    return causes


class TestTheBoundAtTheDispatchPoint:
    def test_the_governed_names_travel_unchanged(self, lab_target):
        """X-User, X-Forwarded-For and Content-Type — the names the
        official path already governs — reach the target unchanged."""
        target, seen = lab_target
        headers = {"X-User": "alice", "X-Forwarded-For": "127.0.0.1",
                   "Content-Type": "application/json"}
        result = _run(target, _plain_hypothesis(target, headers))
        assert _blocked_reasons(result) == []
        assert len(seen) == 3
        for request in seen:
            assert request["headers"].get("x-user") == "alice"
            assert request["headers"].get("x-forwarded-for") == "127.0.0.1"

    def test_a_declared_session_header_travels(self, lab_target):
        target, seen = lab_target
        hypothesis = _plain_hypothesis(
            target, {"X-Session": "sess-1"},
            vocabulary={"session_header": "X-Session"})
        result = _run(target, hypothesis)
        assert _blocked_reasons(result) == []
        assert len(seen) == 3
        for request in seen:
            assert request["headers"].get("x-session") == "sess-1"

    def test_a_declared_bypass_signal_travels(self, lab_target):
        target, seen = lab_target
        hypothesis = _plain_hypothesis(
            target, {"X-Session": "s", "X-Signal": "on"},
            vocabulary={"session_header": "X-Session",
                        "bypass_signal_headers": ["X-Signal"]})
        result = _run(target, hypothesis)
        assert _blocked_reasons(result) == []
        for request in seen:
            assert request["headers"].get("x-signal") == "on"

    @pytest.mark.parametrize("header", [
        "X-Original-URL", "X-Rewrite-URL",
        "X-Api-Key", "X-Forwarded-Host", "X-Real-IP", "Proxy-Authorization",
        "X-Custom-Header", "X-Session",
    ])
    def test_an_undeclared_header_is_refused_by_name(self, lab_target, header):
        """Every other name is refused BY NAME with a blocked record for
        that role — the request never leaves the process, and the header
        is never silently dropped (a dropped header would execute a
        different experiment from the declared one). Cookie/Authorization
        carry their own narrower cause (a caller copy of a credential is
        refused as not-vault-bound, never as a vocabulary miss)."""
        target, seen = lab_target
        result = _run(target, _plain_hypothesis(
            target, {"X-User": "alice", header: "value"}))
        causes = _bound_causes(result)
        expected = (f"credential_header_not_vault_bound:{header}"
                    if header in ("Cookie", "Authorization")
                    else f"header_outside_declared_vocabulary:{header}")
        assert causes and all(cause == expected for cause in causes)
        assert len(seen) == 0

    def test_a_credential_header_is_refused_when_not_vault_bound(
            self, lab_target):
        target, seen = lab_target
        for header in ("Authorization", "Cookie"):
            result = _run(target, _plain_hypothesis(
                target, {header: "caller-supplied"}))
            causes = _bound_causes(result)
            assert causes and all(
                cause == f"credential_header_not_vault_bound:{header}"
                for cause in causes)
            assert len(seen) == 0

    def test_a_declared_credential_is_the_experiment_admission(
            self, lab_target):
        """The CI repair's law (UM-DR-65): a credential name DECLARED in
        the hypothesis's header_vocabulary is admissible — presenting a
        tampered/forged/expired bearer IS the JWT families' experiment,
        and a seeded lab's session material is its own login-issued
        token. The declaration is the experiment's own admission, never
        a smuggled header; an UNDECLARED caller copy is still refused
        (the test above), and the M4 vault remains the credential's
        authority on the principal-bound path."""
        target, seen = lab_target
        hypothesis = _plain_hypothesis(
            target, {"Authorization": "Bearer tampered"},
            vocabulary={"bypass_signal_headers": ["Authorization"]})
        result = _run(target, hypothesis)
        assert _blocked_reasons(result) == []
        assert len(seen) == 3
        for request in seen:
            assert request["headers"].get("authorization") == \
                "Bearer tampered"

    @pytest.mark.parametrize("framing", [
        "Host", "Content-Length", "Transfer-Encoding", "Connection",
    ])
    def test_transport_framing_is_refused_outright(self, lab_target, framing):
        target, seen = lab_target
        result = _run(target, _plain_hypothesis(
            target, {"X-User": "a", framing: "x"}))
        causes = _bound_causes(result)
        assert causes and all(
            cause == f"transport_framing_header_refused:{framing}"
            for cause in causes)
        assert len(seen) == 0

    @pytest.mark.parametrize("value", [
        "s\r\nX-Injected: 1", "s\nGET / HTTP/1.1", "s\x00",
    ])
    def test_a_control_character_in_a_value_is_refused_by_name(
            self, lab_target, value):
        target, seen = lab_target
        result = _run(target, _plain_hypothesis(
            target, {"X-Session": value},
            vocabulary={"session_header": "X-Session"}))
        causes = _bound_causes(result)
        assert causes and all(
            cause == "header_value_control_character:X-Session"
            for cause in causes)
        assert len(seen) == 0


class TestTheDeclarationIsBounded:
    def _vocabulary_cause(self, target, vocabulary) -> str:
        result = _run(target, _plain_hypothesis(
            target, {"X-User": "a"}, vocabulary=vocabulary))
        causes = _bound_causes(result)
        assert causes, "an invalid vocabulary must block every role"
        return causes[0]

    def test_a_non_mapping_vocabulary_is_refused(self, lab_target):
        target, _ = lab_target
        assert self._vocabulary_cause(
            target, "X-Session") == "header_vocabulary_not_a_mapping"

    def test_unknown_vocabulary_keys_are_refused(self, lab_target):
        target, _ = lab_target
        cause = self._vocabulary_cause(
            target, {"session_header": "X-Session", "extra": "1"})
        assert cause.startswith("header_vocabulary_unknown_keys")

    def test_a_session_name_that_is_not_a_header_name_is_refused(
            self, lab_target):
        target, _ = lab_target
        assert self._vocabulary_cause(
            target, {"session_header": "X Session"}) == \
            "header_vocabulary_session_not_a_header_name"

    def test_a_session_name_with_a_newline_is_refused(self, lab_target):
        target, _ = lab_target
        assert self._vocabulary_cause(
            target, {"session_header": "X-Session\n"}) == \
            "header_vocabulary_session_not_a_header_name"

    def test_more_than_four_bypass_names_are_refused(self, lab_target):
        target, _ = lab_target
        assert self._vocabulary_cause(
            target, {"bypass_signal_headers": [
                f"X-Signal-{n}" for n in range(5)]}) == \
            "header_vocabulary_too_many_bypass_names"

    def test_a_repeated_bypass_name_is_refused(self, lab_target):
        target, _ = lab_target
        assert self._vocabulary_cause(
            target, {"bypass_signal_headers": ["X-Sig", "x-sig"]}) == \
            "header_vocabulary_bypass_repeats_a_name"

    def test_a_session_header_is_never_also_a_bypass_signal(self, lab_target):
        target, _ = lab_target
        assert self._vocabulary_cause(
            target, {"session_header": "X-S",
                     "bypass_signal_headers": ["X-S"]}) == \
            "header_vocabulary_session_is_also_a_bypass_signal"

    def test_transport_framing_is_refused_as_a_declaration(self, lab_target):
        target, _ = lab_target
        assert self._vocabulary_cause(
            target, {"bypass_signal_headers": ["Host"]}) == \
            "header_vocabulary_declares_transport_framing"

    def test_an_always_allowed_name_may_still_be_declared(self, lab_target):
        """A declaration may be NARROWER than the default allowance,
        never wider: the chain contract (UM-DR-64) declares
        X-Forwarded-For as its bypass signal and the step hypothesis
        inherits that declaration verbatim."""
        target, seen = lab_target
        hypothesis = _plain_hypothesis(
            target, {"X-Forwarded-For": "127.0.0.1"},
            vocabulary={"bypass_signal_headers": ["X-Forwarded-For"]})
        result = _run(target, hypothesis)
        assert _blocked_reasons(result) == []
        assert len(seen) == 3


class TestTheBoundHelperDirectly:
    """The bound's own contract, unit-measured (fast, no lab)."""

    def test_no_headers_is_admissible(self):
        from webpent.production.autonomous_validation_v1 import (
            _plain_spec_header_bound,
        )
        assert _plain_spec_header_bound({}, None, ()) is None

    def test_non_mapping_headers_report_the_cause(self):
        from webpent.production.autonomous_validation_v1 import (
            _plain_spec_header_bound,
        )
        assert _plain_spec_header_bound(
            {"headers": ["not", "a", "mapping"]}, None, ()) == \
            "spec_headers_not_a_mapping"

    def test_a_vault_written_credential_is_admissible(self):
        from webpent.production.autonomous_validation_v1 import (
            _plain_spec_header_bound,
        )
        spec = {"headers": {"Authorization": "Bearer vault-secret",
                            "X-User": "alice"},
                "_m4_vault_bound": True}
        assert _plain_spec_header_bound(spec, None, ()) is None

    def test_the_comparison_is_case_insensitive(self):
        from webpent.production.autonomous_validation_v1 import (
            _plain_spec_header_bound,
        )
        spec = {"headers": {"x-session": "s"}}
        assert _plain_spec_header_bound(spec, "X-Session", ()) is None
        assert _plain_spec_header_bound(spec, None, ()) == \
            "header_outside_declared_vocabulary:x-session"

    def test_the_offender_is_named_in_the_cause(self):
        from webpent.production.autonomous_validation_v1 import (
            _plain_spec_header_bound,
        )
        cause = _plain_spec_header_bound(
            {"headers": {"Cookie": "a", "X-User": "b"}}, None, ())
        assert cause == "credential_header_not_vault_bound:Cookie"
