# tests/test_umdr64_chain_header_bound.py
"""UM-DR-64 (2026-12-16): the header bound of a declared chain step —
UM-DR-60 residual 1 ("bounding the free-form headers a declared chain
step may carry beyond its session and the target's declared bypass
signal").

Before this window a step's request spec could carry ANY header: the
contract validation checked only text-to-text, so an untrusted contract
could send a Cookie, an Authorization, an X-Original-URL or a Host
beside its session. Now a chain DECLARES its header vocabulary (one
session header, a small bypass-signal set) and a step may carry only
that vocabulary plus the always-allowed identity/content headers.

The bound is measured in both directions: the declared vocabulary
passes unchanged, and every shape outside it is refused BY NAME —
never dropped (a dropped header would execute a different experiment
from the declared one).
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from webpent.researcher.composite_chain_engine import (  # noqa: E402
    _MAX_BYPASS_SIGNAL_HEADERS,
    ChainStepSpec,
    CompositeChainSpec,
    chain_spec_from_dict,
)

TARGET = "http://127.0.0.1:1"


def _step(index: int, headers: dict, *, depends_on: tuple = ()) -> ChainStepSpec:
    spec = {"path": f"/workflow/state?id={index + 1}", "method": "GET",
            "headers": dict(headers)}
    return ChainStepSpec(
        step_index=index, kind="workflow_bypass_chain",
        action=f"/workflow/state?id={index + 1}", principal="role_a",
        permissions=("workflow:read",),
        preconditions=("the object exists",),
        discriminating_experiment="role_a reads the gated state",
        success_criterion="the state reads approved",
        negative_control="the state of a nonexistent object",
        evidence_refs=("lab:workflow",),
        depends_on=depends_on, resource_dependencies=("workflow:read",),
        required_evidence=("causal_guard_verdict:CONFIRMED",),
        request_specs={"baseline": spec, "candidate": dict(spec),
                       "negative_control": dict(spec)},
    )


def _chain(headers: dict, *, session_header=None, bypass=(),
           framing: str | None = None) -> CompositeChainSpec:
    """A nine-field two-step chain whose steps carry ``headers``.

    ``framing`` declares a transport-framing header AS the chain's
    session header — the declaration itself must be refused."""
    return CompositeChainSpec(
        chain_id="umdr64_bound", kind="workflow_bypass_chain",
        statement="a principal reaches the gated state",
        steps=(_step(0, headers), _step(1, headers, depends_on=(0,))),
        identity_matrix={"role_a": "session:role_a"},
        composite_success_criterion="the state reads approved",
        target_url=TARGET,
        initial_conditions=("the object exists in pending",),
        identity_requirements=("session:role_a for role_a",),
        resource_dependencies=("workflow:read",),
        required_evidence=("causal_guard_verdict:CONFIRMED",),
        composite_security_impact="the gated state is reached",
        negative_alternative="the state was already approved",
        safe_stop_conditions=("stop on the first unconfirmed step",),
        session_header=framing if framing is not None else session_header,
        bypass_signal_headers=bypass,
    )


class TestTheDeclaredVocabularyPasses:
    def test_a_declared_session_header_and_bypass_signal_pass(self):
        chain = _chain({"X-Session": "s", "X-Forwarded-For": "127.0.0.1"},
                       session_header="X-Session",
                       bypass=("X-Forwarded-For",))
        assert chain.session_header == "X-Session"
        assert chain.bypass_signal_headers == ("X-Forwarded-For",)

    def test_the_always_allowed_headers_need_no_declaration(self):
        chain = _chain({"X-User": "role_a", "Content-Type": "text/plain"})
        assert chain.session_header is None
        assert chain.bypass_signal_headers == ()

    def test_the_bound_is_case_insensitive_on_header_names(self):
        # HTTP header names are case-insensitive; the declared
        # "X-Session" admits a step's lower-case "x-session"
        chain = _chain({"x-session": "s"}, session_header="X-Session")
        assert chain.steps[0].request_spec("baseline")["headers"] == {
            "x-session": "s"}

    def test_x_user_travels_beside_the_declared_vocabulary(self):
        chain = _chain({"X-Session": "s", "X-Forwarded-For": "127.0.0.1",
                        "X-User": "role_a", "Content-Type": "application/json"},
                       session_header="X-Session", bypass=("X-Forwarded-For",))
        carried = chain.steps[1].request_spec("candidate")["headers"]
        assert sorted(carried) == ["Content-Type", "X-Forwarded-For",
                                   "X-Session", "X-User"]


class TestEverythingElseIsRefusedByName:
    def test_an_undeclared_session_header_is_refused_by_name(self):
        with pytest.raises(ValueError) as refused:
            _chain({"X-Session": "s"})
        message = str(refused.value)
        assert "header 'X-Session' is outside the chain's declared header vocabulary" in message
        assert "step 0: role baseline" in message

    @pytest.mark.parametrize("header", [
        "Cookie", "Authorization", "X-Original-URL", "X-Rewrite-URL",
        "X-Api-Key", "X-Forwarded-Host", "X-Real-IP", "Proxy-Authorization",
    ])
    def test_a_free_form_header_is_refused_beside_a_declared_session(self, header):
        with pytest.raises(ValueError) as refused:
            _chain({"X-Session": "s", header: "x"},
                   session_header="X-Session")
        assert f"header {header!r} is outside" in str(refused.value)

    def test_an_undeclared_bypass_signal_is_refused_by_name(self):
        # the suite's bypass signal without the chain declaring it
        with pytest.raises(ValueError) as refused:
            _chain({"X-Session": "s", "X-Forwarded-For": "127.0.0.1"},
                   session_header="X-Session")
        assert "header 'X-Forwarded-For' is outside" in str(refused.value)

    def test_a_bypass_signal_cannot_be_declared_as_the_session_header(self):
        with pytest.raises(ValueError) as refused:
            _chain({"X-Forwarded-For": "127.0.0.1"},
                   session_header="X-Forwarded-For",
                   bypass=("X-Forwarded-For",))
        assert "is also declared as a bypass signal" in str(refused.value)

    def test_the_refusal_names_the_offending_header_and_the_allowed_set(self):
        with pytest.raises(ValueError) as refused:
            _chain({"Cookie": "a"})
        message = str(refused.value)
        assert "['content-type', 'x-user']" in message
        assert "session_header=None" in message


class TestTheDeclarationsAreBounded:
    @pytest.mark.parametrize("framing", [
        "Host", "Content-Length", "Transfer-Encoding", "Connection",
    ])
    def test_transport_framing_is_refused_even_when_declared(self, framing):
        # declaring framing AS the session header: the declaration is refused
        with pytest.raises(ValueError) as refused:
            _chain({}, framing=framing)
        assert "is transport framing" in str(refused.value)

    def test_transport_framing_is_refused_on_the_step_at_construction(self):
        # the step refuses framing before any chain sees it
        with pytest.raises(ValueError) as refused:
            _step(0, {"X-Session": "s", "Host": "internal.admin"})
        assert "transport-framing header(s) ['Host']" in str(refused.value)

    def test_transport_framing_is_refused_as_a_bypass_signal(self):
        with pytest.raises(ValueError) as refused:
            _chain({}, bypass=("Transfer-Encoding",))
        assert "is transport framing" in str(refused.value)

    def test_an_always_allowed_name_is_never_declared(self):
        with pytest.raises(ValueError) as refused:
            _chain({"X-User": "role_a"}, session_header="X-User")
        assert "is carried without a declaration" in str(refused.value)

    def test_the_bypass_set_is_small_and_distinct(self):
        too_many = tuple(f"X-Signal-{n}" for n in range(_MAX_BYPASS_SIGNAL_HEADERS + 1))
        with pytest.raises(ValueError) as refused:
            _chain({}, bypass=too_many)
        assert f"more than {_MAX_BYPASS_SIGNAL_HEADERS} names" in str(refused.value)
        with pytest.raises(ValueError) as refused:
            _chain({}, bypass=("X-Signal", "x-signal"))
        assert "repeats a name" in str(refused.value)

    @pytest.mark.parametrize("bad", [
        "X Session", "X-Session: v", "X\nSession", "", "X-Session\n",
        "X-Session\r\nX-Injected",
    ])
    def test_a_declaration_must_be_a_real_header_name(self, bad):
        # the name must match as a WHOLE string: a name ending in a
        # newline is not a header name (a line break is the injection
        # shape), however the pattern is anchored
        with pytest.raises(ValueError) as refused:
            _chain({}, session_header=bad)
        assert "is not a header name" in str(refused.value)


class TestAHeaderValueIsBounded:
    @pytest.mark.parametrize("value", [
        "s\r\nX-Injected: 1", "s\nGET / HTTP/1.1", "s\x00", "s\r",
    ])
    def test_a_control_character_in_a_value_is_refused_by_name(self, value):
        # CR/LF/NUL in a value is the header-injection shape: a second
        # header, or a second request line, behind the declared one
        with pytest.raises(ValueError) as refused:
            _step(0, {"X-Session": value})
        message = str(refused.value)
        assert ("the value of header(s) ['X-Session'] carries a control "
                "character") in message
        assert "step 0: role baseline" in message

    def test_an_ordinary_value_travels_unchanged(self):
        # separators, spaces and dots are ordinary value characters
        session = "s3ss=abc; Path=/; SameSite=Lax"
        forwarded = "127.0.0.1, 10.0.0.1"
        chain = _chain({"X-Session": session, "X-Forwarded-For": forwarded},
                       session_header="X-Session", bypass=("X-Forwarded-For",))
        carried = chain.steps[1].request_spec("candidate")["headers"]
        assert carried == {"X-Session": session, "X-Forwarded-For": forwarded}

    def test_the_value_bound_holds_even_for_the_always_allowed_names(self):
        with pytest.raises(ValueError) as refused:
            _step(0, {"X-User": "role_a\r\nX-Admin: true"})
        assert "the value of header(s) ['X-User']" in str(refused.value)


class TestTheContractReReadFromStateIsBoundedAgain:
    def test_the_vocabulary_travels_through_to_dict_and_back(self):
        chain = _chain({"X-Session": "s", "X-Forwarded-For": "127.0.0.1"},
                       session_header="X-Session", bypass=("X-Forwarded-For",))
        exported = chain.to_dict()
        assert exported["session_header"] == "X-Session"
        assert exported["bypass_signal_headers"] == ["X-Forwarded-For"]
        re_read = chain_spec_from_dict(exported)
        assert re_read.session_header == "X-Session"
        assert re_read.bypass_signal_headers == ("X-Forwarded-For",)
        assert re_read.to_dict() == exported

    def test_a_contract_that_strips_its_declaration_keeps_no_header(self):
        # the campaign re-reads a contract from STATE: an export whose
        # declaration was removed still carries the session header on
        # its steps — the re-read refuses it by name (never trusts the
        # dict's claim that nothing was declared)
        chain = _chain({"X-Session": "s"}, session_header="X-Session")
        stripped = chain.to_dict()
        stripped.pop("session_header")
        with pytest.raises(ValueError) as refused:
            chain_spec_from_dict(stripped)
        assert "header 'X-Session' is outside" in str(refused.value)

    def test_an_undeclared_export_round_trips(self):
        chain = _chain({"X-User": "role_a"})
        re_read = chain_spec_from_dict(chain.to_dict())
        assert re_read.session_header is None
        assert re_read.bypass_signal_headers == ()
        assert re_read.to_dict() == chain.to_dict()

    def test_a_non_text_declaration_is_refused_by_name(self):
        exported = _chain({"X-Session": "s"}, session_header="X-Session").to_dict()
        exported["session_header"] = 123
        with pytest.raises(ValueError) as refused:
            chain_spec_from_dict(exported)
        assert "session_header must be a header name or absent" in str(refused.value)
