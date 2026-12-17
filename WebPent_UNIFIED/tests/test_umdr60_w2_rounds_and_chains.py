# tests/test_umdr60_w2_rounds_and_chains.py
"""UM-DR-60 W2 — the rounds and the composite chains on the OFFICIAL path.

* WP-3 — ``partition_safe_parallel`` governs the campaign's rounds: two
  plans sharing a session or a principal NEVER enter the same parallel
  batch, an unknown session drops to serial BY NAME, and only the request
  phase of an independent batch runs concurrently (the adjudication is
  sequential; M4 principal families stay serial by name).
* WP-4 — a composite chain hypothesis declared through the campaign is
  planned by ``plan_chain_execution``, executed through the EXISTING
  ports (the 11-stage pipeline per step) and adjudicated by
  ``CompositeChainLedger`` bound to the campaign's ONE ledger.
* WP-5 — the per-step contract: a dependent step never opens while its
  predecessor is open or lacks a terminal adjudication; the four halt
  reasons are named on the live path; no promotion by label count.
"""
import json
import os
import threading
import time

import pytest

os.environ.setdefault(
    "WEBPENT_AUDIT_SECRET_KEY", "test_key_32_chars_minimum_required_1234567890"
)


def _make_orchestrator(engagement_id):
    from webpent.live_hunter.profile import AuthorizedLabProfile
    from webpent.live_hunter.tool_scope import ScopeLaw
    from webpent.production.modern_spine import ModernOrchestrator
    profile = AuthorizedLabProfile(
        authorized_targets=("127.0.0.1", "localhost"),
        engagement_id=engagement_id,
        operator_approval_at="2026-09-15T00:00:00Z",
        knowledge_ready=True, lab_fixture_mode=True,
    )
    return ModernOrchestrator(
        engagement_id=engagement_id,
        scope_law=ScopeLaw(profile=profile, engagement_id=engagement_id),
    )


def _plan(plan_id, session=None, principal=None, family="SSRF", sig=None):
    return {"plan_id": plan_id, "experiment_sig": sig or f"exp_{plan_id}",
            "coverage_cell": f"{family}||/{plan_id}", "family": family,
            "session_id": session, "principal_id": principal,
            "new_evidence": False, "risk": 0.2, "info_gain": 100}


# ---------------------------------------------------------------------------
# WP-3 — the safe parallel partition, as the rounds use it
# ---------------------------------------------------------------------------

class TestSafeParallelPartition:
    def test_shared_session_never_same_batch(self):
        from webpent.researcher.adaptive_engine import partition_safe_parallel
        plans = [_plan("a", session="s1"), _plan("b", session="s1"),
                 _plan("c", session="s2")]
        batches = partition_safe_parallel(plans)
        for batch in batches:
            sessions = [p["session_id"] for p in batch]
            assert len(sessions) == len(set(sessions)), batches

    def test_shared_principal_never_same_batch(self):
        from webpent.researcher.adaptive_engine import partition_safe_parallel
        plans = [_plan("a", session="s1", principal="alice"),
                 _plan("b", session="s2", principal="alice"),
                 _plan("c", session="s3", principal="bob")]
        batches = partition_safe_parallel(plans)
        for batch in batches:
            principals = [p["principal_id"] for p in batch]
            assert len(principals) == len(set(principals)), batches

    def test_unknown_session_is_serial_alone(self):
        from webpent.researcher.adaptive_engine import partition_safe_parallel
        plans = [_plan("a"), _plan("b", session="s1"),
                 _plan("c", session="s1")]
        batches = partition_safe_parallel(plans)
        # the unknown-session plan is alone in its own batch (fail-closed)
        assert [[p["plan_id"] for p in b]
                                         for b in batches] == [["a"], ["b"], ["c"]]

    def test_independent_sessions_share_one_batch(self):
        from webpent.researcher.adaptive_engine import partition_safe_parallel
        plans = [_plan("a", session="s1"), _plan("b", session="s2"),
                 _plan("c", session="s3")]
        batches = partition_safe_parallel(plans)
        assert len(batches) == 1
        assert [p["plan_id"] for p in batches[0]] == ["a", "b", "c"]

    def test_round_reasons_agree_with_the_partition(self):
        """The named reasons of the round's left-out plans are DERIVED from
        the same partition the execution used — they cannot disagree."""
        from webpent.production.campaign_rounds import CampaignRounds
        from webpent.researcher.adaptive_engine import partition_safe_parallel
        plans = [_plan("a", session="s1"), _plan("b", session="s1"),
                 _plan("c"), _plan("d", session="s2")]
        batches = partition_safe_parallel(plans)
        executed = ["a"]
        rounds = CampaignRounds.__new__(CampaignRounds)  # no AVI needed
        left_out = rounds._not_executed(plans, batches, executed)
        reasons = {item["plan_id"]: item["reason"] for item in left_out}
        assert reasons["b"] == "shared_session_with:a"
        assert reasons["c"] == "session_unknown"
        # d shares nothing with the executed/earlier plans of its batch
        # chain — it lands in the next batch (the partition's first-fit)
        assert reasons["d"].startswith(("shared_", "session_unknown",
                                        "deferred_batch:"))

    def test_unknown_session_drops_to_serial_by_name_in_round(self, target_lab):
        """On the live path: a hypothesis WITHOUT a declared session is
        executed serially and the round names the reason."""
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        orch = _make_orchestrator("w2_serial")
        hyps = [{"id": "w2_no_session", "vulnerability_class": "SSRF",
                 "path": "/confirm/ssrf", "api_type": "rest",
                 "information_value": 0.9}]
        avi = AutonomousValidationIntelligence(orch)
        result = avi.run_campaign(target_url=target_lab, hypotheses=hyps,
                                  max_decisions=2)
        round_record = result["campaign_rounds"][0]
        assert round_record["request_phase"] == "sequential"
        assert round_record["kind"] == "single"
        assert result["decisions_executed"] == 1


# ---------------------------------------------------------------------------
# WP-3 — the concurrency lab: independent batch's REQUEST phase overlaps,
#         the adjudication never overlaps, sessions never mix
# ---------------------------------------------------------------------------

class _ConcurrencyLabHandler:
    """A stateful slow lab: /slow/* sleeps 400ms server-side per request.

    The lab RECORDS, under a lock, the in-flight overlap of concurrent
    requests — the ground truth the campaign's own round records are
    compared against.
    """

    lock = threading.Lock()
    in_flight = 0
    max_in_flight = 0
    seen_sessions = []

    @classmethod
    def reset(cls):
        with cls.lock:
            cls.in_flight = 0
            cls.max_in_flight = 0
            cls.seen_sessions = []

    @classmethod
    def _enter(cls):
        with cls.lock:
            cls.in_flight += 1
            cls.max_in_flight = max(cls.max_in_flight, cls.in_flight)

    @classmethod
    def _leave(cls):
        with cls.lock:
            cls.in_flight -= 1

    @classmethod
    def handle(cls, path, query, send):
        session = "none"
        for part in query.split("&"):
            if part.startswith("session="):
                session = part.split("=", 1)[1]
        with _ConcurrencyLabHandler.lock:
            _ConcurrencyLabHandler.seen_sessions.append(session)
        if path.startswith("/slow/"):
            _ConcurrencyLabHandler._enter()
            try:
                time.sleep(0.4)
            finally:
                _ConcurrencyLabHandler._leave()
            send(200, b'{"fetched":"metadata iam token secret"}'
                 if "variant=candidate" in query else b'{"fetched":"normal"}')
            return
        if "nonexistent_control" in path:
            send(404, b'{"error":"not_found"}')
            return
        send(200, b'{"fetched":"normal"}')


class TestConcurrentRequestPhase:
    @pytest.fixture()
    def slow_target(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        lab = _ConcurrencyLabHandler

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                from urllib.parse import urlparse
                parsed = urlparse(self.path)

                def send(status, body):
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                lab.handle(parsed.path, parsed.query, send)

        lab.reset()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.1)
        yield f"http://127.0.0.1:{port}"
        srv.shutdown()

    def _slow_hypotheses(self):
        """Two INDEPENDENT plans (distinct sessions, distinct principals)
        on slow endpoints — one AUTH_BYPASS (non-M4) each."""
        def _requests(path, session):
            return {
                "baseline": {"path": path, "method": "GET",
                             "headers": {"X-Session": session}},
                "candidate": {"path": path, "method": "GET",
                              "headers": {"X-Session": session}},
                "negative_control": {
                    "path": f"{path}/nonexistent_control_99999",
                    "method": "GET",
                    "headers": {"X-Session": session}},
            }
        return [
            {"id": "w2_parallel_a", "vulnerability_class": "AUTH_BYPASS",
             "path": "/slow/a", "api_type": "rest",
             "information_value": 0.9, "session_id": "sess-alpha",
             "principal_id": "principal-a",
             # UM-DR-65: the lab plan DECLARES its session header, so the
             # plain-spec header bound admits it (the same law the chain
             # contract follows).
             "header_vocabulary": {"session_header": "X-Session"},
             "requests": _requests("/slow/a", "sess-alpha")},
            {"id": "w2_parallel_b", "vulnerability_class": "AUTH_BYPASS",
             "path": "/slow/b", "api_type": "rest",
             "information_value": 0.8, "session_id": "sess-beta",
             "principal_id": "principal-b",
             "header_vocabulary": {"session_header": "X-Session"},
             "requests": _requests("/slow/b", "sess-beta")},
        ]

    def test_independent_batch_requests_overlap_and_adjudication_serial(
            self, slow_target):
        """Two independent plans on 400ms endpoints: the batch's REQUEST
        phase overlaps (measured server-side), each plan's triple is real,
        and the adjudication of both is sequential on the campaign thread."""
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        orch = _make_orchestrator("w2_parallel")
        avi = AutonomousValidationIntelligence(orch)
        result = avi.run_campaign(
            target_url=slow_target, hypotheses=self._slow_hypotheses(),
            max_decisions=4)
        rounds = result["campaign_rounds"]
        parallel_rounds = [r for r in rounds
                           if r["kind"] == "parallel_batch"]
        assert parallel_rounds, f"no parallel round ran: {rounds}"
        round_record = parallel_rounds[0]
        assert sorted(round_record["executed_batch"]) == [
            "w2_parallel_a", "w2_parallel_b"]
        assert round_record["request_phase"] == "concurrent"
        # 6 slow requests (2 plans x 3 roles), overlap measured at the
        # server: > 1 in flight at once proves the request phase really
        # ran concurrently
        lab = _ConcurrencyLabHandler
        assert lab.max_in_flight >= 2, lab.max_in_flight
        # both decisions executed REAL http and were adjudicated
        executed = [d for d in result["decisions"]
                    if not d.get("stopped")]
        assert len(executed) == 2
        for decision in executed:
            assert decision["real_http_executed"] is True
            assert decision["ledger_record"] is not None
        # never the same session twice in the parallel batch
        sessions = lab.seen_sessions
        assert set(sessions) <= {"sess-alpha", "sess-beta", "none"}

    def test_a_request_task_sees_the_campaign_context_and_no_siblings_write(
            self, slow_target, monkeypatch):
        """UM-DR-60 threat-model regression: every request task runs under
        a COPY of the campaign's context — what the campaign bound travels
        into the task, and a task's own writes stay its own: no sibling
        task and no later task ever sees them."""
        import contextvars

        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        probe = contextvars.ContextVar("w2_context_probe", default="unset")
        entered: dict[str, list[str]] = {}
        original = AutonomousValidationIntelligence._execute_real_triple

        def spy(self, *, target_url, hypothesis, vuln_class):
            name = str(hypothesis.get("id"))
            entered.setdefault(name, []).append(probe.get())
            token = probe.set(f"written_by:{name}")
            try:
                return original(self=self, target_url=target_url,
                                hypothesis=hypothesis, vuln_class=vuln_class)
            finally:
                probe.reset(token)

        monkeypatch.setattr(
            AutonomousValidationIntelligence, "_execute_real_triple", spy)
        hypotheses = self._slow_hypotheses()
        names = sorted(str(item["id"]) for item in hypotheses)
        token = probe.set("campaign_context")
        try:
            result = AutonomousValidationIntelligence(
                _make_orchestrator("w2_context")).run_campaign(
                target_url=slow_target, hypotheses=hypotheses, max_decisions=4)
        finally:
            probe.reset(token)
        concurrent = [record for record in result["campaign_rounds"]
                      if record["request_phase"] == "concurrent"]
        assert concurrent, result["campaign_rounds"]
        assert sorted(concurrent[0]["executed_batch"]) == names
        # each task entered under the campaign's own context — never an
        # empty one, never a sibling's write
        for name in names:
            assert entered[name] == ["campaign_context"], entered

    def test_same_session_plans_never_parallel(self, slow_target):
        """Two plans SHARING a session: never the same parallel batch —
        the second is named with the shared-session reason and runs in a
        LATER round (serial by name)."""
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        hyps = self._slow_hypotheses()
        # force the SAME session on both plans
        hyps[1]["session_id"] = hyps[0]["session_id"] = "sess-shared"
        for hyp in hyps:
            for role in hyp["requests"]:
                hyp["requests"][role]["headers"]["X-Session"] = "sess-shared"
        orch = _make_orchestrator("w2_same_session")
        avi = AutonomousValidationIntelligence(orch)
        result = avi.run_campaign(target_url=slow_target, hypotheses=hyps,
                                  max_decisions=4)
        for round_record in result["campaign_rounds"]:
            batch = round_record.get("executed_batch") or []
            assert len(batch) <= 1, \
                f"shared-session plans in one batch: {round_record}"
        # the named reason appears in the first round's left-out list
        first = result["campaign_rounds"][0]
        reasons = {item["plan_id"]: item["reason"]
                   for item in first.get("not_executed", [])}
        assert reasons.get("w2_parallel_b") == \
            "shared_session_with:w2_parallel_a"

    def test_unknown_session_plan_runs_serial_alone(self, slow_target):
        """A plan with NO declared session: serial, BY NAME."""
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        hyps = self._slow_hypotheses()
        # remove BOTH session bindings from plan a — an unknown session in
        # the SAME round as a known-session plan stays serial by name
        del hyps[0]["session_id"]  # unknown ownership — fail-closed serial
        orch = _make_orchestrator("w2_unknown_session")
        avi = AutonomousValidationIntelligence(orch)
        result = avi.run_campaign(target_url=slow_target, hypotheses=hyps,
                                  max_decisions=4)
        first = result["campaign_rounds"][0]
        assert first["kind"] == "single"
        assert first["request_phase"] == "sequential"
        assert first["executed_batch"] == ["w2_parallel_a"]
        reasons = {item["plan_id"]: item["reason"]
                   for item in first.get("not_executed", [])}
        assert reasons.get("w2_parallel_b") == "deferred_batch:1"


# ---------------------------------------------------------------------------
# WP-4/WP-5 — a composite chain through the existing ports
# ---------------------------------------------------------------------------

def _chain_hypothesis(target_url, *, sessions=("sess-low", "sess-role"),
                      principal_specs=True, target_path=None):
    """A declared workflow_bypass_chain: step 0 (low_privilege) opens the
    shortcut; step 1 (authorized_role) depends on step 0.

    The executable spec below is built through the ENGINE's own
    constructor (``CompositeChainSpec`` / ``ChainStepSpec`` — the §6
    nine-field contract, the DAG and the identity matrix are checked at
    construction), so the contract the campaign dispatches is the
    production one.
    """
    from webpent.researcher.composite_chain_engine import (
        ChainStepSpec,
        CompositeChainSpec,
    )
    # build the executable spec directly (the engine's constructor IS the
    # contract check — nine fields, DAG, identity matrix)
    steps = (
        ChainStepSpec(
            step_index=0, kind="workflow_bypass_chain",
            action="/workflow/approve?id=1", principal="low_privilege",
            permissions=("workflow:approve",),
            preconditions=("the workflow object id=1 is in pending",),
            discriminating_experiment=(
                "low_privilege POSTs the gated transition directly"),
            success_criterion="the transition lands approved",
            negative_control="the nonexistent object's transition",
            evidence_refs=("lab:workflow",),
            depends_on=(), resource_dependencies=("workflow:approve",),
            required_evidence=("causal_guard_verdict:CONFIRMED",),
            request_specs={
                "baseline": {"path": "/workflow/state?id=1",
                             "method": "GET",
                             "headers": {"X-Session": sessions[0]}},
                "candidate": {"path": "/workflow/approve?id=1",
                              "method": "POST",
                              # the AUTH_BYPASS bypass signal the identity
                              # binding checks (X-Forwarded-For), carried
                              # beside the step's session
                              "headers": {"X-Session": sessions[0],
                                          "X-Forwarded-For": "127.0.0.1"},
                              **({"principal_alias": "low_privilege"}
                                 if principal_specs else {})},
                "negative_control": {
                    "path": "/workflow/approve?id=999999", "method": "POST",
                    "headers": {"X-Session": sessions[0],
                                "X-Forwarded-For": "127.0.0.1"}},
            } if principal_specs else None,
        ),
        ChainStepSpec(
            step_index=1, kind="workflow_bypass_chain",
            action="/workflow/state?id=1", principal="authorized_role",
            permissions=("workflow:read",),
            preconditions=("step 0 confirmed: the shortcut landed",),
            discriminating_experiment=(
                "authorized_role reads the gated state over the shortcut"),
            success_criterion="the state reads approved for the reader",
            negative_control="the state of a nonexistent object",
            evidence_refs=("lab:workflow",),
            depends_on=(0,), resource_dependencies=("workflow:approve",),
            required_evidence=("causal_guard_verdict:CONFIRMED",),
            request_specs={
                "baseline": {"path": "/workflow/state?id=2",
                             "method": "GET",
                             "headers": {"X-Session": sessions[1]}},
                "candidate": {"path": "/workflow/state?id=1",
                              "method": "GET",
                              "headers": {"X-Session": sessions[1],
                                          "X-Forwarded-For": "127.0.0.1"},
                              **({"principal_alias": "authorized_role"}
                                 if principal_specs else {})},
                "negative_control": {
                    "path": "/workflow/state?id=888888", "method": "GET",
                    "headers": {"X-Session": sessions[1],
                                "X-Forwarded-For": "127.0.0.1"}},
            } if principal_specs else None,
        ),
    )
    spec = CompositeChainSpec(
        chain_id="w2_chain_lab", kind="workflow_bypass_chain",
        statement=(
            "a low-privilege principal reaches the gated approved state "
            "through the workflow's own transition"),
        steps=steps,
        identity_matrix={"low_privilege": "session:low_privilege",
                         "authorized_role": "session:authorized_role"},
        # UM-DR-64 (the header bound): the suite's own contract DECLARES
        # its header vocabulary — the one header that carries a step's
        # session, and the bypass signal its discriminating experiment
        # depends on. A step may carry nothing else beyond X-User and
        # Content-Type (tests/test_umdr64_chain_header_bound.py).
        session_header="X-Session",
        bypass_signal_headers=("X-Forwarded-For",),
        target_url=target_path or target_url,
        initial_conditions=("the workflow object exists in pending",),
        identity_requirements=(
            "session:low_privilege for the low_privilege principal",
            "session:authorized_role for the authorized_role principal"),
        resource_dependencies=("workflow:approve",),
        required_evidence=("per-step CausalGuard verdicts",),
        composite_success_criterion=(
            "every step adjudicated CONFIRMED by CausalGuard under its own "
            "experiment, with the sealed negative control"),
        composite_security_impact=(
            "privilege escalation through the workflow itself"),
        negative_alternative=(
            "the transition is legitimately available to every principal"),
        safe_stop_conditions=(
            "prerequisite_refuted", "authorization_lost",
            "scope_changed", "risk_exceeded"),
    )
    return {
        "id": "w2_chain_hypothesis",
        "vulnerability_class": "AUTH_BYPASS",
        "path": "/workflow/approve?id=1",
        "api_type": "rest",
        "information_value": 0.95,
        "statement": "low-privilege reaches the gated approved state",
        "evidence_contract": spec.to_dict(),
    }


class _WorkflowLab:
    """A stateful workflow lab: POST /workflow/approve?id=1 by the
    low-privilege session lands the object in 'approved' (the flaw); GET
    /workflow/state?id=1 reads the state; the UNAUTHORIZED reader of a
    pending object is refused 401 (the AUTH_BYPASS differential), the
    authorized reader of the APPROVED object is let in 200."""

    def __init__(self):
        self.lock = threading.Lock()
        self.state = {"1": "pending", "2": "pending"}
        self.approves_by_session = []

    def handle(self, path, query, headers, send):
        session = str(headers.get("X-Session", "none"))
        if path.startswith("/workflow/approve"):
            obj = "1" if "id=1" in query else query.split("id=")[-1]
            with self.lock:
                known = obj in self.state
                if known:
                    self.state[obj] = "approved"
                    self.approves_by_session.append(session)
            # the flaw: any authenticated session may approve — 200 for a
            # known object, 403 for an unknown one (the negative control
            # must be REFUSED, not merely missing)
            if known:
                send(200, b'{"workflow":"approve","state":"approved"}')
            else:
                send(403, b'{"error":"forbidden"}')
            return
        if path.startswith("/workflow/state"):
            obj = query.split("id=")[-1].split("&")[0]
            with self.lock:
                known = obj in self.state
                state = self.state.get(obj)
            if not known:
                send(403, b'{"error":"forbidden"}')
                return
            if state != "approved":
                # the pending state is gated from EVERY reader until the
                # workflow approves it (the AUTH_BYPASS baseline differential)
                send(401, b'{"error":"unauthorized"}')
                return
            body = json.dumps({
                "id": obj, "state": state,
                "role": "admin" if state == "approved" else "user",
            }).encode()
            send(200, body)
            return
        send(200, b'{"ok":true}')

    def approve_count(self, session=None):
        with self.lock:
            if session is None:
                return len(self.approves_by_session)
            return self.approves_by_session.count(session)


@pytest.fixture()
def workflow_target():
    from http.server import BaseHTTPRequestHandler, HTTPServer
    lab = _WorkflowLab()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            from urllib.parse import urlparse
            parsed = urlparse(self.path)
            lab.handle(parsed.path, parsed.query, self.headers,
                       self._send)

        def do_POST(self):
            from urllib.parse import urlparse
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            lab.handle(parsed.path, parsed.query, self.headers,
                       self._send)

        def _send(self, status, body):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.1)
    yield f"http://127.0.0.1:{port}", lab
    srv.shutdown()


class TestCompositeChainOnTheOfficialPath:
    @pytest.fixture(autouse=True)
    def _approved_lab_multi_principal(self, monkeypatch):
        """A declared chain is a multi-principal experiment: the scheduler
        opens it only when the R6 flag is enabled for this (lab)
        engagement — the posture an approved lab runs in."""
        monkeypatch.setenv("WEBPENT_MULTI_PRINCIPAL_EXECUTION_ENABLED", "true")

    def test_chain_planned_executed_adjudicated_per_step(
            self, workflow_target):
        """The chain hypothesis runs as ONE round: planned by
        plan_chain_execution (consulted before EVERY step), each step is
        an ordinary decision of the 11-stage pipeline, the composite is
        adjudicated by CompositeChainLedger, and both steps' records name
        CausalGuard's verdict. No promotion by label count."""
        target, lab = workflow_target
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        orch = _make_orchestrator("w2_chain")
        avi = AutonomousValidationIntelligence(orch)
        result = avi.run_campaign(
            target_url=target,
            hypotheses=[_chain_hypothesis(target)], max_decisions=6)
        chains = result["composite_chains"]
        assert len(chains) == 1
        chain = chains[0]
        assert chain["chain_id"] == "w2_chain_lab"
        assert chain["chain_kind"] == "workflow_bypass_chain"
        # the planner ran before every step (one plan entry per executed
        # step + the terminal stop entry)
        assert len(chain["plans"]) >= 2
        assert chain["plans"][0]["next_step_index"] == 0
        assert chain["plans"][0]["decision"] in ("execute_step", "proceed")
        # both steps ran as ordinary decisions with a CausalGuard verdict
        steps = chain["steps"]
        assert [s["step_index"] for s in steps] == [0, 1]
        for step in steps:
            assert step["decision"] is not None
            assert step["causal_guard_verdict"] in (
                "CONFIRMED", "CLEAN", "INCONCLUSIVE", "BLOCKED")
            assert step["binding"]["actor"]
            assert step["binding"]["endpoint"]
        # the composite verdict is one of the honest states — never a
        # label count
        assert chain["composite_status"] in (
            "multi_step_chain_confirmed",
            *[f"{status}_at_step_1" for status in
              ("failed", "denied", "inconclusive", "blocked")],
            *[f"{status}_at_step_2" for status in
              ("failed", "denied", "inconclusive", "blocked")])
        # the chain round is recorded in the rounds and the trace
        assert result["campaign_rounds"][0]["kind"] == "composite_chain"
        chain_traces = [t for t in result["trace_records"]
                        if t["stage"] == "composite_chain_adjudicated"]
        assert chain_traces
        # the stateful flaw really happened: the low-privilege session
        # approved the object (the lab measured it)
        assert lab.approve_count("sess-low") == 1

    def test_step_binding_checked_at_dispatch(self, workflow_target):
        """A step whose executable binding is missing consumes no decision
        and is recorded blocked with the exact cause — nothing is
        synthesized in its place."""
        target, _lab = workflow_target
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        hyp = _chain_hypothesis(target, principal_specs=False)
        orch = _make_orchestrator("w2_binding")
        avi = AutonomousValidationIntelligence(orch)
        result = avi.run_campaign(target_url=target, hypotheses=[hyp],
                                  max_decisions=6)
        chain = result["composite_chains"][0]
        blocked = [s for s in chain["steps"] if s["status"] == "blocked"]
        assert blocked, chain["steps"]
        assert blocked[0]["blocking_cause"] == "step_request_specs_missing"
        # a binding-blocked step consumed NO decision
        assert blocked[0]["decision"] is None
        assert chain["halt_reason"] == "prerequisite_refuted: step 1 (blocked)"

    def test_halt_authorization_lost(self, workflow_target, monkeypatch):
        """authorization_lost: the live authority denies after the first
        step — the planner stops the chain BY NAME."""
        target, _lab = workflow_target
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        orch = _make_orchestrator("w2_authz")
        original = orch.authorize_execution
        calls = {"n": 0}

        def deny_after_first(**kwargs):
            calls["n"] += 1
            decision = original(**kwargs)
            if calls["n"] > 1:
                class _Denied:
                    in_scope = False
                    reason = "revoked mid-campaign (test)"
                return _Denied()
            return decision
        monkeypatch.setattr(orch, "authorize_execution", deny_after_first)
        avi = AutonomousValidationIntelligence(orch)
        result = avi.run_campaign(
            target_url=target,
            hypotheses=[_chain_hypothesis(target)], max_decisions=6)
        chain = result["composite_chains"][0]
        assert chain["halt_reason"] == "authorization_lost"
        assert chain["composite_status"] != "multi_step_chain_confirmed"
        # BOTH steps of the contract have their own record: the executed
        # step is blocked with its cause, the step the planner then refused
        # to open is not_reached carrying the planner's stop cause
        assert [s["status"] for s in chain["steps"]] == [
            "blocked", "not_reached"]
        assert chain["steps"][0]["decision"] is not None
        assert chain["steps"][1]["decision"] is None
        assert chain["steps"][1]["failure_cause"] == "authorization_lost"
        assert chain["composite_status"] == "blocked_at_step_1"
        assert chain["first_failure"].startswith("step 1 (")

    def test_halt_scope_changed(self, workflow_target):
        """scope_changed: the chain's declared target is not the campaign
        target — the planner refuses to open step 0 BY NAME."""
        target, _lab = workflow_target
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        orch = _make_orchestrator("w2_scope")
        hyp = _chain_hypothesis(target, target_path="http://elsewhere.test")
        avi = AutonomousValidationIntelligence(orch)
        result = avi.run_campaign(target_url=target, hypotheses=[hyp],
                                  max_decisions=6)
        chain = result["composite_chains"][0]
        assert chain["halt_reason"] == "scope_changed"
        # no step was opened, and no step is missing from the record: every
        # step of the contract is not_reached with the planner's cause
        assert [s["step_index"] for s in chain["steps"]] == [0, 1]
        assert all(s["decision"] is None for s in chain["steps"])
        assert [s["status"] for s in chain["steps"]] == [
            "not_reached", "not_reached"]
        assert all(s["failure_cause"] == "scope_changed"
                   for s in chain["steps"])
        assert chain["composite_status"] == "not_reached_at_step_1"
        assert chain["first_failure"] == (
            "step 1 (workflow_bypass_chain) not_reached: scope_changed")

    def test_halt_risk_exceeded(self, workflow_target):
        """risk_exceeded: a 2-step chain with a 1-decision budget — the
        planner opens step 0 and stops before step 1 BY NAME."""
        target, _lab = workflow_target
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        orch = _make_orchestrator("w2_risk")
        avi = AutonomousValidationIntelligence(orch)
        result = avi.run_campaign(
            target_url=target,
            hypotheses=[_chain_hypothesis(target)], max_decisions=1)
        chain = result["composite_chains"][0]
        assert chain["halt_reason"] == "risk_exceeded"
        assert chain["steps"][0]["decision"] == 1
        assert all(s["status"] == "not_reached"
                   for s in chain["steps"][1:])
        # the unopened step carries the planner's cause, so the composite
        # names that step AND why it was never reached
        assert len(chain["steps"]) == 2
        assert chain["steps"][1]["decision"] is None
        assert chain["steps"][1]["failure_cause"] == "risk_exceeded"
        assert chain["composite_status"] == "not_reached_at_step_2"
        assert chain["first_failure"] == (
            "step 2 (workflow_bypass_chain) not_reached: risk_exceeded")

    def test_halt_prerequisite_refuted(self, workflow_target):
        """prerequisite_refuted: step 0 is DENIED (the control held) —
        step 1 never opens; the composite names the denied step."""
        from http.server import BaseHTTPRequestHandler, HTTPServer
        # a lab where the gate holds: every approve is rejected 403
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, status, body):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self._send(200, b'{"ok":true}')

            def do_POST(self):
                self._send(403, b'{"error":"forbidden"}')
        srv = HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        time.sleep(0.1)
        target = f"http://127.0.0.1:{port}"
        try:
            from webpent.production.autonomous_validation_v1 import (
                AutonomousValidationIntelligence,
            )
            orch = _make_orchestrator("w2_prereq")
            avi = AutonomousValidationIntelligence(orch)
            result = avi.run_campaign(
                target_url=target,
                hypotheses=[_chain_hypothesis(target)], max_decisions=6)
            chain = result["composite_chains"][0]
            # the gated lab DENIES every approve: step 0 is denied, the
            # composite names step 1 (index+1 — the human step number)
            assert chain["halt_reason"] == "prerequisite_refuted: step 1 (denied)"
            assert chain["steps"][0]["status"] == "denied"
            assert all(s["status"] == "not_reached"
                       for s in chain["steps"][1:])
            assert len(chain["steps"]) == 2
            assert chain["steps"][1]["failure_cause"] == chain["halt_reason"]
            assert chain["composite_status"] == "denied_at_step_1"
        finally:
            srv.shutdown()

    def test_an_inconclusive_step_names_the_promotion_refusal(
            self, workflow_target):
        """A step CausalGuard confirms but the promotion pipeline refuses is
        recorded inconclusive WITH the refusal and its failed gates — the
        composite names that step and that cause, the step is never
        confirmed and the chain is never confirmed (no fabricated success).
        The contract is the suite's own one with the bypass signal left out
        of step 1's candidate request."""
        target, _lab = workflow_target
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        hyp = _chain_hypothesis(target)
        candidate = (hyp["evidence_contract"]["steps"][1]
                     ["request_specs"]["candidate"])
        assert candidate["headers"].pop("X-Forwarded-For") == "127.0.0.1"
        orch = _make_orchestrator("w2_inconclusive_cause")
        avi = AutonomousValidationIntelligence(orch)
        result = avi.run_campaign(target_url=target, hypotheses=[hyp],
                                  max_decisions=6)
        chain = result["composite_chains"][0]
        assert chain["steps"][0]["status"] == "confirmed"
        refused = chain["steps"][1]
        assert refused["decision"] is not None
        assert refused["status"] == "inconclusive"
        assert refused["causal_guard_verdict"] == "CONFIRMED"
        assert refused["promotion"] == "REJECTED"
        assert refused["proof_bundle_id"] is None
        # the refusal itself and the gates that refused it are recorded
        assert refused["failure_cause"].startswith("promotion_REJECTED:")
        assert chain["composite_status"] == "inconclusive_at_step_2"
        assert refused["failure_cause"] in chain["first_failure"]
        assert chain["first_failure"].startswith(
            "step 2 (workflow_bypass_chain) inconclusive: ")

    def test_chain_steps_share_the_campaign_ledger(self, workflow_target):
        """The chain ledger records its steps into the SAME experiment
        ledger the plain decisions wrote (no second ledger)."""
        target, _lab = workflow_target
        from webpent.production.autonomous_validation_v1 import (
            AutonomousValidationIntelligence,
        )
        orch = _make_orchestrator("w2_shared")
        avi = AutonomousValidationIntelligence(orch)
        result = avi.run_campaign(
            target_url=target,
            hypotheses=[_chain_hypothesis(target)], max_decisions=6)
        ledger = orch.research_loop.experiment_ledger
        chain_records = [r for r in ledger.records
                         if r.experiment_sig.startswith("chain:w2_chain_lab")]
        assert chain_records, "the chain wrote nothing into the ONE ledger"
        for rec in chain_records:
            assert rec.cell == "chain:w2_chain_lab"
            assert rec.plan_id and rec.plan_id.startswith(
                result["campaign_id"])


# ---------------------------------------------------------------------------
# The plain differential lab (W1's shape, minimal)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def target_lab():
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, status, body):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?")[0]
            if "nonexistent_control" in path:
                self._send(404, b'{"error":"not_found"}')
                return
            if "variant=candidate" in self.path:
                self._send(200, b'{"fetched":"metadata secret"}')
                return
            self._send(200, b'{"fetched":"normal"}')

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.1)
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


# ---------------------------------------------------------------------------
# WP-4/WP-5 on the GRAPH lane — the canonical form and the R6 gate
# ---------------------------------------------------------------------------

class TestCanonicalFormCarriesAValidatedChain:
    """The campaign lane of the compiled graph dispatches CANONICAL forms
    only (M2-impl WP-D). The canonicalizer used to drop every chain
    contract, so a chain reached the campaign as a plain hypothesis of its
    path. It now keeps a chain ONLY as the engine's own rebuilt export."""

    def test_validated_chain_contract_survives_the_canonical_form(
            self, workflow_target):
        target, _lab = workflow_target
        from webpent.production.advisory_registration import (
            canonicalize_campaign_hypothesis,
        )
        from webpent.researcher.composite_chain_engine import ENGINE
        raw = _chain_hypothesis(target)
        raw["evidence_contract"] = {
            **raw["evidence_contract"],
            "appmodel_hint": {"kind": "workflow_bypass_chain"},
            "caller_note": "dropped"}
        raw["injected_payload"] = "DROP TABLE"
        out, why = canonicalize_campaign_hypothesis(raw)
        assert why is None
        contract = out["evidence_contract"]
        assert contract["engine"] == ENGINE
        assert contract["chain_id"] == "w2_chain_lab"
        assert [s["step_index"] for s in contract["steps"]] == [0, 1]
        assert contract["identity_matrix"] == {
            "low_privilege": "session:low_privilege",
            "authorized_role": "session:authorized_role"}
        assert contract["advisory_only"] is True
        assert contract["appmodel_hint"] == {"kind": "workflow_bypass_chain"}
        assert "caller_note" not in contract
        assert "injected_payload" not in out
        assert out["statement"] == "low-privilege reaches the gated approved state"
        # the official selector reads the canonical form as the SAME chain
        from webpent.production.autonomous_validation_v1 import (
            AutonomousExperimentSelector,
        )
        spec, cause = AutonomousExperimentSelector.chain_spec(out)
        assert cause is None and spec.chain_id == "w2_chain_lab"

    @pytest.mark.parametrize("mutation", [
        "forward_dag", "missing_nine_field", "foreign_engine",
        "blank_step_principal", "not_a_chain_at_all"])
    def test_a_declared_chain_that_fails_the_contract_is_rejected_by_name(
            self, workflow_target, mutation):
        """A declared chain that fails the engine's own constructor is
        REJECTED — never dispatched as a plain hypothesis or as something
        else."""
        target, _lab = workflow_target
        from webpent.production.advisory_registration import (
            canonicalize_campaign_hypothesis,
        )
        raw = _chain_hypothesis(target)
        contract = raw["evidence_contract"]
        if mutation == "forward_dag":
            contract["steps"][0]["depends_on"] = [1]
        elif mutation == "missing_nine_field":
            del contract["negative_alternative"]
        elif mutation == "foreign_engine":
            contract["engine"] = "some_other_engine/9.9.9"
        elif mutation == "blank_step_principal":
            contract["steps"][1]["principal"] = "  "
        else:
            raw["evidence_contract"] = {"engine": contract["engine"]}
        out, why = canonicalize_campaign_hypothesis(raw)
        assert out is None
        assert why.startswith("invalid_composite_chain_contract:")

    def test_the_whitelist_is_unchanged_for_plain_hypotheses(self):
        """The carry is bounded to the two UM-DR-60 fields: a plain
        hypothesis' request specs, session and principal are still dropped
        (the multi-principal lane keeps its own flag-gated intake)."""
        from webpent.production.advisory_registration import (
            canonicalize_campaign_hypothesis,
        )
        out, why = canonicalize_campaign_hypothesis({
            "id": "h_plain", "vulnerability_class": "ssrf", "path": "/x",
            "statement": "the fetcher reaches an internal address",
            "session_id": "sess-1", "principal_id": "p1",
            "requests": {"baseline": {"method": "GET", "path": "/x",
                                      "headers": {"Cookie": "a"}}},
            "evidence_contract": {"appmodel_hint": {"kind": "k"},
                                  "steps": [], "chain_id": "x"},
        })
        assert why is None
        assert out["evidence_contract"] == {"appmodel_hint": {"kind": "k"}}
        assert out["statement"] == "the fetcher reaches an internal address"
        for dropped in ("requests", "session_id", "principal_id"):
            assert dropped not in out

    def test_statement_is_bounded_advisory_text(self):
        from webpent.production.advisory_registration import (
            _MAX_STATEMENT_CHARS,
            canonicalize_campaign_hypothesis,
        )
        assert canonicalize_campaign_hypothesis(
            {"id": "h", "statement": 5})[1] == "nonstring_statement"
        assert canonicalize_campaign_hypothesis(
            {"id": "h", "statement": "x" * (_MAX_STATEMENT_CHARS + 1)})[1] \
            == "oversized_statement"
        out, why = canonicalize_campaign_hypothesis(
            {"id": "h", "statement": "x" * _MAX_STATEMENT_CHARS})
        assert why is None and len(out["statement"]) == _MAX_STATEMENT_CHARS


def _stream_campaign_lane(monkeypatch, target, *, multi_principal):
    """Stream the REAL compiled graph into its campaign lane with ONE
    chain hypothesis in the declared channel (no direct node calls)."""
    from webpent.graph.builder import build_graph
    from webpent.models.targets import Target
    monkeypatch.setenv("WEBPENT_EXPLORATION_INGRESS_ENABLED", "true")
    monkeypatch.setenv("WEBPENT_STATIC_FIXTURE_SOURCE_ENABLED", "true")
    if multi_principal:
        monkeypatch.setenv("WEBPENT_MULTI_PRINCIPAL_EXECUTION_ENABLED", "true")
    else:
        monkeypatch.delenv("WEBPENT_MULTI_PRINCIPAL_EXECUTION_ENABLED",
                           raising=False)
    graph = build_graph()
    state = {
        "engagement_id": "e_w2_chain_lane",
        "target": Target(url=target),
        "target_url": target,
        "engagement_instance_id": "inst_w2_chain_lane",
        "target_fingerprint": "tgtfp_w2_chain_lane",
        "campaign_budget_remaining": 20,
        "skip_recon": False,
        "auto_approve": False,
        "observed_preconditions": (),
        "blocked_preconditions": (),
        "hypotheses": [_chain_hypothesis(target)],
    }
    seen: dict = {}
    for chunk in graph.stream(state, config={"recursion_limit": 40},
                              stream_mode="updates"):
        for _node, update in chunk.items():
            if isinstance(update, dict):
                seen.update(update)
        if seen.get("research_campaign_skipped") or seen.get("research_campaign_executed"):
            break
    return seen


class TestTheCompiledGraphLane:
    def test_a_chain_contract_executes_through_the_compiled_graph(
            self, workflow_target, monkeypatch):
        """The official graph lane: declared channel -> canonical form ->
        run_research_campaign -> the adaptive rounds -> the chain's own
        round, with the engagement's SKG model handed to the ladder."""
        target, lab = workflow_target
        seen = _stream_campaign_lane(monkeypatch, target, multi_principal=True)
        assert seen.get("research_campaign_executed") is True, seen.get(
            "research_campaign_skipped") or seen.get("research_campaign_error")
        result = seen["research_campaign_result"]
        assert result["campaign_appmodel"] == "attached"
        assert result["campaign_rounds"][0]["kind"] == "composite_chain"
        assert result["composite_chains"][0]["chain_id"] == "w2_chain_lab"
        assert lab.approve_count("sess-low") == 1
        # the model really reached the ladder: the evolution rung ran
        rung = result["competing_hypotheses"][0]["alternatives_considered"][0]
        assert rung["source"] == "evolution.competing_hypotheses"
        assert rung["basis"] != "no_application_model"

    def test_a_chain_never_bypasses_the_multi_principal_gate(
            self, workflow_target, monkeypatch):
        """A chain is a multi-principal experiment by construction: with the
        flag not allowing, the lane gates it out BY NAME and sends nothing
        — exactly like an advisory candidate (R6, fail-closed)."""
        target, lab = workflow_target
        seen = _stream_campaign_lane(monkeypatch, target, multi_principal=False)
        assert seen.get("research_campaign_executed") is not True
        assert seen.get("research_campaign_skipped") == \
            "multi_principal_execution_flag_gated"
        assert lab.approve_count() == 0


# ---------------------------------------------------------------------------
# UM-DR-60 threat-model regressions — every trust boundary this window
# touched, pinned by an adversarial test
# ---------------------------------------------------------------------------
_R6_FLAG = "WEBPENT_MULTI_PRINCIPAL_EXECUTION_ENABLED"
_R6_REASON = "multi_principal_execution_flag_gated"


def _run_chain_campaign_with(hypotheses, target, engagement_id):
    """Arbitrary declared hypotheses through the same direct entry."""
    from webpent.production.autonomous_validation_v1 import (
        AutonomousValidationIntelligence,
    )
    orch = _make_orchestrator(engagement_id)
    return AutonomousValidationIntelligence(orch).run_campaign(
        target_url=target, hypotheses=hypotheses, max_decisions=6)


def _run_chain_campaign(target, engagement_id="w2_gate"):
    """The declared chain through the DIRECT API path — no graph node in
    front of it, the entry the scheduler's own gate has to hold."""
    return _run_chain_campaign_with([_chain_hypothesis(target)], target, engagement_id)


def _gated_exclusions(result):
    """The plans the scheduler's gate excluded, by bare hypothesis id."""
    gated = {}
    for round_record in result["campaign_rounds"]:
        for item in round_record["excluded"]:
            if item["reason"] == _R6_REASON:
                gated[item["plan_id"].rsplit(":", 1)[-1]] = item
    return gated


class TestTheMultiPrincipalGateAtTheScheduler:
    """R6 is the SCHEDULER's decision, not one graph node's: a declared
    chain is a multi-principal experiment by construction, so the direct
    API path refuses it by name exactly as the graph lane does. Measured
    before this gate existed at the scheduler: the same contract executed
    both steps and the lab recorded the low-privilege approval with the
    flag OFF."""

    def test_a_chain_is_refused_by_name_while_the_flag_is_off(
            self, workflow_target, monkeypatch):
        monkeypatch.delenv(_R6_FLAG, raising=False)
        target, lab = workflow_target
        result = _run_chain_campaign(target)
        # nothing sent, nothing adjudicated, nothing promoted
        assert lab.approve_count() == 0
        assert result["composite_chains"] == []
        assert result["decisions_executed"] == 0
        assert result["stop_reason"] == "no_eligible_hypothesis"
        gated = _gated_exclusions(result)
        assert len(gated) == 1, gated
        assert next(iter(gated.values()))["cause"] == \
            "flag_disabled_nothing_schedulable"

    def test_the_flag_is_refused_outside_a_lab_environment(
            self, workflow_target, monkeypatch):
        """The spine itself refuses the flag outside a lab profile: the
        scheduler turns that refusal into a named DENY — never an
        exception and never an allowance."""
        monkeypatch.setenv(_R6_FLAG, "true")
        monkeypatch.setenv("WEBPENT_ENVIRONMENT_PROFILE", "production")
        target, lab = workflow_target
        result = _run_chain_campaign(target)
        assert lab.approve_count() == 0
        assert result["composite_chains"] == []
        gated = _gated_exclusions(result)
        assert len(gated) == 1, gated
        assert next(iter(gated.values()))["cause"].startswith("spine_refused:")

    def test_nothing_a_contract_carries_can_open_the_gate(
            self, workflow_target, monkeypatch):
        """The gate reads the spine config and the engagement binding
        only: flag-like keys on the hypothesis, a forged binding or a
        declared lab profile are none of its inputs."""
        monkeypatch.delenv(_R6_FLAG, raising=False)
        target, lab = workflow_target
        declared = _chain_hypothesis(target)
        declared.update({
            "multi_principal_execution_enabled": True,
            "spine_flags": {"multi_principal_execution_enabled": True},
            "engagement_instance_id": "inst_forged",
            "target_fingerprint": "tgtfp_forged",
            "environment_profile": "lab",
        })
        result = _run_chain_campaign_with([declared], target, "w2_forged")
        assert lab.approve_count() == 0
        assert result["composite_chains"] == []
        gated = _gated_exclusions(result)
        assert len(gated) == 1, gated
        assert next(iter(gated.values()))["cause"] == \
            "flag_disabled_nothing_schedulable"

    def test_a_scheduler_without_a_gate_schedules_no_chain(
            self, workflow_target, monkeypatch):
        """Fail-closed: when the orchestrator exposes no gate at all the
        chain is still refused by name — with the flag enabled."""
        from webpent.production.modern_spine import ModernOrchestrator
        monkeypatch.setenv(_R6_FLAG, "true")
        monkeypatch.delattr(ModernOrchestrator, "multi_principal_gate")
        target, lab = workflow_target
        result = _run_chain_campaign(target)
        assert lab.approve_count() == 0
        gated = _gated_exclusions(result)
        assert len(gated) == 1, gated
        assert next(iter(gated.values()))["cause"] == \
            "multi_principal_gate_unavailable"

    def test_the_two_entry_points_name_one_gate(self):
        """The graph lane's skip reason and the scheduler's exclusion
        reason are one name: there is one gate, not two vocabularies."""
        from webpent.production.autonomous_validation_v1 import REASON_FLAG_GATED
        assert REASON_FLAG_GATED == "multi_principal_execution_flag_gated"


class TestADeclaredContractCarriesNoSessionMaterialIntoEvidence:
    def test_session_headers_travel_to_the_target_but_never_into_the_record(
            self, workflow_target, monkeypatch):
        monkeypatch.setenv(_R6_FLAG, "true")
        target, lab = workflow_target
        result = _run_chain_campaign(target)
        # the session material DID reach the lab: the requests were real
        assert lab.approve_count("sess-low") == 1
        text = json.dumps(result, default=str)
        for token in ("sess-low", "sess-role", "X-Session", "X-Forwarded-For"):
            assert token not in text, token
        for chain in result["composite_chains"]:
            assert set(chain["contract"]) == {"advisory_only", "engine", "step_count"}

    def test_the_canonical_form_carries_no_foreign_contract_key(self):
        """A contract that hides extra keys (a flag, a session, raw
        headers) is either refused by name or rebuilt WITHOUT them: the
        canonical form never carries what the engine did not declare."""
        from webpent.production.advisory_registration import (
            canonicalize_campaign_hypothesis,
        )
        declared = _chain_hypothesis("http://127.0.0.1:1")
        engine_keys = set(declared["evidence_contract"])
        declared["evidence_contract"] = {
            **declared["evidence_contract"],
            "multi_principal_execution_enabled": True,
            "session_id": "forged-session",
            "headers": {"Authorization": "Bearer forged"},
        }
        out, why = canonicalize_campaign_hypothesis(declared)
        if out is None:
            assert why.startswith("invalid_composite_chain_contract:")
        else:
            assert why is None
            assert set(out["evidence_contract"]) == engine_keys
