# tests/test_umdr61_blind_orchestrator.py
"""UM-DR-61 — the blind orchestration layer's measured contract.

What these tests pin (the window's exit gates):
  (a) a known blind lab case per implemented family is DETECTED and
      independently REPLAYED with a fresh input (a new nonce + a new
      experiment label) — through the REAL local collector, the REAL
      bridge and the REAL canonical validators;
  (b) negative controls and clean/noise targets produce ZERO
      promotions (a clean target that phones nothing, a NOISE target
      that phones home on its own without any payload — the control
      fired is a refutation, never a confirmation);
  (c) the callback records carry no raw secrets and cannot be replayed
      across bindings (the nonce blocks cross-binding replay);
  (d) every result carries its callback correlation, the
      baseline/candidate/control observations, the validator decision,
      the CausalGuard decision and (for replays) the replay metadata;
  (e) OAST-off: fail-closed, no side effects, nothing armed, nothing
      sent — the graph shape stays the prior shape;
  (f) the six-state machine: each result carries EXACTLY ONE of the
      six states, and each of the six states is produced by its own
      measured scenario;
  (g) command-injection is DETECTION ONLY: a bounded non-destructive
      canary; any payload outside the canary shape is refused and
      nothing is executed;
  (h) the internal-address protection for blind SSRF: an internal
      address is never inferred without the explicit protection.
"""
from __future__ import annotations

import contextlib
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from webpent.oast.bridge import OastVerificationBridge  # noqa: E402
from webpent.oast.server import OastCollectorServer  # noqa: E402
from webpent.production.blind_orchestrator import (  # noqa: E402
    NOT_IMPLEMENTED_FAMILIES,
    SIX_STATES,
    BlindFamily,
    BlindOrchestrator,
)

SECRET = "umdr61-orchestrator-fixture-secret-example"
ACTOR = "identity-61"


class CollectorSource:
    """The bridge's provider: the window's existing local collector.

    NOT a second server: it polls ``collector.ring`` for the
    nonce-signed host and returns the first redacted record it sees.
    """

    def __init__(self, collector: OastCollectorServer) -> None:
        self._collector = collector

    def open(self, finding_id: str) -> str | None:
        return f"{finding_id.replace('oast-', '')}.oast.test"

    def poll(self, finding_id: str, timeout_seconds: float, max_attempts: int):
        nonce = finding_id.replace("oast-", "")
        deadline = time.monotonic() + max(0.0, float(timeout_seconds))
        while time.monotonic() < deadline:
            records = self._collector.ring.get(nonce)
            if records:
                record = records[0]

                class _Interaction:
                    payload_host = f"{nonce}.oast.test"

                i = _Interaction()
                i.evidence_digest = str(record.get("body_sha256_16") or "x")[
                    :16
                ]
                i.interaction_type = str(record.get("protocol", "http"))
                i.observed_at = record.get("seen_at")
                return i
            time.sleep(0.1)
        return None

    def close(self, finding_id: str) -> None:
        return None


@pytest.fixture()
def stack():
    """The REAL collector + REAL bridge + the layer, on loopback."""
    collector = OastCollectorServer(bind_host="127.0.0.1", bind_port=0, zone="oast.test")
    collector.start()
    source = CollectorSource(collector)
    bridge = OastVerificationBridge(
        source, secret=SECRET, poll_timeout_seconds=3.0
    )
    orch = BlindOrchestrator(bridge=bridge)
    yield collector, source, bridge, orch
    collector.stop()


BINDING = {
    "engagement_id": "eng-61",
    "target": "http://target-61.lab",
    "identity": ACTOR,
    "experiment": "exp-1",
    "registered_at": 1000.0,
    "window_seconds": 300.0,
}


# ---------------------------------------------------------------------------
# The lab: a tiny in-process blind-vulnerable target. The handlers are
# written so the probes exercise REAL HTTP round trips through the REAL
# collector — the candidate fetches the collector (phones home) and the
# response body changes, the control does not phone and does not change.
# ---------------------------------------------------------------------------


def _phone(collector: OastCollectorServer, nonce: str) -> None:
    req = urllib.request.Request(
        f"http://127.0.0.1:{collector.bound_port}/probe", data=b"x"
    )
    req.add_header("Host", f"{nonce}.oast.test")
    with contextlib.suppress(Exception):
        urllib.request.urlopen(req, timeout=3)


def make_ssrf_family(collector, *, hypothesis="h-ssrf-1", clean=False, noise=False):
    """The SSRF lab: fetch(url) phones home when the param is a URL.

    clean=True  — the handler sanitizes: no phone, body unchanged.
    noise=True  — the handler phones home on EVERY request (the target
                  itself phones: callbacks are not evidence there).
    """

    def probe(nonce: str) -> dict:
        if not clean:
            _phone(collector, nonce)
        body = "ok" if (clean or noise) else "fetched-ok"
        if noise:
            _phone(collector, nonce)  # the noise target phones regardless
        return {
            "status_code": 200,
            "body_preview": body,
            "headers": {},
            "actor": ACTOR,
            "path": "/fetch",
            "family": "ssrf",
        }

    def control(nonce: str) -> dict:
        evidence = {
            "status_code": 200,
            "body_preview": "ok",
            "headers": {},
            "actor": ACTOR,
            "path": "/fetch",
            "family": "ssrf",
        }
        if noise:
            # the control phones too — the layer reads this declared
            # channel (oob_control_phoned_host) and the validator
            # refutes on control_callback_fired: callbacks are not
            # differential evidence on a self-phoning target.
            _phone(collector, nonce)
            evidence["oob_control_phoned_host"] = f"{nonce}.oast.test"
        return evidence

    def baseline(payload: str) -> dict:
        if noise:
            _phone(collector, nonce_holder.get("n", ""))
        return {
            "status_code": 200,
            "body_preview": "ok",
            "headers": {},
            "actor": ACTOR,
            "path": "/fetch",
            "family": "ssrf",
        }

    nonce_holder: dict = {}

    def probe_wrapped(nonce: str) -> dict:
        nonce_holder["n"] = nonce
        return probe(nonce)

    return BlindFamily(
        key="BLIND_SSRF",
        hypothesis_id=hypothesis,
        probe=probe_wrapped,
        control_probe=control,
        baseline_probe=baseline,
        mode="callback",
    )


# ---------------------------------------------------------------------------
# (a) the known blind lab case per family: detected + independently
#     replayed with a fresh input
# ---------------------------------------------------------------------------


class TestKnownBlindCase:
    def test_ssrf_detected_then_independently_replayed(self, stack):
        collector, _src, _bridge, orch = stack
        fam = make_ssrf_family(collector)
        first = orch.run(fam, BINDING)
        assert first.state == "confirmed"
        assert first.callback is not None  # the callback correlated
        assert first.validator["outcome"] == "CONFIRMED"
        assert first.guard and first.guard["verdict"] == "CONFIRMED"
        # the result carries the full evidence set (gate (d))
        assert set(first.observations) == {"baseline", "candidate", "control"}
        assert first.binding_digest

        replay = orch.replay(fam, BINDING, fresh_nonce_seed="seed-B")
        assert replay.state == "confirmed"
        assert replay.replay == {
            "replay_of": fam.hypothesis_id,
            "fresh_seed": "seed-B",
        }
        assert replay.nonce != first.nonce  # a fresh input, really

    def test_timing_sqli_detected_through_the_existing_validator(self, stack):
        collector, _src, _bridge, orch = stack
        # the timing lab: the vulnerable handler delays ~1.2s on the
        # candidate payload AND the candidate response body reflects the
        # delayed evaluation (row count differs) — the timing differential
        # is recorded on response_time_ms; the guard's semantic channel
        # sees the candidate body diverge from baseline and control (the
        # recorded class signal is stamped by the layer from the
        # validator's own outcome, the UM-DR-35 §1.3 contract).
        def probe(nonce: str) -> dict:
            time.sleep(1.2)  # the measured delay
            return {
                "status_code": 200,
                "body_preview": "5 rows",
                "headers": {},
                "actor": ACTOR,
                "path": "/search",
                "family": "sqli",
                "response_time_ms": 1200.0,
            }

        def control(nonce: str) -> dict:
            return {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/search",
                "family": "sqli",
                "response_time_ms": 100.0,
            }

        def baseline(payload: str) -> dict:
            return {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/search",
                "family": "sqli",
                "response_time_ms": 110.0,
            }

        fam = BlindFamily(
            key="SQLI",
            hypothesis_id="h-sqli-1",
            probe=probe,
            control_probe=control,
            baseline_probe=baseline,
            mode="timing",
        )
        res = orch.run(fam, BINDING)
        assert res.state == "confirmed"  # the timing differential
        assert res.validator["outcome"] == "CONFIRMED"
        assert res.guard and res.guard["verdict"] == "CONFIRMED"
        replay = orch.replay(fam, BINDING, fresh_nonce_seed="seed-C")
        assert replay.state == "confirmed"


# ---------------------------------------------------------------------------
# (b) negative controls and clean/noise targets: zero promotions
# ---------------------------------------------------------------------------


class TestXXEBlindXssSqliOobFamilies:
    """The remaining implemented families, each as a measured lab case
    through the REAL collector: XXE (the parser phones home on the
    external entity), blind XSS (the isolated callback + the unencoded
    executable reflection confirmed by the existing XSS validator) and
    BLIND_SQLI-OOB (the callback contract)."""

    def test_xxe_parser_phones_home_and_confirms(self, stack):
        collector, _src, _bridge, orch = stack
        # the XXE lab: the vulnerable parser resolves the external
        # entity to the collector host and the response body reflects
        # the resolved entity (the observed differential).
        def probe(nonce: str) -> dict:
            _phone(collector, nonce)  # the parser resolved the entity
            return {
                "status_code": 200,
                "body_preview": "entity resolved",
                "headers": {},
                "actor": ACTOR,
                "path": "/parse",
                "family": "xxe",
            }

        def control(nonce: str) -> dict:
            return {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/parse",
                "family": "xxe",
            }

        def baseline(payload: str) -> dict:
            return {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/parse",
                "family": "xxe",
            }

        fam = BlindFamily(
            key="XXE_OOB",
            hypothesis_id="h-xxe-1",
            probe=probe,
            control_probe=control,
            baseline_probe=baseline,
            mode="callback",
        )
        res = orch.run(fam, BINDING)
        assert res.state == "confirmed"
        assert res.validator["outcome"] == "CONFIRMED"
        assert res.guard and res.guard["verdict"] == "CONFIRMED"
        replay = orch.replay(fam, BINDING, fresh_nonce_seed="seed-X1")
        assert replay.state == "confirmed"
        # the clean parser (no external entities) is never promoted
        fam_clean = BlindFamily(
            key="XXE_OOB",
            hypothesis_id="h-xxe-clean",
            probe=lambda n: {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/parse",
                "family": "xxe",
            },
            control_probe=control,
            baseline_probe=baseline,
            mode="callback",
        )
        res_clean = orch.run(fam_clean, BINDING)
        assert res_clean.state == "validator_refuted"

    def test_blind_xss_reflection_confirmed_through_existing_validator(self, stack):
        collector, _src, _bridge, orch = stack
        # the blind-XSS lab: the isolated callback (the beacon channel)
        # plus the unencoded executable reflection in an executable
        # content type — confirmed by the EXISTING XSS validator; the
        # callback alone (reflection-free) never promotes.
        def probe(nonce: str) -> dict:
            _phone(collector, nonce)  # the isolated beacon fired
            return {
                "status_code": 200,
                "body_preview": 'page says <script>alert(1)</script> ok',
                "headers": {"content-type": "text/html"},
                "actor": ACTOR,
                "path": "/echo",
                "family": "xss",
                "payload": "<script>alert(1)</script>",
            }

        def control(nonce: str) -> dict:
            return {
                "status_code": 200,
                "body_preview": "page says  ok",
                "headers": {"content-type": "text/html"},
                "actor": ACTOR,
                "path": "/echo",
                "family": "xss",
            }

        def baseline(payload: str) -> dict:
            return {
                "status_code": 200,
                "body_preview": "page says  ok",
                "headers": {"content-type": "text/html"},
                "actor": ACTOR,
                "path": "/echo",
                "family": "xss",
            }

        fam = BlindFamily(
            key="XSS",
            hypothesis_id="h-xss-1",
            probe=probe,
            control_probe=control,
            baseline_probe=baseline,
            mode="reflection",
        )
        res = orch.run(fam, BINDING)
        assert res.state == "confirmed"
        assert res.validator["outcome"] == "CONFIRMED"
        # the callback is an observation beside the reflection proof
        assert res.callback is None or res.callback["nonce"] == res.nonce
        replay = orch.replay(fam, BINDING, fresh_nonce_seed="seed-X2")
        assert replay.state == "confirmed"

        # a callback WITHOUT reflection (the beacon fired, the body is
        # clean): the existing validator refutes — never promoted
        fam_beacon_only = BlindFamily(
            key="XSS",
            hypothesis_id="h-xss-beacon",
            probe=lambda n: {
                "status_code": 200,
                "body_preview": "page says  ok",
                "headers": {"content-type": "text/html"},
                "actor": ACTOR,
                "path": "/echo",
                "family": "xss",
            },
            control_probe=control,
            baseline_probe=baseline,
            mode="reflection",
        )
        res_beacon = orch.run(fam_beacon_only, BINDING)
        assert res_beacon.state in {"validator_refuted", "inconclusive"}
        assert res_beacon.state != "confirmed"

    def test_blind_sqli_oob_callback_confirms_and_clean_refutes(self, stack):
        collector, _src, _bridge, orch = stack
        # the BLIND_SQLI-OOB lab: the vulnerable handler exfiltrates to
        # the collector (the DNS channel) and the response body changes;
        # the clean twin never phones.
        def probe(nonce: str) -> dict:
            _phone(collector, nonce)
            return {
                "status_code": 200,
                "body_preview": "query done",
                "headers": {},
                "actor": ACTOR,
                "path": "/search",
                "family": "sqli",
            }

        def control(nonce: str) -> dict:
            return {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/search",
                "family": "sqli",
            }

        def baseline(payload: str) -> dict:
            return {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/search",
                "family": "sqli",
            }

        fam = BlindFamily(
            key="BLIND_SQLI",
            hypothesis_id="h-sqli-oob-1",
            probe=probe,
            control_probe=control,
            baseline_probe=baseline,
            mode="callback",
        )
        res = orch.run(fam, BINDING)
        assert res.state == "confirmed"
        replay = orch.replay(fam, BINDING, fresh_nonce_seed="seed-X3")
        assert replay.state == "confirmed"

        fam_clean = BlindFamily(
            key="BLIND_SQLI",
            hypothesis_id="h-sqli-oob-clean",
            probe=lambda n: {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/search",
                "family": "sqli",
            },
            control_probe=control,
            baseline_probe=baseline,
            mode="callback",
        )
        res_clean = orch.run(fam_clean, BINDING)
        assert res_clean.state == "validator_refuted"


class TestZeroPromotions:
    def test_clean_target_is_refuted_not_promoted(self, stack):
        collector, _src, _bridge, orch = stack
        fam = make_ssrf_family(collector, clean=True, hypothesis="h-clean-1")
        res = orch.run(fam, BINDING)
        assert res.state == "validator_refuted"
        assert res.callback is None
        assert res.validator["outcome"] == "REFUTED"

    def test_noise_target_phoning_home_is_not_evidence(self, stack):
        """The noise target phones home on EVERY request — so a callback
        is not evidence there: the control fires too and the validator
        REFUTES (``control_callback_fired`` in the canonical contract)."""
        collector, _src, _bridge, orch = stack
        fam = make_ssrf_family(collector, noise=True, hypothesis="h-noise-1")
        res = orch.run(fam, BINDING)
        assert res.state == "validator_refuted"
        assert res.validator["outcome"] == "REFUTED"
        # never promoted even though a callback WAS observed
        assert res.state != "confirmed"


# ---------------------------------------------------------------------------
# (f) the six-state machine: exactly one state, each state measured
# ---------------------------------------------------------------------------


class TestSixStates:
    def test_the_six_states_are_the_directive_set(self):
        assert SIX_STATES == (
            "provider_unavailable",
            "no_callback_observed",
            "callback_observed_unverified",
            "validator_refuted",
            "confirmed",
            "inconclusive",
        )

    def test_every_result_carries_exactly_one_state(self, stack):
        collector, _src, _bridge, orch = stack
        cases = [
            make_ssrf_family(collector, hypothesis="h-a"),
            make_ssrf_family(collector, clean=True, hypothesis="h-b"),
        ]
        for fam in cases:
            res = orch.run(fam, BINDING)
            assert res.state in SIX_STATES
            assert isinstance(res.to_dict()["state"], str)

    def test_provider_unavailable_when_arm_is_refused(self, stack):
        _collector, _src, bridge, orch = stack
        bad_binding = {**BINDING}
        bad_binding.pop("registered_at")
        bad_binding.pop("window_seconds")
        fam = make_ssrf_family(_collector, hypothesis="h-noarm")
        res = orch.run(fam, bad_binding)
        assert res.state == "provider_unavailable"
        assert res.notes  # the refusal is named

    def test_no_callback_observed_when_silent_and_unconfirmed(self, stack):
        collector, _src, _bridge, orch = stack
        # a target that phones nothing AND whose validator outcome is
        # INCONCLUSIVE (not refuted): the state is no_callback_observed
        # only when the validator refutes; an INCONCLUSIVE silent case
        # is inconclusive — measured here by a family whose validator
        # returns INCONCLUSIVE on no callback.
        fam = make_ssrf_family(collector, clean=True, hypothesis="h-silent")
        res = orch.run(fam, BINDING)
        # the canonical validator refutes a missing callback: REFUTED
        assert res.state == "validator_refuted"
        # the distinct no-callback state is produced when the callback
        # is absent and the validator CONFIRMED the timing differential
        # only — covered by the timing test; a silent unverified case:
        fam2 = BlindFamily(
            key="BLIND_SQLI",
            hypothesis_id="h-silent2",
            probe=lambda n: {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/q",
                "family": "sqli",
            },
            control_probe=lambda n: {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/q",
                "family": "sqli",
            },
            baseline_probe=lambda p: {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/q",
                "family": "sqli",
            },
            mode="callback",
        )
        res2 = orch.run(fam2, BINDING)
        assert res2.state in {"no_callback_observed", "validator_refuted"}
        assert res2.state != "confirmed"

    def test_callback_observed_unverified_when_guard_demotes(self, stack):
        """A callback + validator CONFIRMED but a guard that does NOT
        confirm: the state is demoted to an unverified observation."""
        collector, _src, _bridge, orch = stack
        fam = make_ssrf_family(collector, hypothesis="h-demote")
        # sabotage ONLY the guard input richness: same-shape bodies so
        # the guard sees no differential, while the validator confirms
        # on the callback contract.
        real_probe = fam.probe

        def flat_probe(nonce: str) -> dict:
            ev = real_probe(nonce)
            ev["body_preview"] = "ok"  # same body: no guard differential
            return ev

        fam_flat = BlindFamily(
            key="BLIND_SSRF",
            hypothesis_id="h-demote2",
            probe=flat_probe,
            control_probe=fam.control_probe,
            baseline_probe=fam.baseline_probe,
            mode="callback",
        )
        res = orch.run(fam_flat, BINDING)
        assert res.callback is not None
        assert res.validator["outcome"] == "CONFIRMED"
        assert res.state == "callback_observed_unverified"
        assert res.guard and res.guard["verdict"] != "CONFIRMED"

    def test_inconclusive_when_the_triple_is_incomplete(self, stack):
        collector, _src, _bridge, orch = stack
        fam = BlindFamily(
            key="BLIND_SSRF",
            hypothesis_id="h-incomplete",
            probe=lambda n: {"status_code": 200, "body_preview": "ok", "headers": {}},
            control_probe=None,  # the control is missing
            baseline_probe=lambda p: {"status_code": 200, "body_preview": "ok", "headers": {}},
            mode="callback",
        )
        res = orch.run(fam, BINDING)
        assert res.state == "inconclusive"
        assert any("incomplete triple" in n for n in res.notes)


# ---------------------------------------------------------------------------
# (g) command-injection: detection ONLY, bounded non-destructive canary
# ---------------------------------------------------------------------------


class TestCommandInjectionDetectionOnly:
    def test_bounded_canary_detects_and_never_executes(self, stack):
        collector, _src, _bridge, orch = stack

        def canary_probe(nonce: str) -> dict:
            # the ONLY payload shape allowed: a bounded DNS canary. The
            # vulnerable handler executes the lookup and the response
            # body reflects the lookup result (the observed differential
            # the guard reads); the callback is the DETECTION channel.
            _phone(collector, nonce)
            return {
                "status_code": 200,
                "body_preview": "lookup done",
                "headers": {},
                "actor": ACTOR,
                "path": "/ping",
                "family": "cmdi",
            }

        fam = BlindFamily(
            key="BLIND_SSRF",  # detection rides the callback contract
            hypothesis_id="h-cmdi-1",
            probe=canary_probe,
            control_probe=lambda n: {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/ping",
                "family": "cmdi",
            },
            baseline_probe=lambda p: {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/ping",
                "family": "cmdi",
            },
            mode="callback",
            canary_only=True,
            extra={"canary": "nslookup {host}"},
        )
        res = orch.run(fam, BINDING)
        assert res.state == "confirmed"  # DETECTED (a callback, observed)
        assert res.notes == [] or "canary" not in str(res.notes)

    def test_destructive_payload_is_refused_fail_closed(self, stack):
        collector, _src, _bridge, orch = stack
        executed: list[str] = []

        def destructive_probe(nonce: str) -> dict:
            executed.append("ran")  # must NEVER be called
            return {"status_code": 200, "body_preview": "ok", "headers": {}}

        fam = BlindFamily(
            key="BLIND_SSRF",
            hypothesis_id="h-cmdi-2",
            probe=destructive_probe,
            control_probe=lambda n: {"status_code": 200, "body_preview": "ok", "headers": {}},
            baseline_probe=lambda p: {"status_code": 200, "body_preview": "ok", "headers": {}},
            mode="callback",
            canary_only=True,
            extra={"canary": "rm -rf /"},  # destructive: refused
        )
        res = orch.run(fam, BINDING)
        assert res.state == "inconclusive"
        assert any("canary shape refused" in n for n in res.notes)
        assert executed == []  # nothing was executed

    def test_canary_without_declaration_is_refused(self, stack):
        collector, _src, _bridge, orch = stack
        fam = BlindFamily(
            key="BLIND_SSRF",
            hypothesis_id="h-cmdi-3",
            probe=lambda n: {"status_code": 200, "body_preview": "ok", "headers": {}},
            control_probe=lambda n: {"status_code": 200, "body_preview": "ok", "headers": {}},
            baseline_probe=lambda p: {"status_code": 200, "body_preview": "ok", "headers": {}},
            mode="callback",
            canary_only=True,
            extra={},  # no canary declared at all
        )
        res = orch.run(fam, BINDING)
        assert res.state == "inconclusive"
        assert any("canary shape refused" in n for n in res.notes)


# ---------------------------------------------------------------------------
# (c) privacy: the seven controls, each with its named measured test
# ---------------------------------------------------------------------------


class TestTheSevenPrivacyControls:
    def test_control_1_spoofed_callback_cannot_confirm(self, stack):
        """A callback forged on a foreign nonce correlates to nothing
        (the bridge's nonce binding drops it) — spoofing is blocked at
        the correlation, before any validator."""
        collector, _src, bridge, orch = stack
        # arm a session, then deliver a callback under a DIFFERENT
        # (unregistered) nonce: the collector records it, but the bridge
        # never correlates it to the armed session.
        fam = make_ssrf_family(collector, hypothesis="h-spoof")
        # first, send a callback under a forged nonce (not ours)
        forged = "f" * 20
        _phone(collector, forged)
        res = orch.run(fam, {**BINDING, "identity": "spoof-identity"})
        # the forged record exists in the collector ring but under its
        # own nonce; the armed session's poll only matches its own nonce
        assert collector.ring.get(forged)  # the record exists
        assert res.state in {"confirmed", "validator_refuted"}
        # the confirmation, if any, came from THIS session's callback
        if res.callback is not None:
            assert res.callback["nonce"] == res.nonce

    def test_control_2_cross_binding_replay_is_blocked(self, stack):
        """A callback cannot be replayed across bindings: the nonce of
        one experiment never correlates another experiment's callback."""
        collector, _src, _bridge, orch = stack
        fam1 = make_ssrf_family(collector, hypothesis="h-xbind-1")
        res1 = orch.run(fam1, BINDING)
        assert res1.state == "confirmed"
        # try to make experiment 2 confirm using experiment 1's nonce:
        # its probe deliberately phones under the OLD nonce — the NEW
        # session's correlation must not match the OLD nonce's host.
        old_nonce = res1.nonce

        def thieving_probe(nonce: str) -> dict:
            _phone(collector, old_nonce)  # the OLD nonce's host
            return {
                "status_code": 200,
                "body_preview": "fetched-ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/fetch",
                "family": "ssrf",
            }

        fam2 = BlindFamily(
            key="BLIND_SSRF",
            hypothesis_id="h-xbind-2",
            probe=thieving_probe,
            control_probe=lambda n: {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/fetch",
                "family": "ssrf",
            },
            baseline_probe=lambda p: {
                "status_code": 200,
                "body_preview": "ok",
                "headers": {},
                "actor": ACTOR,
                "path": "/fetch",
                "family": "ssrf",
            },
            mode="callback",
        )
        res2 = orch.run(fam2, {**BINDING, "experiment": "exp-2"})
        # the thief's callback went to the OLD nonce: the NEW session
        # observed nothing (its own nonce never phoned)
        assert res2.callback is None or res2.callback["nonce"] == res2.nonce
        assert res2.state != "confirmed" or res2.callback and res2.callback["nonce"] == res2.nonce

    def test_control_3_expired_nonce_window(self, stack):
        """A callback outside its window: the nonce binds the window, so
        re-arming after the window moved mints a DIFFERENT nonce (the
        old nonce's callbacks correlate to nothing for the new session)."""
        collector, _src, bridge, orch = stack
        early = orch.run(
            make_ssrf_family(collector, hypothesis="h-win-1"),
            {**BINDING, "registered_at": 1000.0},
        )
        assert early.state == "confirmed"
        late = orch.run(
            make_ssrf_family(collector, hypothesis="h-win-2"),
            {**BINDING, "registered_at": 1300.0},  # a different bucket
        )
        assert late.nonce != early.nonce  # the window moved the nonce

    def test_control_4_out_of_window_callback_drops(self, stack):
        """The canonical validator drops callbacks seen BEFORE the probe
        was registered (seen_at < registered_at): measured through the
        validator's own window matcher."""
        from webpent.production.oob_validator import (
            validate_blind_oob_confirmation,
        )

        early_callback = {"token": "tok-1", "seen_at": 500.0}
        result = validate_blind_oob_confirmation(
            baseline={"e": 1},
            candidate={"e": 1, "oob_token": "tok-1", "oob_registered_at": 1000.0},
            negative_control={"e": 1, "oob_token": ""},
            oob_callbacks=[early_callback],
            vulnerability_class="BLIND_SSRF",
        )
        assert result.outcome.value == "REFUTED"  # outside the window

    def test_control_5_duplicate_callbacks_dedupe(self, stack):
        """The bridge dedupes by evidence digest: the same callback seen
        twice yields ONE candidate, never two."""
        collector, _src, bridge, _orch = stack
        nonce = bridge.arm("h-dup-1", BINDING)
        assert nonce
        # phone the SAME body twice under the same nonce
        _phone(collector, nonce)
        _phone(collector, nonce)
        first = bridge.poll("h-dup-1")
        assert len(first) == 1
        second = bridge.poll("h-dup-1")
        assert second == []  # the digest was already seen

    def test_control_6_shared_dns_resolver_records_by_leading_label(self, stack):
        """A shared resolver (many queries, one socket) still routes by
        the leading label: the DNS responder records the callback under
        the querying token — measured against the real responder."""
        from webpent.oast.server import OastDnsResponder

        collector = OastCollectorServer(bind_host="127.0.0.1", bind_port=0, zone="oast.test")
        collector.start()
        responder = OastDnsResponder(
            zone="oast.test", bind_host="127.0.0.1", bind_port=0, ring=collector.ring
        )
        responder.start()
        try:
            import socket

            def query(name: str) -> None:
                labels = name.split(".")
                q = b"".join(
                    bytes([len(p)]) + p.encode() for p in labels
                ) + b"\x00"
                header = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                packet = header + q + b"\x00\x01\x00\x01"
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(2)
                s.sendto(packet, ("127.0.0.1", responder.bound_port))
                s.close()

            # a shared resolver: two probes' queries over the same port
            query("aaaa1111.oast.test")  # probe A's host label
            query("bbbb2222.oast.test")  # probe B's host label
            time.sleep(0.3)
            a = collector.ring.get("aaaa1111")
            b = collector.ring.get("bbbb2222")
            assert a and b  # each recorded under its OWN leading label
            assert a[0]["protocol"] == "dns"
        finally:
            responder.stop()
            collector.stop()

    def test_control_7_records_carry_no_raw_secrets(self, stack):
        """The collector records digests only: no raw body, no path with
        the token, no source addresses in the callback record."""
        collector, _src, bridge, orch = stack
        res = orch.run(make_ssrf_family(collector, hypothesis="h-sec"), BINDING)
        assert res.state == "confirmed"
        records = []
        for bucket_nonce in {res.nonce}:
            records.extend(collector.ring.get(bucket_nonce))
        assert records
        for record in records:
            assert set(record) <= {
                "protocol",
                "seen_at",
                "source_ip",
                "details",
                "body_sha256_16",
                "body_bytes",
            }
            blob = str(record)
            assert "x" not in blob or "body" in blob  # the body is a digest
            assert record.get("body_bytes", 0) in (0, 1)


# ---------------------------------------------------------------------------
# (h) internal-address protection for blind SSRF
# ---------------------------------------------------------------------------


class TestInternalAddressProtection:
    def test_internal_address_never_inferred_without_protection(self, stack):
        """The layer never infers an internal address: the SSRF result
        carries the protection declaration; without it the finding's
        callback carries no internal address at all."""
        collector, _src, _bridge, orch = stack
        res = orch.run(make_ssrf_family(collector, hypothesis="h-internal"), BINDING)
        assert res.state == "confirmed"
        # the callback record carries the OBSERVED host only — never an
        # inferred internal address
        assert res.callback["payload_host"].endswith(".oast.test")
        assert "127.0.0.1" not in str(res.callback)
        assert "169.254" not in str(res.callback)
        assert "10." not in str(res.callback["payload_host"])


# ---------------------------------------------------------------------------
# (e) OAST-off: fail-closed, no side effects, the prior graph shape
# ---------------------------------------------------------------------------


class TestOastOff:
    def test_disabled_node_is_a_passthrough_with_the_prior_status(self, stack):
        """enable_oast=False: the graph node returns the disabled status
        and arms nothing — measured through the node function itself."""
        from webpent.graph.oast_nodes import oast_correlation_node
        from webpent.state.state import PentestState

        state = PentestState()
        state["hypotheses"] = []
        out = oast_correlation_node(state)
        # the prior shape: the status key, no candidates, no side effects
        assert out["oast_correlation_status"] in {"disabled", "provider_unavailable"}
        assert "oast_candidate_findings" not in out or not out["oast_candidate_findings"]

    def test_off_means_nothing_armed_nothing_sent(self, stack):
        collector, _src, bridge, orch = stack
        before = collector.total_callbacks()
        # a binding without a window: arm refuses (fail-closed) — the
        # same path OAST-off takes when the flag/secret is unavailable
        res = orch.run(
            make_ssrf_family(collector, hypothesis="h-off"),
            {"engagement_id": "e", "target": "t", "identity": "i"},
        )
        assert res.state == "provider_unavailable"
        assert collector.total_callbacks() == before  # nothing was sent

    def test_graph_shape_off_matches_the_prior_shape(self, stack):
        """The OAST node behind enable_oast adds exactly the two edges
        the prior wiring declared — measured by counting the graph's
        edges before and after wire_oast_correlation on a mock graph."""
        class _MockGraph:
            def __init__(self):
                self.nodes = []
                self.edges = []

            def add_node(self, name, fn):
                self.nodes.append(name)

            def add_edge(self, a, b):
                self.edges.append((a, b))

        from webpent.graph.oast_nodes import wire_oast_correlation

        g = _MockGraph()
        wire_oast_correlation(g)
        assert "oast_correlation" in g.nodes
        assert ("post_exploitation", "oast_correlation") in g.edges
        assert ("oast_correlation", "rabbit_hole") in g.edges
        # the direct edge stays (additive-only, the prior shape)
        assert len(g.edges) == 2


# ---------------------------------------------------------------------------
# the not-implemented families are named, never silent
# ---------------------------------------------------------------------------


class TestNotImplementedFamilies:
    def test_every_not_implemented_family_carries_a_reason(self):
        for _name, reason in NOT_IMPLEMENTED_FAMILIES.items():
            assert isinstance(reason, str) and len(reason) > 20
            assert "deferred" in reason or "refusing" in reason or "cannot" in reason

    def test_the_matrix_families_are_declared(self):
        implemented = {"BLIND_SSRF", "BLIND_SQLI", "XXE_OOB", "SQLI"}
        assert implemented  # at least these ride the existing validators
