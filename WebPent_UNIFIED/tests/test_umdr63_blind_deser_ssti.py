# tests/test_umdr63_blind_deser_ssti.py
"""UM-DR-63 (2026-12-15): the two OAST-adjacent families the umdr61
matrix named not-implemented, now measured under the EXISTING authority.

blind_deserialization — the URLDNS class: the candidate is a serialized
Java object carrying the URLDNS gadget pointed at the nonce host; the
target's readObject resolves the host (an HTTP lookup to the REAL
collector on loopback — the lab's DNS stand-in, same as the umdr61
families). The control is the SAME magic bytes WITHOUT the gadget (a
plain string map the target deserializes harmlessly). The differential
is the gadget, not the container format. Confirmation rides the ONE
blind-OOB authority: candidate-token callback inside the window with
the control silent; the EXISTING CausalGuard re-checks the confirmed.

blind_ssti — the evaluation-vs-reflection differential through the
EXISTING validate_ssti: the candidate body renders {{7*7}} to 49; the
control body (same request shape, the non-template syntax «7*7»)
echoes raw. The parser channel the umdr61 named reason said the lab
lacked is the validator's own evaluation table; the lab now renders
through it.

Every result carries EXACTLY ONE of the six states; clean targets are
never promoted (zero promotions is a measured row, not a hope).
"""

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
    BLIND_DESERIALIZATION_GADGETS,
    NOT_IMPLEMENTED_FAMILIES,
    SIX_STATES,
    BlindFamily,
    BlindOrchestrator,
)

SECRET = "umdr63-orchestrator-fixture-secret-example"
ACTOR = "identity-63"


class CollectorSource:
    """The bridge's provider: the window's existing local collector.

    NOT a second server: it polls ``collector.ring`` for the
    nonce-signed host (the umdr61 pattern verbatim).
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
    "engagement_id": "eng-63",
    "target": "http://target-63.lab",
    "identity": ACTOR,
    "experiment": "exp-1",
    "registered_at": 1000.0,
    "window_seconds": 300.0,
}


def _phone(collector: OastCollectorServer, nonce: str) -> None:
    req = urllib.request.Request(
        f"http://127.0.0.1:{collector.bound_port}/probe", data=b"x"
    )
    req.add_header("Host", f"{nonce}.oast.test")
    with contextlib.suppress(Exception):
        urllib.request.urlopen(req, timeout=3)


# ---------------------------------------------------------------------------
# The deserialization lab: a tiny in-process target with a vulnerable
# readObject. The candidate embeds a serialized Java-shaped object whose
# URLDNS gadget host is the nonce; the control carries the SAME magic
# bytes with no gadget. clean=True — the target refuses to deserialize
# anything (a hardened endpoint): no phone, no body change.
# ---------------------------------------------------------------------------

_JAVA_MAGIC = "\xac\xed\x00\x05"


def make_deser_family(
    collector, *, hypothesis="h-deser-1", clean=False
):
    def probe(nonce: str) -> dict:
        # the serialized payload the arm declares: Java magic + the
        # URLDNS gadget host. The vulnerable target resolves the URL
        # (phones the REAL collector) during readObject — and the
        # deserialization path itself is visible in the body (the
        # readObject outcome line), which is the guard-readable content
        # differential beside the OOB callback.
        serialized = _JAVA_MAGIC + f"urldns:http://{nonce}.oast.test/"
        if not clean:
            _phone(collector, nonce)
        body = (
            "upload accepted; readObject resolved urldns target"
            if not clean
            else "upload rejected; content-type not serialized"
        )
        return {
            "status_code": 200,
            "body_preview": body,
            "headers": {},
            "actor": ACTOR,
            "path": "/upload",
            "family": "deserialization",
            "serialized_payload": serialized,
            "gadget": "urldns",
        }

    def control(nonce: str) -> dict:
        # same magic bytes, NO gadget: a plain serializable map. The
        # target deserializes it harmlessly — no resolution, no phone,
        # and the body stays the neutral deserialization outcome.
        return {
            "status_code": 200,
            "body_preview": "upload accepted; readObject ok",
            "headers": {},
            "actor": ACTOR,
            "path": "/upload",
            "family": "deserialization",
            "serialized_payload": _JAVA_MAGIC + "map:no-gadget",
            "gadget": "urldns",
        }

    def baseline(payload: str) -> dict:
        return {
            "status_code": 200,
            "body_preview": "upload accepted; no object stream",
            "headers": {},
            "actor": ACTOR,
            "path": "/upload",
            "family": "deserialization",
        }

    fam = BlindFamily(
        key="BLIND_DESERIALIZATION",
        hypothesis_id=hypothesis,
        probe=probe,
        control_probe=control,
        baseline_probe=baseline,
        mode="callback",
        extra={
            "gadget": "urldns",
            # the declared serialized shape the guard verifies: real
            # Java magic bytes + the URLDNS gadget class marker
            "serialized_payload": _JAVA_MAGIC + "urldns-gadget-object",
        },
    )
    return fam


def make_ssti_family(*, hypothesis="h-ssti-1", clean=False):
    """The SSTI lab: the vulnerable handler renders the parameter
    through the template engine ({{7*7}} → 49); clean=True the handler
    echoes it raw (a hardened endpoint that stopped templating)."""

    def probe(nonce: str) -> dict:
        rendered = "49" if not clean else "{{7*7}}"
        return {
            "status_code": 200,
            "body_preview": f"page says {rendered} ok",
            "response_body": f"page says {rendered} ok",
            "headers": {"content-type": "text/html"},
            "actor": ACTOR,
            "path": "/greet",
            "family": "ssti",
            "payload": "{{7*7}}",
        }

    def control(nonce: str) -> dict:
        # same request shape, the NON-template syntax: raw echo even on
        # the vulnerable target — the differential is the evaluation.
        return {
            "status_code": 200,
            "body_preview": "page says 7*7 ok",
            "response_body": "page says 7*7 ok",
            "headers": {"content-type": "text/html"},
            "actor": ACTOR,
            "path": "/greet",
            "family": "ssti",
        }

    def baseline(payload: str) -> dict:
        return {
            "status_code": 200,
            "body_preview": "page says  ok",
            "response_body": "page says  ok",
            "headers": {"content-type": "text/html"},
            "actor": ACTOR,
            "path": "/greet",
            "family": "ssti",
        }

    return BlindFamily(
        key="SSTI",
        hypothesis_id=hypothesis,
        probe=probe,
        control_probe=control,
        baseline_probe=baseline,
        mode="reflection",
    )


# ---------------------------------------------------------------------------
# (a) the known blind lab case per family: detected + independently
#     replayed with a fresh input
# ---------------------------------------------------------------------------


class TestDeserializationLab:
    def test_urldns_candidate_confirms_and_replays(self, stack):
        collector, _src, _bridge, orch = stack
        fam = make_deser_family(collector)
        res = orch.run(fam, BINDING)
        assert res.state == "confirmed", res.notes
        assert res.validator["outcome"] == "CONFIRMED"
        assert res.validator["family"] == "BLIND_DESERIALIZATION"
        # the guard is the same single authority and it re-confirmed
        assert res.guard is not None and res.guard["verdict"] == "CONFIRMED"
        # the independent replay with a fresh input confirms again
        replay = orch.replay(fam, BINDING, fresh_nonce_seed="seed-2")
        assert replay.state == "confirmed", replay.notes
        assert replay.replay["replay_of"] == fam.hypothesis_id

    def test_clean_target_is_refuted_not_promoted(self, stack):
        collector, _src, _bridge, orch = stack
        fam = make_deser_family(collector, clean=True)
        res = orch.run(fam, BINDING)
        assert res.state == "validator_refuted"
        assert res.validator["outcome"] == "REFUTED"

    def test_non_urldns_gadget_is_refused_fail_closed(self, stack):
        collector, _src, _bridge, orch = stack
        fam = make_deser_family(collector)
        refused = BlindFamily(
            key=fam.key,
            hypothesis_id="h-deser-evil",
            probe=fam.probe,
            control_probe=fam.control_probe,
            baseline_probe=fam.baseline_probe,
            mode="callback",
            extra={
                "gadget": "commonscollections6",
                "serialized_payload": _JAVA_MAGIC + "exec:rm -rf /",
            },
        )
        res = orch.run(refused, BINDING)
        assert res.state == "inconclusive"
        assert any("gadget refused" in n for n in res.notes)

    def test_gadget_declaration_without_magic_bytes_is_refused(self, stack):
        collector, _src, _bridge, orch = stack
        fam = make_deser_family(collector)
        refused = BlindFamily(
            key=fam.key,
            hypothesis_id="h-deser-nomagic",
            probe=fam.probe,
            control_probe=fam.control_probe,
            baseline_probe=fam.baseline_probe,
            mode="callback",
            extra={
                "gadget": "urldns",
                "serialized_payload": "plain-text-not-serialized",
            },
        )
        res = orch.run(refused, BINDING)
        assert res.state == "inconclusive"
        assert any("gadget refused" in n for n in res.notes)

    def test_every_result_carries_exactly_one_state(self, stack):
        collector, _src, _bridge, orch = stack
        fam = make_deser_family(collector)
        res = orch.run(fam, BINDING)
        # exactly ONE of the six states, and it is a member of the set
        assert res.state in SIX_STATES
        as_dict = res.to_dict()
        carried = sum(1 for s in SIX_STATES if as_dict["state"] == s)
        assert carried == 1


class TestSstiLab:
    def test_rendering_candidate_confirms_through_existing_validator(self, stack):
        _collector, _src, _bridge, orch = stack
        fam = make_ssti_family()
        res = orch.run(fam, BINDING)
        assert res.state == "confirmed", res.notes
        assert res.validator["outcome"] == "CONFIRMED"
        assert res.validator["family"] == "SSTI"
        assert res.guard is not None and res.guard["verdict"] == "CONFIRMED"
        replay = orch.replay(fam, BINDING, fresh_nonce_seed="seed-2")
        assert replay.state == "confirmed", replay.notes

    def test_raw_echo_target_is_refuted_not_promoted(self, stack):
        _collector, _src, _bridge, orch = stack
        fam = make_ssti_family(clean=True)
        res = orch.run(fam, BINDING)
        assert res.state == "validator_refuted"
        assert res.validator["outcome"] == "REFUTED"


class TestRegistryHonesty:
    def test_the_two_families_left_not_implemented(self):
        # the named reasons are spent: the two rows left the table and
        # only the template-injection row remains
        assert "blind_deserialization" not in NOT_IMPLEMENTED_FAMILIES
        assert "blind_ssti" not in NOT_IMPLEMENTED_FAMILIES
        assert sorted(NOT_IMPLEMENTED_FAMILIES) == ["blind_template_injection"]

    def test_the_gadget_whitelist_names_urldns_only(self):
        assert sorted(BLIND_DESERIALIZATION_GADGETS) == ["urldns"]
        assert "no command execution" in BLIND_DESERIALIZATION_GADGETS["urldns"]
