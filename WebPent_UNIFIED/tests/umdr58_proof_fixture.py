"""UM-DR-58 — a REAL confirmed proof case for the report proof gate.

Everything here is produced by production code: the recorded triple is
adjudicated by CausalGuard through ``verify_replay_evidence``, which
builds and seals the bundle with the process's audit key, replays it
and returns the replay context. Nothing is hand-sealed or hand-signed.

``rebuilt`` then makes correctly SEALED bundles around altered evidence
or altered prose — the shape of an attacker (or a bug) that holds the
audit key: the seal and the HMAC verify, so only re-measurement can
refuse them.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from webpent.models.evidence import redact_sensitive, sha256_text
from webpent.models.findings import Finding
from webpent.models.proof_bundle import ProofBundle
from webpent.reporting.proof_trust import ReplayStep, ReportClaim
from webpent.shared.proof_oracles import (
    CausalDecision,
    CausalObservation,
    CausalOracleResult,
    OracleFamily,
)
from webpent.shared.verifier import verify_replay_evidence

LAB_ORIGIN = "http://127.0.0.1:9777"
VULN_PATH = "/api/invoices/INV-B-204"
ENGAGEMENT_ID = "umdr58-report-gate"
SCOPE = {"target_origin": LAB_ORIGIN, "scope_bound": True, "declared_scope": [LAB_ORIGIN]}
IDENTITY: dict[str, Any] = {
    "mode": "authenticated",
    "candidate_identity": {"identity_id": "User_A", "role": "foreign-user"},
    "baseline_identity": {"identity_id": "User_A", "role": "owner"},
    "negative_control_identity": {"identity_id": "User_A", "role": "foreign-user"},
}


def _digest(seed: str) -> str:
    return f"sha256:{hashlib.sha256(seed.encode()).hexdigest()}"


def _obs(
    *,
    role: str,
    status: int,
    body: dict | str,
    url: str,
    actor: str = "User_A",
) -> dict[str, Any]:
    body_str = json.dumps(body) if isinstance(body, dict) else body
    return {
        "observation_role": role,
        "status_code": status,
        "body_length": len(body_str),
        "target_backed": True,
        "evidence_origin": "target_runtime",
        "target_fingerprint": _digest(LAB_ORIGIN + VULN_PATH),
        "request_digest": _digest(f"{role}-req"),
        "response_digest": _digest(body_str),
        "request_url": url,
        "url_shape": url,
        "headers": {"X-User": actor, "content-type": "application/json"},
        "response_body": body_str,
    }


def vulnerable_triple() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """The walking-skeleton IDOR triple against the vulnerable lab variant."""
    baseline = _obs(
        role="baseline", status=200,
        body={"id": "INV-A-101", "owner": "User_A", "amount": 1000, "viewer": "User_A"},
        url=f"{LAB_ORIGIN}/api/invoices/INV-A-101",
    )
    candidate = _obs(
        role="candidate", status=200,
        body={"id": "INV-B-204", "owner": "User_B", "amount": 1000, "viewer": "User_A"},
        url=f"{LAB_ORIGIN}{VULN_PATH}",
    )
    control = _obs(
        role="negative_control", status=403,
        body={"detail": "forbidden: not the owner"},
        url=f"{LAB_ORIGIN}/api/invoices/INV-X-000",
    )
    return baseline, candidate, control


def patched_candidate() -> dict[str, Any]:
    """The candidate on the PATCHED target: the boundary is enforced."""
    return _obs(
        role="candidate", status=403,
        body={"detail": "forbidden: not the owner"},
        url=f"{LAB_ORIGIN}{VULN_PATH}",
    )


def _finding() -> Finding:
    return Finding(
        id=uuid.uuid4(),
        thread_id="umdr58-report-gate",
        url=f"{LAB_ORIGIN}{VULN_PATH}",
        vuln_class="idor",
        title="UM-DR-58 report gate IDOR",
        severity="high",
        description="report gate fixture",
        tool_name="report-gate-validator",
        confidence_level="Pending",
        hypothesis_id=uuid.uuid4(),
        reasoning="report gate fixture",
        evidence={},
    )


def _causal_result(
    baseline: Mapping[str, Any], candidate: Mapping[str, Any],
    control: Mapping[str, Any],
) -> CausalOracleResult:
    def typed(role: str, observation: Mapping[str, Any]) -> CausalObservation:
        return CausalObservation(
            observation_ref=f"umdr58:{role}",
            role=role,  # type: ignore[arg-type]
            semantic_fingerprint=str(observation["response_digest"]),
            request_digest=str(observation["request_digest"]),
            response_digest=str(observation["response_digest"]),
            signals={"owner_in_body": str(observation["response_body"])[:60],
                     "status": observation["status_code"]},
            target_backed=True,
            evidence_origin="target_runtime",
        )
    return CausalOracleResult(
        family=OracleFamily.IDOR,
        decision=CausalDecision.CONFIRMED,
        baseline=typed("baseline", baseline),
        candidate=typed("candidate", candidate),
        negative_control=typed("negative_control", control),
        expected_invariant="an invoice is readable only by its owner",
        violated_invariant="a foreign-user identity read User_B's invoice",
        invariant_analysis={"negative_control_invariant_holds": True,
                            "authorization_differential": True},
        reason="ownership differential: the candidate's owner differs from the baseline's",
    )


@dataclass(frozen=True)
class ConfirmedCase:
    """A verifier-confirmed finding with everything the gate needs."""

    bundle: ProofBundle
    evidence: tuple[dict[str, Any], dict[str, Any], dict[str, Any]]
    negative_control: dict[str, Any]
    replay_binding: dict[str, Any]
    cleaned_evidence: tuple[dict[str, Any], dict[str, Any], dict[str, Any]]

    @property
    def gate_kwargs(self) -> dict[str, Any]:
        return {"negative_control": self.negative_control,
                "replay_binding": dict(self.replay_binding)}


def binding_for(bundle: ProofBundle, base: Mapping[str, Any]) -> dict[str, Any]:
    """The engagement-side binding for ``bundle``.

    It is what the engagement holds for that bundle — every binding field
    plus the seal digest the engagement itself verified. For a rebuilt
    bundle this is what an audit-key holder presents: a correct seal AND a
    consistent binding, so only re-measurement can refuse it.
    """
    return {**dict(base), "sealed_digest": bundle.seal_digest}


def confirmed_case() -> ConfirmedCase:
    baseline, candidate, control = vulnerable_triple()
    result = verify_replay_evidence(
        _finding(),
        baseline=baseline, candidate=candidate, negative_control=control,
        validator_id="umdr58-report-gate-validator", validator_version="v1",
        causal_basis="ownership differential", engagement_id=ENGAGEMENT_ID,
        hypothesis_id=uuid.uuid4(),
        scope_context=SCOPE, identity_context=IDENTITY,
        require_target_backed=True,
        causal_result=_causal_result(baseline, candidate, control),
        campaign_id="umdr58-campaign", run_id="umdr58-run",
        vulnerability_class="IDOR", target_identity=f"{LAB_ORIGIN}{VULN_PATH}",
    )
    assert result.passed is True, result.reason
    assert result.proof_bundle is not None
    # the gate re-adjudicates what the verifier adjudicated: the recorded
    # triple AS RECORDED (the verifier's cleaned copies have the response
    # bodies redacted and no longer carry the ownership the guard read)
    return ConfirmedCase(
        bundle=result.proof_bundle,
        evidence=(baseline, candidate, control),
        negative_control=control,
        replay_binding=dict(result.evidence["replay_context"]),
        cleaned_evidence=(result.evidence["baseline"], result.evidence["candidate"],
                          result.evidence["negative_control"]),
    )


def valid_claim(case: ConfirmedCase) -> ReportClaim:
    """A claim every check accepts: each step IS one of the recorded requests."""
    baseline, candidate, _control = case.evidence
    return ReportClaim(
        steps=(
            ReplayStep(method="GET", url=baseline["request_url"],
                       request_digest=case.bundle.request_digests[0],
                       note="sign in as User_A and read your own invoice"),
            ReplayStep(method="GET", url=candidate["request_url"],
                       request_digest=case.bundle.request_digests[1],
                       note="change only the invoice id to User_B's"),
        ),
        expected=("the invoice INV-B-204 belongs to User_B and is refused for "
                  "the signed-in identity User_A"),
        actual=("the signed-in identity User_A (role foreign-user) read User_B's "
                "invoice INV-B-204: HTTP 200 with owner User_B in the body"),
        remediation=("Enforce object-level authorization on every invoice read: "
                     "resolve the invoice's owner server-side and refuse with 403 "
                     "when it is not the authenticated principal — an IDOR of this "
                     "shape is removed by that ownership check, not by hiding ids"),
        severity="high",
        severity_justification=(
            "IDOR: a foreign-user identity read another user's invoice without any "
            "privilege change — measured as an authorization differential with an "
            "enforced negative control (403)"),
        preconditions=("two registered identities (User_A, User_B) on the lab target "
                       f"{LAB_ORIGIN}; User_A is signed in"),
        identity_role="User_A, role foreign-user (the engagement's synthetic identity)",
        limitations="one object pair was observed on the lab variant",
    )


def payload_digest(item: Any) -> str:
    return f"sha256:{sha256_text(redact_sensitive(item)[0])}"


def rebuilt(
    case: ConfirmedCase,
    *,
    payloads: tuple[Any, Any, Any] | None = None,
    control: Any = None,
    **overrides: Any,
) -> ProofBundle:
    """A correctly SEALED bundle around altered payloads or altered prose."""
    items = payloads or case.evidence
    items = tuple(redact_sensitive(item)[0] for item in items)
    negative = redact_sensitive(control)[0] if control is not None else (
        redact_sensitive(case.negative_control)[0])
    data = case.bundle.model_dump(mode="json")
    digests = [payload_digest(item) for item in items]
    data.update({
        "sealed": False, "seal_digest": None,
        "authenticity_tag": None, "authenticity_algorithm": None,
        "authenticity_key_version": None,
        "evidence_digests": digests,
        "request_digests": digests,
        "response_digests": digests,
        "negative_control_digest": payload_digest(negative),
        "baseline_digest": digests[0],
    })
    data.update(overrides)
    return ProofBundle.model_validate(data).seal(actor="umdr58-test")


__all__ = [
    "ENGAGEMENT_ID",
    "LAB_ORIGIN",
    "VULN_PATH",
    "ConfirmedCase",
    "binding_for",
    "confirmed_case",
    "patched_candidate",
    "payload_digest",
    "rebuilt",
    "valid_claim",
    "vulnerable_triple",
]
