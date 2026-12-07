#!/usr/bin/env python3
"""UM-DR-59 WP-5 — the seeded engineering verification on the frozen seed lab.

The path measured here is the production path, end to end:

    candidate supply (build_seed_hypotheses, optionally discovery-gated)
      -> one real AVI decision per hypothesis (authorized HTTP execution, the
         family's deterministic validator, the CausalGuard adjudication, the
         sealed ProofBundle, the ReplayVerifier pass, the promotion gates)
      -> the UM-DR-58 report proof gate on every PROMOTED decision
         (verify_replay_evidence -> build_trusted_report).

The driver decides nothing. It records what production code measured:
validator outcomes, CausalGuard verdicts, promotion decisions and their
failed gates, the replay results and the report gate's own refusals or
readiness. The ground truth is the frozen seed manifest's, read before any
result exists; the strict recall counts every non-promotion on the
vulnerable twin as a miss.

Secrets: the lab's fixture passwords are public fixture values and are
never printed; the bearer tokens live only in the process vault and never
reach a record; the audit key is a test-only public value; the
report-signing seed is ephemeral, never published and never recorded.
"""
# ruff: noqa: E402
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import platform
import secrets
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from benchmarks.umdr59_seed_lab.umdr59_seed_target import (  # type: ignore[import-untyped]
    ALL_DEFECTS,
    LAB_FROZEN_AT,
    LAB_VERSION,
    USERS,
    build_seed_hypotheses,
    start_seed_server,
    stop_seed_server,
)
from webpent.models.evidence import sha256_text
from webpent.models.findings import Finding
from webpent.production.autonomous_validation_v1 import AutonomousValidationIntelligence
from webpent.production.confirmation_adapter import adjudicate_with_causal_guard
from webpent.production.context_authority import ContextAuthority, PrincipalRole
from webpent.production.deterministic_family_validators import MODULE_VERSION
from webpent.production.production_spine import (
    ProductionSpineConfig,
    resolve_production_spine,
)
from webpent.reporting.proof_trust import ReplayStep, ReportClaim, build_trusted_report
from webpent.shared.proof_oracles import (
    CausalDecision,
    CausalObservation,
    CausalOracleResult,
    OracleFamily,
)
from webpent.shared.verifier import verify_replay_evidence

ROLES = ("baseline", "candidate", "negative_control")
#: test-only public values (the same convention as the UM-DR-58 gate tests)
AUDIT_KEY = "test-only-umdr59-seed-campaign-audit-key-0123456789abcdef"
PAYLOAD_KEY = "test-only-celery-payload-key-not-for-production-use"
EPHEMERAL_KEY_ID = "umdr59-ephemeral-unpublished"
#: the frozen typed oracle set has no member for the new families: the report
#: gate's typed family is the NEAREST one; the real family travels in
#: ``vulnerability_class`` (disclosed in the window register)
TYPED_FAMILY: dict[str, OracleFamily] = {
    "OBJECT_AUTHORIZATION": OracleFamily.IDOR,
    "FUNCTION_AUTHORIZATION": OracleFamily.IDOR,
    "TENANT_ISOLATION": OracleFamily.IDOR,
    "PROPERTY_AUTHORIZATION": OracleFamily.IDOR,
    "STATE_INVARIANT": OracleFamily.IDOR,
    "SQLI_DIFFERENTIAL": OracleFamily.CSV_SQLI,
    "JWT_VALIDATION_FLOW": OracleFamily.JWT_KEY_CONFUSION,
    "XSS_EXECUTION": OracleFamily.STORED_XSS,
}
#: the driver's fixed severity policy (a label, not a measurement); each
#: justification names the measured statuses of the recorded triple
SEVERITY_POLICY: dict[str, str] = {
    "OBJECT_AUTHORIZATION": "high",
    "FUNCTION_AUTHORIZATION": "high",
    "TENANT_ISOLATION": "high",
    "PROPERTY_AUTHORIZATION": "high",
    "STATE_INVARIANT": "medium",
    "SQLI_DIFFERENTIAL": "high",
    "JWT_VALIDATION_FLOW": "high",
}
EXPECTED_INVARIANT: dict[str, str] = {
    "OBJECT_AUTHORIZATION": "a resource is readable only by its owner",
    "FUNCTION_AUTHORIZATION": "a function is executable only by the role it requires",
    "TENANT_ISOLATION": "a tenant's resources are readable only by that tenant's members",
    "PROPERTY_AUTHORIZATION": "a protected property is assignable only by an authorized mechanism",
    "STATE_INVARIANT": "every state transition holds the declared business invariant",
    "SQLI_DIFFERENTIAL": "input is treated as data and never changes the query logic",
    "JWT_VALIDATION_FLOW": "a token is accepted only when its signature verifies",
}


@dataclass
class CampaignRun:
    """One AVI campaign on one fresh lab twin plus what it recorded."""

    base_url: str
    campaign: dict[str, Any]
    captured: dict[str, dict[str, Any]]
    avi: Any
    hypotheses: list[dict[str, Any]]
    principals: list[dict[str, str]]
    engagement_id: str

    def __iter__(self):  # the debug seam: campaign, captured, avi
        yield self.campaign
        yield self.captured
        yield self.avi


def _login(base: str, username: str, password: str) -> str:
    """Sign one fixture principal in; the password is never printed or stored."""
    request = Request(
        f"{base}/api/auth/login",
        data=json.dumps({"username": username, "password": password}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=8.0) as response:  # noqa: S310 - loopback lab
        payload = json.loads(response.read().decode("utf-8"))
    token = payload.get("token")
    if not isinstance(token, str) or not token:
        raise RuntimeError(f"login failed for fixture principal {username!r}")
    return token


def principal_bindings(hypotheses: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """The distinct (alias, role) pairs the request specs name, in a fixed order."""
    pairs = {
        (str(spec["principal_alias"]), str(spec["principal_role"]))
        for hypothesis in hypotheses
        for spec in (hypothesis.get("requests") or {}).values()
        if isinstance(spec, dict) and spec.get("principal_alias")
    }
    return sorted(pairs)


def bind_principals(
    base: str, *, engagement_id: str, target_fingerprint: str,
    hypotheses: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Seal every named principal's bearer token under its v2 vault key (M4)."""
    authority = ContextAuthority(
        engagement_id=engagement_id, target_fingerprint=target_fingerprint)
    bound: list[dict[str, str]] = []
    for alias, role in principal_bindings(hypotheses):
        token = _login(base, alias, USERS[alias]["password"])
        authority.seal_principal_credentials(
            principal_alias=alias, role=PrincipalRole(role).value,
            password=f"bearer:{token}")
        bound.append({"principal_alias": alias, "role": role})
    return bound


def _run_campaign(
    base: str, defective: Any, label: str,
    discovered_templates: Any = None,
) -> CampaignRun:
    """Run every supplied hypothesis through one real AVI decision."""
    os.environ.setdefault("WEBPENT_AUDIT_SECRET_KEY", AUDIT_KEY)
    os.environ.setdefault("CELERY_PAYLOAD_KEY", PAYLOAD_KEY)
    hypotheses = build_seed_hypotheses(
        defective=frozenset(defective), discovered_templates=discovered_templates)
    if not hypotheses:
        raise ValueError("no hypotheses supplied to the seeded campaign")
    port = urlsplit(base).port
    engagement_id = f"umdr59-seed-{label}-{port}"
    principals = bind_principals(
        base, engagement_id=engagement_id, target_fingerprint=sha256_text(base)[:16],
        hypotheses=hypotheses)
    orchestrator, _trace = resolve_production_spine(ProductionSpineConfig(
        engagement_id=engagement_id, target_url=base, entrypoint="direct_invoke"))
    avi = AutonomousValidationIntelligence(orchestrator)
    captured: dict[str, dict[str, Any]] = {}
    current: dict[str, str] = {}
    execute = avi._execute_real_triple
    verify = avi.replay_verifier.verify

    def executing(
        *, target_url: str, hypothesis: dict[str, Any], vuln_class: str,
    ) -> dict[str, Any]:
        raw = execute(target_url=target_url, hypothesis=hypothesis, vuln_class=vuln_class)
        current["id"] = str(hypothesis.get("id"))
        captured[current["id"]] = {
            "executed": {role: copy.deepcopy(raw.get(role)) for role in ROLES}}
        return raw

    def verifying(**kwargs: Any) -> dict[str, Any]:
        # the triple AS ADJUDICATED (after the validator signal stamp)
        captured[current["id"]]["adjudicated"] = {
            role: copy.deepcopy(kwargs.get(f"{role}_raw") or {}) for role in ROLES}
        return verify(**kwargs)

    avi._execute_real_triple = executing  # type: ignore[method-assign]
    avi.replay_verifier.verify = verifying  # type: ignore[method-assign]
    campaign = avi.run_campaign(
        target_url=base, hypotheses=hypotheses, max_decisions=len(hypotheses))
    return CampaignRun(base_url=base, campaign=campaign, captured=captured, avi=avi,
                       hypotheses=hypotheses, principals=principals,
                       engagement_id=engagement_id)


def _decision_traces(campaign: dict[str, Any]) -> list[list[dict[str, Any]]]:
    """Group the trace records per decision (Stage 1 opens every decision)."""
    groups: list[list[dict[str, Any]]] = []
    for record in campaign.get("trace_records") or []:
        if not isinstance(record, dict):
            continue
        if record.get("stage") == "research_loop_step" or not groups:
            groups.append([])
        groups[-1].append(record)
    return groups


def _proof(group: list[dict[str, Any]], stage: str) -> dict[str, Any]:
    proofs = [dict(record.get("proof") or {}) for record in group
              if record.get("stage") == stage and isinstance(record.get("proof"), dict)]
    return proofs[-1] if proofs else {}


def score_campaign(run: CampaignRun) -> dict[str, Any]:
    """Read every decision back as a scored row against the frozen ground truth."""
    truth = {str(hypothesis["id"]): hypothesis for hypothesis in run.hypotheses}
    groups = _decision_traces(run.campaign)
    rows: list[dict[str, Any]] = []
    for index, decision in enumerate(run.campaign.get("decisions") or []):
        hypothesis_id = str(decision.get("hypothesis_id"))
        hypothesis = truth.get(hypothesis_id, {})
        group = groups[index] if index < len(groups) else []
        guard = _proof(group, "causal_guard_adjudication")
        promotion = dict(decision.get("promotion") or {})
        promoted = decision.get("proof_bundle") is not None
        vulnerable = bool(hypothesis.get("ground_truth_vulnerable"))
        adjudicated = (run.captured.get(hypothesis_id) or {}).get("adjudicated") or {}
        expected = hypothesis.get("expected_outcome")
        rows.append({
            "decision": decision.get("decision"),
            "hypothesis_id": hypothesis_id,
            "vulnerability_class": decision.get("vulnerability_class"),
            "seed_case": (hypothesis.get("metadata") or {}).get("seed_case"),
            "wstg": (hypothesis.get("metadata") or {}).get("wstg_reference"),
            "ground_truth_vulnerable": vulnerable,
            "expected_outcome": expected,
            "validator_outcome": decision.get("validator_outcome"),
            "validator_matches_expected_outcome": decision.get("validator_outcome") == expected,
            "promoted": promoted,
            "promotion_decision": promotion.get("decision"),
            "promotion_reason": promotion.get("reason"),
            "gates_failed": promotion.get("gates_failed"),
            "causal_guard_verdict": guard.get("verdict"),
            "causal_guard_causal_signal": guard.get("causal_signal"),
            "causal_guard_role_signals": guard.get("role_technical_signals"),
            "causal_guard_evidence_digests": guard.get("evidence_digests"),
            "identity_bound": decision.get("identity_bound"),
            "identity_bound_reason": decision.get("identity_bound_reason"),
            "replay_verified": decision.get("replay_verified"),
            "real_http_executed": decision.get("real_http_executed"),
            "role_status": {role: (adjudicated.get(role) or {}).get("status_code")
                            for role in ROLES},
            "outcome_class": ("TP" if promoted else "FN") if vulnerable
            else ("FP" if promoted else "TN"),
        })
    counts = {name: sum(1 for row in rows if row["outcome_class"] == name)
              for name in ("TP", "FN", "FP", "TN")}
    misses = counts["TP"] + counts["FN"]
    return {
        "rows": rows,
        "counts": counts,
        "strict_promotion_recall": (counts["TP"] / misses) if misses else None,
        "validator_matches_expected_outcome": sum(
            1 for row in rows if row["validator_matches_expected_outcome"]),
        "decisions": len(rows),
    }


# -- the UM-DR-58 report proof gate -------------------------------------------
def _json(raw: dict[str, Any]) -> dict[str, Any]:
    try:
        body = json.loads(str(raw.get("response_body", "")))
    except (TypeError, ValueError):
        return {}
    return body if isinstance(body, dict) else {}


def _digest(value: Any) -> str:
    text = str(value or "")
    return text if text.startswith("sha256:") else f"sha256:{text}"


def _gate_observation(role: str, raw: dict[str, Any], finding_url: str) -> dict[str, Any]:
    """The recorded observation in the gate's shape; nothing is re-measured."""
    parsed = urlsplit(finding_url)
    shape = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    body = str(raw.get("response_body", ""))
    return {
        **raw,
        "observation_role": role,
        "body_length": len(body.encode("utf-8")),
        "target_backed": True,
        "target_fingerprint": f"sha256:{hashlib.sha256(shape.encode('utf-8')).hexdigest()}",
        "request_digest": _digest(raw.get("request_digest")),
        # the executor records a TRUNCATED body digest; the gate's typed oracle
        # needs sha256:<64 hex> — taken over the RECORDED response body itself
        "response_digest": (_digest(raw.get("body_digest"))
                            if len(str(raw.get("body_digest") or "")) == 71
                            else f"sha256:{hashlib.sha256(body.encode('utf-8')).hexdigest()}"),
        "url_shape": str(raw.get("request_url") or finding_url),
    }


def _count(body: dict[str, Any]) -> Any:
    for key in ("count", "total", "result_count"):
        if isinstance(body.get(key), int):
            return body[key]
    items = body.get("items")
    return len(items) if isinstance(items, list) else None


def _facts(triple: tuple[dict[str, Any], ...], hypothesis: dict[str, Any],
           binding: dict[str, Any]) -> dict[str, Any]:
    candidate_url = str(triple[1].get("request_url") or hypothesis.get("path"))
    specs = hypothesis.get("requests") or {}
    contract = (hypothesis.get("metadata") or {}).get("invariant_contract") or {}
    candidate_body = _json(triple[1])
    baseline_spec = (specs.get("baseline") or {}).get("body") or {}
    candidate_spec = (specs.get("candidate") or {}).get("body") or {}
    served_structure = (triple[1].get("structured_fields") or {}).get(
        "_bearer_token_structure") or {}
    return {
        "method": str(triple[1].get("request_method") or "GET").upper(),
        "url": candidate_url,
        "path": urlsplit(candidate_url).path,
        "control_path": urlsplit(str(triple[2].get("request_url") or "")).path,
        "b": triple[0].get("status_code"), "c": triple[1].get("status_code"),
        "nc": triple[2].get("status_code"),
        "actor": binding.get("actor_id") or "no bound principal",
        "owner": binding.get("resource_owner") or "the resource owner",
        "resource": binding.get("resource_id") or urlsplit(candidate_url).path,
        "candidate": candidate_body, "baseline": _json(triple[0]),
        "control": _json(triple[2]),
        "parameter": hypothesis.get("parameter"),
        "submitted": candidate_spec.get(hypothesis.get("parameter")),
        # the request fields the candidate changed against the baseline request
        "changed": {key: value for key, value in candidate_spec.items()
                    if baseline_spec.get(key) != value},
        "baseline_spec": baseline_spec,
        "contract": contract,
        "token_alg": served_structure.get("alg"),
    }


def _claim_text(family: str, facts: dict[str, Any]) -> dict[str, str]:
    """The claim, written from measured values only (one contract per family)."""
    common = {
        "severity": SEVERITY_POLICY[family],
        "preconditions": (
            f"the isolated seed lab engagement ({facts['b']}, {facts['c']} and "
            f"{facts['nc']} are the recorded statuses of the three requests)"),
        "limitations": (
            "one seeded case on one isolated lab twin; no field performance is "
            "claimed in this window (the published card belongs to UM-DR-64A)"),
        "severity_justification": (
            f"{family.lower()} adjudicated by CausalGuard on the recorded requests "
            f"(baseline {facts['b']}, candidate {facts['c']}, negative control "
            f"{facts['nc']}); the severity label is the driver's fixed family policy"),
    }
    actor, owner, resource = facts["actor"], facts["owner"], facts["resource"]
    if family == "OBJECT_AUTHORIZATION":
        return {**common,
                "expected": f"the resource {resource} is readable only by its owner "
                            f"{owner} and is refused for the signed-in identity {actor}",
                "actual": f"the signed-in identity {actor} read the resource {resource} "
                          f"owned by {owner}: HTTP {facts['c']}, while the owner's own "
                          f"read returned {facts['b']} and the boundary control {facts['nc']}",
                "remediation": "Enforce object-level authorization on every read of this "
                               "resource: resolve the owner server-side from the "
                               "authenticated principal and refuse with 403 when the "
                               "principal is not the owner (the missing object "
                               "authorization check is the root cause)"}
    if family == "FUNCTION_AUTHORIZATION":
        return {**common,
                "expected": f"the function {facts['method']} {facts['path']} is restricted "
                            f"to the role it requires and is refused for {actor}",
                "actual": f"the signed-in identity {actor} executed the function "
                          f"{facts['method']} {facts['path']}: HTTP {facts['c']}, while the "
                          f"same function behind its enforced boundary returned {facts['nc']}",
                "remediation": "Enforce function-level authorization on the route: check "
                               "the authenticated principal's role against the role the "
                               "function requires on every call and refuse with 403 (the "
                               "missing role and permission check is the root cause)"}
    if family == "TENANT_ISOLATION":
        return {**common,
                "expected": "a tenant's resources are readable only by that tenant's "
                            "members; another tenant's resource is refused",
                "actual": f"the signed-in identity {actor} read the resource {resource} "
                          f"of another tenant: HTTP {facts['c']}, while the nonexistent-"
                          f"tenant boundary control returned {facts['nc']}",
                "remediation": "Scope every tenant-backed query to the authenticated "
                               "principal's tenant, derived server-side and never from the "
                               "request path alone, and refuse cross-tenant access with "
                               "403 or 404 (the missing tenant isolation check is the "
                               "root cause)"}
    if family == "PROPERTY_AUTHORIZATION":
        parameter, submitted = facts["parameter"], facts["submitted"]
        return {**common,
                "expected": f"the property {parameter} is assignable only through an "
                            "authorized mechanism and is ignored when a client submits it",
                "actual": f"the signed-in identity {actor} submitted {parameter}="
                          f"{submitted!r} in a legal update of its own resource "
                          f"({facts['method']} {facts['path']}) and the served "
                          f"representation carries it: HTTP {facts['c']}; the same update "
                          f"on the enforced twin {facts['control_path']} returned "
                          f"{facts['nc']} without it",
                "remediation": f"Define an allowlist of client-writable properties for "
                               f"this route and reject or strip every property outside it "
                               f"({parameter} included): the missing field allowlist (mass "
                               f"assignment) is the root cause"}
    if family == "STATE_INVARIANT":
        contract = facts["contract"]
        if "transition" in contract:
            rule = contract["transition"]
            pre = facts["candidate"].get(rule.get("pre_state_field"))
            post = facts["candidate"].get(rule.get("state_field"))
            return {**common,
                    "expected": f"the state field {rule.get('state_field')!r} may move to "
                                f"{rule.get('post_state')} only from "
                                f"{rule.get('allowed_pre_states')}",
                    "actual": f"the signed-in identity {actor} moved the resource "
                              f"{resource} from state {pre} to {post} through "
                              f"{facts['method']} {facts['path']}: HTTP {facts['c']}; the "
                              f"paired control was refused ({facts['nc']})",
                    "remediation": "Validate the business-logic invariant server-side on "
                                   "every transition and refuse a change whose recorded "
                                   "pre-state is outside the allowed set (409): the "
                                   "missing state transition validation is the root cause"}
        rule = contract.get("numeric", {})
        # the submitted value is read from the recorded REQUEST specs: every field
        # the candidate request changed against the baseline request is named
        submitted = "; ".join(
            f"{key}={value!r} (the baseline request's {key} was "
            f"{facts['baseline_spec'].get(key)!r})"
            for key, value in sorted(facts["changed"].items())) or "no changed field"
        return {**common,
                "expected": f"the field {rule.get('field')!r} never falls below "
                            f"{rule.get('minimum')}",
                "actual": f"the signed-in identity {actor} submitted {submitted} and "
                          f"the served representation carries "
                          f"{rule.get('field')}={facts['candidate'].get(rule.get('field'))} "
                          f"({facts['method']} {facts['path']}): HTTP {facts['c']}; the "
                          f"paired boundary value was refused ({facts['nc']})",
                "remediation": "Validate the numeric invariant server-side: reject any "
                               "request whose computed quantity or total leaves the "
                               "declared range (422); the missing quantity validation is "
                               "the root cause"}
    if family == "SQLI_DIFFERENTIAL":
        parameter = facts["parameter"]
        return {**common,
                "expected": f"the parameter {parameter} is treated as data: a boolean "
                            "tautology in it returns the same result set as a legal value",
                "actual": f"a tautology-shaped value in {parameter} changed the result set "
                          f"of {facts['method']} {facts['path']} (HTTP {facts['c']}: "
                          f"{_count(facts['baseline'])} -> {_count(facts['candidate'])} "
                          f"results), while the same value in an inert location left it "
                          f"unchanged ({facts['nc']})",
                "remediation": "Use prepared, parameterized (bound) statements for every "
                               "value that reaches the query and never concatenate input "
                               "into SQL: the string-built query is the root cause of the "
                               "sql injection"}
    if family == "JWT_VALIDATION_FLOW":
        # the identity the target SERVED, under whichever field the body names it
        served = next((facts["candidate"][key] for key in ("user", "username", "sub")
                       if facts["candidate"].get(key) is not None), None)
        served_text = (f"serving identity {served!r}" if served is not None else
                       "serving a body that names no identity field the driver reads")
        return {**common,
                "expected": "a token whose signature is not verified is refused with 401, "
                            "exactly like an expired token",
                "actual": f"a structurally forged token (algorithm {facts['token_alg']}, "
                          f"no signature) was accepted by {facts['method']} {facts['path']}: "
                          f"HTTP {facts['c']} {served_text}; the expired, "
                          f"correctly-signed control token was refused ({facts['nc']})",
                "remediation": "Verify the JWT signature with the server's key on every "
                               "request and reject unsigned or unexpected algorithms "
                               "(alg none) with 401: the missing signature verification is "
                               "the root cause"}
    raise KeyError(f"no report claim contract is defined for family {family!r}")


def _identity_context(decision: dict[str, Any]) -> dict[str, Any]:
    """The identity context the promotion adjudicated under (read from its record)."""
    binding = dict(decision.get("identity_binding_result") or {})
    foreign = {"identity_id": binding.get("actor_id"), "role": "foreign-user",
               "auth_state": "authenticated"}
    return {
        "actor_id": binding.get("actor_id"),
        "resource_owner": binding.get("resource_owner"),
        "baseline_identity": {"identity_id": binding.get("baseline_actor_id"),
                              "role": "owner", "auth_state": "authenticated"},
        "candidate_identity": dict(foreign),
        "negative_control_identity": dict(foreign),
    }


#: the frozen Finding routing classes (read from the model, never guessed)
_VULN_CLASS = Finding.model_fields["vuln_class"].annotation
_VULN_CLASS_VALUES = frozenset(str(member.value) for member in _VULN_CLASS)


def _gate_one(run: CampaignRun, decision: dict[str, Any], environment: dict[str, str],
              out_dir: Path | None) -> dict[str, Any]:
    hypothesis_id = str(decision.get("hypothesis_id"))
    family = str(decision.get("vulnerability_class"))
    hypothesis = next((item for item in run.hypotheses
                       if str(item.get("id")) == hypothesis_id), {})
    raw = (run.captured.get(hypothesis_id) or {}).get("adjudicated") or {}
    url = str((raw.get("candidate") or {}).get("request_url") or hypothesis.get("path"))
    triple = tuple(_gate_observation(role, raw.get(role) or {}, url) for role in ROLES)
    identity = _identity_context(decision)
    adjudication = adjudicate_with_causal_guard(
        *triple, vulnerability_class=family, identity_context=identity,
        extra_context={"resource_owner": identity.get("resource_owner")
                       or identity.get("expected_owner")})
    result: dict[str, Any] = {
        "hypothesis_id": hypothesis_id, "vulnerability_class": family,
        "typed_oracle_family": TYPED_FAMILY[family].value,
        "guard_verdict": adjudication.guard_result.verdict.value,
        "guard_causal_signal": adjudication.guard_result.causal_signal,
    }
    if not adjudication.confirmed:
        return {**result, "verifier_passed": False, "verifier_reason": "causal_guard_"
                + adjudication.guard_result.verdict.value.lower()}
    result.update({"verifier_passed": True})
    control = adjudication.role_signals.get("negative_control", {}).get("signal")
    causal = CausalOracleResult(
        family=TYPED_FAMILY[family], decision=CausalDecision.CONFIRMED,
        baseline=CausalObservation(
            observation_ref=f"umdr59:{hypothesis_id}:baseline", role="baseline",
            semantic_fingerprint=str(triple[0]["response_digest"]),
            request_digest=str(triple[0]["request_digest"]),
            response_digest=str(triple[0]["response_digest"]),
            signals={"status": triple[0].get("status_code")}, target_backed=True,
            evidence_origin="target_runtime"),
        candidate=CausalObservation(
            observation_ref=f"umdr59:{hypothesis_id}:candidate", role="candidate",
            semantic_fingerprint=str(triple[1]["response_digest"]),
            request_digest=str(triple[1]["request_digest"]),
            response_digest=str(triple[1]["response_digest"]),
            signals={"status": triple[1].get("status_code")}, target_backed=True,
            evidence_origin="target_runtime"),
        negative_control=CausalObservation(
            observation_ref=f"umdr59:{hypothesis_id}:negative_control",
            role="negative_control",
            semantic_fingerprint=str(triple[2]["response_digest"]),
            request_digest=str(triple[2]["request_digest"]),
            response_digest=str(triple[2]["response_digest"]),
            signals={"status": triple[2].get("status_code")}, target_backed=True,
            evidence_origin="target_runtime"),
        expected_invariant=EXPECTED_INVARIANT[family],
        violated_invariant=EXPECTED_INVARIANT[family],
        invariant_analysis={"negative_control_invariant_holds": control is True,
                            "authorization_differential": bool(
                                adjudication.guard_result.authorization_differential)},
        reason=adjudication.guard_result.causal_signal or "CausalGuard confirmed",
    )
    name = f"{run.engagement_id}/{hypothesis_id}"
    severity = SEVERITY_POLICY[family]
    finding = Finding(
        id=uuid.uuid5(uuid.NAMESPACE_URL, name), thread_id=run.engagement_id, url=url,
        # the Finding's ROUTING class: the real family when the frozen VulnClass
        # set has it, else the nearest typed family's value (the real family
        # still travels in the bundle's vulnerability_class)
        vuln_class=next((candidate for candidate in (
            family.lower(), TYPED_FAMILY[family].value, "idor")
            if candidate in _VULN_CLASS_VALUES), "idor"),
        title=f"UM-DR-59 seed case {hypothesis_id}"[:120],
        severity=severity, description=f"seeded case {hypothesis_id}",
        tool_name="deterministic-family-validators", confidence_level="Pending",
        hypothesis_id=uuid.uuid5(uuid.NAMESPACE_URL, f"hyp:{name}"),
        reasoning="deterministic family validator under CausalGuard", evidence={})
    verified = verify_replay_evidence(
        finding, baseline=triple[0], candidate=triple[1], negative_control=triple[2],
        validator_id=f"deterministic-family-validator:{family.lower()}",
        validator_version=MODULE_VERSION,
        causal_basis=adjudication.guard_result.causal_signal or "CausalGuard confirmed",
        engagement_id=run.engagement_id,
        hypothesis_id=uuid.uuid5(uuid.NAMESPACE_URL, f"hyp:{name}"),
        scope_context={"target_origin": run.base_url, "scope_bound": True,
                       "declared_scope": [run.base_url]},
        identity_context=identity, require_target_backed=True, causal_result=causal,
        campaign_id=run.engagement_id, run_id=name, vulnerability_class=family,
        target_identity=url)
    result["verifier_reason"] = verified.reason
    if not verified.passed or verified.proof_bundle is None:
        return {**result, "verifier_passed": False}
    bundle = verified.proof_bundle
    text = _claim_text(family, _facts(triple, hypothesis, identity))  # type: ignore[arg-type]
    sealed_role = str(identity["candidate_identity"]["role"])
    # the EXECUTING principal as recorded on the candidate observation — never
    # the identity the target served (a forged token may be served as anyone).
    # A fixture request no vault-bound principal executed says so; it is not
    # called unauthenticated (its bearer token may well be a valid one).
    candidate_fields = (raw.get("candidate") or {}).get("structured_fields") or {}
    actor = str(candidate_fields.get("_principal_alias") or "")
    identity_role = (f"{actor}, role {sealed_role} (the principal as sealed in the "
                    f"bundle's identity context)" if actor else
                    f"no vault-bound principal, role {sealed_role} (the role as sealed "
                    f"in the bundle's identity context)")
    claim = ReportClaim(
        steps=(
            ReplayStep(method=str(triple[0].get("request_method") or "GET"),
                       url=str(triple[0].get("request_url") or ""),
                       request_digest=bundle.request_digests[0],
                       note="the recorded baseline request"),
            ReplayStep(method=str(triple[1].get("request_method") or "GET"),
                       url=str(triple[1].get("request_url") or ""),
                       request_digest=bundle.request_digests[1],
                       note="the recorded candidate request"),
        ),
        identity_role=identity_role,
        **text,
    )
    report = build_trusted_report(
        bundle, triple, negative_control=triple[2], claim=claim,
        replay_binding=dict(verified.evidence["replay_context"]), env=environment)
    markdown = report.to_markdown()
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"report_{hypothesis_id}.md").write_text(markdown, encoding="utf-8")
    return {
        **result, "readiness": report.readiness, "reasons": list(report.reasons),
        "checks": dict(report.checks), "validator_decision": report.validator_decision,
        "key_source": report.key_source, "bundle_id": bundle.bundle_id,
        "seal_digest": bundle.seal_digest, "claim": text,
        "identity_role": claim.identity_role,
        "report_markdown_sha256": f"sha256:{hashlib.sha256(markdown.encode()).hexdigest()}",
        "attestation_key_id": (report.attestation or {}).get("key_id"),
        "signing_key": "ephemeral, generated for this run, never published",
    }


def gate_reports(run: CampaignRun, *, out_dir: Path | None = None) -> list[dict[str, Any]]:
    """Run the 58 report gate on every promoted decision of one campaign."""
    from webpent.reporting.proof_trust import ReportRefusedError

    environment = dict(os.environ)
    environment["WEBPENT_REPORT_SIGNING_KEY"] = base64.b64encode(
        secrets.token_bytes(32)).decode("ascii")
    environment["WEBPENT_REPORT_SIGNING_KEY_ID"] = EPHEMERAL_KEY_ID
    results: list[dict[str, Any]] = []
    for decision in run.campaign.get("decisions") or []:
        if decision.get("proof_bundle") is None:
            continue
        try:
            results.append(_gate_one(run, decision, environment, out_dir))
        except ReportRefusedError as exc:
            results.append({"hypothesis_id": decision.get("hypothesis_id"),
                            "gate_refused": exc.reason, "detail": exc.detail})
        except (KeyError, TypeError, ValueError) as exc:
            results.append({"hypothesis_id": decision.get("hypothesis_id"),
                            "gate_error": f"{type(exc).__name__}: {exc}"[:240]})
    return results


def _record_run(run: CampaignRun, *, twin: str, mode: str, defective: Any) -> dict[str, Any]:
    scored = score_campaign(run)
    promoted = [row for row in scored["rows"] if row["promoted"]]
    anchors = [row for row in promoted
               if row["causal_guard_verdict"] == "CONFIRMED"]
    return {
        "twin": twin, "mode": mode, "defective": sorted(defective),
        "engagement_id": run.engagement_id,
        "principals_bound": run.principals,
        "hypotheses_supplied": len(run.hypotheses),
        "campaign": {key: run.campaign.get(key) for key in (
            "avi_version", "decisions_executed", "promoted_count", "rejected_count")},
        "scores": {key: scored[key] for key in (
            "counts", "strict_promotion_recall", "validator_matches_expected_outcome",
            "decisions")},
        "decisions": scored["rows"],
        "report_gate": gate_reports(run, out_dir=None),
        "causal_guard_anchor": anchors[0] if anchors else None,
    }


def gate_verdict(runs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """The window gate, read from the records (never asserted)."""
    vulnerable = [run for name, run in runs.items()
                  if run["twin"] == "vulnerable" and run["mode"] == "ungated"]
    clean = [run for name, run in runs.items() if run["twin"] == "clean"]
    true_positives = sum(run["scores"]["counts"]["TP"] for run in vulnerable)
    false_negatives = sum(run["scores"]["counts"]["FN"] for run in vulnerable)
    promotions = sum(run["scores"]["counts"]["FP"] for run in clean)
    disagreements = [
        {"run": name, "hypothesis_id": row["hypothesis_id"],
         "expected": row["expected_outcome"], "validator": row["validator_outcome"]}
        for name, run in runs.items() for row in run["decisions"]
        if not row["validator_matches_expected_outcome"]]
    return {
        "vulnerable_true_positives": true_positives,
        "vulnerable_false_negatives": false_negatives,
        "clean_promotions": promotions,
        "validator_expectation_disagreements": disagreements,
        "passed": true_positives >= 3 and false_negatives == 0 and promotions == 0,
        "rule": ("vulnerable twin: at least 3 promoted and no non-promotion; clean "
                 "twin: zero promotions"),
    }


def _count_requests(server: Any) -> dict[str, int]:
    """Count every request the lab's own handler receives from here on."""
    received = {"requests": 0}
    inner = server.app.handle

    def counting(method: str, path: str, query: Any, headers: Any, raw_body: bytes) -> Any:
        received["requests"] += 1
        return inner(method, path, query, headers, raw_body)

    server.app.handle = counting
    return received


def run_seed_verification(out_dir: Path, *, discovery: Any = None) -> dict[str, Any]:
    """Four campaigns on fresh twins; discovery-gated runs need a discovery callable."""
    out_dir.mkdir(parents=True, exist_ok=True)
    # the head and the tree state are read BEFORE anything is written: the
    # measurement is attributed to the code that was tested, on a tree that
    # was clean when the measurement started (not dirtied by its own reports)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True,
                          text=True, check=False).stdout.strip()
    status = subprocess.run(["git", "status", "--porcelain"], cwd=REPO, capture_output=True,
                            text=True, check=False).stdout.strip()
    runs: dict[str, dict[str, Any]] = {}
    discovery_reports: dict[str, Any] = {}
    started_all = time.monotonic()
    for twin, defective in (("vulnerable", ALL_DEFECTS), ("clean", frozenset())):
        for mode in ("ungated", "discovery_gated"):
            if mode == "discovery_gated" and discovery is None:
                continue
            server, base = start_seed_server(defective)
            try:
                templates = None
                if mode == "discovery_gated":
                    templates, discovery_reports[f"{twin}_{mode}"] = discovery(
                        server, base)
                # the budget is COUNTED at the lab's own handler: every request
                # the target received while the campaign ran, the fixture
                # logins that bind the principals included
                received = _count_requests(server)
                started = time.monotonic()
                run = _run_campaign(base, defective, f"{twin}-{mode}", templates)
                elapsed = time.monotonic() - started
            finally:
                stop_seed_server(server)
            record = _record_run(run, twin=twin, mode=mode, defective=defective)
            record["budget"] = {
                "requests_received_by_lab": received["requests"],
                "principal_logins": len(run.principals),
                "decisions_executed": record["campaign"]["decisions_executed"],
                "elapsed_seconds": round(elapsed, 2)}
            # every campaign writes its reports into its own folder: the same
            # seed case is gated once per twin and mode, and no report of one
            # run may overwrite another's
            record["report_gate"] = gate_reports(run, out_dir=out_dir / f"{twin}_{mode}")
            runs[f"{twin}_{mode}"] = record
    import webpent  # noqa: PLC0415  (the package version is read, never typed)

    return {
        "schema": "webpent.umdr59.seed_campaign.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tested_head": head, "worktree_dirty_at_measurement": bool(status),
        "environment": {"python": platform.python_version(),
                        "platform": platform.platform(terse=True),
                        "webpent_version": getattr(webpent, "__version__", None)},
        "elapsed_seconds_total": round(time.monotonic() - started_all, 2),
        "lab": {"version": LAB_VERSION, "frozen_at": LAB_FROZEN_AT},
        "validators_module": MODULE_VERSION,
        "runs": runs,
        "discovery": discovery_reports,
        "gate": gate_verdict(runs),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default="deliverables/umdr59/SEED_CAMPAIGN_RECORDS")
    arguments = parser.parse_args()
    from scripts.umdr59_discovery_recall import discover

    record = run_seed_verification(REPO / arguments.out, discovery=discover)
    target = REPO / arguments.out / "seed_campaign_records.json"
    target.write_text(json.dumps(record, indent=2, sort_keys=True, default=str),
                      encoding="utf-8")
    print(json.dumps(record["gate"], indent=2, default=str))
    for name, run in record["runs"].items():
        print(name, run["scores"]["counts"], "recall", run["scores"]["strict_promotion_recall"])
    return 0 if record["gate"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
