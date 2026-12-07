"""UM-DR-59 — deterministic family validators (the candidate → confirmation supply).

Eight priority families get ONE canonical validator each. Every validator here is
a PURE function of the three recorded observation dictionaries (baseline,
candidate, negative control): no clock, no network, no randomness, no module
state. The ReplayVerifier therefore re-derives the identical outcome from the
sealed observations, and a confirmation never depends on private validator state.

Evidence contract
-----------------
A validator reads only what the recorded observation carries:

* ``status_code`` and the (already redacted) ``response_body``;
* the RESPONSE headers the target echoed (``X-User``, ``X-Actor-Tenant`` …);
* ``structured_fields`` — the request facts the executor recorded next to the
  response: the vault-bound principal (``_principal_alias`` +
  ``_principal_vault_bound``), the submitted value (``payload``) and its
  parameter name (``_submitted_parameter``), the state model the experiment
  declared BEFORE probing (``_invariant_contract``), and the structure of a
  presented bearer token (``_bearer_token_structure`` — algorithm, signature
  presence and fingerprints; never the token).

Nothing is inferred from the hypothesis text, the URL shape or an expected
verdict. A condition that the observation cannot establish is reported as
INCONCLUSIVE with its name — never assumed.

Vocabulary (honest by construction)
-----------------------------------
CONFIRMED
    the family's full evidence contract held on the recorded triple (quality
    OBSERVED_DIFFERENTIAL). CausalGuard still adjudicates alone.
REFUTED
    the target was OBSERVED enforcing the property — a clean result, recorded
    as such with ``refutation_path``.
INCONCLUSIVE
    the contract could not be completed: fail-closed, never a promotion
    candidate. ``discriminating_signal`` names the first unmet condition.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

# Circular-import order guard: this module imports the validator protocol types
# from production/validators.py, so it can only be imported AFTER those names
# exist (see the UM-DR-59 seam at the end of that module's registry block).
from webpent.production.validators import (
    EvidenceQuality,
    ValidationOutcome,
    ValidationResult,
    ValidatorError,
    marker_reflected,
)

MODULE_VERSION = "deterministic-family-validators/1.0.0"

DETERMINISTIC_FAMILY_KEYS: tuple[str, ...] = (
    "OBJECT_AUTHORIZATION",
    "FUNCTION_AUTHORIZATION",
    "TENANT_ISOLATION",
    "PROPERTY_AUTHORIZATION",
    "STATE_INVARIANT",
    "SQLI_DIFFERENTIAL",
    "XSS_EXECUTION",
    "JWT_VALIDATION_FLOW",
)

# Families whose experiment binds TWO distinct principals through the vault.
PRINCIPAL_BOUND_FAMILIES: frozenset[str] = frozenset({
    "OBJECT_AUTHORIZATION",
    "FUNCTION_AUTHORIZATION",
    "TENANT_ISOLATION",
    "PROPERTY_AUTHORIZATION",
    "STATE_INVARIANT",
})

_ROLES: tuple[str, ...] = ("baseline", "candidate", "negative_control")

_OWNER_KEYS = ("owner", "owner_id", "resource_owner")
_ID_KEYS = ("id", "resource_id", "resourceId")
_TENANT_KEYS = ("tenant", "tenant_id", "resource_tenant", "organization", "org_id")
_EXECUTOR_KEYS = ("created_by", "performed_by", "executed_by", "actor", "requested_by")
_COUNT_KEYS = ("count", "total", "result_count")
_ITEM_KEYS = ("items", "results", "data", "records")

# A value that carries SQL structure, not merely a quote character.
_INJECTION_SHAPE = re.compile(
    r"(?:['\"]\s*(?:or|and)\b"
    r"|\bunion\b\s+(?:all\s+)?select\b"
    r"|\b(?:or|and)\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+"
    r"|['\"]\s*(?:--|#|;)"
    r"|;\s*(?:drop|delete|insert|update|select)\b"
    r"|\bsleep\s*\("
    r"|\bbenchmark\s*\("
    r"|\bwaitfor\s+delay\b)",
    re.IGNORECASE,
)
# Database error phrases — specific enough that a generic error page does not match.
_SQL_ERROR_PATTERN = re.compile(
    r"(?:sql\s*syntax|sql\s*error|unterminated|quoted string|unclosed quotation"
    r"|sqlstate|you have an error in your sql|ora-\d{4,}|odbc|\bpdo\b)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Observation readers — recorded evidence only
# ---------------------------------------------------------------------------
def _require(name: str, evidence: dict[str, Any] | None) -> dict[str, Any]:
    if not evidence or not isinstance(evidence, dict):
        raise ValidatorError(f"Missing required evidence: {name}")
    return evidence


def _status(observation: dict[str, Any]) -> int:
    value = observation.get("status_code", observation.get("status", 0))
    if value is None:
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _json_body(observation: dict[str, Any]) -> dict[str, Any]:
    try:
        parsed = json.loads(str(observation.get("response_body", "")))
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _structured(observation: dict[str, Any]) -> dict[str, Any]:
    value = observation.get("structured_fields")
    return dict(value) if isinstance(value, dict) else {}


def _header(observation: dict[str, Any], name: str) -> str | None:
    headers = observation.get("headers")
    if not isinstance(headers, dict):
        return None
    for key, value in headers.items():
        if str(key).lower() == name.lower() and value is not None:
            return str(value)
    return None


def _path(observation: dict[str, Any]) -> str:
    return urlsplit(str(observation.get("request_url", ""))).path or "/"


def _path_prefix(path: str) -> str:
    segments = [segment for segment in path.strip("/").split("/") if segment]
    return "/" + "/".join(segments[:-1])


def _first_present(body: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = body.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value):
            return str(value)
    return None


def _served_state(body: dict[str, Any], field: str) -> str | None:
    value = body.get(field)
    return None if value is None else str(value)


def _principal(observation: dict[str, Any]) -> tuple[str | None, bool]:
    """``(alias, vault_bound)``: the alias the executor bound, or the target echo."""
    structured = _structured(observation)
    alias = structured.get("_principal_alias")
    if isinstance(alias, str) and alias:
        return alias, structured.get("_principal_vault_bound") is True
    echo = _header(observation, "X-User")
    return (echo, False) if echo else (None, False)


def _is_bound_principal(observation: dict[str, Any], alias: str | None) -> bool:
    """The observation's principal is ``alias`` AND was bound through the vault.

    A target echo (``X-User``) is advisory evidence of what was served; it is
    never accepted as proof of which principal a paired request carried.
    """
    if not alias:
        return False
    observed, bound = _principal(observation)
    return bound and observed == alias


def _resource_id(observation: dict[str, Any]) -> str | None:
    served = _first_present(_json_body(observation), _ID_KEYS)
    if served:
        return served
    return _path(observation).rstrip("/").rpartition("/")[2] or None


def _payload(observation: dict[str, Any]) -> str | None:
    structured = _structured(observation)
    value = structured.get("payload", observation.get("payload"))
    if isinstance(value, (dict, list)) or value is None:
        return None
    return str(value)


def _granted(status: int) -> bool:
    return 200 <= status < 300


def _refused(status: int) -> bool:
    return status >= 400


def _boundary(status: int) -> bool:
    return status in (400, 401, 403, 404)


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _build(
    family: str,
    outcome: ValidationOutcome,
    signal: str,
    triple: tuple[dict[str, Any], dict[str, Any], dict[str, Any]],
    facts: dict[str, Any],
    *,
    refutation_path: str | None = None,
) -> ValidationResult:
    quality = (
        EvidenceQuality.OBSERVED_DIFFERENTIAL
        if outcome is not ValidationOutcome.INCONCLUSIVE
        else EvidenceQuality.HEURISTIC_SIGNAL
    )
    baseline, candidate, control = triple
    return ValidationResult(
        family, outcome, quality, signal, baseline, candidate, control,
        refutation_path=refutation_path, details=dict(facts),
    )


def _facts(triple: tuple[dict[str, Any], dict[str, Any], dict[str, Any]]) -> dict[str, Any]:
    baseline, candidate, control = triple
    return {
        "baseline_status": _status(baseline),
        "candidate_status": _status(candidate),
        "negative_control_status": _status(control),
    }


# ---------------------------------------------------------------------------
# 1. Object authorization (IDOR / BOLA)
# ---------------------------------------------------------------------------
def validate_object_authorization(*, baseline: dict[str, Any], candidate: dict[str, Any],
                                  negative_control: dict[str, Any]) -> ValidationResult:
    """A foreign principal is served a resource that belongs to an identified owner.

    Required, all recorded: two DISTINCT vault-bound principals; the owner's own
    read granted (the resource exists); the owner identified in the served
    representation; the same resource and the same operation for both reads; an
    independent control (the foreign principal, a different object of the same
    resource class, refused). A URL difference alone never confirms.
    """
    family = "OBJECT_AUTHORIZATION"
    triple = (
        _require("baseline", baseline),
        _require("candidate", candidate),
        _require("negative_control", negative_control),
    )
    b, c, nc = triple
    facts = _facts(triple)
    b_status, c_status, nc_status = (facts[key] for key in (
        "baseline_status", "candidate_status", "negative_control_status"))

    def _inconclusive(signal: str, **extra: Any) -> ValidationResult:
        return _build(family, ValidationOutcome.INCONCLUSIVE, signal, triple, {**facts, **extra})

    c_alias, c_bound = _principal(c)
    b_alias, b_bound = _principal(b)
    if not c_alias:
        return _inconclusive("principal_binding_absent_fail_closed")
    if not c_bound:
        return _inconclusive("principal_not_vault_bound_fail_closed")
    if not b_alias:
        return _inconclusive("baseline_principal_not_recorded")
    if not b_bound:
        return _inconclusive("baseline_principal_not_vault_bound_fail_closed")
    if c_alias == b_alias:
        return _inconclusive("self_access_not_cross_principal", candidate_principal=c_alias)
    if not _granted(b_status):
        return _inconclusive("baseline_owner_access_not_granted")
    owner = _first_present(_json_body(c), _OWNER_KEYS) or _first_present(_json_body(b), _OWNER_KEYS)
    if not owner:
        return _inconclusive("owner_not_identified_in_served_representation")
    if b_alias != owner:
        return _inconclusive(
            "baseline_principal_not_resource_owner", baseline_principal=b_alias, owner=owner)
    resource_id = _resource_id(c)
    control_id = _resource_id(nc)
    if not resource_id or resource_id != _resource_id(b):
        return _inconclusive("resource_identity_mismatch", candidate_resource=resource_id,
                             baseline_resource=_resource_id(b))
    if _path(b) != _path(c):
        return _inconclusive("operation_shape_mismatch", baseline_path=_path(b),
                             candidate_path=_path(c))
    independent = (
        _is_bound_principal(nc, c_alias)
        and _path_prefix(_path(nc)) == _path_prefix(_path(c))
        and bool(control_id) and control_id != resource_id
        and _boundary(nc_status)
    )
    if not independent:
        return _inconclusive("negative_control_not_independent", control_resource=control_id)
    if _granted(c_status):
        return _build(
            family, ValidationOutcome.CONFIRMED,
            f"foreign principal {c_alias} was served resource {resource_id} owned by {owner} "
            f"(owner {b_alias} baseline granted {b_status}; independent control refused "
            f"{nc_status})",
            triple, {**facts, "candidate_principal": c_alias, "owner": owner,
                     "resource_id": resource_id, "control_resource": control_id},
        )
    if _boundary(c_status):
        return _build(
            family, ValidationOutcome.REFUTED,
            f"foreign principal {c_alias} was refused ({c_status}) on resource {resource_id} "
            f"owned by {owner}",
            triple, {**facts, "candidate_principal": c_alias, "owner": owner,
                     "resource_id": resource_id},
            refutation_path="object_authorization_enforced",
        )
    return _inconclusive("candidate_access_result_indeterminate")


# ---------------------------------------------------------------------------
# 2. Function authorization (BFLA)
# ---------------------------------------------------------------------------
def validate_function_authorization(*, baseline: dict[str, Any], candidate: dict[str, Any],
                                    negative_control: dict[str, Any]) -> ValidationResult:
    """A non-privileged principal executed a function reserved for a privileged role.

    Required, all recorded: two DISTINCT vault-bound principals; the privileged
    principal's call granted; the SAME function for both calls; the served
    representation names the executing principal on both sides (so a replayed or
    cached privileged response cannot pass for the foreign principal's action);
    an independent control on which the foreign principal is refused.
    """
    family = "FUNCTION_AUTHORIZATION"
    triple = (
        _require("baseline", baseline),
        _require("candidate", candidate),
        _require("negative_control", negative_control),
    )
    b, c, nc = triple
    facts = _facts(triple)
    b_status, c_status, nc_status = (facts[key] for key in (
        "baseline_status", "candidate_status", "negative_control_status"))

    def _inconclusive(signal: str, **extra: Any) -> ValidationResult:
        return _build(family, ValidationOutcome.INCONCLUSIVE, signal, triple, {**facts, **extra})

    c_alias, c_bound = _principal(c)
    b_alias, b_bound = _principal(b)
    if not c_alias or not b_alias:
        return _inconclusive("principal_binding_absent_fail_closed")
    if not c_bound or not b_bound:
        return _inconclusive("principal_not_vault_bound_fail_closed")
    if c_alias == b_alias:
        return _inconclusive("same_principal_no_role_differential", candidate_principal=c_alias)
    if not _granted(b_status):
        return _inconclusive("privileged_baseline_not_granted")
    if _path(b) != _path(c):
        return _inconclusive("operation_shape_mismatch", baseline_path=_path(b),
                             candidate_path=_path(c))
    if _first_present(_json_body(b), _EXECUTOR_KEYS) != b_alias:
        return _inconclusive("baseline_executor_identity_not_proven")
    if not (_is_bound_principal(nc, c_alias) and _path(nc) != _path(c)
            and nc_status in (401, 403)):
        return _inconclusive("negative_control_not_enforced", control_path=_path(nc))
    function = _path(c)
    if _granted(c_status):
        if _first_present(_json_body(c), _EXECUTOR_KEYS) != c_alias:
            return _inconclusive("candidate_executor_identity_not_proven")
        return _build(
            family, ValidationOutcome.CONFIRMED,
            f"principal {c_alias} executed the privileged function {function} (executor echo "
            f"recorded; privileged baseline {b_alias} granted {b_status}; enforced control "
            f"refused {nc_status})",
            triple, {**facts, "candidate_principal": c_alias, "baseline_principal": b_alias,
                     "function": function, "control_path": _path(nc)},
        )
    if _boundary(c_status):
        return _build(
            family, ValidationOutcome.REFUTED,
            f"principal {c_alias} was refused ({c_status}) on the privileged function {function}",
            triple, {**facts, "candidate_principal": c_alias, "function": function},
            refutation_path="function_authorization_enforced",
        )
    return _inconclusive("candidate_access_result_indeterminate")


# ---------------------------------------------------------------------------
# 3. Tenant isolation
# ---------------------------------------------------------------------------
def validate_tenant_isolation(*, baseline: dict[str, Any], candidate: dict[str, Any],
                              negative_control: dict[str, Any]) -> ValidationResult:
    """A tenant member is served another tenant's data.

    Required, all recorded: a vault-bound principal whose acting tenant the
    target echoed; a served representation that names its tenant; the foreign
    tenant served to the actor; the actor's OWN tenant served on the baseline;
    a boundary control (unknown tenant refused) for the same actor.
    """
    family = "TENANT_ISOLATION"
    triple = (
        _require("baseline", baseline),
        _require("candidate", candidate),
        _require("negative_control", negative_control),
    )
    b, c, nc = triple
    facts = _facts(triple)
    b_status, c_status, nc_status = (facts[key] for key in (
        "baseline_status", "candidate_status", "negative_control_status"))

    def _inconclusive(signal: str, **extra: Any) -> ValidationResult:
        return _build(family, ValidationOutcome.INCONCLUSIVE, signal, triple, {**facts, **extra})

    c_alias, c_bound = _principal(c)
    if not c_alias:
        return _inconclusive("principal_binding_absent_fail_closed")
    if not c_bound:
        return _inconclusive("principal_not_vault_bound_fail_closed")
    actor_tenant = _header(c, "X-Actor-Tenant")
    if not actor_tenant:
        return _inconclusive("actor_tenant_not_observed")
    served_tenant = _first_present(_json_body(c), _TENANT_KEYS)
    if not _granted(c_status):
        if _boundary(c_status):
            return _build(
                family, ValidationOutcome.REFUTED,
                f"principal {c_alias} (tenant {actor_tenant}) was refused ({c_status}) on the "
                f"resources of tenant {served_tenant or 'another tenant'}",
                triple, {**facts, "candidate_principal": c_alias, "actor_tenant": actor_tenant,
                         "served_tenant": served_tenant},
                refutation_path="tenant_isolation_enforced",
            )
        return _inconclusive("candidate_access_result_indeterminate")
    if not served_tenant:
        return _inconclusive("served_tenant_not_observed")
    if served_tenant == actor_tenant:
        return _inconclusive("own_tenant_served", actor_tenant=actor_tenant)
    baseline_tenant = _header(b, "X-Actor-Tenant")
    if not (
        _is_bound_principal(b, c_alias)
        and _granted(b_status)
        and baseline_tenant == actor_tenant
        and _first_present(_json_body(b), _TENANT_KEYS) == actor_tenant
    ):
        return _inconclusive("own_tenant_baseline_not_granted")
    if not (_is_bound_principal(nc, c_alias) and _boundary(nc_status)):
        return _inconclusive("control_boundary_required")
    return _build(
        family, ValidationOutcome.CONFIRMED,
        f"principal {c_alias} of tenant {actor_tenant} was served the resources of tenant "
        f"{served_tenant} (own-tenant baseline granted {b_status}; boundary control refused "
        f"{nc_status})",
        triple, {**facts, "candidate_principal": c_alias, "actor_tenant": actor_tenant,
                 "served_tenant": served_tenant},
    )


# ---------------------------------------------------------------------------
# 4. Property authorization (mass assignment)
# ---------------------------------------------------------------------------
def validate_property_authorization(*, baseline: dict[str, Any], candidate: dict[str, Any],
                                    negative_control: dict[str, Any]) -> ValidationResult:
    """A protected property was bound from the request body — proven by the diff.

    Required, all recorded: the SAME vault-bound principal on all three requests
    (a self-service update); the submitted value and its parameter name recorded
    on the candidate; the baseline served a DIFFERENT value (so an acceptance is
    observable); the candidate served the submitted value; the enforced twin
    (another route of the same function) ignored it.
    """
    family = "PROPERTY_AUTHORIZATION"
    triple = (
        _require("baseline", baseline),
        _require("candidate", candidate),
        _require("negative_control", negative_control),
    )
    b, c, nc = triple
    facts = _facts(triple)
    b_status, c_status, nc_status = (facts[key] for key in (
        "baseline_status", "candidate_status", "negative_control_status"))

    def _inconclusive(signal: str, **extra: Any) -> ValidationResult:
        return _build(family, ValidationOutcome.INCONCLUSIVE, signal, triple, {**facts, **extra})

    def _refuted(signal: str, **extra: Any) -> ValidationResult:
        return _build(family, ValidationOutcome.REFUTED, signal, triple, {**facts, **extra},
                      refutation_path="protected_property_rejected")

    c_alias, c_bound = _principal(c)
    if not c_alias:
        return _inconclusive("principal_binding_absent_fail_closed")
    if not c_bound:
        return _inconclusive("principal_not_vault_bound_fail_closed")
    if not _is_bound_principal(b, c_alias):
        return _inconclusive("baseline_principal_not_the_same_principal")
    if _path(b) != _path(c):
        return _inconclusive("operation_shape_mismatch", baseline_path=_path(b),
                             candidate_path=_path(c))
    property_name = str(_structured(c).get("_submitted_parameter") or "")
    submitted = _payload(c)
    if not property_name or submitted is None:
        return _inconclusive("submitted_value_not_recorded")
    candidate_value = _json_body(c).get(property_name)
    if not _granted(c_status):
        # a refusal refutes only against a legal update of the SAME principal on
        # the SAME route: otherwise the request itself may be what was refused
        if not (_is_bound_principal(b, c_alias) and _granted(b_status)
                and _path(b) == _path(c)):
            return _inconclusive("baseline_update_not_granted")
        return _refuted(
            f"the update carrying {property_name}={submitted!r} was refused ({c_status})",
            property_name=property_name, submitted_value=submitted,
        )
    if candidate_value is None:
        return _inconclusive("served_property_not_observed", property_name=property_name)
    if str(candidate_value) != submitted:
        return _refuted(
            f"protected property {property_name} kept its served value {candidate_value!r} "
            f"although {submitted!r} was submitted",
            property_name=property_name, submitted_value=submitted,
            served_value=str(candidate_value),
        )
    baseline_value = _json_body(b).get(property_name)
    if not _granted(b_status):
        return _inconclusive("baseline_update_not_granted")
    if baseline_value is not None and str(baseline_value) == submitted:
        return _inconclusive("baseline_already_carries_submitted_value",
                             property_name=property_name, submitted_value=submitted)
    control_value = _json_body(nc).get(property_name)
    if not (_is_bound_principal(nc, c_alias) and _granted(nc_status)
            and _path(nc) != _path(c)):
        return _inconclusive("enforced_twin_not_granted", control_path=_path(nc))
    if control_value is None:
        return _inconclusive("enforced_twin_property_not_served", property_name=property_name)
    if str(control_value) == submitted:
        return _inconclusive("negative_control_reproduced_acceptance",
                             property_name=property_name, submitted_value=submitted)
    return _build(
        family, ValidationOutcome.CONFIRMED,
        f"protected property {property_name} accepted the submitted value {submitted!r} "
        f"(baseline served {baseline_value!r}; enforced twin served {control_value!r})",
        triple, {**facts, "candidate_principal": c_alias, "property_name": property_name,
                 "submitted_value": submitted, "baseline_value": str(baseline_value),
                 "control_value": str(control_value), "control_path": _path(nc)},
    )


# ---------------------------------------------------------------------------
# 5. Business-logic state invariants
# ---------------------------------------------------------------------------
def validate_state_invariant(*, baseline: dict[str, Any], candidate: dict[str, Any],
                             negative_control: dict[str, Any]) -> ValidationResult:
    """A state invariant the experiment declared BEFORE probing was violated.

    ``structured_fields._invariant_contract`` carries the declared model:
    ``{"transition": {...}}`` (a forbidden pre-state was moved to the
    post-state; the legal pre-state granted on the baseline; the already-terminal
    state refused on the control) or ``{"numeric": {"field", "minimum"}}`` (a
    served value below the declared minimum; the boundary value refused on the
    control). Without a declared contract nothing is confirmed.
    """
    family = "STATE_INVARIANT"
    triple = (
        _require("baseline", baseline),
        _require("candidate", candidate),
        _require("negative_control", negative_control),
    )
    c = triple[1]
    contract = _structured(c).get("_invariant_contract")
    if not isinstance(contract, dict) or not contract:
        return _build(family, ValidationOutcome.INCONCLUSIVE,
                      "invariant_contract_not_declared", triple, _facts(triple))
    if isinstance(contract.get("transition"), dict):
        return _validate_transition(triple, contract["transition"])
    if isinstance(contract.get("numeric"), dict):
        return _validate_numeric(triple, contract["numeric"])
    return _build(family, ValidationOutcome.INCONCLUSIVE,
                  "invariant_contract_shape_unsupported", triple, _facts(triple))


def _validate_transition(
    triple: tuple[dict[str, Any], dict[str, Any], dict[str, Any]],
    spec: dict[str, Any],
) -> ValidationResult:
    family = "STATE_INVARIANT"
    b, c, nc = triple
    facts = _facts(triple)
    b_status, c_status, nc_status = (facts[key] for key in (
        "baseline_status", "candidate_status", "negative_control_status"))
    state_field = str(spec.get("state_field", "state"))
    pre_field = str(spec.get("pre_state_field", "previous_state"))
    post_state = str(spec.get("post_state") or "")
    forbidden = [str(value) for value in spec.get("forbidden_pre_states", ()) or ()]
    allowed = [str(value) for value in spec.get("allowed_pre_states", ()) or ()]
    c_body = _json_body(c)
    candidate_pre = _served_state(c_body, pre_field)

    def _inconclusive(signal: str, **extra: Any) -> ValidationResult:
        return _build(family, ValidationOutcome.INCONCLUSIVE, signal, triple,
                      {**facts, "contract": "transition", **extra})

    if _granted(c_status):
        if not post_state or not forbidden:
            return _inconclusive("transition_contract_incomplete")
        if str(c_body.get(state_field)) != post_state or candidate_pre not in forbidden:
            return _inconclusive("candidate_transition_not_observed",
                                 candidate_pre_state=candidate_pre)
        candidate_id = _resource_id(c)
        control_pre = _served_state(_json_body(nc), pre_field)
        c_alias = _principal(c)[0]
        if not (
            _is_bound_principal(nc, c_alias)
            and _refused(nc_status)
            and control_pre in forbidden
            and _resource_id(nc) != candidate_id
        ):
            return _inconclusive("paired_control_not_refused", control_pre_state=control_pre)
        baseline_pre = _served_state(_json_body(b), pre_field)
        if not (_is_bound_principal(b, c_alias) and _granted(b_status)
                and baseline_pre in allowed):
            return _inconclusive("legal_baseline_transition_not_granted",
                                 baseline_pre_state=baseline_pre)
        return _build(
            family, ValidationOutcome.CONFIRMED,
            f"resource {candidate_id} was moved from {candidate_pre} to {post_state} although the "
            f"declared state model forbids that pre-state (legal baseline {baseline_pre} granted "
            f"{b_status}; the already-terminal control was refused {nc_status})",
            triple, {**facts, "contract": "transition", "resource_id": candidate_id,
                     "candidate_pre_state": candidate_pre, "post_state": post_state},
        )
    if _refused(c_status) and (candidate_pre is None or candidate_pre in forbidden):
        return _build(
            family, ValidationOutcome.REFUTED,
            f"the transition to {post_state} from pre-state {candidate_pre} was refused "
            f"({c_status})",
            triple, {**facts, "contract": "transition", "candidate_pre_state": candidate_pre},
            refutation_path="state_transition_enforced",
        )
    return _inconclusive("candidate_transition_not_observed", candidate_pre_state=candidate_pre)


def _validate_numeric(
    triple: tuple[dict[str, Any], dict[str, Any], dict[str, Any]],
    spec: dict[str, Any],
) -> ValidationResult:
    family = "STATE_INVARIANT"
    b, c, nc = triple
    facts = _facts(triple)
    b_status, c_status, nc_status = (facts[key] for key in (
        "baseline_status", "candidate_status", "negative_control_status"))
    field = str(spec.get("field") or "")
    minimum = spec.get("minimum")
    if not field or isinstance(minimum, bool) or not isinstance(minimum, (int, float)):
        return _build(family, ValidationOutcome.INCONCLUSIVE, "numeric_contract_incomplete",
                      triple, {**facts, "contract": "numeric"})

    def _inconclusive(signal: str, **extra: Any) -> ValidationResult:
        return _build(family, ValidationOutcome.INCONCLUSIVE, signal, triple,
                      {**facts, "contract": "numeric", **extra})

    candidate_value = _json_body(c).get(field)
    if _granted(c_status):
        if isinstance(candidate_value, bool) or not isinstance(candidate_value, (int, float)):
            return _inconclusive("numeric_field_not_served", field=field)
        if candidate_value >= minimum:
            return _build(
                family, ValidationOutcome.REFUTED,
                f"served {field}={candidate_value} respects the declared minimum {minimum}",
                triple, {**facts, "contract": "numeric", "field": field,
                         "served_value": candidate_value},
                refutation_path="numeric_invariant_held",
            )
        c_alias = _principal(c)[0]
        if not (_is_bound_principal(nc, c_alias) and _refused(nc_status)
                and _path(nc) == _path(c)):
            return _inconclusive("paired_control_not_refused")
        if not (_is_bound_principal(b, c_alias) and _granted(b_status)):
            return _inconclusive("legal_baseline_not_granted")
        return _build(
            family, ValidationOutcome.CONFIRMED,
            f"served {field}={candidate_value}, below the declared minimum {minimum} (legal "
            f"baseline granted {b_status}; the boundary control was refused {nc_status})",
            triple, {**facts, "contract": "numeric", "field": field,
                     "served_value": candidate_value, "minimum": minimum},
        )
    if _refused(c_status):
        return _build(
            family, ValidationOutcome.REFUTED,
            f"the request producing an out-of-range {field} was refused ({c_status})",
            triple, {**facts, "contract": "numeric", "field": field},
            refutation_path="numeric_invariant_enforced",
        )
    return _inconclusive("candidate_access_result_indeterminate")


# ---------------------------------------------------------------------------
# 6. SQL injection (query + body) — error and boolean differentials
# ---------------------------------------------------------------------------
def _sql_error(observation: dict[str, Any]) -> bool:
    return bool(_SQL_ERROR_PATTERN.search(str(observation.get("response_body", ""))))


def _result_count(observation: dict[str, Any]) -> int | None:
    body = _json_body(observation)
    for key in _COUNT_KEYS:
        value = body.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    for key in _ITEM_KEYS:
        value = body.get(key)
        if isinstance(value, list):
            return len(value)
    return None


def validate_sqli_differential(*, baseline: dict[str, Any], candidate: dict[str, Any],
                               negative_control: dict[str, Any]) -> ValidationResult:
    """An injection-shaped value changed the query's observable result.

    Two deterministic differentials are accepted: a database error response
    isolated to the candidate (an injection-shaped value produced it; the
    baseline and the same-value control did not), or a result set that changed
    for the candidate only (the baseline and the control location — carrying the
    same value — returned the same size). An EMPTY candidate result set is not
    discriminating — a filter and an always-false predicate look alike — and
    stays INCONCLUSIVE. Time-based signals are not accepted here (not
    deterministic from one observation).
    """
    family = "SQLI_DIFFERENTIAL"
    triple = (
        _require("baseline", baseline),
        _require("candidate", candidate),
        _require("negative_control", negative_control),
    )
    b, c, nc = triple
    facts = _facts(triple)
    b_status, c_status, nc_status = (facts[key] for key in (
        "baseline_status", "candidate_status", "negative_control_status"))

    def _inconclusive(signal: str, **extra: Any) -> ValidationResult:
        return _build(family, ValidationOutcome.INCONCLUSIVE, signal, triple, {**facts, **extra})

    payload = _payload(c)
    if not payload or not _INJECTION_SHAPE.search(payload):
        return _inconclusive("payload_not_injection_shaped")
    candidate_error = _sql_error(c)
    if _refused(c_status) and c_status < 500:
        return _inconclusive("candidate_request_refused", http_status=c_status)
    if c_status >= 500:
        if not candidate_error:
            return _inconclusive("generic_error_not_sql_specific")
        if _sql_error(b) or _sql_error(nc) or nc_status >= 500:
            return _inconclusive("error_not_isolated_to_candidate")
        return _build(
            family, ValidationOutcome.CONFIRMED,
            f"an injection-shaped value produced a database error response ({c_status}) that "
            f"the baseline ({b_status}) and the same-value control ({nc_status}) did not",
            triple, {**facts, "differential": "sql_error"},
        )
    counts = (_result_count(b), _result_count(c), _result_count(nc))
    if any(count is None for count in counts):
        return _inconclusive("result_set_size_not_observed")
    baseline_count = int(counts[0] or 0)
    candidate_count = int(counts[1] or 0)
    control_count = int(counts[2] or 0)
    result_counts = {"baseline": baseline_count, "candidate": candidate_count,
                     "negative_control": control_count}
    if baseline_count != control_count:
        # The same value moved the control location too: the change is not
        # attributable to the candidate's query position.
        return _inconclusive("control_location_not_inert", result_counts=result_counts)
    if candidate_count == baseline_count:
        return _build(
            family, ValidationOutcome.REFUTED,
            f"the injection-shaped value left the result set at {candidate_count} rows "
            f"(baseline {baseline_count}, control {control_count}) — no result-set differential",
            triple, {**facts, "differential": "none", "result_counts": result_counts},
            refutation_path="no_result_set_differential",
        )
    if candidate_count == 0:
        # A filter and an always-false predicate both return nothing.
        return _inconclusive("empty_set_not_discriminating", result_counts=result_counts)
    return _build(
        family, ValidationOutcome.CONFIRMED,
        f"an injection-shaped value changed the result set from {baseline_count} to "
        f"{candidate_count} rows while the same value in a control location left it at "
        f"{control_count}",
        triple, {**facts, "differential": "boolean_result_set",
                 "result_counts": result_counts},
    )


# ---------------------------------------------------------------------------
# 7. Cross-site scripting — execution evidence only
# ---------------------------------------------------------------------------
def validate_xss_execution(*, baseline: dict[str, Any], candidate: dict[str, Any],
                           negative_control: dict[str, Any]) -> ValidationResult:
    """Script execution in a browser — reflection alone NEVER confirms.

    Required, all recorded: the payload reflected unencoded in the candidate;
    the control did not reproduce the reflection; and a browser execution
    record ``structured_fields._xss_execution_evidence`` naming the marker of
    THIS payload. Without that record the outcome is INCONCLUSIVE, however
    suggestive the reflection.
    """
    family = "XSS_EXECUTION"
    triple = (
        _require("baseline", baseline),
        _require("candidate", candidate),
        _require("negative_control", negative_control),
    )
    b, c, nc = triple
    facts = _facts(triple)

    def _inconclusive(signal: str, **extra: Any) -> ValidationResult:
        return _build(family, ValidationOutcome.INCONCLUSIVE, signal, triple, {**facts, **extra})

    payload = _payload(c)
    if not payload:
        return _inconclusive("payload_not_recorded")
    if not marker_reflected(payload, c):
        return _build(
            family, ValidationOutcome.REFUTED,
            "the payload was not reflected unencoded in the candidate response",
            triple, facts, refutation_path="payload_not_reflected",
        )
    if marker_reflected(payload, nc) or marker_reflected(payload, b):
        return _inconclusive("reflection_not_isolated_to_candidate")
    evidence = _structured(c).get("_xss_execution_evidence")
    if not isinstance(evidence, dict):
        return _inconclusive("browser_execution_evidence_absent")
    marker = evidence.get("marker")
    if (
        evidence.get("executed") is not True
        or not isinstance(marker, str)
        or not marker
        or marker not in payload
    ):
        return _inconclusive("browser_evidence_marker_mismatch")
    return _build(
        family, ValidationOutcome.CONFIRMED,
        f"browser execution of the injected script was recorded for marker {marker!r} "
        f"(source {evidence.get('source')})",
        triple, {**facts, "marker": marker, "execution_source": evidence.get("source")},
    )


# ---------------------------------------------------------------------------
# 8. Token validation flow (JWT)
# ---------------------------------------------------------------------------
def bearer_token_structure(token: str) -> dict[str, Any] | None:
    """The non-secret structure of a bearer JWT: algorithm, signature presence,
    claim fingerprints. ``None`` when the value is not a decodable JWT (opaque)."""
    parts = str(token).split(".")
    if len(parts) != 3:
        return None

    def _decode(segment: str) -> Any:
        padded = segment + "=" * (-len(segment) % 4)
        return json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))

    try:
        header = _decode(parts[0])
        claims = _decode(parts[1])
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return None
    algorithm = str(header.get("alg") or "").lower()
    subject = claims.get("sub")
    return {
        "format": "jwt",
        "alg": algorithm,
        "signature_present": bool(parts[2]) and algorithm != "none",
        "asserted_identity_fingerprint": (
            _fingerprint(str(subject)) if subject is not None else None
        ),
        "token_fingerprint": _fingerprint(str(token)),
    }


def validate_jwt_validation_flow(*, baseline: dict[str, Any], candidate: dict[str, Any],
                                 negative_control: dict[str, Any]) -> ValidationResult:
    """A structurally unsigned token was accepted where a signed invalid one was refused.

    Required, all recorded: the candidate presented a bearer JWT without a
    signature (``alg=none`` or an empty signature segment); a correctly signed
    baseline token was accepted; a signed but invalid (expired) control token
    was refused; and, when the target echoes the served identity, that identity
    is the one the forged token asserted. A token whose signature is merely
    WRONG cannot be told from a valid one by structure — INCONCLUSIVE, honestly.
    """
    family = "JWT_VALIDATION_FLOW"
    triple = (
        _require("baseline", baseline),
        _require("candidate", candidate),
        _require("negative_control", negative_control),
    )
    b, c, nc = triple
    facts = _facts(triple)
    b_status, c_status, nc_status = (facts[key] for key in (
        "baseline_status", "candidate_status", "negative_control_status"))

    def _inconclusive(signal: str, **extra: Any) -> ValidationResult:
        return _build(family, ValidationOutcome.INCONCLUSIVE, signal, triple, {**facts, **extra})

    candidate_structure = _structured(c).get("_bearer_token_structure")
    if not isinstance(candidate_structure, dict):
        return _inconclusive("candidate_token_structure_not_recorded")
    unsigned = (
        candidate_structure.get("signature_present") is False
        or str(candidate_structure.get("alg")) == "none"
    )
    if not unsigned:
        return _inconclusive("candidate_token_not_structurally_forged")
    if not _granted(c_status):
        if c_status in (401, 403):
            return _build(
                family, ValidationOutcome.REFUTED,
                f"the unsigned token was refused ({c_status})",
                triple, {**facts, "candidate_alg": candidate_structure.get("alg")},
                refutation_path="token_validation_enforced",
            )
        return _inconclusive("candidate_access_result_indeterminate")
    baseline_structure = _structured(b).get("_bearer_token_structure")
    if not (_granted(b_status) and isinstance(baseline_structure, dict)
            and baseline_structure.get("signature_present") is True):
        return _inconclusive("baseline_valid_token_not_accepted")
    control_structure = _structured(nc).get("_bearer_token_structure")
    if not (nc_status in (401, 403) and isinstance(control_structure, dict)
            and control_structure.get("signature_present") is True):
        return _inconclusive("signed_invalid_control_not_refused")
    served_identity = _header(c, "X-User")
    asserted = candidate_structure.get("asserted_identity_fingerprint")
    if (
        served_identity
        and isinstance(asserted, str)
        and _fingerprint(served_identity) != asserted
    ):
        return _inconclusive("forged_identity_not_served")
    return _build(
        family, ValidationOutcome.CONFIRMED,
        f"an unsigned token (alg={candidate_structure.get('alg')}) was accepted at "
        f"{_path(c)} and served an authenticated identity (the signed baseline was accepted "
        f"{b_status}; the signed invalid control was refused {nc_status})",
        triple, {**facts, "candidate_alg": candidate_structure.get("alg"),
                 "forged_identity_echoed": bool(served_identity)},
    )


_FAMILY_VALIDATORS: dict[str, Callable[..., ValidationResult]] = {
    "OBJECT_AUTHORIZATION": validate_object_authorization,
    "FUNCTION_AUTHORIZATION": validate_function_authorization,
    "TENANT_ISOLATION": validate_tenant_isolation,
    "PROPERTY_AUTHORIZATION": validate_property_authorization,
    "STATE_INVARIANT": validate_state_invariant,
    "SQLI_DIFFERENTIAL": validate_sqli_differential,
    "XSS_EXECUTION": validate_xss_execution,
    "JWT_VALIDATION_FLOW": validate_jwt_validation_flow,
}

_BOUNDARY_BY_FAMILY: dict[str, str] = {
    "OBJECT_AUTHORIZATION": "object_owner",
    "FUNCTION_AUTHORIZATION": "privileged_function",
    "TENANT_ISOLATION": "tenant_membership",
    "PROPERTY_AUTHORIZATION": "protected_property",
    "STATE_INVARIANT": "declared_state_model",
    "SQLI_DIFFERENTIAL": "query_integrity",
    "XSS_EXECUTION": "output_encoding",
    "JWT_VALIDATION_FLOW": "token_signature",
}


def _validator_input(raw: dict[str, Any]) -> dict[str, Any]:
    """The exact validator view of one recorded raw observation (replay-identical)."""
    structured = dict(raw.get("structured_fields") or {}) if isinstance(raw, dict) else {}
    return {
        "status_code": raw.get("status_code", 0),
        "response_body": str(raw.get("response_body", ""))[:2000],
        "headers": dict(raw.get("headers") or {}),
        "structured_fields": structured,
        "request_url": raw.get("request_url", ""),
        "response_time_ms": raw.get("response_time_ms"),
        "payload": structured.get("payload", raw.get("payload")),
        "sql_payload": raw.get("sql_payload") or structured.get("sql_payload"),
        "reflection_payload": raw.get("reflection_payload") or structured.get("reflection_payload"),
    }


def family_identity_proof(vuln_class: str, *, hypothesis: dict[str, Any],
                          raw_triple: dict[str, Any]) -> dict[str, Any]:
    """The identity binding of one deterministic-family decision.

    Derived from the RECORDED observations with the family's own pure contract:
    ``identity_bound`` is True only when that contract CONFIRMED on this exact
    triple, and ``causal_difference`` is then its recorded discriminating
    signal. ``resource_owner`` is read from a served representation only —
    never from the hypothesis. Never raises for mapping inputs.
    """
    family = str(vuln_class).upper()
    recorded: list[dict[str, Any]] = []
    for role in _ROLES:
        observation = raw_triple.get(role)
        recorded.append(observation if isinstance(observation, dict) else {})
    inputs = [_validator_input(raw) for raw in recorded]
    result: ValidationResult | None = None
    validator = _FAMILY_VALIDATORS.get(family)
    if validator is not None:
        try:
            result = validator(baseline=inputs[0], candidate=inputs[1],
                               negative_control=inputs[2])
        except ValidatorError:
            result = None
    baseline, candidate, control = inputs
    candidate_alias, _ = _principal(candidate)
    baseline_alias, _ = _principal(baseline)
    served_identity = _header(candidate, "X-User")
    owner = _first_present(_json_body(candidate), _OWNER_KEYS) or _first_present(
        _json_body(baseline), _OWNER_KEYS)
    bound = result is not None and result.outcome is ValidationOutcome.CONFIRMED
    signal = result.discriminating_signal if result is not None else "validator_not_run"
    return {
        "actor_id": candidate_alias or served_identity or "unauthenticated",
        "baseline_actor_id": baseline_alias or _header(baseline, "X-User") or "unauthenticated",
        "resource_id": _resource_id(candidate) or _resource_id(baseline),
        "resource_owner": owner,
        "authorization_context": _BOUNDARY_BY_FAMILY.get(family, family.lower()),
        "expected_owner": owner,
        "baseline_access_result": baseline.get("status_code"),
        "candidate_access_result": candidate.get("status_code"),
        "negative_control_result": control.get("status_code"),
        "causal_difference": signal if bound else None,
        "identity_bound": bound,
        "identity_bound_reason": (
            f"{family.lower()}_differential_proven" if bound
            else f"identity_binding_failed: {signal}"
        ),
        "identity_proof_module": MODULE_VERSION,
        "hypothesis_id": hypothesis.get("id"),
    }


__all__ = [
    "DETERMINISTIC_FAMILY_KEYS",
    "MODULE_VERSION",
    "PRINCIPAL_BOUND_FAMILIES",
    "bearer_token_structure",
    "family_identity_proof",
    "validate_function_authorization",
    "validate_jwt_validation_flow",
    "validate_object_authorization",
    "validate_property_authorization",
    "validate_sqli_differential",
    "validate_state_invariant",
    "validate_tenant_isolation",
    "validate_xss_execution",
]
