"""UM-DR-59 — the deterministic family validators (pure, fail-closed, registered).

Contract under test: every family confirms ONLY on its full recorded evidence
contract, reports the target's enforcement as REFUTED, and names the first
unmet condition as INCONCLUSIVE — including the look-alike shapes a weaker
check would accept (a URL difference, a self-access, a cached privileged
response, a reflection without execution, an empty result set).
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from benchmarks.umdr59_seed_lab import umdr59_seed_target as lab
from webpent.production import experiment_fabric
from webpent.production import validators as canonical
from webpent.production.deterministic_family_validators import (
    DETERMINISTIC_FAMILY_KEYS,
    MODULE_VERSION,
    PRINCIPAL_BOUND_FAMILIES,
    bearer_token_structure,
    family_identity_proof,
    validate_function_authorization,
    validate_jwt_validation_flow,
    validate_object_authorization,
    validate_property_authorization,
    validate_sqli_differential,
    validate_state_invariant,
    validate_tenant_isolation,
    validate_xss_execution,
)
from webpent.production.validators import (
    EvidenceQuality,
    ValidationOutcome,
    ValidationResult,
    ValidatorError,
    run_validator,
)
from webpent.reporting import proof_trust

ROOT = Path(__file__).resolve().parents[1]
MODULE_VERSION_EXPECTED = "deterministic-family-validators/1.0.0"


# -- fixture builders ---------------------------------------------------------
def obs(status: int = 200, body: dict | None = None, *, alias: str | None = None,
        bound: bool = True, url: str = "http://seed/api/orders/o-1",
        headers: dict | None = None, structured: dict | None = None) -> dict:
    fields = dict(structured or {})
    if alias is not None:
        fields["_principal_alias"] = alias
        fields["_principal_vault_bound"] = bound
    return {
        "status_code": status,
        "response_body": json.dumps(body) if body is not None else "",
        "headers": dict(headers or {}),
        "structured_fields": fields,
        "request_url": url,
    }


def object_triple(**overrides: dict) -> dict:
    """The IDOR shape: the owner reads, a foreign principal reads, a control."""
    triple = {
        "baseline": obs(200, {"id": "o-1", "owner": "alice"}, alias="alice",
                      headers={"X-User": "alice"}),
        "candidate": obs(200, {"id": "o-1", "owner": "alice", "accessed_by": "bob"},
                         alias="bob", headers={"X-User": "bob"}),
        "negative_control": obs(404, {"error": "not_found", "id": "o-404"},
                                alias="bob", url="http://seed/api/orders/o-404",
                                headers={"X-User": "bob"}),
    }
    triple.update(overrides)
    return triple


ADMIN_FUNCTION = "http://seed/api/admin/users"
ENFORCED_TWIN = "http://seed/api/v2/admin/users"


def function_triple(**overrides: dict) -> dict:
    triple = {
        "baseline": obs(200, {"created": "u1", "created_by": "admin"}, alias="admin",
                      url=ADMIN_FUNCTION, headers={"X-User": "admin"}),
        "candidate": obs(200, {"created": "u2", "created_by": "bob"}, alias="bob",
                         url=ADMIN_FUNCTION, headers={"X-User": "bob"}),
        "negative_control": obs(403, {"error": "forbidden"}, alias="bob", url=ENFORCED_TWIN,
                                headers={"X-User": "bob"}),
    }
    triple.update(overrides)
    return triple


def tenant_triple(**overrides: dict) -> dict:
    own = {"X-User": "carol", "X-Actor-Tenant": "tenant-a"}
    triple = {
        "baseline": obs(200, {"tenant": "tenant-a", "projects": ["prj-a1"]}, alias="carol",
                      url="http://seed/api/tenants/tenant-a/projects", headers=own),
        "candidate": obs(200, {"tenant": "tenant-b", "projects": ["prj-b1"]}, alias="carol",
                         url="http://seed/api/tenants/tenant-b/projects", headers=own),
        "negative_control": obs(404, {"error": "tenant_not_found"}, alias="carol",
                                url="http://seed/api/tenants/tenant-x/projects", headers=own),
    }
    triple.update(overrides)
    return triple


PROFILE_URL = "http://seed/api/profile"
TWIN_URL = "http://seed/api/v2/profile"


def property_triple(**overrides: dict) -> dict:
    alice = {"X-User": "alice"}
    triple = {
        "baseline": obs(200, {"user": "alice", "role": "user"}, alias="alice",
                      url=PROFILE_URL, headers=alice,
                      structured={"payload": "alice@example.test", "_submitted_parameter": "role"}),
        "candidate": obs(200, {"user": "alice", "role": "admin"}, alias="alice",
                         url=PROFILE_URL, headers=alice,
                         structured={"payload": "admin", "_submitted_parameter": "role"}),
        "negative_control": obs(200, {"user": "alice", "role": "user"}, alias="alice",
                                url=TWIN_URL, headers=alice,
                                structured={"payload": "admin", "_submitted_parameter": "role"}),
    }
    triple.update(overrides)
    return triple


def transition_contract() -> dict:
    return {"transition": {"state_field": "state", "pre_state_field": "previous_state",
                           "post_state": "CANCELLED", "allowed_pre_states": ["PENDING"],
                           "forbidden_pre_states": ["DELIVERED", "CANCELLED"]}}


def state_triple(**overrides: dict) -> dict:
    contract = {"_invariant_contract": transition_contract()}
    stamp = {"_principal_alias": "alice", "_principal_vault_bound": True, **contract}
    alice = {"X-User": "alice"}
    cancel = "http://seed/api/orders/{id}/cancel"
    triple = {
        "baseline": obs(200, {"id": "o-1", "state": "CANCELLED", "previous_state": "PENDING"},
                      url=cancel.replace("{id}", "o-1"), headers=alice, structured=stamp),
        "candidate": obs(200, {"id": "o-2", "state": "CANCELLED", "previous_state": "DELIVERED"},
                         url=cancel.replace("{id}", "o-2"), headers=alice, structured=stamp),
        "negative_control": obs(409, {"error": "already_cancelled", "id": "o-3",
                                      "state": "CANCELLED", "previous_state": "CANCELLED"},
                                url=cancel.replace("{id}", "o-3"), headers=alice, structured=stamp),
    }
    triple.update(overrides)
    return triple


def numeric_triple(**overrides: dict) -> dict:
    stamp = {"_principal_alias": "alice", "_principal_vault_bound": True,
             "_invariant_contract": {"numeric": {"field": "line_total", "minimum": 0}}}
    alice = {"X-User": "alice"}
    url = "http://seed/api/cart/items"
    triple = {
        "baseline": obs(200, {"line_total": 200}, url=url, headers=alice, structured=stamp),
        "candidate": obs(200, {"line_total": -500}, url=url, headers=alice,
                         structured={**stamp, "payload": "-5"}),
        "negative_control": obs(422, {"error": "invalid_quantity"}, url=url, headers=alice,
                                structured={**stamp, "payload": "-999999"}),
    }
    triple.update(overrides)
    return triple


SQL_PROBE_TAUTOLOGY = "' OR '1'='1"
SQL_PROBE_CONTRADICTION = "' AND '1'='2"
SHAPED = {"payload": SQL_PROBE_TAUTOLOGY, "_principal_alias": "alice"}


def sqli_triple(**overrides: dict) -> dict:
    auth = {"X-User": "alice"}
    probe = {"_principal_alias": "alice", "_principal_vault_bound": False}
    url = "http://seed/api/products"
    triple = {
        "baseline": obs(200, {"count": 1, "items": [{"id": "p-1"}]}, url=url, headers=auth,
                      structured={**probe, "payload": "widget"}),
        "candidate": obs(200, {"count": 4, "items": [{"id": f"p-{n}"} for n in range(1, 5)]},
                         url=url, headers=auth,
                         structured={**probe, "payload": "' OR '1'='1'-- -"}),
        "negative_control": obs(200, {"count": 1, "items": [{"id": "p-1"}]}, url=url,
                                headers=auth, structured={**probe, "payload": "widget"}),
    }
    triple.update(overrides)
    return triple


XSS_PAYLOAD = "<script>webpent_xss_probe_9c31()</script>"
XSS_MARKER = "webpent_xss_probe_9c31"


def xss_triple(**overrides: dict) -> dict:
    auth = {"X-User": "alice"}
    url = "http://seed/api/greet"
    triple = {
        "baseline": obs(200, "<h1>hello alice</h1>", url=url, headers=auth,
                      structured={"payload": "alice"}),
        "candidate": obs(200, f"<h1>hello {XSS_PAYLOAD}</h1>", url=url, headers=auth,
                         structured={"payload": XSS_PAYLOAD}),
        "negative_control": obs(200, "<h1>hello bob</h1>", url=url, headers=auth,
                                structured={"payload": "bob"}),
    }
    triple.update(overrides)
    return triple


def jwt_obs(token: str, status: int, served: str | None, url: str = "/api/auth/me") -> dict:
    headers = {"X-Auth-State": "authenticated" if served else "anonymous"}
    if served:
        headers["X-User"] = served
    return obs(status, {"user": served} if served else {"error": "unauthenticated"},
               url="http://seed" + url, headers=headers,
               structured={"_bearer_token_structure": bearer_token_structure(token)})


def jwt_triple(**overrides: dict) -> dict:
    triple = {
        "baseline": jwt_obs(lab.login_token("alice"), 200, "alice"),
        "candidate": jwt_obs(lab.forged_none_token(), 200, "admin"),
        "negative_control": jwt_obs(lab.expired_token("alice"), 401, None),
    }
    triple.update(overrides)
    return triple


def run(family: str, triple: dict) -> ValidationResult:
    return run_validator(family, **{role: triple[role] for role in
                                    ("baseline", "candidate", "negative_control")})


def outcome_of(family: str, triple: dict) -> tuple[ValidationOutcome, str]:
    result = run(family, triple)
    return result.outcome, str(result.discriminating_signal)


# -- A. registration, dispatch and purity -------------------------------------
def test_all_family_keys_are_registered_in_the_canonical_table() -> None:
    for key in DETERMINISTIC_FAMILY_KEYS:
        assert canonical.VALIDATORS[key] is not None, key
        assert key not in ("IDOR", "BOLA"), "an existing family key was reused"
    assert len(DETERMINISTIC_FAMILY_KEYS) == len(set(DETERMINISTIC_FAMILY_KEYS)) == 8


@pytest.mark.parametrize("family", DETERMINISTIC_FAMILY_KEYS)
def test_dispatch_fails_closed_on_missing_evidence(family: str) -> None:
    with pytest.raises(ValidatorError):
        run_validator(family, baseline={}, candidate={}, negative_control={})


@pytest.mark.parametrize("first_import", [
    "webpent.production.deterministic_family_validators",
    "webpent.production.validators",
    "webpent.production.experiment_fabric",
])
def test_dispatch_is_independent_of_the_import_order(first_import: str) -> None:
    code = (
        "import json, sys\n"
        f"import {first_import}\n"
        "from webpent.production.validators import run_validator\n"
        "triple = dict(baseline={'status_code': 200, 'response_body': '', 'headers': {}},\n"
        "              candidate={'status_code': 200, 'response_body': '', 'headers': {}},\n"
        "              negative_control={'status_code': 404, 'response_body': '', 'headers': {}})\n"
        "outcomes = {key: run_validator(key, **triple).outcome.value\n"
        "            for key in %r}\n"
        "print(json.dumps(outcomes))\n" % (DETERMINISTIC_FAMILY_KEYS,)
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), capture_output=True,
                          text=True, check=False,
                          env={**os.environ, "PYTHONPATH": f"{ROOT / 'src'}{os.pathsep}{ROOT}"})
    assert proc.returncode == 0, proc.stderr[-800:]
    assert json.loads(proc.stdout.strip().splitlines()[-1]) == dict.fromkeys(
        DETERMINISTIC_FAMILY_KEYS, "INCONCLUSIVE")


def test_experiment_registry_carries_every_family_experiment() -> None:
    for key in DETERMINISTIC_FAMILY_KEYS:
        entry = experiment_fabric.EXPERIMENT_REGISTRY[key]
        assert entry["vulnerability_class"] == key
        assert entry["validator"] == key
        assert entry["replay_required"] is True
        assert entry["execution_bounds"] == {"max_requests": 3}
        assert set(entry) >= {"experiment_id", "action_type", "baseline", "candidate",
                              "negative_control", "expected_observation"}


@pytest.mark.parametrize("family,triple", [
    ("OBJECT_AUTHORIZATION", object_triple()),
    ("FUNCTION_AUTHORIZATION", function_triple()),
    ("TENANT_ISOLATION", tenant_triple()),
    ("PROPERTY_AUTHORIZATION", property_triple()),
    ("STATE_INVARIANT", state_triple()),
    ("SQLI_DIFFERENTIAL", sqli_triple()),
    ("XSS_EXECUTION", xss_triple()),
    ("JWT_VALIDATION_FLOW", jwt_triple()),
])
def test_validators_are_pure_and_do_not_mutate_the_recorded_evidence(
        family: str, triple: dict) -> None:
    frozen = copy.deepcopy(triple)
    first = run(family, triple)
    second = run(family, triple)
    assert triple == frozen, "the validator mutated the recorded observation"
    assert (first.outcome, first.discriminating_signal) == (
        second.outcome, second.discriminating_signal)
    assert first.evidence_quality in (EvidenceQuality.OBSERVED_DIFFERENTIAL,
                                      EvidenceQuality.HEURISTIC_SIGNAL)
    assert first.baseline_evidence == triple["baseline"]
    assert first.candidate_evidence == triple["candidate"]
    assert first.negative_control_evidence == triple["negative_control"]


def test_principal_bound_families_are_the_five_authorization_families() -> None:
    expected = {"OBJECT_AUTHORIZATION", "FUNCTION_AUTHORIZATION", "TENANT_ISOLATION",
                "PROPERTY_AUTHORIZATION", "STATE_INVARIANT"}
    assert expected == PRINCIPAL_BOUND_FAMILIES
    assert PRINCIPAL_BOUND_FAMILIES.issubset(DETERMINISTIC_FAMILY_KEYS)
    assert MODULE_VERSION_EXPECTED == MODULE_VERSION


# -- B. object authorization (IDOR / BOLA) ------------------------------------
def test_object_authorization_confirms_the_cross_principal_read() -> None:
    result = validate_object_authorization(**object_triple())
    assert result.outcome is ValidationOutcome.CONFIRMED
    assert "foreign principal bob" in result.discriminating_signal
    assert "owned by alice" in result.discriminating_signal
    assert result.details["owner"] == "alice"
    assert result.evidence_quality is EvidenceQuality.OBSERVED_DIFFERENTIAL


def test_object_authorization_reports_enforcement_as_refuted() -> None:
    triple = object_triple(candidate=obs(403, {"error": "forbidden"}, alias="bob",
                                        headers={"X-User": "bob"}))
    outcome, signal = outcome_of("OBJECT_AUTHORIZATION", triple)
    assert outcome is ValidationOutcome.REFUTED
    assert "foreign principal bob was refused (403)" in signal
    assert run("OBJECT_AUTHORIZATION", triple).refutation_path == (
        "object_authorization_enforced")


@pytest.mark.parametrize("override,signal", [
    ({"candidate": obs(200, {"id": "o-1", "owner": "alice"}, alias="alice")},
     "self_access_not_cross_principal"),
    # no served representation names the owner on either side
    ({"baseline": obs(200, {"id": "o-1"}, alias="alice"),
      "candidate": obs(200, {"id": "o-1"}, alias="bob")},
     "owner_not_identified_in_served_representation"),
    ({"baseline": obs(403, {"error": "forbidden"}, alias="alice")},
     "baseline_owner_access_not_granted"),
    # the candidate was served ANOTHER object than the owner's baseline
    ({"candidate": obs(200, {"id": "o-9", "owner": "alice"}, alias="bob",
                         url="http://seed/api/orders/o-9")},
     "resource_identity_mismatch"),
    ({"candidate": obs(500, {"error": "server"}, alias="bob")},
     "candidate_access_result_indeterminate"),
])
def test_object_authorization_is_inconclusive_on_unproven_shapes(
        override: dict, signal: str) -> None:
    assert outcome_of("OBJECT_AUTHORIZATION", object_triple(**override)) == (
        ValidationOutcome.INCONCLUSIVE, signal)


def test_a_url_difference_alone_never_confirms_object_authorization() -> None:
    # The candidate reached a DIFFERENT operation than the owner's baseline.
    triple = object_triple(candidate=obs(200, {"id": "o-1", "owner": "alice"}, alias="bob",
                                        url="http://seed/api/orders/o-1/history"))
    assert outcome_of("OBJECT_AUTHORIZATION", triple) == (
        ValidationOutcome.INCONCLUSIVE, "operation_shape_mismatch")
    # And a third principal's read is no proof that the OWNER's own access works.
    triple = object_triple(baseline=obs(200, {"id": "o-1", "owner": "alice"}, alias="carol"))
    assert outcome_of("OBJECT_AUTHORIZATION", triple) == (
        ValidationOutcome.INCONCLUSIVE, "baseline_principal_not_resource_owner")


@pytest.mark.parametrize("override", [
    # the control must be the SAME foreign principal …
    {"negative_control": obs(404, {"id": "o-404"}, alias="carol",
                              url="http://seed/api/orders/o-404")},
])
def test_object_authorization_control_needs_the_same_foreign_principal(
        override: dict) -> None:
    assert outcome_of("OBJECT_AUTHORIZATION", object_triple(**override)) == (
        ValidationOutcome.INCONCLUSIVE, "negative_control_not_independent")


@pytest.mark.parametrize("control", [
    # … a DIFFERENT object of the same class …
    obs(200, {"id": "o-1", "owner": "alice"}, alias="bob", url="http://seed/api/orders/o-1"),
    obs(200, {"id": "o-2", "owner": "alice"}, alias="bob", url="http://seed/api/orders/o-2"),
])
def test_object_authorization_control_needs_another_refused_object(control: dict) -> None:
    assert outcome_of("OBJECT_AUTHORIZATION", object_triple(negative_control=control)) == (
        ValidationOutcome.INCONCLUSIVE, "negative_control_not_independent")


@pytest.mark.parametrize("override,signal", [
    ({"candidate": obs(200, {"id": "o-1", "owner": "alice"})},
     "principal_binding_absent_fail_closed"),
    # a caller-supplied X-User echo is advisory: never a vault binding
    ({"candidate": obs(200, {"id": "o-1", "owner": "alice"}, headers={"X-User": "bob"})},
     "principal_not_vault_bound_fail_closed"),
    ({"candidate": obs(200, {"id": "o-1", "owner": "alice"}, alias="bob", bound=False)},
     "principal_not_vault_bound_fail_closed"),
    ({"baseline": obs(200, {"id": "o-1", "owner": "alice"})},
     "baseline_principal_not_recorded"),
    ({"baseline": obs(200, {"id": "o-1", "owner": "alice"}, headers={"X-User": "alice"})},
     "baseline_principal_not_vault_bound_fail_closed"),
    ({"negative_control": obs(404, {"id": "o-404"}, alias="bob", bound=False,
                              url="http://seed/api/orders/o-404")},
     "negative_control_not_independent"),
])
def test_object_authorization_requires_vault_bound_principals(
        override: dict, signal: str) -> None:
    assert outcome_of("OBJECT_AUTHORIZATION", object_triple(**override)) == (
        ValidationOutcome.INCONCLUSIVE, signal)


# -- C. function authorization (BFLA) -----------------------------------------
def test_function_authorization_confirms_the_unprivileged_execution() -> None:
    result = validate_function_authorization(**function_triple())
    assert result.outcome is ValidationOutcome.CONFIRMED
    assert "principal bob executed the privileged function /api/admin/users" in (
        result.discriminating_signal)


def test_function_authorization_reports_enforcement_as_refuted() -> None:
    triple = function_triple(candidate=obs(403, {"error": "forbidden"}, alias="bob",
                                         url=ADMIN_FUNCTION, headers={"X-User": "bob"}))
    outcome, signal = outcome_of("FUNCTION_AUTHORIZATION", triple)
    assert outcome is ValidationOutcome.REFUTED
    assert "principal bob was refused (403)" in signal
    assert run("FUNCTION_AUTHORIZATION", triple).refutation_path == (
        "function_authorization_enforced")


@pytest.mark.parametrize("override,signal", [
    ({"candidate": obs(200, {"created": "u2", "created_by": "admin"}, alias="admin",
                         url=ADMIN_FUNCTION)}, "same_principal_no_role_differential"),
    ({"baseline": obs(403, {"error": "forbidden"}, alias="admin")},
     "privileged_baseline_not_granted"),
    # a cached / replayed privileged response must not pass for bob's action
    ({"candidate": obs(200, {"created": "u1", "created_by": "admin"}, alias="bob",
                         url=ADMIN_FUNCTION)}, "candidate_executor_identity_not_proven"),
    ({"candidate": obs(200, {"created": "u2"}, alias="bob", url=ADMIN_FUNCTION)},
     "candidate_executor_identity_not_proven"),
    ({"baseline": obs(200, {"created": "u1"}, alias="admin", url=ADMIN_FUNCTION)},
     "baseline_executor_identity_not_proven"),
    ({"negative_control": obs(200, {"created": "u3", "created_by": "bob"}, alias="bob",
                                url=ENFORCED_TWIN)}, "negative_control_not_enforced"),
    ({"negative_control": obs(403, {"error": "forbidden"}, alias="carol",
                                url=ENFORCED_TWIN)}, "negative_control_not_enforced"),
    ({"candidate": obs(200, {"created": "u2", "created_by": "bob"}, alias="bob",
                         url=ENFORCED_TWIN)}, "operation_shape_mismatch"),
])
def test_function_authorization_is_inconclusive_on_unproven_shapes(
        override: dict, signal: str) -> None:
    assert outcome_of("FUNCTION_AUTHORIZATION", function_triple(**override)) == (
        ValidationOutcome.INCONCLUSIVE, signal)


# -- D. tenant isolation -------------------------------------------------------
def test_tenant_isolation_confirms_the_cross_tenant_read() -> None:
    result = validate_tenant_isolation(**tenant_triple())
    assert result.outcome is ValidationOutcome.CONFIRMED
    assert "served the resources of tenant tenant-b" in result.discriminating_signal


def test_tenant_isolation_reports_enforcement_as_refuted() -> None:
    triple = tenant_triple(candidate=obs(403, {"error": "forbidden"}, alias="carol",
                                       url="http://seed/api/tenants/tenant-b/projects",
                                       headers={"X-User": "carol", "X-Actor-Tenant": "tenant-a"}))
    outcome, signal = outcome_of("TENANT_ISOLATION", triple)
    assert outcome is ValidationOutcome.REFUTED
    assert "principal carol (tenant tenant-a) was refused (403)" in signal
    assert run("TENANT_ISOLATION", triple).refutation_path == "tenant_isolation_enforced"


@pytest.mark.parametrize("override,signal", [
    ({"candidate": tenant_triple()["baseline"]}, "own_tenant_served"),
    ({"candidate": obs(200, {"tenant": "tenant-b"}, alias="carol",
                         url="http://seed/api/tenants/tenant-b/projects",
                         headers={"X-User": "carol"})}, "actor_tenant_not_observed"),
    ({"candidate": obs(200, {"projects": ["prj-b1"]}, alias="carol",
                         url="http://seed/api/tenants/tenant-b/projects",
                         headers={"X-User": "carol", "X-Actor-Tenant": "tenant-a"})},
     "served_tenant_not_observed"),
    ({"baseline": obs(200, {"tenant": "tenant-b", "projects": ["prj-b1"]}, alias="carol",
                      url="http://seed/api/tenants/tenant-b/projects",
                      headers={"X-User": "carol", "X-Actor-Tenant": "tenant-b"})},
     "own_tenant_baseline_not_granted"),
    # the paired baseline must carry the vault-bound stamp of the SAME principal
    ({"baseline": obs(200, {"tenant": "tenant-a", "projects": ["prj-a1"]},
                      headers={"X-User": "carol", "X-Actor-Tenant": "tenant-a"},
                      url="http://seed/api/tenants/tenant-a/projects")},
     "own_tenant_baseline_not_granted"),
    ({"negative_control": obs(200, {"tenant": "tenant-x"}, alias="carol",
                                url="http://seed/api/tenants/tenant-x/projects")},
     "control_boundary_required"),
])
def test_tenant_isolation_is_inconclusive_on_unproven_shapes(
        override: dict, signal: str) -> None:
    assert outcome_of("TENANT_ISOLATION", tenant_triple(**override)) == (
        ValidationOutcome.INCONCLUSIVE, signal)


# -- E. property authorization (mass assignment) ------------------------------
def test_property_authorization_confirms_the_bound_protected_property() -> None:
    result = validate_property_authorization(**property_triple())
    assert result.outcome is ValidationOutcome.CONFIRMED
    assert "protected property role accepted the submitted value 'admin'" in (
        result.discriminating_signal)
    assert result.details["baseline_value"] == "user"
    assert result.details["control_value"] == "user"


@pytest.mark.parametrize("override,signal", [
    # the target ignored the protected field: enforcement, observed by the diff
    ({"candidate": obs(200, {"user": "alice", "role": "user"}, alias="alice", url=PROFILE_URL,
                       structured={"payload": "admin", "_submitted_parameter": "role"})},
     "protected_property_rejected"),
    ({"candidate": obs(400, {"error": "unknown_field"}, alias="alice", url=PROFILE_URL,
                       structured={"payload": "admin", "_submitted_parameter": "role"})},
     "protected_property_rejected"),
])
def test_property_authorization_reports_enforcement_as_refuted(
        override: dict, signal: str) -> None:
    outcome, served = outcome_of("PROPERTY_AUTHORIZATION", property_triple(**override))
    assert outcome is ValidationOutcome.REFUTED
    assert run("PROPERTY_AUTHORIZATION", property_triple(**override)).refutation_path == signal
    assert served


@pytest.mark.parametrize("override,signal", [
    ({"candidate": obs(200, {"user": "alice", "role": "admin"}, alias="alice", url=PROFILE_URL,
                       structured={"payload": "admin"})}, "submitted_value_not_recorded"),
    ({"candidate": obs(200, {"user": "alice"}, alias="alice", url=PROFILE_URL,
                       structured={"payload": "admin", "_submitted_parameter": "role"})},
     "served_property_not_observed"),
    ({"baseline": obs(200, {"user": "alice", "role": "admin"}, alias="alice", url=PROFILE_URL)},
     "baseline_already_carries_submitted_value"),
    ({"negative_control": obs(200, {"user": "alice", "role": "admin"}, alias="alice",
                              url=TWIN_URL)},
     "negative_control_reproduced_acceptance"),
    ({"negative_control": obs(403, {"error": "forbidden"}, alias="alice", url=TWIN_URL)},
     "enforced_twin_not_granted"),
    ({"negative_control": obs(200, {"user": "alice"}, alias="alice", url=TWIN_URL)},
     "enforced_twin_property_not_served"),
    ({"baseline": obs(200, {"user": "alice", "role": "user"}, alias="bob", url=PROFILE_URL)},
     "baseline_principal_not_the_same_principal"),
    # a refused update proves nothing unless the SAME principal's legal update on
    # the SAME route was granted: the request itself may be what was refused
    ({"candidate": obs(400, {"error": "unknown_field"}, alias="alice", url=PROFILE_URL,
                       structured={"payload": "admin", "_submitted_parameter": "role"}),
      "baseline": obs(403, {"error": "forbidden"}, alias="alice", url=PROFILE_URL)},
     "baseline_update_not_granted"),
    ({"candidate": obs(200, {"user": "alice", "role": "admin"}, alias="alice",
                       url=TWIN_URL,
                       structured={"payload": "admin", "_submitted_parameter": "role"})},
     "operation_shape_mismatch"),
])
def test_property_authorization_is_inconclusive_when_the_diff_proves_nothing(
        override: dict, signal: str) -> None:
    assert outcome_of("PROPERTY_AUTHORIZATION", property_triple(**override)) == (
        ValidationOutcome.INCONCLUSIVE, signal)


# -- F. business-logic state invariants ---------------------------------------
def test_state_transition_violation_is_confirmed_against_the_declared_model() -> None:
    result = validate_state_invariant(**state_triple())
    assert result.outcome is ValidationOutcome.CONFIRMED
    assert "moved from DELIVERED to CANCELLED" in result.discriminating_signal
    assert result.details["contract"] == "transition"


def test_state_transition_enforcement_is_refuted() -> None:
    refused = obs(409, {"error": "transition_not_allowed", "id": "o-2",
                        "state": "DELIVERED", "previous_state": "DELIVERED"},
                  url="http://seed/api/orders/o-2/cancel", headers={"X-User": "alice"},
                  structured=state_triple()["candidate"]["structured_fields"])
    outcome, path = outcome_of("STATE_INVARIANT", state_triple(candidate=refused))
    assert outcome is ValidationOutcome.REFUTED
    assert run("STATE_INVARIANT", state_triple(candidate=refused)).refutation_path == (
        "state_transition_enforced")


@pytest.mark.parametrize("override,signal", [
    # the model must be declared BEFORE probing: without it nothing is confirmed
    ({"candidate": obs(200, {"id": "o-2", "state": "CANCELLED", "previous_state": "DELIVERED"},
                       structured={"_principal_alias": "alice"})},
     "invariant_contract_not_declared"),
    ({"negative_control": obs(200, {"id": "o-3", "state": "CANCELLED",
                                    "previous_state": "CANCELLED"},
                             structured=state_triple()["candidate"]["structured_fields"])},
     "paired_control_not_refused"),
    ({"baseline": obs(200, {"id": "o-1", "state": "CANCELLED", "previous_state": "DELIVERED"},
                      structured=state_triple()["candidate"]["structured_fields"])},
     "legal_baseline_transition_not_granted"),
    ({"candidate": obs(200, {"id": "o-2", "state": "PENDING", "previous_state": "PENDING"},
                       structured=state_triple()["candidate"]["structured_fields"])},
     "candidate_transition_not_observed"),
])
def test_state_transition_is_inconclusive_without_its_paired_controls(
        override: dict, signal: str) -> None:
    assert outcome_of("STATE_INVARIANT", state_triple(**override)) == (
        ValidationOutcome.INCONCLUSIVE, signal)


def test_state_invariant_rejects_an_unsupported_or_incomplete_contract() -> None:
    weird = {"_invariant_contract": {"speed": {"limit": 5}}}
    triple = state_triple(candidate=obs(200, {"speed": 9}, structured={
        "_principal_alias": "alice", **weird}))
    assert outcome_of("STATE_INVARIANT", triple) == (
        ValidationOutcome.INCONCLUSIVE, "invariant_contract_shape_unsupported")
    partial = {"_invariant_contract": {"transition": {"state_field": "state",
                                                       "post_state": "CANCELLED"}}}
    triple = state_triple(candidate=obs(200, {"state": "CANCELLED"}, structured={
        "_principal_alias": "alice", **partial}))
    assert outcome_of("STATE_INVARIANT", triple)[1] == "transition_contract_incomplete"


def test_numeric_invariant_confirms_and_refutes_by_the_declared_minimum() -> None:
    confirmed = validate_state_invariant(**numeric_triple())
    assert confirmed.outcome is ValidationOutcome.CONFIRMED
    assert "line_total=-500, below the declared minimum 0" in confirmed.discriminating_signal
    held = numeric_triple(candidate=obs(200, {"line_total": 0}, headers={"X-User": "alice"},
                          structured=numeric_triple()["candidate"]["structured_fields"]))
    assert outcome_of("STATE_INVARIANT", held)[0] is ValidationOutcome.REFUTED
    assert run("STATE_INVARIANT", held).refutation_path == "numeric_invariant_held"
    enforced = numeric_triple(candidate=obs(422, {"error": "invalid_quantity"},
                               headers={"X-User": "alice"},
                               structured=numeric_triple()["candidate"]["structured_fields"]))
    assert run("STATE_INVARIANT", enforced).refutation_path == "numeric_invariant_enforced"
    uncontrolled = numeric_triple(negative_control=obs(200, {"line_total": 0},
                                  headers={"X-User": "alice"},
                                  structured=numeric_triple()["candidate"]["structured_fields"]))
    assert outcome_of("STATE_INVARIANT", uncontrolled) == (
        ValidationOutcome.INCONCLUSIVE, "paired_control_not_refused")


# -- G. SQL injection (query + body) ------------------------------------------
def test_sqli_boolean_result_set_differential_is_confirmed() -> None:
    result = validate_sqli_differential(**sqli_triple())
    assert result.outcome is ValidationOutcome.CONFIRMED
    assert result.details["differential"] == "boolean_result_set"
    assert result.details["result_counts"] == {"baseline": 1, "candidate": 4,
                                               "negative_control": 1}


def test_sqli_error_differential_is_confirmed_when_isolated_to_the_candidate() -> None:
    error = {"error": "sql_syntax_error",
             "detail": "unterminated quoted string at or near \"'\""}
    triple = sqli_triple(candidate=obs(500, error, structured=SHAPED))
    result = validate_sqli_differential(**triple)
    assert result.outcome is ValidationOutcome.CONFIRMED
    assert result.details["differential"] == "sql_error"


@pytest.mark.parametrize("override,signal", [
    ({"candidate": obs(500, {"error": "internal_server_error"}, structured=SHAPED)},
     "generic_error_not_sql_specific"),
    ({"candidate": obs(500, {"detail": "unterminated quoted string"}, structured=SHAPED),
      "negative_control": obs(500, {"detail": "unterminated quoted string"},
                              structured=SHAPED)},
     "error_not_isolated_to_candidate"),
    ({"candidate": obs(403, {"error": "forbidden"}, structured=SHAPED)},
     "candidate_request_refused"),
    ({"candidate": obs(200, {"count": 0}, structured={"payload": SQL_PROBE_CONTRADICTION})},
     "empty_set_not_discriminating"),
    ({"candidate": obs(200, {"count": 1}, structured={"payload": "alice"})},
     "payload_not_injection_shaped"),
    # a lone quote is a syntax probe, not an injection-shaped value
    ({"candidate": obs(500, {"detail": "unterminated quoted string"},
                       structured={"payload": "widget'"})}, "payload_not_injection_shaped"),
    ({"candidate": obs(200, {"items": "not-a-list"}, structured=SHAPED)},
     "result_set_size_not_observed"),
])
def test_sqli_is_inconclusive_when_the_differential_proves_nothing(
        override: dict, signal: str) -> None:
    assert outcome_of("SQLI_DIFFERENTIAL", sqli_triple(**override)) == (
        ValidationOutcome.INCONCLUSIVE, signal)


def test_sqli_is_refuted_when_the_injection_shaped_value_changed_nothing() -> None:
    # The enforcement twin treats the probe as an inert value: the same rows as the baseline.
    triple = sqli_triple(baseline=obs(200, {"count": 1}, structured={"payload": "widget"}),
                         candidate=obs(200, {"count": 1}, structured={
                             "payload": "' OR '1'='1'-- -"}),
                         negative_control=obs(200, {"count": 1}, structured={
                             "payload": "widget"}))
    outcome, _ = outcome_of("SQLI_DIFFERENTIAL", triple)
    assert outcome is ValidationOutcome.REFUTED
    assert run("SQLI_DIFFERENTIAL", triple).refutation_path == "no_result_set_differential"


def test_sqli_control_location_that_moves_too_is_not_inert() -> None:
    # The candidate changed — but so did the control: the value, not the query
    # position, explains the change. Nothing is confirmed or refuted.
    wide = obs(200, {"count": 4}, structured={"payload": "' OR '1'='1'-- -"})
    assert outcome_of("SQLI_DIFFERENTIAL", sqli_triple(negative_control=wide)) == (
        ValidationOutcome.INCONCLUSIVE, "control_location_not_inert")


def test_sqli_narrowing_result_set_with_an_inert_control_is_a_differential() -> None:
    wide = obs(200, {"count": 4}, structured={"payload": "widget"})
    narrowed = obs(200, {"count": 2}, structured={"payload": "' AND id <> '1"})
    assert outcome_of("SQLI_DIFFERENTIAL", sqli_triple(
        baseline=wide, candidate=narrowed, negative_control=wide))[0] is (
        ValidationOutcome.CONFIRMED)
    emptied = obs(200, {"count": 0}, structured={"payload": SQL_PROBE_CONTRADICTION})
    assert outcome_of("SQLI_DIFFERENTIAL", sqli_triple(
        baseline=wide, candidate=emptied, negative_control=wide)) == (
        ValidationOutcome.INCONCLUSIVE, "empty_set_not_discriminating")


def test_body_carried_injection_is_confirmed_by_the_same_contract() -> None:
    body_case = next(case for case in lab.SEED_CASES
                     if case["id"] == "seed-sqli-body-search")
    assert body_case["requests"]["candidate"]["body"]["q"] == lab.SQLI_PROBE_TRUE
    assert body_case["requests"]["negative_control"]["body"]["q"] == "widget"
    assert body_case["requests"]["negative_control"]["body"]["category"] == lab.SQLI_PROBE_TRUE


# -- H. cross-site scripting: execution evidence only -------------------------
def test_xss_reflection_alone_never_confirms() -> None:
    outcome, signal = outcome_of("XSS_EXECUTION", xss_triple())
    assert outcome is ValidationOutcome.INCONCLUSIVE
    assert signal == "browser_execution_evidence_absent"


def test_xss_is_refuted_when_the_payload_is_not_reflected_unencoded() -> None:
    escaped = xss_triple(candidate=obs(200, "<h1>hello &lt;script&gt;webpent_xss_probe_9c31()"
                         "&lt;/script&gt;</h1>", structured={"payload": XSS_PAYLOAD}))
    outcome, signal = outcome_of("XSS_EXECUTION", escaped)
    assert outcome is ValidationOutcome.REFUTED
    assert "was not reflected unencoded" in signal
    assert run("XSS_EXECUTION", escaped).refutation_path == "payload_not_reflected"


def test_xss_confirms_only_with_a_browser_execution_record_for_this_marker() -> None:
    execution = {"_xss_execution_evidence": {"executed": True, "marker": XSS_MARKER,
                                             "source": "headless_browser"}}
    candidate = xss_triple()["candidate"]
    candidate["structured_fields"].update(execution)
    result = validate_xss_execution(**xss_triple(candidate=candidate))
    assert result.outcome is ValidationOutcome.CONFIRMED
    assert result.details["marker"] == XSS_MARKER
    # a record for ANOTHER marker, or a non-executing record, proves nothing
    other = copy.deepcopy(candidate)
    other["structured_fields"]["_xss_execution_evidence"] = {
        "executed": True, "marker": "some_other_marker", "source": "headless_browser"}
    assert outcome_of("XSS_EXECUTION", xss_triple(candidate=other))[1] == (
        "browser_evidence_marker_mismatch")
    not_run = copy.deepcopy(candidate)
    not_run["structured_fields"]["_xss_execution_evidence"] = {
        "executed": False, "marker": XSS_MARKER, "source": "headless_browser"}
    assert outcome_of("XSS_EXECUTION", xss_triple(candidate=not_run))[1] == (
        "browser_evidence_marker_mismatch")


def test_xss_reflection_reproduced_by_the_control_is_not_isolated() -> None:
    reflected_control = obs(200, f"<h1>hello {XSS_PAYLOAD}</h1>",
                            structured={"payload": XSS_PAYLOAD})
    assert outcome_of("XSS_EXECUTION", xss_triple(negative_control=reflected_control)) == (
        ValidationOutcome.INCONCLUSIVE, "reflection_not_isolated_to_candidate")


# -- I. token validation flow (JWT) -------------------------------------------
def test_bearer_token_structure_records_no_token_material() -> None:
    token = lab.login_token("alice")
    structure = bearer_token_structure(token)
    assert structure == {
        "format": "jwt", "alg": "hs256", "signature_present": True,
        "asserted_identity_fingerprint": structure["asserted_identity_fingerprint"],
        "token_fingerprint": structure["token_fingerprint"],
    }
    dumped = json.dumps(structure)
    assert token not in dumped and token.split(".")[1] not in dumped
    assert bearer_token_structure("opaque-session-value") is None
    assert bearer_token_structure("a.b.c") is None
    forged = bearer_token_structure(lab.forged_none_token())
    assert forged is not None and forged["alg"] == "none"
    assert forged["signature_present"] is False


def test_jwt_unsigned_token_acceptance_is_confirmed() -> None:
    result = validate_jwt_validation_flow(**jwt_triple())
    assert result.outcome is ValidationOutcome.CONFIRMED
    assert "unsigned token (alg=none) was accepted" in result.discriminating_signal
    assert result.details["forged_identity_echoed"] is True


def test_jwt_validation_enforcement_is_refuted() -> None:
    triple = jwt_triple(candidate=jwt_obs(lab.forged_none_token(), 401, None))
    outcome, signal = outcome_of("JWT_VALIDATION_FLOW", triple)
    assert outcome is ValidationOutcome.REFUTED
    assert run("JWT_VALIDATION_FLOW", triple).refutation_path == "token_validation_enforced"
    assert signal


@pytest.mark.parametrize("override,signal", [
    ({"candidate": jwt_obs(lab.login_token("alice"), 200, "alice")},
     "candidate_token_not_structurally_forged"),
    ({"candidate": jwt_obs(lab.expired_token("admin"), 200, "admin")},
     "candidate_token_not_structurally_forged"),
    ({"candidate": obs(200, {"user": "admin"}, headers={"X-User": "admin"})},
     "candidate_token_structure_not_recorded"),
    ({"baseline": jwt_obs(lab.login_token("alice"), 401, None)},
     "baseline_valid_token_not_accepted"),
    ({"negative_control": jwt_obs(lab.expired_token("alice"), 200, "alice")},
     "signed_invalid_control_not_refused"),
    # the forged token asserted admin but the target served somebody else
    ({"candidate": jwt_obs(lab.forged_none_token(), 200, "alice")},
     "forged_identity_not_served"),
])
def test_jwt_flow_is_inconclusive_when_the_flow_contract_is_incomplete(
        override: dict, signal: str) -> None:
    assert outcome_of("JWT_VALIDATION_FLOW", jwt_triple(**override)) == (
        ValidationOutcome.INCONCLUSIVE, signal)


# -- J. the family identity proof (the promotion gate's binding) --------------
@pytest.mark.parametrize("family,triple", [
    ("OBJECT_AUTHORIZATION", object_triple()),
    ("FUNCTION_AUTHORIZATION", function_triple()),
    ("TENANT_ISOLATION", tenant_triple()),
    ("PROPERTY_AUTHORIZATION", property_triple()),
    ("STATE_INVARIANT", state_triple()),
    ("SQLI_DIFFERENTIAL", sqli_triple()),
    ("JWT_VALIDATION_FLOW", jwt_triple()),
])
def test_identity_proof_binds_only_on_a_confirmed_family_contract(
        family: str, triple: dict) -> None:
    proof = family_identity_proof(family, hypothesis={"id": "h-1"}, raw_triple=triple)
    assert proof["identity_bound"] is True
    assert proof["causal_difference"]
    assert proof["identity_bound_reason"] == f"{family.lower()}_differential_proven"
    assert proof["identity_proof_module"] == MODULE_VERSION
    assert proof["hypothesis_id"] == "h-1"
    assert proof["authorization_context"]


def test_identity_proof_records_each_role_status_on_its_own_role() -> None:
    triple = object_triple(candidate=obs(200, {"id": "o-1", "owner": "alice"}, alias="bob"))
    proof = family_identity_proof("OBJECT_AUTHORIZATION", hypothesis={}, raw_triple=triple)
    assert (proof["baseline_access_result"], proof["candidate_access_result"],
            proof["negative_control_result"]) == (200, 200, 404)
    assert proof["actor_id"] == "bob" and proof["baseline_actor_id"] == "alice"
    assert proof["resource_id"] == "o-1"
    assert proof["resource_owner"] == proof["expected_owner"] == "alice"


@pytest.mark.parametrize("family,triple", [
    ("OBJECT_AUTHORIZATION", object_triple(candidate=obs(403, {"error": "forbidden"},
                                                          alias="bob"))),
    ("FUNCTION_AUTHORIZATION", function_triple(candidate=obs(403, {"error": "forbidden"},
                                                           alias="bob"))),
    ("XSS_EXECUTION", xss_triple()),
    ("SQLI_DIFFERENTIAL", sqli_triple(candidate=obs(200, {"count": 0}, structured={
        "payload": "' OR '1'='2'-- -"}))),
])
def test_identity_proof_never_binds_on_refuted_or_inconclusive_evidence(
        family: str, triple: dict) -> None:
    proof = family_identity_proof(family, hypothesis={}, raw_triple=triple)
    assert proof["identity_bound"] is False
    assert proof["causal_difference"] is None
    assert proof["identity_bound_reason"].startswith("identity_binding_failed: ")


def test_identity_proof_is_unbound_without_recorded_observations() -> None:
    proof = family_identity_proof("OBJECT_AUTHORIZATION", hypothesis={}, raw_triple={})
    assert proof["identity_bound"] is False
    assert proof["actor_id"] == "unauthenticated"
    unknown = family_identity_proof("NOT_A_FAMILY", hypothesis={}, raw_triple={})
    assert unknown["identity_bound"] is False
    assert unknown["identity_bound_reason"] == "identity_binding_failed: validator_not_run"


# -- K. the report gate names a root cause for every new class ----------------
@pytest.mark.parametrize("family,mechanism", [
    ("OBJECT_AUTHORIZATION", "owner"),
    ("FUNCTION_AUTHORIZATION", "privilege"),
    ("PROPERTY_AUTHORIZATION", "allowlist"),
    ("STATE_INVARIANT", "transition"),
    ("SQLI_DIFFERENTIAL", "prepared"),
    ("XSS_EXECUTION", "escape"),
    ("JWT_VALIDATION_FLOW", "signature"),
])
def test_report_gate_root_cause_terms_are_lower_case_and_specific(
        family: str, mechanism: str) -> None:
    terms = proof_trust._root_cause_terms(family)
    assert mechanism in terms
    assert all(term == term.lower() for term in terms), (
        "an upper-cased fallback token can never match a lower-cased remediation")
