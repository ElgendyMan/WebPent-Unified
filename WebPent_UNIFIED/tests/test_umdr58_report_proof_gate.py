"""UM-DR-58 (P0-1) — the report proof gate against everything it must refuse.

Every case runs production code on a REAL confirmed proof
(``tests.umdr58_proof_fixture``): the triple is adjudicated by CausalGuard
through ``verify_replay_evidence``, which builds and seals the bundle. The
refusals are then produced by re-sealing altered evidence or altered prose
with the process's OWN audit key (``rebuilt``) — the seal and the HMAC
verify, so only re-measurement can refuse them. That is the whole point of
the gate: an integrity digest, a sealed ``CONFIRMED`` word and a correct
seal are each worth nothing on their own.

Named laws pinned here (program §3, P0-1):

* the legal path ``validate_proof_bundle`` / ``verify_seal`` runs before
  any report exists;
* ``proven`` requires an APPLIED CausalGuard verdict bound to the same
  digests — a validator word in conflict with CausalGuard refuses, never OR;
* replay is EXECUTED under the engagement/target/identity binding;
* fail-closed on a missing key, seal or binding;
* key lifecycle (versions / rotation / revocation) and a detached Ed25519
  attestation that verifies without the HMAC secret;
* the ``evidence_complete`` / ``human_review_required`` /
  ``submission_ready`` distinction is measured, not declared.
"""
from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import inspect
import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from tests.umdr58_proof_fixture import (
    ENGAGEMENT_ID,
    LAB_ORIGIN,
    VULN_PATH,
    ConfirmedCase,
    binding_for,
    confirmed_case,
    patched_candidate,
    rebuilt,
    valid_claim,
)
from webpent.config.settings import get_settings
from webpent.models.proof_bundle import ProofBundle, build_proof_bundle
from webpent.production.confirmation_adapter import adjudicate_with_causal_guard
from webpent.reporting import (
    MANDATORY_FIELDS,
    ReportRefusedError,
    export_html,
    export_json,
    export_markdown,
    from_bundle,
    proof_trust,
)
from webpent.reporting import bounty_report as bounty_report_module
from webpent.reporting.bounty_report import NO_CVSS_NOTE
from webpent.reporting.export import EXPORT_IS_NOT_APPROVAL, trust_block
from webpent.reporting.proof_trust import (
    READINESS,
    REVIEW_APPROVED,
    SIGNING_KEY_ENV,
    SIGNING_KEY_ID_ENV,
    HumanReview,
    ReplayStep,
    attestation_binding,
    build_trusted_report,
    claim_digest,
    sign_attestation,
    verify_attestation,
)
from webpent.utils import audit_keys
from webpent.utils.audit_keys import AuditKeyringError

#: test-only values, public by construction — the real keys are never in a tracked file
TRUSTED_TEST_KEY = "test-only-umdr58-report-gate-audit-key-0123456789abcdef"
TEST_SIGNING_SEED = base64.b64encode(
    hashlib.sha256(b"umdr58-test-only-signing-seed").digest()).decode("ascii")
ATTACKER_SIGNING_SEED = base64.b64encode(
    hashlib.sha256(b"umdr58-test-only-attacker-seed").digest()).decode("ascii")
SECRET_1 = "test-only-keyring-secret-one-0123456789abcdef012345"
SECRET_2 = "test-only-keyring-secret-two-abcdef0123456789abcdef"

ClaimBuilder = Callable[[ConfirmedCase], Any]


@pytest.fixture(autouse=True)
def _one_trusted_audit_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """One named, trusted audit key and no keyring / signing key unless a test sets one."""
    monkeypatch.setenv(audit_keys.LEGACY_ENV, TRUSTED_TEST_KEY)
    monkeypatch.delenv(audit_keys.KEYRING_ENV, raising=False)
    monkeypatch.delenv(SIGNING_KEY_ENV, raising=False)
    monkeypatch.delenv(SIGNING_KEY_ID_ENV, raising=False)


@functools.lru_cache(maxsize=1)
def _case() -> ConfirmedCase:
    # built inside a test (never at collection): the autouse fixture's key seals it
    return confirmed_case()


def _gate(
    case: ConfirmedCase | None = None,
    *,
    bundle: ProofBundle | None = None,
    evidence: Any = None,
    claim: Any = None,
    **options: Any,
) -> Any:
    """Run the gate: the real case by default, or a rebuilt bundle with its own binding."""
    case = case or _case()
    bundle = case.bundle if bundle is None else bundle
    binding = (dict(case.replay_binding) if bundle is case.bundle
               else binding_for(bundle, case.replay_binding))
    arguments: dict[str, Any] = {
        "negative_control": case.negative_control,
        "replay_binding": binding,
        "claim": valid_claim(case) if claim is None else claim,
    }
    arguments.update(options)
    return build_trusted_report(
        bundle, case.evidence if evidence is None else evidence, **arguments)


def _refused(reason: str, *gate_cases: ConfirmedCase, **gate_options: Any) -> ReportRefusedError:
    with pytest.raises(ReportRefusedError) as info:
        _gate(*gate_cases, **gate_options)
    assert info.value.reason == reason, info.value
    return info.value


def _approved_review(claim: Any = None) -> HumanReview:
    case = _case()
    return HumanReview(
        reviewer_id="reviewer-7", decision=REVIEW_APPROVED,
        reviewed_claim_digest=claim_digest(claim if claim is not None else valid_claim(case)),
        reviewed_at="2026-12-04T12:00:00Z")


def _published_key(seed_b64: str = TEST_SIGNING_SEED) -> str:
    """The public key as an OUTSIDE party holds it — from the seed, never from a report."""
    private = ed25519.Ed25519PrivateKey.from_private_bytes(base64.b64decode(seed_b64))
    return base64.b64encode(private.public_key().public_bytes_raw()).decode("ascii")


def _guard(bundle: ProofBundle) -> dict[str, Any]:
    return dict(bundle.causal_oracle["causal_guard"])


def _with_signing_key(monkeypatch: pytest.MonkeyPatch, seed: str = TEST_SIGNING_SEED) -> None:
    monkeypatch.setenv(SIGNING_KEY_ENV, seed)
    monkeypatch.setenv(SIGNING_KEY_ID_ENV, "umdr58-test-key")


def _edited(**changes: Any) -> ClaimBuilder:
    """The valid claim with ``changes`` applied (built per case, never at collection)."""
    return lambda case: replace(valid_claim(case), **changes)


def _single_step(**changes: Any) -> ClaimBuilder:
    """A claim whose only step is the first recorded step with ``changes`` applied."""
    def build(case: ConfirmedCase) -> Any:
        step = replace(valid_claim(case).steps[0], **changes)
        return replace(valid_claim(case), steps=(step,))
    return build


# ---------------------------------------------------------------------------
# the report itself: composed from the evidence, never from a flag
# ---------------------------------------------------------------------------


class TestTheReportIsDerivedFromTheEvidence:
    def test_the_report_carries_its_fourteen_mandatory_fields(self) -> None:
        report = _gate().report
        missing = [name for name in MANDATORY_FIELDS if not str(getattr(report, name)).strip()]
        assert missing == []
        assert report.bundle_id == _case().bundle.bundle_id
        assert report.bundle_seal_digest == _case().bundle.seal_digest
        assert report.engagement_id == ENGAGEMENT_ID

    def test_the_replay_status_is_measured_not_copied_from_a_flag(self) -> None:
        # the bundle's replay_metadata is not what decides the status: the
        # status is the gate's own verdict after executing the replay
        assert _gate().report.replay_status == "deterministic_replay_ready"

    def test_impact_names_the_authority_that_proved_it(self) -> None:
        trust = _gate()
        assert "proven by the adjudicated evidence" in trust.report.impact
        assert "CausalGuard" in trust.report.impact and "CONFIRMED" in trust.report.impact
        assert trust.validator_decision == "CONFIRMED"
        assert trust.validator_decision in trust.report.impact
        assert NO_CVSS_NOTE in trust.report.severity

    def test_every_reproduction_step_is_the_recorded_request_it_names(self) -> None:
        case = _case()
        report = _gate(case).report
        for step in valid_claim(case).steps:
            assert step.url in report.steps_to_reproduce
            assert step.request_digest[:23] in report.steps_to_reproduce
            assert step.method.upper() in report.steps_to_reproduce
        assert LAB_ORIGIN + VULN_PATH in report.steps_to_reproduce

    def test_the_baseline_and_negative_control_line_reports_what_was_recorded(self) -> None:
        line = _gate().report.baseline_negative_control
        assert "baseline: status 200" in line
        assert "candidate: status 200" in line
        assert "negative_control: status 403" in line
        assert "signal True" in line

    def test_the_gate_goes_through_the_legal_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: list[str] = []
        real_seal = ProofBundle.verify_seal
        monkeypatch.setattr(
            ProofBundle, "verify_seal",
            lambda self: (seen.append("verify_seal"), real_seal(self))[1])
        real_validate = proof_trust.validate_proof_bundle

        def spy(bundle: ProofBundle, **options: Any) -> bool:
            seen.append(f"validate:{bundle.bundle_id}")
            return bool(real_validate(bundle, **options))

        monkeypatch.setattr(proof_trust, "validate_proof_bundle", spy)
        _gate()
        assert seen[:2] == ["verify_seal", f"validate:{_case().bundle.bundle_id}"]

    def test_the_report_builder_keeps_no_word_shortcut(self) -> None:
        # the pre-UM-DR-58 builder read the bundle's prose (an OR between a
        # validator word and the guard word); the body must only delegate
        body = inspect.getsource(bounty_report_module.from_bundle).split('"""')[-1]
        assert "build_trusted_report(" in body
        for forbidden in ("validator_result", "causal_oracle", "deterministic", "proven"):
            assert forbidden not in body

    def test_from_bundle_is_the_gate(self) -> None:
        case = _case()
        trust = from_bundle(case.bundle, case.evidence, claim=valid_claim(case),
                            **case.gate_kwargs)
        assert trust.readiness == "human_review_required"
        assert trust.checks["replay_verified"] is True


# ---------------------------------------------------------------------------
# readiness: measured, with the reasons that hold a report back
# ---------------------------------------------------------------------------


class TestReadinessIsMeasured:
    def test_a_verified_report_without_review_or_signing_key_is_held_back(self) -> None:
        trust = _gate()
        assert trust.readiness == "human_review_required"
        assert trust.reasons == ("human_review_not_recorded", "attestation_key_not_configured")
        assert trust.checks == {
            "seal_verified": True, "replay_verified": True,
            "causal_guard_confirmed_and_bound": True, "semantics_verified": True,
            "attestation_signed": False}
        assert trust.attestation is None
        assert trust.key_source == "env_override"
        assert trust.claim_digest == claim_digest(valid_claim(_case()))

    def test_submission_ready_needs_a_review_bound_to_this_claim_and_a_signing_key(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _with_signing_key(monkeypatch)
        case = _case()
        claim = valid_claim(case)
        trust = _gate(case, claim=claim, review=_approved_review(claim))
        assert trust.readiness == "submission_ready"
        assert trust.reasons == ()
        assert trust.checks["attestation_signed"] is True
        attestation = trust.attestation
        assert attestation is not None
        assert attestation["key_id"] == "umdr58-test-key"
        assert attestation["algorithm"] == "ed25519"
        assert attestation["public_key"] == _published_key()

    def test_a_stale_review_cannot_approve_an_edited_claim(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _with_signing_key(monkeypatch)
        case = _case()
        approved = valid_claim(case)
        edited = replace(approved, remediation=approved.remediation + " Log every refusal.")
        trust = _gate(case, claim=edited, review=_approved_review(approved))
        assert trust.readiness == "human_review_required"
        assert trust.reasons == ("human_review_does_not_approve_this_claim",)
        # the attestation is still signed — over the LOWER readiness, so a
        # signed report never says more than the gate measured
        assert trust.attestation is not None
        assert verify_attestation(
            attestation_binding(
                case.bundle, edited, guard=_guard(case.bundle),
                validator_decision="CONFIRMED", key_source="env_override",
                readiness="human_review_required"),
            trust.attestation, public_key_b64=_published_key()) is True

    @pytest.mark.parametrize("decision", ["rejected", "needs_changes", "approved", ""])
    def test_only_the_named_approval_decision_carries_a_report(
        self, monkeypatch: pytest.MonkeyPatch, decision: str,
    ) -> None:
        _with_signing_key(monkeypatch)
        claim = valid_claim(_case())
        review = HumanReview(reviewer_id="reviewer-7", decision=decision,
                             reviewed_claim_digest=claim_digest(claim))
        trust = _gate(claim=claim, review=review)
        assert trust.readiness == "human_review_required"
        assert trust.reasons == ("human_review_does_not_approve_this_claim",)

    def test_a_review_without_a_reviewer_is_no_review(self) -> None:
        claim = valid_claim(_case())
        review = HumanReview(reviewer_id="   ", decision=REVIEW_APPROVED,
                             reviewed_claim_digest=claim_digest(claim))
        trust = _gate(claim=claim, review=review)
        assert trust.reasons == ("human_review_not_recorded", "attestation_key_not_configured")

    def test_a_missing_validator_decision_caps_readiness_and_is_named_in_the_report(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _with_signing_key(monkeypatch)
        case = _case()
        claim = valid_claim(case)
        bundle = rebuilt(case, validator_result={})
        trust = _gate(case, bundle=bundle, claim=claim, review=_approved_review(claim))
        assert trust.readiness == "human_review_required"
        assert trust.reasons == ("validator_decision_not_recorded",)
        assert trust.validator_decision == "not_recorded"
        assert "no class-validator decision is recorded" in trust.report.limitations_unknowns
        assert "'not_recorded'" in trust.report.impact

    def test_the_readiness_vocabulary_is_exactly_the_three_levels(self) -> None:
        assert READINESS == ("evidence_complete", "human_review_required", "submission_ready")


# ---------------------------------------------------------------------------
# the detached Ed25519 attestation
# ---------------------------------------------------------------------------


class TestTheDetachedAttestation:
    def _binding(self, **changes: Any) -> dict[str, str]:
        case = _case()
        binding = attestation_binding(
            case.bundle, valid_claim(case), guard=_guard(case.bundle),
            validator_decision="CONFIRMED", key_source="env_override",
            readiness="submission_ready")
        binding.update(changes)
        return binding

    def _signed(self, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, str], dict[str, str]]:
        _with_signing_key(monkeypatch)
        case = _case()
        claim = valid_claim(case)
        trust = _gate(case, claim=claim, review=_approved_review(claim))
        assert trust.attestation is not None
        return self._binding(), dict(trust.attestation)

    def test_an_outside_party_verifies_with_the_published_key_only(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        binding, attestation = self._signed(monkeypatch)
        # the binding is recomputed from the gate's inputs by the verifier,
        # and the key is the operator's published key — neither is read
        # back from the report
        assert verify_attestation(binding, attestation, public_key_b64=_published_key())
        assert verify_attestation(
            binding, attestation, public_key_b64=attestation["public_key"])

    def test_the_hmac_secret_is_not_the_signing_key(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _binding, attestation = self._signed(monkeypatch)
        assert TRUSTED_TEST_KEY not in json.dumps(attestation)
        assert TEST_SIGNING_SEED not in json.dumps(attestation)

    @pytest.mark.parametrize("changes", [
        {"readiness": "evidence_complete"},
        {"claim_digest": "sha256:" + "0" * 64},
        {"seal_digest": "sha256:" + "1" * 64},
        {"engagement_id": "another-engagement"},
        {"finding_id": "another-finding"},
        {"guard_verdict": "REFUTED"},
        {"validator_decision": "REFUTED"},
        {"key_source": "development_fallback"},
        {"vulnerability_class": "RCE"},
        {"target_identity": "http://other.example/"},
        {"bundle_id": "proof_bundle_other"},
        {"guard_evidence_digests": "sha256:" + "9" * 64},
    ])
    def test_every_bound_fact_is_covered(
        self, monkeypatch: pytest.MonkeyPatch, changes: dict[str, str],
    ) -> None:
        binding, attestation = self._signed(monkeypatch)
        assert verify_attestation(binding, attestation, public_key_b64=_published_key())
        tampered = dict(binding)
        tampered.update(changes)
        assert not verify_attestation(tampered, attestation, public_key_b64=_published_key())

    @pytest.mark.parametrize(("field", "value"), [
        ("signature", "AAAA"),
        ("signature", ""),
        ("algorithm", "ed25519d"), ("version", "webpent.report_attestation.v2"),
        ("binding_digest", "sha256:" + "2" * 64),
    ])
    def test_a_damaged_attestation_never_verifies(
        self, monkeypatch: pytest.MonkeyPatch, field: str, value: str,
    ) -> None:
        binding, attestation = self._signed(monkeypatch)
        assert not verify_attestation(
            binding, {**attestation, field: value}, public_key_b64=_published_key())

    def test_a_forged_report_shipping_its_own_key_fails_against_the_published_key(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        binding, attestation = self._signed(monkeypatch)
        # the attacker signs the SAME binding under their own key, keeps the
        # key id and ships their own public key inside the report
        forged = sign_attestation(binding, signing_seed_b64=ATTACKER_SIGNING_SEED,
                                  key_id=attestation["key_id"])
        assert forged["binding_digest"] == attestation["binding_digest"]
        assert forged["signature"] != attestation["signature"]
        assert forged["key_id"] == attestation["key_id"]
        assert not verify_attestation(binding, forged, public_key_b64=_published_key())
        # and the genuine report fails against the attacker's published key
        assert not verify_attestation(
            binding, attestation, public_key_b64=_published_key(ATTACKER_SIGNING_SEED))

    def test_the_verifying_key_is_an_argument_never_a_field_of_the_attestation(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        binding, attestation = self._signed(monkeypatch)
        swapped = {**attestation, "public_key": _published_key(ATTACKER_SIGNING_SEED)}
        # the signature is genuine, so the published key still verifies it —
        # the embedded key is informational, the operator's key decides
        assert verify_attestation(binding, swapped, public_key_b64=_published_key())
        assert not verify_attestation(binding, swapped, public_key_b64="not-base64!")

    @pytest.mark.parametrize("seed", ["c2hvcnQ=", "A" * 64, "not-base64!"])
    def test_a_malformed_signing_key_refuses_by_name(
        self, monkeypatch: pytest.MonkeyPatch, seed: str,
    ) -> None:
        monkeypatch.setenv(SIGNING_KEY_ENV, seed)
        claim = valid_claim(_case())
        with pytest.raises(ReportRefusedError) as info:
            _gate(claim=claim, review=_approved_review(claim))
        assert info.value.reason == "attestation_key_invalid"


# ---------------------------------------------------------------------------
# seal and key trust — fail-closed, by name
# ---------------------------------------------------------------------------


class TestTheSealAndTheKey:
    def test_an_unsealed_bundle_is_refused_by_name(self) -> None:
        case = _case()
        bare = case.bundle.model_copy(update={
            "sealed": False, "seal_digest": None, "authenticity_tag": None,
            "authenticity_algorithm": None, "authenticity_key_version": None})
        assert bare.verify_seal_integrity_only() is False
        error = _refused("bundle_not_sealed", case, bundle=bare)
        assert case.bundle.bundle_id in error.detail

    def test_a_bundle_tampered_after_sealing_is_refused(self) -> None:
        case = _case()
        refs = (*case.bundle.evidence_refs, "replay:someone:extra")
        tampered = case.bundle.model_copy(update={"evidence_refs": refs})
        assert tampered.authenticity_tag == case.bundle.authenticity_tag
        _refused("seal_verification_failed", case, bundle=tampered)

    def test_a_missing_hmac_tag_is_refused_even_with_a_valid_integrity_digest(self) -> None:
        case = _case()
        no_tag = case.bundle.model_copy(update={"authenticity_tag": None,
                                                "authenticity_algorithm": None})
        assert no_tag.verify_seal_integrity_only() is True
        _refused("seal_verification_failed", case, bundle=no_tag)

    @pytest.mark.parametrize("forged", [
        "hmac_sha256:" + "0" * 64, "sha256:" + "a" * 64, "", "hmac_sha256:",
    ])
    def test_a_forged_tag_is_refused(self, forged: str) -> None:
        case = _case()
        bundle = case.bundle.model_copy(update={"authenticity_tag": forged})
        _refused("seal_verification_failed", case, bundle=bundle)

    def test_a_sealed_bundle_without_evidence_references_is_not_usable(self) -> None:
        case = _case()
        bundle = rebuilt(case, evidence_refs=())
        assert bundle.verify_seal() is True
        _refused("bundle_not_usable", case, bundle=bundle)

    def test_a_bundle_sealed_with_the_public_development_key_is_refused(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # the out-of-the-box dev/lab configuration: no operator key anywhere,
        # so sealing falls back to a key printed in the repository
        monkeypatch.delenv(audit_keys.LEGACY_ENV, raising=False)
        monkeypatch.delenv("AUDIT_SECRET_KEY", raising=False)
        get_settings.cache_clear()
        try:
            assert get_settings().audit_secret_key == ""
            case = confirmed_case()
            assert case.bundle.authenticity_key_version == audit_keys.LEGACY_SETTINGS_VERSION
            # a real seal — and worth nothing to a third party
            assert case.bundle.verify_seal() is True
            error = _refused("development_key_untrusted", case)
            assert "development_fallback" in error.detail
        finally:
            get_settings.cache_clear()

    def test_a_tag_under_an_unnamed_key_is_not_trusted(self) -> None:
        case = _case()
        bundle = case.bundle.model_copy(update={"authenticity_key_version": "audit-2099"})
        assert bundle.verify_seal() is True  # the legacy path does not check the id …
        _refused("authenticity_key_unknown", case, bundle=bundle)  # … the gate does

    def test_a_malformed_keyring_fails_closed_at_the_gate(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(audit_keys.KEYRING_ENV, "{")
        _refused("seal_verification_failed")

    def test_the_gate_accepts_a_keyring_sealed_bundle_and_names_the_ring(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(audit_keys.KEYRING_ENV, _ring("audit-k1", _key("audit-k1")))
        case = confirmed_case()
        assert case.bundle.authenticity_key_version == "audit-k1"
        trust = _gate(case)
        assert trust.key_source == "keyring"
        # a rotation that drops the key ends the bundle's authenticity at the
        # report gate too — there is no fall-back to the legacy keys
        monkeypatch.setenv(audit_keys.KEYRING_ENV, _ring("audit-k2", _key("audit-k2", SECRET_2)))
        _refused("seal_verification_failed", case)


# ---------------------------------------------------------------------------
# replay — executed under the engagement / target / identity binding
# ---------------------------------------------------------------------------


class TestTheReplayIsExecuted:
    def test_tampered_evidence_does_not_replay(self) -> None:
        case = _case()
        baseline, candidate, control = case.evidence
        _refused("replay_failed", case,
                 evidence=(baseline, {**candidate, "status_code": 500}, control))

    def test_a_missing_negative_control_payload_is_refused(self) -> None:
        _refused("replay_failed", negative_control=None)

    def test_a_substituted_negative_control_does_not_replay(self) -> None:
        case = _case()
        substituted = {**case.negative_control, "status_code": 200}
        _refused("replay_failed", case, negative_control=substituted)

    @pytest.mark.parametrize("short", [0, 1, 2], ids=["none", "one", "two"])
    def test_a_triple_short_of_a_payload_is_refused_by_name(self, short: int) -> None:
        _refused("evidence_shape_invalid", evidence=_case().evidence[:short])

    def test_a_fourth_payload_is_refused_by_name(self) -> None:
        case = _case()
        _refused("evidence_shape_invalid", case, evidence=(*case.evidence, case.negative_control))

    def test_non_payload_evidence_is_refused_by_name(self) -> None:
        _refused("evidence_shape_invalid", evidence=("baseline", "candidate", "control"))

    @pytest.mark.parametrize(
        "key", ["engagement_id", "finding_id", "target_identity", "sealed_digest"])
    def test_an_incomplete_binding_is_refused_by_name(self, key: str) -> None:
        binding = {name: value for name, value in _case().replay_binding.items() if name != key}
        _refused("replay_binding_incomplete", replay_binding=binding)

    def test_an_empty_binding_is_refused_by_name(self) -> None:
        _refused("replay_binding_incomplete", replay_binding={})

    @pytest.mark.parametrize(("key", "value"), [
        ("engagement_id", "another-engagement"),
        ("finding_id", "another-finding"),
        ("target_identity", f"{LAB_ORIGIN}/api/invoices/INV-B-999"),
        ("campaign_id", "another-campaign"),
        ("vulnerability_class", "RCE"),
        ("sealed_digest", "sha256:" + "3" * 64),
        ("oracle_decision", "REFUTED"),
        ("operator_note", "not a binding field"),
    ])
    def test_another_engagements_binding_is_refused(self, key: str, value: str) -> None:
        _refused("replay_binding_mismatch", replay_binding={**_case().replay_binding, key: value})

    def test_another_identity_context_is_refused(self) -> None:
        binding = dict(_case().replay_binding)
        binding["identity_context"] = {**binding["identity_context"], "mode": "anonymous"}
        _refused("replay_binding_mismatch", replay_binding=binding)

    def test_the_gate_needs_the_triple_exactly_as_adjudicated(self) -> None:
        # the verifier's cleaned copies (response bodies redacted) are NOT
        # the evidence the guard adjudicated — the digests say so
        case = _case()
        _refused("adjudication_digest_mismatch", case, evidence=case.cleaned_evidence)


# ---------------------------------------------------------------------------
# CausalGuard — the one authority, bound to the same digests (never an OR)
# ---------------------------------------------------------------------------


class TestCausalGuardAloneConfirms:
    @pytest.mark.parametrize(("overrides", "word"), [
        ({"validator_result": {"decision": "REFUTED"}}, "REFUTED"),
        ({"validator_result": {"verdict": "CLEAN"}}, "CLEAN"),
        ({"validator_result": {"status": "INCONCLUSIVE"}}, "INCONCLUSIVE"),
        ({"validator_result": {"decision": "BLOCKED"}}, "BLOCKED"),
        ({"oracle_decision": "REFUTED"}, "REFUTED"),
        ({"oracle_decision": "CLEAN"}, "CLEAN"),
    ])
    def test_a_recorded_validator_word_in_conflict_with_causal_guard_refuses(
        self, overrides: dict[str, Any], word: str,
    ) -> None:
        case = _case()
        bundle = rebuilt(case, **overrides)
        assert bundle.verify_seal() is True
        # the audit-key holder presents a CONSISTENT engagement binding (it
        # records the oracle word too) — the conflict check still refuses
        binding = dict(case.replay_binding)
        if "oracle_decision" in overrides:
            binding["oracle_decision"] = overrides["oracle_decision"]
        error = _refused(
            "validator_conflicts_with_causal_guard", case, bundle=bundle,
            replay_binding=binding_for(bundle, binding))
        assert word in error.detail

    def test_an_oracle_word_in_conflict_with_causal_guard_refuses(self) -> None:
        case = _case()
        oracle = {**case.bundle.causal_oracle, "decision": "REFUTED"}
        bundle = rebuilt(case, causal_oracle=oracle)
        _refused("validator_conflicts_with_causal_guard", case, bundle=bundle)

    def test_a_validator_word_never_outvotes_the_guard_the_or_is_dead(self) -> None:
        # the exact pre-UM-DR-58 failure: the validator word says CONFIRMED
        # while the sealed CausalGuard verdict says REFUTED — the old
        # builder printed "proven"; the gate refuses
        case = _case()
        oracle = {**case.bundle.causal_oracle,
                  "decision": "CONFIRMED",
                  "causal_guard": {**_guard(case.bundle), "verdict": "REFUTED",
                                   "causal_signal": False}}
        bundle = rebuilt(case, validator_result={"decision": "CONFIRMED"},
                         oracle_decision="CONFIRMED", causal_oracle=oracle)
        assert bundle.verify_seal() is True
        error = _refused("causal_guard_not_confirmed", case, bundle=bundle)
        assert "REFUTED" in error.detail

    def test_a_bundle_without_a_guard_adjudication_is_refused(self) -> None:
        case = _case()
        oracle = {name: value for name, value in case.bundle.causal_oracle.items()
                  if name != "causal_guard"}
        bundle = rebuilt(case, validator_result={"decision": "CONFIRMED"}, causal_oracle=oracle)
        _refused("no_causal_guard_adjudication", case, bundle=bundle)

    def test_an_adjudication_that_does_not_name_the_authority_is_refused(self) -> None:
        case = _case()
        oracle = {**case.bundle.causal_oracle,
                  "causal_guard": {**_guard(case.bundle), "authority": "report-builder.says.so"}}
        bundle = rebuilt(case, validator_result={"decision": "CONFIRMED"}, causal_oracle=oracle)
        _refused("no_causal_guard_adjudication", case, bundle=bundle)

    def test_altered_evidence_under_the_original_adjudication_is_refused(self) -> None:
        case = _case()
        baseline, _candidate, control = case.evidence
        triple = (baseline, patched_candidate(), control)
        bundle = rebuilt(case, payloads=triple)
        assert bundle.verify_seal() is True
        error = _refused("adjudication_digest_mismatch", case, bundle=bundle, evidence=triple)
        assert "not the evidence that was adjudicated" in error.detail

    def test_a_sealed_confirmed_word_and_matching_digests_around_patched_evidence_is_refused(
        self,
    ) -> None:
        # the strongest shape: the audit-key holder recomputes the guard's
        # digests for the PATCHED target (where the boundary is enforced)
        # and seals a CONFIRMED verdict over them. The digests now match —
        # so only the RE-ADJUDICATION can refuse it
        case = _case()
        baseline, _candidate, control = case.evidence
        triple = (baseline, patched_candidate(), control)
        measured = adjudicate_with_causal_guard(
            *triple, vulnerability_class="IDOR",
            identity_context=dict(case.bundle.identity_context)).to_dict()
        assert measured["verdict"] != "CONFIRMED"  # the patched target does not confirm
        forged = {**_guard(case.bundle), "verdict": "CONFIRMED", "causal_signal": True,
                  "confidence": measured["confidence"],
                  "evidence_digests": measured["evidence_digests"],
                  "guard_observation_digests": measured["guard_observation_digests"]}
        bundle = rebuilt(case, payloads=triple, validator_result={"decision": "CONFIRMED"},
                         oracle_decision="CONFIRMED",
                         causal_oracle={**case.bundle.causal_oracle, "causal_guard": forged})
        assert bundle.verify_seal() is True
        error = _refused("causal_guard_not_confirmed", case, bundle=bundle, evidence=triple)
        assert "re-adjudicating the replayed evidence yields" in error.detail
        assert measured["verdict"] in error.detail

    def test_altered_sealed_guard_digests_are_refused(self) -> None:
        case = _case()
        guard = _guard(case.bundle)
        digests = dict(guard["evidence_digests"])
        digests[next(iter(digests))] = "sha256:" + "4" * 64
        oracle = {**case.bundle.causal_oracle,
                  "causal_guard": {**guard, "evidence_digests": digests}}
        bundle = rebuilt(case, causal_oracle=oracle)
        _refused("adjudication_digest_mismatch", case, bundle=bundle)


# ---------------------------------------------------------------------------
# semantics — the claim must be constructible from the evidence
# ---------------------------------------------------------------------------


class TestTheClaimIsGroundedInTheEvidence:
    @pytest.mark.parametrize(("builder", "reason"), [
        (_edited(steps=()), "step_request_digest_unbound"),
        (_single_step(request_digest="sha256:" + "f" * 64), "step_request_digest_unbound"),
        (_single_step(request_digest="md5:deadbeef"), "step_request_digest_unbound"),
        (_single_step(method="POST"), "step_request_digest_unbound"),
        (_single_step(url=f"{LAB_ORIGIN}/api/invoices/INV-Z-999"), "step_target_mismatch"),
        (_single_step(url="http://attacker.example/api/invoices/INV-A-101"),
         "step_target_mismatch"),
        (_single_step(url="http://127.0.0.1:9778/api/invoices/INV-A-101"), "step_target_mismatch"),
        (_edited(expected="the same sentence", actual="the same sentence"),
         "expected_actual_not_explicit"),
        (_edited(remediation="TBD"), "placeholder_field"),
        (_edited(remediation="See above."), "placeholder_field"),
        (_edited(preconditions=""), "placeholder_field"),
        (_edited(limitations="<describe limitations here>"), "placeholder_field"),
        (_edited(remediation="Validate all input on the server side, keep every dependency current "
                             "and log all access to the application."),
         "remediation_not_root_cause_specific"),
        (_edited(severity="catastrophic"), "severity_unjustified"),
        (_edited(severity=""), "severity_unjustified"),
        (_edited(severity_justification="IDOR"), "severity_unjustified"),
        (_edited(severity_justification="a foreign user read another user's invoice; the "
                                        "identifiers are sequential and the data is financial"),
         "severity_unjustified"),
        (_edited(identity_role="administrator"), "identity_role_ungrounded"),
        (_edited(identity_role="unauthenticated internet client"), "identity_role_ungrounded"),
    ])
    def test_an_ungrounded_claim_is_refused_by_name(
        self, builder: ClaimBuilder, reason: str,
    ) -> None:
        error = _refused(reason, claim=builder(_case()))
        assert error.detail

    def test_a_step_naming_a_digest_the_bundle_did_not_record_is_refused(self) -> None:
        case = _case()
        claim = replace(valid_claim(case), steps=(
            ReplayStep("GET", case.evidence[0]["request_url"], "sha256:" + "5" * 64),))
        _refused("step_request_digest_unbound", case, claim=claim)

    def test_the_report_states_the_sealed_identity_role(self) -> None:
        report = _gate(claim=_edited(identity_role="")(_case())).report
        assert "foreign-user" in report.identity_role

    def test_an_empty_identity_role_is_filled_from_the_sealed_context(self) -> None:
        claim = _edited(identity_role="")(_case())
        trust = _gate(claim=claim)
        assert trust.checks["semantics_verified"] is True
        assert "the engagement's synthetic identity" in trust.report.identity_role


# ---------------------------------------------------------------------------
# exports carry the measured trust facts
# ---------------------------------------------------------------------------


class TestTheExportsCarryTheTrustBlock:
    def test_every_export_carries_the_trust_block_and_the_attestation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _with_signing_key(monkeypatch)
        claim = valid_claim(_case())
        trust = _gate(claim=claim, review=_approved_review(claim))
        signature = trust.attestation["signature"]
        for export, name in ((export_markdown, "report.md"), (export_html, "report.html"),
                             (export_json, "report.json")):
            text = export(trust.report, tmp_path / name, trust).read_text(encoding="utf-8")
            assert "submission_ready" in text, name
            assert trust.claim_digest in text, name
            # the attestation survives the default redaction byte-for-byte
            assert signature in text, name
            assert EXPORT_IS_NOT_APPROVAL in text, name
        data = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        assert data["trust"] == trust_block(trust)
        assert data["trust"]["readiness"] == "submission_ready"
        assert data["trust"]["authenticity_key_source"] == "env_override"
        assert data["trust"]["attestation"]["public_key"] == _published_key()
        assert "## Trust (measured by the proof gate, UM-DR-58)" in (
            tmp_path / "report.md").read_text(encoding="utf-8")

    def test_a_held_back_report_says_why_in_every_export(self, tmp_path: Path) -> None:
        trust = _gate()
        for export, name in ((export_markdown, "report.md"), (export_html, "report.html"),
                             (export_json, "report.json")):
            text = export(trust.report, tmp_path / name, trust).read_text(encoding="utf-8")
            assert "human_review_required" in text, name
            for reason in trust.reasons:
                assert reason in text, name
            assert "attestation_signed=absent" in text or '"attestation_signed": false' in text

    def test_the_trust_block_holds_no_secret(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _with_signing_key(monkeypatch)
        claim = valid_claim(_case())
        block = trust_block(_gate(claim=claim, review=_approved_review(claim)))
        assert TRUSTED_TEST_KEY not in json.dumps(block)
        assert TEST_SIGNING_SEED not in json.dumps(block)
        assert set(block) == {"gate", "readiness", "reasons", "checks", "claim_digest",
                              "authenticity_key_source", "validator_decision", "attestation"}

    def test_the_export_is_still_not_an_approval(self, tmp_path: Path) -> None:
        trust = _gate()
        path = export_markdown(trust.report, tmp_path / "report.md", trust)
        assert EXPORT_IS_NOT_APPROVAL in path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# the HMAC key lifecycle
# ---------------------------------------------------------------------------


def _key(key_id: str, secret: str = SECRET_1, **window: Any) -> dict[str, Any]:
    return {"key_id": key_id, "secret": secret, **window}


def _ring(active: str, *keys: dict[str, Any]) -> str:
    return json.dumps({"active": active, "keys": list(keys)})


def _sealed(**options: Any) -> ProofBundle:
    return build_proof_bundle(
        engagement_id="umdr58-key-lifecycle", finding_id="finding-1",
        evidence=({"status": 200},), evidence_refs=("ref-1",), **options).seal(actor="test")


class TestTheKeyLifecycle:
    def test_the_active_key_id_is_written_into_the_bundle(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(audit_keys.KEYRING_ENV, _ring("audit-k1", _key("audit-k1")))
        bundle = _sealed()
        assert bundle.authenticity_key_version == "audit-k1"
        assert bundle.authenticity_algorithm == "hmac_sha256_v1"
        assert bundle.authenticity_tag is not None and bundle.verify_seal() is True
        assert SECRET_1 not in bundle.model_dump_json()

    def test_rotation_keeps_old_bundles_verifiable_and_new_ones_name_the_new_key(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(audit_keys.KEYRING_ENV, _ring("audit-k1", _key("audit-k1")))
        old = _sealed()
        rotated = _ring("audit-k2", _key("audit-k1", status="retired"), _key("audit-k2", SECRET_2))
        monkeypatch.setenv(audit_keys.KEYRING_ENV, rotated)
        new = _sealed()
        assert new.authenticity_key_version == "audit-k2"
        assert old.verify_seal() is True and new.verify_seal() is True
        # a tag is bound to ITS key: the retired key does not reproduce the new tag
        ring = audit_keys.parse_keyring(rotated)
        assert not audit_keys.verify_tag(
            str(new.seal_digest), new.authenticity_tag, "audit-k1", keyring=ring)

    def test_revocation_ends_the_verifiability_of_every_bundle_sealed_under_that_key(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(audit_keys.KEYRING_ENV, _ring("audit-k1", _key("audit-k1")))
        first = _sealed()
        monkeypatch.setenv(audit_keys.KEYRING_ENV, _ring(
            "audit-k2", _key("audit-k1", status="retired"), _key("audit-k2", SECRET_2)))
        second = _sealed()
        assert first.verify_seal() and second.verify_seal()
        monkeypatch.setenv(audit_keys.KEYRING_ENV, _ring(
            "audit-k2", _key("audit-k1", status="revoked"), _key("audit-k2", SECRET_2)))
        assert first.verify_seal() is False
        assert second.verify_seal() is True
        monkeypatch.setenv(audit_keys.KEYRING_ENV, _ring("audit-k2", _key("audit-k2", SECRET_2)))
        assert first.verify_seal() is False  # an unknown key id is not authentic
        assert second.verify_seal() is True  # the key it names is still in the ring

    def test_a_key_outside_its_validity_window_neither_verifies_nor_signs(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(audit_keys.KEYRING_ENV, _ring("audit-k1", _key("audit-k1")))
        bundle = _sealed()
        assert bundle.verify_seal() is True
        for window in ({"not_before": "2999-01-01T00:00:00Z"},
                       {"not_after": "2000-01-01T00:00:00Z"}):
            ring = _ring("audit-k1", _key("audit-k1", **window))
            monkeypatch.setenv(audit_keys.KEYRING_ENV, ring)
            assert bundle.verify_seal() is False, window  # the old tag no longer verifies
            assert _sealed().authenticity_tag is None, window  # and nothing new is signed
        ring = audit_keys.parse_keyring(_ring("audit-k2", _key("audit-k1", status="retired",
                                                              not_after="2000-01-01T00:00:00Z"),
                                              _key("audit-k2", SECRET_2)))
        assert not audit_keys.verify_tag(str(bundle.seal_digest), bundle.authenticity_tag,
                                         "audit-k1", keyring=ring)  # an expired RETIRED key

    def test_a_malformed_ring_fails_closed_for_sealing_and_for_verification(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        legacy = _sealed()  # sealed with the trusted environment key, no ring
        assert legacy.verify_seal() is True
        for broken in ("{", "[]", '{"active": "k1"}'):
            monkeypatch.setenv(audit_keys.KEYRING_ENV, broken)
            # never a silent downgrade to the environment key that IS set
            sealed = _sealed()
            assert sealed.authenticity_tag is None, broken
            assert sealed.verify_seal() is False, broken
            assert legacy.verify_seal() is False, broken

    def test_an_empty_ring_variable_means_no_ring(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(audit_keys.KEYRING_ENV, "   ")
        assert audit_keys.load_keyring() is None
        assert _sealed().verify_seal() is True

    def test_without_a_ring_the_tag_is_byte_identical_to_the_legacy_selection(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv(audit_keys.KEYRING_ENV, raising=False)
        bundle = _sealed()
        expected = "hmac_sha256:" + hmac.new(
            TRUSTED_TEST_KEY.encode("utf-8"), str(bundle.seal_digest).encode("utf-8"),
            hashlib.sha256).hexdigest()
        assert bundle.authenticity_tag == expected
        assert bundle.authenticity_key_version == audit_keys.LEGACY_ENV_VERSION
        assert bundle.authenticity_algorithm == "hmac_sha256_v1"

    def test_without_a_ring_and_without_the_override_the_settings_key_signs(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv(audit_keys.KEYRING_ENV, raising=False)
        monkeypatch.delenv(audit_keys.LEGACY_ENV, raising=False)
        bundle = _sealed()
        assert bundle.authenticity_key_version == audit_keys.LEGACY_SETTINGS_VERSION
        assert bundle.verify_seal() is True

    def test_the_hard_coded_fallback_is_long_enough_for_a_length_check_and_is_still_public(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # the out-of-the-box dev/lab configuration: the fallback key passes
        # every length check (a length check alone would have trusted it) —
        # only the trust label names it
        monkeypatch.setenv("AUDIT_SECRET_KEY", "")
        get_settings.cache_clear()
        try:
            from webpent.utils.crypto import _get_audit_key

            assert len(_get_audit_key()) >= 32
            assert audit_keys.seal_key_source(env={}) == audit_keys.DEVELOPMENT_FALLBACK
        finally:
            get_settings.cache_clear()

    @pytest.mark.parametrize("settings_key", [None, b"", b"too-short"])
    def test_a_missing_or_weak_settings_key_signs_nothing(self, settings_key: Any) -> None:
        tag, algorithm, version = audit_keys.legacy_seal_tag(
            "sha256:" + "a" * 64, env_key=None, settings_key=lambda: settings_key)
        assert (tag, algorithm, version) == (None, None, None)

    def test_a_weak_environment_override_is_not_a_key(self) -> None:
        assert audit_keys.legacy_seal_tag(
            "sha256:" + "a" * 64, env_key="short", settings_key=lambda: b"x" * 32)[2] \
            == audit_keys.LEGACY_SETTINGS_VERSION
        assert audit_keys.seal_key_source(
            {audit_keys.LEGACY_ENV: "short"}) != audit_keys.ENV_OVERRIDE

    @pytest.mark.parametrize(("document", "fragment"), [
        ("{", "not valid JSON"),
        ("[]", "must be an object"),
        ('{"keys": []}', "'active' must be a key id string"),
        ('{"active": "k1"}', "'keys' list"),
        (_ring("k1"), "holds no keys"),
        (_ring("k1", _key("k1"), _key("k1")), "duplicate key id 'k1'"),
        (_ring("k1", _key("k1"), _key("k2")), "exactly one active key"),
        (_ring("k2", _key("k1", status="retired")), "exactly one active key"),
        (_ring("k1", _key("k1", secret="short")), "'secret' must be a string of at least 32"),
        (_ring("k1", _key("k1", status="lost")), "'status' must be one of"),
        (_ring("k1", _key("k1", not_before="yesterday")), "not an ISO-8601 instant"),
        (_ring("k1", _key("k1", not_before="2026-12-02T00:00:00Z",
                          not_after="2026-12-01T00:00:00Z")),
         "'not_after' precedes 'not_before'"),
        (_ring("k1", {"secret": SECRET_1}), "'key_id' must be"),
        (_ring("k1", _key("bad id with spaces")), "'key_id' must be"),
        (_ring("k1", _key("k" * 33)), "'key_id' must be"),
        (_ring("k1", "not an object"), "entry 0 is not an object"),
    ])
    def test_a_ring_is_validated_by_key_id_and_never_by_secret(
        self, document: str, fragment: str,
    ) -> None:
        with pytest.raises(AuditKeyringError) as info:
            audit_keys.parse_keyring(document)
        assert fragment in str(info.value)
        assert SECRET_1 not in str(info.value)

    def test_trust_labels_name_the_key_that_made_the_tag(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        ring = audit_keys.parse_keyring(_ring("k1", _key("k1"), _key("k0", status="retired")))
        assert audit_keys.trust_label("k1", keyring=ring) == audit_keys.KEYRING
        assert audit_keys.trust_label("k0", keyring=ring) == audit_keys.KEYRING
        assert audit_keys.trust_label("k9", keyring=ring) == "unknown_key"
        assert audit_keys.trust_label(None, keyring=ring) == "unknown_key"
        assert audit_keys.trust_label(audit_keys.LEGACY_ENV_VERSION) == audit_keys.ENV_OVERRIDE
        assert audit_keys.trust_label("anything-else") == "unknown_key"
        # the settings key: the suite's test key is a configured key; a public
        # default is public whatever its length
        assert audit_keys.trust_label(
            audit_keys.LEGACY_SETTINGS_VERSION, env={}) == audit_keys.SETTINGS
        for public in ("webpent-dev-audit-key-change-in-production",
                       "CHANGE-ME-generate-a-random-secret", ""):
            monkeypatch.setenv("AUDIT_SECRET_KEY", public)
            get_settings.cache_clear()
            assert audit_keys.seal_key_source(env={}) == audit_keys.DEVELOPMENT_FALLBACK, public

    def test_the_ring_never_shows_a_secret(self) -> None:
        ring = audit_keys.parse_keyring(_ring("k1", _key("k1")))
        assert SECRET_1 not in repr(ring) and SECRET_1 not in str(ring)
        assert SECRET_1 not in repr(ring.keys[0])
