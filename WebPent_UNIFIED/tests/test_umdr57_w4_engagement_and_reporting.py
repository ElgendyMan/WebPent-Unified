"""UM-DR-57 (W4) — the engagement scope-seal contract, the
ProofBundle-generated bounty report contract, and the export's default
redaction + evidence-pack contract.

The three laws under test:
  E1  the Scope Manifest is sealed (SHA-256 over canonical JSON), a
      tampered or unsealed manifest authorizes nothing, and a target
      outside the manifest is refused BY NAME (ScopeViolation);
  E2  the report carries its fourteen mandatory fields, refuses an
      unsealed, self-declared-sealed, evidence-less or refuted bundle by
      name, states severity with the no-CVSS policy, and derives impact
      from the ADJUDICATED evidence (never assumed);
  E3  the export redacts BY DEFAULT (a session cookie riding in the
      evidence text is masked in Markdown, HTML and JSON alike), never
      sends anything (files only), and the evidence pack manifests
      every file's SHA-256.

UM-DR-58 (P0-1) re-bound E2 — strengthened, not weakened. The W4 fixture
was a bundle that merely SAID ``sealed=True`` with a made-up digest, and
the builder printed "proven" from the bundle's own ``CONFIRMED`` words:
the exact hole the proof gate closes. Every W4 assertion now runs on a
REAL confirmed proof (``tests.umdr58_proof_fixture``: CausalGuard-adjudicated,
verifier-sealed), and the old "NOT proven" rendering is gone by law — a
refuted or conflicting bundle is refused by reason code, never rendered.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.umdr58_proof_fixture import (
    ConfirmedCase,
    binding_for,
    confirmed_case,
    rebuilt,
    valid_claim,
)
from webpent.engagement import (
    UMDR57_LAB_PROFILE,
    EngagementProfile,
    ScopeManifest,
    ScopeViolation,
    require_in_scope,
)
from webpent.models.proof_bundle import ProofBundle
from webpent.reporting import (
    MANDATORY_FIELDS,
    BountyReport,
    ReportRefusedError,
    TrustedReport,
    build_evidence_pack,
    export_html,
    export_json,
    export_markdown,
    from_bundle,
)
from webpent.reporting.bounty_report import NO_CVSS_NOTE
from webpent.utils import audit_keys

A_COOKIE = "JSESSIONID=fixture-0123456789abcdef"


@pytest.fixture(autouse=True)
def _one_trusted_audit_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """A named, trusted audit key (no keyring) — the gate refuses the public development key."""
    monkeypatch.setenv(
        audit_keys.LEGACY_ENV, "test-only-umdr57-w4-report-gate-audit-key-0123456789")
    monkeypatch.delenv(audit_keys.KEYRING_ENV, raising=False)


def _manifest() -> ScopeManifest:
    return ScopeManifest.seal(UMDR57_LAB_PROFILE)


def _case() -> ConfirmedCase:
    return confirmed_case()


def _gate(case: ConfirmedCase) -> TrustedReport:
    return from_bundle(case.bundle, case.evidence, claim=valid_claim(case), **case.gate_kwargs)


def _gate_any(
    bundle: ProofBundle, evidence: object = (), replay_binding: dict[str, object] | None = None,
) -> TrustedReport:
    """Hand the gate an arbitrary bundle (what it must refuse) with real claim/control arguments."""
    case = _case()
    return from_bundle(
        bundle, evidence, negative_control=case.negative_control, claim=valid_claim(case),
        replay_binding={} if replay_binding is None else replay_binding)


def _self_declared_bundle(**overrides: object) -> ProofBundle:
    """The pre-UM-DR-58 W4 fixture: a bundle that only SAYS it is sealed and confirmed."""
    fields: dict[str, object] = {
        "engagement_id": "umdr57-lab-closing",
        "finding_id": "finding-fixture-0001",
        "evidence_refs": ("battery31/run_files/webgoat_authwall.json",),
        "sealed": True,
        "seal_digest": "sha256:" + "a" * 64,
        "vulnerability_class": "broken_access_control",
        "target_identity": "http://127.0.0.1:8080/WebGoat",
        "validator_result": {"verdict": "CONFIRMED"},
        "causal_oracle": {"decision": "CONFIRMED"},
        "replay_metadata": {"status": "deterministic_replay_ready"},
    }
    fields.update(overrides)
    return ProofBundle(**fields)  # type: ignore[arg-type]


class TestTheSealedScopeManifest:
    def test_the_profile_projects_to_a_verifiable_seal(self) -> None:
        manifest = _manifest()
        assert manifest.verify_seal() is True
        assert manifest.engagement_type == "Lab"
        assert manifest.authorization_source == "lab owner"
        assert len(manifest.rules_of_engagement) >= 12
        assert manifest.request_budget >= 300

    def test_a_tampered_manifest_authorizes_nothing(self) -> None:
        tampered = ScopeManifest(
            **{**_manifest().__dict__, "in_scope_assets": (
                "http://example.com",)})
        assert tampered.verify_seal() is False
        with pytest.raises(ScopeViolation, match="seal does NOT verify"):
            require_in_scope("http://example.com", tampered)

    def test_the_guard_refuses_an_out_of_scope_target_by_name(self) -> None:
        with pytest.raises(ScopeViolation, match="OUT OF SCOPE"):
            require_in_scope("http://example.com/x", _manifest())

    def test_the_guard_accepts_every_in_scope_lab(self) -> None:
        for target in ("http://127.0.0.1:3000/#/search?q=1",
                       "http://127.0.0.1:8080/WebGoat/login",
                       "http://127.0.0.1/login.php",
                       "http://127.0.0.1:80/anything"):
            require_in_scope(target, _manifest())

    def test_the_same_host_on_a_foreign_port_is_out_of_scope(self) -> None:
        with pytest.raises(ScopeViolation):
            require_in_scope("http://127.0.0.1:9999/", _manifest())

    def test_the_seal_is_deterministic_and_content_bound(self) -> None:
        first = ScopeManifest.seal(UMDR57_LAB_PROFILE)
        second = ScopeManifest.seal(UMDR57_LAB_PROFILE)
        assert first.seal_digest == second.seal_digest
        different = ScopeManifest.seal(EngagementProfile(
            engagement_id="umdr57-lab-closing", request_budget=301))
        assert different.seal_digest != first.seal_digest


class TestTheBountyReportContract:
    def test_the_report_carries_its_fourteen_mandatory_fields(self) -> None:
        case = _case()
        report = _gate(case).report
        for name in MANDATORY_FIELDS:
            assert str(getattr(report, name)).strip(), f"missing {name}"
        assert report.bundle_seal_digest == case.bundle.seal_digest
        assert report.engagement_id == case.bundle.engagement_id

    def test_an_unsealed_bundle_is_refused_by_name(self) -> None:
        with pytest.raises(ReportRefusedError) as info:
            _gate_any(_self_declared_bundle(sealed=False, seal_digest=None))
        assert info.value.reason == "bundle_not_sealed"

    def test_a_self_declared_seal_is_refused_by_name(self) -> None:
        # sealed=True with a made-up digest and CONFIRMED words: the W4
        # fixture built a "proven" report from this — the gate verifies
        # the seal instead of reading the flag
        with pytest.raises(ReportRefusedError) as info:
            _gate_any(_self_declared_bundle())
        assert info.value.reason == "seal_verification_failed"

    def test_an_evidence_less_bundle_is_refused_by_name(self) -> None:
        case = _case()
        evidence_less = rebuilt(case, evidence_refs=())
        assert evidence_less.verify_seal() is True
        with pytest.raises(ReportRefusedError) as info:
            _gate_any(evidence_less, case.evidence,
                      binding_for(evidence_less, case.replay_binding))
        assert info.value.reason == "bundle_not_usable"
        assert "no evidence references" in info.value.detail

    def test_severity_names_the_no_cvss_policy(self) -> None:
        report = _gate(_case()).report
        assert NO_CVSS_NOTE in report.severity

    def test_impact_is_derived_not_assumed(self) -> None:
        case = _case()
        confirmed = _gate(case).report
        assert "proven by the adjudicated evidence" in confirmed.impact
        # a REFUTED validator word is not rendered as "NOT proven" any more:
        # it conflicts with the adjudicated CONFIRMED digests and refuses
        refuted = rebuilt(case, validator_result={"decision": "REFUTED"})
        with pytest.raises(ReportRefusedError) as info:
            _gate_any(refuted, case.evidence, binding_for(refuted, case.replay_binding))
        assert info.value.reason == "validator_conflicts_with_causal_guard"

    def test_the_word_proven_never_comes_from_the_bundle_prose(self) -> None:
        # the exact W4 shape — validator word CONFIRMED, CausalGuard word
        # REFUTED — used to print "proven" through an OR
        case = _case()
        guard = dict(case.bundle.causal_oracle["causal_guard"])
        oracle = {**case.bundle.causal_oracle, "decision": "CONFIRMED",
                  "causal_guard": {**guard, "verdict": "REFUTED", "causal_signal": False}}
        forged = rebuilt(case, validator_result={"decision": "CONFIRMED"},
                         oracle_decision="CONFIRMED", causal_oracle=oracle)
        with pytest.raises(ReportRefusedError) as info:
            _gate_any(forged, case.evidence, binding_for(forged, case.replay_binding))
        assert info.value.reason == "causal_guard_not_confirmed"

    def test_the_constructor_refuses_any_missing_field_by_name(self) -> None:
        kwargs = dict.fromkeys(MANDATORY_FIELDS, "x")
        kwargs["severity"] = f"x — {NO_CVSS_NOTE}"
        kwargs["replay_status"] = "needs_human_review"
        for missing in ("title", "impact", "remediation"):
            with pytest.raises(ValueError, match=missing):
                BountyReport(**{**kwargs, missing: ""})

    def test_the_markdown_renders_every_section(self) -> None:
        text = _gate(_case()).report.to_markdown()
        for heading in ("Type / Root Cause", "Affected Asset",
                        "Preconditions", "Identity / Role",
                        "Steps to Reproduce", "Expected vs Actual",
                        "Baseline / Negative Control", "Evidence References",
                        "Impact", "Severity", "Remediation",
                        "Limitations / Unknowns", "Replay Status"):
            assert heading in text, f"missing section {heading}"


class TestTheExportRedactsByDefault:
    def _leaky_report(self) -> BountyReport:
        # a report whose free-text field carries a session value: the
        # EXPORT must redact it by default, whatever produced it
        kwargs = dict.fromkeys(MANDATORY_FIELDS, "text")
        kwargs["identity_role"] = f"the observed session {A_COOKIE}"
        kwargs["severity"] = f"high — {NO_CVSS_NOTE}"
        kwargs["replay_status"] = "needs_human_review"
        return BountyReport(**kwargs)

    def test_the_cookie_value_never_reaches_any_export_format(
            self, tmp_path: Path) -> None:
        report = self._leaky_report()
        md = export_markdown(report, tmp_path / "report.md")
        html = export_html(report, tmp_path / "report.html")
        js = export_json(report, tmp_path / "report.json")
        for path in (md, html, js):
            text = path.read_text(encoding="utf-8")
            assert "fixture-0123456789abcdef" not in text, (
                f"a session value leaked into {path.name}")
        payload = json.loads(js.read_text(encoding="utf-8"))
        assert "fixture-0123456789abcdef" not in payload["identity_role"]

    def test_every_export_names_export_is_not_approval(
            self, tmp_path: Path) -> None:
        report = self._leaky_report()
        md = export_markdown(report, tmp_path / "r.md")
        html = export_html(report, tmp_path / "r.html")
        js = export_json(report, tmp_path / "r.json")
        for path in (md, html, js):
            assert "NOT an approval" in path.read_text(encoding="utf-8")

    def test_a_gate_built_report_is_exported_with_its_trust_facts(
            self, tmp_path: Path) -> None:
        trust = _gate(_case())
        path = export_json(trust.report, tmp_path / "trusted.json", trust)
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload["trust"]["gate"] == "webpent.reporting.proof_trust.build_trusted_report"
        assert payload["trust"]["checks"]["seal_verified"] is True
        assert "NOT an approval" in payload["export_note"]

    def test_the_evidence_pack_manifests_every_file_hash(
            self, tmp_path: Path) -> None:
        source = tmp_path / "evidence.txt"
        source.write_text(A_COOKIE + "\n", encoding="utf-8")
        manifest_path = build_evidence_pack(
            [source], tmp_path / "pack")
        manifest = json.loads(
            manifest_path.read_text(encoding="utf-8"))
        assert manifest["file_count"] == 1
        entry = manifest["files"][0]
        assert entry["file"] == "evidence.txt"
        assert entry["bytes"] == len(A_COOKIE) + 1
        assert len(entry["sha256"]) == 64
        import hashlib
        digest = hashlib.sha256(
            (tmp_path / "pack/evidence.txt").read_bytes()).hexdigest()
        assert entry["sha256"] == digest
        assert "NOT an approval" in manifest["note"]

    def test_the_exports_are_files_only_no_network(self) -> None:
        # the export module imports no network client at all
        import webpent.reporting.export as export_mod
        banned = ("httpx", "requests", "socket", "urllib.request",
                  "smtplib", "aiohttp")
        source = Path(export_mod.__file__).read_text(encoding="utf-8")
        for module in banned:
            assert f"import {module}" not in source, (
                f"the export module must not import {module}")
