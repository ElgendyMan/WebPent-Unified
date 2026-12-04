"""UM-DR-57 (W4, E2) — the bounty report generated from a ProofBundle.

The report template's fourteen mandatory fields (the owner's closing
directive, section G3 of the AgntX mission): Title (non-exaggerated),
Type/Root Cause, Affected Asset, Preconditions, Identity/Role, Steps
to Reproduce (within authorization), Expected vs Actual,
Baseline/Negative Control, Evidence References, Impact (proven, not
assumed), Severity (with justification, no CVSS — named as policy),
Remediation, Limitations/Unknowns, Replay Status.

Law: the report is generated ONLY from a sealed ProofBundle with at
least one evidence reference — an unsealed bundle or an evidence-less
one is refused by name (``ValueError``), because a report whose claims
are not bound to sealed evidence is exactly the fabricated-report
failure this contract exists to prevent. Impact is DERIVED from the
bundle's validator result and CausalGuard decision — never assumed
from the vulnerability class.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from webpent.models.proof_bundle import ProofBundle

#: the fourteen mandatory fields, in template order — every one must be
#: non-empty in a generated report (the constructor gate enforces it)
MANDATORY_FIELDS: tuple[str, ...] = (
    "title",
    "type_root_cause",
    "affected_asset",
    "preconditions",
    "identity_role",
    "steps_to_reproduce",
    "expected_vs_actual",
    "baseline_negative_control",
    "evidence_references",
    "impact",
    "severity",
    "remediation",
    "limitations_unknowns",
    "replay_status",
)

#: the severity policy line, named in every generated report
NO_CVSS_NOTE = "CVSS not computed by policy — severity is justified by the measured evidence alone"

#: the replay status vocabulary (the window's honest vocabulary)
REPLAY_STATUSES = ("deterministic_replay_ready", "needs_human_review",
                   "not_recorded")


@dataclass(frozen=True)
class BountyReport:
    """The fourteen-field bounty report — every field evidence-bound."""

    title: str
    type_root_cause: str
    affected_asset: str
    preconditions: str
    identity_role: str
    steps_to_reproduce: str
    expected_vs_actual: str
    baseline_negative_control: str
    evidence_references: str
    impact: str
    severity: str
    remediation: str
    limitations_unknowns: str
    replay_status: str
    bundle_id: str = ""
    engagement_id: str = ""
    bundle_seal_digest: str = ""

    def __post_init__(self) -> None:
        missing = [
            name for name in MANDATORY_FIELDS
            if not str(getattr(self, name)).strip()]
        if missing:
            raise ValueError(
                "the bounty report violates its contract — missing "
                f"mandatory field(s): {', '.join(missing)}")
        if NO_CVSS_NOTE not in self.severity:
            raise ValueError(
                "the severity field must name the no-CVSS policy "
                f"('{NO_CVSS_NOTE}') — a bare score is not a severity")
        if self.replay_status not in REPLAY_STATUSES:
            raise ValueError(
                f"replay_status {self.replay_status!r} is not one of the "
                f"honest statuses: {', '.join(REPLAY_STATUSES)}")

    def to_markdown(self) -> str:
        """The report as the submission-shaped Markdown document."""
        lines = [
            "# " + self.title,
            "",
            f"- **Bundle:** `{self.bundle_id}` "
            f"(seal `{self.bundle_seal_digest[:16]}…`)",
            f"- **Engagement:** `{self.engagement_id}`",
            "",
            "## Type / Root Cause",
            self.type_root_cause,
            "",
            "## Affected Asset",
            self.affected_asset,
            "",
            "## Preconditions",
            self.preconditions,
            "",
            "## Identity / Role",
            self.identity_role,
            "",
            "## Steps to Reproduce (within authorization)",
            self.steps_to_reproduce,
            "",
            "## Expected vs Actual",
            self.expected_vs_actual,
            "",
            "## Baseline / Negative Control",
            self.baseline_negative_control,
            "",
            "## Evidence References",
            self.evidence_references,
            "",
            "## Impact (proven, not assumed)",
            self.impact,
            "",
            "## Severity",
            self.severity,
            "",
            "## Remediation",
            self.remediation,
            "",
            "## Limitations / Unknowns",
            self.limitations_unknowns,
            "",
            "## Replay Status",
            f"`{self.replay_status}`",
            "",
        ]
        return "\n".join(lines)


def _validator_words(bundle: ProofBundle) -> dict[str, Any]:
    return dict(bundle.validator_result or {})


def from_bundle(bundle: ProofBundle) -> BountyReport:
    """Generate the report from a sealed, evidence-carrying ProofBundle.

    The impact is DERIVED from the bundle's validator result and causal
    oracle decision — a bundle with no validator decision yields the
    honest limitation line, never an assumed impact.
    """
    if not bundle.sealed or not bundle.seal_digest:
        raise ValueError(
            f"bundle {bundle.bundle_id!r} is NOT sealed — a bounty report "
            "is generated only from sealed evidence")
    if not bundle.evidence_refs:
        raise ValueError(
            f"bundle {bundle.bundle_id!r} carries no evidence references "
            "— a report without evidence references is exactly the "
            "fabrication this contract forbids")
    validator = _validator_words(bundle)
    oracle_decision = str(
        (bundle.causal_oracle or {}).get("decision")
        or bundle.oracle_decision or "").strip()
    validator_words = str(
        validator.get("verdict") or validator.get("decision")
        or validator.get("status") or "").strip()
    proven = bool(oracle_decision.upper() == "CONFIRMED"
                  or validator_words.upper() == "CONFIRMED")
    impact = (
        f"proven by the adjudicated evidence: CausalGuard decision "
        f"'{oracle_decision or 'not_recorded'}', validator verdict "
        f"'{validator_words or 'not_recorded'}'"
        if proven else
        "NOT proven by the current evidence: the bundle's adjudication "
        f"records CausalGuard decision '{oracle_decision or 'not_recorded'}' "
        f"and validator verdict '{validator_words or 'not_recorded'}' — "
        "the impact is stated as measured, never assumed")
    replay = str(
        (bundle.replay_metadata or {}).get("status") or "not_recorded")
    replay_status = replay if replay in REPLAY_STATUSES else (
        "deterministic_replay_ready" if (
            (bundle.replay_metadata or {}).get("deterministic")
            is True) else "needs_human_review")
    target_name = str(
        bundle.target_identity or bundle.target_fingerprint
        or "the declared target").replace("\n", " ")
    vuln_class = str(
        bundle.vulnerability_class or "unclassified").replace("\n", " ")
    return BountyReport(
        title=(f"[{vuln_class}] {bundle.finding_id} on {target_name}"),
        type_root_cause=str(
            bundle.vulnerability_class or "unclassified"),
        affected_asset=str(
            bundle.target_identity or bundle.target_fingerprint
            or "the declared target"),
        preconditions=str(
            (bundle.scope_context or {}).get("preconditions")
            or "the engagement's declared preconditions "
            "(see the sealed Scope Manifest)"),
        identity_role=str(
            (bundle.identity_context or {}).get("role")
            or "the engagement's declared synthetic identity "
            "(owner-controlled, created through the target's own "
            "public features)"),
        steps_to_reproduce="see the bundle's recorded request/response "
        "digests and evidence references — replay stays within the "
        "engagement's authorization (the sealed Scope Manifest)",
        expected_vs_actual=str(
            f"expected: the access control holds for this identity; "
            f"actual as adjudicated: {validator_words or 'not_recorded'}"),
        baseline_negative_control=str(
            f"baseline digest {bundle.baseline_digest or 'not_recorded'}; "
            f"negative control digest "
            f"{bundle.negative_control_digest or 'not_recorded'}"),
        evidence_references="\n".join(
            f"- `{ref}`" for ref in bundle.evidence_refs),
        impact=impact,
        severity=str(
            f"{validator_words or 'unadjudicated'} — justified by the "
            f"measured evidence alone; {NO_CVSS_NOTE}"),
        remediation="remediation guidance follows the confirmed root "
        "cause — see the type field; guidance is advisory until the "
        "vendor confirms",
        limitations_unknowns=("limitations: the evidence is scoped to the engagement's "
            "declared assets and identity; unknowns: replay fidelity "
            "outside the recorded digests"),
        replay_status=replay_status,
        bundle_id=bundle.bundle_id,
        engagement_id=bundle.engagement_id,
        bundle_seal_digest=str(bundle.seal_digest or ""),
    )
