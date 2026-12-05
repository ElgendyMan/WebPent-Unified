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
one is refused by name, because a report whose claims are not bound to
sealed evidence is exactly the fabricated-report failure this contract
exists to prevent. Impact is DERIVED from the bundle's validator result
and CausalGuard decision — never assumed from the vulnerability class.

UM-DR-58 (P0-1) — the trust repair. ``from_bundle`` no longer reads the
bundle's prose: it goes through the proof gate
(``webpent.reporting.proof_trust``), which verifies the seal with a
trusted key, executes the replay under the engagement-side binding,
RE-ADJUDICATES the replayed evidence through CausalGuard and requires
the recomputed CONFIRMED verdict to be bound to the sealed digests. A
validator word can no longer make an impact "proven" on its own (the
old OR), the replay status is measured, and anything that fails is
refused by reason code (``ReportRefusedError``) — never rendered.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from webpent.models.proof_bundle import ProofBundle

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from webpent.reporting.proof_trust import HumanReview, ReportClaim, TrustedReport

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


def from_bundle(
    bundle: ProofBundle,
    evidence: Sequence[Mapping[str, Any]],
    *,
    negative_control: Any,
    claim: ReportClaim,
    replay_binding: Mapping[str, Any],
    review: HumanReview | None = None,
) -> TrustedReport:
    """Build the report THROUGH the proof gate and return the trusted report.

    ``evidence`` is the recorded triple (baseline, candidate, negative
    control) the bundle's digests were computed from and
    ``negative_control`` the independent control payload; ``claim`` is
    what the report will say (every field is checked against the
    evidence); ``replay_binding`` is what the ENGAGEMENT holds — never
    copied back from the bundle.

    Raises ``ReportRefusedError`` (a ``ValueError``) with a reason code
    for every failure: an unsealed or unverifiable bundle, an
    untrusted authenticity key, a replay that does not reproduce the
    sealed digests, a CausalGuard verdict that is not CONFIRMED or is not
    bound to the same digests, a validator decision in conflict with
    CausalGuard, or a claim the evidence does not ground.
    """
    from webpent.reporting.proof_trust import build_trusted_report

    return build_trusted_report(
        bundle, evidence, negative_control=negative_control, claim=claim,
        replay_binding=replay_binding, review=review)
