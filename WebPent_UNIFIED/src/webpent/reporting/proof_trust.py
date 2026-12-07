"""UM-DR-58 (P0-1) — the report proof gate.

A bounty report is the artifact a human submits on the strength of the
system's word. Before this module the report builder trusted the bundle's
own prose: a validator word ``CONFIRMED`` made the impact "proven" even
when the sealed CausalGuard adjudication said REFUTED (an OR), the replay
status was copied from a caller-supplied flag, and nothing re-checked the
seal, the key or the binding. The gate here derives every trust-bearing
statement from measurement, in this order, and refuses by name on the
first failure:

1. **Seal** — the bundle is sealed and passes the legal path
   (``validate_proof_bundle``: SHA-256 integrity + HMAC authenticity +
   evidence references), and the authenticity key is not the public
   development key (``development_key_untrusted``).
2. **Replay** — the caller's evidence payloads reproduce the sealed
   digests under the ENGAGEMENT-side binding (engagement, finding,
   target, scope, identity, seal digest): replay is executed, never
   inferred from a ``deterministic`` flag.
3. **CausalGuard, bound to the same digests** — the gate RE-ADJUDICATES
   the replayed evidence through the one confirmation authority and
   requires the recomputed verdict to be CONFIRMED and its evidence /
   observation digests to equal the ones sealed in the bundle. The sealed
   word alone is not trusted; the recomputation alone is not trusted.
4. **Validator agreement** — a recorded class-validator decision that is
   not CONFIRMED while CausalGuard says CONFIRMED is a conflict: the
   report is refused. Never an OR.
5. **Semantics** — every reproduction step is one of the recorded
   requests (its request digest is in the bundle and its target is that
   observation's URL); expected and actual are explicit; the identity
   role is grounded in the sealed identity context; the remediation names
   the root cause; no field is a placeholder.

Readiness is then measured, not declared: ``evidence_complete`` (steps
1-5 hold), ``human_review_required`` (a class-validator decision is not
recorded, the report-signing key is not configured, or no human review
record approves THIS claim's content digest), ``submission_ready`` (all
of it: a detached Ed25519 attestation over the canonical binding digest
is signed with the report-signing key — a separate key from the HMAC
secret — so an outside party can verify the report against the published
public key without ever holding the HMAC key).

Nothing here sends anything anywhere: the gate builds a report and a
verifiable attestation; the human decides what happens to the files.
"""
from __future__ import annotations

import base64
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from webpent.cqa_v2.causal_guard import Verdict
from webpent.models.evidence import redact_sensitive, sha256_text
from webpent.models.proof_bundle import ProofBundle, validate_proof_bundle
from webpent.production.confirmation_adapter import adjudicate_with_causal_guard
from webpent.reporting.bounty_report import NO_CVSS_NOTE, BountyReport
from webpent.utils import audit_keys
from webpent.utils.audit_keys import AuditKeyringError, canonical_digest

#: the measured readiness levels, lowest to highest
READINESS = ("evidence_complete", "human_review_required", "submission_ready")
#: the authenticity-key trust labels a report may rest on
TRUSTED_KEY_SOURCES = ("keyring", "env_override", "settings")
#: the untrusted label of the public development key
UNTRUSTED_KEY_SOURCE = "development_fallback"

#: the CausalGuard authority module name, as the adapter records it
GUARD_AUTHORITY = "webpent.cqa_v2.causal_guard.guarded_causal_evaluate"

SIGNING_KEY_ENV = "WEBPENT_REPORT_SIGNING_KEY"
SIGNING_KEY_ID_ENV = "WEBPENT_REPORT_SIGNING_KEY_ID"
ATTESTATION_VERSION = "webpent.report_attestation.v1"
ATTESTATION_ALGORITHM = "ed25519"

SEVERITIES = ("informational", "low", "medium", "high", "critical")
#: the key an engagement-side replay binding must carry at minimum
REQUIRED_BINDING_KEYS = ("engagement_id", "finding_id", "target_identity", "sealed_digest")
#: the only review decision that can carry a report to ``submission_ready``
REVIEW_APPROVED = "approved_for_submission"

_PLACEHOLDER = re.compile(
    r"(?i)\b(tbd|todo|fixme|xxx+|lorem ipsum|see above|not_recorded|fill in"
    r"|placeholder|insert here|your text here)\b|【|____|<[a-z][a-z ]{2,24}>")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
#: role words a report may not assert unless the sealed identity context asserts it
_PRIVILEGED_MARKERS = ("administrator", "admin", "superuser", "root")
# Root-cause vocabulary: a remediation is specific to the class only if it names
# the mechanism that removes THAT cause. Keyed by the normalized class name.
_ROOT_CAUSE_TERMS: dict[str, tuple[str, ...]] = {
    "IDOR": ("authorization", "authorisation", "object", "owner", "idor", "bola",
             "access control", "permission"),
    "BOLA": ("authorization", "authorisation", "object", "owner", "idor", "bola",
             "access control", "permission"),
    "AUTH_BYPASS": ("authentication", "authenticat", "session", "auth bypass", "login"),
    "PRIVILEGE_DIFFERENTIAL": ("privilege", "role", "authorization", "permission"),
    "TENANT_ISOLATION": ("tenant", "isolation", "scope"),
    "SQLI": ("sql", "injection", "prepared", "parameterized", "parameterised", "bind"),
    "SQL_INJECTION": ("sql", "injection", "prepared", "parameterized", "parameterised",
                      "bind"),
    "XSS": ("escape", "encode", "encoding", "sanitize", "sanitise", "xss", "output"),
    "STORED_XSS": ("escape", "encode", "encoding", "sanitize", "sanitise", "xss",
                   "output"),
    "SSRF": ("ssrf", "allowlist", "whitelist", "egress", "url", "destination"),
    "RCE": ("command", "shell", "subprocess", "argument", "sandbox", "rce"),
    "COMMAND_INJECTION": ("command", "shell", "subprocess", "argument", "sandbox",
                          "injection"),
    "JWT_KEY_CONFUSION": ("jwt", "algorithm", "key", "signature", "verification"),
    "REQUEST_SMUGGLING": ("smuggl", "request", "parser", "front-end", "proxy", "normalize"),
    "CSV_SQLI": ("csv", "formula", "injection", "escape", "quote", "cell"),
    "SUBDOMAIN_TAKEOVER": ("subdomain", "dns", "takeover", "cname", "dangling"),
    "CLOUD_STORAGE_EXPOSURE": ("bucket", "storage", "policy", "public", "access"),
    "MASS_ASSIGNMENT": ("mass assignment", "allowlist", "whitelist", "schema",
                        "property", "field"),
    # UM-DR-59 (2026-12-06): the deterministic family report classes. Without
    # an entry the gate falls back to the upper-cased name tokens, which can
    # never match a lower-cased remediation — so every new class is named.
    "OBJECT_AUTHORIZATION": ("authorization", "authorisation", "owner", "object",
                            "access control", "permission"),
    "FUNCTION_AUTHORIZATION": ("authorization", "authorisation", "role", "privilege",
                               "permission", "function"),
    "PROPERTY_AUTHORIZATION": ("allowlist", "whitelist", "schema", "property",
                               "field", "mass assignment"),
    "STATE_INVARIANT": ("state", "invariant", "transition", "validation", "quantity",
                        "price", "balance"),
    "SQLI_DIFFERENTIAL": ("sql", "injection", "prepared", "parameterized",
                         "parameterised", "bind"),
    "XSS_EXECUTION": ("escape", "encode", "encoding", "sanitize", "sanitise", "xss",
                     "output"),
    "JWT_VALIDATION_FLOW": ("jwt", "algorithm", "key", "signature", "verification"),
}


class ReportRefusedError(ValueError):
    """The gate refused the bundle or the claim — by reason code (fail-closed)."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(
            f"report refused — {reason}: {detail}" if detail else f"report refused — {reason}")


@dataclass(frozen=True)
class ReplayStep:
    """One reproduction step — it must BE one of the recorded requests."""

    method: str
    url: str
    request_digest: str
    note: str = ""


@dataclass(frozen=True)
class ReportClaim:
    """What the caller wants the report to say; every field is checked, none trusted."""

    steps: tuple[ReplayStep, ...]
    expected: str
    actual: str
    remediation: str
    severity: str
    severity_justification: str
    preconditions: str = ""
    identity_role: str = ""
    limitations: str = ""


@dataclass(frozen=True)
class HumanReview:
    """A human's review decision, bound to the content digest of the claim reviewed."""

    reviewer_id: str
    decision: str
    reviewed_claim_digest: str
    reviewed_at: str = ""


@dataclass(frozen=True)
class TrustedReport:
    """The report plus the measured facts it rests on."""

    report: BountyReport
    readiness: str
    reasons: tuple[str, ...] = ()
    claim_digest: str = ""
    key_source: str = ""
    validator_decision: str = "not_recorded"
    attestation: dict[str, str] | None = None
    checks: dict[str, bool] = field(default_factory=dict)

    def to_markdown(self) -> str:
        return self.report.to_markdown()


def claim_digest(claim: ReportClaim) -> str:
    """``sha256:<hex>`` over the canonical JSON of the claim's content."""
    return canonical_digest(asdict(claim))


def _refuse(reason: str, detail: str = "") -> None:
    raise ReportRefusedError(reason, detail)


# ---------------------------------------------------------------------------
# key trust
# ---------------------------------------------------------------------------

def authenticity_key_source(
    bundle: ProofBundle, env: Mapping[str, str] | None = None,
) -> str:
    """The trust label of the key that verified this bundle's authenticity tag."""
    try:
        ring = audit_keys.load_keyring(env)
    except AuditKeyringError as exc:
        _refuse("keyring_misconfigured", str(exc))
    return audit_keys.trust_label(bundle.authenticity_key_version, keyring=ring, env=env)


def _check_seal(bundle: ProofBundle, env: Mapping[str, str] | None) -> str:
    if not bundle.sealed or not bundle.seal_digest:
        _refuse("bundle_not_sealed", f"bundle {bundle.bundle_id!r} is not sealed")
    if not bundle.verify_seal():
        _refuse("seal_verification_failed",
                "integrity or HMAC authenticity does not verify")
    if not validate_proof_bundle(bundle):
        _refuse("bundle_not_usable", "no evidence references or no evidence digests")
    source = authenticity_key_source(bundle, env)
    if source not in TRUSTED_KEY_SOURCES:
        _refuse("development_key_untrusted" if source == UNTRUSTED_KEY_SOURCE
                else "authenticity_key_unknown",
                f"the tag rests on the {source} key")
    return source


# ---------------------------------------------------------------------------
# replay under the engagement-side binding
# ---------------------------------------------------------------------------

def _check_replay(
    bundle: ProofBundle,
    evidence: Sequence[Mapping[str, Any]],
    negative_control: Any,
    replay_binding: Mapping[str, Any],
) -> None:
    if len(evidence) != 3 or not all(isinstance(item, Mapping) for item in evidence):
        _refuse("evidence_shape_invalid",
                "evidence must be the recorded triple (baseline, candidate, "
                f"negative_control) — {len(evidence)} payload(s) supplied")
    missing = [key for key in REQUIRED_BINDING_KEYS if not replay_binding.get(key)]
    if missing:
        _refuse("replay_binding_incomplete",
                "the engagement-side binding lacks " + ", ".join(missing))
    if not bundle.verify_replay_binding(replay_binding):
        _refuse("replay_binding_mismatch",
                "the binding does not match the sealed engagement, finding, "
                "target, scope or identity")
    if negative_control is None:
        _refuse("replay_failed", "the negative control payload is required")
    if not bundle.replay(list(evidence), negative_control, replay_context=replay_binding):
        _refuse("replay_failed",
                "the supplied payloads do not reproduce the sealed digests")


# ---------------------------------------------------------------------------
# the authority, bound to the same digests
# ---------------------------------------------------------------------------

def _validator_decision(bundle: ProofBundle) -> str:
    result = bundle.validator_result if isinstance(bundle.validator_result, Mapping) else {}
    for key in ("decision", "verdict", "status"):
        word = str(result.get(key) or "").strip().upper()
        if word:
            return word
    return "not_recorded"


def _check_authority(bundle: ProofBundle, evidence: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    oracle = bundle.causal_oracle if isinstance(bundle.causal_oracle, Mapping) else {}
    guard = oracle.get("causal_guard")
    if not isinstance(guard, Mapping):
        _refuse("no_causal_guard_adjudication",
                "the bundle seals no typed CausalGuard adjudication")
    sealed_verdict = str(guard.get("verdict") or "").upper()
    if sealed_verdict != Verdict.CONFIRMED.value:
        _refuse("causal_guard_not_confirmed",
                f"the sealed CausalGuard verdict is {sealed_verdict or 'absent'}")
    if str(guard.get("authority") or "") != GUARD_AUTHORITY:
        _refuse("no_causal_guard_adjudication",
                "the sealed adjudication does not name the CausalGuard authority")

    identity = dict(bundle.identity_context or {})
    baseline, candidate, control = evidence
    recomputed = adjudicate_with_causal_guard(
        baseline, candidate, control,
        vulnerability_class=str(bundle.vulnerability_class or "UNKNOWN").upper(),
        identity_context=identity,
        extra_context={
            "resource_owner": identity.get("resource_owner") or identity.get("expected_owner"),
        },
    )
    # binding first: the evidence handed to the gate must BE the evidence that
    # was adjudicated (its digests equal the sealed ones), whatever the verdict
    measured = recomputed.to_dict()
    for name in ("evidence_digests", "guard_observation_digests"):
        if dict(measured[name]) != dict(guard.get(name) or {}):
            _refuse("adjudication_digest_mismatch",
                    f"the sealed adjudication's {name} are not the digests of "
                    "the evidence supplied (it is not the evidence that was "
                    "adjudicated)")
    verdict = recomputed.guard_result.verdict
    if verdict is not Verdict.CONFIRMED:
        _refuse("causal_guard_not_confirmed",
                f"re-adjudicating the replayed evidence yields {verdict.value}"
                + (f" ({recomputed.guard_result.block_reason})"
                   if recomputed.guard_result.block_reason else ""))

    # an ABSENT validator decision is not a conflict (it caps readiness,
    # below); every decision that IS recorded must agree with the guard
    decision = _validator_decision(bundle)
    recorded = [str(bundle.oracle_decision or "").upper(),
                str(oracle.get("decision") or "").upper()]
    if decision != "not_recorded":
        recorded.append(decision)
    for word in recorded:
        if word and word != "CONFIRMED":
            _refuse("validator_conflicts_with_causal_guard",
                    f"CausalGuard adjudicates the same digests CONFIRMED but a "
                    f"class-validator decision records {word}")
    return {"guard": dict(guard), "validator_decision": decision,
            "confidence": recomputed.guard_result.confidence}


# ---------------------------------------------------------------------------
# semantics
# ---------------------------------------------------------------------------

def _normalized_class(name: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", str(name or "").upper()).strip("_")


def _root_cause_terms(vulnerability_class: str) -> tuple[str, ...]:
    normalized = _normalized_class(vulnerability_class)
    for key, terms in _ROOT_CAUSE_TERMS.items():
        if key in normalized.split("_") or normalized in key or key in normalized:
            return terms
    return tuple(token for token in normalized.split("_") if len(token) > 2)


def _same_request_url(left: str, right: str) -> bool:
    a, b = urlsplit(left), urlsplit(right)
    return ((a.scheme.lower(), a.netloc.lower(), a.path or "/", a.query)
            == (b.scheme.lower(), b.netloc.lower(), b.path or "/", b.query))


def _observation_url(observation: Mapping[str, Any]) -> str:
    return str(observation.get("request_url") or observation.get("url") or "")


def _check_placeholder(field_name: str, text: str) -> None:
    if not text.strip():
        _refuse("placeholder_field", f"{field_name} is empty")
    match = _PLACEHOLDER.search(text)
    if match:
        _refuse("placeholder_field", f"{field_name} carries the placeholder {match.group(0)!r}")


def _context_role(identity: Mapping[str, Any]) -> str:
    for holder in (identity, identity.get("candidate_identity"), identity.get("baseline_identity")):
        if isinstance(holder, Mapping) and str(holder.get("role") or "").strip():
            return str(holder["role"]).strip()
    return ""


def _check_semantics(bundle: ProofBundle, evidence: Sequence[Mapping[str, Any]],
                     claim: ReportClaim) -> str:
    vulnerability_class = str(bundle.vulnerability_class or "unclassified")
    for name in ("expected", "actual", "remediation", "severity_justification",
                 "preconditions", "limitations"):
        _check_placeholder(f"claim.{name}", getattr(claim, name))
    if claim.expected.strip() == claim.actual.strip():
        _refuse("expected_actual_not_explicit",
                "expected and actual are the same sentence — the differential is "
                "not stated")
    if not claim.steps:
        _refuse("step_request_digest_unbound", "the claim records no reproduction step")

    # each step IS one of the recorded observations, named by the digest the
    # bundle recorded for it: the replay (step 2) has already established
    # that the supplied payloads reproduce the sealed evidence digests, so
    # the lookup is by digest — never by position
    recorded = {
        f"sha256:{sha256_text(redact_sensitive(dict(item))[0])}": item
        for item in evidence if isinstance(item, Mapping)}
    if not recorded:
        _refuse("step_request_digest_unbound", "the bundle records no request digests")
    target = urlsplit(str(bundle.target_identity or ""))
    for index, step in enumerate(claim.steps):
        if not _DIGEST.match(step.request_digest):
            _refuse("step_request_digest_unbound",
                    f"step {index + 1}: request digest is not sha256:<64 hex>")
        observation = (
            recorded.get(step.request_digest)
            if step.request_digest in bundle.request_digests else None)
        if observation is None:
            _refuse("step_request_digest_unbound",
                    f"step {index + 1}: its request digest is not one of the "
                    "bundle's recorded requests")
        if not _same_request_url(step.url, _observation_url(observation)):
            _refuse("step_target_mismatch",
                    f"step {index + 1}: its URL is not the URL of the recorded "
                    "request it names")
        if target.scheme and target.netloc:
            step_url = urlsplit(step.url)
            if (step_url.scheme.lower(), step_url.netloc.lower()) != (
                    target.scheme.lower(), target.netloc.lower()):
                _refuse("step_target_mismatch",
                        f"step {index + 1}: it leaves the affected asset's origin")
        method = str(observation.get("request_method") or "GET").upper()
        if step.method.upper() != method:
            _refuse("step_request_digest_unbound",
                    f"step {index + 1}: the recorded request used {method}, "
                    f"not {step.method.upper()}")

    # identity role grounded in the sealed identity context
    role = _context_role(bundle.identity_context)
    identity_role = claim.identity_role or (
        "the engagement's synthetic identity bound in the sealed bundle"
        + (f" (role: {role})" if role else ""))
    lowered = identity_role.lower()
    if role and role.lower() not in lowered:
        _refuse("identity_role_ungrounded",
                f"the sealed identity context records the role {role!r}; the "
                "report must state it")
    for marker in _PRIVILEGED_MARKERS:
        if marker in lowered and marker not in role.lower():
            _refuse("identity_role_ungrounded",
                    f"the report asserts {marker!r}; the sealed identity context "
                    f"does not (role {role!r})")

    # remediation specific to the root cause
    remediation = claim.remediation.lower()
    if not any(term in remediation for term in _root_cause_terms(vulnerability_class)):
        _refuse("remediation_not_root_cause_specific",
                f"the remediation names no mechanism that removes the {vulnerability_class} "
                "root cause")
    if claim.severity.lower() not in SEVERITIES:
        _refuse("severity_unjustified",
                f"{claim.severity!r} is not one of {', '.join(SEVERITIES)}")
    if (len(claim.severity_justification.strip()) < 40
            or vulnerability_class.lower() not in claim.severity_justification.lower()):
        _refuse("severity_unjustified",
                "the severity justification must be at least 40 characters and name "
                "the adjudicated class")
    return identity_role


# ---------------------------------------------------------------------------
# the Ed25519 report attestation (detached; a separate key from the HMAC secret)
# ---------------------------------------------------------------------------

def _ed25519() -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as exc:  # pragma: no cover - declared dependency
        raise ReportRefusedError(
            "attestation_library_unavailable",
            "cryptography (Ed25519) is not importable") from exc
    return ed25519


def _ed25519_verify_errors() -> tuple[type[BaseException], ...]:
    """The exact exception types the verify boundary can raise (lazy import).

    Bad base64 raises binascii.Error (a ValueError subclass); a wrong-length
    key raises ValueError and wrong types TypeError (the same narrow pair
    sign_attestation registers); a failing signature check raises
    cryptography's InvalidSignature. Anything else — including the named
    ReportRefusedError for an unavailable library — must PROPAGATE: a
    library outage is an environment failure with its own cause, never a
    quiet `verified: False` that reads like tampering.
    """
    from cryptography.exceptions import InvalidSignature
    return (ValueError, TypeError, InvalidSignature)


def attestation_binding(
    bundle: ProofBundle, claim: ReportClaim, *, guard: Mapping[str, Any],
    validator_decision: str, key_source: str, readiness: str,
) -> dict[str, str]:
    """The canonical facts an attestation covers — all of them measured by the gate."""
    return {
        "version": ATTESTATION_VERSION,
        "bundle_id": bundle.bundle_id,
        "seal_digest": str(bundle.seal_digest),
        "authenticity_key_version": str(bundle.authenticity_key_version or ""),
        "engagement_id": bundle.engagement_id,
        "finding_id": bundle.finding_id,
        "target_identity": str(bundle.target_identity or ""),
        "vulnerability_class": str(bundle.vulnerability_class or ""),
        "guard_verdict": str(guard.get("verdict") or ""),
        "guard_evidence_digests": canonical_digest(guard.get("evidence_digests") or {}),
        "validator_decision": validator_decision,
        "key_source": key_source,
        "claim_digest": claim_digest(claim),
        "readiness": readiness,
    }


def sign_attestation(
    binding: Mapping[str, Any], *, signing_seed_b64: str, key_id: str,
) -> dict[str, str]:
    """Sign the binding's canonical digest with the report-signing key (detached).

    The signing key is an Ed25519 seed given in the environment by the
    operator; it is a DIFFERENT key from the HMAC audit secret, so the
    published public key lets an outside party verify a report without
    ever holding the secret that authenticates bundles.
    """
    try:
        seed = base64.b64decode(signing_seed_b64, validate=True)
        if len(seed) != 32:
            raise ValueError("an Ed25519 seed is 32 bytes")
        private = _ed25519().Ed25519PrivateKey.from_private_bytes(seed)
    except (ValueError, TypeError) as exc:
        raise ReportRefusedError("attestation_key_invalid", str(exc)) from exc
    digest = canonical_digest(dict(binding))
    signature = private.sign(digest.encode("utf-8"))
    public = private.public_key().public_bytes_raw()
    return {
        "version": ATTESTATION_VERSION,
        "algorithm": ATTESTATION_ALGORITHM,
        "key_id": key_id,
        "binding_digest": digest,
        "signature": base64.b64encode(signature).decode("ascii"),
        "public_key": base64.b64encode(public).decode("ascii"),
        "signed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def verify_attestation(
    binding: Mapping[str, Any], attestation: Mapping[str, Any], *, public_key_b64: str,
) -> bool:
    """Verify a detached attestation against a PUBLISHED public key.

    The verifying key is an explicit argument on purpose: it is never read
    from the attestation (a forged report would otherwise simply ship its
    own key). No HMAC secret is consulted anywhere in this function.
    """
    if (attestation.get("algorithm") != ATTESTATION_ALGORITHM
            or attestation.get("version") != ATTESTATION_VERSION):
        return False
    if canonical_digest(dict(binding)) != attestation.get("binding_digest"):
        return False
    try:
        public = _ed25519().Ed25519PublicKey.from_public_bytes(
            base64.b64decode(public_key_b64, validate=True))
        signature = base64.b64decode(str(attestation.get("signature") or ""), validate=True)
        public.verify(signature, str(attestation["binding_digest"]).encode("utf-8"))
    except _ed25519_verify_errors():
        return False
    return True


# ---------------------------------------------------------------------------
# the gate
# ---------------------------------------------------------------------------

def _compose(bundle: ProofBundle, claim: ReportClaim, *, guard: Mapping[str, Any],
             validator_decision: str, identity_role: str) -> BountyReport:
    oracle = bundle.causal_oracle if isinstance(bundle.causal_oracle, Mapping) else {}
    signals = guard.get("role_technical_signals") if isinstance(
        guard.get("role_technical_signals"), Mapping) else {}
    target_name = str(bundle.target_identity or bundle.target_fingerprint
                      or "the declared target").replace("\n", " ")
    vulnerability_class = str(bundle.vulnerability_class or "unclassified")
    steps = "\n".join(
        f"{index}. `{step.method.upper()} {step.url}` — recorded request digest "
        f"`{step.request_digest[:23]}…`"
        + (f" ({step.note})" if step.note else "")
        for index, step in enumerate(claim.steps, start=1))
    limitations = "; ".join(part for part in (
        claim.limitations.rstrip(".; "),
        "the evidence is scoped to the engagement's declared assets and identity",
        "replay fidelity outside the recorded digests is unknown",
        "severity is justified by the measured evidence alone (no CVSS by policy)",
    ) if part)
    if validator_decision == "not_recorded":
        limitations += "; no class-validator decision is recorded in the bundle"
    # a measured False is a measurement — it is printed as False, never as "absent"
    role_lines = []
    for role in ("baseline", "candidate", "negative_control"):
        measured = signals.get(role) or {}
        value = measured.get("signal")
        role_lines.append(
            f"{role}: status {measured.get('status_code') or 'unrecorded'}, signal "
            + (str(value) if value is not None else "absent"))
    return BountyReport(
        title=f"[{vulnerability_class}] {bundle.finding_id} on {target_name}",
        type_root_cause=(f"{vulnerability_class} — root cause as adjudicated: "
                         f"{str(oracle.get('basis') or 'not stated in the sealed bundle')}"),
        affected_asset=target_name,
        preconditions=claim.preconditions,
        identity_role=identity_role,
        steps_to_reproduce=(steps + "\n\nEvery step is one of the recorded requests and "
                             "stays within the engagement's authorization (the sealed "
                             "Scope Manifest)."),
        expected_vs_actual=f"expected: {claim.expected}\nactual: {claim.actual}",
        baseline_negative_control=(
            f"baseline digest {bundle.baseline_digest or 'not_recorded'}; negative "
            f"control digest {bundle.negative_control_digest or 'not_recorded'}; "
            + "; ".join(role_lines)),
        evidence_references="\n".join(
            ["- `" + ref + "`" for ref in bundle.evidence_refs]
            + [f"- guard observation digest `{role}`: `{digest}`" for role, digest in (
                guard.get("guard_observation_digests") or {}).items()]),
        impact=(f"proven by the adjudicated evidence: CausalGuard adjudicated the "
                f"replayed digests CONFIRMED (confidence "
                f"{float(guard.get('confidence') or 0.0):.2f}); class-validator "
                f"decision '{validator_decision}'"),
        severity=(f"{claim.severity.lower()} — justified by the measured evidence: "
                  f"{claim.severity_justification.rstrip('. ')}; {NO_CVSS_NOTE}"),
        remediation=claim.remediation,
        limitations_unknowns=f"limitations: {limitations}; unknowns: see the listed limitations",
        replay_status="deterministic_replay_ready",
        bundle_id=bundle.bundle_id,
        engagement_id=bundle.engagement_id,
        bundle_seal_digest=str(bundle.seal_digest or ""),
    )


def build_trusted_report(
    bundle: ProofBundle,
    evidence: Sequence[Mapping[str, Any]],
    *,
    negative_control: Any,
    claim: ReportClaim,
    replay_binding: Mapping[str, Any],
    review: HumanReview | None = None,
    env: Mapping[str, str] | None = None,
) -> TrustedReport:
    """Run the proof gate and build the report; raises ``ReportRefusedError``.

    ``evidence`` is the recorded triple (baseline, candidate, negative
    control) and ``negative_control`` the independent control payload;
    ``replay_binding`` is what the ENGAGEMENT holds (never copied back
    from the bundle) — engagement id, finding id, target identity, the
    seal digest it verified, and every binding field the bundle carries.
    """
    source_env = os.environ if env is None else env
    checks: dict[str, bool] = {}

    key_source = _check_seal(bundle, source_env)
    checks["seal_verified"] = True
    _check_replay(bundle, evidence, negative_control, replay_binding)
    checks["replay_verified"] = True
    authority = _check_authority(bundle, evidence)
    checks["causal_guard_confirmed_and_bound"] = True
    identity_role = _check_semantics(bundle, evidence, claim)
    checks["semantics_verified"] = True

    reasons: list[str] = []
    if authority["validator_decision"] == "not_recorded":
        reasons.append("validator_decision_not_recorded")
    digest = claim_digest(claim)
    if review is None or not review.reviewer_id.strip():
        reasons.append("human_review_not_recorded")
    elif (review.decision != REVIEW_APPROVED
          or review.reviewed_claim_digest != digest):
        reasons.append("human_review_does_not_approve_this_claim")
    seed = source_env.get(SIGNING_KEY_ENV, "").strip()
    if not seed:
        reasons.append("attestation_key_not_configured")

    report = _compose(bundle, claim, guard=authority["guard"],
                      validator_decision=authority["validator_decision"],
                      identity_role=identity_role)
    readiness = READINESS[2] if not reasons else READINESS[1]
    binding = attestation_binding(
        bundle, claim, guard=authority["guard"],
        validator_decision=authority["validator_decision"],
        key_source=key_source, readiness=readiness)
    attestation: dict[str, str] | None = None
    if seed:
        key_id = source_env.get(SIGNING_KEY_ID_ENV, "").strip() or "report-signing-key"
        attestation = sign_attestation(binding, signing_seed_b64=seed, key_id=key_id)
    checks["attestation_signed"] = attestation is not None
    return TrustedReport(
        report=report, readiness=readiness, reasons=tuple(reasons), claim_digest=digest,
        key_source=key_source, validator_decision=authority["validator_decision"],
        attestation=attestation, checks=checks)


__all__ = [
    "ATTESTATION_ALGORITHM",
    "ATTESTATION_VERSION",
    "GUARD_AUTHORITY",
    "READINESS",
    "REQUIRED_BINDING_KEYS",
    "REVIEW_APPROVED",
    "SIGNING_KEY_ENV",
    "SIGNING_KEY_ID_ENV",
    "TRUSTED_KEY_SOURCES",
    "UNTRUSTED_KEY_SOURCE",
    "HumanReview",
    "ReportClaim",
    "ReportRefusedError",
    "ReplayStep",
    "TrustedReport",
    "attestation_binding",
    "authenticity_key_source",
    "build_trusted_report",
    "claim_digest",
    "verify_attestation",
    "sign_attestation",
]
