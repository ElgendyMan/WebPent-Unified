"""UM-DR-54 E1 — the deterministic api-class transformer (declared PATH A).

Window law (deliverables/umdr54/DRIFT_REGISTER.md, registered BEFORE this
implementation): the named open item from UM-DR-53's cross-feature chain
report is the CLASS GAP — the field campaigns produce candidates whose
class is ``api_issue`` while the deterministic transformer registry covers
``sqli``->sqlmap and ``xss``->dalfox only, so the pinned tools are never
invoked and no Tool-Confirmed liver can exist. The declared path (A) is a
DETERMINISTIC transformer to the actual class; path (B) (specialized
discovery) was rejected as crowding — the candidates and the pinned tools
both exist by measurement; only the class link is missing.

The transformer is a PURE FUNCTION of RECORDED evidence (the finding's
URL query string, its recorded request body fields, and its declared
``target_param``). No LLM, no clock, no network, no target literals
(zero-prior-knowledge: generic structural rules only):

* Rule S (sqli): an ``api_issue`` candidate that carries a recorded
  injection point (a query parameter on its URL, or a field of its
  recorded ``request_data`` body, or its declared ``target_param`` when
  that parameter is observable in one of those two channels) yields ONE
  derived ``sqli`` candidate per parameter (bounded — see
  ``MAX_DERIVED_PARAMS_PER_FINDING``), carrying ``(url, param, method,
  request_data)`` so the EXISTING sqli validation lane (sqlmap, with its
  own fail-closed confirmation law) adjudicates it unchanged.
* Rule X (xss): a derived ``xss`` candidate requires RECORDED reflection
  evidence — ``evidence["reflected_params"]`` naming the parameter.
  Nothing records that channel today, so the transformer honestly emits
  ZERO xss candidates with the reason recorded (``no_reflection_evidence``).
  The rule exists so the channel is a contract, not a promise.
* No recorded injection point -> zero candidates, reason
  ``no_injection_point_recorded`` — the original keeps the honest
  Needs Human Review reduction. An API surface is not a vulnerability.

Honesty contract (fail-closed, additive only):

* The derived candidate is a ``Pending`` CANDIDATE — never a claim. Its
  ``confidence_level`` stays ``Pending``; only sqlmap's deterministic
  confirmation (the existing single source of truth) can promote it.
* The ORIGINAL finding is never mutated, never re-labelled, never
  removed — it keeps its own honest validation path. Derivation is
  additive by construction (``derive_sqli_candidates`` returns new
  objects; it does not edit its input).
* Determinism: the derivation DECISIONS are a pure function of the
  input — same finding -> same candidate identities (uuid5 of
  ``"<finding-id>:<method>:<param>"`` in this window's namespace), same
  routing fields, same provenance record. Per-instance security
  material (``created_at``, ``oob_token``) is deliberately NOT part of
  the derivation contract and is regenerated per object like every
  other Finding. Re-deriving an unchanged finding is idempotent: the
  same ids come back, so callers dedupe by id.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from webpent.models.findings import Finding, Severity, VulnClass

#: Declared bound: sqlmap adjudication is expensive; a single api_issue
#: candidate may carry at most this many derived sqli candidates (the
#: first parameters in recorded order). The bound is part of the declared
#: contract, recorded in every bounded derivation's reasons.
MAX_DERIVED_PARAMS_PER_FINDING = 3

#: The window's deterministic namespace for derived candidate ids. A
#: fixed UUID (not derived from a clock or a counter) so the mapping
#: ``(finding-id, method, param) -> candidate-id`` is stable forever.
DERIVATION_NAMESPACE = uuid.UUID("54e1a0c1-0d54-4a54-8b1e-540000000054")

TRANSFORMER_NAME = "api_class_transformer"

#: The evidence key that Rule X reads. A producer that observes a
#: parameter's value reflected in a response records the parameter name
#: here; until a producer exists this channel stays empty and the
#: transformer honestly derives no xss candidates.
REFLECTION_EVIDENCE_KEY = "reflected_params"


@dataclass(frozen=True)
class TransformationResult:
    """The deterministic outcome of transforming one api_issue candidate."""

    sqli_candidates: list[Finding] = field(default_factory=list)
    xss_candidates: list[Finding] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def derived_count(self) -> int:
        return len(self.sqli_candidates) + len(self.xss_candidates)


def _derived_id(source: Finding, method: str, param: str) -> uuid.UUID:
    """Deterministic candidate identity (uuid5 — same input, same id)."""
    return uuid.uuid5(
        DERIVATION_NAMESPACE, f"{source.id}:{method.upper()}:{param}"
    )


def _observed_params(finding: Finding) -> list[tuple[str, str, dict[str, Any]]]:
    """Recorded injection points as ``(param, method, request_data)``.

    Deterministic order: query parameters (URL order), then recorded
    body fields (declaration order), then the declared ``target_param``
    if it is observable in one of those two channels. Duplicates by
    ``(method, param)`` collapse to the first occurrence.
    """
    out: list[tuple[str, str, dict[str, Any]]] = []
    seen: set[tuple[str, str]] = set()
    method = str(getattr(finding, "request_method", "GET") or "GET").upper()
    body = dict(getattr(finding, "request_data", {}) or {})
    split = urlsplit(str(finding.url or ""))
    if method == "POST" and body:
        for name in body:
            key = (name, "POST")
            if name and key not in seen:
                seen.add(key)
                out.append((str(name), "POST", body))
    else:
        for name, _value in parse_qsl(split.query, keep_blank_values=True):
            key = (name, "GET")
            if name and key not in seen:
                seen.add(key)
                out.append((str(name), "GET", {}))
    declared = str(getattr(finding, "target_param", "") or "")
    if declared and declared not in {name for name, _m, _b in out}:
        if method == "POST" and body and declared in body:
            out.append((declared, "POST", body))
        elif method != "POST" and any(
            name == declared for name, _v in parse_qsl(split.query, keep_blank_values=True)
        ):
            out.append((declared, "GET", {}))
    return out


def _derived_finding(
    source: Finding,
    param: str,
    method: str,
    body: dict[str, Any],
    rule: str,
) -> Finding:
    """Build one derived candidate. Pure construction — no side effects."""
    path = urlsplit(str(source.url or "")).path or "/"
    return Finding(
        id=_derived_id(source, method, param),
        title=f"API injection candidate: {param} on {path}"[:120],
        severity=Severity.MEDIUM,
        description=(
            f"Deterministically derived {rule} candidate for parameter "
            f"'{param}' ({method}) on the API surface {path}. Derived by "
            f"{TRANSFORMER_NAME} from api_issue finding {source.id}; the "
            "candidate is Pending evidence, never a claim — the pinned "
            "validation tool adjudicates it."
        ),
        tool_name=TRANSFORMER_NAME,
        url=str(source.url or ""),
        request_method=method,
        request_data=dict(body) if method == "POST" else {},
        target_param=param,
        vuln_class=VulnClass.SQLI,
        confidence="tentative",
        confidence_level="Pending",
        hypothesis_id=getattr(source, "hypothesis_id", None),
        campaign_id=getattr(source, "campaign_id", None),
        route=getattr(source, "route", None),
        evidence={
            "api_class_transformer": {
                "derived_from": str(source.id),
                "original_vuln_class": str(getattr(source, "vuln_class", "")),
                "rule": rule,
                "param": param,
                "method": method,
                "declared_bound": MAX_DERIVED_PARAMS_PER_FINDING,
                "window": "UM-DR-54",
            }
        },
    )


def transform_api_issue(finding: Finding) -> TransformationResult:
    """Transform ONE api_issue candidate. Pure — never mutates its input.

    The honest reduction of the original candidate is NOT changed: the
    original finding keeps its own validation path (an API surface alone
    stays Needs Human Review). This function only derives NEW candidates
    from the evidence the finding itself records.
    """
    reasons: list[str] = []
    result = TransformationResult()
    if str(getattr(finding, "vuln_class", "") or "") != "api_issue":
        reasons.append("not_api_issue")
        result.reasons[:] = reasons
        return result

    params = _observed_params(finding)
    if not params:
        reasons.append("no_injection_point_recorded")
    else:
        bounded = params[:MAX_DERIVED_PARAMS_PER_FINDING]
        if len(params) > MAX_DERIVED_PARAMS_PER_FINDING:
            reasons.append(
                f"bound_applied:{len(params)}->{MAX_DERIVED_PARAMS_PER_FINDING}"
            )
        for param, method, body in bounded:
            result.sqli_candidates.append(
                _derived_finding(finding, param, method, body, "recorded_injection_point")
            )

    evidence = dict(finding.evidence or {})
    reflected = evidence.get(REFLECTION_EVIDENCE_KEY)
    reflected_names = (
        {str(name) for name in reflected}
        if isinstance(reflected, (list, tuple, set))
        else set()
    )
    if reflected_names:
        for param, method, body in params[:MAX_DERIVED_PARAMS_PER_FINDING]:
            if param in reflected_names:
                result.xss_candidates.append(
                    _derived_finding(
                        finding, param, method, body, "recorded_reflection"
                    ).model_copy(
                        update={
                            "vuln_class": VulnClass.XSS,
                            "title": f"API reflection candidate: {param} on "
                            + (urlsplit(str(finding.url or "")).path or "/"),
                            "evidence": {
                                "api_class_transformer": {
                                    "derived_from": str(finding.id),
                                    "original_vuln_class": "api_issue",
                                    "rule": "recorded_reflection",
                                    "param": param,
                                    "method": method,
                                    "window": "UM-DR-54",
                                }
                            },
                        }
                    )
                )
    elif params:
        reasons.append("no_reflection_evidence")

    result.reasons[:] = reasons
    return result


def derive_sqli_candidates(finding: Finding) -> TransformationResult:
    """The wiring entry point (same as :func:`transform_api_issue`).

    Kept as a distinct public name so the validator wiring reads as what
    it is: deriving sqli candidates from api_issue findings that carry a
    recorded injection point.
    """
    return transform_api_issue(finding)


__all__ = [
    "DERIVATION_NAMESPACE",
    "MAX_DERIVED_PARAMS_PER_FINDING",
    "REFLECTION_EVIDENCE_KEY",
    "TRANSFORMER_NAME",
    "TransformationResult",
    "derive_sqli_candidates",
    "transform_api_issue",
]
