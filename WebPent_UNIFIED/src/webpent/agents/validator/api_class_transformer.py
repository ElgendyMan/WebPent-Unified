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

UM-DR-55 (candidate supply — deliverables/umdr55/DRIFT_REGISTER.md): the
54 field battery measured the gap this module now closes at the source.
The transformer read ONLY the finding's own URL while the campaign's
exploration had already observed parameters on the same paths. The
transformer now consults the candidate-supply ledger
(``webpent.shared.candidate_supply``) for the finding's path and merges
its acknowledged points (query/body, JSON bodies included) after the
finding's own recorded parameters. Same rules, same uuid5 namespace,
same declared bound — the ledger only widens WHAT the rules see:

* Rule S gains ledger body points (a JSON body the campaign sent, or the
  scalar fields of a JSON resource representation on a collection path —
  labelled ``json_response_schema`` as inferred) and ledger query points.
* Rule X gains the ledger's recorded reflection (a parameter value seen
  verbatim in a response on that path). An xss candidate's id carries a
  ``:xss`` suffix (it would otherwise collide with the sqli candidate
  id of the same parameter), and it carries the canonical canary payload
  the payload generator uses offline, so the validator's EXISTING
  Stage 0 differential can run — per-instance material, outside the
  deterministic id contract exactly like ``oob_token``.
* The ledger is also the single counting point: every api_issue
  candidate the transformer sees is counted with or without a derivable
  injection point (``candidates_with_injection_points``).
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from webpent.models.findings import Finding, Severity, VulnClass
from webpent.shared import candidate_supply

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

#: UM-DR-55: the id suffix that keeps an xss candidate distinct from the
#: sqli candidate of the same parameter, and the window label.
XSS_ID_SUFFIX = ":xss"
SUPPLY_WINDOW = "UM-DR-55"

#: UM-DR-55: the evidence key that tells the validator a derived body is
#: JSON (the wrappers then send it raw with the JSON content type).
BODY_CONTENT_TYPE_KEY = "body_content_type"

_JSON = candidate_supply.CONTENT_TYPE_JSON


def _canonical_xss_payload(canary_token: str) -> str:
    """The payload generator's offline canary payload, verbatim.

    Not a new payload: the same bounded canary the payload generator
    emits for an xss finding when the LLM is off
    (``agents/payload_generator/agent.py``), so a derived xss candidate
    enters the validator's existing Stage 0 differential exactly like a
    native one.
    """
    return f'<svg/onload=alert("{canary_token}")>'


@dataclass(frozen=True)
class TransformationResult:
    """The deterministic outcome of transforming one api_issue candidate."""

    sqli_candidates: list[Finding] = field(default_factory=list)
    xss_candidates: list[Finding] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def derived_count(self) -> int:
        return len(self.sqli_candidates) + len(self.xss_candidates)


def _derived_id(source: Finding, method: str, param: str, suffix: str = "") -> uuid.UUID:
    """Deterministic candidate identity (uuid5 — same input, same id).

    ``suffix`` separates candidates of different classes for the same
    parameter (``:xss``); the sqli form keeps the bare 54 identity.
    """
    return uuid.uuid5(
        DERIVATION_NAMESPACE, f"{source.id}:{method.upper()}:{param}{suffix}"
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


def _url_with_param(url: str, param: str, sample: str) -> str:
    """The finding's URL carrying ``param`` first in its query string.

    The validator's Stage 0 differential places the payload in the FIRST
    query parameter, so a ledger-derived point is moved to the front
    whether it was absent or already present further down the query.
    """
    split = urlsplit(url)
    pairs = parse_qsl(split.query, keep_blank_values=True)
    kept = [(name, value) for name, value in pairs if name != param]
    value = next((value for name, value in pairs if name == param), None)
    if value is None:
        value = sample or "1"
    return urlunsplit(split._replace(query=urlencode([(param, value), *kept])))


def _ledger_points(finding: Finding) -> list[dict[str, Any]]:
    """The supply ledger's acknowledged points for the finding's path."""
    try:
        return candidate_supply.derivable_points(urlsplit(str(finding.url or "")).path or "/")
    except (AttributeError, KeyError, TypeError, ValueError):  # the ledger is optional
        return []


#: One merged parameter: ``(param, method, request_data, supply_point)`` —
#: ``supply_point`` is ``None`` for the finding's own recorded parameters.
_MergedParam = tuple[str, str, dict[str, Any], dict[str, Any] | None]


def _merged_params(finding: Finding) -> tuple[list[_MergedParam], dict[tuple[str, str], str]]:
    """Recorded parameters first, then ledger points not already recorded.

    Returns ``(params, reflections)`` where ``reflections`` maps
    ``(param, method)`` to the reflection context the ledger recorded.
    """
    params: list[_MergedParam] = [
        (param, method, body, None) for param, method, body in _observed_params(finding)
    ]
    seen = {(param, method) for param, method, _body, _point in params}
    reflections: dict[tuple[str, str], str] = {}
    for point in _ledger_points(finding):
        key = (str(point["param"]), str(point["method"]))
        if point.get("reflected"):
            reflections.setdefault(key, str(point["reflected"]))
        if key in seen:
            continue
        seen.add(key)
        if point["location"] == candidate_supply.QUERY:
            body: dict[str, Any] = {}
        else:
            body = dict(point.get("body_template") or {key[0]: point.get("sample", "")})
        params.append((key[0], key[1], body, point))
    return params, reflections


def bullet_identity(finding: Finding) -> tuple[str, str, str, str, str]:
    """The identity of what a tool would actually fire at.

    ``(class, method, normalized path, target_param, body)`` — two
    candidates that agree on all five are ONE bullet (``/api/Things`` and
    ``/api/Things/?key=x`` deriving the same JSON body field, for
    instance) and the validator derives and fires once. The class leads:
    a sqlmap shot and a dalfox shot on the same parameter are two
    bullets (two tools), never one. Native findings are never touched by
    this: the identity only dedupes DERIVED candidates against what is
    already on the range.
    """
    split = urlsplit(str(finding.url or ""))
    raw_body = getattr(finding, "request_data", None) or {}
    body_items = sorted((str(key), str(value)) for key, value in raw_body.items())
    vuln_class = getattr(finding, "vuln_class", "")
    return (
        str(getattr(vuln_class, "value", vuln_class) or ""),
        str(getattr(finding, "request_method", "GET") or "GET").upper(),
        candidate_supply.normalize_path(split.path or "/"),
        str(getattr(finding, "target_param", "") or ""),
        json.dumps(body_items, ensure_ascii=False, sort_keys=True),
    )


def _derived_finding(
    source: Finding,
    param: str,
    method: str,
    body: dict[str, Any],
    rule: str,
    *,
    url: str | None = None,
    supply: dict[str, Any] | None = None,
) -> Finding:
    """Build one derived candidate. Pure construction — no side effects."""
    path = urlsplit(str(source.url or "")).path or "/"
    provenance: dict[str, Any] = {
        "derived_from": str(source.id),
        "original_vuln_class": str(getattr(source, "vuln_class", "")),
        "rule": rule,
        "param": param,
        "method": method,
        "declared_bound": MAX_DERIVED_PARAMS_PER_FINDING,
        "window": "UM-DR-54",
    }
    evidence: dict[str, Any] = {"api_class_transformer": provenance}
    if supply is not None:
        provenance["supply"] = {
            "location": str(supply.get("location", "")),
            "source": str(supply.get("source", "")),
            "content_type": str(supply.get("content_type", "")),
            "reflection": str(supply.get("reflected", "")),
            "window": SUPPLY_WINDOW,
        }
        if str(supply.get("content_type", "")) == _JSON:
            evidence[BODY_CONTENT_TYPE_KEY] = _JSON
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
        url=str(url or source.url or ""),
        request_method=method,
        request_data=dict(body) if method == "POST" else {},
        target_param=param,
        vuln_class=VulnClass.SQLI,
        confidence="tentative",
        confidence_level="Pending",
        hypothesis_id=getattr(source, "hypothesis_id", None),
        campaign_id=getattr(source, "campaign_id", None),
        route=getattr(source, "route", None),
        evidence=evidence,
    )


def _xss_candidate(
    source: Finding,
    param: str,
    method: str,
    body: dict[str, Any],
    rule: str,
    *,
    url: str | None = None,
    supply: dict[str, Any] | None = None,
) -> Finding:
    """The xss twin of a derived candidate (same bullet, class xss).

    Its id carries the ``:xss`` suffix; it carries the canonical canary
    payload (per-instance material) so the validator's existing Stage 0
    differential runs; its evidence records the reflection it rests on.
    """
    from webpent.shared.grounding import generate_canary_token

    canary = generate_canary_token()
    sqli = _derived_finding(source, param, method, body, rule, url=url, supply=supply)
    provenance = dict(sqli.evidence["api_class_transformer"])  # type: ignore[index]
    provenance["derived_from"] = str(source.id)
    provenance["original_vuln_class"] = "api_issue"
    evidence: dict[str, Any] = {"api_class_transformer": provenance}
    if BODY_CONTENT_TYPE_KEY in sqli.evidence:  # type: ignore[operator]
        evidence[BODY_CONTENT_TYPE_KEY] = _JSON
    return sqli.model_copy(
        update={
            "id": _derived_id(source, method, param, XSS_ID_SUFFIX),
            # UM-DR-56 (L15): model_copy(update=...) does NOT run pydantic
            # validators — the raw VulnClass.XSS enum member stored here
            # made str(finding.vuln_class) == "VulnClass.XSS", so the
            # campaign loop's registry lookup failed and dalfox never
            # fired (battery-21 campaigns.txt:323, the literal "No
            # automated validation tool available for VulnClass.XSS").
            # Store the plain string — exactly the representation
            # constructor-built findings keep. Value-equality tests
            # cannot catch this (a str-enum compares equal to its value);
            # tests/test_umdr56_l14_l15_closure.py asserts the
            # representation itself.
            "vuln_class": VulnClass.XSS.value,
            "title": f"API reflection candidate: {param} on "
            + (urlsplit(str(url or source.url or "")).path or "/"),
            "evidence": evidence,
            "payload": _canonical_xss_payload(canary),
            "canary_token": canary,
        }
    )


def transform_api_issue(finding: Finding) -> TransformationResult:
    """Transform ONE api_issue candidate. Pure — never mutates its input.

    The honest reduction of the original candidate is NOT changed: the
    original finding keeps its own validation path (an API surface alone
    stays Needs Human Review). This function only derives NEW candidates
    from the evidence the finding records and the supply the ledger
    acknowledges for its path.
    """
    reasons: list[str] = []
    result = TransformationResult()
    if str(getattr(finding, "vuln_class", "") or "") != "api_issue":
        reasons.append("not_api_issue")
        result.reasons[:] = reasons
        return result

    params, ledger_reflections = _merged_params(finding)
    ledger_used = sum(1 for _p, _m, _b, point in params if point is not None)
    if not params:
        reasons.append("no_injection_point_recorded")
    else:
        bounded = params[:MAX_DERIVED_PARAMS_PER_FINDING]
        if len(params) > MAX_DERIVED_PARAMS_PER_FINDING:
            reasons.append(
                f"bound_applied:{len(params)}->{MAX_DERIVED_PARAMS_PER_FINDING}"
            )
        if ledger_used:
            reasons.append(f"supply_ledger:{ledger_used}")
        for param, method, body, point in bounded:
            url = None
            if point is not None and point["location"] == candidate_supply.QUERY:
                url = _url_with_param(str(finding.url or ""), param, str(point.get("sample", "")))
            result.sqli_candidates.append(
                _derived_finding(
                    finding, param, method, body,
                    "supply_ledger_point" if point is not None
                    else "recorded_injection_point",
                    url=url, supply=point,
                )
            )

    evidence = dict(finding.evidence or {})
    reflected = evidence.get(REFLECTION_EVIDENCE_KEY)
    reflected_names = (
        {str(name) for name in reflected}
        if isinstance(reflected, (list, tuple, set))
        else set()
    )
    for param, method, body, point in params[:MAX_DERIVED_PARAMS_PER_FINDING]:
        url = None
        if point is not None and point["location"] == candidate_supply.QUERY:
            url = _url_with_param(str(finding.url or ""), param, str(point.get("sample", "")))
        ledger_context = ledger_reflections.get((param, method), "")
        if param in reflected_names:
            result.xss_candidates.append(
                _xss_candidate(
                    finding, param, method, body, "recorded_reflection",
                    url=url, supply=point,
                )
            )
        elif ledger_context:
            result.xss_candidates.append(
                _xss_candidate(
                    finding, param, method, body, "ledger_reflection",
                    url=url, supply={**(point or {}), "reflected": ledger_context},
                )
            )
    if not result.xss_candidates and params:
        reasons.append("no_reflection_evidence")

    candidate_supply.note_candidate(has_points=bool(params))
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
    "BODY_CONTENT_TYPE_KEY",
    "DERIVATION_NAMESPACE",
    "MAX_DERIVED_PARAMS_PER_FINDING",
    "REFLECTION_EVIDENCE_KEY",
    "TRANSFORMER_NAME",
    "XSS_ID_SUFFIX",
    "TransformationResult",
    "bullet_identity",
    "derive_sqli_candidates",
    "transform_api_issue",
]
