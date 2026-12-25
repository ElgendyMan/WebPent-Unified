"""UM-DR-70 — the general form bridge (behind the wall).

Window law (``DRIFT_REGISTER.md``, the UM-DR-70 opening entry —
registered BEFORE this implementation): battery 66 measured the gap
this module closes. The two form-based labs recorded 46 and 49
injection points in the candidate-supply ledger (UM-DR-55) and formed
ZERO candidates: their surfaces are HTML forms, so no selector hands
them to the transformer as ``api_issue`` findings, and the transformer
— honestly, by its own contract — answers
``no_injection_point_recorded`` on what the selectors do hand it.
UM-DR-69 opened the wall (a provisioned legal identity reaches the
session behind it). The points, the transformer (Rule S / Rule X, the
declared bound, the named rejections) and the deterministic lanes all
exist; the missing piece was the GENERAL STRUCTURAL bridge.

The bridge is a PURE FUNCTION of what the crawl recorded
(``crawled_data["forms"]`` — each record the crawl's own shape:
``action`` or ``url``, ``method``, ``data``, ``source_url``), of the
ledger's own acknowledgment, and of the campaign's session PRESENCE —
a boolean the caller computes; no session value ever enters this
module. No LLM, no clock, no network, and no application, lab or
parameter literal: generic structural rules only.

How it works — nothing new decides anything:

* A recorded form surface that passes the rules below becomes a
  CARRIER: a transient ``api_issue``-shaped input that NEVER joins
  ``findings``. The carrier is handed to the EXISTING transformer
  (:func:`derive_sqli_candidates`) exactly as the existing api_issue
  findings are handed: same Rule S / Rule X, same declared bound
  ``MAX_DERIVED_PARAMS_PER_FINDING``, same uuid5 identities, same
  rejection vocabulary. The transformer is not modified.
* Only what the transformer returns — derived ``Pending`` candidates
  carrying ``(url, param, method, request_data)`` — is given back to
  the caller to join ``findings`` and enter the SAME sqlmap / dalfox
  lanes with their closed confirmation law. The bridge annotates only
  its own outputs with their form-surface provenance (paths, method
  and counts — never a value).

The structural rules, each with its named rejection recorded where it
does not apply (the ledger's counting discipline — counts only, never
a path or a value in :func:`snapshot`):

* a recorded form surface (``no_form_surface_recorded``);
* the campaign holds an authenticated session — the one the
  application's own login / registration function established, or the
  operator's (``no_authenticated_campaign_session``: a blind campaign
  stays exactly what battery 66 measured);
* the ledger observed that session on the form's page or its action
  path (``surface_session_not_observed`` — a form the session never
  reached is in front of the wall, not behind it);
* the surface's own points the ledger acknowledges
  (``no_derivable_form_point`` — the ledger's exclusion law decides:
  a server-managed or credential field is never supply);
* the surface is already on the range (``surface_already_carried``:
  an api_issue finding on the same path, or a candidate already
  derived from this carrier — a re-validation counts it once);
* a declared bound on carriers per pass, ``MAX_FORM_CARRIERS``
  (``bound_applied:N->6``), the transformer's own three-per-candidate
  bound unchanged behind it.

A non-POST form follows the ledger's own law for it: its inputs are
recorded as QUERY supply, so its candidates are query bullets. The
recorded values of a form's acknowledged fields ride the carrier's
body exactly as the ledger's ``body_template`` rides every existing
derived candidate (``request_data`` — the tools' request only).

Measurement note: the transformer's own ``note_candidate`` counts
every carrier as one api_issue candidate seen (with points); the bridge
snapshot's ``carriers`` says how many of the ledger's ``seen`` they
are. Counting is the transformer's only side effect, as before.
"""
from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

from webpent.agents.validator.api_class_transformer import (
    MAX_DERIVED_PARAMS_PER_FINDING,
    bullet_identity,
    derive_sqli_candidates,
)
from webpent.models.findings import Finding, Severity
from webpent.shared import candidate_supply

WINDOW = "UM-DR-70"
BRIDGE_NAME = "form_surface_bridge"
#: The evidence key the bridge's own outputs carry.
EVIDENCE_KEY = "form_surface_bridge"
SCHEMA = "umdr70-form-surface-bridge/1.0.0"

#: Declared bound: one carrier → at most MAX_DERIVED_PARAMS_PER_FINDING sqli
#: candidates (and as many xss twins when a reflection is recorded), each one
#: sqlmap / dalfox run. The bound is part of the declared contract and is
#: named in the rejection of every surface it refuses.
MAX_FORM_CARRIERS = 6
#: Mirrors the crawl's own cap on ``crawled_data["forms"]``.
MAX_RECORDED_FORMS = 100
#: Mirrors the ledger's own bound on the fields of one recorded body.
MAX_FORM_FIELDS = candidate_supply.MAX_SCHEMA_FIELDS

#: The window's deterministic namespace for carrier ids. A fixed UUID (not
#: derived from a clock or a counter) so the mapping
#: ``(method, path, recorded fields) -> carrier -> candidates`` is stable
#: forever — re-validation of an unchanged surface gives the same ids.
CARRIER_NAMESPACE = uuid.UUID("70a5b0c7-0d70-4a70-8b1e-700000000070")
#: The class the transformer's contract reads (Rule S / Rule X apply to
#: ``api_issue`` inputs only); a carrier wears it and nothing else does.
CARRIER_CLASS = "api_issue"
POST = "POST"
QUERY = candidate_supply.QUERY
BODY = candidate_supply.BODY

# the named rejections (the no_injection_point_recorded / no_reflection_evidence
# pattern: recorded where the rule does not apply)
REASON_NO_FORM = "no_form_surface_recorded"
REASON_FORM_UNUSABLE = "form_record_unusable"
REASON_NO_SESSION = "no_authenticated_campaign_session"
REASON_NOT_OBSERVED = "surface_session_not_observed"
REASON_NO_POINT = "no_derivable_form_point"
REASON_CARRIED = "surface_already_carried"
REASON_ALL_CARRIED = "all_candidates_already_on_the_range"
REASON_TRANSFORMER_EMPTY = "transformer_returned_no_candidate"
OUTCOME_CANDIDATES = "candidates"
_OUTCOME_BOUND = "bound_applied"

_LOCK = threading.RLock()
_COUNTS: dict[str, int] = {
    "passes": 0, "surfaces": 0, "carriers": 0, "sqli": 0, "xss": 0,
    "merged_bullets": 0,
}
_REASONS: dict[str, int] = {}


def reset() -> None:
    """Forget every count (tests, and the campaign script's single counting point)."""
    with _LOCK:
        for key in _COUNTS:
            _COUNTS[key] = 0
        _REASONS.clear()


def _count(reason: str) -> None:
    with _LOCK:
        _REASONS[reason] = _REASONS.get(reason, 0) + 1


def note(result: BridgeResult) -> None:
    """The bridge's single counting point — called once per pass, by the pass."""
    with _LOCK:
        _COUNTS["passes"] += 1
        _COUNTS["surfaces"] += result.recorded_surfaces
        _COUNTS["carriers"] += len(result.carriers)
        _COUNTS["sqli"] += result.sqli_count
        _COUNTS["xss"] += result.xss_count
        _COUNTS["merged_bullets"] += result.merged_bullets
    if result.pass_reason:
        _count(result.pass_reason)
    if result.unusable_records:
        _count(REASON_FORM_UNUSABLE)  # counted as a pass fact, not per record
    for surface in result.surfaces:
        _count(surface.outcome)


def snapshot() -> dict[str, Any]:
    """The measured bridge record (schema :data:`SCHEMA`). Pure read — counts
    and reasons only: never a path, a field or a value."""
    with _LOCK:
        return {
            "schema": SCHEMA,
            "window": WINDOW,
            **dict(_COUNTS),
            "reasons": dict(sorted(_REASONS.items())),
            "bound": MAX_FORM_CARRIERS,
            "transformer_bound": MAX_DERIVED_PARAMS_PER_FINDING,
            "determinism": (
                "every count is a function of the recorded form surfaces and "
                "the ledger (L8) — never of a clock"
            ),
        }


@dataclass(frozen=True)
class FormSurface:
    """One form surface exactly as the crawl recorded it (bounded copies)."""

    action: str  # the absolute action URL
    method: str  # upper-cased as recorded (the crawl's default is GET)
    path: str  # the ledger's normalized path of the action
    fields: dict[str, str]  # recorded input names -> recorded values, recorded order
    source_url: str
    source_path: str

    @property
    def identity(self) -> str:
        """The carrier identity text — the method, the path and the field names."""
        return json.dumps(
            [self.method, self.path, sorted(self.fields)], ensure_ascii=False
        )

    @property
    def carrier_id(self) -> uuid.UUID:
        """Deterministic carrier identity (uuid5 — same surface, same id)."""
        return uuid.uuid5(CARRIER_NAMESPACE, self.identity)


@dataclass
class SurfaceOutcome:
    """Why one recorded form surface did or did not yield candidates."""

    action_path: str
    method: str
    source_path: str
    outcome: str  # ``candidates`` or the named rejection
    recorded_fields: int
    acknowledged_fields: int = 0
    sqli_candidates: int = 0
    xss_candidates: int = 0
    transformer_reasons: tuple[str, ...] = ()


@dataclass
class BridgeResult:
    """The outcome of one pass of the bridge over the recorded forms."""

    surfaces: list[SurfaceOutcome] = field(default_factory=list)
    carriers: list[Finding] = field(default_factory=list)  # transient — never findings
    candidates: list[Finding] = field(default_factory=list)  # the transformer's output
    pass_reason: str = ""  # the campaign-level rejection, when nothing could form
    unusable_records: int = 0  # records with no resolvable absolute action
    merged_bullets: int = 0  # candidates one bullet with an earlier one
    recorded_surfaces: int = 0

    @property
    def sqli_count(self) -> int:
        return sum(1 for c in self.candidates if _class_of(c) == "sqli")

    @property
    def xss_count(self) -> int:
        return sum(1 for c in self.candidates if _class_of(c) == "xss")


def _class_of(finding: Any) -> str:
    vuln_class = getattr(finding, "vuln_class", "")
    return str(getattr(vuln_class, "value", vuln_class) or "")


def _path_of(url: Any) -> str:
    """The ledger's normalized path of ``url`` ("" when unparseable)."""
    try:
        return candidate_supply.normalize_path(urlsplit(str(url or "")).path or "/")
    except ValueError:
        return ""


def _is_absolute(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.netloc)


def _surfaces(crawled_data: Any) -> tuple[list[FormSurface], int]:
    """``(surfaces, unusable records)`` from what the crawl recorded."""
    forms = crawled_data.get("forms") if isinstance(crawled_data, Mapping) else None
    if not isinstance(forms, (list, tuple)):
        return [], 0
    surfaces: list[FormSurface] = []
    identities: set[str] = set()
    unusable = 0
    for form in forms[:MAX_RECORDED_FORMS]:
        if not isinstance(form, Mapping):
            unusable += 1
            continue
        source_url = str(form.get("source_url") or "").strip()
        action = str(form.get("action") or form.get("url") or "").strip() or source_url
        if not action:
            unusable += 1
            continue
        if not _is_absolute(action):
            # the crawl's own rule: a form without an action posts to the
            # page it was found on; a relative action resolves against it
            if not _is_absolute(source_url):
                unusable += 1
                continue
            action = urljoin(source_url, action)
        path = _path_of(action)
        if not path:
            unusable += 1
            continue
        data = form.get("data")
        fields = (
            {}
            if not isinstance(data, Mapping)
            else {
                str(name): str(value)[:candidate_supply.MAX_SAMPLE_LENGTH]
                for name, value in list(data.items())[:MAX_FORM_FIELDS]
                if name
            }
        )
        surface = FormSurface(
            action=action,
            method=(str(form.get("method") or "").strip() or "GET").upper(),
            path=path,
            fields=fields,
            source_url=source_url,
            source_path=_path_of(source_url),
        )
        identity = surface.identity
        if identity in identities:
            continue  # the same surface recorded twice is one surface
        identities.add(identity)
        surfaces.append(surface)
    return surfaces, unusable


def recorded_form_surfaces(crawled_data: Any) -> list[FormSurface]:
    """The crawl's recorded forms as bounded surfaces, in recorded order."""
    return _surfaces(crawled_data)[0]


def _acknowledged(path: str) -> set[tuple[str, str, str]]:
    """``(location, method, param)`` of the ledger's acknowledged points."""
    try:
        points = candidate_supply.derivable_points(path)
    except (AttributeError, KeyError, TypeError, ValueError):  # the ledger is optional
        return set()
    return {
        (str(point["location"]), str(point["method"]), str(point["param"]))
        for point in points
        if isinstance(point, Mapping)
    }


def _acknowledged_fields(surface: FormSurface) -> list[str]:
    """The surface's own inputs the ledger acknowledges, in recorded order."""
    acknowledged = _acknowledged(surface.path)
    if surface.method == POST:
        return [name for name in surface.fields if (BODY, POST, name) in acknowledged]
    # the ledger records a non-POST form's inputs (and its action's own query)
    # as QUERY supply under the form's method
    pairs = parse_qsl(urlsplit(surface.action).query, keep_blank_values=True)
    names = list(dict.fromkeys([name for name, _value in pairs] + list(surface.fields)))
    return [name for name in names if (QUERY, surface.method, name) in acknowledged]


def _session_observed(surface: FormSurface) -> bool:
    """Did the ledger see the session ride the exchanges on the form's page
    or its action path? A boolean — the values stay in the ledger."""
    try:
        for path in dict.fromkeys((surface.source_path, surface.path)):
            if path and (
                candidate_supply.observed_session_cookies(path)
                or candidate_supply.observed_session_headers(path)
            ):
                return True
    except (AttributeError, KeyError, TypeError, ValueError):
        return False
    return False


def _range_marks(findings: Sequence[Finding]) -> tuple[set[str], set[str]]:
    """``(paths carrying an api_issue finding, sources already derived from)``."""
    api_issue_paths: set[str] = set()
    derived_sources: set[str] = set()
    for finding in findings:
        if _class_of(finding) == CARRIER_CLASS:
            path = _path_of(getattr(finding, "url", ""))
            if path:
                api_issue_paths.add(path)
        evidence = getattr(finding, "evidence", None)
        provenance = (
            evidence.get("api_class_transformer")
            if isinstance(evidence, Mapping)
            else None
        )
        if isinstance(provenance, Mapping) and provenance.get("derived_from"):
            derived_sources.add(str(provenance["derived_from"]))
    return api_issue_paths, derived_sources


def _carrier(surface: FormSurface, acknowledged: Sequence[str]) -> Finding:
    """The transient api_issue-shaped input the transformer receives."""
    body = (
        {name: surface.fields[name] for name in acknowledged}
        if surface.method == POST
        else {}
    )
    return Finding(
        id=surface.carrier_id,
        title=f"Form surface carrier: {surface.path}"[:120],
        severity=Severity.INFO,
        description=(
            f"Transient carrier of the recorded form surface {surface.path} "
            f"({surface.method}); it is never a finding — only what the "
            "transformer derives from it can become a Pending candidate."
        ),
        tool_name=BRIDGE_NAME,
        url=surface.action,
        request_method=surface.method,
        request_data=body,
        vuln_class=CARRIER_CLASS,
        confidence="tentative",
        confidence_level="Pending",
        evidence={
            EVIDENCE_KEY: {
                "window": WINDOW,
                "action_path": surface.path,
                "method": surface.method,
                "source_path": surface.source_path,
                "carrier": str(surface.carrier_id),
            }
        },
    )


def _bridged(
    candidate: Finding,
    surface: FormSurface,
    acknowledged: Sequence[str],
    reasons: Sequence[str],
) -> Finding:
    """One transformer output, annotated with its form-surface provenance.

    Its routing fields are exactly what the transformer produced; only the
    presentation names the surface for what it is, and the additive evidence
    key says where it came from (paths, method and counts — never a value).
    """
    param = str(getattr(candidate, "target_param", "") or "")
    is_xss = _class_of(candidate) == "xss"
    kind = "reflection" if is_xss else "injection"
    return candidate.model_copy(
        update={
            "title": f"Form {kind} candidate: {param} on {surface.path}"[:120],
            "description": (
                f"Deterministically derived {kind} candidate for parameter "
                f"'{param}' on the form surface {surface.path} "
                f"({surface.method} form). Derived through api_class_transformer "
                "from a form-surface carrier (UM-DR-70); the candidate is "
                "Pending evidence, never a claim — the pinned validation "
                "tool adjudicates it."
            ),
            "evidence": {
                **(candidate.evidence or {}),
                EVIDENCE_KEY: {
                    "window": WINDOW,
                    "action_path": surface.path,
                    "method": surface.method,
                    "source_path": surface.source_path,
                    "recorded_fields": len(surface.fields),
                    "acknowledged_fields": list(acknowledged),
                    "carrier": str(surface.carrier_id),
                    "transformer_reasons": list(reasons),
                },
            },
        }
    )


def bridge_form_surfaces(
    crawled_data: Any,
    findings: Sequence[Finding],
    *,
    campaign_has_session: bool,
) -> BridgeResult:
    """Form candidates from the authenticated form surfaces the crawl recorded.

    Pure: never mutates ``findings``, a ledger record or a recorded form.
    ``campaign_has_session`` is the caller's boolean — the campaign state
    holds a session (cookies or threadable authorization headers). The
    carriers are returned for inspection only; only ``candidates`` may join
    ``findings``.
    """
    surfaces, unusable = _surfaces(crawled_data)
    result = BridgeResult(unusable_records=unusable, recorded_surfaces=len(surfaces))
    if not surfaces:
        result.pass_reason = REASON_NO_FORM
        note(result)
        return result
    if not campaign_has_session:
        result.pass_reason = REASON_NO_SESSION
        note(result)
        return result
    api_issue_paths, derived_sources = _range_marks(findings)
    ids = {str(finding.id) for finding in findings}
    bullets = {bullet_identity(finding) for finding in findings}
    eligible: list[tuple[FormSurface, list[str], SurfaceOutcome]] = []
    for surface in surfaces:
        outcome = SurfaceOutcome(
            action_path=surface.path,
            method=surface.method,
            source_path=surface.source_path,
            outcome=REASON_CARRIED,
            recorded_fields=len(surface.fields),
        )
        result.surfaces.append(outcome)
        if str(surface.carrier_id) in derived_sources or surface.path in api_issue_paths:
            continue
        if not _session_observed(surface):
            outcome.outcome = REASON_NOT_OBSERVED
            continue
        acknowledged = _acknowledged_fields(surface)
        outcome.acknowledged_fields = len(acknowledged)
        if not acknowledged:
            outcome.outcome = REASON_NO_POINT
            continue
        eligible.append((surface, acknowledged, outcome))

    for surface, acknowledged, outcome in eligible:
        if len(result.carriers) >= MAX_FORM_CARRIERS:
            outcome.outcome = f"{_OUTCOME_BOUND}:{len(eligible)}->{MAX_FORM_CARRIERS}"
            continue
        carrier = _carrier(surface, acknowledged)
        derived = derive_sqli_candidates(carrier)
        result.carriers.append(carrier)
        outcome.transformer_reasons = tuple(derived.reasons)
        joined = {"sqli": 0, "xss": 0}
        for candidate in [*derived.sqli_candidates, *derived.xss_candidates]:
            bridged = _bridged(candidate, surface, acknowledged, derived.reasons)
            identity = bullet_identity(bridged)
            if str(bridged.id) in ids or identity in bullets:
                result.merged_bullets += 1
                continue
            ids.add(str(bridged.id))
            bullets.add(identity)
            result.candidates.append(bridged)
            joined["xss" if _class_of(bridged) == "xss" else "sqli"] += 1
        if any(joined.values()):
            outcome.outcome = OUTCOME_CANDIDATES
            outcome.sqli_candidates = joined["sqli"]
            outcome.xss_candidates = joined["xss"]
        elif derived.derived_count:
            outcome.outcome = REASON_ALL_CARRIED
        else:
            outcome.outcome = (
                derived.reasons[0] if derived.reasons else REASON_TRANSFORMER_EMPTY
            )
    note(result)
    return result


__all__ = [
    "BRIDGE_NAME",
    "BridgeResult",
    "CARRIER_CLASS",
    "CARRIER_NAMESPACE",
    "EVIDENCE_KEY",
    "FormSurface",
    "MAX_FORM_CARRIERS",
    "OUTCOME_CANDIDATES",
    "REASON_ALL_CARRIED",
    "REASON_CARRIED",
    "REASON_FORM_UNUSABLE",
    "REASON_NO_FORM",
    "REASON_NO_POINT",
    "REASON_NO_SESSION",
    "REASON_NOT_OBSERVED",
    "REASON_TRANSFORMER_EMPTY",
    "SCHEMA",
    "SurfaceOutcome",
    "WINDOW",
    "bridge_form_surfaces",
    "note",
    "recorded_form_surfaces",
    "reset",
    "snapshot",
]
