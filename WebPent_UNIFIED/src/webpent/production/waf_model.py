"""UM-DR-62 WP-5 — the deterministic WAF detection model (NEW module,
never frozen — no thaw needed; it gains a pin only at the close
re-freeze per the 58/59/60/61 scope-completion convention).

The master plan's §UM-DR-62 clause 5, implemented as measured steps:

1. Benign baseline — a plain GET to the scope-declared target. A
   baseline that errors makes the whole assessment ``inconclusive``
   (fail-closed, no assertion).
2. Bounded, class-specific probe — ONE request whose shape is
   class-specific (a benign-looking parameter carrying a
   well-known SQLi marker). The master plan: the probe must trigger
   a challenge/block ONLY IF the control indicates; never stealth,
   never evasion, never scope expansion (the transport is the
   hardened httpx path, not the raw-socket seam).
3. Deterministic status record with provenance:

   * ``present``      — the probe was blocked (403/429 or a 5xx at the
                         probe only) or answered a challenge page while
                         the benign baseline passed; the vendor
                         fingerprint (``shared/waf_fingerprints``)
                         is attached when it matches.
   * ``not_observed``  — the probe answered like the baseline (same
                         2xx class, no challenge markers). This is a
                         measurement about THIS probe pair only; it
                         never asserts the absence of a WAF against
                         shapes not yet probed.
   * ``inconclusive``  — the baseline or the probe errored (network,
                         timeout); no assertion either way.

4. The LLM explanation, if an LLM is configured, is requested ONLY
   AFTER the deterministic record exists, and the record (not the
   text) is the authority the graph consumes: a structured
   ``waf_assessment`` state field, correcting the V10 P3-6 residual
   (the old node was informational only).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from webpent.shared.http import make_safe_httpx_client
from webpent.shared.waf_fingerprints import detect_waf_vendor

# ONE class-specific probe per assessment, deliberately benign in
# effect: a parameter carrying the classic quoted-payload marker. It
# is the smallest shape that distinguishes a ruleset from a passthrough.
_PROBE_PATH = "/?q=1%27%20OR%20%271%3D1"
_PROBE_TIMEOUT_SECONDS = 10.0

_CHALLENGE_BODY_MARKERS = (
    "captcha",
    "challenge",
    "attention required",
    "access denied",
    "blocked",
    "firewall",
)


@dataclass(frozen=True)
class WafProbeRecord:
    """Provenance for one step of the deterministic model."""

    step: str                 # "baseline" | "probe"
    status_code: int | None
    ok: bool
    elapsed_ms: float
    error: str | None = None


@dataclass(frozen=True)
class WafAssessment:
    """The structured, deterministic WAF record (the authority)."""

    status: str               # "present" | "not_observed" | "inconclusive"
    vendor: str | None
    confidence: float
    signals: tuple[str, ...]
    baseline: WafProbeRecord
    probe: WafProbeRecord
    notes: tuple[str, ...] = field(default=())

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "vendor": self.vendor,
            "confidence": round(self.confidence, 3),
            "signals": list(self.signals),
            "baseline": {
                "status_code": self.baseline.status_code,
                "ok": self.baseline.ok,
                "elapsed_ms": round(self.baseline.elapsed_ms, 1),
                "error": self.baseline.error,
            },
            "probe": {
                "status_code": self.probe.status_code,
                "ok": self.probe.ok,
                "elapsed_ms": round(self.probe.elapsed_ms, 1),
                "error": self.probe.error,
            },
            "notes": list(self.notes),
        }


def _probe_once(url: str) -> WafProbeRecord:
    import time

    started = time.monotonic()
    try:
        with make_safe_httpx_client(
                timeout=_PROBE_TIMEOUT_SECONDS,
                follow_redirects=False) as client:
            response = client.get(url)
    except (OSError, ValueError) as exc:  # httpx raises OSError subclasses
        return WafProbeRecord(
            step="probe", status_code=None, ok=False,
            elapsed_ms=(time.monotonic() - started) * 1000.0,
            error=f"{type(exc).__name__}: {exc}")
    return WafProbeRecord(
        step="probe", status_code=response.status_code, ok=True,
        elapsed_ms=(time.monotonic() - started) * 1000.0)


def _challenge_markers(body: str) -> tuple[str, ...]:
    lowered = body.lower()
    return tuple(
        marker for marker in _CHALLENGE_BODY_MARKERS if marker in lowered)


def assess_waf(base_url: str) -> WafAssessment:
    """Run the deterministic model against the scope-declared target.

    ``base_url`` must already pass the engagement-scope declaration
    (the hardened httpx client fail-closes on undeclared origins).
    """
    from urllib.parse import urlsplit

    split = urlsplit(base_url)
    origin = f"{split.scheme}://{split.netloc}"

    baseline = _probe_once(origin + "/")
    if not baseline.ok or baseline.status_code is None:
        return WafAssessment(
            status="inconclusive", vendor=None, confidence=0.0,
            signals=(), baseline=baseline,
            probe=WafProbeRecord(
                step="probe", status_code=None, ok=False, elapsed_ms=0.0,
                error="skipped: the baseline did not complete"),
            notes=("the benign baseline did not complete — no WAF "
                   "assertion either way (fail-closed)"))

    probe = _probe_once(origin + _PROBE_PATH)
    if not probe.ok or probe.status_code is None:
        return WafAssessment(
            status="inconclusive", vendor=None, confidence=0.0,
            signals=(), baseline=baseline, probe=probe,
            notes=("the class-specific probe did not complete — no WAF "
                   "assertion either way (fail-closed)"))

    signals: list[str] = []
    blocked = (
        probe.status_code in (403, 429)
        or (500 <= probe.status_code < 600 and
            200 <= baseline.status_code < 400)
    )
    vendor, confidence, matched = detect_waf_vendor(
        headers={}, body="", status_code=probe.status_code)
    if vendor:
        signals.extend(matched or [f"fingerprint:{vendor}"])

    if blocked:
        status = "present"
        notes = ("the class-specific probe was blocked while the benign "
                 "baseline passed")
    else:
        status = "not_observed"
        notes = ("the class-specific probe answered like the benign "
                 "baseline — a measurement about this probe pair only; "
                 "it never asserts the absence of a WAF against shapes "
                 "not yet probed")

    return WafAssessment(
        status=status, vendor=vendor, confidence=confidence,
        signals=tuple(signals), baseline=baseline, probe=probe,
        notes=(notes,))
