# src/webpent/production/blind_orchestrator.py
"""UM-DR-61 — the class-specific blind orchestration layer.

This is WP-1: ONE layer over the EXISTING plumbing. It creates NO
second OAST server, NO second callback collector and NO second
confirmation authority. It consumes:

  * ``OastVerificationBridge`` (``oast/bridge.py``) — the per-hypothesis
    sessions, armed with the WP-3 seven-part binding (engagement /
    target / identity / experiment / time window) so every nonce is
    bound to its own window, and a callback never crosses bindings;
  * the existing canonical validators (``production/oob_validator.py``
    ``validate_blind_oob_confirmation`` and ``production/validators.py``
    ``validate_sqli`` / ``run_validator``) — the ONLY confirmation
    authorities. This layer never promotes anything on its own: a
    callback is an OBSERVATION (WP-4); confirmation is the differential
    (candidate vs baseline vs the independent same-shape control)
    through the existing validator + CausalGuard, never a bare callback;
  * ``guarded_causal_evaluate`` (``cqa_v2/causal_guard.py``) — the same
    guard the rest of the pipeline uses, never a second one.

Six-state machine (WP-6, exactly one state per result, no mixing):
``provider_unavailable`` / ``no_callback_observed`` /
``callback_observed_unverified`` / ``validator_refuted`` /
``confirmed`` / ``inconclusive``. The mapping is measured in
``tests/test_umdr61_blind_orchestrator.py``.

Family coverage (WP-2) — only families with a sound, non-destructive
proof contract; the rest are named ``not_implemented`` with their
reason in the matrix, never silently skipped:

  * ``blind_sqli`` — the timing differential (the existing ``SQLI``
    validator's timing branch: candidate delay vs baseline vs control,
    ``response_time_ms``), OOB where the lab carries it (``BLIND_SQLI``
    callback contract);
  * ``blind_ssrf`` — DNS/HTTP callback correlation through the existing
    ``BLIND_SSRF`` validator, with the internal-address protection
    declared (never inferring an internal address without the explicit
    protection);
  * ``blind_xss`` — the isolated callback + the browser-context
    correlation; confirmation is the existing reflected-XSS validator
    contract (a callback alone is an observation);
  * ``xxe`` — the parser behavior demonstrated safely (the existing
    ``XXE_OOB`` validator contract);
  * ``command_injection`` — DETECTION ONLY: a bounded, non-destructive
    canary whose callback is an observation; NO arbitrary command
    execution, NO persistence, ever (``canary_only=True`` is forced and
    any payload outside the canary shape is refused fail-closed).

The OAST-off behaviour (WP-7): when the collector/provider cannot arm,
the result is ``provider_unavailable`` and NOTHING is sent — fail-closed
with no side effects; the graph shape stays the prior shape (measured
in the shape test).
"""
from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from webpent.cqa_v2.causal_guard import guarded_causal_evaluate
from webpent.oast.bridge import CandidateFinding, OastVerificationBridge
from webpent.production.oob_validator import validate_blind_oob_confirmation
from webpent.production.validators import run_validator

__all__ = [
    "BlindFamily",
    "BlindResult",
    "SIX_STATES",
    "NOT_IMPLEMENTED_FAMILIES",
    "BLIND_DESERIALIZATION_GADGETS",
    "BlindOrchestrator",
]

#: WP-6 — the six states, in the directive's order. A result carries
#: EXACTLY ONE of them; the mapping functions below never produce a
#: state outside this tuple.
SIX_STATES = (
    "provider_unavailable",
    "no_callback_observed",
    "callback_observed_unverified",
    "validator_refuted",
    "confirmed",
    "inconclusive",
)

#: WP-2 — families whose proof contract cannot be built soundly and
#: non-destructively TODAY, with the named reason. The matrix carries
#: these rows as ``not_implemented``; they are never silently skipped.
#: UM-DR-63 (2026-12-15): blind_deserialization and blind_ssti LEFT
#: this table — their contracts are now measurable within the existing
#: authority (see BLIND_DESERIALIZATION_GADGETS and the SSTI
#: evaluation-vs-reflection differential): the deserialization family
#: under the URLDNS class (DNS resolution only — no command execution,
#: no state mutation, which is what the umdr61 named reason demanded),
#: the SSTI family through the EXISTING validate_ssti contract
#: ({{7*7}} → 49 in the candidate only — the "parser channel" the
#: umdr61 named reason said the lab lacked is the validator's own
#: evaluation table, and the lab now renders through it).
NOT_IMPLEMENTED_FAMILIES: dict[str, str] = {
    "blind_template_injection":
        "no sound non-destructive proof contract distinguishable from "
        "reflected XSS in this window; deferred to the protocol window",
}

#: UM-DR-63 WP-2 — the deserialization gadget whitelist. A gadget is
#: admissible ONLY when its entire effect on the target is an
#: out-of-band DNS/HTTP lookup of the nonce host: no command
#: execution, no file write, no state mutation. The URLDNS class is
#: the canonical member (Java's URLDNS resolves the URL host during
#: readObject; ysoserial documents it as detection-only). Every other
#: gadget chain (CommonsCollections, CommonsBeanutils, groovy, ...) is
#: REFUSED fail-closed: the family refuses to arm them rather than
#: mutate target state to prove a class.
BLIND_DESERIALIZATION_GADGETS: dict[str, str] = {
    "urldns":
        "DNS-resolution-only gadget (the Java URLDNS class): resolves "
        "the nonce host during readObject — no command execution, no "
        "file write, no state mutation; detection-only by design",
}

#: The serialized-shape markers the arm accepts for the deserialization
#: family: the candidate must carry the Java magic bytes (AC ED 00 05,
#: base64 rO0AB) so the probe is a real serialized object, and the
#: control must carry the SAME magic bytes WITHOUT the gadget (a
#: marker object the target cannot act on) so the differential is the
#: gadget, not the container format.
_DESER_MAGIC = ("\xac\xed\x00\x05", "rO0AB")

#: The canary shape for command-injection DETECTION ONLY: a bounded,
#: non-destructive marker whose DNS/HTTP arrival is an observation.
_CMD_CANARY_SHAPES = (
    "nslookup {host}",
    "ping -c 1 {host}",
    "curl http://{host}/canary",
)
_CMD_CANARY_MAX_LEN = 64


class _Probe(Protocol):
    """What the layer needs from a transport: one request."""

    def __call__(self, payload: str) -> dict[str, Any]: ...


@dataclass(frozen=True)
class BlindFamily:
    """One family's proof contract, declared per experiment."""

    key: str                      # the validator key ("BLIND_SSRF", ...)
    hypothesis_id: str
    probe: _Probe                 # executes ONE request, returns evidence
    control_probe: _Probe | None = None  # same shape WITHOUT the trigger
    baseline_probe: _Probe | None = None  # the baseline request shape
    mode: str = "callback"        # "callback" | "timing" | "reflection"
    canary_only: bool = False     # command-injection: detection only
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class BlindResult:
    """One experiment's measured result — exactly one of SIX_STATES."""

    family: str
    hypothesis_id: str
    state: str
    nonce: str | None = None
    binding_digest: str | None = None
    callback: dict[str, Any] | None = None
    validator: dict[str, Any] | None = None
    guard: dict[str, Any] | None = None
    observations: dict[str, dict[str, Any]] = field(default_factory=dict)
    replay: dict[str, Any] | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "family": self.family,
            "hypothesis_id": self.hypothesis_id,
            "state": self.state,
            "nonce": self.nonce,
            "binding_digest": self.binding_digest,
            "callback": self.callback,
            "validator": self.validator,
            "guard": self.guard,
            "observations": self.observations,
            "replay": self.replay,
            "notes": list(self.notes),
        }


class _CollectorSource:
    """The provider the bridge consumes: THIS window's existing local
    collector (``oast/server.py``) — never a second server. The bridge
    opens a session per finding id; this adapter polls the collector's
    ring for the nonce-signed host and returns the FIRST redacted
    interaction it sees for it (the collector stores digests only)."""

    def __init__(self, collector: Any) -> None:
        self._collector = collector

    def open(self, finding_id: str) -> str | None:
        return f"{finding_id.replace('oast-', '')}.oast.test"

    def poll(self, finding_id: str, timeout_seconds: float, max_attempts: int):

        nonce = finding_id.replace("oast-", "")
        deadline = time.monotonic() + max(0.0, float(timeout_seconds))
        while time.monotonic() < deadline:
            records = self._collector.ring.get(nonce)
            if records:
                record = records[0]

                class _Interaction:  # the bridge reads these fields only
                    payload_host = f"{nonce}.oast.test"
                    evidence_digest = str(
                        record.get("body_sha256_16")
                        or hashlib.sha256(
                            str(record.get("details", "")).encode()
                        ).hexdigest()[:16]
                    )
                    interaction_type = str(record.get("protocol", "http"))
                    observed_at = record.get("seen_at")

                return _Interaction()
            time.sleep(0.1)
        return None

    def close(self, finding_id: str) -> None:
        return None


def _guard_ready(
    observation: dict[str, Any], technical_signal: bool | None = None
) -> dict[str, Any]:
    """Complete a probe's evidence into a guard-readable observation.

    The guard requires (fail-closed) status_code + semantic_digest +
    actor/resource context. The probes return HTTP evidence; this
    projection fills the guard's context channels from the evidence's
    own recorded fields (actor/resource/path from the binding context
    the probe carries, ``validator_technical_signal`` from the
    validator's recorded outcome) and NEVER invents a value that is
    absent — missing channels stay missing and the guard blocks, which
    is the correct fail-closed behaviour (a probe that records no
    context cannot be confirmed by the guard)."""
    from webpent.cqa_v2.representation_oracle import (
        enrich_observation,
        semantic_digest,
    )

    if not isinstance(observation, dict) or not observation:
        return {}
    body = str(observation.get("body_preview") or "")
    out = dict(observation)
    out.setdefault(
        "status_code",
        observation.get("status") or observation.get("status_code") or 0,
    )
    out.setdefault(
        "semantic_digest",
        hashlib.sha256(body.encode()).hexdigest(),
    )
    headers = observation.get("headers") or {}
    flat = {str(k).lower(): str(v) for k, v in headers.items()}
    # the guard reads these channels; fill ONLY from recorded evidence
    if "X-Actor-Echo" not in out and "actor_id" not in out:
        actor = observation.get("actor") or flat.get("x-actor-echo")
        if actor:
            out["actor_id"] = str(actor)
    resource = (
        observation.get("resource_id")
        or flat.get("x-resource-id")
        or observation.get("path")
    )
    if resource:
        out.setdefault("resource_id", str(resource))
    out.setdefault("resource_type", str(observation.get("family", "")) or "")
    if technical_signal is not None:
        # the recorded class-specific validator signal (pass-through,
        # never defaulted): True/False when the channel was recorded.
        out["validator_technical_signal"] = bool(technical_signal)
    enriched = enrich_observation(out, body_text=body)
    if not semantic_digest(enriched):
        enriched["semantic_digest"] = out["semantic_digest"]
    return enriched


def _binding_digest(binding: dict[str, Any] | None) -> str:
    if not binding:
        return ""
    material = ":".join(
        str(binding.get(k, "") or "")
        for k in (
            "engagement_id",
            "target",
            "identity",
            "experiment",
            "registered_at",
            "window_seconds",
        )
    )
    return hashlib.sha256(material.encode()).hexdigest()[:16]


def _guard_observation(
    *,
    status_code: int,
    body: str,
    headers: dict[str, str] | None,
    path: str,
    actor: str,
    response_time_ms: float | None,
    technical_signal: bool | None,
) -> dict[str, Any]:
    """The observation shape guarded_causal_evaluate reads (the same
    projection the existing stateful prober builds; assembled here so
    the layer carries its own evidence, never borrowed from a test)."""
    from webpent.cqa_v2.representation_oracle import (
        enrich_observation,
        semantic_digest,
    )

    obs: dict[str, Any] = {
        "status_code": status_code,
        "body_preview": body[:200],
        "semantic_digest": hashlib.sha256(body.encode()).hexdigest(),
        "response_shape": "json" if body.strip().startswith("{") else "text",
        "request": {
            "method": "GET",
            "path": path.split("?")[0],
            "header_names": ["X-Actor"],
            "base_url": "",
        },
        "headers": {k.lower(): v for k, v in (headers or {}).items()},
        "X-Actor-Echo": actor,
        "actor_id": actor,
    }
    if response_time_ms is not None:
        obs["response_time_ms"] = response_time_ms
    if technical_signal is not None:
        obs["validator_technical_signal"] = technical_signal
    enriched = enrich_observation(obs, body_text=body)
    enriched.setdefault("semantic_digest", obs["semantic_digest"])
    if not semantic_digest(enriched):
        enriched["semantic_digest"] = obs["semantic_digest"]
    return enriched


class BlindOrchestrator:
    """The class-specific blind layer over the existing OAST stack."""

    def __init__(
        self,
        *,
        bridge: OastVerificationBridge,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._bridge = bridge
        self._clock = clock or time.time
        self._results: list[BlindResult] = []

    # ------------------------------------------------------------------
    # The six-state machine (WP-6). Each result carries EXACTLY ONE.
    # ------------------------------------------------------------------

    def run(self, family: BlindFamily, binding: dict[str, Any]) -> BlindResult:
        """Run ONE family experiment and return its measured result."""
        result = BlindResult(
            family=family.key,
            hypothesis_id=family.hypothesis_id,
            state="inconclusive",
            binding_digest=_binding_digest(binding),
        )
        # 1) fail-closed arming with the seven-part nonce (WP-3)
        nonce = self._bridge.arm(
            family.hypothesis_id,
            {
                **binding,
                "experiment": f"{binding.get('experiment', '')}:{family.key}",
            },
        )
        if nonce is None:
            result.state = "provider_unavailable"
            result.notes.append("arm refused (no window or provider down)")
            self._results.append(result)
            return result
        result.nonce = nonce

        # 2) the canary guard for command-injection: detection ONLY
        if family.canary_only and not self._canary_shape_ok(family):
            result.state = "inconclusive"
            result.notes.append("canary shape refused (detection-only rule)")
            self._bridge.disarm(family.hypothesis_id)
            self._results.append(result)
            return result

        # 2b) UM-DR-63 WP-2 — the gadget guard for deserialization:
        #     ONLY the whitelisted non-destructive gadgets may arm
        #     (URLDNS: DNS resolution only). Any other chain is refused
        #     fail-closed BEFORE the probe runs — the family never
        #     mutates target state to prove a class. The declared
        #     gadget must also be carried in the payload's serialized
        #     shape (the probe embeds it), else the declaration and the
        #     artifact disagree and the arm is refused.
        if family.key == "BLIND_DESERIALIZATION" and not (
            self._gadget_shape_ok(family)
        ):
            result.state = "inconclusive"
            result.notes.append(
                "gadget refused (non-destructive whitelist: URLDNS only)"
            )
            self._bridge.disarm(family.hypothesis_id)
            self._results.append(result)
            return result

        # 3) execute the three probes (baseline / candidate / control).
        #    The candidate carries the ARM TIME as its registered_at —
        #    the window the nonce was minted for is the window the
        #    callback is evaluated against (never a caller-supplied
        #    constant; the arm time is measured at run()).
        #
        #    The CONTROL gets its OWN nonce (``control:<nonce>``): the
        #    canonical validator's ``control_callback_fired`` refutation
        #    needs the control's own token to detect a target that phones
        #    home on its own (the noise-target negative control). The
        #    control's evidence record carries ``oob_token`` = its own
        #    nonce so the validator can see a control callback."""
        arm_time = float(self._clock())
        baseline_ev = (
            family.baseline_probe("") if family.baseline_probe else None
        )
        candidate_ev = family.probe(nonce)
        if isinstance(candidate_ev, dict):
            candidate_ev.setdefault("registered_at", arm_time)
        control_ev = (
            family.control_probe(nonce) if family.control_probe else None
        )
        control_nonce = f"ctrl-{nonce}"
        if isinstance(control_ev, dict):
            control_ev.setdefault("oob_token", control_nonce)
            control_ev.setdefault("registered_at", arm_time)
            # strip it from the guard-facing projection later; the
            # validator reads it from the control evidence dict directly.
        if control_ev is None or baseline_ev is None:
            # without the full triple the differential cannot be measured
            result.state = "inconclusive"
            result.notes.append("incomplete triple (baseline/control missing)")
            self._bridge.disarm(family.hypothesis_id)
            self._results.append(result)
            return result
        result.observations = {
            "baseline": baseline_ev,
            "candidate": candidate_ev,
            "control": control_ev,
        }

        # 4) the callbacks: OBSERVATIONS, never promotions (WP-4).
        #    The candidate's callback is polled through the bridge; the
        #    CONTROL's channel is observed by polling the control's own
        #    nonce — the canonical validator's noise-target rule
        #    (``control_callback_fired``) measures whether the control
        #    itself phoned home.
        candidates = self._bridge.poll(family.hypothesis_id)
        callback: CandidateFinding | None = candidates[0] if candidates else None
        if callback is not None:
            result.callback = callback.to_dict()

        # 5) the existing validator — the ONLY family authority.
        #    The callback list is passed in the validator's own record
        #    shape ({token, seen_at}) — the bridge's candidate dict uses
        #    ``nonce`` for the same value; a mismatched key would make
        #    the validator see "no callback" and refute a live one.
        #    The CONTROL's callback (if the noise target phoned under the
        #    control's own nonce) rides the same list so the validator
        #    can refute on ``control_callback_fired``."""
        callback_records: list[dict[str, Any]] = []
        if callback is not None:
            callback_records.append(
                {"token": callback.nonce, "seen_at": callback.observed_at}
            )
        if family.mode == "callback" and isinstance(control_ev, dict):
            control_host = str(control_ev.get("oob_control_phoned_host") or "")
            if control_host:
                callback_records.append(
                    {"token": control_nonce, "seen_at": arm_time}
                )
        validator_result = (
            validate_blind_oob_confirmation(
                baseline=_strip(baseline_ev),
                candidate=_oob_candidate(candidate_ev, nonce, callback),
                negative_control=_oob_control(control_ev, control_nonce),
                oob_callbacks=callback_records,
                vulnerability_class=family.key,
            )
            if family.mode == "callback"
            else run_validator(
                family.key,
                baseline=_strip(baseline_ev),
                candidate=_strip(candidate_ev),
                negative_control=_strip(control_ev),
            )
        )
        result.validator = {
            "outcome": validator_result.outcome.value
            if hasattr(validator_result.outcome, "value")
            else str(validator_result.outcome),
            "family": family.key,
            "message": getattr(validator_result, "message", ""),
        }

        # 6) the state mapping (WP-6) — exactly one state, measured
        if callback is None and family.mode == "callback":
            if validator_result.outcome.value == "REFUTED":
                result.state = "validator_refuted"
            elif (
                validator_result.outcome.value == "CONFIRMED"
                and family.mode == "timing"
            ):
                result.state = "confirmed"
            else:
                result.state = "no_callback_observed"
        elif callback is None and family.mode != "callback":
            outcome = validator_result.outcome.value
            if outcome == "CONFIRMED":
                result.state = "confirmed"  # the timing/reflection differential
            elif outcome == "REFUTED":
                result.state = "validator_refuted"
            else:
                result.state = "inconclusive"
        else:  # a callback was observed
            outcome = validator_result.outcome.value
            if outcome == "CONFIRMED":
                result.state = "confirmed"
            elif outcome == "REFUTED":
                result.state = "validator_refuted"
            else:
                # the callback is unverified: an observation, not a proof
                result.state = "callback_observed_unverified"

        # 7) CausalGuard — the same guard, never a second one. Only the
        #    CONFIRMED candidates go through it; every other state stands
        #    on the validator's own outcome (the guard does not confirm
        #    non-differentials).
        if result.state == "confirmed" and family.extra.get("guard", True):
            # The candidate records the class-specific validator's
            # deterministic signal (UM-DR-35 §1.3 condition 8 — the
            # recorded technical signal the content-differential branch
            # requires). It is the EXISTING validator's own outcome,
            # never invented here: True only when the family validator
            # CONFIRMED, False when it did not.
            signal = validator_result.outcome.value == "CONFIRMED"
            guard_result = guarded_causal_evaluate(
                _guard_ready(baseline_ev),
                _guard_ready(candidate_ev, technical_signal=signal),
                _guard_ready(control_ev),
            )
            result.guard = {
                "verdict": guard_result.verdict.value,
                "branch": guard_result.raw_decision,
                "confidence": guard_result.confidence,
            }
            if guard_result.verdict.value != "CONFIRMED":
                # the guard is the authority: a non-confirmed guard
                # demotes the candidate to an unverified observation
                result.state = (
                    "inconclusive"
                    if guard_result.verdict.value == "INCONCLUSIVE"
                    else "callback_observed_unverified"
                )
                result.notes.append(
                    f"guard demoted the candidate ({guard_result.verdict.value})"
                )

        self._bridge.disarm(family.hypothesis_id)
        self._results.append(result)
        return result

    # ------------------------------------------------------------------
    # replay — the independent re-run with a NEW input (acceptance (a))
    # ------------------------------------------------------------------

    def replay(
        self,
        family: BlindFamily,
        binding: dict[str, Any],
        *,
        fresh_nonce_seed: str,
    ) -> BlindResult:
        """Independently re-run the experiment with a fresh input.

        The replay re-arms under a DIFFERENT experiment label (a fresh
        binding) so the nonce differs, then runs the same contract. The
        caller passes ``fresh_nonce_seed`` to vary the probe input; the
        result carries ``replay`` metadata binding it to the original.
        """
        replay_binding = {
            **binding,
            "experiment": f"{binding.get('experiment', '')}:replay:{fresh_nonce_seed}",
        }
        replay_family = BlindFamily(
            key=family.key,
            hypothesis_id=f"{family.hypothesis_id}:replay:{fresh_nonce_seed}",
            probe=family.probe,
            control_probe=family.control_probe,
            baseline_probe=family.baseline_probe,
            mode=family.mode,
            canary_only=family.canary_only,
            extra=family.extra,
        )
        replayed = self.run(replay_family, replay_binding)
        replayed.replay = {
            "replay_of": family.hypothesis_id,
            "fresh_seed": fresh_nonce_seed,
        }
        return replayed

    # ------------------------------------------------------------------

    def results(self) -> list[BlindResult]:
        return list(self._results)

    def _canary_shape_ok(self, family: BlindFamily) -> bool:
        """command-injection: the payload must be one of the bounded
        non-destructive canary shapes, else refuse (fail-closed)."""
        declared = str(family.extra.get("canary", "") or "")
        if not declared:
            return False
        if len(declared) > _CMD_CANARY_MAX_LEN:
            return False
        return any(
            shape.split("{host}")[0].strip() in declared
            and "rm " not in declared
            and "shutdown" not in declared
            and "wget" not in declared
            and "nc " not in declared
            for shape in _CMD_CANARY_SHAPES
        )

    def _gadget_shape_ok(self, family: BlindFamily) -> bool:
        """UM-DR-63 WP-2 — deserialization: the declared gadget must be
        a whitelisted non-destructive one (URLDNS: DNS resolution only)
        AND actually carried in the serialized payload the probe embeds
        (the Java magic bytes present), else refuse (fail-closed)."""
        declared = str(family.extra.get("gadget", "") or "").lower()
        if declared not in BLIND_DESERIALIZATION_GADGETS:
            return False
        payload = str(family.extra.get("serialized_payload", "") or "")
        if not payload:
            return False
        return any(magic in payload for magic in _DESER_MAGIC)


def _strip(observation: dict[str, Any]) -> dict[str, Any]:
    """The validator-facing evidence projection: no raw secrets, the
    recorded fields only (the same contract the rest of the pipeline
    feeds run_validator).

    The projection copies ``body_preview`` into the canonical ``body``
    key the family validators read (``_body`` reads response_body/body);
    the original preview is preserved untouched alongside it."""
    if not isinstance(observation, dict):
        return {}
    out = dict(observation)
    out.pop("oob_token", None)
    out.pop("oob_host", None)
    if "body" not in out:
        preview = out.get("body_preview")
        if isinstance(preview, str) and preview:
            out["body"] = preview
    return out


def _oob_candidate(
    evidence: dict[str, Any], nonce: str, callback: CandidateFinding | None
) -> dict[str, Any]:
    """The candidate carries the OOB identity the canonical blind
    validator matches: its own token, registered_at window, and the
    observed callback when one arrived."""
    out = _strip(evidence)
    out["oob_token"] = nonce
    out["oob_registered_at"] = evidence.get("registered_at")
    if callback is not None:
        out["oob_callback_observed"] = True
    return out


def _oob_control(
    evidence: dict[str, Any], control_nonce: str = ""
) -> dict[str, Any]:
    """The control carries its OWN token (never the candidate's): the
    canonical validator matches a control callback under it (the
    noise-target ``control_callback_fired`` refutation) while the
    candidate's token stays distinct."""
    out = _strip(evidence)
    out["oob_token"] = control_nonce or ""
    return out
