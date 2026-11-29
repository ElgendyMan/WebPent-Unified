"""UM-DR-54 E2 — phase-attributed request metering (compute isolation, G7).

The named architectural gap (UM-DR-53 W3 report §C1, FINAL_ACCEPTANCE
MATRIX G7/compute_isolation BLOCKED): the campaign path records no phase
costs — ``event_count`` measures capability, ``requests_used`` lives in
the dojo path only, and nobody can say how much of a campaign's traffic
is network work versus validator/replay/compute work, or whether the
compute phase is isolated from the network at all.

This module closes the gap AT THE SOURCE — the single transport
increment point (``shared/http.py::_count_outbound_request``, the same
point UM-DR-53 §5 C1 armed for the field-economics counter). Every
outbound request the pinned transports handle is attributed to the
CURRENT PHASE:

* ``network`` — discovery/probe/execution traffic (the campaign's
  default activity; also the attribution for requests outside any
  declared context).
* ``validator`` — requests issued while a validation lane runs (the
  validator node's declared phase).
* ``replay`` — requests issued by the strict replay verifier
  (``shared/verifier.py::verify_replay_evidence``), wherever it is
  called from.
* ``compute`` — requests issued during pure reasoning/planning nodes.
  A request here is an ISOLATION VIOLATION by declaration: compute is
  not supposed to touch the network. The violation count is measured
  and flagged — never silently ignored, never a gate that blocks.

Determinism (L8, the UM-DR-53 D-01 discipline): the phase counters are
plain ints behind a lock — a function of the REQUEST SEQUENCE, never a
clock. Re-running an identical campaign yields identical phase costs.
Wall-clock durations are additionally accumulated per phase as
AUXILIARY information (they may overlap; they are recorded, never
compared as the delta). The ON/OFF delta of this layer is the FLAGGED
COUNT: armed (default) records phase costs and flags compute-phase
requests; unarmed records nothing and changes no behavior — the raw
request stream is identical either way.

The node->phase mapping below is DECLARED (deliverables/umdr54/
DRIFT_REGISTER.md E2): every graph node belongs to exactly one phase;
an unmapped node falls on ``compute`` (the strict, visible default — a
request from it is flagged, so a missing mapping can never hide) and a
contract test (tests/test_umdr54_w1_phase_meter.py) refuses any builder
node without a mapping.
"""
from __future__ import annotations

import contextlib
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

PHASE_NETWORK = "network"
PHASE_VALIDATOR = "validator"
PHASE_REPLAY = "replay"
PHASE_COMPUTE = "compute"

ALL_PHASES = (PHASE_NETWORK, PHASE_VALIDATOR, PHASE_REPLAY, PHASE_COMPUTE)

#: The declared node->phase map. Nodes whose PRIMARY job issues target
#: traffic are network; the validation lanes are validator; everything
#: that reasons, plans, remembers, or reports is compute (and must not
#: touch the network — a request there is the isolation signal).
NODE_PHASES: dict[str, str] = {
    # --- network: discovery / probing / execution traffic ---
    "access_control": PHASE_NETWORK,
    "api_testing": PHASE_NETWORK,
    "auth": PHASE_NETWORK,
    "business_logic_fuzzer": PHASE_NETWORK,
    "cache_poisoning": PHASE_NETWORK,
    "cloud_storage": PHASE_NETWORK,
    "crawler": PHASE_NETWORK,
    "disclosed_report_intel": PHASE_NETWORK,
    "execution_sandbox": PHASE_NETWORK,
    "exploit_chainer": PHASE_NETWORK,
    "graphql_testing": PHASE_NETWORK,
    "identity_provisioning": PHASE_NETWORK,
    "identity_provisioning_pre_auth": PHASE_NETWORK,
    "identity_workflow": PHASE_NETWORK,
    "javascript_intelligence": PHASE_NETWORK,
    "oauth_misconfig": PHASE_NETWORK,
    "post_exploitation": PHASE_NETWORK,
    "protocol_depth": PHASE_NETWORK,
    "prototype_pollution": PHASE_NETWORK,
    "recon": PHASE_NETWORK,
    "recon_fanout": PHASE_NETWORK,
    "recon_join": PHASE_NETWORK,
    "request_smuggling": PHASE_NETWORK,
    "smart_campaigns_execution": PHASE_NETWORK,
    "subdomain_takeover": PHASE_NETWORK,
    "surface_sizing": PHASE_NETWORK,
    "target_package_preflight": PHASE_NETWORK,
    "waf_detector": PHASE_NETWORK,
    "wildcard_scope": PHASE_NETWORK,
    # --- validator: evidence adjudication ---
    "validator": PHASE_VALIDATOR,
    "devils_advocate": PHASE_VALIDATOR,
    # --- compute: reasoning / planning / memory / reporting ---
    "active_research": PHASE_COMPUTE,
    "appmodel": PHASE_COMPUTE,
    "attack_chain": PHASE_COMPUTE,
    "attack_graph": PHASE_COMPUTE,
    "autonomous_controller": PHASE_COMPUTE,
    "brain_engine": PHASE_COMPUTE,
    "business_impact": PHASE_COMPUTE,
    "causal_research": PHASE_COMPUTE,
    "cross_reasoning": PHASE_COMPUTE,
    "cvss_engine": PHASE_COMPUTE,
    "dedup_gate": PHASE_COMPUTE,
    "discovery_intel": PHASE_COMPUTE,
    "experiment_planner": PHASE_COMPUTE,
    "executive_summary": PHASE_COMPUTE,
    "hypothesis": PHASE_COMPUTE,
    "hypothesis_evolution": PHASE_COMPUTE,
    "knowledge_gap": PHASE_COMPUTE,
    "lesson_consultation": PHASE_COMPUTE,
    "lesson_extraction": PHASE_COMPUTE,
    "next_best_action": PHASE_COMPUTE,
    "payload_generator": PHASE_COMPUTE,
    "payload_optimizer": PHASE_COMPUTE,
    "planner": PHASE_COMPUTE,
    "rabbit_hole": PHASE_COMPUTE,
    "recovery": PHASE_COMPUTE,
    "reflection": PHASE_COMPUTE,
    "reporter": PHASE_COMPUTE,
    "research_campaign": PHASE_COMPUTE,
    "research_loop": PHASE_COMPUTE,
    "research_memory": PHASE_COMPUTE,
    "research_qc": PHASE_COMPUTE,
    "research_session": PHASE_COMPUTE,
    "researcher_brain": PHASE_COMPUTE,
    "scope_enforcer": PHASE_COMPUTE,
    "scope_review": PHASE_COMPUTE,
    "skg_coverage": PHASE_COMPUTE,
    "smart_campaigns": PHASE_COMPUTE,
    "strategist": PHASE_COMPUTE,
    "target_understanding": PHASE_COMPUTE,
    "vip_orchestrator": PHASE_COMPUTE,
}

#: Requests attributed to the compute phase are isolation violations by
#: declaration; the meter counts them (never blocks).
COMPUTE_ISOLATION_VIOLATION_PHASES = frozenset({PHASE_COMPUTE})

_LOCK = threading.Lock()
_PHASE_REQUESTS: dict[str, int] = dict.fromkeys(ALL_PHASES, 0)
_PHASE_DURATIONS_S: dict[str, float] = dict.fromkeys(ALL_PHASES, 0.0)
_COMPUTE_VIOLATIONS: int = 0
_ARMED: bool = True

_PHASE_STACK: dict[int, list[str]] = {}
_DEFAULT_PHASE = PHASE_NETWORK


def set_armed(armed: bool) -> None:
    """Arm/disarm the meter (the ON/OFF measurement toggle).

    Disarmed, the meter records NOTHING and notes no violations; the
    request stream and every behavior are identical. The delta between
    the two states is exactly the recorded/flagged counts.
    """
    global _ARMED
    with _LOCK:
        _ARMED = bool(armed)


def is_armed() -> bool:
    with _LOCK:
        return _ARMED


def phase_for_node(node_name: str) -> str:
    """The declared phase of a graph node (strict default: compute)."""
    return NODE_PHASES.get(str(node_name), PHASE_COMPUTE)


@contextmanager
def phase_context(phase: str) -> Iterator[None]:
    """Enter a phase scope. The innermost scope owns the attribution.

    Also accumulates the auxiliary wall-clock duration of the scope for
    its phase (durations may overlap across phases — they are recorded
    as auxiliary information; the request counts are the deterministic
    measure).
    """
    thread_id = threading.get_ident()
    with _LOCK:
        _PHASE_STACK.setdefault(thread_id, []).append(phase)
    started = time.monotonic()
    try:
        yield
    finally:
        elapsed = time.monotonic() - started
        with _LOCK:
            stack = _PHASE_STACK.get(thread_id)
            if stack:
                with contextlib.suppress(ValueError):  # defensive
                    stack.remove(phase)
            if _ARMED:
                _PHASE_DURATIONS_S[phase] = (
                    _PHASE_DURATIONS_S.get(phase, 0.0) + elapsed
                )


def current_phase() -> str:
    """The innermost declared phase on this thread (default: network)."""
    stack = _PHASE_STACK.get(threading.get_ident())
    if stack:
        return stack[-1]
    return _DEFAULT_PHASE


def note_outbound_request() -> None:
    """Attribute one handled outbound request to the current phase.

    Called from the SINGLE transport increment point. Pure measurement:
    never raises into the caller, never gates, never influences the
    request. A request attributed to the compute phase increments the
    isolation-violation counter (measured, flagged, never blocking).
    """
    global _COMPUTE_VIOLATIONS
    phase = current_phase()
    try:
        with _LOCK:
            if not _ARMED:
                return
            _PHASE_REQUESTS[phase] = _PHASE_REQUESTS.get(phase, 0) + 1
            if phase in COMPUTE_ISOLATION_VIOLATION_PHASES:
                _COMPUTE_VIOLATIONS += 1
    except Exception:  # pragma: no cover — measurement must never break
        pass


def requests_used() -> int:
    """Total metered requests across all phases (the campaign's
    ``requests_used`` — moved into the campaign path from the shared
    transport source, per the window's declared fix)."""
    with _LOCK:
        return sum(_PHASE_REQUESTS.values())


def compute_isolation_violations() -> int:
    """Requests issued during the compute phase (the isolation signal)."""
    with _LOCK:
        return _COMPUTE_VIOLATIONS


def snapshot() -> dict[str, Any]:
    """The measured phase-cost record for a campaign summary.

    The request counts are the DETERMINISTIC measure (a function of the
    request sequence — identical re-runs yield identical numbers); the
    durations are auxiliary wall-clock information that may overlap.
    """
    with _LOCK:
        phases = {
            phase: {
                "requests": int(_PHASE_REQUESTS.get(phase, 0)),
                "duration_s": round(float(_PHASE_DURATIONS_S.get(phase, 0.0)), 3),
            }
            for phase in ALL_PHASES
        }
        return {
            "schema": "umdr54-phase-costs/1.0.0",
            "armed": _ARMED,
            "phases": phases,
            "requests_used": sum(
                entry["requests"] for entry in phases.values()
            ),
            "compute_isolation_violations": int(_COMPUTE_VIOLATIONS),
            "determinism": "requests are a function of the request "
                           "sequence (L8); durations are auxiliary and "
                           "may overlap",
        }


def reset() -> None:
    """Reset all counters (tests and fresh campaign processes)."""
    global _COMPUTE_VIOLATIONS
    with _LOCK:
        for phase in ALL_PHASES:
            _PHASE_REQUESTS[phase] = 0
            _PHASE_DURATIONS_S[phase] = 0.0
        _COMPUTE_VIOLATIONS = 0
        _PHASE_STACK.clear()


__all__ = [
    "ALL_PHASES",
    "COMPUTE_ISOLATION_VIOLATION_PHASES",
    "NODE_PHASES",
    "PHASE_COMPUTE",
    "PHASE_NETWORK",
    "PHASE_REPLAY",
    "PHASE_VALIDATOR",
    "compute_isolation_violations",
    "current_phase",
    "is_armed",
    "note_outbound_request",
    "phase_context",
    "phase_for_node",
    "requests_used",
    "reset",
    "set_armed",
    "snapshot",
]
