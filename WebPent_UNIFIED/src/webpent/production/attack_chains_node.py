"""UM-DR-46 Phase D — the attack-chain production node.

Wires the cross-feature attack reasoning (researcher/attack_chains.py)
into the graph AFTER the appmodel node and BEFORE the researcher-brain
node: composes the SKG's evidence-backed facts into multi-step chain
candidates and emits ONE canonical hypothesis per chain into the
ORDINARY pool (same strategist ranking, same promotion gates).

Hard limits: no network I/O, no lifecycle authority, never a finding
or confirmation, never bypasses CausalGuard / ProofBundle / Replay.
"""
from __future__ import annotations

import logging
from typing import Any

from webpent.appmodel.skg import build_security_knowledge_graph
from webpent.researcher.attack_chains import (
    compose_attack_chains,
    summarize_chains,
)
from webpent.researcher.composite_chain_engine import (
    ENGINE,
    composite_chain_hypotheses,
)

logger = logging.getLogger(__name__)

__all__ = ["attack_chain_node"]


def _get(state: Any, key: str) -> Any:
    if isinstance(state, dict):
        return state.get(key)
    return getattr(state, key, None)


def attack_chain_node(state: Any) -> dict[str, Any]:
    """Compose the SKG into cross-feature attack-chain candidates."""
    try:
        model = build_security_knowledge_graph(state)
    except Exception as exc:  # noqa: BLE001 — advisory node, never fatal
        logger.warning("attack chain construction failed (advisory): %s", exc)
        return {
            "attack_chains": [],
            "attack_chain_summary": {
                "built": False,
                "error": str(exc)[:200],
                "advisory_only": True,
            },
            "hypotheses": [],
        }

    chains = compose_attack_chains(model)
    # UM-DR-53 §4 B1: the pool emission is now the EXECUTABLE composite
    # form (same deterministic ids as Phase D, so re-emission dedupes);
    # the evidence contract carries the per-step preconditions,
    # principals, discriminating experiments and the composite criterion
    # UM-DR-57 (W2, declared thaw): the real initial state writes the URL
    # on the declared ``target`` object, never a top-level ``target_url``
    # (battery #26's measurement, L22) — resolve it by the declared-key
    # ladder the spine already owns (reuse, not a second ladder), so the
    # emitted chains carry the scope the planner's scope check needs.
    from webpent.production.modern_spine_integration import (
        _derive_target_url,  # noqa: SLF001 — the sibling's own ladder
    )

    state_map = state if isinstance(state, dict) else {
        key: _get(state, key) for key in ("target_url", "target", "url")}
    hypotheses = composite_chain_hypotheses(
        model, _derive_target_url(state_map))
    summary = summarize_chains(model)
    summary.update({
        "built": True,
        "composite_engine": ENGINE,
        "influence_contract": (
            "advisory for research prioritization only — never authorizes, "
            "never confirms, never bypasses CausalGuard/ProofBundle/Replay"
        ),
    })
    return {
        "attack_chains": chains,
        "attack_chain_summary": summary,
        "hypotheses": hypotheses,
    }
