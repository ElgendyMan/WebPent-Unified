"""AdvisorySelectionBridge — the brain-path wiring (UM-DR-68, 2026-12-23).

The umdr67 close named it in these words: "wiring an actual model into
the loop's advisory step (the projection is the bounded context; the
wiring is a brain-path decision)". This module is that wiring.

``ResearchControlLoop.step`` has accepted an ``llm_selection_hint`` since
its origin — but nobody produced one: the campaign called
``research_step()`` with no hint, and the loop's bounded context
projection (carrying the registered candidates and the ledger's own
verdicts since UM-DR-67) was computed and never handed to any model.
The bridge closes that gap:

- it reads the loop's context projection and proposes ONE selection
  hint — the advisory opinion of a "brain" over the registration;
- with no LLM client configured (the engineering-verification mode,
  the gates' mode) the proposal is DETERMINISTIC (the
  ``deterministic-mock`` advisory — the ``llm_researcher`` idiom: mock
  selection and real selection share one bounded output schema);
- with a client configured, the same bounded schema goes to the real
  model: the prompt carries ids, signatures, cells and verdicts only
  (never payload text), the response is parsed fail-closed, and the
  proposed id is validated against the projection's OWN registered ids
  — a hint the model never saw is dropped (injection-resistant);
- provider failures raise an explicit REAL_API error, never masked by
  a mock fallback (the ``llm_researcher`` idiom).

THE LAW (unchanged, enforced by the loop, not by this bridge): the
hint is ADVISORY ONLY — ``step`` honors it only within its own
adaptive order over the one experiment ledger; the first ELIGIBLE plan
of that order stays the selection whenever the hint falls outside it.
"""
from __future__ import annotations

import json
import re
from typing import Any

__all__ = ["AdvisorySelectionBridge"]

_ADVISORY_SOURCE_MOCK = "deterministic-mock"


class AdvisorySelectionBridge:
    """Produces the loop's advisory selection hint from the projection.

    Deterministic by default (no client); the REAL_API path activates
    only when a client is injected at the wiring point (the campaign's
    ``advisory_selection_bridge`` property).
    """

    def __init__(self, llm_client: Any | None = None) -> None:
        self.llm_client = llm_client
        self.consultations = 0

    # -- the one public seam ------------------------------------------------
    def propose_hint(self, projection: dict[str, Any]) -> dict[str, Any]:
        """Propose one hint from the loop's context projection.

        Returns a bounded record — hint, source, advisory_only and the
        structural counters only; never the raw prompt or response.
        """
        self.consultations += 1
        registered = self._registered(projection)
        if self.llm_client is None:
            return self._deterministic_hint(registered)
        return self._llm_hint(registered)

    # -- the deterministic-mock advisory (offline default) ------------------
    @staticmethod
    def _deterministic_hint(registered: list[dict[str, Any]]
                            ) -> dict[str, Any]:
        """A faithful deterministic advisory: the first registered plan
        the LEDGER itself still allows (repeat_allowed and not closed
        by a clean negative). The loop still decides (its adaptive
        order); this is the mock opinion, not the selection."""
        for entry in registered:
            if (entry.get("repeat_allowed")
                    and not entry.get("cell_closed_by_clean_negative")):
                return {"hint": entry["candidate_id"],
                        "advisory_source": _ADVISORY_SOURCE_MOCK,
                        "advisory_only": True, "hint_registered": True,
                        "candidates_considered": len(registered)}
        return {"hint": None, "advisory_source": _ADVISORY_SOURCE_MOCK,
                "advisory_only": True, "hint_registered": False,
                "candidates_considered": len(registered)}

    # -- the REAL_API advisory (same bounded schema as the mock) ------------
    def _llm_hint(self, registered: list[dict[str, Any]]
                  ) -> dict[str, Any]:
        source = getattr(self.llm_client, "model_name", "llm")
        if not registered:
            return {"hint": None, "advisory_source": source,
                    "advisory_only": True, "hint_registered": False,
                    "candidates_considered": 0}
        prompt = self._build_prompt(registered)
        try:
            response = self.llm_client.generate(prompt, max_tokens=200)
        except Exception as exc:  # explicit REAL_API failure, unmasked
            raise RuntimeError(
                f"REAL_API_ADVISORY_SELECTION_FAILED:{type(exc).__name__}"
            ) from exc
        text = (response.content if hasattr(response, "content")
                else str(response))
        candidate_id = self._parse_candidate_id(text)
        # Injection-resistant: the id must be one the model actually SAW.
        registered_ids = {e["candidate_id"] for e in registered}
        valid = candidate_id in registered_ids
        return {"hint": candidate_id if valid else None,
                "advisory_source": source, "advisory_only": True,
                "hint_registered": valid,
                "candidates_considered": len(registered)}

    @staticmethod
    def _build_prompt(registered: list[dict[str, Any]]) -> str:
        """The bounded prompt: ids, signatures, cells and verdicts only —
        no payload text, no headers, no target material."""
        entries = [{"candidate_id": e.get("candidate_id"),
                    "signature": e.get("signature"),
                    "coverage_cell": e.get("coverage_cell"),
                    "repeat_allowed": e.get("repeat_allowed"),
                    "cell_closed_by_clean_negative":
                        e.get("cell_closed_by_clean_negative")}
                   for e in registered]
        return ("Advisory selection over a research loop's registered "
                "candidates. Each entry: candidate_id, experiment "
                "signature, coverage cell, and the evidence ledger's own "
                "verdicts. Propose ONE candidate_id to research next "
                "(an id whose repeat is still allowed and whose cell is "
                "not closed). Answer with JSON only, exactly "
                '{"candidate_id": "<one of the listed ids>"}. '
                f"Registered candidates: {json.dumps(entries, sort_keys=True)}")

    @staticmethod
    def _parse_candidate_id(text: str) -> str | None:
        """Fail-closed JSON extraction of the candidate_id (first
        ``{"candidate_id": ...}`` object; malformed text yields None)."""
        match = re.search(r"\{[^{}]*\"candidate_id\"\s*:\s*\"([^\"]+)\""
                          r"[^{}]*\}", text)
        return match.group(1) if match else None

    @staticmethod
    def _registered(projection: Any) -> list[dict[str, Any]]:
        if not isinstance(projection, dict):
            return []
        registered = projection.get("registered_candidates")
        return registered if isinstance(registered, list) else []
