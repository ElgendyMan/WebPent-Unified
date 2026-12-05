"""UM-DR-58 WP-e — the minimum hard resource guardrails.

The contract under test (deliverables/umdr58/RESOURCE_GUARDRAIL_EVIDENCE.md):
the cumulative reported-token ceiling and strict-cost mode stop BEFORE any
provider I/O — never after the spend; both default OFF so today's
advisory behavior is unchanged; the subprocess default timeout the
window's D0 claimed was missing ALREADY exists (300s, `_DEFAULT_TIMEOUT`)
and is pinned here so it cannot silently regress.
"""

from __future__ import annotations

import pytest

from webpent.config.settings import Settings
from webpent.shared.llm import (
    LLMBudgetExhaustedError,
    _consume_llm_call_budget,
    _record_llm_budget_tokens,
    get_llm_budget_summary,
    llm_usage_scope,
)


class TestTheCumulativeTokenCeiling:
    def test_the_ceiling_stops_before_provider_io(self) -> None:
        settings = Settings(llm_max_tokens_per_run=1000)
        with llm_usage_scope(settings):
            _record_llm_budget_tokens(600)
            _consume_llm_call_budget()  # still below: the attempt is reserved
            _record_llm_budget_tokens(600)  # 1200 >= 1000 now
            with pytest.raises(LLMBudgetExhaustedError) as caught:
                _consume_llm_call_budget()
            assert "cumulative token ceiling" in str(caught.value)
            # the stop happened BEFORE the provider I/O: no new attempt
            summary = get_llm_budget_summary()
            assert summary["blocked"] is True
            assert summary["calls"] == 1
            assert summary["reported_tokens"] == 1200

    def test_the_ceiling_is_off_by_default(self) -> None:
        with llm_usage_scope(Settings()):
            budget = get_llm_budget_summary()
            assert budget["max_tokens"] in (0, None) or budget["max_tokens"] == 0
            assert budget["strict_cost"] is False
            _record_llm_budget_tokens(10_000_000)
            _consume_llm_call_budget()  # no ceiling: the attempt is reserved
            assert get_llm_budget_summary()["blocked"] is False

    def test_the_warning_stays_advisory_when_the_ceiling_is_off(self) -> None:
        settings = Settings(llm_warning_tokens_per_run=100,
                            llm_max_tokens_per_run=0)
        with llm_usage_scope(settings):
            _record_llm_budget_tokens(500)
            _consume_llm_call_budget()  # the threshold warns, never stops
            summary = get_llm_budget_summary()
            assert summary["warning_emitted"] is True
            assert summary["blocked"] is False


class TestStrictCostMode:
    def test_strict_cost_mode_makes_the_threshold_a_hard_stop(self) -> None:
        settings = Settings(llm_warning_tokens_per_run=100,
                            llm_strict_cost_mode=True)
        with llm_usage_scope(settings):
            _record_llm_budget_tokens(150)
            with pytest.raises(LLMBudgetExhaustedError) as caught:
                _consume_llm_call_budget()
            assert "strict-cost mode" in str(caught.value)
            summary = get_llm_budget_summary()
            assert summary["blocked"] is True
            assert summary["calls"] == 0  # stopped BEFORE the attempt

    def test_strict_cost_mode_below_the_threshold_is_unchanged(self) -> None:
        settings = Settings(llm_warning_tokens_per_run=100,
                            llm_strict_cost_mode=True)
        with llm_usage_scope(settings):
            _record_llm_budget_tokens(10)
            _consume_llm_call_budget()
            assert get_llm_budget_summary()["blocked"] is False


class TestTheSettingsKnobs:
    @pytest.mark.parametrize("alias", [
        "LLM_MAX_TOKENS_PER_RUN", "WEBPENT_LLM_MAX_TOKENS_PER_RUN",
    ])
    def test_the_ceiling_reads_both_aliases(self, alias: str,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(alias, "4321")
        assert Settings().llm_max_tokens_per_run == 4321

    @pytest.mark.parametrize("value,expected", [("true", True), ("1", True),
                                                ("false", False), ("0", False)])
    def test_strict_cost_mode_reads_the_env(self, value: str, expected: bool,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("WEBPENT_LLM_STRICT_COST_MODE", value)
        assert Settings().llm_strict_cost_mode is expected


class TestTheSubprocessDefaultTimeout:
    def test_the_default_hard_timeout_exists_and_is_pinned(self) -> None:
        """The D0 row claimed `timeout=None` reaches the child — measured
        WRONG: `run_command` falls back to `_DEFAULT_TIMEOUT` (300s). The
        tripwire pins the default so it cannot silently regress; the
        register records the row "named, not used"."""
        from webpent.tools.utils.subprocess import _DEFAULT_TIMEOUT

        assert _DEFAULT_TIMEOUT == 300

    def test_the_response_byte_ceiling_is_named_not_used(self) -> None:
        """The D0 row's own condition: only if the read path admits it
        without a second transport. Measured: the body-read sites are
        response hooks that must preserve the exact body for the
        untrusted-content wrap and the callers; a bounded read would
        need httpx's private content buffer. Recorded, not forced."""
        import inspect

        from webpent.shared import http as http_mod

        source = inspect.getsource(http_mod._attach_untrusted_content)
        assert "response.read()" in source  # the exact-body read stays
