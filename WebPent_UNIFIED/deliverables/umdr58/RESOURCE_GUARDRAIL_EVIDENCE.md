# UM-DR-58 — Resource Guardrail Evidence (WP-e, the minimum hard guardrails)

The window's D0 declared four guardrails. Two landed; two were measured
NOT needed (or not admissible) and are recorded by name — the window law:
a named thaw that turns out unnecessary is recorded, never silently
taken.

## Landed: the cumulative LLM token ceiling + strict-cost mode

`shared/llm.py` + `config/settings.py` (both declared thaws):

- `llm_max_tokens_per_run` (default 0 = OFF): a cumulative HARD ceiling
  on the tokens providers actually REPORT in one managed run. Enforced
  in `_consume_llm_call_budget` — BEFORE any provider I/O, never after
  the spend; the attempt counter does not advance past the stop. Pricing
  is never estimated (only reported tokens count, the existing law).
- `llm_strict_cost_mode` (default False = OFF): the advisory
  `llm_warning_tokens_per_run` threshold becomes a HARD stop, also
  before provider I/O — for operators who must not exceed a run's cost.
- Both ride the existing budget context (`llm_usage_scope`), are
  reported by `get_llm_budget_summary` (max_tokens, strict_cost), and
  raise the existing `LLMBudgetExhaustedError` with named messages
  ("cumulative token ceiling reached", "strict-cost mode stopped the
  run") so callers fall back exactly as they already do for the
  call-count cap.
- Defaults preserve today's behavior byte-for-byte: the warning stays
  advisory until an operator opts in.

## Named, NOT used: the subprocess default timeout

The D0 row claimed `timeout=None` reaches the child today. Measured
WRONG: `tools/utils/subprocess.py` has had a default hard timeout since
its TEAM-1 hardening — `_DEFAULT_TIMEOUT = 300`, and `run_command`
falls back to it whenever the caller passes `None`
(`effective_timeout = timeout if timeout is not None else
_DEFAULT_TIMEOUT`). No thaw was taken; the tripwire
(`tests/test_umdr58_resource_guardrails.py`) pins the 300s default so
it cannot silently regress.

## Named, NOT used: the response-byte ceiling

The D0's own condition was "only if the existing read path admits it
without a second transport". Measured: the body-read sites are the
response hooks (`_attach_untrusted_content` / its async twin) — the
single point where the exact body is read for the untrusted-content
wrap and the callers; a bounded read would require httpx's private
content buffer (`Response._content`) or a second transport. Neither is
admissible. The LLM-side guardrails above already bound what reaches a
provider context. Recorded, not forced.

## Measured proof (`tests/test_umdr58_resource_guardrails.py`, 13 tests)

- the ceiling stops before provider I/O (the attempt counter frozen at
  the stop; blocked=true; reported_tokens exact);
- the ceiling is OFF by default; the warning stays advisory when it is;
- strict-cost mode makes the threshold a hard stop below-threshold
  unchanged (calls=0 at the stop — before the attempt);
- both settings read their documented env aliases
  (LLM_MAX_TOKENS_PER_RUN / WEBPENT_LLM_MAX_TOKENS_PER_RUN /
  WEBPENT_LLM_STRICT_COST_MODE);
- the subprocess default-timeout tripwire (300s);
- the response-read exactness tripwire (the hook still reads the exact
  body).

Related suites re-run green: `test_hunt_budget.py` +
`test_umdr33_hard_budget_and_creds.py` (38 passed together with the new
suite's 13).
