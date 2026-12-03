"""UM-DR-57 (W1) — the sqlmap confirmation parser agrees with sqlmap's
literal words.

Battery #27 (run 47042155292) measured two ``tool_verdicts`` with
``deterministic_marker = true`` on runs sqlmap had literally closed with
``all tested parameters do not appear to be injectable``: the parser's bare
``appears to be`` pattern matched an unrelated technique-usable INFO line
and a dynamic-content warning, and — being the "other positive marker" the
negative guard asks for — defeated that guard. The lines below are the
tool's literal lines from that battery (timestamps dropped); no session
value rides in them.
"""
from __future__ import annotations

from webpent.agents.validator import agent as validator_agent
from webpent.tools.exploitation.sqlmap import parse_sqlmap_confirmation

NEGATIVE_CLOSE = (
    "[WARNING] (custom) POST parameter 'JSON email' does not seem to be injectable\n"
    "[CRITICAL] all tested parameters do not appear to be injectable. Try to "
    "increase values for '--level'/'--risk' options if you wish to perform "
    "more tests."
)
ORDER_BY_TECHNIQUE_LINE = (
    "[INFO] 'ORDER BY' technique appears to be usable. This should reduce "
    "the time needed to find the right number of query columns. "
    "Automatically extending the range for current UNION query injection "
    "technique test"
)
DYNAMIC_CONTENT_LINE = (
    "[CRITICAL] target URL content appears to be heavily dynamic. sqlmap "
    "is going to retry the request(s)"
)
INJECTION_STATEMENT = (
    "Parameter: id (GET)\n"
    "    Type: boolean-based blind\n"
    "    Title: AND boolean-based blind - WHERE or HAVING clause\n"
    "    Payload: id=1 AND 4213=4213\n"
    "\n"
    "Parameter: id appears to be 'AND boolean-based blind - WHERE or "
    "HAVING clause' injectable\n"
)


def _closed_run(parameter: str, unrelated_line: str) -> str:
    """A run sqlmap closes as not injectable, carrying one unrelated
    "appears to be" line — the shape battery #27 measured."""
    return (
        "[WARNING] heuristic (basic) test shows that (custom) POST parameter "
        f"'{parameter}' might not be SQL injectable\n"
        f"{unrelated_line}\n"
        "[WARNING] (custom) POST parameter 'JSON email' does not seem to be injectable\n"
        "[CRITICAL] all tested parameters do not appear to be injectable. Try to "
        "increase values for '--level'/'--risk' options if you wish to perform "
        "more tests."
    )


def test_a_literal_negative_close_with_the_order_by_line_is_not_a_marker() -> None:
    output = _closed_run("JSON email", ORDER_BY_TECHNIQUE_LINE)
    assert parse_sqlmap_confirmation(output) is False
    assert validator_agent._deterministic_check("sqli", output) is False  # noqa: SLF001 — the caller


def test_a_literal_negative_close_with_the_dynamic_content_line_is_not_a_marker() -> None:
    output = _closed_run("JSON status", DYNAMIC_CONTENT_LINE)
    assert parse_sqlmap_confirmation(output) is False
    assert validator_agent._deterministic_check("sqli", output) is False  # noqa: SLF001 — the caller


def test_the_technique_and_dynamic_lines_alone_are_not_markers() -> None:
    assert parse_sqlmap_confirmation(ORDER_BY_TECHNIQUE_LINE) is False
    assert parse_sqlmap_confirmation(DYNAMIC_CONTENT_LINE) is False


def test_the_real_injection_statement_is_still_a_marker() -> None:
    # narrowing only: the injection statement itself ("appears to be …
    # injectable" on one line) confirms exactly as before
    assert parse_sqlmap_confirmation(INJECTION_STATEMENT) is True
    assert validator_agent._deterministic_check("sqli", INJECTION_STATEMENT) is True  # noqa: SLF001


def test_an_injection_statement_survives_a_negative_sentence_about_another_parameter() -> None:
    mixed = (
        "[WARNING] GET parameter 'page' does not seem to be injectable\n"
        "Parameter: id appears to be 'AND boolean-based blind - WHERE or "
        "HAVING clause' injectable\n"
        "sqlmap identified the following injection point(s) with a total of "
        "31 HTTP(s) requests:\n"
        "Type: boolean-based blind\n"
    )
    assert parse_sqlmap_confirmation(mixed) is True


def test_the_bare_negative_close_stays_negative() -> None:
    assert parse_sqlmap_confirmation(NEGATIVE_CLOSE) is False
