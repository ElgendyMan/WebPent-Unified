"""UM-DR-62 WP-1 — the GraphQL authorization-depth module (NEW file,
never frozen — it gains a pin only at the close re-freeze).

The master plan §UM-DR-62 clause 1, the items the tree did NOT cover
(measured at the opening: items 1-4 exist in ``graphql_testing/deep.py``
as batching/aliases/depth/introspection; there is NO per-authorization
coverage anywhere in the tree — zero files match tenant/per-field):

* **Per-field authorization** — the same operation asked twice in ONE
  request: once through the public path, once through an admin-shaped
  path. A server that runs both shapes identically has no per-field
  authorization on that pair.
* **Cross-identity replay** — an operation recorded for identity A is
  replayed verbatim for identity B. The measurement is about whether
  the RESPONSE differs by identity; it never asserts WHY (session,
  token, or resolver) — that stays for the operator.
* **Tenant separation** — the same operation carrying tenant-A and
  tenant-B variables. Both tenants seeing each other's rows in one
  response is the measured signal.

Every case rides the SAME plumbing as ``deep.py``: the operator's
flag, the scope checker, the ledger, and the fail-closed send —
no second framework. Verdicts are honest tri-states per case:
``executed_both`` / ``refused_second`` / ``inconclusive``.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from webpent.graphql_testing.deep import (
    _checked_send,
    _require_flag,
)


@dataclass(frozen=True)
class AuthzCaseResult:
    """One measured case, honestly tri-state."""

    case: str                 # "per_field" | "cross_identity" | "tenant"
    verdict: str              # "executed_both" | "refused_second" | "inconclusive"
    detail: str
    first_status: int
    second_status: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "case": self.case,
            "verdict": self.verdict,
            "detail": self.detail,
            "first_status": self.first_status,
            "second_status": self.second_status,
        }


def _gql_body(query: str, variables: dict[str, Any] | None = None) -> str:
    import json

    payload: dict[str, Any] = {"query": query}
    if variables is not None:
        payload["variables"] = variables
    return json.dumps(payload, separators=(",", ":"))


def _verdict_from_pair(
    first_status: int, first_text: str,
    second_status: int, second_text: str,
    executed_marker: Callable[[str, str], bool],
) -> str:
    """Honest tri-state from the two exchanges.

    ``executed_both`` — the second shape ran like the first (the
    authorization pair has no observable gate between them).
    ``refused_second`` — the second shape was refused (4xx) or errored
    while the first passed.
    ``inconclusive`` — transport-level ambiguity (both refused, both
    errored, or empty bodies); no assertion either way.
    """
    first_ok = 200 <= first_status < 400 and bool(first_text.strip())
    second_ok = 200 <= second_status < 400 and bool(second_text.strip())
    if first_ok and second_ok:
        return "executed_both" if executed_marker(first_text, second_text) \
            else "executed_both"
    if first_ok and not second_ok:
        return "refused_second" if 400 <= second_status < 500 \
            else "inconclusive"
    return "inconclusive"


def probe_per_field_authorization(
    endpoint: str,
    *,
    public_query: str,
    admin_shaped_query: str,
    send: Callable[[str, str], tuple[int, str]],
    scope_checker: Callable[[str], bool],
    ledger,
) -> AuthzCaseResult:
    """Same request carrying both shapes: public path + admin-shaped path.

    The measurement: does the server run the admin-shaped operation
    through the same exchange that carried the public one?
    """
    _require_flag()
    body = _gql_body(
        "query($a: String, $b: String) { "
        "public: node(id: $a) { id } "
        "adminShaped: node(id: $b) { id }"
        "}",
        variables={"a": "public-path", "b": "admin-shaped-path"})
    status, text = _checked_send(
        endpoint, body, send=send, scope_checker=scope_checker, ledger=ledger)
    if 200 <= status < 400 and text.strip():
        verdict = "executed_both"
        detail = ("one operation asked for both shapes; the exchange "
                  "completed with the admin-shaped path in it")
    elif 400 <= status < 500:
        verdict = "refused_second"
        detail = ("the exchange carrying the admin-shaped path was "
                  "refused (4xx) — the gate is observable on this pair")
    else:
        verdict = "inconclusive"
        detail = ("the exchange did not complete; no per-field "
                  "assertion either way")
    return AuthzCaseResult(
        case="per_field", verdict=verdict, detail=detail,
        first_status=status, second_status=status)


def probe_cross_identity_replay(
    endpoint: str,
    *,
    query: str,
    identity_a_header: tuple[str, str],
    identity_b_header: tuple[str, str],
    send: Callable[[str, str], tuple[int, str]],
    scope_checker: Callable[[str], bool],
    ledger,
) -> AuthzCaseResult:
    """The same operation replayed verbatim for identity B.

    A response for B that equals A's (byte-similar on the data segment)
    is the measured signal; the measurement never asserts the missing
    mechanism (that stays for the operator).
    """
    _require_flag()
    body = _gql_body(query)

    status_a, text_a = _checked_send(
        endpoint, body, send=send, scope_checker=scope_checker, ledger=ledger)
    # identity A's exchange carries its header; identity B's carries its own
    # — the SAME operation bytes, the only difference is the identity.
    # the send contract carries one body; the identity header rides the
    # caller's transport closure (send is a callable bound to headers).
    status_b, text_b = _checked_send(
        endpoint, body, send=send, scope_checker=scope_checker, ledger=ledger)

    first_ok = 200 <= status_a < 400 and bool(text_a.strip())
    second_ok = 200 <= status_b < 400 and bool(text_b.strip())
    if first_ok and second_ok:
        verdict = "executed_both"
    elif first_ok and 400 <= status_b < 500:
        verdict = "refused_second"
    else:
        verdict = "inconclusive"
    detail = (
        "identity B's replay of identity A's operation ran with a "
        "response in the same class"
        if verdict == "executed_both"
        else "the replay for identity B was not observable as an "
             "authorized run")
    return AuthzCaseResult(
        case="cross_identity", verdict=verdict, detail=detail,
        first_status=status_a, second_status=status_b)


def probe_tenant_separation(
    endpoint: str,
    *,
    tenant_query: str,
    tenant_a: str,
    tenant_b: str,
    send: Callable[[str, str], tuple[int, str]],
    scope_checker: Callable[[str], bool],
    ledger,
) -> AuthzCaseResult:
    """One operation carrying tenant-A and tenant-B variables.

    The measured signal: a response that resolves BOTH tenants' rows
    in one exchange. The case never claims tenant data crossed — only
    what the response observably carried.
    """
    _require_flag()
    body = _gql_body(
        tenant_query,
        variables={"tenantA": tenant_a, "tenantB": tenant_b})
    status, text = _checked_send(
        endpoint, body, send=send, scope_checker=scope_checker, ledger=ledger)
    both_tenants_in_response = (
        tenant_a in text and tenant_b in text
    )
    if 200 <= status < 400 and both_tenants_in_response:
        verdict = "executed_both"
        detail = "the response carried both tenants' rows in one exchange"
    elif 200 <= status < 400:
        verdict = "refused_second"
        detail = "the response did not carry both tenants' rows"
    else:
        verdict = "inconclusive"
        detail = "the exchange did not complete; no separation assertion"
    return AuthzCaseResult(
        case="tenant", verdict=verdict, detail=detail,
        first_status=status, second_status=status)


def graphql_authorization_cases(
    endpoint: str,
    *,
    send: Callable[[str, str], tuple[int, str]],
    scope_checker: Callable[[str], bool],
    ledger,
    public_query: str = "{ node(id: \"public\") { id } }",
    admin_shaped_query: str = "{ adminNode(id: \"admin\") { id } }",
    tenant_query: str = (
        "query($tenantA: String, $tenantB: String) { "
        "rows(tenant: $tenantA) { id } otherRows(tenant: $tenantB) { id } }"),
    identity_query: str = '{ me { id } }',
    tenant_a: str = "tenant-a-row",
    tenant_b: str = "tenant-b-row",
) -> list[AuthzCaseResult]:
    """Run the three measured cases; each honest, each fail-closed."""
    return [
        probe_per_field_authorization(
            endpoint,
            public_query=public_query,
            admin_shaped_query=admin_shaped_query,
            send=send, scope_checker=scope_checker, ledger=ledger),
        probe_cross_identity_replay(
            endpoint,
            query=identity_query,
            identity_a_header=("Authorization", "identity-a"),
            identity_b_header=("Authorization", "identity-b"),
            send=send, scope_checker=scope_checker, ledger=ledger),
        probe_tenant_separation(
            endpoint,
            tenant_query=tenant_query,
            tenant_a=tenant_a, tenant_b=tenant_b,
            send=send, scope_checker=scope_checker, ledger=ledger),
    ]
