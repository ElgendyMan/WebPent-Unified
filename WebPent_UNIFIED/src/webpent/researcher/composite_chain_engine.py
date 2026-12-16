"""UM-DR-53 §4 Phase B1 — the composite chain engine.

Upgrades the SKG's chain candidates (researcher/attack_chains.py, the
UM-DR-46 Phase D pre-finding composer) into EXECUTABLE composite chain
hypotheses: every step of a chain carries its own preconditions, the
principal and permissions that execute it, its OWN discriminating
experiment, and its own success criterion — and the chain carries a
composite success criterion plus the identity matrix of the
roles/sessions involved (cross-role and cross-session reasoning is
carried by the matrix, not by prose).

The composite verdict is honest by construction (§4 B1):

* a step that fails is recorded WITH its analyzed failure cause and
  feeds the experiment ledger — the repeat-guard QC extends to chains:
  a failed chain step may not re-run on the same cell without new
  evidence (B3);
* the chain NEVER declares a partial run a confirmation — only
  every-step-confirmed, each step adjudicated CONFIRMED by CausalGuard,
  yields ``multi_step_chain_confirmed``; any other terminal state names
  the first non-confirmed step and its cause (``failed_at_step_N``,
  ``denied_at_step_N``, ``inconclusive_at_step_N``, ``blocked_at_step_N``);
  steps after the stopping step are recorded ``not_reached``.

Advisory only, like every chain layer before it: the engine composes
hypotheses through the legal pool path (canonical_hypothesis +
merge_hypotheses via the attack_chain node); it never confirms,
never authorizes, never bypasses CausalGuard / ProofBundle / Replay.

Scope, stated honestly: the deterministic SKG compositors today are
the three evidence-backed kinds (info_authz_composition,
workflow_bypass_chain, cross_surface_chain). The mission's wider
taxonomy (cross-endpoint, cross-role, cross-session, workflow abuse,
chained authorization flaws, state-dependent) is carried by the
per-step identity matrix and session preconditions of THESE kinds; a
new kind requires new SKG evidence kinds, not a template entry.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from webpent.appmodel.models import ApplicationModel
from webpent.researcher.adaptive_engine import ExperimentLedger, ExperimentRecord
from webpent.researcher.attack_chains import compose_attack_chains

__all__ = [
    "CompositeChainLedger",
    "CompositeChainSpec",
    "CompositeVerdict",
    "ChainStepSpec",
    "StepVerdict",
    "ExecutionConditions",
    "ExecutionPlan",
    "chain_repeat_allowed",
    "chain_spec_from_dict",
    "chain_vuln_class",
    "composite_chain_hypotheses",
    "executable_chains",
    "plan_chain_execution",
]

ENGINE = "composite_chain/1.0.0"

# ---------------------------------------------------------------------------
# Executable step specs
# ---------------------------------------------------------------------------

#: UM-DR-60 — the differential triple an executable step binding declares.
#: A step binding is either the complete triple or nothing: a partial one
#: would make the campaign synthesize the missing role's request.
_REQUEST_ROLES: tuple[str, ...] = ("baseline", "candidate", "negative_control")
#: the keys one role's request spec may carry — exactly what the AVI triple
#: reader consumes for a plain request. Anything else is refused BY NAME at
#: construction, so an untrusted contract cannot smuggle execution options.
_REQUEST_SPEC_KEYS: frozenset[str] = frozenset({
    "path", "method", "headers", "body", "content_type",
    "principal_alias", "principal_role",
})
_REQUEST_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
#: a request spec is a binding, not a payload depot
_MAX_REQUEST_SPEC_TEXT = 4000
#: UM-DR-64 (2026-12-16, UM-DR-60 residual 1) — the HEADER BOUND of a
#: declared chain step. A step may carry exactly four kinds of header:
#: the vault-bound identity header (X-User), the content type, the
#: chain's ONE declared session header and the chain's declared bypass
#: signal headers. Everything else is refused BY NAME — a contract can
#: no longer smuggle a Cookie, an Authorization, an X-Original-URL or
#: any other free-form header beside its session and its bypass signal.
#: The always-allowed names need no declaration; comparison is
#: case-insensitive (HTTP header names are).
_STEP_ALWAYS_ALLOWED_HEADERS: frozenset[str] = frozenset({
    "content-type", "x-user"})
#: transport framing is the client's, never the contract's: these are
#: refused on a declared step even when a chain declares them as its
#: session header or a bypass signal (a contract never frames the
#: transport — that is the request-smuggling shape, not a session).
_TRANSPORT_FRAMING_HEADERS: frozenset[str] = frozenset({
    "host", "content-length", "transfer-encoding", "connection"})
#: a chain's bypass signal is a small, named set — never a free list
_MAX_BYPASS_SIGNAL_HEADERS = 4
#: RFC 9110 header-name token (no spaces, no separators, no control).
#: Matched with fullmatch: a `$`-anchored match would admit a name that
#: ends in a newline (Python's ``$`` tolerates a trailing newline).
_HEADER_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
#: a header VALUE never carries these: CR/LF/NUL is the injection shape
#: (a second header, or a second request line, behind the declared one)
_HEADER_VALUE_REFUSED_CHARS = ("\r", "\n", "\x00")


def _validate_request_specs(
    step_index: int, request_specs: dict[str, Any],
) -> None:
    """Validate one step's executable binding, fail-closed and by name."""
    _require(isinstance(request_specs, dict),
             f"step {step_index}: request_specs must map the three roles")
    missing = sorted(set(_REQUEST_ROLES) - set(request_specs))
    extra = sorted(set(request_specs) - set(_REQUEST_ROLES))
    _require(not missing and not extra,
             f"step {step_index}: request_specs must declare exactly "
             f"{list(_REQUEST_ROLES)} (missing {missing}, unknown {extra})")
    for role in _REQUEST_ROLES:
        spec = request_specs[role]
        _require(isinstance(spec, dict),
                 f"step {step_index}: role {role}: the request spec must be a mapping")
        unknown = sorted(set(spec) - _REQUEST_SPEC_KEYS)
        _require(not unknown,
                 f"step {step_index}: role {role}: unknown request spec key(s) "
                 f"{unknown} — allowed: {sorted(_REQUEST_SPEC_KEYS)}")
        path = str(spec.get("path", "/"))
        _require(path.startswith("/") and not path.startswith("//")
                 and len(path) <= _MAX_REQUEST_SPEC_TEXT,
                 f"step {step_index}: role {role}: path must be an absolute path "
                 f"on the declared target (got {path[:80]!r})")
        method = str(spec.get("method", "GET")).upper()
        _require(method in _REQUEST_METHODS,
                 f"step {step_index}: role {role}: unsupported method {method!r}")
        headers = spec.get("headers") or {}
        _require(isinstance(headers, dict) and all(
            isinstance(key, str) and isinstance(value, str)
            and len(value) <= _MAX_REQUEST_SPEC_TEXT
            for key, value in headers.items()),
            f"step {step_index}: role {role}: headers must map text to text")
        # UM-DR-64: transport framing is refused here already — it is
        # never admissible, whatever the chain declares. The NAME bound
        # against the chain's declared session header and bypass signal
        # is the chain's check (CompositeChainSpec.__post_init__): only
        # the chain knows what its session and its bypass signal are.
        framed = sorted(str(key) for key in headers
                        if str(key).lower() in _TRANSPORT_FRAMING_HEADERS)
        _require(not framed,
                 f"step {step_index}: role {role}: transport-framing "
                 f"header(s) {framed} are never carried by a declared step")
        injected = sorted(
            str(key) for key, value in headers.items()
            if any(ch in str(value) for ch in _HEADER_VALUE_REFUSED_CHARS))
        _require(not injected,
                 f"step {step_index}: role {role}: the value of header(s) "
                 f"{injected} carries a control character — a declared step "
                 f"never injects a header or a request line")
        body = spec.get("body")
        _require(body is None or (
            isinstance(body, (str, dict))
            and len(str(body)) <= _MAX_REQUEST_SPEC_TEXT),
            f"step {step_index}: role {role}: body must be text or a mapping")
        for key in ("content_type", "principal_alias", "principal_role"):
            value = spec.get(key)
            _require(value is None or (isinstance(value, str) and value),
                     f"step {step_index}: role {role}: {key} must be non-empty text")


@dataclass(frozen=True)
class ChainStepSpec:
    """One executable step of a composite chain.

    The mission's per-step contract (§4 B1): the step's order, its
    preconditions, the principal/permissions that execute it, ITS OWN
    discriminating experiment, and its success criterion.

    UM-DR-57 (W2, §6's nine mandatory fields) adds the step-level
    triple: the explicit step dependencies (a DAG edge set — a step may
    only run after every dependency is CONFIRMED), the step's resource
    dependencies, and the evidence its proof must produce.

    UM-DR-60 adds the EXECUTABLE BINDING (``request_specs``): the exact
    differential triple the official campaign sends for this step — one
    request spec per role, bound to the step's own endpoint and
    principal. It is optional on purpose: the SKG-composed templates
    carry no transport binding, and the campaign refuses to dispatch
    such a step BY NAME (``step_request_specs_missing``) instead of
    inventing a request. When present it must be the complete triple
    and is validated at construction.
    """

    step_index: int
    kind: str
    action: str                    # the path/endpoint the step replays
    principal: str                 # who executes the step (identity matrix)
    permissions: tuple[str, ...]   # the permission(s) the step exercises
    preconditions: tuple[str, ...] # per-step, machine-checkable where possible
    discriminating_experiment: str
    success_criterion: str
    negative_control: str
    evidence_refs: tuple[str, ...]
    depends_on: tuple[int, ...] = ()          # confirmed steps this one needs
    resource_dependencies: tuple[str, ...] = ()
    required_evidence: tuple[str, ...] = ()
    request_specs: dict[str, dict[str, Any]] | None = None  # UM-DR-60 binding

    def __post_init__(self) -> None:
        if self.request_specs is not None:
            _validate_request_specs(self.step_index, self.request_specs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "kind": self.kind,
            "action": self.action,
            "principal": self.principal,
            "permissions": list(self.permissions),
            "preconditions": list(self.preconditions),
            "discriminating_experiment": self.discriminating_experiment,
            "success_criterion": self.success_criterion,
            "negative_control": self.negative_control,
            "evidence_refs": list(self.evidence_refs),
            "depends_on": list(self.depends_on),
            "resource_dependencies": list(self.resource_dependencies),
            "required_evidence": list(self.required_evidence),
            "request_specs": (
                {role: dict(spec) for role, spec in self.request_specs.items()}
                if self.request_specs is not None else None),
        }

    def request_spec(self, role: str) -> dict[str, Any] | None:
        """A COPY of one role's request spec (the triple reader mutates
        headers while binding a principal; the frozen spec never changes)."""
        if self.request_specs is None or role not in self.request_specs:
            return None
        return dict(self.request_specs[role])


#: UM-DR-57 (W2): §6's nine mandatory fields — a chain is not created
#: without every one of them (the constructor names the missing field).
_NINE_FIELD_CONTRACT: tuple[str, ...] = (
    "initial_conditions",       # what must hold before the chain starts
    "step_dependencies",        # per-step depends_on (the explicit DAG)
    "identity_requirements",    # the sessions the chain needs
    "resource_dependencies",    # chain- and step-level resources
    "required_evidence",        # what adjudication must produce
    "individual_step_proofs",   # per-step experiment + criterion + control
    "composite_security_impact",  # what the composite achieves if confirmed
    "negative_alternative",     # the explanation the composite must rule out
    "safe_stop_conditions",     # the planner's stop law
)


@dataclass(frozen=True)
class CompositeChainSpec:
    """A chain upgraded to an executable composite hypothesis body."""

    chain_id: str
    kind: str
    statement: str
    steps: tuple[ChainStepSpec, ...]
    identity_matrix: dict[str, str]      # principal -> required session
    composite_success_criterion: str
    advisory_only: bool = True
    evidence_refs: tuple[str, ...] = ()
    # UM-DR-57 (W2, §6): the chain-level half of the nine-field contract
    target_url: str = ""                 # the scope the chain was composed for
    initial_conditions: tuple[str, ...] = ()
    identity_requirements: tuple[str, ...] = ()
    resource_dependencies: tuple[str, ...] = ()
    required_evidence: tuple[str, ...] = ()
    composite_security_impact: str = ""
    negative_alternative: str = ""
    safe_stop_conditions: tuple[str, ...] = ()
    # UM-DR-64 (the header bound, UM-DR-60 residual 1): the chain's
    # declared header vocabulary. ``session_header`` is the ONE header
    # name that carries a step's session; ``bypass_signal_headers`` are
    # the header names of the bypass signal the chain's discriminating
    # experiment depends on. A step may carry only these two plus X-User
    # and Content-Type (``_STEP_ALWAYS_ALLOWED_HEADERS``). Undeclared,
    # a chain's steps carry nothing beyond the always-allowed names.
    session_header: str | None = None
    bypass_signal_headers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """The §6 contract gate: no chain is created without the nine.

        Fail-closed with the missing field's NAME (never a silent
        default), and the dependency set must be a DAG over EARLIER
        steps only — a forward edge is a chain that cannot execute.
        (``step_dependencies`` is a set of int indices: step 0 is a
        VALID dependency, so its check is non-emptiness, not all().)
        """
        step_dependencies = tuple(
            dep for s in self.steps for dep in s.depends_on)
        step_proofs = tuple(
            text for s in self.steps
            for text in (s.discriminating_experiment, s.success_criterion,
                         s.negative_control))
        checks: list[tuple[str, bool]] = [
            ("initial_conditions",
             bool(self.initial_conditions) and all(self.initial_conditions)),
            ("step_dependencies", bool(step_dependencies)),
            ("identity_requirements",
             bool(self.identity_requirements) and all(self.identity_requirements)),
            ("resource_dependencies", bool(
                self.resource_dependencies
                + tuple(r for s in self.steps for r in s.resource_dependencies))),
            ("required_evidence", bool(
                self.required_evidence
                + tuple(e for s in self.steps for e in s.required_evidence))),
            ("individual_step_proofs",
             bool(step_proofs) and all(step_proofs)),
            ("composite_security_impact",
             bool(self.composite_security_impact.strip())),
            ("negative_alternative",
             bool(self.negative_alternative.strip())),
            ("safe_stop_conditions",
             bool(self.safe_stop_conditions) and all(self.safe_stop_conditions)),
        ]
        missing = [name for name, ok in checks if not ok]
        if missing:
            raise ValueError(
                f"composite chain {self.chain_id!r} violates the §6 contract — "
                f"missing field(s): {', '.join(missing)}"
            )
        for step in self.steps:
            for dep in step.depends_on:
                if not 0 <= dep < step.step_index:
                    raise ValueError(
                        f"composite chain {self.chain_id!r}: step "
                        f"{step.step_index} depends on {dep} — dependencies "
                        "must point at EARLIER steps only"
                    )
        self._validate_header_bound()

    def _check_declared_name(self, name: Any, field: str, where: str) -> None:
        """One declared header name: a real header name, never transport
        framing, never one of the always-allowed names (those are carried
        without a declaration, so declaring one means nothing)."""
        _require(isinstance(name, str)
                 and _HEADER_NAME_RE.fullmatch(name) is not None,
                 f"{where}: {field} {name!r} is not a header name")
        lowered = str(name).lower()
        _require(lowered not in _TRANSPORT_FRAMING_HEADERS,
                 f"{where}: {field} {name!r} is transport framing — a chain "
                 "never declares it (the client frames the transport)")
        _require(lowered not in _STEP_ALWAYS_ALLOWED_HEADERS,
                 f"{where}: {field} {name!r} is carried without a declaration "
                 "and is never declared")

    def _validate_header_bound(self) -> None:
        """UM-DR-64 — the header bound (UM-DR-60 residual 1).

        A declared chain step may carry ONLY the vault-bound identity
        header (X-User), the content type, the chain's ONE declared
        session header and the chain's declared bypass signal headers.
        The declarations are validated first (real header names, none of
        them transport framing, a small distinct bypass set), then every
        step's every role is checked BY NAME against the declared
        vocabulary. A header outside it is refused with its own name and
        the allowed set — never dropped silently, because a dropped
        header would execute an experiment other than the declared one.
        """
        where = f"composite chain {self.chain_id!r}"
        if self.session_header is not None:
            self._check_declared_name(
                self.session_header, "session_header", where)
        lowered_bypass: list[str] = []
        for name in self.bypass_signal_headers:
            self._check_declared_name(
                name, "bypass_signal_headers", where)
            lowered_bypass.append(str(name).lower())
        _require(len(lowered_bypass) <= _MAX_BYPASS_SIGNAL_HEADERS,
                 f"{where}: bypass_signal_headers declares more than "
                 f"{_MAX_BYPASS_SIGNAL_HEADERS} names")
        _require(len(set(lowered_bypass)) == len(lowered_bypass),
                 f"{where}: bypass_signal_headers repeats a name")
        session = (
            str(self.session_header).lower()
            if self.session_header is not None else None)
        _require(session not in lowered_bypass,
                 f"{where}: session_header {self.session_header!r} is also "
                 "declared as a bypass signal")
        allowed = (
            set(_STEP_ALWAYS_ALLOWED_HEADERS) | set(lowered_bypass)
            | ({session} if session else set()))
        for step in self.steps:
            for role, spec in (step.request_specs or {}).items():
                for key in (spec.get("headers") or {}):
                    if str(key).lower() not in allowed:
                        raise ValueError(
                            f"{where}: step {step.step_index}: role {role}: "
                            f"header {key!r} is outside the chain's declared "
                            "header vocabulary — a declared step carries only "
                            f"{sorted(allowed)} (session_header="
                            f"{self.session_header!r}, bypass_signal_headers="
                            f"{list(self.bypass_signal_headers)})")

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "kind": self.kind,
            "statement": self.statement,
            "steps": [s.to_dict() for s in self.steps],
            "step_count": len(self.steps),
            "identity_matrix": dict(self.identity_matrix),
            "composite_success_criterion": self.composite_success_criterion,
            "advisory_only": self.advisory_only,
            "evidence_refs": list(self.evidence_refs),
            "engine": ENGINE,
            "target_url": self.target_url,
            "initial_conditions": list(self.initial_conditions),
            "identity_requirements": list(self.identity_requirements),
            "resource_dependencies": list(self.resource_dependencies),
            "required_evidence": list(self.required_evidence),
            "composite_security_impact": self.composite_security_impact,
            "negative_alternative": self.negative_alternative,
            "safe_stop_conditions": list(self.safe_stop_conditions),
            "session_header": self.session_header,
            "bypass_signal_headers": list(self.bypass_signal_headers),
        }


def _contract_text(data: dict[str, Any], key: str, where: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}: field {key!r} must be non-empty text")
    return value


def _contract_tuple(data: dict[str, Any], key: str) -> tuple[str, ...]:
    value = data.get(key)
    if value is None:
        return ()
    if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value):
        raise ValueError(f"field {key!r} must be a list of text items")
    return tuple(value)


def chain_spec_from_dict(data: dict[str, Any]) -> CompositeChainSpec:
    """Rebuild a composite chain spec from its own ``to_dict()`` export.

    UM-DR-60: a chain contract reaches the official campaign as STATE
    (a hypothesis' ``evidence_contract``), so the campaign must re-read
    it through the same constructor that gates every other chain — the
    nine-field contract, the earlier-steps-only DAG and the step
    bindings are all checked again here, never trusted from the dict.
    Anything that is not this engine's own shape is refused with the
    field's name (``ValueError``); the canonicalizer turns that into a
    named rejection. ``advisory_only`` is always True: the engine
    grants nothing, whatever the contract claims.
    """
    if not isinstance(data, dict):
        raise ValueError("a composite chain contract must be a mapping")
    engine = str(data.get("engine") or "")
    if engine != ENGINE:
        raise ValueError(
            f"not a composite chain contract: engine {engine!r} "
            f"(expected {ENGINE!r})")
    where = f"composite chain {str(data.get('chain_id'))[:64]!r}"
    raw_steps = data.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        raise ValueError(f"{where}: the contract declares no steps")
    steps: list[ChainStepSpec] = []
    for position, raw in enumerate(raw_steps):
        if not isinstance(raw, dict):
            raise ValueError(f"{where}: step {position} must be a mapping")
        step_where = f"{where}: step {position}"
        index = raw.get("step_index", position)
        if isinstance(index, bool) or not isinstance(index, int) or index != position:
            raise ValueError(
                f"{step_where}: step_index must be its position {position}")
        depends_on = raw.get("depends_on")
        if depends_on is None:
            deps: tuple[int, ...] = ()
        elif isinstance(depends_on, list) and all(
                isinstance(dep, int) and not isinstance(dep, bool)
                for dep in depends_on):
            deps = tuple(depends_on)
        else:
            raise ValueError(f"{step_where}: depends_on must be a list of step indices")
        raw_specs = raw.get("request_specs")
        if raw_specs is None:
            request_specs = None
        elif isinstance(raw_specs, dict):
            request_specs = {str(role): dict(spec) for role, spec in raw_specs.items()}
        else:
            raise ValueError(f"{step_where}: request_specs must map the three roles")
        steps.append(ChainStepSpec(
            step_index=index,
            kind=_contract_text(raw, "kind", step_where),
            action=_contract_text(raw, "action", step_where),
            principal=_contract_text(raw, "principal", step_where),
            permissions=_contract_tuple(raw, "permissions"),
            preconditions=_contract_tuple(raw, "preconditions"),
            discriminating_experiment=_contract_text(
                raw, "discriminating_experiment", step_where),
            success_criterion=_contract_text(raw, "success_criterion", step_where),
            negative_control=_contract_text(raw, "negative_control", step_where),
            evidence_refs=_contract_tuple(raw, "evidence_refs"),
            depends_on=deps,
            resource_dependencies=_contract_tuple(raw, "resource_dependencies"),
            required_evidence=_contract_tuple(raw, "required_evidence"),
            request_specs=request_specs,
        ))
    identity_matrix = data.get("identity_matrix") or {}
    if not isinstance(identity_matrix, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in identity_matrix.items()):
        raise ValueError(f"{where}: identity_matrix must map principals to sessions")
    # UM-DR-64: the header vocabulary is re-read from the contract and
    # validated by the constructor — a contract that carries a session
    # header or a bypass signal must have declared it, by name.
    session_header = data.get("session_header")
    if session_header is not None and not isinstance(session_header, str):
        raise ValueError(f"{where}: session_header must be a header name or absent")
    return CompositeChainSpec(
        chain_id=_contract_text(data, "chain_id", "composite chain contract"),
        kind=_contract_text(data, "kind", where),
        statement=_contract_text(data, "statement", where),
        steps=tuple(steps),
        identity_matrix=dict(identity_matrix),
        composite_success_criterion=str(data.get("composite_success_criterion") or ""),
        advisory_only=True,
        evidence_refs=_contract_tuple(data, "evidence_refs"),
        target_url=str(data.get("target_url") or ""),
        initial_conditions=_contract_tuple(data, "initial_conditions"),
        identity_requirements=_contract_tuple(data, "identity_requirements"),
        resource_dependencies=_contract_tuple(data, "resource_dependencies"),
        required_evidence=_contract_tuple(data, "required_evidence"),
        composite_security_impact=str(data.get("composite_security_impact") or ""),
        negative_alternative=str(data.get("negative_alternative") or ""),
        safe_stop_conditions=_contract_tuple(data, "safe_stop_conditions"),
        session_header=session_header,
        bypass_signal_headers=_contract_tuple(data, "bypass_signal_headers"),
    )


def chain_vuln_class(kind: str) -> str:
    """The registry class a chain kind is validated under on the official path.

    The same mapping the legal pool emission uses (``idor`` for the
    authorization composition, ``auth_bypass`` for every other kind),
    named once so the emission and the campaign cannot drift apart.
    """
    return {"info_authz_composition": "IDOR"}.get(str(kind), "AUTH_BYPASS")


# per-kind executable templates: each step spec derives from the chain's
# raw step dicts — deterministic, evidence-carrying.
def _info_authz_steps(chain: dict[str, Any]) -> list[ChainStepSpec]:
    info, authz = chain["steps"][0], chain["steps"][1]
    return [
        ChainStepSpec(
            step_index=0,
            kind="info_leg",
            action=str(info["path"]),
            principal="foreign",
            permissions=("read:resource",),
            preconditions=(
                "session:foreign principal authenticated",
                f"read access to {info['resource_labels'][0]} observed",
            ),
            discriminating_experiment=(
                "replay the read as the foreign principal with the "
                "owner-scoped object id, then as the owner — the marker "
                "absence on the read is the differential"
            ),
            success_criterion=(
                "the foreign read returns the object while the owner read "
                "is the sealed control (CausalGuard CONFIRMED)"
            ),
            negative_control="owner read succeeds; unrelated-principal read denied",
            evidence_refs=tuple(info["evidence_refs"]),
            depends_on=(),
            resource_dependencies=_STEP_RESOURCES,
            required_evidence=_STEP_REQUIRED_EVIDENCE,
        ),
        ChainStepSpec(
            step_index=1,
            kind="authz_leg_ownership_change",
            action=str(authz["path"]),
            principal="foreign",
            permissions=("write:ownership",),
            preconditions=(
                "session:foreign principal authenticated",
                "step:0 confirmed — the foreign principal holds the read "
                "object id it must act on",
            ),
            discriminating_experiment=(
                "replay the ownership change as the foreign principal on "
                "the SAME object id the info leg exposed — the composition "
                "is the write on the foreign-readable object"
            ),
            success_criterion=(
                "the foreign write changes ownership while the owner write "
                "is the sealed control (CausalGuard CONFIRMED)"
            ),
            negative_control="owner write succeeds; foreign write denied",
            evidence_refs=tuple(authz["evidence_refs"]),
            depends_on=(0,),
            resource_dependencies=_STEP_RESOURCES,
            required_evidence=_STEP_REQUIRED_EVIDENCE,
        ),
    ]


def _workflow_bypass_steps(chain: dict[str, Any]) -> list[ChainStepSpec]:
    bypass, gated = chain["steps"][0], chain["steps"][1]
    return [
        ChainStepSpec(
            step_index=0,
            kind="bypass_leg",
            action=str(bypass["path"]),
            principal="low_privilege",
            permissions=(
                f"transition:{bypass['from_state']}->{bypass['to_state']}",),
            preconditions=(
                "session:low_privilege principal authenticated",
                "workflow transition observed reachable",
            ),
            discriminating_experiment=(
                "replay the unmarked shortcut as the low-privilege "
                "principal, skipping the gated intermediate states — the "
                "landing state is the differential"
            ),
            success_criterion=(
                "the shortcut lands the object in a state only the "
                "role-scoped transition should produce (CausalGuard "
                "CONFIRMED against the gated control)"
            ),
            negative_control="the gated path still succeeds for the authorized role",
            evidence_refs=tuple(bypass["evidence_refs"]),
            depends_on=(),
            resource_dependencies=_STEP_RESOURCES,
            required_evidence=_STEP_REQUIRED_EVIDENCE,
        ),
        ChainStepSpec(
            step_index=1,
            kind="gated_target",
            action=str(gated["path"]),
            principal="authorized_role",
            permissions=("role_scoped:transition",),
            preconditions=(
                "session:authorized_role principal authenticated",
                "step:0 confirmed — the shortcut landed the object in the "
                "gated state to act on",
            ),
            discriminating_experiment=(
                "replay the role-scoped action on the bypass-landed object "
                "as the low-privilege principal — privilege on a state it "
                "never legitimately reached is the composition"
            ),
            success_criterion=(
                "the low-privilege principal executes the role-scoped "
                "action on the bypass-landed object (CausalGuard CONFIRMED; "
                "the authorized-role execution is the control)"
            ),
            negative_control=(
                "the authorized role executes; the low-privilege replay "
                "is denied"),
            evidence_refs=tuple(gated.get("evidence_refs") or []),
            depends_on=(0,),
            resource_dependencies=_STEP_RESOURCES,
            required_evidence=_STEP_REQUIRED_EVIDENCE,
        ),
    ]


def _cross_surface_steps(chain: dict[str, Any]) -> list[ChainStepSpec]:
    diff, variance = chain["steps"][0], chain["steps"][1]
    values = list(variance.get("values_observed") or [])
    return [
        ChainStepSpec(
            step_index=0,
            kind="surface_marker_diff",
            action=str(diff["api_path"]),
            principal="foreign",
            permissions=("read:object",),
            preconditions=(
                "session:foreign principal authenticated",
                f"UI surface {diff['ui_path']} and API surface "
                f"{diff['api_path']} both observed reachable",
            ),
            discriminating_experiment=(
                "replay the unmarked surface read as the foreign principal "
                "on the marked surface's object family — the marker "
                "disagreement is the differential"
            ),
            success_criterion=(
                "the unmarked surface returns the marked surface's object "
                "for the foreign principal (CausalGuard CONFIRMED; the "
                "marked-surface denial is the control)"
            ),
            negative_control="both surfaces deny the foreign principal",
            evidence_refs=tuple(diff["evidence_refs"]),
            depends_on=(),
            resource_dependencies=_STEP_RESOURCES,
            required_evidence=_STEP_REQUIRED_EVIDENCE,
        ),
        ChainStepSpec(
            step_index=1,
            kind="parameter_variance",
            action=str(variance.get("pattern") or diff["api_path"]),
            principal="foreign",
            permissions=("read:object",),
            preconditions=(
                "session:foreign principal authenticated",
                "step:0 confirmed — the unmarked surface served one "
                "varying object id",
            ),
            discriminating_experiment=(
                "sweep the observed object ids "
                f"({', '.join(values[:3]) or 'observed values'}) through "
                "the unmarked surface as the foreign principal — "
                "cross-object access on the unmarked surface is the "
                "composition"
            ),
            success_criterion=(
                "the unmarked surface serves object ids the marked surface "
                "denies for the same principal (CausalGuard CONFIRMED)"
            ),
            negative_control="the marked surface enforces for every object id",
            evidence_refs=tuple(variance["evidence_refs"]),
            depends_on=(0,),
            resource_dependencies=_STEP_RESOURCES,
            required_evidence=_STEP_REQUIRED_EVIDENCE,
        ),
    ]


_STEP_TEMPLATES = {
    "info_authz_composition": _info_authz_steps,
    "workflow_bypass_chain": _workflow_bypass_steps,
    "cross_surface_chain": _cross_surface_steps,
}

_IDENTITY_MATRIX = {
    "info_authz_composition": {
        "foreign": "session:foreign", "owner": "session:owner",
    },
    "workflow_bypass_chain": {
        "low_privilege": "session:low_privilege",
        "authorized_role": "session:authorized_role",
    },
    "cross_surface_chain": {"foreign": "session:foreign", "owner": "session:owner"},
}

_COMPOSITE_CRITERION = (
    "every step adjudicated CONFIRMED by CausalGuard under its own "
    "discriminating experiment, with the sealed negative control — a "
    "single failed, denied, inconclusive or blocked step makes the "
    "composite the honest state of that step, never a confirmation"
)


#: per-step §6 additions shared by every kind: the resources a step's
#: execution consumes and the evidence its proof must produce
_STEP_RESOURCES: tuple[str, ...] = (
    "transport:one governed replay of the step's experiment",
    "causal_guard:one adjudication of the step's criterion",
)
_STEP_REQUIRED_EVIDENCE: tuple[str, ...] = (
    "causal_guard_verdict:CONFIRMED recorded beside the experiment",
    "the sealed negative control's raw output",
)

#: the chain-level half of the §6 nine-field contract, per kind
_CHAIN_CONTRACT: dict[str, dict[str, Any]] = {
    "info_authz_composition": {
        "initial_conditions": (
            "the crawl recorded both legs' surfaces and their evidence",
            "the identity matrix's sessions are available to the planner",
        ),
        "resource_dependencies": (
            "experiment_ledger:one chain cell record",
            "each step: transport + one CausalGuard adjudication",
        ),
        "required_evidence": (
            "per-step CausalGuard verdicts with their experiments' raw outputs",
            "the composite adjudication recorded under the chain's id",
        ),
        "composite_security_impact": (
            "a foreign principal converts an unauthorized read into an "
            "ownership change on the SAME object — cross-tenant integrity "
            "loss, not a single-surface read"
        ),
        "negative_alternative": (
            "the object is intentionally shared with the foreign principal "
            "(public or tenant-shared by design) — then the read is not "
            "unauthorized and the composition is not a flaw"
        ),
    },
    "workflow_bypass_chain": {
        "initial_conditions": (
            "the workflow's states and transitions are recorded with evidence",
            "the identity matrix's sessions are available to the planner",
        ),
        "resource_dependencies": (
            "experiment_ledger:one chain cell record",
            "each step: transport + one CausalGuard adjudication",
        ),
        "required_evidence": (
            "per-step CausalGuard verdicts with their experiments' raw outputs",
            "the gated control's execution recorded beside the shortcut's",
        ),
        "composite_security_impact": (
            "a low-privilege principal reaches a gated state's privileges "
            "without passing the gate — privilege escalation through the "
            "workflow itself"
        ),
        "negative_alternative": (
            "the shortcut transition is legitimately available to every "
            "authenticated principal — then the landing state is not "
            "privilege-gated and the composition is not a flaw"
        ),
    },
    "cross_surface_chain": {
        "initial_conditions": (
            "both surfaces of the object family are recorded with their markers",
            "the identity matrix's sessions are available to the planner",
        ),
        "resource_dependencies": (
            "experiment_ledger:one chain cell record",
            "each step: transport + one CausalGuard adjudication",
        ),
        "required_evidence": (
            "per-step CausalGuard verdicts with their experiments' raw outputs",
            "the marked surface's denial recorded as the control",
        ),
        "composite_security_impact": (
            "the unmarked surface serves the marked surface's object family "
            "to a foreign principal — authorization enforcement differs "
            "between two surfaces of the same object family"
        ),
        "negative_alternative": (
            "the two surfaces serve genuinely different object families with "
            "overlapping ids — then the marker disagreement is by design and "
            "the composition is not a flaw"
        ),
    },
}

#: the planner's stop law, verbatim for every kind (§6 safe stop conditions)
_SAFE_STOP_CONDITIONS: tuple[str, ...] = (
    "prerequisite_refuted — a step's dependency was denied, failed or "
    "refuted: the chain stops, later steps record not_reached",
    "authorization_lost — the session authorization was lost mid-chain",
    "scope_changed — the declared target no longer matches the chain's",
    "risk_exceeded — the permitted-risk budget cannot cover the next step",
)


def executable_chains(
    model: ApplicationModel, target_url: str = "",
) -> list[CompositeChainSpec]:
    """The SKG chain candidates upgraded to executable composites.

    UM-DR-57 (W2, §6): every composite carries the nine-field contract —
    the chain-level half from ``_CHAIN_CONTRACT`` and the shared stop law,
    the identity requirements DERIVED from the steps' own ``session:``
    preconditions (so the two can never drift), and the target the chain
    was composed for (the planner's scope check needs it; the emission
    passes it, defaulting to the empty scope it was composed without).
    """
    out: list[CompositeChainSpec] = []
    for chain in compose_attack_chains(model):
        kind = str(chain["kind"])
        template = _STEP_TEMPLATES.get(kind)
        if template is None:
            continue  # unknown kind: no executable spec without evidence
        steps = template(chain)
        contract = _CHAIN_CONTRACT[kind]
        identity_requirements = tuple(dict.fromkeys(
            p for step in steps for p in step.preconditions
            if p.startswith("session:")
        ))
        out.append(CompositeChainSpec(
            chain_id=str(chain["chain_id"]),
            kind=kind,
            statement=str(chain["statement"]),
            steps=tuple(steps),
            identity_matrix=dict(_IDENTITY_MATRIX[kind]),
            composite_success_criterion=_COMPOSITE_CRITERION,
            evidence_refs=tuple(chain["evidence_refs"]),
            target_url=str(target_url or ""),
            initial_conditions=contract["initial_conditions"],
            identity_requirements=identity_requirements,
            resource_dependencies=contract["resource_dependencies"],
            required_evidence=contract["required_evidence"],
            composite_security_impact=contract["composite_security_impact"],
            negative_alternative=contract["negative_alternative"],
            safe_stop_conditions=_SAFE_STOP_CONDITIONS,
        ))
    return out


# ---------------------------------------------------------------------------
# Legal pool emission (canonical, same deterministic ids as Phase D)
# ---------------------------------------------------------------------------


def composite_chain_hypotheses(
    model: ApplicationModel,
    target_url: str = "",
) -> list[Any]:
    """One canonical executable hypothesis per chain.

    Same deterministic ids as the Phase D emission (the pool upgrade is
    an upgrade of the SAME hypothesis, so re-emission dedupes) — the
    evidence contract now carries the per-step executable specs, the
    composite criterion and UM-DR-57's §6 nine-field contract (target
    included: the chain's scope is the planner's first check).
    """
    from webpent.production.hypothesis_adapter import canonical_hypothesis

    hyps: list[Any] = []
    for spec in executable_chains(model, target_url):
        chain = spec.to_dict()
        hyps.append(canonical_hypothesis(
            id=uuid5(NAMESPACE_URL, f"webpent:umdr46d:{spec.chain_id}"),
            statement=(
                f"{spec.statement} — executable composite: {len(spec.steps)} "
                f"steps, each with its own discriminating experiment"
            ),
            vuln_class={"info_authz_composition": "idor"}.get(
                spec.kind, "auth_bypass"),
            origin="researcher_brain",
            origin_detail=(
                f"UM-DR-53 §4 B1 composite chain engine {ENGINE} on "
                f"{spec.kind} {spec.chain_id}"
            ),
            target_url=str(target_url or ""),
            expected_behavior=spec.composite_success_criterion,
            negative_control=(
                "the identity matrix's authorized principal succeeds at "
                "every step; each step's own control is sealed with it"
            ),
            deterministic_match=True,
            preconditions=[p for s in spec.steps for p in s.preconditions],
            evidence_contract=chain,
        ))
    return hyps


# ---------------------------------------------------------------------------
# Honest composite verdicts
# ---------------------------------------------------------------------------

#: a step is ONLY confirmed by CausalGuard's CONFIRMED verdict
_STEP_STATUSES = ("confirmed", "denied", "inconclusive", "blocked", "failed",
                  "not_reached")
#: honest composite states — partial success is never among them
_COMPOSITE_CONFIRMED = "multi_step_chain_confirmed"


@dataclass(frozen=True)
class StepOutcome:
    """What one step's discriminating experiment produced."""

    step_index: int
    status: str                     # _STEP_STATUSES
    causal_guard_verdict: str | None = None   # required for "confirmed"
    failure_cause: str | None = None           # required for "failed"
    evidence_refs: tuple[str, ...] = ()
    # UM-DR-60 — what the official campaign measured for the step
    requests: int = 0               # real requests the step's experiment sent
    resolution: str | None = None   # "confirmed" | "refuted" (discriminated)
    outcome_class: str | None = None  # the lawful feedback port's class
    principal_id: str | None = None   # the step's bound principal, as executed
    session_id: str | None = None     # the step's bound session, as executed


@dataclass(frozen=True)
class StepVerdict:
    chain_id: str
    step_index: int
    kind: str
    status: str
    causal_guard_verdict: str | None
    failure_cause: str | None
    evidence_refs: tuple[str, ...]


@dataclass(frozen=True)
class CompositeVerdict:
    chain_id: str
    kind: str
    steps: tuple[StepVerdict, ...]
    composite_status: str
    first_failure: str | None       # names the step + cause, when not confirmed
    recorded_at: str

    @property
    def confirmed(self) -> bool:
        return self.composite_status == _COMPOSITE_CONFIRMED


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


class CompositeChainLedger:
    """Adjudicates and records composite chain verdicts, honestly.

    Fail-closed on every dishonest shape: an unknown step status, a
    confirmed step without CausalGuard's CONFIRMED verdict, a failed
    step without an analyzed cause, an outcome set that does not cover
    the chain's steps. Failed steps feed the experiment ledger (the
    repeat-guard QC extends to chains); a composite that stopped at a
    failed step records the rest as ``not_reached``, never as success.
    """

    def __init__(self, experiment_ledger: ExperimentLedger | None = None) -> None:
        self.experiments = experiment_ledger or ExperimentLedger()
        self._verdicts: dict[str, CompositeVerdict] = {}

    def adjudicate(
        self, spec: CompositeChainSpec, outcomes: list[StepOutcome],
        plan_id: str | None = None,
    ) -> CompositeVerdict:
        """Adjudicate the chain; every executed step lands in the ONE ledger.

        ``plan_id`` is the official campaign plan that ran the chain
        (UM-DR-60): each recorded step then carries its step-scoped plan
        id, so a record can be traced from the campaign decision back to
        the chain step. Without it (engine-level use) the records keep
        their UM-DR-53 shape.
        """
        by_index = {o.step_index: o for o in outcomes}
        _require(
            set(by_index) == {s.step_index for s in spec.steps},
            f"outcomes must cover exactly the chain's steps: "
            f"{sorted(set(by_index))} vs {[s.step_index for s in spec.steps]}",
        )
        verdicts: list[StepVerdict] = []
        for step in spec.steps:
            o = by_index[step.step_index]
            _require(o.status in _STEP_STATUSES,
                     f"unknown step status: {o.status!r}")
            _require(not (o.status == "confirmed"
                          and o.causal_guard_verdict != "CONFIRMED"),
                     f"step {step.step_index} confirmed without CausalGuard "
                     f"CONFIRMED (got {o.causal_guard_verdict!r}) — a step is "
                     f"only ever confirmed by the guard")
            _require(not (o.status == "failed"
                          and not (o.failure_cause or "").strip()),
                     f"step {step.step_index} failed without an analyzed "
                     f"failure cause — analysis precedes recording")
            verdicts.append(StepVerdict(
                chain_id=spec.chain_id,
                step_index=step.step_index,
                kind=step.kind,
                status=o.status,
                causal_guard_verdict=o.causal_guard_verdict,
                failure_cause=o.failure_cause,
                evidence_refs=tuple(o.evidence_refs),
            ))
            # the repeat-guard QC extends to chains: every step that ran
            # enters the experiment ledger under its chain-step signature
            # (a blocked or unreached step ran nothing — it is not an
            # experiment; an executed inconclusive step is one).
            if o.status in ("confirmed", "denied"):
                outcome = "discriminated"
                resolution = o.resolution or (
                    "confirmed" if o.status == "confirmed" else "refuted")
            elif o.status == "failed":
                outcome, resolution = "fail", None
            elif o.status == "inconclusive" and o.requests > 0:
                outcome, resolution = "inconclusive", None
            else:
                continue
            self.experiments.record(ExperimentRecord(
                experiment_sig=f"chain:{spec.chain_id}:step:{step.step_index}",
                cell=f"chain:{spec.chain_id}",
                family=spec.kind,
                outcome=outcome,
                requests=int(o.requests),
                failure_cause=o.failure_cause if outcome == "fail" else None,
                evidence_refs=list(o.evidence_refs),
                plan_id=(f"{plan_id}#step{step.step_index}"
                         if plan_id else None),
                resolution=resolution,
                outcome_class=o.outcome_class,
                principal_id=o.principal_id,
                session_id=o.session_id,
                resource_dependencies=tuple(step.resource_dependencies),
            ))
        composite, first_failure = self._composite(spec, verdicts)
        verdict = CompositeVerdict(
            chain_id=spec.chain_id,
            kind=spec.kind,
            steps=tuple(verdicts),
            composite_status=composite,
            first_failure=first_failure,
            recorded_at=datetime.now(timezone.utc).isoformat(),
        )
        self._verdicts[spec.chain_id] = verdict
        return verdict

    def record_composite(
        self, spec: CompositeChainSpec, verdict: CompositeVerdict, *,
        plan_id: str, attempted: bool = True,
    ) -> ExperimentRecord | None:
        """The chain-level record of one adjudicated chain (UM-DR-60).

        One record per chain, under the chain's own signature and cell,
        so the standard guards govern the CHAIN as one experiment of the
        official scheduler: a confirmed composite is a discriminated
        positive, a composite denied at one of its steps is a clean
        negative (the control held — the chain's cell closes for that
        design), a composite that stopped because a step failed, was
        blocked or never opened is a recorded failure carrying the
        planner's or adjudicator's cause (no identical re-run without
        new evidence), and an inconclusive composite settles nothing.

        Nothing is recorded when the chain attempted no step (nothing
        ran, so there is no experiment to learn from) or when no
        campaign plan is given (engine-level use).
        """
        if not plan_id or not attempted:
            return None
        cell = f"chain:{spec.chain_id}"
        if verdict.confirmed:
            outcome, resolution, cause = "discriminated", "confirmed", None
        elif verdict.composite_status.startswith("denied_at_step_"):
            outcome, resolution, cause = "discriminated", "refuted", None
        elif verdict.composite_status.startswith("inconclusive_at_step_"):
            outcome, resolution, cause = "inconclusive", None, None
        else:
            outcome, resolution = "fail", None
            cause = verdict.first_failure or verdict.composite_status
        record = ExperimentRecord(
            experiment_sig=cell,
            cell=cell,
            family=spec.kind,
            outcome=outcome,
            failure_cause=cause,
            resolution=resolution,
            plan_id=plan_id,
            resource_dependencies=tuple(spec.resource_dependencies),
            evidence_refs=tuple(spec.evidence_refs),
        )
        self.experiments.record(record)
        return record

    @staticmethod
    def _composite(
        spec: CompositeChainSpec, verdicts: list[StepVerdict],
    ) -> tuple[str, str | None]:
        for v in verdicts:
            if v.status != "confirmed":
                cause = v.failure_cause or v.causal_guard_verdict or v.status
                return (
                    f"{v.status}_at_step_{v.step_index + 1}",
                    f"step {v.step_index + 1} ({v.kind}) {v.status}: {cause}",
                )
        return _COMPOSITE_CONFIRMED, None

    def verdict_for(self, chain_id: str) -> CompositeVerdict | None:
        return self._verdicts.get(chain_id)

    def confirmed_chains(self) -> list[str]:
        return [cid for cid, v in self._verdicts.items() if v.confirmed]

    def lessons(self) -> list[dict[str, Any]]:
        """The failed-step lessons — B3's field learning for chains."""
        return self.experiments.lessons()


def chain_repeat_allowed(
    ledger: CompositeChainLedger, spec: CompositeChainSpec,
    new_evidence: bool = False,
) -> bool:
    """The chain-level repeat guard: a chain whose step failed on its
    cell may not re-run identically without new evidence (§4 B3 — the
    QC repeat-guard extended to chains)."""
    return all(
        ledger.experiments.repeat_allowed(
            f"chain:{spec.chain_id}:step:{s.step_index}",
            f"chain:{spec.chain_id}",
            new_evidence=new_evidence,
        )
        for s in spec.steps
    )


# ---------------------------------------------------------------------------
# UM-DR-57 (W2, E2) — evaluation under ACTUAL execution conditions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExecutionConditions:
    """The planner's view of the world before the next step.

    Fail-closed by construction: an unknown authorization state is a LOST
    one, and the risk budget is the number of steps the permitted risk
    still covers (each executed step consumes one unit).
    """

    target_url: str                    # the currently declared target
    authorization_state: str = "authorized"
    risk_budget_remaining: int = 0

    @property
    def authorized(self) -> bool:
        return self.authorization_state == "authorized"


@dataclass(frozen=True)
class ExecutionPlan:
    """The planner's decision: run the next step, or stop with a cause."""

    decision: str                      # "proceed" | "stop"
    next_step_index: int | None
    stop_cause: str | None             # one of the four §6 names

    @property
    def stopped(self) -> bool:
        return self.decision == "stop"


#: each executed step consumes one unit of the permitted-risk budget
_STEP_RISK_COST = 1


def plan_chain_execution(
    spec: CompositeChainSpec,
    conditions: ExecutionConditions,
    outcomes: list[StepOutcome] | tuple[StepOutcome, ...] = (),
) -> ExecutionPlan:
    """§6's evaluation law, under the ACTUAL execution conditions.

    The planner is consulted before EVERY step and stops the chain at the
    first condition it can name — never past it:

    * ``scope_changed`` — the declared target is not the chain's (an
      empty chain target is a chain composed without a scope: it may
      not run at all, fail-closed);
    * ``authorization_lost`` — the session authorization is gone;
    * ``risk_exceeded`` — the permitted-risk budget cannot cover the
      next step;
    * ``prerequisite_refuted`` — a dependency of the next step was
      denied, failed or refuted (never merely "not confirmed yet": an
      un-run dependency is SCHEDULED first, in step order).

    A step labelled "confirmed" without CausalGuard's CONFIRMED verdict
    is refused upstream (the ledger's own law) — the planner never
    promotes labels.
    """
    if str(conditions.target_url or "").rstrip("/") != str(
            spec.target_url or "").rstrip("/"):
        return ExecutionPlan("stop", None, "scope_changed")
    if not conditions.authorized:
        return ExecutionPlan("stop", None, "authorization_lost")
    by_index = {o.step_index: o for o in outcomes}
    # the first step without a terminal outcome is the frontier; an
    # un-run dependency is scheduled before its dependent, in step order
    frontier = next(
        (s for s in spec.steps if s.step_index not in by_index), None)
    if frontier is None:
        return ExecutionPlan("stop", None, "chain_complete")
    unresolved = [d for d in frontier.depends_on if d not in by_index]
    if unresolved:
        return ExecutionPlan("proceed", min(unresolved), None)
    for dep in frontier.depends_on:
        if by_index[dep].status != "confirmed":
            return ExecutionPlan(
                "stop", None,
                f"prerequisite_refuted: step {dep + 1} "
                f"({by_index[dep].status})",
            )
    if conditions.risk_budget_remaining < _STEP_RISK_COST:
        return ExecutionPlan("stop", None, "risk_exceeded")
    return ExecutionPlan("proceed", frontier.step_index, None)
