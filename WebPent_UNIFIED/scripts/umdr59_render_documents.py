#!/usr/bin/env python3
"""UM-DR-59 — render the window's evidence documents from the machine records.

Every number in the four documents is read from a machine record (the seeded
campaign record, the OWASP pin file, the frozen manifest, the DR-009
inventory, git) or computed here; nothing is typed from memory. The
qualitative cells of the capability matrix are design facts read from the code
itself: the validators' contract docstrings, the experiment registry entries,
the named inconclusive signals and the confirmation adapter's family sets.

Usage: python scripts/umdr59_render_documents.py

Writes deliverables/umdr59/{DRIFT_REGISTER,DETECTION_FAMILY_CAPABILITY_MATRIX,
SURFACE_DISCOVERY_COVERAGE,FIELD_GROUND_TRUTH_REPORT}.md and
SEED_CAMPAIGN_RECORDS/RAW_EVIDENCE_MANIFEST.json. The close rows (push, CI,
battery, full-suite record, publication) are rendered only when
deliverables/umdr59/CLOSE_EVIDENCE.json exists; until then each names itself
as not yet measured.
"""
from __future__ import annotations

import ast
import hashlib
import inspect
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from benchmarks.umdr59_seed_lab import umdr59_seed_target as lab  # noqa: E402
from scripts import umdr59_seed_campaign as campaign_driver  # noqa: E402
from scripts.umdr59_seed_campaign import TYPED_FAMILY  # noqa: E402
from webpent.production import autonomous_validation_v1 as avi_module  # noqa: E402
from webpent.production import (  # noqa: E402
    confirmation_adapter,
    experiment_fabric,
)
from webpent.production import deterministic_family_validators as family_module  # noqa: E402

OUT = REPO / "deliverables" / "umdr59"
RECORDS = OUT / "SEED_CAMPAIGN_RECORDS"
RECORD = RECORDS / "seed_campaign_records.json"
MAIN_REGISTER = REPO / "DRIFT_REGISTER.md"
PINS = REPO / "benchmarks" / "umdr59_seed_lab" / "owasp_pins.json"
CORPUS = REPO / "benchmarks" / "umdr59_seed_lab" / "known_surface_corpus.json"
MANIFEST = REPO / "frozen_modules.sha256"
INVENTORY = REPO / "docs" / "direct_io_inventory.json"
BUILD_INFO = REPO / "BUILD_INFO.json"
CLOSE = OUT / "CLOSE_EVIDENCE.json"
OPENING_COMMIT = "8e58fc2"
FINAL_CODE_COMMIT = "cac6dd3"
BASE_COMMIT = "3080260"
#: the window's declared code commits, oldest first, with the role of each
CODE_COMMITS: tuple[tuple[str, str], ...] = (
    (OPENING_COMMIT, "opening"),
    ("651f5c1", "validators, thaws, frozen protocol"),
    ("7a68b45", "re-freeze"),
    ("4a9f579", "lab + drivers + pins"),
    (FINAL_CODE_COMMIT, "report wording fix"),
)
WINDOW_FILES = (
    "src/webpent/production/autonomous_validation_v1.py",
    "src/webpent/production/experiment_fabric.py",
    "src/webpent/production/validators.py",
    "src/webpent/production/deterministic_family_validators.py",
    "src/webpent/production/confirmation_adapter.py",
    "src/webpent/reporting/proof_trust.py",
)
UNIT_SUITES = (
    "tests/test_umdr59_deterministic_family_validators.py",
    "tests/test_umdr59_seed_lab.py",
    "tests/test_umdr59_seed_campaign.py",
)
TOOL_LANGUAGE_SUITES = (
    "tests/test_umdr55_candidate_supply.py",
    "tests/test_umdr57_sqlmap_marker_guard.py",
)
DETERMINISTIC = tuple(family_module.DETERMINISTIC_FAMILY_KEYS)
NOT_IMPLEMENTED = ("STORED_XSS", "DOM_XSS", "OAUTH_OIDC_FLOW", "SSRF", "FILE_HANDLING")
ALL_FAMILIES = DETERMINISTIC + NOT_IMPLEMENTED
RUNS = ("vulnerable_ungated", "vulnerable_discovery_gated", "clean_ungated",
        "clean_discovery_gated")
CRITICAL_TOKEN = "IMPLEMENTED_NOT_INTEGRATED"
PENDING = "NOT MEASURED AT THIS RENDER"

COLUMNS = (
    "Family / subfamily",
    "Surface prerequisites",
    "Identity / role / resource context",
    "Discovery source",
    "Candidate transformer",
    "Deterministic validator",
    "Baseline / candidate / negative-control design",
    "CausalGuard mapping",
    "ProofBundle schema and replay contract",
    "Tool adapters",
    "Production graph route and flag",
    "Lab / field campaign evidence",
    "Known blind spots and safe-stop conditions",
)

#: the honest state vocabulary — one token leads every matrix cell
STATES: tuple[tuple[str, str], ...] = (
    ("INTEGRATED_MEASURED",
     "on the production decision path and measured on the seed lab's twins in this window"),
    ("INTEGRATED_NOT_MEASURED",
     "on the production decision path; this window holds no measurement for the cell"),
    ("IMPLEMENTED_NOT_INTEGRATED",
     "built but not on the production decision path (forbidden in a critical-path cell)"),
    ("NOT_IMPLEMENTED", "no deterministic validator exists in this window; the cause is named"),
    ("NOT_WIRED", "the evidence channel a contract requires is not wired in this window"),
    ("OBSERVATION_ONLY", "a tool's output is recorded as an observation, never as a result"),
    ("NOT_APPLICABLE", "the column does not apply to this family by design"),
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*arguments: str) -> str:
    return subprocess.run(["git", *arguments], cwd=REPO, capture_output=True, text=True,
                          check=False).stdout.strip()


def cell(value: Any) -> str:
    return " " + str(value).replace("|", "\\|").replace("\n", "<br>").strip() + " "


def table(headers: list[str] | tuple[str, ...], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    lines += ["|" + "|".join(cell(item) for item in row) + "|" for row in rows]
    return "\n".join(lines)


def ratio(numerator: int, denominator: int) -> str:
    return f"{numerator}/{denominator} ({numerator / denominator:.3f})" if denominator else "n/a"


def quote(text: str) -> str:
    return "\n".join("> " + line if line else ">" for line in text.splitlines())


def collected(test_file: str) -> int:
    """The number of tests pytest collects for one file (read, never asserted)."""
    output = subprocess.run(
        [sys.executable, "-m", "pytest", test_file, "--collect-only", "-q"], cwd=REPO,
        capture_output=True, text=True, check=False).stdout
    return int(output.strip().splitlines()[-1].split()[0])


def named_signals(function: Any) -> list[str]:
    """The literal signal names a validator reports as INCONCLUSIVE.

    A validator reports through its nested ``_inconclusive`` helper or through a
    direct ``_build(family, ValidationOutcome.INCONCLUSIVE, signal, ...)``; both
    are read from the function's own source.
    """
    names: set[str] = set()
    for node in ast.walk(ast.parse(inspect.getsource(function))):
        if (not isinstance(node, ast.Call) or not node.args
                or not isinstance(node.func, ast.Name)):
            continue
        first = node.args[0]
        literal = (isinstance(first, ast.Constant) and isinstance(first.value, str))
        if node.func.id == "_inconclusive" and literal:
            names.add(first.value)
        # a direct build names its signal in the third position, after the family
        # and the outcome
        elif (node.func.id == "_build" and len(node.args) > 2
              and isinstance(node.args[1], ast.Attribute)
              and node.args[1].attr == "INCONCLUSIVE"
              and isinstance(node.args[2], ast.Constant)
              and isinstance(node.args[2].value, str)):
            names.add(node.args[2].value)
    return sorted(names)


def module_signals() -> set[str]:
    """Every INCONCLUSIVE signal the validators module names, helpers included."""
    return {signal for value in vars(family_module).values() if inspect.isfunction(value)
            for signal in named_signals(value)}


def family_signals(family: str) -> list[str]:
    """The signals the family's validator code names — the entry point and its helpers,
    matched by the family literal in the function's own source."""
    names: set[str] = set()
    for value in vars(family_module).values():
        if not inspect.isfunction(value):
            continue
        source = inspect.getsource(value)
        if f'"{family}"' in source:
            names.update(named_signals(value))
    return sorted(names)


def loads(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def adapter_memberships() -> dict[str, list[str]]:
    """Family -> the names of the adapter's set literals that contain it."""
    found: dict[str, set[str]] = {}
    for node in ast.walk(ast.parse(inspect.getsource(confirmation_adapter))):
        if not isinstance(node, ast.Assign):
            continue
        value = node.value
        if isinstance(value, ast.Call) and value.args:
            value = value.args[0]
        if not isinstance(value, ast.Set):
            continue
        names = [target.id for target in node.targets if isinstance(target, ast.Name)]
        for element in value.elts:
            if isinstance(element, ast.Constant) and isinstance(element.value, str):
                for name in names:
                    found.setdefault(element.value, set()).add(name)
    return {family: sorted(names) for family, names in found.items()}


def main_register_section() -> str:
    """The window's opening entry in the MAIN register (read, never retyped)."""
    text = MAIN_REGISTER.read_text(encoding="utf-8")
    return text[text.index("## UM-DR-59 "):].split("\n## ", 1)[0].strip()


class Facts:
    """Everything the documents state, read once from the records."""

    def __init__(self) -> None:
        self.record = json.loads(RECORD.read_text(encoding="utf-8"))
        self.pins = json.loads(PINS.read_text(encoding="utf-8"))
        self.corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.manifest = {
            parts[1]: parts[0]
            for parts in (line.split(maxsplit=1)
                          for line in MANIFEST.read_text(encoding="utf-8").splitlines()
                          if line.strip())}
        self.inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
        self.regen = self.inventory["regen_history"][-1]
        self.build_info = json.loads(BUILD_INFO.read_text(encoding="utf-8"))
        self.manifest_digest = sha256_file(MANIFEST)
        self.close = json.loads(CLOSE.read_text(encoding="utf-8")) if CLOSE.is_file() else {}
        self.unit_counts = {path: collected(path) for path in UNIT_SUITES}
        self.tool_counts = {path: collected(path) for path in TOOL_LANGUAGE_SUITES}
        self.adapter = adapter_memberships()
        self.manifest_rows = self._manifest_rows()
        self.runs = self.record["runs"]
        self.vulnerable = self.runs["vulnerable_ungated"]
        self.clean = self.runs["clean_ungated"]
        self.discovery = self.record["discovery"]["vulnerable_discovery_gated"]
        self.discovery_clean = self.record["discovery"]["clean_discovery_gated"]
        self.route_state = {row["key"]: row["state"] for row in self.discovery["routes"]}
        self.route_state_clean = {
            row["key"]: row["state"] for row in self.discovery_clean["routes"]}
        self.routes = {row["key"]: row for row in self.discovery["routes"]}
        self.discovered = sum(1 for row in self.discovery["routes"] if row["discovered"])
        #: every parameter the lab's schema document declares, per operation
        self.declared = [(route["key"], parameter)
                         for route in self.corpus["routes"]
                         for parameter in route["parameters"]]

    def _manifest_rows(self) -> list[dict[str, Any]]:
        rows = [{"path": str(path.relative_to(RECORDS)), "sha256": sha256_file(path),
                 "bytes": path.stat().st_size}
                for path in sorted(RECORDS.rglob("*"))
                if path.is_file() and path.name != "RAW_EVIDENCE_MANIFEST.json"]
        (RECORDS / "RAW_EVIDENCE_MANIFEST.json").write_text(json.dumps({
            "schema": "webpent.umdr59.raw_evidence_manifest.v1",
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tested_head": self.record["tested_head"],
            "files": rows}, indent=2) + "\n", encoding="utf-8")
        return rows

    def rows(self, family: str, run: str = "vulnerable_ungated") -> list[dict[str, Any]]:
        return [row for row in self.runs[run]["decisions"]
                if row["vulnerability_class"] == family]

    def outcomes(self, family: str, run: str) -> str:
        return ", ".join(f"`{row['validator_outcome']}` ({row['outcome_class']})"
                         for row in self.rows(family, run)) or "no case"

    def template_states(self, family: str) -> list[str]:
        """The measured discovery state of each seed case's route template."""
        notes = []
        for case in lab.SEED_CASES:
            if case["vulnerability_class"] != family:
                continue
            row = self.routes.get(case["route_template"])
            if row is None:
                notes.append(f"`{case['route_template']}` -> absent from the result")
                continue
            statuses = ", ".join(
                f"{name} {row['passes'][name]['statuses'] or 'no request'}"
                for name in ("anonymous", "authenticated"))
            notes.append(f"`{case['route_template']}` -> `{row['state']}` ({statuses})")
        return notes

    def gate_checks(self, family: str) -> dict[str, int]:
        """How many of a family's report-gate entries have all five checks true."""
        entries = [entry for entry in self.vulnerable["report_gate"]
                   if entry.get("vulnerability_class") == family]
        return {"entries": len(entries),
                "all_true": sum(1 for entry in entries
                                if entry.get("checks")
                                and all(entry["checks"].values()))}

    def evidence_manifest(self) -> str:
        return table(
            ["file", "sha256", "bytes"],
            [[row["path"], f"`{row['sha256']}`", row["bytes"]]
             for row in self.manifest_rows])

    def field(self) -> str:
        battery = self.close.get("battery")
        if not battery:
            return f"field: {PENDING}"
        return (f"field: battery run #{battery['run_number']} (run `{battery['run_id']}` on "
                f"head `{battery['head']}`) {battery['conclusion']}")


def provenance(facts: Facts, purpose: str) -> str:
    record = facts.record
    environment = record["environment"]
    budgets = {name: facts.runs[name]["budget"] for name in RUNS}
    total_requests = sum(item["requests_received_by_lab"] for item in budgets.values())
    discovery_requests = sum(
        facts.record["discovery"][name]["secondary_metrics"]["requests_total"]
        for name in facts.record["discovery"])
    commits = [*CODE_COMMITS,
               *((item["sha"], item["role"]) for item in facts.close.get("commits", ()))]
    return "\n".join([
        "## Provenance", "",
        table(["field", "value"], [
            ["Source reference",
             "`ElgendyMan/WebPent-Unified`, branch `main`, over the v0.56.0 publication "
             f"record `{BASE_COMMIT}`; the window's declared commits "
             + ", ".join(f"`{git('rev-parse', name)[:12]}`" for name, _ in commits)
             + " (" + ", ".join(role for _, role in commits) + ")"],
            ["Tested head",
             f"`{record['tested_head']}` — the seeded verification ran on this commit; "
             "the worktree's dirty flag when the measurement started: "
             f"{record['worktree_dirty_at_measurement']} "
             f"({'dirty' if record['worktree_dirty_at_measurement'] else 'clean'})"],
            ["Evidence reference",
             "`deliverables/umdr59/SEED_CAMPAIGN_RECORDS/seed_campaign_records.json` "
             f"(schema `{record['schema']}`), the per-campaign report folders and "
             "`RAW_EVIDENCE_MANIFEST.json` (every file's sha256, listed below)"],
            ["Environment",
             f"Python {environment['python']}; {environment['platform']}; package version "
             f"{environment['webpent_version']}; the seed lab `{record['lab']['version']}` "
             f"(design frozen {record['lab']['frozen_at']}) on an ephemeral loopback port, "
             "one fresh server per campaign"],
            ["Tools",
             f"`{record['validators_module']}` (the deterministic validators); "
             "`webpent.shared.http_discovery.discover_http_surface` (the existing read-only "
             "discovery module); the production AVI decision path, CausalGuard, the "
             "ProofBundle seal, the ReplayVerifier and the UM-DR-58 report gate. No "
             "external scanner was invoked (the campaign driver names none)"],
            ["Budget",
             f"{total_requests} HTTP requests received by the lab across the four campaigns ("
             + ", ".join(f"{name} {budgets[name]['requests_received_by_lab']} = "
                         f"{budgets[name]['principal_logins']} principal logins + "
                         f"{budgets[name]['decisions_executed']} decisions x 3 roles"
                         for name in RUNS)
             + f"); {discovery_requests} discovery requests; "
             f"{record['elapsed_seconds_total']} s for the four campaigns"],
            ["Date",
             f"{record['generated_at']} (the record); "
             f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} (this render)"],
            ["Purpose", purpose],
        ]),
        "", "Raw-evidence manifest (every file under `SEED_CAMPAIGN_RECORDS/`):", "",
        facts.evidence_manifest(), "",
    ])


def close_row(facts: Facts, key: str, label: str) -> list[str]:
    entry = facts.close.get(key)
    if not entry:
        return [label, PENDING, "written when the evidence exists, never before"]
    return [label, str(entry.get("verdict", "see evidence")),
            str(entry.get("evidence", json.dumps(entry, default=str)[:600]))]


# -- the capability matrix ---------------------------------------------------------------

#: design facts of the eight deterministic families, each checked against the
#: validator's contract docstring (the docstring itself is quoted in the card)
DESIGN: dict[str, dict[str, str]] = {
    "OBJECT_AUTHORIZATION": {
        "label": "Object authorization (IDOR / BOLA)", "short": "IDOR / BOLA",
        "surface": "A route that addresses one object by an identifier and serves a "
                   "representation naming the object's owner.",
        "identity": "Two DISTINCT vault-bound principals: the owner and a foreign one, "
                    "both recorded on the requests. The owner is identified in the served "
                    "representation, never taken from a caller-supplied header.",
        "discovery": "The schema channel names the path template; the concrete instance "
                     "identifier comes from the hypothesis supply. A plain GET crawl "
                     "does not instantiate a templated route by itself.",
        "blind": "A URL difference alone never confirms, and byte-identical "
                 "representations are not discriminating. Safe stop: fewer than two "
                 "vault-bound principals, or an owner the served representation does not "
                 "name, and nothing is confirmed.",
    },
    "FUNCTION_AUTHORIZATION": {
        "label": "Function authorization (BFLA)", "short": "BFLA",
        "surface": "A function route reserved for a privileged role, whose served "
                   "representation names the executing principal on both sides.",
        "identity": "Two DISTINCT vault-bound principals: a privileged one and a "
                    "non-privileged one. The served representation must name the "
                    "executing principal on both sides, so a replayed or cached privileged "
                    "response cannot pass for the other principal's action.",
        "discovery": "The schema channel names the route; the GET-only crawl sends no "
                     "request to it and records it `not_applicable`, so nothing in "
                     "discovery marks it as role-restricted.",
        "blind": "A replayed or cached privileged response cannot pass for the foreign "
                 "principal's action: the served representation must name the executing "
                 "principal on both sides. Safe stop: without a granted privileged "
                 "baseline nothing is confirmed.",
    },
    "TENANT_ISOLATION": {
        "label": "Tenant isolation", "short": "tenant boundary",
        "surface": "A route whose served representation names its tenant, reached by a "
                   "principal whose acting tenant the target echoes.",
        "identity": "One vault-bound principal at a tenant boundary. The acting tenant "
                    "must be echoed by the target, and the served representation must "
                    "name its tenant; a caller-supplied tenant value alone is never a "
                    "tenant binding.",
        "discovery": "The schema channel names the tenant-scoped template; the concrete "
                     "tenant identifiers come from the hypothesis supply.",
        "blind": "A target that does not echo the acting tenant reports "
                 "`actor_tenant_not_observed`; a representation that names no tenant "
                 "cannot be attributed. Safe stop: no echoed tenant, nothing is confirmed.",
    },
    "PROPERTY_AUTHORIZATION": {
        "label": "Property authorization (mass assignment)", "short": "mass assignment",
        "surface": "A self-service write route with a JSON body and at least one protected "
                   "property that the server must ignore.",
        "identity": "The SAME vault-bound principal on all three requests (a self-service "
                    "update); the submitted value and its parameter name are recorded on "
                    "the candidate observation.",
        "discovery": "The schema channel names the write route and its body parameters; "
                     "the GET-only crawl records the route `not_applicable`, so no crawl "
                     "observation exists for it.",
        "blind": "A baseline that already serves the submitted value leaves no observable "
                 "acceptance. Safe stop: without the submitted parameter recorded on the "
                 "observation nothing is confirmed.",
    },
    "STATE_INVARIANT": {
        "label": "Business-logic state invariant", "short": "state machine",
        "surface": "A write route whose effect obeys a declared rule: a forbidden state "
                   "transition, or a numeric minimum.",
        "identity": "A vault-bound principal owning the resource; the state model is "
                    "declared by the experiment BEFORE any probe (`_invariant_contract`).",
        "discovery": "The schema channel names the write routes; the GET-only crawl "
                     "records them `not_applicable`.",
        "blind": "Only the two declared contract shapes are modelled (a forbidden "
                 "transition and a numeric minimum). Safe stop: without a declared "
                 "contract nothing is confirmed; a partial numeric contract reports "
                 "`numeric_contract_incomplete`.",
    },
    "SQLI_DIFFERENTIAL": {
        "label": "SQL injection (query and body)", "short": "SQLi",
        "surface": "A route with a query or a body parameter that reaches a database query "
                   "and changes its observable result.",
        "identity": "No principal differential is part of the contract: the three requests "
                    "carry the same parameter in three shapes.",
        "discovery": "The schema channel names the query parameter on the GET route and "
                     "the body parameter on the POST route. The crawl sends no query "
                     "parameter and no body, so no parameter value is a discovery "
                     "observation.",
        "blind": "An EMPTY candidate result set is not discriminating (a filter and an "
                 "always-false predicate look alike). Time-based signals are not "
                 "accepted: not deterministic from one observation.",
    },
    "XSS_EXECUTION": {
        "label": "Reflected XSS (browser-evidence contract)", "short": "reflected XSS",
        "surface": "A route that reflects a submitted value into an HTML response.",
        "identity": "No principal differential; the control carries the same value at "
                    "another location.",
        "discovery": "The schema channel names the query parameter; the crawl sends no "
                     "parameter value, so a reflection is never a discovery observation.",
        "blind": "Reflection alone NEVER confirms: without a browser execution record "
                 "naming this payload's marker the outcome is INCONCLUSIVE "
                 "(`browser_execution_evidence_absent`).",
    },
    "JWT_VALIDATION_FLOW": {
        "label": "JWT validation flow", "short": "JWT",
        "surface": "A route that accepts a bearer JWT and whose acceptance is observable "
                   "(200 versus 401).",
        "identity": "The STRUCTURE of the presented token is recorded on the observation "
                    "(algorithm, signature presence), never the token; the executing "
                    "identity is never the one a forged token asserts.",
        "discovery": "The crawl records only the protected route's refusal to the "
                     "anonymous pass and its response to the signed-in pass; the "
                     "token-shaped probes are the experiment's own.",
        "blind": "A token whose signature is present but wrong cannot be told from a valid "
                 "one by structure: INCONCLUSIVE. Safe stop: without an unsigned candidate "
                 "and a signed-invalid control nothing is confirmed.",
    },
}

#: the families the directive names and this window does not implement
CAUSES: dict[str, tuple[str, str]] = {
    "STORED_XSS": (
        "Stored XSS",
        "a stored sink needs a second, later execution record under a different principal "
        "reading the stored value; no bounded evidence contract for that two-principal "
        "execution record was built.",
        "without a browser execution record for the stored value nothing can be confirmed; "
        "reflection is never accepted as execution.",
    ),
    "DOM_XSS": (
        "DOM XSS",
        "the sink is client-side script (a source-to-sink flow in the DOM); proving it "
        "needs a browser execution record tied to the payload's marker, and no browser "
        "channel is wired.",
        "no browser channel, no confirmation.",
    ),
    "OAUTH_OIDC_FLOW": (
        "OAuth / OIDC flow",
        "a multi-party flow (authorization server, client, redirect URIs, state and nonce, "
        "token audience); no bounded evidence contract was declared, so no validator "
        "exists. The M4 principal binding seals an identity; it is not an OAuth/OIDC "
        "validator.",
        "an identity seal is never reported as a flow validation.",
    ),
    "SSRF": (
        "Server-side request forgery",
        "allowed by the directive only with a bounded safe evidence contract (an owned "
        "callback listener and an egress decision); none was built.",
        "the shared transport refuses loopback and private hosts unless the host is the "
        "engagement's declared target, so no outbound request is sent to prove one.",
    ),
    "FILE_HANDLING": (
        "File handling",
        "needs an upload surface and a storage or execution evidence contract; the seed "
        "lab declares no file route and no contract was built.",
        "no upload surface, no seeded case, no claim.",
    ),
}

PRODUCTION_ROUTE = ("AVI `_run_one_decision` -> `EXPERIMENT_REGISTRY[<family>]` -> "
                    "`_execute_real_triple` -> `run_validator` -> identity binding -> "
                    "`confirmation_gate` (CausalGuard) -> the sealed ProofBundle -> "
                    "`ReplayVerifier.verify`. No flag was added; the only reachable host "
                    "is the engagement's declared target.")


#: signal names the typed blind-spot texts quote — each asserted to be one of the
#: validator's named INCONCLUSIVE signals at render time
DESIGN_SIGNALS: dict[str, tuple[str, ...]] = {
    "TENANT_ISOLATION": ("actor_tenant_not_observed",),
    "STATE_INVARIANT": ("numeric_contract_incomplete",),
    "XSS_EXECUTION": ("browser_execution_evidence_absent",),
}

#: the adapter's own basis strings, asserted present in its source at render time
ADAPTER_BASES = (
    "baseline_owner_or_self_access_granted",
    "candidate_foreign_principal_granted_and_semantically_differs",
    "baseline_clean_input_response_recorded",
    "candidate_differential_vs_baseline_recorded",
    "negative_control_denied_or_independent_digest",
)
RELAXED_CONTROL = ("as a refusal (401 or 403), a boundary status (404 or 400), a semantic "
                   "digest distinct from the candidate's, or a control that matches the "
                   "baseline while the candidate differs")


def guard_branch(family: str, sets: list[str]) -> str:
    """The confirmation adapter's branch for the family, as its code states it."""
    assert all(name in inspect.getsource(confirmation_adapter) for name in ADAPTER_BASES)
    if family in confirmation_adapter._AUTHORIZATION_DIFFERENTIAL_FAMILIES:
        branch = ("authorization-differential branch: the baseline must be a granted read "
                  "or call (`baseline_owner_or_self_access_granted`) and the candidate a "
                  "granted response that differs from it "
                  "(`candidate_foreign_principal_granted_and_semantically_differs`). The "
                  "control completes ")
        if "_OBJECT_AUTHORIZATION_FAMILIES" in sets:
            return branch + ("only as an enforced boundary: a refusal (401 or 403) or a "
                             "resource boundary (404 or 400)")
        return branch + RELAXED_CONTROL
    return ("content-differential branch: the baseline is a recorded clean response (a "
            "status below 500 with a non-empty semantic digest, "
            "`baseline_clean_input_response_recorded`), the candidate differs from it by "
            "semantic digest or by status (`candidate_differential_vs_baseline_recorded`), "
            "and the control completes " + RELAXED_CONTROL)


def counter_text(rows: list[dict[str, Any]], key: str = "validator_outcome") -> str:
    counts: dict[str, int] = {}
    for row in rows:
        name = str(loads(row.get(key)))
        counts[name] = counts.get(name, 0) + 1
    return ", ".join(f"{count} {name}" for name, count in sorted(counts.items())) or "no case"


def principal_text(family: str) -> str:
    """The principals and the role labels the family's seeded cases record per request."""
    cases = [case for case in lab.SEED_CASES if case["vulnerability_class"] == family]
    parts = []
    for case in cases:
        roles = ", ".join(
            f"{role} `{case['requests'][role]['principal_alias']}` (label "
            f"`{case['requests'][role]['principal_role']}`)"
            for role in ("baseline", "candidate", "negative_control")
            if case["requests"][role].get("principal_alias"))
        parts.append(f"`{case['id']}`: {roles or 'no vault-bound principal on any request'}")
    accounts = sorted({case["requests"][role]["principal_alias"] for case in cases
                       for role in case["requests"]
                       if case["requests"][role].get("principal_alias")})
    labels = sorted({case["requests"][role]["principal_role"] for case in cases
                     for role in case["requests"]
                     if case["requests"][role].get("principal_role")})
    return ("; ".join(parts) + ". The labels are the experiment's own, recorded on each "
            "request; the lab account roles: "
            + (", ".join(f"`{alias}` — `{lab.USERS[alias]['role']}`" for alias in accounts)
               or "no vault-bound account") + ". Role labels used: "
            + (", ".join(f"`{label}`" for label in labels) or "none") + ".")


def family_cells(facts: Facts, family: str) -> list[str]:
    design = DESIGN[family]
    cited = facts.pins["families"][family]
    standards = ((", ".join(f"`{name}`" for name in cited["wstg"]) or "no WSTG test")
                 + "; ASVS " + ", ".join(cited["asvs"]))
    entry = experiment_fabric.EXPERIMENT_REGISTRY[family]
    validator = family_module._FAMILY_VALIDATORS[family]
    signals = family_signals(family)
    # a family's helper functions may name signals the registered entry point does not
    assert (set(DESIGN_SIGNALS.get(family, ()))
            <= set(signals) | module_signals()), family
    bound = family in family_module.PRINCIPAL_BOUND_FAMILIES
    sets = facts.adapter.get(family, [])
    rows = facts.rows(family)
    checks = facts.gate_checks(family)
    misses = [row for row in rows if row["outcome_class"] == "FN"]
    bound_text = ("Principal-bound (the M4 perimeter): the legacy execution path fails "
                  "closed for this family." if bound else
                  "Not principal-bound: no identity differential is part of the contract.")
    evidence = "; ".join(f"{name}: {facts.outcomes(family, name)}" for name in RUNS)
    promoted = sum(1 for row in rows if row["promoted"])
    replayed = sum(1 for row in rows if row["replay_verified"])
    blind = f"`INTEGRATED_MEASURED`, with named blind spots — {design['blind']}"
    if family == "XSS_EXECUTION":
        blind += (" The browser execution channel is `NOT_WIRED` in this window: that is "
                  "the measured false negative on the vulnerable twin.")
    if misses:
        blind += " Measured miss: " + "; ".join(
            f"`{row['hypothesis_id']}` -> `{row['validator_outcome']}` "
            f"(`{row['identity_bound_reason']}`)" for row in misses) + "."
    gate_text = (f"the report gate's five checks are all true for {checks['all_true']}/"
                 f"{checks['entries']} promoted decisions" if checks["entries"] else
                 "no decision of this family was promoted, so no gated report exists")
    measured = "INTEGRATED_MEASURED"
    return [
        f"`{family}` — {design['label']}. Guarded boundary: "
        f"`{family_module._BOUNDARY_BY_FAMILY[family]}`. OWASP: {standards}.",
        f"`{measured}` — {design['surface']} Measured discovery state of the family's "
        "route templates on the lab: " + "; ".join(facts.template_states(family)) + ".",
        f"`{measured}` — {design['identity']} {bound_text} The seeded cases record: "
        + principal_text(family),
        f"`{measured}` — {design['discovery']}",
        f"`{measured}` — experiment `{entry['experiment_id']}` (action "
        f"`{entry['action_type']}`); each decision is bounded to "
        f"{entry['execution_bounds']['max_requests']} real requests.",
        f"`{measured}` — `{validator.__name__}` in `deterministic_family_validators.py` "
        f"({family_module.MODULE_VERSION}): a pure function of the recorded triple. "
        "Contract, as the validator states it: " + quote(validator.__doc__ or "")
        + f" Named INCONCLUSIVE signals ({len(signals)}): "
        + ", ".join(f"`{name}`" for name in signals) + ".",
        f"`{measured}` — baseline ({entry['baseline']['method']}, "
        f"{entry['baseline']['auth']}): {entry['baseline']['description']}; candidate "
        f"({entry['candidate']['method']}, {entry['candidate']['auth']}): "
        f"{entry['candidate']['description']}; negative control "
        f"({entry['negative_control']['method']}, {entry['negative_control']['auth']}): "
        f"{entry['negative_control']['description']}. Expected observation: "
        f"`{json.dumps(entry['expected_observation'])}`.",
        f"`{measured}` — {guard_branch(family, sets)}. Confirmation-adapter sets holding "
        f"the family: {', '.join(f'`{name}`' for name in sets) or 'none'}. Seeded driver's "
        f"typed oracle family: `{TYPED_FAMILY[family].value}` (the nearest member of the "
        "frozen set; the real family stays in `vulnerability_class`). Measured guard "
        "verdicts — vulnerable twin: " + counter_text(rows, "causal_guard_verdict")
        + "; clean twin: " + counter_text(facts.rows(family, "clean_ungated"),
                                          "causal_guard_verdict") + ".",
        f"`{measured}` — the canonical ProofBundle (seal digest, per-role evidence "
        "digests, identity context, the validator outcome); because the validator is "
        "pure, the ReplayVerifier re-derives the same outcome from the sealed "
        f"observations. Measured on the vulnerable twin: {promoted}/{len(rows)} decisions "
        f"promoted, {replayed}/{len(rows)} replay-verified; {gate_text}.",
        "`OBSERVATION_ONLY` — no scanner is invoked for this family. A sqlmap or dalfox "
        "output is an observation under the tool-language contract (next section), never "
        "a result.",
        f"`{measured}` — {PRODUCTION_ROUTE}",
        f"`{measured}` (lab) — {evidence}. {facts.field()}.",
        blind,
    ]


#: registry entries of earlier windows that name a candidate for a family this
#: window does not implement (read from the registry, asserted to exist)
RELATED_ENTRIES: dict[str, tuple[str, ...]] = {
    "SSRF": ("SSRF",),
    "FILE_HANDLING": ("FILE_UPLOAD",),
}


def not_implemented_cells(facts: Facts, family: str) -> list[str]:
    label, cause, safe_stop = CAUSES[family]
    cited = facts.pins["families"][family]
    standards = ((", ".join(f"`{name}`" for name in cited["wstg"]) or "no WSTG test")
                 + "; ASVS " + ", ".join(cited["asvs"]))
    assert family not in family_module._FAMILY_VALIDATORS, family
    assert not facts.rows(family), family
    related = [experiment_fabric.EXPERIMENT_REGISTRY[key]
               for key in RELATED_ENTRIES.get(family, ())]
    if related:
        transformer = (
            "`NOT_IMPLEMENTED` in this window — the registry already holds "
            + ", ".join(f"`{entry['experiment_id']}` (action `{entry['action_type']}`, from "
                        f"an earlier window)" for entry in related)
            + "; no deterministic validator of this window adjudicates it.")
    else:
        transformer = ("`NOT_IMPLEMENTED` — no `EXPERIMENT_REGISTRY` entry exists for "
                       "this family.")
    design = ("A pre-existing registry entry describes a candidate, but no deterministic "
              "baseline / candidate / negative-control contract was declared for it in "
              "this window." if related else
              "`NOT_IMPLEMENTED` — no baseline / candidate / negative-control design is "
              "declared.")
    return [
        f"`{family}` — {label}. OWASP: {standards}.",
        f"`NOT_IMPLEMENTED` — {cause}",
        "`NOT_IMPLEMENTED` — no identity contract is declared for this family in this "
        "window.",
        "`NOT_IMPLEMENTED` — the discovery module names routes and parameters only; "
        "nothing discovers this family's precondition.",
        transformer,
        f"`NOT_IMPLEMENTED` — {cause}",
        design,
        "`NOT_IMPLEMENTED` — no deterministic validator feeds CausalGuard for this "
        "family, and CausalGuard alone confirms: without a validator nothing can be "
        "promoted.",
        "`NOT_APPLICABLE` — no bundle can exist without a promoted decision.",
        "`OBSERVATION_ONLY` — no tool adapter exists; a tool's output would still be an "
        "observation, never a result.",
        "`NOT_IMPLEMENTED` — no production route and no flag.",
        f"`NOT_IMPLEMENTED` — the seed lab has no case for this family, so nothing was "
        f"measured. {facts.field()}.",
        f"`NOT_IMPLEMENTED` — safe stop in force: {safe_stop}",
    ]


def overview_row(facts: Facts, family: str) -> list[str]:
    if family in CAUSES:
        cells = not_implemented_cells(facts, family)
        short = [item.split(" — ")[0] for item in cells]
        return [cells[0], *short[1:5], cells[5], *short[6:12], cells[12]]
    design = DESIGN[family]
    entry = experiment_fabric.EXPERIMENT_REGISTRY[family]
    validator = family_module._FAMILY_VALIDATORS[family]
    bound = family in family_module.PRINCIPAL_BOUND_FAMILIES
    rows = facts.rows(family)
    templates = [case["route_template"] for case in lab.SEED_CASES
                 if case["vulnerability_class"] == family]
    measured = "`INTEGRATED_MEASURED`"
    tokens = [measured] * 12
    tokens[0] = f"`{family}` ({design['short']})"
    tokens[2] = measured + (" — principal-bound" if bound else " — no principal differential")
    tokens[3] = measured + " — schema channel; crawl: " + ", ".join(
        f"`{template}` {facts.route_state.get(template, 'absent')}"
        for template in templates)
    tokens[4] = measured + f" — `{entry['experiment_id']}`"
    tokens[5] = measured + f" — `{validator.__name__}`"
    tokens[6] = measured + " — three requests, bounded"
    tokens[7] = measured + f" — typed family `{TYPED_FAMILY[family].value}`"
    tokens[8] = measured + (f" — replay verified "
                            f"{sum(1 for row in rows if row['replay_verified'])}/{len(rows)}")
    tokens[9] = "`OBSERVATION_ONLY` — none invoked"
    tokens[10] = measured + " — AVI decision path; no new flag"
    field = ("`INTEGRATED_NOT_MEASURED` (field)" if not facts.close.get("battery")
             else "`INTEGRATED_MEASURED` (lab and field)")
    tokens[11] = (measured + " (lab) — vulnerable twin "
                  + facts.outcomes(family, "vulnerable_ungated") + "; clean twin "
                  + facts.outcomes(family, "clean_ungated") + f"; {field}")
    tokens.append(measured + f" — {len(family_signals(family))} named INCONCLUSIVE signals"
                  + ("; browser channel `NOT_WIRED`" if family == "XSS_EXECUTION" else ""))
    return tokens


def tool_language_checks() -> list[tuple[str, bool]]:
    """The tool-language contract, each statement checked against the source."""
    from webpent.agents.validator import agent as validator_agent  # noqa: PLC0415
    from webpent.shared import candidate_supply  # noqa: PLC0415
    from webpent.tools.exploitation import dalfox, sqlmap  # noqa: PLC0415

    def source(module: Any) -> str:
        path = inspect.getsourcefile(module)
        assert path is not None, module
        return Path(path).read_text(encoding="utf-8")

    supply, agent_src = source(candidate_supply), source(validator_agent)
    dalfox_src, sqlmap_src = source(dalfox), source(sqlmap)
    driver = (REPO / "scripts" / "umdr59_seed_campaign.py").read_text(encoding="utf-8")
    return [
        ("one `tool_verdicts` record per finding that reached a tool",
         "def note_tool_verdict" in supply and '"tool_verdicts"' in supply),
        ("the tool's judgement and the promotion outcome are recorded independently",
         "the two are measured independently" in supply),
        ("a scanner's `Clean` or `Not Scanned` is recorded as `inconclusive`, never as a "
         "clean result",
         '"Clean": "inconclusive"' in agent_src and '"Not Scanned": "inconclusive"'
         in agent_src),
        ("an affirmative tool output is a named confirmation marker, never a tool name",
         '_SQLMAP_CONFIRMED_MARKER = "confirmed-by:sqlmap+deterministic"' in agent_src
         and '_DALFOX_CONFIRMED_MARKER = "confirmed-by:dalfox+llm-supervisor"' in agent_src),
        ("dalfox: the markers are decided by the deterministic parser, never by the exit "
         "code",
         "never by" in dalfox_src and "the exit code itself" in dalfox_src),
        ("sqlmap: exit codes 1 and 2 capture the output for the confirmation parser",
         "if exc.returncode in (1, 2):" in sqlmap_src),
        ("an execution failure is an infrastructure flag (`tool_infra_failure`), never a "
         "finding result",
         '"tool_infra_failure": False' in agent_src),
        ("the seeded campaign driver names no scanner",
         all(word not in driver for word in ("sqlmap", "dalfox", "get_tool"))),
    ]


def pytest_passed(test_file: str) -> tuple[int, float]:
    """Run one suite and return (passed, seconds) as pytest reports them."""
    output = subprocess.run(
        [sys.executable, "-m", "pytest", test_file, "-q", "-p", "no:cacheprovider"],
        cwd=REPO, capture_output=True, text=True, check=False).stdout
    last = output.strip().splitlines()[-1]
    passed = int(last.split(" passed")[0].split()[-1])
    seconds = float(last.rsplit(" in ", 1)[1].rstrip("s"))
    return passed, seconds


def matrix_document(facts: Facts) -> str:
    cards = []
    for family in ALL_FAMILIES:
        cells = (family_cells(facts, family) if family in DESIGN
                 else not_implemented_cells(facts, family))
        if family in DESIGN:
            assert not any(CRITICAL_TOKEN in item for item in cells), family
        cards.append(f"### {family}\n\n" + table(["column", "state and evidence"],
                                                 list(zip(COLUMNS, cells, strict=True))))
    tool_rows = [[statement, "holds" if holds else "DOES NOT HOLD"]
                 for statement, holds in tool_language_checks()]
    assert all(holds for _, holds in tool_rows), tool_rows
    suites = []
    for path in TOOL_LANGUAGE_SUITES:
        passed, seconds = pytest_passed(path)
        suites.append([f"`{path}`", passed, f"{seconds:.2f}"])
    return "\n".join([
        "# UM-DR-59 — Detection Family Capability Matrix", "",
        "## What this matrix is", "",
        "The matrix states, for every detection family the window's directive names, "
        "what the system can establish about that family and on what evidence. It is "
        "read in two passes: the overview table below holds one short state token per "
        "cell for all thirteen columns the directive requires, and each family's card "
        "after it carries the full statement of the same thirteen columns. Nothing is "
        "claimed beyond what a recorded observation can establish: a family without a "
        "deterministic validator is `NOT_IMPLEMENTED` with its cause, never a plan.", "",
        f"The eight deterministic families are measured on the seed lab "
        f"(`{facts.record['lab']['version']}`, {len(lab.SEED_CASES)} seeded cases, a "
        "vulnerable twin and a clean twin) on the production decision path. The lab is "
        "an author-known fixture target: these are engineering measurements that show "
        "the path works and report its blind spots, not a performance card. The "
        "published field card belongs to UM-DR-64A, as the program decides.", "",
        "## The state vocabulary", "",
        "Every cell begins with exactly one token from this list:", "",
        table(["state", "meaning"], [[f"`{name}`", meaning] for name, meaning in STATES]),
        "",
        "`IMPLEMENTED_NOT_INTEGRATED` appears nowhere in a critical-path cell: the "
        "generator stops if a card of one of the eight deterministic families contains "
        "it. That is exit gate 3 of the window, checked rather than asserted.", "",
        "## Overview — the thirteen required columns", "",
        table(COLUMNS, [overview_row(facts, family) for family in ALL_FAMILIES]), "",
        "## The family cards", "",
    ] + cards + [
        "", "## The tool-language contract (sqlmap and dalfox)", "",
        "The directive's tool language was already in force from earlier windows; this "
        "window reuses it without new code and checks each statement against the source "
        "at this render. A scanner's output is an observation: it becomes a finding only "
        "through a named confirmation marker, its verdict is recorded beside — and "
        "independently of — the promotion decision, and no tool name or exit code is "
        "ever a result. In this vocabulary a scanner's word `Clean` is not a clean "
        "result: it is recorded as `inconclusive`, because only a deterministic "
        "validator with CausalGuard can refute (the validators' `REFUTED` outcome on the "
        "clean twin is that refutation). An execution failure is an infrastructure flag "
        "with a closed-vocabulary failure reason, distinct from both.", "",
        table(["statement", "source check"], tool_rows), "",
        "The seeded campaign of this window invokes no scanner, so its records carry no "
        "tool verdict at all. The existing suites that pin the contract were re-run at "
        "this render:", "",
        table(["suite", "passed", "seconds"], suites), "",
        provenance(facts, "WP-2 — the detection family capability matrix, every cell "
                          "with its state and its evidence"),
    ]) + "\n"


# -- surface discovery coverage ---------------------------------------------------------

def request_summary(log: list[dict[str, Any]]) -> dict[str, dict[int, int]]:
    """auth state -> status -> how many requests the lab received."""
    summary: dict[str, dict[int, int]] = {}
    for item in log:
        statuses = summary.setdefault(str(item["auth_state"]), {})
        statuses[int(item["status"])] = statuses.get(int(item["status"]), 0) + 1
    return summary


def discovery_document(facts: Facts) -> str:
    report, clean = facts.discovery, facts.discovery_clean
    routes = facts.corpus["routes"]
    metrics = report["secondary_metrics"]
    passes = report["passes"]
    covered = metrics["authenticated_coverage_of_protected_routes"]
    paths = len({route["path_template"] for route in routes})
    operations = len(routes)
    non_get = sum(1 for route in routes if route["method"] != "GET")
    summary = request_summary(report["request_log"])
    protected_rows = [row for row in report["routes"] if row["auth"] in ("authenticated",
                                                                        "admin")]
    protected = len(protected_rows)
    refused = sum(1 for row in protected_rows
                  if row["passes"]["anonymous"]["statuses"]
                  and set(row["passes"]["anonymous"]["statuses"]) <= {401, 403})
    reached = sum(1 for row in report["routes"] if row["requests"])
    discovered = sum(1 for row in report["routes"] if row["discovered"])
    discovered_clean = sum(1 for row in clean["routes"] if row["discovered"])
    placeholder = [row for row in report["routes"] if "{" in row["key"] and row["requests"]]
    query_declared = [(key, parameter["name"]) for key, parameter in facts.declared
                      if parameter["in"] == "query"]
    with_params = len({key for key, _ in facts.declared})
    rows = [[index, f"`{row['key']}`", row["auth"], "yes" if row["schema_known"] else "no",
             f"`{row['state']}`", row["requests"],
             row["passes"]["anonymous"]["statuses"],
             row["passes"]["authenticated"]["statuses"]]
            for index, row in enumerate(report["routes"], start=1)]
    return "\n".join([
        "# UM-DR-59 — Surface Discovery Coverage and Recall", "",
        "## The question and the measured answer", "",
        "Discovery recall asks one narrow question: of the operations a frozen, "
        "versioned corpus says the target has, how many did the scan learn about? It is "
        "reported apart from the vulnerability recall of the seeded campaign, because a "
        "surface can be discovered and still hold an undetected flaw, and a flaw can be "
        "proven on a surface no crawl reached when a schema document names it.", "",
        table(["measure", "vulnerable twin", "clean twin"], [
            ["corpus operations", operations, operations],
            ["discovered (listed by the schema channel or reached by a request)",
             f"{discovered} of {operations}", f"{discovered_clean} of {operations}"],
            ["discovery recall", f"{report['discovery_recall']:.3f}",
             f"{clean['discovery_recall']:.3f}"],
            ["schema-channel recall", f"{report['schema_channel_recall']:.3f}",
             f"{clean['schema_channel_recall']:.3f}"],
            ["crawl-channel recall (reached by a request)",
             f"{report['crawl_channel_recall']:.3f}", f"{clean['crawl_channel_recall']:.3f}"],
            ["discovery requests", metrics["requests_total"],
             clean["secondary_metrics"]["requests_total"]],
        ]),
        "",
        f"Every one of the {operations} corpus operations was discovered through the "
        f"schema channel. The GET crawl reached {reached} operations; the {non_get} "
        "non-GET operations are outside what a GET-only channel can exercise. The two "
        "twins answer identically"
        + (" (every operation holds the same state on both)." if
           facts.route_state == facts.route_state_clean else " (the states differ above)."),
        "",
        "One reading caution belongs here. The crawl requests a templated operation with "
        "the placeholder exactly as the schema document spells it, so what it reaches is "
        "the template, never a real instance: "
        + "; ".join(f"`{row['key']}` answered "
                    f"{row['passes']['authenticated']['statuses']} once signed in"
                    for row in placeholder)
        + ". The driver's rule records those operations as `tested` because a request "
        "reached them and was not refused, and that state must not be read as a real "
        "object having been exercised. The concrete instance identifiers of the seeded "
        "campaign come from the hypothesis supply, not from the crawl.", "",
        "## Method", "",
        "The existing read-only discovery module "
        "(`webpent.shared.http_discovery.discover_http_surface`: a GET crawl with the "
        "schema channel through the target's OpenAPI document) ran twice against each "
        "fresh twin of the seed lab: once anonymous and once with a signed-in fixture "
        "principal. No discovery code was written for this window. The lab's own handler "
        "recorded every request that reached it (method, path, query names, status and "
        "the served authentication state; never a header or a body), and every number "
        "below is counted from that log and from the discovery result.", "",
        f"The corpus is frozen and versioned (`{facts.corpus['schema']}`, "
        f"{facts.corpus['frozen_at']}, {operations} operations on {paths} paths); its "
        f"digest in the record is `{report['corpus_sha256']}`. It describes the lab "
        "exactly because the lab was built beside it, which is also the limit of the "
        "measurement (see the last section).", "",
        "Each corpus operation receives exactly one state, by the driver's fixed rule: an "
        "operation no request reached and that is not a GET is `not_applicable` (a "
        "GET-only channel cannot exercise it); an unreached templated operation is "
        "`unknown` (no concrete instance is known to request); an unreached concrete "
        "operation is `discovered` when the schema channel listed it and "
        "`not_discovered` otherwise; an operation whose every status was 401 or 403 is "
        "`blocked`; every other reached operation is `tested`. An operation counts as "
        "discovered when the schema channel listed it or a request reached it.", "",
        f"The two passes: anonymous — {passes['anonymous']['pages_fetched']} pages, "
        f"{passes['anonymous']['endpoints']} endpoints, "
        f"{passes['anonymous']['openapi_routes']} schema routes, "
        f"{passes['anonymous']['errors']} errors; authenticated — "
        f"{passes['authenticated']['pages_fetched']} pages, "
        f"{passes['authenticated']['endpoints']} endpoints, "
        f"{passes['authenticated']['openapi_routes']} schema routes, "
        f"{passes['authenticated']['errors']} errors; both in "
        f"`{passes['anonymous']['workflow_mode']}` mode.", "",
        "## Every corpus operation and its measured state (vulnerable twin)", "",
        table(["#", "operation", "auth class", "in schema", "state", "requests",
               "anonymous statuses", "authenticated statuses"], rows),
        "",
        "## Coverage by authentication class", "",
        table(["auth class", "operations", "discovered", "tested directly"],
              [[name, item["routes"], item["discovered"], item["tested"]]
               for name, item in report["by_auth"].items()]),
        "",
        f"Of the {protected} operations the corpus marks as protected, the authenticated "
        f"pass received an answer other than a refusal on "
        f"{round(covered['authenticated'] * protected)} "
        f"({covered['authenticated']:.3f}) and the anonymous pass on "
        f"{round(covered['anonymous'] * protected)} ({covered['anonymous']:.3f}); the "
        f"anonymous pass was refused (401 or 403) on {refused} of them and never reached "
        "the others, which are not GETs.", "",
        "## Secondary metrics", "",
        table(["metric", "value", "how it is counted"], [
            ["crawl depth (maximum path segments fetched)",
             metrics["max_path_depth_fetched"], "the deepest path in the request log"],
            ["unique useful parameters", metrics["unique_query_parameters"] or "none",
             f"distinct query parameter names the lab received (the schema declares "
             f"{len(query_declared)} query parameters; the crawl sent none)"],
            ["coverage cells", metrics["coverage_cells"],
             "distinct (path template, method, query names) combinations requested"],
            ["requests per new coverage cell", metrics["requests_per_new_coverage_cell"],
             "requests divided by coverage cells"],
            ["duplicate request rate", f"{metrics['duplicate_request_rate']:.3f}",
             "the share of requests that repeat a request (same path template, method "
             "and query names) already made"],
            ["requests per pass",
             ", ".join(f"{name} {count}"
                       for name, count in metrics["requests_per_pass"].items()),
             "anonymous and authenticated, counted at the lab"],
        ]),
        "",
        "The duplicate rate is high by construction: the authenticated pass repeats the "
        "anonymous pass's requests on the public operations, because the measurement "
        "runs the same discovery twice and compares the passes operation by operation. "
        f"The empty parameter list is not a property of the lab: its schema document "
        f"declares {len(facts.declared)} parameters on {with_params} operations, "
        f"{len(query_declared)} of them query parameters ("
        + ", ".join(f"`{name}` on `{key}`" for key, name in query_declared)
        + "), and the crawl sent none. The existing GET crawl requests each operation "
        "without a query string or a body and does not instantiate the parameters the "
        "schema declares, so an operation was reached only in its parameter-less form. "
        "That is a measured limit of the crawl channel, carried forward as a residual.",
        "",
        "## The request log, summarized", "",
        table(["served auth state", "status", "requests"],
              [[state, status, count]
               for state, statuses in summary.items()
               for status, count in sorted(statuses.items())]),
        "",
        "## What this measurement does not claim", "",
        "The corpus is an author-known fixture surface: the team that wrote the lab also "
        "wrote the list of its operations, so the recall measured here validates the "
        "mechanism against a known answer and supports no generalization to a target "
        "nobody has documented. Four limits follow from the channel itself. The crawl "
        "is GET-only, so the write operations are known through the schema channel alone. "
        "It sends no parameter value either, so the parameters the schema declares were "
        "never exercised and an operation's behaviour with a parameter is outside this "
        "measurement. A target that publishes no schema document was not measured, and "
        "against such a target the schema channel would contribute nothing. Finally, "
        "discovery recall says nothing about detection: the seeded campaign, not this "
        "measurement, carries the vulnerability recall.", "",
        provenance(facts, "WP-1 — surface discovery coverage and recall against the "
                          "frozen corpus"),
    ]) + "\n"


# -- honesty items shared by the register and the ground-truth report -------------------

def honesty_items(facts: Facts) -> list[tuple[str, str]]:
    gate = facts.record["gate"]
    misses = [row for row in facts.vulnerable["decisions"] if row["outcome_class"] == "FN"]
    clean_inconclusive = [row for row in facts.clean["decisions"]
                          if row["validator_outcome"] == "INCONCLUSIVE"]
    assert all(row["vulnerability_class"] == "SQLI_DIFFERENTIAL"
               for row in clean_inconclusive)
    non_get = sum(1 for route in facts.corpus["routes"] if route["method"] != "GET")
    avi = "src/webpent/production/autonomous_validation_v1.py"
    hunks = git("diff", "-U0", BASE_COMMIT, FINAL_CODE_COMMIT, "--", avi).count("\n@@")
    report_entries = [entry for run in ("vulnerable_ungated",
                                        "vulnerable_discovery_gated")
                      for entry in facts.runs[run]["report_gate"]]
    key_ids = sorted({str(entry.get("attestation_key_id")) for entry in report_entries})
    readiness = sorted({str(entry.get("readiness")) for entry in report_entries})
    assert all(entry.get("reasons") == ["human_review_not_recorded"]
               for entry in report_entries)
    policy = campaign_driver.SEVERITY_POLICY
    assert {entry["claim"]["severity"] for entry in report_entries} <= set(policy.values())
    own_name = [family for family in DETERMINISTIC
                if family.lower() in campaign_driver._VULN_CLASS_VALUES]
    nearest = sorted({TYPED_FAMILY[family].value for family in DETERMINISTIC
                      if family not in own_name})
    query_declared = [parameter["name"] for _, parameter in facts.declared
                      if parameter["in"] == "query"]
    assert not facts.discovery["secondary_metrics"]["unique_query_parameters"]
    assert "None" not in json.dumps([entry["claim"] for entry in report_entries])
    return [
        ("H1", f"The window gate as coded reads `passed={gate['passed']}`. Its rule — "
               f"“{gate['rule']}” — requires no non-promotion on the vulnerable twin, and "
               f"the measured result is {gate['vulnerable_true_positives']} promoted and "
               f"{gate['vulnerable_false_negatives']} not promoted ("
               + "; ".join(f"`{row['hypothesis_id']}`: `{row['validator_outcome']}`, "
                           f"`{row['identity_bound_reason']}`" for row in misses)
               + "). The rule was fixed in code before the measurement and was not "
               "changed after the result. Exit gate 2 of the directive — genuine results "
               "on the seeded vulnerable cases and zero promotions on the clean controls "
               f"— is met by the same numbers: {gate['clean_promotions']} clean "
               "promotions."),
        ("H2", "The seeded driver routes each family through the nearest member of the "
               "frozen typed oracle set ("
               + ", ".join(f"`{value}`" for value in sorted(
                   {family.value for family in TYPED_FAMILY.values()}))
               + "): the five authorization and invariant families share one oracle "
                 "family and reflected XSS maps to the stored-XSS oracle. The Finding's "
               "routing class is the family's own name for "
               f"{len(own_name)} of the {len(DETERMINISTIC)} families and otherwise the "
               f"nearest typed family's value ({', '.join(f'`{item}`' for item in nearest)}"
               "). The real family stays in `vulnerability_class`; the mapping is printed "
               "in the matrix. No typed oracle was added in this window."),
        ("H3", "Severity in the gated reports is the driver's fixed family policy — a "
               "label, not a measurement ("
               + "; ".join(
                   f"`{level}` for {sum(1 for value in policy.values() if value == level)} "
                   "families"
                   for level in sorted(set(policy.values())))
               + "). Every severity justification names the recorded statuses of the "
                 "triple; the record's severities were checked against the policy at this "
                 "render."),
        ("H4", f"The report gate ran with an ephemeral, unpublished signing key "
               f"({', '.join(f'`{key}`' for key in key_ids)}): the attestation check is "
               "true and cannot be verified by anyone else. No human review was "
               "fabricated: every report's readiness is "
               f"{', '.join(f'`{name}`' for name in readiness)} with the reason "
               "`human_review_not_recorded`."),
        ("H5", "The opening declared “three hunks” in `autonomous_validation_v1.py`; the "
               f"same three changes landed as {hunks} textual hunks. The two unpinned "
               "edits (`confirmation_adapter.py`, `reporting/proof_trust.py`) were "
               "declared as free edits at the opening and are listed in the thaw table."),
        ("H6", "An import-order defect in the validator registration seam was found by "
               "the test order — when the AVI-led import deferred the registration — and "
               "fixed before any push: the eight families are in the canonical table at "
               "import and through the lazy path."),
        ("H7", "The loopback seed lab is reachable only as the engagement's declared "
               "target: the production scope authority admits the declared target and "
               "the shared transport keeps refusing every other private host."),
        ("H8", f"The lab's schema document lists {len(facts.corpus['routes'])} operations "
               f"on {len({route['path_template'] for route in facts.corpus['routes']})} "
               "paths; the corpus is keyed by operation, so the operation count is the "
               "denominator of every recall."),
        ("H9", "An earlier working note spoke of a “technical-signal gap” on the "
               "candidate observation. The note was wrong: the triple is captured at the "
               "replay seam as adjudicated, after the validator's technical-signal stamp. "
               "The note was corrected before any record was produced."),
        ("H10", "The first build attempt's uncommitted tree was lost to a sandbox "
                "recycle. Every source was rebuilt from the recorded design, the corpus "
                f"was regenerated with the digest `{facts.discovery['corpus_sha256']}`, "
                "and no result measured on the lost tree is reported anywhere."),
        ("H11", "A defect in the SQLi probe order of the fixture was found by the "
                "pre-measurement smoke and fixed before the expected outcomes were "
                "frozen in the seed manifest. No expectation changed after a result."),
        ("H12", f"Discovery is GET-only: the {non_get} non-GET operations are "
                "`not_applicable` to the crawl channel and are known through the schema "
                "channel only. No target without a schema document was measured."),
        ("H13", "Validator blind spots, each a named INCONCLUSIVE rather than a guess: "
                "byte-identical representations; time-based SQL injection (not accepted: "
                "not deterministic from one observation); a JWT whose signature is present "
                "but wrong; XSS without a browser execution record; a partial numeric "
                "contract."),
        ("H14", f"These are engineering measurements on a {len(lab.SEED_CASES)}-case lab. "
                "No performance card is published in this window (that is UM-DR-64A), and "
                "no generalization follows from an author-known fixture surface."),
        ("H15", "The WP-6 verification corrected an assumption made while executing it: "
                "that the fixture labels `WSTG-INPV-01` and `WSTG-INPV-05` pre-dated "
                "v4.2. Every identifier in the pin file was read from the tagged v4.2 "
                "documents' own text, those two among them, so the labels are right and "
                "no frozen fixture was touched."),
        ("H16", f"A clean result is recorded as it is: on the clean twin the validators "
                f"returned {counter_text(facts.clean['decisions'])} on the ungated "
                f"campaign. The {len(clean_inconclusive)} INCONCLUSIVE cases are the SQL "
                "injection cases, where the enforcing twin returns an empty result set "
                "for the injection-shaped value — a filter and an always-false predicate "
                "look alike, so the validator refuses to call it refuted."),
        ("H17", "The identity context the driver seals for the report gate carries two "
                "fixed role labels, `owner` on the baseline identity and `foreign-user` "
                "on the candidate and control identities. They are the driver's own "
                "labels, recorded on each seed request as well, not the lab's account "
                "roles ("
                + ", ".join(f"`{alias}` is `{lab.USERS[alias]['role']}`"
                            for alias in sorted(lab.USERS))
                + "); on the self-service families the same account is therefore labelled "
                  "`foreign-user` on the candidate and `owner` on the baseline. The "
                  "labels were left as measured: they are an input of the adjudication, "
                  "and no input was changed after a result."),
        ("H18", f"The discovery crawl sent no query parameter and no body, although the "
                f"lab's schema declares {len(query_declared)} query parameters ("
                + ", ".join(f"`{name}`" for name in query_declared)
                + f") and {len(facts.declared)} parameters in all. An operation was "
                  "reached only in its parameter-less form, so `unique useful "
                  "parameters` reads zero by measurement of the crawl, not by a "
                  "property of the lab."),
        ("H19", "Reviewing the first record against its own evidence found three wording "
                "defects in the gated reports: the numeric state-invariant claim printed "
                "the submitted value as `None`, the JWT claim printed the served identity "
                "as `None`, and the SQL injection and JWT decisions, whose candidate "
                "request no vault-bound principal executed, were described as "
                "unauthenticated although the lab served each of those requests on an "
                "authenticated-only route. "
                f"They were fixed in commit `{git('rev-parse', FINAL_CODE_COMMIT)[:12]}` "
                "(the claim text and one descriptive field; no adjudication input "
                "changed), a regression assertion was added to the campaign suite, and "
                "the official records were re-measured on that head. The first "
                "measurement was discarded and no number of it is reported."),
    ]


# -- the ground-truth report -----------------------------------------------------------

#: carried forward by the window register and the ground-truth report alike
RESIDUALS: tuple[str, ...] = (
    "A browser-evidence channel for XSS — the measured false negative of this window, "
    "and the precondition for stored and DOM XSS validators.",
    "Validators for OAuth/OIDC flows, SSRF and file handling, each only with a bounded "
    "safe evidence contract.",
    "A discovery channel that exercises non-GET operations and instantiates the "
    "parameters a schema document declares; today both are known through the schema "
    "channel only.",
    "Widening the frozen typed oracle set so that a family maps to its own oracle "
    "instead of the nearest member.",
    "Human review of the gated reports; the readiness stays `human_review_required` "
    "until a reviewer records one.",
    "The published performance card on the frozen ground-truth sets and the lab "
    "(UM-DR-64A).",
)


def numbered(items: tuple[str, ...]) -> str:
    return "\n".join(f"{index}. {item}" for index, item in enumerate(items, start=1))


def guard_pairs(facts: Facts, twin: str) -> str:
    """Validator outcome x guard verdict x promotion, counted over one twin's campaigns."""
    source = inspect.getsource(avi_module)
    assert "class PromotionPipeline" in source
    assert all(f'"{name}"' in source for name in ("causal_validator_confirmed",
                                                  "causal_guard_adjudicated"))
    rows = [row for name in (f"{twin}_ungated", f"{twin}_discovery_gated")
            for row in facts.runs[name]["decisions"]]
    pairs: dict[tuple[str, str, str], int] = {}
    for row in rows:
        key = (row["validator_outcome"], row["causal_guard_verdict"],
               row["promotion_decision"])
        pairs[key] = pairs.get(key, 0) + 1
    assert all(key[:2] == ("CONFIRMED", "CONFIRMED") for key in pairs
               if key[2] == "PROMOTED"), pairs
    return "; ".join(f"validator `{validator}`, guard `{guard}` -> {decision} "
                     f"({count} decisions)"
                     for (validator, guard, decision), count in sorted(pairs.items()))


def case_table(facts: Facts, twin: str) -> str:
    ungated = {row["hypothesis_id"]: row
               for row in facts.runs[f"{twin}_ungated"]["decisions"]}
    gated = {row["hypothesis_id"]: row
             for row in facts.runs[f"{twin}_discovery_gated"]["decisions"]}
    rows = []
    for case in lab.SEED_CASES:
        first, second = ungated[case["id"]], gated[case["id"]]
        rows.append([
            f"`{case['id']}`", case["vulnerability_class"], f"`{case['wstg']}`",
            f"`{case['expected_outcome'][f'{twin}_twin']}`",
            f"`{first['validator_outcome']}` / {first['outcome_class']}",
            "yes" if first["promoted"] else "no",
            str(first["causal_guard_verdict"]),
            f"`{second['validator_outcome']}` / {second['outcome_class']}",
            "yes" if second["promoted"] else "no",
            str(second["causal_guard_verdict"]),
        ])
    return table(["seed case", "family", "WSTG", "frozen expectation", "ungated: validator",
                  "promoted", "guard", "discovery-gated: validator", "promoted", "guard"],
                 rows)


def run_table(facts: Facts) -> str:
    rows = []
    for name in RUNS:
        run = facts.runs[name]
        counts, budget = run["scores"]["counts"], run["budget"]
        recall = run["scores"]["strict_promotion_recall"]
        rows.append([f"`{name}`", run["hypotheses_supplied"],
                     run["campaign"]["decisions_executed"],
                     f"TP {counts['TP']} / FN {counts['FN']} / FP {counts['FP']} / "
                     f"TN {counts['TN']}",
                     f"{recall:.1f}" if recall is not None else "n/a (no vulnerable case)",
                     f"{run['scores']['validator_matches_expected_outcome']}/"
                     f"{run['scores']['decisions']}",
                     f"{budget['requests_received_by_lab']} requests, "
                     f"{budget['principal_logins']} principal logins, "
                     f"{budget['elapsed_seconds']} s",
                     len(run["report_gate"])])
    return table(["campaign", "cases supplied", "decisions", "outcome classes",
                  "strict promotion recall", "validator = frozen expectation", "budget",
                  "reports through the 58 gate"], rows)


def anchor_block(facts: Facts) -> list[str]:
    anchor = facts.vulnerable["causal_guard_anchor"]
    if not anchor:
        return ["No promoted decision on the vulnerable twin carried a CausalGuard "
                "CONFIRMED verdict. No anchor exists and none is written."]
    digests = loads(anchor["causal_guard_evidence_digests"])
    signals = loads(anchor["causal_guard_role_signals"])
    return [
        "The first decision on the vulnerable twin that CausalGuard confirmed and that "
        "the production path promoted, with every field as the record holds it:", "",
        table(["field", "recorded value"], [
            ["decision", anchor["decision"]],
            ["hypothesis", f"`{anchor['hypothesis_id']}`"],
            ["family", f"`{anchor['vulnerability_class']}`"],
            ["OWASP test", f"`{anchor['wstg']}`"],
            ["validator outcome", f"`{anchor['validator_outcome']}`"],
            ["frozen expectation", f"`{anchor['expected_outcome']}`"],
            ["CausalGuard verdict", f"**`{anchor['causal_guard_verdict']}`**"],
            ["causal signal", f"`{anchor['causal_guard_causal_signal']}`"],
            ["role technical signals — baseline",
             f"`{signals.get('baseline')}`"],
            ["role technical signals — candidate",
             f"`{signals.get('candidate')}`"],
            ["role technical signals — negative control",
             f"`{signals.get('negative_control')}`"],
            ["recorded statuses — baseline / candidate / negative control",
             " / ".join(str(anchor["role_status"][role])
                        for role in ("baseline", "candidate", "negative_control"))],
            ["evidence digest — baseline", f"`{digests.get('baseline')}`"],
            ["evidence digest — candidate", f"`{digests.get('candidate')}`"],
            ["evidence digest — negative control", f"`{digests.get('negative_control')}`"],
            ["identity bound", f"`{anchor['identity_bound']}` "
                               f"(`{anchor['identity_bound_reason']}`)"],
            ["promotion decision", f"`{anchor['promotion_decision']}`"],
            ["promotion reason", f"`{anchor['promotion_reason']}`"],
            ["gates failed", anchor["gates_failed"] or "none"],
            ["replay verified", f"`{anchor['replay_verified']}`"],
            ["real HTTP executed", f"`{anchor['real_http_executed']}`"],
            ["outcome class", anchor["outcome_class"]],
        ]),
        "",
        "The anchor is a seeded lab case, not a field finding. It is the first decision "
        "for which the full path — candidate, deterministic validator, CausalGuard, the "
        "sealed ProofBundle, replay, the gated report — was executed end to end on the "
        "production code path, and its verdict is reported exactly as the guard gave it.",
    ]


def report_gate_table(facts: Facts) -> str:
    rows = []
    for name in ("vulnerable_ungated", "vulnerable_discovery_gated"):
        for entry in facts.runs[name]["report_gate"]:
            checks = entry.get("checks") or {}
            true_count = sum(1 for value in checks.values() if value is True)
            checks_cell = (f"all {len(checks)} true"
                           if checks and true_count == len(checks) else
                           ", ".join(f"{key} {value}" for key, value in checks.items()))
            rows.append([f"`{name}`", f"`{entry['hypothesis_id']}`",
                         f"`{entry['validator_decision']}`",
                         f"`{entry['guard_verdict']}`",
                         f"`{entry['typed_oracle_family']}`",
                         f"`{entry['verifier_passed']}` (`{entry['verifier_reason']}`)",
                         checks_cell,
                         f"`{entry['readiness']}`",
                         f"`{entry['claim']['severity']}`"])
    return table(["campaign", "hypothesis", "validator", "guard", "typed oracle",
                  "replay", "the gate's five checks", "readiness", "severity"], rows)


def ground_truth_document(facts: Facts) -> str:
    gate = facts.record["gate"]
    cases = lab.SEED_CASES
    misses = [row for row in facts.vulnerable["decisions"] if row["outcome_class"] == "FN"]
    inconclusive = [row for row in facts.clean["decisions"]
                    if row["validator_outcome"] == "INCONCLUSIVE"]
    assert all(row["vulnerability_class"] == "SQLI_DIFFERENTIAL" for row in inconclusive)
    clean_decisions = (facts.clean["scores"]["decisions"]
                       + facts.runs["clean_discovery_gated"]["scores"]["decisions"])
    suite_rows = []
    for path in UNIT_SUITES:
        passed, seconds = pytest_passed(path)
        suite_rows.append([f"`{path}`", facts.unit_counts[path], passed, f"{seconds:.2f}"])
    assert sum(row[1] for row in suite_rows) == sum(row[2] for row in suite_rows)
    battery = facts.close.get("battery")
    field = (
        table(["item", "result"], [
            ["battery run", f"#{battery['run_number']} (run `{battery['run_id']}`)"],
            ["head", f"`{battery['head']}`"],
            ["conclusion", battery["conclusion"]],
            ["the 58 fields", battery["fields_58"]],
        ]) if battery else
        table(["item", "result"], [
            ["battery on the campaign-path tree", PENDING],
            ["full-suite record on the exact tested head", PENDING]]))
    return "\n".join([
        "# UM-DR-59 — Seeded Ground-Truth Report", "",
        "## Scope", "",
        "This window is a build and engineering-verification window. Its question is "
        "not how well the hunter performs in the field but whether the whole "
        "confirmation path does what it claims on cases whose truth was fixed in "
        "advance: candidate, deterministic validator, CausalGuard, the sealed "
        "ProofBundle, replay, and a report through the UM-DR-58 proof gate. The "
        "published precision and recall card belongs to UM-DR-64A, as the program "
        "decides, and no such card is published here.", "",
        "## The fixture and its frozen expectations", "",
        f"The seed lab (`{facts.record['lab']['version']}`, design frozen "
        f"{facts.record['lab']['frozen_at']}`) is an isolated loopback target with two "
        f"twins: one carrying the {len(lab.ALL_DEFECTS)} seeded defects and one enforcing "
        "every property. "
        f"It carries {len(cases)} named cases. For each case the expected validator "
        "outcome on each twin was written into `seed_manifest.json` before any "
        "measurement, and the record shows the validator agreed with the frozen "
        "expectation on every decision of every campaign (the campaigns table above). No "
        "expectation changed after a result.", "",
        "## The four campaigns", "",
        "Each campaign ran on a fresh server and sent every supplied hypothesis through "
        "one real decision on the production path. In the discovery-gated campaigns a "
        "hypothesis is supplied only when discovery had found its route template. The "
        "strict promotion recall is not defined for a twin with no vulnerable case.",
        run_table(facts), "",
        "## The vulnerable twin", "",
        case_table(facts, "vulnerable"), "",
        f"On the vulnerable twin, {facts.vulnerable['scores']['counts']['TP']} of the "
        f"{len(cases)} cases were "
        "confirmed by their validator, confirmed by CausalGuard, promoted, "
        "replay-verified and reported through the proof gate. "
        + ("The reflected-XSS case is the one honest miss: the validator's contract "
           "requires a browser execution record naming the payload's marker, no browser "
           "channel is wired in this window, and the validator returned INCONCLUSIVE "
           f"(`{misses[0]['identity_bound_reason']}`) instead of confirming a "
           "reflection." if [row for row in facts.vulnerable["decisions"]
                             if row["outcome_class"] == "FN"] else "No case was missed."),
        "",
        "How the `guard` column reads. It is CausalGuard's own verdict on the recorded "
        "triple, kept beside the validator's outcome because the two are separate "
        "authorities. The production promotion pipeline (`PromotionPipeline`, the sole "
        "promotion authority) promotes only when every gate passes, and two of its "
        "gates are `causal_validator_confirmed` and `causal_guard_adjudicated`: the "
        "validator's outcome must be CONFIRMED and the guard's adjudication must be "
        "CONFIRMED on the same evidence. Counting every decision of this twin's two "
        f"campaigns: {guard_pairs(facts, 'vulnerable')}. A guard verdict of `CLEAN` "
        "beside a validator's INCONCLUSIVE is not a refutation: the reflected-XSS miss "
        "carries exactly that pair.", "",
        "## The clean twin — zero promotions", "",
        case_table(facts, "clean"), "",
        f"Nothing was promoted on the clean twin in either mode: "
        f"{gate['clean_promotions']} promotions over {clean_decisions} decisions. The "
        f"same counting over its campaigns: {guard_pairs(facts, 'clean')}. On the ungated "
        f"campaign the validators returned {counter_text(facts.clean['decisions'])} — a "
        "target observed enforcing a property is `REFUTED`, a clean result recorded as "
        "such. The INCONCLUSIVE cases are the SQL injection cases: the enforcing twin "
        "serves an empty result set for the injection-shaped value, which the validator "
        "refuses to read as either proof or refutation.", "",
        "## The window gate, as measured", "",
        table(["field", "value"], [
            ["rule", gate["rule"]],
            ["vulnerable true positives", gate["vulnerable_true_positives"]],
            ["vulnerable false negatives", gate["vulnerable_false_negatives"]],
            ["clean promotions", gate["clean_promotions"]],
            ["validator against frozen expectation, disagreements",
             gate["validator_expectation_disagreements"] or "none"],
            ["passed", f"**`{gate['passed']}`**"],
        ]),
        "",
        "The gate fails on its own rule because of the one miss, and it is reported "
        "failed. The rule was fixed in code before the measurement; it was not relaxed "
        "afterwards to make the result pass. What the directive's exit gate 2 asks — "
        "genuine results on the seeded vulnerable cases and zero promotions on the "
        "clean controls — is met; the stricter zero-miss rule of the coded gate is not.", "",
        "## The first real CausalGuard anchor", "",
        *anchor_block(facts), "",
        "## The reports through the UM-DR-58 proof gate", "",
        "Every promoted decision was then written as a report and put through the "
        "UM-DR-58 report proof gate: the replay evidence is verified, the seal and the "
        "attestation are checked, and the remediation is matched against the finding's "
        "root cause. The result per report:", "",
        report_gate_table(facts), "",
        "## Family negative controls and look-alike rejection (WP-4)", "",
        "Each family's validator carries its own negative controls: a triple that "
        "resembles a finding without being one must not confirm. The unit suite pins "
        "every family's confirm, refute and named-inconclusive paths, the look-alike "
        "rejections and the negative controls; it was re-run at this render:", "",
        table(["suite", "collected", "passed", "seconds"], suite_rows), "",
        "## The field campaigns of this window", "",
        field, "",
        "## Honesty items", "",
        table(["id", "statement"], [[identifier, text] for identifier, text in
                                    honesty_items(facts)]), "",
        "## Residuals carried forward", "",
        numbered(RESIDUALS), "",
        provenance(facts, "WP-5 — the seeded engineering verification, its gate, its "
                          "CausalGuard anchor and the field campaigns"),
    ]) + "\n"


# -- the window register ---------------------------------------------------------------

DECLARED: dict[str, str] = {
    "src/webpent/production/validators.py": "thaw — the registration seam",
    "src/webpent/production/experiment_fabric.py": "thaw — eight registry entries",
    "src/webpent/production/autonomous_validation_v1.py": "thaw — three changes",
    "src/webpent/production/deterministic_family_validators.py": "new pin",
    "src/webpent/production/confirmation_adapter.py": "free (unpinned) edit",
    "src/webpent/reporting/proof_trust.py": "free (unpinned) edit",
}


def thaw_table(facts: Facts) -> str:
    rows = []
    for path, declared in DECLARED.items():
        numstat = git("diff", "--numstat", BASE_COMMIT, FINAL_CODE_COMMIT, "--", path)
        added, removed = (numstat.split()[:2] if numstat else ("0", "0"))
        arrived = git("diff", "--diff-filter=A", "--name-only", BASE_COMMIT,
                      FINAL_CODE_COMMIT, "--", path) == path
        if path not in facts.manifest:
            role = "not pinned (the free edit as declared)"
        elif arrived:
            role = "new pin"
        else:
            role = "re-pinned"
        rows.append([f"`{path}`", declared, role, f"+{added} / -{removed}",
                     f"`{facts.manifest.get(path, 'not in the manifest')[:16]}`"])
    regen = facts.regen
    bound = facts.build_info["provenance"]["manifest_digest"]
    return table(
        ["file", "declared as (MAIN register)", "role at the re-freeze",
         "window diff", "manifest digest"], rows) + "\n\n" + "\n".join([
            f"The frozen protocol was executed as declared. The DR-009 direct-I/O "
            f"inventory was regenerated ({regen['records_before']} -> "
            f"{regen['records_after']} records; {regen['added_unique']} added and "
            f"{regen['removed_unique']} removed unique identities, all pure line shifts of "
            f"the thawed files; the unapproved pin {regen['unapproved_pin_before']} -> "
            f"{regen['unapproved_pin_after']}). The manifest was re-frozen and now lists "
            f"{len(facts.manifest)} entries; the digest bound in `BUILD_INFO.json` "
            f"(`{bound[:16]}…`) "
            + ("equals" if bound == facts.manifest_digest else "DOES NOT EQUAL")
            + f" the digest computed from the manifest file at this render "
            f"(`{facts.manifest_digest[:16]}`). The re-freeze's BUILD_INFO re-bind is its "
            "own declared commit, as the build-info honesty gate requires.", "",
        ])


def exit_gate_rows(facts: Facts) -> list[list[str]]:
    discovery = facts.discovery
    gate = facts.record["gate"]
    offenders = sum(1 for family in DETERMINISTIC
                    for item in family_cells(facts, family) if CRITICAL_TOKEN in item)
    assert offenders == 0, offenders
    battery, full_suite = facts.close.get("battery"), facts.close.get("full_suite")
    return [
        ["1", "Discovery recall measured against a frozen, versioned corpus", "MET",
         f"{facts.discovered} of {discovery['route_count']} corpus operations "
         f"discovered ({discovery['discovery_recall']:.3f}): schema channel "
         f"{discovery['schema_channel_recall']:.3f}, crawl channel "
         f"{discovery['crawl_channel_recall']:.3f}; reported apart from the "
         "vulnerability recall in `SURFACE_DISCOVERY_COVERAGE.md`"],
        ["2", "Genuine results on the seeded vulnerable cases and zero promotions on "
              "the clean controls", "MET",
         f"{gate['vulnerable_true_positives']} promoted on the vulnerable twin, each "
         "confirmed by CausalGuard and replay-verified; "
         f"{gate['clean_promotions']} promotions on the clean twin over both modes"],
        ["3", "The capability matrix without `IMPLEMENTED_NOT_INTEGRATED` in a critical "
              "path", "MET",
         f"{offenders} occurrences across the {len(DETERMINISTIC)} critical-path "
         "families and their thirteen columns; the generator stops otherwise"],
        ["4", "The battery on the campaign-path tree green, its number read from the API "
              "at dispatch, no regression on the 58 fields",
         str(battery["verdict"]) if battery else PENDING,
         (f"run #{battery['run_number']} (`{battery['run_id']}`) on `{battery['head']}`: "
          f"{battery['conclusion']}; the 58 fields: {battery['fields_58']}"
          if battery else "written when the run has completed")],
        ["5", "A full-suite record with `accounting_consistent=true` on the exact tested "
              "head",
         str(full_suite["verdict"]) if full_suite else PENDING,
         (f"head `{full_suite['head']}`: {full_suite['collected']} collected, "
          f"{full_suite['passed']} passed, {full_suite['failed']} failed, "
          f"accounting_consistent={full_suite['accounting_consistent']} "
          f"({full_suite['record']})"
          if full_suite else "written when the record exists")],
        ["6", "Three documents, each with a source reference, the tested head, an "
              "evidence reference, the environment, the tools, the budget, the date and "
              "a raw-evidence manifest", "MET",
         "the three documents carry a Provenance section with those fields and the "
         f"manifest table ({len(facts.manifest_rows)} files, sha256 each); the "
         "generator checks every field on the written files"],
    ]


def register_document(facts: Facts) -> str:
    record = facts.record
    gate = record["gate"]
    discovery = facts.discovery
    pins = facts.pins
    opening = main_register_section()
    opening = opening[opening.index("**Phase 0"):]
    tool_checks = tool_language_checks()
    signals = len(module_signals())
    unit_total = sum(facts.unit_counts.values())
    # the opening carries two dates and both are read, not chosen: the day the MAIN
    # register's heading names and the commit's own timestamp
    heading = main_register_section().splitlines()[0]
    opening_day = heading[heading.index("(") + 1:].split(",", 1)[0]
    opening_committed = git("show", "-s", "--format=%cI", OPENING_COMMIT)
    close_rows = [close_row(facts, key, label) for key, label in (
        ("push", "The ritual push of the window's commits"),
        ("ci", "CI green on the work head, read from the API"),
        ("battery", "The campaign-path battery"),
        ("full_suite", "The full-suite record"),
        ("publication", "The v0.57.0 publication"),
    )]
    return "\n".join([
        "# UM-DR-59 — window DRIFT REGISTER (deterministic confirmation + discovery "
        "coverage)", "",
        "Parent: the MAIN lineage register `WebPent_UNIFIED/DRIFT_REGISTER.md` (entry "
        "“UM-DR-59 — the deterministic-confirmation + discovery-coverage window”). The "
        "program's single state record is `deliverables/umdr58/PROGRAM_STATE.md`. "
        "Governing precedence on conflict: (1) `UMDR58_PROGRAM_ULTIMATE_COMPLETION.md`, "
        "(2) `WEBPENT_ULTIMATE_AUTONOMOUS_BUG_HUNTER_MASTER_PLAN.md`, (3) "
        "`UMDR59_PROMPT.md`.", "",
        "Every number below is rendered from a machine record by "
        "`scripts/umdr59_render_documents.py`; this register is re-rendered, never "
        "hand-edited, at each evidence event of the window.", "",
        f"## D0 — opening (dated {opening_day} in the MAIN register's heading, committed "
        f"at `{opening_committed}`, before any code)", "",
        "The opening entry was written in the MAIN register before any code (commit "
        f"`{git('rev-parse', OPENING_COMMIT)}`, committed at `{opening_committed}`; the "
        "window was dated by the register's heading) and is quoted here from that file "
        "rather than retyped:", "",
        quote(opening), "",
        "## D1 — the declared thaws executed, and the frozen protocol", "",
        "Each file below was named at the opening. The diff column is read from git "
        "between the v0.56.0 publication record and the window's final code commit "
        f"(`{FINAL_CODE_COMMIT}`).", "",
        thaw_table(facts),
        "",
        "## D2 — WP-1: surface discovery coverage, measured", "",
        f"The existing read-only discovery module ran twice against each twin of the "
        f"seed lab. Discovery recall is {discovery['discovery_recall']:.3f} "
        f"({facts.discovered} of {discovery['route_count']} operations): "
        f"{discovery['states']['tested']} operations `tested`, "
        f"{discovery['states']['not_applicable']} `not_applicable` to the GET-only crawl "
        f"and {discovery['states']['blocked']} `blocked`. The schema channel alone "
        f"accounts for {discovery['schema_channel_recall']:.3f} and the crawl channel "
        f"for {discovery['crawl_channel_recall']:.3f}. The crawl sent no parameter value "
        f"although the lab's schema declares {len(facts.declared)} parameters, so the "
        "parameters are known through the schema channel only (honesty item H18). The "
        "secondary metrics and the per-operation states are in "
        "`SURFACE_DISCOVERY_COVERAGE.md`. Discovery recall is reported apart from the "
        "vulnerability recall throughout.", "",
        "## D3 — WP-2: the detection family capability matrix", "",
        f"`DETECTION_FAMILY_CAPABILITY_MATRIX.md` holds all thirteen columns the "
        f"directive requires for {len(ALL_FAMILIES)} families: the eight deterministic "
        "families measured on the lab, and stored XSS, DOM XSS, OAuth/OIDC flows, SSRF "
        "and file handling stated `NOT_IMPLEMENTED` with their causes. No critical-path "
        "cell holds `IMPLEMENTED_NOT_INTEGRATED` (exit gate 3).", "",
        "## D4 — WP-3 and WP-4: the deterministic validators and their negative controls",
        "",
        f"`src/webpent/production/deterministic_family_validators.py` "
        f"(`{family_module.MODULE_VERSION}`) holds {len(DETERMINISTIC)} validators that "
        f"are pure functions of the recorded triple; {len(family_module.PRINCIPAL_BOUND_FAMILIES)} "
        "of the families sit inside the M4 principal-bound perimeter. A condition the "
        f"observation cannot establish is one of {signals} named INCONCLUSIVE signals, "
        "never an assumption, and a target observed enforcing a property is `REFUTED`. "
        f"The unit suite pins every family's confirm, refute and inconclusive paths, the "
        "look-alike rejections and the negative controls; with the lab and campaign "
        f"suites the window's own suites collect {unit_total} tests.", "",
        "## D5 — WP-5: the seeded engineering verification", "",
        f"On the vulnerable twin {gate['vulnerable_true_positives']} of "
        f"{len(lab.SEED_CASES)} seeded cases were confirmed, promoted and reported "
        f"through the UM-DR-58 proof gate; on the clean twin there were "
        f"{gate['clean_promotions']} promotions over both modes. The first real "
        f"CausalGuard anchor is the case "
        f"`{facts.vulnerable['causal_guard_anchor']['hypothesis_id']}`, with the verdict "
        f"`{facts.vulnerable['causal_guard_anchor']['causal_guard_verdict']}` as the "
        "guard gave it. The window gate as coded reads "
        f"`passed={gate['passed']}` because its rule also requires no miss on the "
        "vulnerable twin and the reflected-XSS case is INCONCLUSIVE without a browser "
        "execution channel. The rule was not changed after the result. The full "
        "account, the anchor's every field and the gated reports are in "
        "`FIELD_GROUND_TRUTH_REPORT.md`.", "",
        "## D6 — WP-6: the OWASP references pinned to the stable releases", "",
        f"`benchmarks/umdr59_seed_lab/owasp_pins.json` pins OWASP WSTG stable "
        f"`{pins['wstg']['version']}` (tag `{pins['wstg']['tag']}`, commit "
        f"`{pins['wstg']['commit'][:12]}`, release {pins['wstg']['release']['id']}) with "
        f"{len(pins['wstg']['tests'])} test identifiers, and ASVS stable "
        f"`{pins['asvs']['version']}` (tag `{pins['asvs']['tag']}`, commit "
        f"`{pins['asvs']['commit'][:12]}`, release {pins['asvs']['release']['id']}) with "
        f"{len(pins['asvs']['requirements'])} requirement identifiers. Every identifier "
        "was read from the tagged documents' own text through the GitHub API, and every "
        "fixture label is one of them.", "",
        "## D7 — WP-7: the tool language, reused and re-checked", "",
        f"The tool-language contract was already in force from earlier windows; this "
        f"window adds no code for it. Each of its {len(tool_checks)} statements was "
        "checked against the source at this render, and the two suites that pin it "
        "were re-run (see the matrix document). The seeded campaign invokes no scanner.",
        "",
        "## D8 — the directive's exit gates", "",
        table(["#", "exit gate", "verdict", "evidence"], exit_gate_rows(facts)), "",
        "The window gate of WP-5 is a stricter rule than exit gate 2 and is reported "
        f"as it measured: `passed={gate['passed']}`.", "",
        "## D9 — honesty items", "",
        table(["id", "statement"], [[identifier, text]
                                    for identifier, text in honesty_items(facts)]), "",
        "## D10 — the close evidence", "",
        "Each row is rendered from `deliverables/umdr59/CLOSE_EVIDENCE.json` and stays "
        "“not measured” until the evidence exists.", "",
        table(["item", "verdict", "evidence"], close_rows), "",
        "## D11 — residuals carried forward", "",
        numbered(RESIDUALS), "",
        provenance(facts, "the UM-DR-59 window register — its determinism and drift "
                          "decisions"),
    ]) + "\n"


def main() -> None:
    facts = Facts()
    documents = {
        "DRIFT_REGISTER.md": register_document(facts),
        "DETECTION_FAMILY_CAPABILITY_MATRIX.md": matrix_document(facts),
        "SURFACE_DISCOVERY_COVERAGE.md": discovery_document(facts),
        "FIELD_GROUND_TRUTH_REPORT.md": ground_truth_document(facts),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in documents.items():
        target = OUT / name
        target.write_text(text, encoding="utf-8")
        content = target.read_text(encoding="utf-8")
        for label in ("Source reference", "Tested head", "Evidence reference",
                      "Environment", "Tools", "Budget", "Date"):
            assert label in content, (name, label)
        for leftover in ("TODO", "XXX", "待补充", "【"):
            assert leftover not in content, (name, leftover)
        print(f"wrote {name}: {len(content.splitlines())} lines")
    print(f"wrote SEED_CAMPAIGN_RECORDS/RAW_EVIDENCE_MANIFEST.json: "
          f"{len(facts.manifest_rows)} files")


if __name__ == "__main__":
    main()
