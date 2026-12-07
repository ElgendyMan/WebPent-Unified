#!/usr/bin/env python3
"""UM-DR-59 WP-1 — surface discovery coverage and recall against the frozen corpus.

The existing read-only discovery module (``discover_http_surface``: GET only,
schema channel through the OpenAPI document) runs twice against one fresh seed
twin — once anonymous, once with a signed-in fixture principal — while the
lab's own handler records every request that reaches it (method, path, query
names, status and the served auth state only: never a header or a body).

Every corpus route then gets one measured state, and every number is counted
from the request log and the discovery result; nothing is estimated. Discovery
recall (what the scan learned about the surface) is reported apart from the
vulnerability recall of the seeded campaign.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from benchmarks.umdr59_seed_lab.umdr59_seed_target import login_token  # noqa: E402
from webpent.production.hypothesis_identity import canonical_target_key  # noqa: E402
from webpent.shared.engagement_scope import (  # noqa: E402
    clear_engagement_target_hosts,
    set_engagement_target_hosts,
)
from webpent.shared.http_discovery import discover_http_surface  # noqa: E402

CORPUS = REPO / "benchmarks" / "umdr59_seed_lab" / "known_surface_corpus.json"
STATES = ("tested", "blocked", "discovered", "not_applicable", "unknown", "not_discovered")


def _matches(template: str, path: str) -> bool:
    """A concrete path instantiates a corpus template (``{param}`` matches one segment)."""
    left = [segment for segment in template.strip("/").split("/") if segment]
    right = [segment for segment in path.strip("/").split("/") if segment]
    return len(left) == len(right) and all(
        segment.startswith("{") or segment == other
        for segment, other in zip(left, right, strict=True))


def _template_for(path: str, templates: list[str]) -> str:
    for template in templates:
        if _matches(template, path):
            return template
    return path or "/"


def _count(value: Any) -> int:
    return value if isinstance(value, int) else len(value or [])


def discover(server: Any, base: str) -> tuple[frozenset[str], dict[str, Any]]:
    """Measure discovery on one running seed twin; returns (templates, report)."""
    # the lab is THIS engagement's declared target: the SSRF transport admits the
    # declared target even on loopback (the production scope authority), nothing else
    scope = set_engagement_target_hosts(base)
    raw_corpus = CORPUS.read_bytes()
    corpus = json.loads(raw_corpus)["routes"]
    templates = [route["path_template"] for route in corpus]
    log: list[dict[str, Any]] = []
    original = server.app.handle

    def logged(method: str, path: str, query: dict[str, list[str]], headers: dict[str, str],
               raw_body: bytes) -> tuple[int, dict[str, str], str]:
        status, response_headers, body = original(method, path, query, headers, raw_body)
        log.append({"method": str(method).upper(), "path": urlsplit(path).path or "/",
                    "params": sorted(query), "status": int(status),
                    "auth_state": response_headers.get("X-Auth-State")})
        return status, response_headers, body

    server.app.handle = logged
    passes: dict[str, dict[str, Any]] = {}
    for name, headers in (
            ("anonymous", None),
            ("authenticated", {"Authorization": f"Bearer {login_token('alice')}"})):
        start = len(log)
        result = discover_http_surface(base, extra_headers=headers)
        passes[name] = {"result": result, "requests": log[start:]}

    openapi_routes = passes["anonymous"]["result"].get("openapi_routes") or []
    schema_templates = {(str(route.get("path")), str(route.get("method", "")).upper())
                        for route in openapi_routes if isinstance(route, dict)}
    rows: list[dict[str, Any]] = []
    for route in corpus:
        template, method = route["path_template"], str(route["method"]).upper()
        per_pass = {}
        for name, payload in passes.items():
            hits = [entry for entry in payload["requests"]
                    if entry["method"] == method and _matches(template, entry["path"])]
            per_pass[name] = {"requests": len(hits), "statuses": sorted(
                {entry["status"] for entry in hits})}
        total = sum(entry["requests"] for entry in per_pass.values())
        statuses = sorted({code for entry in per_pass.values() for code in entry["statuses"]})
        schema_known = (template, method) in schema_templates
        if total == 0 and method != "GET":
            state = "not_applicable"  # a GET-only channel cannot exercise this route
        elif total == 0 and "{" in template:
            state = "unknown"  # no concrete instance is known to request
        elif total == 0:
            state = "discovered" if schema_known else "not_discovered"
        elif all(code in (401, 403) for code in statuses):
            state = "blocked"
        else:
            state = "tested"
        rows.append({"key": route["key"], "auth": route["auth"], "state": state,
                     "discovered": schema_known or total > 0, "schema_known": schema_known,
                     "requests": total, "statuses": statuses, "passes": per_pass})

    protected = [row for row in rows if row["auth"] in ("authenticated", "admin")]
    cells: set[tuple[str, str, tuple[str, ...]]] = set()
    keys: set[str] = set()
    depth = 0
    parameters: set[str] = set()
    for entry in log:
        cells.add((_template_for(entry["path"], templates), entry["method"],
                   tuple(entry["params"])))
        query = urlencode([(name, "") for name in entry["params"]])
        keys.add(canonical_target_key(f"{base}{entry['path']}?{query}"))
        depth = max(depth, len([s for s in entry["path"].strip("/").split("/") if s]))
        parameters.update(entry["params"])
    route_count = len(corpus)
    discovered = sum(1 for row in rows if row["discovered"])
    report = {
        "corpus_sha256": f"sha256:{hashlib.sha256(raw_corpus).hexdigest()}",
        "route_count": route_count,
        "states": {state: sum(1 for row in rows if row["state"] == state)
                   for state in STATES},
        "discovery_recall": discovered / route_count,
        "schema_channel_recall": sum(1 for row in rows if row["schema_known"]) / route_count,
        "crawl_channel_recall": sum(1 for row in rows if row["requests"]) / route_count,
        "by_auth": {auth: {
            "routes": sum(1 for row in rows if row["auth"] == auth),
            "discovered": sum(1 for row in rows if row["auth"] == auth
                              and row["discovered"]),
            "tested": sum(1 for row in rows if row["auth"] == auth
                          and row["state"] == "tested")}
            for auth in ("public", "authenticated", "admin")},
        "secondary_metrics": {
            "requests_total": len(log),
            "requests_per_pass": {name: len(payload["requests"])
                                  for name, payload in passes.items()},
            "max_path_depth_fetched": depth,
            "unique_query_parameters": sorted(parameters),
            "authenticated_coverage_of_protected_routes": {
                name: ((sum(1 for row in protected if any(
                    code not in (401, 403)
                    for code in row["passes"][name]["statuses"])) / len(protected))
                    if protected else None)
                for name in passes},
            "duplicate_request_rate": (1 - len(keys) / len(log)) if log else None,
            "coverage_cells": len(cells),
            "requests_per_new_coverage_cell": (len(log) / len(cells)) if cells else None,
        },
        "passes": {name: {
            "pages_fetched": payload["result"].get("pages_fetched"),
            "endpoints": len(payload["result"].get("endpoints") or []),
            "openapi_routes": len(payload["result"].get("openapi_routes") or []),
            "workflow_mode": payload["result"].get("workflow_mode"),
            "errors": _count(payload["result"].get("errors")),
        } for name, payload in passes.items()},
        "routes": rows,
        "request_log": log,
    }
    templates_found = frozenset(
        f"{route['method']} {route['path_template']}"
        for route, row in zip(corpus, rows, strict=True) if row["discovered"])
    clear_engagement_target_hosts(scope)
    return templates_found, report


def main() -> int:
    from benchmarks.umdr59_seed_lab.umdr59_seed_target import (
        ALL_DEFECTS,
        start_seed_server,
        stop_seed_server,
    )
    server, base = start_seed_server(ALL_DEFECTS)
    try:
        templates, report = discover(server, base)
    finally:
        stop_seed_server(server)
    summary = {key: report[key] for key in (
        "route_count", "states", "discovery_recall", "schema_channel_recall",
        "crawl_channel_recall", "by_auth", "secondary_metrics", "passes")}
    print(json.dumps(summary, indent=2, default=str))
    print("templates:", len(templates))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
