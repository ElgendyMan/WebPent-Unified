#!/usr/bin/env python3
"""UM-DR-49 — the REAL-GROUND blind campaign (zero prior knowledge).

Law 1 (zero-prior-knowledge): this script passes ONLY the entrypoint
URL + the operator scope/authorization — no app-specific paths, IDs,
challenge names, or credentials. Everything else the engine DISCOVERS.

Usage:
  uv run --extra dev python scripts/umdr49_real_campaign.py \
      --app juiceshop --url http://127.0.0.1:3000 --run 1
Writes: deliverables/umdr49/run_files/<app>_run<n>.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

os.environ.setdefault("WEBPENT_ENTRYPOINT", "cli")


def _confirmed_by_class(confirmed: list) -> dict:
    """Confirmed findings grouped by vuln_class (the family axis)."""
    out: dict[str, int] = {}
    for f in confirmed:
        key = str(f.get("vuln_class") or "unknown")
        out[key] = out.get(key, 0) + 1
    return out


def _resolve_entrypoint(deployment_url: str, declared: str) -> dict:
    """UM-DR-72 — the structural entry-point rule (zero application
    knowledge): the crawl starts from the DECLARED entry point and records
    what it finds.

    Sources, in order: the operator's declaration in the identity file
    (``operator_declaration`` — the operator's knowledge of where the
    engagement's surfaces actually are), else the battery's own deployment
    configuration — this campaign's ``--url`` (``deployment_config``). A
    relative declaration resolves against the deployment URL. Every case
    where the declaration does not apply is refused BY NAME and the crawl
    starts where the deployment configuration says: a declaration that is
    not a resolvable http(s) URL is ``entrypoint_invalid``; a declaration
    whose origin differs from the deployment target's own origin is
    ``entrypoint_origin_mismatch`` — the crawl and the identity never leave
    the engagement's declared target. The effective URL, its source, the
    deployment URL and the refusal are returned for the record (never
    hidden).
    """
    record: dict = {
        "url": deployment_url,
        "source": "deployment_config",
        "deployment_url": deployment_url,
        "refusal": None,
    }
    if not declared:
        return record
    try:
        resolved = (
            declared if declared.lower().startswith(("http://", "https://"))
            else urljoin(deployment_url, declared))
        parts = urlsplit(resolved)
        base = urlsplit(deployment_url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            record["refusal"] = "entrypoint_invalid"
            return record
        if (parts.scheme, parts.hostname, parts.port) != (
                base.scheme, base.hostname, base.port):
            record["refusal"] = "entrypoint_origin_mismatch"
            return record
    except ValueError:
        record["refusal"] = "entrypoint_invalid"
        return record
    record["url"] = resolved
    record["source"] = "operator_declaration"
    return record


def _declared_entrypoint() -> str:
    """The operator's optional entry-point declaration (UM-DR-72) — the
    dedicated reader returns that string alone, never a credential."""
    try:
        from webpent.shared.identity_provisioning import read_declared_entrypoint
    except ImportError:  # a pre-72 tree: nothing is declared, nothing changes
        return ""
    return read_declared_entrypoint()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--run", type=int, default=1)
    ap.add_argument("--lanes-off", action="store_true")
    ap.add_argument("--llm-on", action="store_true")
    ap.add_argument("--out", default="deliverables/umdr49/run_files")
    args = ap.parse_args()

    if not args.llm_on:
        os.environ["LLM_ENABLED"] = "false"
    if not args.lanes_off:
        os.environ["ENABLE_UMDR48_LANES"] = "true"
    os.environ.setdefault("EMBEDDINGS_OFFLINE", "true")
    os.environ.setdefault("DISABLE_RAG", "true")

    campaign_id = (f"umdr49-{args.app}-run{args.run}-"
                   f"{uuid.uuid4().hex[:6]}")
    started_mono = time.monotonic()
    # UM-DR-72: where the crawl starts — the operator's declaration (the
    # identity file's optional entrypoint, when the channel is configured)
    # else this campaign's own --url (the deployment configuration); every
    # non-applicable case refused by name and recorded.
    entrypoint = _resolve_entrypoint(args.url, _declared_entrypoint())
    target_url = entrypoint["url"]

    from webpent.cli.unified_hunt import run_unified_hunt
    from webpent.shared import candidate_supply
    from webpent.shared.http import outbound_request_count
    # UM-DR-55: the single counting point starts empty — one campaign's
    # supply, measured from this campaign's own traffic.
    candidate_supply.reset()
    # UM-DR-70: the form bridge's own counting point starts empty beside it
    # (counts and named reasons only — never a path, a field or a value).
    try:
        from webpent.agents.validator import form_surface_bridge
    except ImportError:  # a pre-70 tree: nothing to measure, nothing to crash
        form_surface_bridge = None
    if form_surface_bridge is not None:
        form_surface_bridge.reset()
    requests_before = outbound_request_count()
    summary = run_unified_hunt(
        url=target_url, mode="standard",
        authorization="umdr49-owner-approved-local-lab",
        engagement_id=campaign_id,
        auto_approve=True, no_llm=not args.llm_on, progress=False,
        run_graph=True,
        enable_umdr48_lanes=not args.lanes_off,
    )
    # UM-DR-53 §5 C1: the actual outbound request count this campaign
    # cost (the transport-level counter — a deterministic function of
    # the request sequence), the denominator of the field economics
    requests_outbound = outbound_request_count() - requests_before
    # UM-DR-55 E4: the supply snapshot in the same process (L8 — every
    # count is a function of the request sequence and the recorded
    # evidence, never of a clock).
    supply = candidate_supply.snapshot()
    # UM-DR-70: the bridge's snapshot in the same process (the same L8 law).
    form_bridge = (
        form_surface_bridge.snapshot() if form_surface_bridge is not None else None
    )
    tool_verdicts = list(supply.get("tool_verdicts") or [])
    candidates = dict(supply.get("candidates") or {})
    # UM-DR-57 (W1): what the application's own registration function
    # answered (paths, field names, status codes, request counts — never
    # the identity or a session value); None = no acquisition ran.
    identity_acquisition = summary.get("identity_acquisition") or None

    findings = summary.get("findings_detail") or []
    confirmed = [f for f in findings
                 if f.get("confidence_level") == "Tool-Confirmed"]
    # UM-DR-54 E2 (compute isolation, G7): the campaign path's OWN
    # request accounting + phase costs, read from the summary the hunt
    # produced (the transport-level phase meter — requests_used moved
    # out of the dojo-only path into the campaign path, at the source).
    # Request counts are a function of the request sequence (L8); the
    # compute-phase request count is the isolation signal.
    requests_used = summary.get("requests_used")
    phase_costs = summary.get("phase_costs")
    record = {
        "schema": "umdr49-real-campaign/1.5.0",
        "app": args.app,
        # UM-DR-72: the effective entry point the crawl started from, and
        # the record of where it came from (never hidden).
        "target_url": target_url,
        "entrypoint": entrypoint,
        "run": args.run,
        "campaign_id": campaign_id,
        "lanes": "OFF" if args.lanes_off else "ON",
        "llm": "ON" if args.llm_on else "OFF",
        "zero_prior_knowledge": True,
        "measured_at_utc": datetime.now(timezone.utc).isoformat(),
        "elapsed_s": round(time.monotonic() - started_mono, 3),
        "findings_total": len(findings),
        "findings_confirmed": len(confirmed),
        "requests_outbound": requests_outbound,
        "requests_used": requests_used,
        "phase_costs": phase_costs,
        # UM-DR-55 E4: the before/after supply measurement — the ledger's
        # own snapshot (injection points by location and source, the
        # candidates counted with/without a derivable injection point,
        # the real tool invocations) and the tools' verdicts per finding.
        "supply": supply,
        # UM-DR-57: the identity-acquisition record (schema 1.3.0)
        "identity_acquisition": identity_acquisition,
        # UM-DR-70: the form bridge's own measurement (schema 1.4.0)
        "form_surface_bridge": form_bridge,
        "candidates_with_injection_points": candidates.get("with_injection_points", 0),
        "injection_points_recorded": supply.get("injection_points_recorded", 0),
        "tool_invocations": dict(supply.get("tool_invocations") or {}),
        "tool_verdicts": tool_verdicts,
        "field_economics": {
            # UM-DR-53 §5 C1: requests-per-confirmed-finding, per family,
            # from the REAL campaign (the transport-level counter —
            # honest denominators; an unconfirmed campaign records
            # null, never a fabricated ratio)
            "requests_outbound": requests_outbound,
            "confirmed_total": len(confirmed),
            "requests_per_confirmed": (
                round(requests_outbound / len(confirmed), 2)
                if confirmed else None),
            "per_family": [
                {"vuln_class": str(vc), "confirmed": n,
                 "requests_per_confirmed": round(requests_outbound / n, 2)}
                for vc, n in sorted(_confirmed_by_class(confirmed).items())
            ],
        },
        "confirmed_detail": [
            {"vuln_class": f.get("vuln_class"),
             "url": f.get("url"),
             "title": f.get("title"),
             "evidence_bundle_id": f.get("evidence_bundle_id")}
            for f in confirmed],
        "findings_detail": [
            {"vuln_class": f.get("vuln_class"),
             "url": f.get("url"),
             "confidence_level": f.get("confidence_level")}
            for f in findings],
        "summary_keys": {k: v for k, v in summary.items()
                         if isinstance(v, (int, float, str, bool))},
    }
    out = REPO / args.out
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{args.app}_run{args.run}.json"
    path.write_text(json.dumps(record, indent=1, default=str))
    print(f"[real] {args.app}/run{args.run}: "
          f"entrypoint_source={entrypoint['source']} "
          f"refusal={entrypoint['refusal']} "
          f"findings={record['findings_total']} "
          f"confirmed={record['findings_confirmed']} "
          f"elapsed={record['elapsed_s']}s -> {path.name}")
    print(f"[real] supply (UM-DR-55): "
          f"candidates={candidates.get('seen', 0)} "
          f"with_injection_points={candidates.get('with_injection_points', 0)} "
          f"injection_points={record['injection_points_recorded']} "
          f"tool_invocations={record['tool_invocations']} "
          f"verdicts={len(tool_verdicts)}")
    if isinstance(form_bridge, dict):
        _fb_reasons = form_bridge.get("reasons") or {}
        print(f"[real] form_surface_bridge (UM-DR-70): "
              f"surfaces={form_bridge.get('surfaces', 0)} "
              f"carriers={form_bridge.get('carriers', 0)} "
              f"sqli={form_bridge.get('sqli', 0)} xss={form_bridge.get('xss', 0)} "
              f"reasons={_fb_reasons}")
    if isinstance(identity_acquisition, dict):
        print(f"[real] identity_acquisition (UM-DR-57): "
              f"status={identity_acquisition.get('status')} "
              f"cause={identity_acquisition.get('cause')} "
              f"requests={identity_acquisition.get('requests')}")
    else:
        print("[real] identity_acquisition (UM-DR-57): not recorded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
