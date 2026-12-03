#!/usr/bin/env python3
"""UM-DR-56 — the v0.54.0 publication (the 53/54/55-style release ritual).

LAW: the script refuses to publish from any head whose latest CI run is
not (event=push, status=completed, conclusion=success). No green head,
no release — fail-closed, exactly like the battery's evidence law.

Steps (all fail-closed, token never printed):
  1. resolve the release head and its latest CI run via the API;
  2. refuse unless push/completed/success on exactly this head;
  3. create the annotated tag v0.54.0 on the release head (refuses if the
     tag exists on a different commit);
  4. create the GitHub Release for the tag;
  5. print the measured record (run id, tag sha, release id/url) for
     the publication-record commit.
"""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request

sys.path.insert(0, "/home/z/my-project/scripts")
from gh53 import _token  # noqa: E402  (same helper, token never printed)

API = "https://api.github.com/repos/ElgendyMan/WebPent-Unified"
TAG = "v0.54.0"
# the release head (the v0.54.0 re-bind commit, "Update project to v0.54.0")
HEAD = "700f14fb0f1869c7eb2b1ae088ab4fd3dda6d498"

RELEASE_BODY = (
    "The L14/L15 closure window: the two causes window 55 named are "
    "closed by measurement — and the measurement kept the field's verdict "
    "honest.\n\n"
    "- L15 — dalfox actually fires: the xss twin stores the plain string "
    "\"xss\" (model_copy(update=...) had bypassed the validators and the "
    "tool lookup returned None). Measured on the ground (battery 22, run "
    "46705037610): dalfox 0x -> 1x on the derived candidate, raw verdict "
    "preserved literally (findings [], clean).\n"
    "- L14 — the observed session reaches the tools: the ledger records "
    "the observed exchange's cookie values in-process only (never in the "
    "snapshot — zero-knowledge CLEAN), the validator threads the observed "
    "session first and the campaign state's session as the fallback, and "
    "every 401 carries its named cause (auth_cause=no_observed_session on "
    "the blind juice-shop campaign: the server's true answer to an "
    "anonymous request, not a threading failure).\n"
    "- The tool verdict as an independent field: tool_verdicts 0 -> 5 "
    "(4 sqlmap + 1 dalfox), each with its literal adjudication preserved "
    "in the raw output.\n"
    "- G7 preserved and re-measured: requests 222 -> 225 (+3 = Stage 0's "
    "differential for the xss candidate), requests_used = "
    "requests_outbound, compute_isolation_violations = 0 in the three "
    "campaigns.\n"
    "- The honest field verdict: juice_shop_tool_confirmed stays "
    "NOT_VERIFIED — by the tools' literal verdicts this time (the gap is "
    "named for the test surface, not the supply). G8 stays NOT GRANTED by "
    "the letter of section 6.\n"
    "- The two scheduled waves were read from the API as they were (#23 "
    "and #24, both green on the evidence head 0a426e1). Lessons L17-L20 "
    "appended.\n\n"
    "Full measured record: deliverables/umdr56/ (WINDOW_CLOSEOUT, "
    "FINAL_ACCEPTANCE_MATRIX, DRIFT_REGISTER, "
    "FIELD_CAMPAIGN_RECORDS/battery_run22)."
)


def api(path: str, data: dict | None = None, method: str | None = None):
    req = urllib.request.Request(
        API + path,
        data=json.dumps(data).encode() if data is not None else None,
        method=method or ("POST" if data is not None else "GET"),
        headers={"Authorization": f"Bearer {_token()}",
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28"})
    with urllib.request.urlopen(req, timeout=120) as response:
        body = response.read()
        return json.loads(body) if body else {}


def main() -> int:
    # 1. the green-head law
    head = api(f"/commits/{HEAD}")
    head_sha = head["sha"]
    print(f"release head: {head_sha[:12]} "
          f"({head['commit']['message'].splitlines()[0][:60]})")

    runs = api(f"/actions/workflows/ci.yml/runs?head_sha={head_sha}&per_page=5")
    candidates = [
        run for run in runs.get("workflow_runs", [])
        if run["event"] == "push" and run["head_sha"] == head_sha
    ]
    if not candidates:
        print("REFUSED: no push CI run on this head yet — wait for it.")
        return 1
    run = candidates[0]
    print(f"CI run: {run['id']} event={run['event']} "
          f"status={run['status']} conclusion={run['conclusion']}")
    if run["status"] != "completed" or run["conclusion"] != "success":
        print("REFUSED: the head's CI is not green (push/completed/"
              "success required). No release from a non-green head.")
        return 1
    ci_run_id = run["id"]

    # 2. the tag (refuse if it already exists on another commit)
    try:
        existing = api(f"/git/ref/tags/{TAG}")
        existing_sha = existing["object"]["sha"]
        tag_commit = api(f"/git/tags/{existing_sha}")["object"]["sha"]
        if tag_commit != head_sha:
            print(f"REFUSED: tag {TAG} already exists on {tag_commit[:12]}.")
            return 1
        print(f"tag {TAG} already on the release head — reusing it.")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        tag_obj = api("/git/tags", {
            "tag": TAG,
            "message": f"WebPent {TAG} — UM-DR-56 the L14/L15 closure "
                       f"window (published from the green head "
                       f"{head_sha[:12]}, CI run {ci_run_id})",
            "object": head_sha,
            "type": "commit",
        })
        api("/git/refs", {"ref": f"refs/tags/{TAG}", "sha": tag_obj["sha"]})
        print(f"tag {TAG} created on {head_sha[:12]} "
              f"(tag object {tag_obj['sha'][:12]})")

    # 3. the release (idempotent: reuse if it exists for this tag)
    try:
        release = api(f"/releases/tags/{TAG}")
        if release.get("draft"):
            print(f"release {release['id']} exists (draft) — reusing.")
        else:
            print(f"release {release['id']} already published for {TAG} — reusing.")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        release = api("/releases", {
            "tag_name": TAG,
            "target_commitish": head_sha,
            "name": f"WebPent {TAG} — UM-DR-56: the L14/L15 closure window",
            "body": RELEASE_BODY,
            "draft": False,
            "prerelease": False,
        })
        print(f"release {release['id']} created: {release['html_url']}")

    # 4. the measured record for the publication commit
    print(json.dumps({
        "tag": TAG, "tag_commit": head_sha, "ci_run_id": ci_run_id,
        "release_id": release["id"], "release_url": release["html_url"],
    }, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
