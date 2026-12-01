#!/usr/bin/env python3
"""UM-DR-55 — the v0.53.0 publication (the 52/53/54-style release ritual).

LAW: the script refuses to publish from any head whose latest CI run is
not (event=push, status=completed, conclusion=success). No green head,
no release — fail-closed, exactly like the battery's evidence law.

Steps (all fail-closed, token never printed):
  1. resolve HEAD and its latest CI run via the API;
  2. refuse unless push/completed/success on exactly this head;
  3. create the annotated tag v0.53.0 on HEAD (refuses if the tag
     exists on a different commit);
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
TAG = "v0.53.0"
HEAD = "740b2f5"  # the release head (the v0.53.0 re-bind commit)


def api(path: str, data: dict | None = None, method: str | None = None):
    req = urllib.request.Request(
        API + path,
        data=json.dumps(data).encode() if data is not None else None,
        method=method or ("POST" if data is not None else "GET"),
        headers={"Authorization": f"Bearer {_token()}",
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28"})
    with urllib.request.urlopen(req, timeout=120) as r:
        body = r.read()
        return json.loads(body) if body else {}


def main() -> int:
    # 1. the green-head law
    head = api(f"/commits/{HEAD}")
    head_sha = head["sha"]
    print(f"release head: {head_sha[:12]} "
          f"({head['commit']['message'].splitlines()[0][:60]})")

    runs = api(f"/actions/workflows/ci.yml/runs?head_sha={head_sha}&per_page=5")
    candidates = [
        r for r in runs.get("workflow_runs", [])
        if r["event"] == "push" and r["head_sha"] == head_sha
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
        if existing_sha != head_sha:
            print(f"REFUSED: tag {TAG} already exists on {existing_sha[:12]}.")
            return 1
        print(f"tag {TAG} already on the release head — reusing it.")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        tag_obj = api("/git/tags", {
            "tag": TAG,
            "message": f"WebPent {TAG} — UM-DR-55 the candidate-supply "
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
        rel = api(f"/releases/tags/{TAG}")
        if rel.get("draft"):
            print(f"release {rel['id']} exists (draft) — reusing.")
        else:
            print(f"release {rel['id']} already published for {TAG} — reusing.")
        release_id, release_url = rel["id"], rel["html_url"]
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        rel = api("/releases", {
            "tag_name": TAG,
            "target_commitish": head_sha,
            "name": f"WebPent {TAG} — UM-DR-55: the candidate-supply window",
            "body": (
                "The candidate-supply window. What the campaign SEES is "
                "now measured — and the measurement changed the field's "
                "verdict.\n\n"
                "- The candidate-supply ledger (passive, in-process, "
                "fail-closed scope): every target exchange the safe "
                "transport already read — query, form and JSON request "
                "bodies, JSON resource schemas on collection paths "
                "(server-managed/credential fields excluded), verbatim "
                "reflection — plus the crawl evidence the validator "
                "already held.\n"
                "- Measured on the ground (battery 21, run 46543496081, "
                "success on the engineering head 2ef47ef): candidates "
                "with a derivable injection point 1/6 -> 4/6; 54 "
                "injection points recorded where the field did not "
                "exist; sqlmap 1x -> 4x with the raw output logged in "
                "BOTH verdicts; ZERO added requests (222 = 222 — the "
                "ledger is passive; compute_isolation_violations = 0, "
                "G7 preserved).\n"
                "- The transformer widened, not replaced (same two "
                "rules, same uuid5 namespace, same declared bound): "
                "JSON bodies and recorded reflection reach the tools; "
                "the record is schema 1.2.0 (supply snapshot + "
                "tool_invocations + tool_verdicts, L8-deterministic).\n"
                "- The honest field verdict: juice_shop_tool_confirmed "
                "stays NOT_VERIFIED with the cause named — sqlmap "
                "adjudicated 2x NOT-INJECTABLE (literal) and 2x "
                "AUTH-401 (cookies not threaded into the JSON lane), "
                "and dalfox was never invoked (the xss dispatch gap). "
                "G8 stays NOT GRANTED by the letter of section 6.\n\n"
                "Full measured record: deliverables/umdr55/ "
                "(WINDOW_CLOSEOUT, FINAL_ACCEPTANCE_MATRIX, "
                "FIELD_CAMPAIGN_RECORDS/battery_run21, DRIFT_REGISTER)."
            ),
            "draft": False,
            "prerelease": False,
        })
        release_id, release_url = rel["id"], rel["html_url"]
        print(f"release {release_id} created: {release_url}")

    # 4. the measured record for the publication commit
    print(json.dumps({
        "tag": TAG, "tag_commit": head_sha, "ci_run_id": ci_run_id,
        "release_id": release_id, "release_url": release_url,
    }, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
