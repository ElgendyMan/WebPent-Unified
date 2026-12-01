#!/usr/bin/env python3
"""UM-DR-55 — prepare the v0.53.0 re-bind commit (the 1ef5632-style SSOT bump).

The declared single commit touches, exactly like the v0.52.0 re-bind:
  pyproject.toml, src/webpent/__init__.py, Dockerfile, CHANGELOG.md,
  uv.lock, BUILD_INFO.json (version fields + release_history append),
  and the tests that pin the version
  (test_umdr38_1_acceptance.py, test_umdr36_1_build_info_provenance.py,
  test_umdr53_publication_coherence.py, test_umdr54_push_ritual.py).

This script only EDITS the files; the commit itself is made by the
operator (git add + commit with the declared subject) so the ritual's
clean-tree check still sees an honest diff.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OLD, NEW = "0.52.0", "0.53.0"
HEAD_SHA = sys.argv[1] if len(sys.argv) > 1 else None
if not HEAD_SHA:
    raise SystemExit("usage: umdr55_prepare_v0530.py <full-head-sha-of-the-re-bind-parent>")


def edit(path: str, old: str, new: str, *, count: int = 1) -> None:
    p = ROOT / path
    text = p.read_text(encoding="utf-8")
    found = text.count(old)
    if found != count:
        raise SystemExit(f"{path}: expected {count} occurrence(s) of {old!r}, found {found}")
    p.write_text(text.replace(old, new), encoding="utf-8")
    print(f"  {path}: {old} -> {new} ({count})")


# --- pyproject + __init__ + Dockerfile (SSOT core) --------------------------
edit("pyproject.toml", f'version = "{OLD}"', f'version = "{NEW}"')
edit("src/webpent/__init__.py", f'__version__ = "{OLD}"', f'__version__ = "{NEW}"')
edit("Dockerfile", f"ARG WEBPENT_VERSION={OLD}", f"ARG WEBPENT_VERSION={NEW}")

# --- uv.lock (the package's own version entry) -------------------------------
edit("uv.lock", f'name = "webpent"\nversion = "{OLD}"', f'name = "webpent"\nversion = "{NEW}"')

# --- CHANGELOG.md (prepend the 0.53.0 entry) ---------------------------------
changelog = ROOT / "CHANGELOG.md"
text = changelog.read_text(encoding="utf-8")
entry = f"""## [{NEW}] — UM-DR-55 (2026-12-01)

The candidate-supply window on the green v0.52.0 base: what the campaign
SEES is now measured — and the measurement changed the field's verdict.

- The candidate-supply ledger (src/webpent/shared/candidate_supply.py,
  NEW, pinned 662→663): a passive, in-process record of the campaign's
  own traffic — every target exchange the safe transport already read
  (query, form and JSON request bodies, JSON resource schemas on
  collection paths with server-managed/credential fields excluded,
  verbatim reflection), plus the crawl evidence the validator already
  held (exposed URLs, forms, OpenAPI routes, probe discoveries).
  Fail-closed scope (no declared target host → nothing recorded), and
  measurement only — the ledger never gates and its failure never
  propagates.
- The transformer widened, not replaced (same two rules, same uuid5
  namespace, same declared bound): Rule S gains the ledger's query and
  JSON-body points; Rule X gains recorded reflection (the ``:xss`` id
  suffix keeps the classes distinct; the canonical canary payload rides
  along so the EXISTING Stage 0 differential runs). The validator feeds
  the ledger, dispatches xss candidates into the same loop, dedupes by
  bullet identity (class, method, path, param, body) and records every
  pinned-tool verdict at a single counting point.
- The tools receive what the campaign actually sent: sqlmap/dalfox
  wrappers take a raw JSON body with its content type
  (``body_is_json``), count one tick per real invocation after the
  scope preflight, and log their raw output in BOTH verdicts. The
  campaign record is schema 1.2.0 (supply snapshot + tool_invocations
  + tool_verdicts, L8-deterministic).
- Measured on the ground (battery 21, run 46543496081, success on the
  engineering head 2ef47ef): candidates with a derivable injection
  point 1/6 → 4/6; 54 injection points recorded where the field did
  not exist; sqlmap 1x → 4x; ZERO added requests (222 = 222 — the
  ledger is passive; compute_isolation_violations = 0, G7 preserved).
- The honest field verdict: juice_shop_tool_confirmed stays
  NOT_VERIFIED with the cause named — sqlmap adjudicated 2x
  NOT-INJECTABLE (literal) and 2x AUTH-401 (the JSON branch does not
  thread session cookies — the named next gap), and dalfox was never
  invoked (the xss lane's tool lookup failed in the campaign process —
  the other named next gap). G8 stays NOT GRANTED by the letter of §6.
- The ritual grew a seventh fail-closed check (the broad-exception
  gates — L10's promise), and the hygiene allowlist carries the
  battery-21 field evidence (the umdr53 class of red, closed at the
  source this time before it could age).
- Lessons L12-L16 appended (measurement beats debate; bullet identity
  needs the class; JSON bodies need cookies; a firing lane or it is
  theater; push within the turn — the sandbox recycles).

"""
if not text.startswith("## [0.52.0]"):
    raise SystemExit("CHANGELOG.md head is not the 0.52.0 entry — abort")
changelog.write_text(entry + text, encoding="utf-8")
print("  CHANGELOG.md: 0.53.0 entry prepended")

# --- BUILD_INFO.json ----------------------------------------------------------
bi_path = ROOT / "BUILD_INFO.json"
bi = json.loads(bi_path.read_text(encoding="utf-8"))
for key in ("package_version",):
    if bi.get(key) != OLD:
        raise SystemExit(f"BUILD_INFO {key} is {bi.get(key)!r}, expected {OLD}")
bi["package_version"] = NEW
vic = bi["version_identity_contract"]
vic["package_version"] = NEW
vic["window"] = (
    "0.53.0 release line: UM-DR-55 the candidate-supply window — the "
    "passive ledger measured what the campaign's own traffic already "
    "showed (1/6 -> 4/6 candidates with a derivable injection point, 54 "
    "points recorded, sqlmap 1x -> 4x, ZERO added requests, G7 "
    "preserved); the transformer widened (JSON bodies + reflection into "
    "the same two rules, :xss id, canonical canary); the wrappers send "
    "raw JSON bodies with their content type, count each real "
    "invocation, and log raw output in BOTH verdicts; the record is "
    "schema 1.2.0 (supply + tool_invocations + tool_verdicts). "
    "juice_shop_tool_confirmed NOT_VERIFIED with the cause named (2x "
    "NOT-INJECTABLE literal, 2x AUTH-401 — cookies not threaded into "
    "the JSON lane; dalfox never invoked — the xss dispatch gap); G8 "
    "NOT GRANTED by the letter of §6; the ritual's seventh check "
    "(broad-exception gates) and the battery-21 evidence allowlist "
    "close their named reds at the source."
)
# release_history: append the 0.53.0 entry (published_head = the re-bind
# commit itself, exactly like the 0.52.0 re-bind's own entry pattern)
history = bi["version_identity_contract"].get("release_history") or []
history.append({
    "version": NEW,
    "source_revision": HEAD_SHA,
    "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "note": "UM-DR-55 the candidate-supply window: the ledger, the widened "
            "transformer, the JSON body path, the 1.2.0 record, the seventh "
            "ritual check — battery 21 (run 46543496081) green on the "
            "engineering head 2ef47ef; full suite 10132/9/3 local.",
})
vic["release_history"] = history
# test_accounting stays the 0.52.0 measurement — the new suite evidence is
# re-measured by CI on this head; keep fields untouched.
text = bi_path.read_text(encoding="utf-8")
bi_path.write_text(
    json.dumps(bi, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print("  BUILD_INFO.json: package_version + window + release_history append")

# --- tests that pin the version (exactly the 1ef5632 diff shape) -------------
edit("tests/test_umdr38_1_acceptance.py",
     f'== build_info.get("package_version") == "{OLD}"',
     f'== build_info.get("package_version") == "{NEW}"')
p = ROOT / "tests/test_umdr36_1_build_info_provenance.py"
text = p.read_text(encoding="utf-8")
old = '"package_version": "0.52.0",'
if text.count(old) != 4:
    raise SystemExit(f"provenance test: expected 4 occurrences, found {text.count(old)}")
p.write_text(text.replace(old, '"package_version": "0.53.0",'), encoding="utf-8")
print("  tests/test_umdr36_1_build_info_provenance.py: 4x 0.52.0 -> 0.53.0")
p = ROOT / "tests/test_umdr53_publication_coherence.py"
text = p.read_text(encoding="utf-8")
for old, new in [
    ('"published": True, "release_tag": "v0.52.0",',
     '"published": True, "release_tag": "v0.53.0",'),
    ('"releases/tag/v0.52.0",\n        "release_id": RELEASE_ID, "ci_run_id": CI_RUN,',
     '"releases/tag/v0.53.0",\n        "release_id": RELEASE_ID, "ci_run_id": CI_RUN,'),
    ('"package_version": "0.52.0", "published_head": TAG_COMMIT,',
     '"package_version": "0.53.0", "published_head": TAG_COMMIT,'),
    ('record = {"package_version": "0.52.0", "release_tag": "v0.52.0",',
     'record = {"package_version": "0.53.0", "release_tag": "v0.53.0",'),
    ('"releases/tag/v0.52.0",\n              "release_id": RELEASE_ID, "ci_run_id": CI_RUN,',
     '"releases/tag/v0.53.0",\n              "release_id": RELEASE_ID, "ci_run_id": CI_RUN,'),
]:
    if old not in text:
        raise SystemExit(f"coherence test: pattern not found: {old[:60]!r}")
    text = text.replace(old, new)
p.write_text(text, encoding="utf-8")
print("  tests/test_umdr53_publication_coherence.py: fixtures -> v0.53.0")
print("prepared (no commit made)")
