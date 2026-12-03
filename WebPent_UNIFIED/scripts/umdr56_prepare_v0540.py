#!/usr/bin/env python3
"""UM-DR-56 — prepare the v0.54.0 re-bind commit (the 740b2f5-style SSOT bump).

The declared single commit touches exactly what the v0.53.0 re-bind touched:
  pyproject.toml, src/webpent/__init__.py, Dockerfile, uv.lock,
  CHANGELOG.md (the 0.54.0 entry prepended), BUILD_INFO.json (the release
  rotation: package_version in its three places, previous_release <- the old
  current_release, current_release + version_identity_contract.window = the
  0.54.0 line — and NO release_history append, exactly like 740b2f5), the
  tests that pin the version (test_umdr38_1_acceptance.py,
  test_umdr36_1_build_info_provenance.py, test_umdr53_publication_coherence.py),
  plus the two steps the operator runs before committing: the declared
  src/webpent/__init__.py re-pin (refreeze_manifest_umdr56.py) and the
  provenance.manifest_digest re-bind (umdr55_bind_manifest_digest.py).

This script only EDITS the files; the commit itself is made by the
operator (git add + commit with the declared subject) so the ritual's
clean-tree check still sees an honest diff.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OLD, NEW = "0.53.0", "0.54.0"

WINDOW_TEXT = (
    "0.54.0 release line: UM-DR-56 the L14/L15 closure window — the two causes "
    "window 55 named closed by measurement: the observed session reaches the "
    "tools (the ledger records the observed exchange's cookie values "
    "in-process only, never in the snapshot; the validator threads the observed "
    "session first and the campaign state's session as the fallback) and every "
    "401 carries its named cause (auth_cause: no_observed_session x2 on the "
    "token-based field); dalfox fires on the ground for the first time (0 -> 1 "
    "on the derived xss candidate, raw verdict preserved: clean); every tool "
    "verdict is a recorded field independent of promotion (tool_verdicts "
    "0 -> 5). Measured in battery 22 (run 46705037610): requests 222 -> 225 "
    "(+3 = Stage 0's differential for the xss candidate), requests_used = "
    "requests_outbound, compute_isolation_violations = 0 (G7 preserved). "
    "juice_shop_tool_confirmed NOT_VERIFIED by the tools' literal verdicts "
    "(the gap named for the test surface, not the supply); G8 NOT GRANTED by "
    "the letter of §6; lessons L17-L20."
)

CHANGELOG_ENTRY = f"""## [{NEW}] — UM-DR-56 (2026-12-03)

The L14/L15 closure window on the green v0.53.0 base: the two causes
window 55 named are closed by measurement — and the measurement kept the
field's verdict honest.

- L15 (dalfox actually fires): the xss twin was built with
  ``model_copy(update=...)``, which does not run pydantic validators, so
  it stored the raw enum member and the campaign's tool lookup returned
  None ("No automated validation tool available for VulnClass.XSS"). The
  twin now stores the plain string ``"xss"`` like every constructor-built
  finding; dalfox reaches the derived candidate with its parameter, its
  recorded reflection and the canonical canary payload. Measured on the
  ground (battery 22, run 46705037610): dalfox 0x → 1x, raw verdict
  preserved literally (findings [], clean).
- L14 (the observed session reaches the tools): the candidate-supply
  ledger records the session cookies the safe transport actually sent per
  path — values in-process only, never in the snapshot (the zero-knowledge
  gate stays CLEAN) — and the validator threads the observed session
  first, the campaign state's session as the fallback. Every
  ``auth_required`` verdict now carries a named ``auth_cause``
  (``no_observed_session`` or ``session_threaded_server_rejected``). On
  the blind juice-shop campaign the two 401s are named
  ``no_observed_session``: the server's true answer to an anonymous
  request, not a threading failure.
- The tool verdict as an independent field: the not-confirmed branch
  records ``validator_tool`` and ``deterministic_marker=False`` with the
  failure reason, so ``tool_verdicts`` went from empty to 5 (4 sqlmap +
  1 dalfox), each with its literal adjudication preserved in the raw
  output.
- Measured (battery 21 → battery 22): requests 222 → 225 — the +3 is
  Stage 0's differential for the xss candidate (baseline + payload +
  negative control) through the safe transport; requests_used =
  requests_outbound and compute_isolation_violations = 0 (G7 preserved).
- The honest field verdict: juice_shop_tool_confirmed stays
  NOT_VERIFIED — by the tools' literal verdicts this time (dalfox
  adjudicated the reflection clean; sqlmap adjudicated its parameters
  not injectable or behind authentication). The remaining gap is named
  for the test surface, not the supply. G8 stays NOT GRANTED by the
  letter of §6.
- The two scheduled waves were read from the API as they were (#23
  16h20m39s and #24 21h35m56s after the 02:00 UTC cron, both green on
  the evidence head). Lessons L17-L20 appended (``model_copy`` bypasses
  validators — assert on the stored representation; read the disk before
  every full wing; a raw log needs its allowlist entry in the same
  commit; a wait ceiling is a reporting deadline).

"""


def edit(path: str, old: str, new: str, *, count: int = 1) -> None:
    target = ROOT / path
    text = target.read_text(encoding="utf-8")
    found = text.count(old)
    if found != count:
        raise SystemExit(f"{path}: expected {count} occurrence(s) of {old!r}, found {found}")
    target.write_text(text.replace(old, new), encoding="utf-8")
    print(f"  {path}: {old!r} -> {new!r} ({count})")


def rotate_build_info() -> None:
    path = ROOT / "BUILD_INFO.json"
    text = path.read_text(encoding="utf-8")
    info = json.loads(text)
    if text != json.dumps(info, indent=2, ensure_ascii=False) + "\n":
        raise SystemExit("BUILD_INFO.json formatting is not indent=2/ensure_ascii=False")
    if info.get("package_version") != OLD:
        raise SystemExit(f"BUILD_INFO package_version is {info.get('package_version')!r}")
    contract = info["version_identity_contract"]
    current = contract["current_release"]
    if current.get("package_version") != OLD or set(current) != {"package_version", "window"}:
        raise SystemExit(f"current_release is not the {OLD} two-key block: {set(current)}")
    if contract.get("package_version") != OLD or info["provenance"].get("package_version") != OLD:
        raise SystemExit("version_identity_contract/provenance package_version is not the old one")
    if not str(contract.get("window", "")).startswith(f"{OLD} release line:"):
        raise SystemExit("version_identity_contract.window does not describe the old release")
    history_before = json.dumps(contract.get("release_history"))
    info["package_version"] = NEW
    contract["package_version"] = NEW
    contract["previous_release"] = dict(current)
    contract["current_release"] = {"package_version": NEW, "window": WINDOW_TEXT}
    contract["window"] = WINDOW_TEXT
    info["provenance"]["package_version"] = NEW
    if json.dumps(contract["release_history"]) != history_before:
        raise SystemExit("release_history must not change (the 740b2f5 shape)")
    path.write_text(json.dumps(info, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("  BUILD_INFO.json: release rotation (no release_history append)")


def main() -> int:
    # --- pyproject + __init__ + Dockerfile + uv.lock (the SSOT core) ---------
    edit("pyproject.toml", f'version = "{OLD}"', f'version = "{NEW}"')
    edit("src/webpent/__init__.py", f'__version__ = "{OLD}"', f'__version__ = "{NEW}"')
    edit("Dockerfile", f"ARG WEBPENT_VERSION={OLD}", f"ARG WEBPENT_VERSION={NEW}")
    edit("uv.lock", f'name = "webpent"\nversion = "{OLD}"',
         f'name = "webpent"\nversion = "{NEW}"')

    # --- CHANGELOG.md (prepend the 0.54.0 entry) -----------------------------
    changelog = ROOT / "CHANGELOG.md"
    text = changelog.read_text(encoding="utf-8")
    if not text.startswith(f"## [{OLD}]"):
        raise SystemExit(f"CHANGELOG.md head is not the {OLD} entry — abort")
    changelog.write_text(CHANGELOG_ENTRY + text, encoding="utf-8")
    print(f"  CHANGELOG.md: {NEW} entry prepended")

    # --- BUILD_INFO.json ------------------------------------------------------
    rotate_build_info()

    # --- the tests that pin the version ---------------------------------------
    edit("tests/test_umdr38_1_acceptance.py",
         f'== build_info.get("package_version") == "{OLD}"',
         f'== build_info.get("package_version") == "{NEW}"')
    edit("tests/test_umdr36_1_build_info_provenance.py",
         f'"package_version": "{OLD}",', f'"package_version": "{NEW}",', count=4)
    coherence = "tests/test_umdr53_publication_coherence.py"
    edit(coherence, f'"release_tag": "v{OLD}"', f'"release_tag": "v{NEW}"', count=2)
    edit(coherence, f'"releases/tag/v{OLD}"', f'"releases/tag/v{NEW}"', count=2)
    edit(coherence, f'"package_version": "{OLD}"', f'"package_version": "{NEW}"', count=2)
    print("prepared (no commit made) — next: the declared __init__.py re-pin "
          "(refreeze_manifest_umdr56.py) and the manifest digest re-bind")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
