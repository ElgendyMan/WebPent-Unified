#!/usr/bin/env python3
"""UM-DR-60 window — re-freeze the manifest (the declared thaws).

Follows the declared-refreeze convention (refreeze_manifest_umdr59.py and
its 50+ precedents): every thawed file's change was verified BEFORE this
re-pin — the window's own contract suites, named per file below.

Declared by this window (DRIFT_REGISTER.md, UM-DR-60 section):
  RE-PINNED (the six declared thaws):
    1. src/webpent/live_hunter/research_loop.py — WP-1/WP-2: the loop's
       ONE experiment ledger (campaign state of the loop) and the adaptive
       selection guard in step() (the named legacy-vs-adaptive artifact).
       Proof: tests/test_umdr60_w1_adaptive_scheduler.py.
    2. src/webpent/production/modern_spine.py — WP-1/WP-6: record_outcome
       writes the campaign ledger record (the lawful feedback port, the
       SAME ledger the selection reads); the two legacy campaign entries
       pass plan/cell/family/requests on their records; the campaign
       entries gain the optional application_model advisory kwarg. Proof:
       tests/test_umdr60_w1_adaptive_scheduler.py +
       tests/team1_acceptance/test_avi_v1_production_release.py.
    3. src/webpent/production/autonomous_validation_v1.py — WP-1..WP-5:
       the selector is ledger-bound and selects through select_adaptive
       (rank/select/selection_for/defer, chain step-plan projection); the
       execution facts ride the observation; Stage 11 records the campaign
       ledger record; run_campaign runs in rounds (CampaignRounds — the
       research loop remains the only scheduler). Proof:
       tests/test_umdr60_w1_adaptive_scheduler.py +
       tests/test_umdr60_w2_rounds_and_chains.py.
    4. src/webpent/production/advisory_registration.py — WP-4/WP-6: the
       canonicalizer preserves a VALIDATED composite chain contract (the
       engine's own re-serialization via chain_spec_from_dict — an
       invalid declared chain is rejected by name) and the bounded
       statement the competing-hypothesis analysis compares. Proof:
       tests/test_umdr60_w2_rounds_and_chains.py +
       tests/team1_acceptance/test_m2_transport_contract.py.
    5. src/webpent/graph/builder.py — WP-6: the campaign node passes the
       SKG model it already builds (guarded; advisory input only). Line
       shifts of the pre-existing identities. Proof:
       tests/test_g02_direct_io_inventory.py (the DR-009 regen).
    6. tests/test_frozen_module_gate.py — the gate's UM-DR-60 scope-completion entry
       set + the campaign_rounds.py scope completion (the frozen-gate
       convention every window before this one followed).
  NEW PIN (a scope completion, NOT a thaw; never frozen before):
    7. src/webpent/production/campaign_rounds.py — the campaign rounds of
       the official validation campaign (records and round structure
       only; no queue, no ledger, no ranking, no execution path of its
       own — the research loop remains the only scheduler). Proof:
       tests/test_umdr60_w2_rounds_and_chains.py.
       Pinned once at its introduction; RE-PINNED THREE TIMES before the
       close, each declared here: (1) the four ruff findings on its own
       lines (import order, an unused exception variable, two line lengths
       — no behavior change); (2) the honesty review of the composite
       record: a step the promotion pipeline refuses is recorded
       inconclusive WITH the refusal and its failed gates (the cause of
       every non-confirmed step is recorded; before, an inconclusive
       step's cause was dropped and the composite read
       "inconclusive: CONFIRMED"). Proof of (2):
       test_an_inconclusive_step_names_the_promotion_refusal. (3) The
       document review of the halt ladder: EVERY step the planner never
       opened is recorded not_reached with the planner's own stop cause
       and has its own step record. Before, a step the planner refused for
       a lost scope or authority was adjudicated blocked with NO step
       record (a scope_changed chain showed an empty step list, and the
       steps after the first unconfirmed one were not not_reached), and a
       step the budget never reached read "not_reached: not_reached". No
       execution path changes: the planner still alone decides what
       opens. Proof of (3): test_halt_scope_changed,
       test_halt_authorization_lost, test_halt_risk_exceeded,
       test_halt_prerequisite_refuted.

  ROUND 7 (the v0.58.0 publication, the release round, 2026-12-11):
    8. src/webpent/__init__.py — the version SSOT re-bind (0.57.0 ->
       0.58.0), the declared thaw of the one byte the version pins;
       no I/O, no behaviour. Proof: the three version-pinning tests
       (tests/test_umdr38_1_acceptance.py,
       tests/test_umdr36_1_build_info_provenance.py,
       tests/test_umdr53_publication_coherence.py) + the ritual's
       version-SSOT check itself.
  ROUND 8 (the owner's decision, 2026-12-11, on the publication blocker):
    9. scripts/generate_sbom.py — the SBOM audit runs with
       --no-deps --disable-pip from this round. The input is the
       uv-exported, exact-pinned, hash-verified closure; before the
       flags, pip-audit resolved it a second time through live PyPI
       metadata, and once the decision removed orjson from the lock
       (chromadb's METADATA still requires orjson>=3.9.12; the runtime
       import goes through the meteorjson hook), that second resolution
       demanded a distribution the export no longer pins and pip refused
       the file in --require-hashes mode, killing the SBOM (CI runs
       211/212, step "Generate SBOM (CycloneDX)", after the dependency
       CVE gate itself had PASSED). The first move of this re-pin
       (--no-deps alone) was NOT enough: pip-audit still built a virtual
       environment and pip followed the metadata during its dry-run
       install (CI runs 213/214); the second move adds --disable-pip,
       which reads the hashed requirements directly. Re-pinned twice
       within round 8, both moves declared here. No adjudication logic
       changed: evaluate() is untouched. Proof:
       tests/test_umdr45_sbom_gate.py (the extended argv assertion).
  REMOVED STALE ENTRIES: NONE.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "frozen_modules.sha256"

UMDR60_REPINNED_FILES = (
    "src/webpent/live_hunter/research_loop.py",
    "src/webpent/production/modern_spine.py",
    "src/webpent/production/autonomous_validation_v1.py",
    "src/webpent/production/advisory_registration.py",
    "src/webpent/graph/builder.py",
    # a new pin of THIS window, re-pinned three times before the close
    # (docstring item 7); it is listed as re-pinned so the script records
    # the move old -> new instead of refusing a drifted new pin.
    "src/webpent/production/campaign_rounds.py",
    # the release round (the v0.58.0 publication): the version SSOT re-bind
    # (docstring item 8)
    "src/webpent/__init__.py",
    # the owner's decision round (docstring item 9): the SBOM audit's
    # --no-deps re-pin
    "scripts/generate_sbom.py",
)
UMDR60_NEW_PINS: tuple[str, ...] = ()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load(path: Path) -> dict[str, str]:
    return {
        parts[1]: parts[0]
        for parts in (line.split(maxsplit=1)
                      for line in path.read_text(encoding="utf-8").splitlines()
                      if line.strip())
    }


def main() -> int:
    if not MANIFEST.exists():
        print(f"[refreeze-umdr60] manifest missing: {MANIFEST}")
        return 1
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    pinned = _load(MANIFEST)
    nonempty = [line for line in lines if line.strip()]
    if len(pinned) != len(nonempty):
        print("[refreeze-umdr60] duplicate manifest entries — abort")
        return 1

    changes: list[tuple[str, str, str]] = []
    new_pins: list[tuple[str, str]] = []

    for relpath in UMDR60_REPINNED_FILES:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr60] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            print(f"[refreeze-umdr60] NOT IN MANIFEST: {relpath}")
            return 1
        if old_hash == new_hash:
            print(f"[refreeze-umdr60] UNCHANGED (already pinned): {relpath}")
            continue
        pinned[relpath] = new_hash
        changes.append((relpath, old_hash, new_hash))

    for relpath in UMDR60_NEW_PINS:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr60] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            pinned[relpath] = new_hash
            new_pins.append((relpath, new_hash))
        elif old_hash != new_hash:
            print(f"[refreeze-umdr60] NEW PIN ALREADY DRIFTED: {relpath}")
            return 1

    if not changes and not new_pins:
        print("[refreeze-umdr60] nothing to do — manifest already current")
        return 0

    out_lines = [f"{digest}  {relpath}" for relpath, digest in pinned.items()]
    MANIFEST.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    verify = _load(MANIFEST)
    touched = {rel for rel, _, _ in changes} | {rel for rel, _ in new_pins}
    ok = all(verify[rel] == _sha256(REPO / rel) for rel in touched)
    for relpath, old, new in changes:
        print(f"[refreeze-umdr60] RE-PINNED {relpath}")
        print(f"    {old[:16]}… -> {new[:16]}…")
    for relpath, digest in new_pins:
        print(f"[refreeze-umdr60] NEW PIN    {relpath} ({digest[:16]}…)")
    print(f"[refreeze-umdr60] manifest now {len(verify)} entries; "
          f"verify={'OK' if ok else 'FAILED'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
